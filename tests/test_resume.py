"""Resuming interrupted transfers, and checking the assembled file's hash."""

import hashlib
import os
import ssl
import struct
import time
from pathlib import Path

import pytest

from lancast import cli, transfer
from lancast.partials import PARTIAL_DIR_NAME
from lancast.tls import make_client_context
from lancast.transfer import (
    FILENAME_LEN_FMT,
    OFFSET_FMT,
    PAYLOAD_LEN_FMT,
    RECV_CHUNK_SIZE,
    STATUS_ALREADY_RECEIVING,
    STATUS_HASH_MISMATCH,
    STATUS_OK,
    STATUS_WRITE_FAILED,
    TransferInterrupted,
    TransferRefused,
    send_file_to_peer,
)

CONTENT = os.urandom(5 * RECV_CHUNK_SIZE + 123)  # not a whole number of chunks
CUT_AT = 3 * RECV_CHUNK_SIZE


@pytest.fixture
def pair(tmp_path, make_device, running_server):
    """(receiver, sender, server) that trust each other, with the server running."""
    receiver, sender = make_device("receiver"), make_device("sender")
    receiver.trust_store.trust(sender.cert_pem, name="sender")
    sender.trust_store.trust(receiver.cert_pem, name="receiver")
    return receiver, sender, running_server(receiver)


@pytest.fixture
def source(tmp_path) -> Path:
    path = tmp_path / "video.bin"
    path.write_bytes(CONTENT)
    return path


def _send(sender, server, path: Path):
    return send_file_to_peer("127.0.0.1", server.port, path, sender.identity, sender.trust_store, timeout=3)


def _wait_until(condition, timeout: float = 3.0) -> None:
    deadline = time.time() + timeout
    while not condition() and time.time() < deadline:
        time.sleep(0.01)
    assert condition()


def _raw_connection(sender, server) -> ssl.SSLSocket:
    raw = transfer.socket.create_connection(("127.0.0.1", server.port), timeout=3)
    return make_client_context(sender.identity, sender.trust_store).wrap_socket(raw)


def _offer(tls_socket, name: bytes, size: int, content_hash: bytes) -> int:
    """Send a header; return the receiver's status byte."""
    header = struct.pack(FILENAME_LEN_FMT, len(name)) + name + struct.pack(PAYLOAD_LEN_FMT, size) + content_hash
    tls_socket.sendall(header)
    return tls_socket.recv(1)[0]


def _interrupt_after(sender, server, sent: bytes, size: int = len(CONTENT)) -> None:
    """Start sending CONTENT over a real connection, then hang up part-way."""
    rejections_before = len(server.rejected)
    with _raw_connection(sender, server) as tls_socket:
        assert _offer(tls_socket, b"video.bin", size, hashlib.sha256(CONTENT).digest()) == STATUS_OK
        tls_socket.recv(struct.calcsize(OFFSET_FMT))
        tls_socket.sendall(sent)
    _wait_until(lambda: len(server.rejected) > rejections_before)


def _partials(server) -> list[Path]:
    return sorted((server.dest_dir / PARTIAL_DIR_NAME).glob("*.part"))


def test_second_attempt_sends_only_the_missing_bytes(pair, source) -> None:
    _, sender, server = pair
    _interrupt_after(sender, server, CONTENT[:CUT_AT])
    assert not (server.dest_dir / "video.bin").exists(), "an unfinished file must not appear under its real name"

    result = _send(sender, server, source)

    assert result.resumed_from == CUT_AT
    assert (server.dest_dir / "video.bin").read_bytes() == CONTENT
    assert _partials(server) == []


def test_edited_file_does_not_resume_from_the_old_version(pair, source) -> None:
    _, sender, server = pair
    _interrupt_after(sender, server, CONTENT[:CUT_AT])
    source.write_bytes(b"new intro" + CONTENT)

    result = _send(sender, server, source)

    assert result.resumed_from == 0
    assert (server.dest_dir / "video.bin").read_bytes() == b"new intro" + CONTENT


def test_one_peer_cannot_resume_another_peers_partial(pair, source, make_device) -> None:
    receiver, sender, server = pair
    other = make_device("other")
    receiver.trust_store.trust(other.cert_pem, name="other")
    other.trust_store.trust(receiver.cert_pem, name="receiver")
    _interrupt_after(sender, server, CONTENT[:CUT_AT])

    assert _send(other, server, source).resumed_from == 0
    assert len(_partials(server)) == 1  # the first sender's partial is untouched


def test_corrupt_partial_is_caught_deleted_and_recoverable(pair, source) -> None:
    _, sender, server = pair
    _interrupt_after(sender, server, b"\x00" * CUT_AT)

    with pytest.raises(TransferRefused) as refusal:
        _send(sender, server, source)
    assert refusal.value.status == STATUS_HASH_MISMATCH
    assert not (server.dest_dir / "video.bin").exists()

    assert _send(sender, server, source).resumed_from == 0  # a retry isn't stuck on the bad bytes
    assert (server.dest_dir / "video.bin").read_bytes() == CONTENT


def test_partial_longer_than_the_file_is_discarded(pair, source) -> None:
    _, sender, server = pair
    _interrupt_after(sender, server, CONTENT + b"x" * RECV_CHUNK_SIZE, size=len(CONTENT) + 2 * RECV_CHUNK_SIZE)

    assert _send(sender, server, source).resumed_from == 0
    assert (server.dest_dir / "video.bin").read_bytes() == CONTENT


def test_same_file_cannot_be_received_twice_at_once(pair, source) -> None:
    _, sender, server = pair
    with _raw_connection(sender, server) as first_attempt:
        assert _offer(first_attempt, b"video.bin", len(CONTENT), hashlib.sha256(CONTENT).digest()) == STATUS_OK
        with pytest.raises(TransferRefused) as refusal:
            _send(sender, server, source)
        assert refusal.value.status == STATUS_ALREADY_RECEIVING


def test_sender_waits_through_keepalives_while_receiver_rehashes(pair, source, monkeypatch) -> None:
    _, sender, server = pair
    _interrupt_after(sender, server, CONTENT[:CUT_AT])
    monkeypatch.setattr(transfer, "REHASH_KEEPALIVE_BYTES", RECV_CHUNK_SIZE)  # one per chunk: 3 keepalives

    assert _send(sender, server, source).resumed_from == CUT_AT


def test_unusable_filename_is_refused_before_the_payload(pair) -> None:
    _, sender, server = pair
    with _raw_connection(sender, server) as tls_socket:
        assert _offer(tls_socket, b"n" * 300, 10**6, bytes(32)) == STATUS_WRITE_FAILED


def test_empty_file_round_trips(pair, tmp_path) -> None:
    _, sender, server = pair
    (tmp_path / "empty.txt").touch()
    _send(sender, server, tmp_path / "empty.txt")
    assert (server.dest_dir / "empty.txt").read_bytes() == b""


def test_cli_explains_how_to_resume(pair, source, monkeypatch, capsys) -> None:
    _, sender, server = pair

    def drop_connection(*args, **kwargs):
        raise TransferInterrupted("Connection failed while sending: reset")

    command = ["--home", str(sender.home), "send", "127.0.0.1", str(source), "--port", str(server.port)]
    with monkeypatch.context() as patch:
        patch.setattr(cli, "send_file_to_peer", drop_connection)
        with pytest.raises(SystemExit):
            cli.main(command)
    assert "Run the same command again" in capsys.readouterr().err

    _interrupt_after(sender, server, CONTENT[:CUT_AT])
    cli.main(command)
    assert "resumed after 0.2 MB" in capsys.readouterr().out
