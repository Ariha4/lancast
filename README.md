# LANCast

A LAN peer discovery and file-transfer tool built directly on raw TCP and UDP
sockets — no HTTP framework, no message-queue library. Built to understand
what those tools abstract away: connection handling, message framing over a
byte stream, and the tradeoffs between connection-oriented and connectionless
transport.

Transfers run over mutual TLS between devices that have explicitly trusted
each other, with per-peer permissions. See [THREAT_MODEL.md](THREAT_MODEL.md)
for what that defends against and what it doesn't.

## Why two protocols

| Concern | Protocol | Why |
|---|---|---|
| Peer discovery | UDP broadcast | Connectionless — one send reaches every host on the subnet without per-host handshakes. Occasional packet loss is fine since beacons repeat every 2s. |
| File transfer | TCP | Reliable, ordered delivery required — a corrupted or reordered file is useless. |
| Transfer security | Mutual TLS 1.3 | Both sides prove who they are with a pinned certificate. Encrypted on the wire. |

## Protocol design

TCP is a byte stream, not a message stream, so this project defines a minimal
framing protocol on top of raw sockets (inside the TLS session):

```
sender   -> [4 bytes: filename length N] [N bytes: filename, utf-8]
            [8 bytes: payload length M] [32 bytes: SHA-256 of the payload]
receiver -> [1 byte: status]          accept, or why it refused
            [8 bytes: offset K]       only if accepted: bytes it already has
sender   -> [M - K bytes: file contents from offset K]
receiver -> [1 byte: status]          hash matched and file saved, or failed
```

The status byte after the header lets the receiver refuse a transfer (not
allowed, too large, bad filename) before the sender streams any of the file.

`_recv_exact()` handles the fact that a single `socket.recv()` call is only
a *maximum* read size — TCP can (and does, under load) deliver a sender's
single `write()` across multiple `recv()` calls on the receiving end.

### Resuming interrupted transfers

Incoming bytes go to `<dest>/.lancast-partial/<sender fingerprint>-<sha256>.part`.
If the connection drops, that file stays. When the sender runs the same command
again, the receiver replies with how many bytes it already has and only the rest
is sent. An edited file has a different hash, so it starts from zero.

The file gets its real name only after its SHA-256 matches, so a half-finished
or damaged file never shows up under the name you're waiting for. Partials are
kept for up to 7 days and at most 3 per sender; both limits are applied when the
next transfer starts.

### Protocol version

This framing is `lancast/2`. Both sides advertise it with ALPN during the TLS
handshake (the same extension browsers use to pick HTTP/2) and refuse a peer that
doesn't, so 0.3 can't exchange files with 0.2 or older. Update both devices together.

Discovery beacons are sent as JSON over UDP broadcast on port `50999`, tagged
with a magic string so non-LANCast UDP traffic on the same port is ignored.
Each beacon carries the device's certificate fingerprint. Beacons are
unauthenticated hints: nothing is trusted because of a beacon.

## Identity and trust

Each device generates an ECDSA P-256 keypair and a self-signed certificate on
first run (stored in `~/.lancast`, or `$LANCAST_HOME`). A device is identified
by the SHA-256 fingerprint of its certificate, the same idea as SSH host keys.
There's no certificate authority.

Trust is deny-by-default. To let two devices talk, each one trusts the other:
exchange certificate files, then confirm the fingerprint out of band (read it
aloud, or send it over a channel you already trust). Each trusted peer has
permissions:

- `can_send`: whether it may push files to you (`--receive-only` turns this off)
- `max_file_bytes`: the largest single file you'll accept from it (`--max-mb`)

The receiver rebuilds its TLS context from the trust store on every
connection, so `lancast revoke` takes effect without restarting.

## Usage

```bash
# On each machine: create an identity and see its fingerprint
lancast whoami
lancast export --out my-laptop.pem     # share this file with the other device

# Trust the other device (prompts you to confirm its fingerprint)
lancast trust their-laptop.pem --name their-laptop --max-mb 500
lancast peers                          # list trusted peers and permissions

# On the receiving machine
lancast serve --dest ./received --port 51000

# On another machine on the same LAN, find peers
lancast discover --seconds 5

# Send a file (optionally pin the receiver's fingerprint)
lancast send 192.168.1.42 ./photo.jpg --port 51000 --fingerprint <their fingerprint>

# Connection dropped? Run the same send command again to continue where it stopped

# Stop trusting a device
lancast revoke <fingerprint>
```

## Security

[THREAT_MODEL.md](THREAT_MODEL.md) lists the attacker, each threat, the
control that stops it, and the test that proves it. In short: mutual TLS
with pinned certificates, deny-by-default per-peer permissions, size limits
checked before any payload is read, timeouts and a concurrency cap on the
receiver, path traversal and overwrite protection, and validation of every
beacon field. It also lists what LANCast does *not* defend against.

## Development

```bash
pip install -e ".[dev]"
pytest tests/ -v
ruff check .        # lint (config in pyproject.toml)
mypy                # typecheck the lancast package
```

CI runs ruff and mypy once, and the test suite on Python 3.10, 3.11 and 3.12.

## License

MIT
