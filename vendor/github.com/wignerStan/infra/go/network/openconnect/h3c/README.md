# H3C OpenConnect

This package owns H3C password login, browser TLS, NET_EXTEND, IPv4 framing,
and one-shot logout. Applications supply gateway settings, a cancellable dialer,
TLS trust and pin checks, and packet delivery callbacks. Applications own routing,
services, credentials, retry policy, and user interaction.

Use `New`, `Authenticate`, `NewSession`, then `Session.Start`. Close the session
before closing authentication. An authenticated cookie jar bypasses password login.
Close idle connections after a failed login. Packet callbacks must honor cancellation;
`Session.Start` is single-use. `Session.Close` closes admission and waits for setup
and packet delivery to settle. Settings are fixed after `New`.

The source was extracted from sing-box commit
`435f2fa144fcb932f8656c18d25ff7d77baf0b38`, package `patches/sing-openconnect`.
That package extends SagerNet sing-openconnect commit
`31db24231febde30a249e95034d6a3ddf9520b78`. The GPL-3.0-or-later notice is
retained in `LICENSE`. The upstream OpenConnect clients remain upstream dependencies.
This focused Go module is the reusable library boundary requested by the extraction.

Native TLS fixtures cover password escaping, cookie propagation, packet roundtrip,
configuration validation, and trust rejection before application bytes.
GitHub Actions owns formatting, module resolution, builds, tests, and vet.

`ErrInvalidFrame` rejects a malformed inbound packet stream. Close that session
and let the application's reconnect policy establish a new stream; the error is
not `ErrProtocolNotSupported`. An invalid header reports only its four framing
bytes, never packet contents. Unsupported configuration and rejected passwords
retain their existing terminal classification.

Frames are `[type, subtype, uint16 payload length in network byte order, payload]`.
IP data uses type1/subtype0. Heartbeat requests are `02 01 00 00`; the live
gateway returns `02 02 00 00`. These are control headers, not IP payload bytes.
The session sends heartbeats at the gateway's KEEPALIVETIME interval (default
30s), accepts acknowledgements without reconnecting, and closes after five
unanswered probes. Data and control writes share one serialized encoder. Reads
retain exact boundaries across fragmented/coalesced TLS records. Unsupported
DTLS offers and unknown complete control messages are consumed without delivery
to the IP callback; forced logout stops authentication. Network reconfiguration
requires reopening the tunnel so the consumer republishes its IP configuration.

Wire evidence and counterfactual regression: `CODEC.md` and `frame_test.go`.
