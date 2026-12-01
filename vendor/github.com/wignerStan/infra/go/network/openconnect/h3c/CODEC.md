# H3C Frame Codec

The gateway at the authorized test site advertises KEEPALIVETIME30. An isolated,
public-key-pinned session sent thirteen `02 01 00 00` requests and received
thirteen `02 02 00 00` acknowledgements over65seconds. Only frame headers and
lengths were retained. The previous parser rejected every such acknowledgement
because it required both header bytes to equal `01 00`. It also tested
payload[0]==2 after that check, confusing a header type with an IP payload.

The frame length is an unsigned16-bit big-endian payload length, excluding the
four-byte header. Heartbeats have zero payload bytes. Data frames carry the
exact IPv4 total length; IPv4 header length must fit the packet. Encoder writes
must finish the entire frame, including when the writer returns short writes.

Native TLS regressions send the observed ACK fragmented across header reads,
coalesce ACK/data and an ignored DTLS control frame, require two periodic
heartbeats and a subsequent IP roundtrip on the SAME connection, and verify
that missing ACKs terminate and Close waits for the heartbeat writer. Unit
checks pin literal wire bytes, one-byte reads, truncated headers/payloads,
maximum/oversized lengths and IPv4 options bounds. The consumer runs the
same-session fixture against the previously deployed parser as a negative
control; reconnecting cannot satisfy this test.

Protocol cross-check: the independently reverse-engineered client documents the
same type/subtype/length grammar and request bytes in
https://github.com/ZY9898/iNode-VPN/blob/main/re/findings/tunnel.md.
No implementation source was copied from that client.
