# OpenConnect adapter patches

H3C protocol code and native TLS fixtures belong to the independently pinned
`github.com/wignerStan/infra/go/network/openconnect/h3c` package.
The infra module owns password login, browser TLS, NET_EXTEND, IPv4 framing,
and logout. The adapter maps upstream client lifecycle, cookies, packet buffers,
configuration, and errors to that public API. Other flavors remain upstream.

`source.json` pins the upstream module and its checksum. `apply_order.txt` is
the one package order and records each semantic patch and its SHA-256.
Each patch owns one exact target. `run.py` verifies the reconstructed digest
and refuses to replace unrecorded edits. The vendor generator projects the
adapter and its exact infra module dependency into ordinary Go vendor files.

Sing-box GitHub Actions performs generation and validation. Its OpenConnect infra
generation workflow formats the adapter, resolves modules, refreshes package hashes, and
regenerates vendor. Download its generated patch for review and commit.
H3C OpenConnect then verifies the tracked source and builds a binary from
`git archive`, with module access disabled. No runtime gateway settings or
private credentials belong in this package.

Native TLS fixtures here exercise the public OpenConnect client through the
infra adapter. They cover packet transport and expiry responses HTTP401/403
and H3C HTTP536 Invalid user ID, followed by a new password login and packet
exchange, stale-cookie fallback, and terminal
password rejection both initially and during renewal. Protocol fixtures run in infra.
The adapter maps NET_EXTEND cookie rejection to the supervisor's session-rejected
path. The supervisor discards the old authenticated state and logs in with the
configured credentials, using its existing reconnect backoff. Password login
rejection remains terminal so invalid credentials are not retried indefinitely.
Enable `with_openconnect,with_gvisor,with_utls` and select `flavor: h3c`.
