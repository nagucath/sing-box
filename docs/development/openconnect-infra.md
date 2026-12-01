# H3C OpenConnect ownership and validation

The H3C protocol belongs to
`github.com/wignerStan/infra/go/network/openconnect/h3c`.
Sing-box consumes infra's root Go module `github.com/wignerStan/infra/go` at
`v0.0.0-20261130234026-f31710120448`, from infra commit
`f31710120448957e0a250504a24d014fb95d91fd`. The provider is based on accepted
`develop` commit `be3f7bae9efc488e8e6801e882b70a6038d1d359`; it does not add a
nested OpenConnect module or merge the obsolete extraction branch.
The module and its checksums are normal Go dependency authority.
No new submodule or Git source relationship is required.

Infra owns password login, browser TLS, NET_EXTEND, IPv4 framing, configuration
parsing, packet-session lifecycle, and logout. Callers supply their dialer and TLS
trust policy. Sing-box retains routing, user interaction, credentials, services,
and an upstream adapter for cookies, packet buffers, lifecycle, and errors.
Other OpenConnect flavors remain in the pinned upstream client.
Expired cookies rejected with HTTP401,403 or H3C536 trigger the existing
supervisor's password reauthentication path. A rejected password remains
terminal. Native TLS fixtures require a new cookie and packet exchange after
expiry; live verification uses the gateway's actual536 response.

Malformed inbound frames and IPv4 packets return the provider's `ErrInvalidFrame`.
The damaged stream is closed and the existing supervisor reconnects; a subsequent
cookie rejection renews the session with the configured password. These packet
errors must not map to terminal `ErrProtocolNotSupported`. Unsupported settings
and rejected passwords retain their terminal behavior. Invalid-header diagnostics
contain only the four framing bytes. Native TLS recovery tests also run against
the deployed old parser to prove it stops permanently at the same boundary.

`patches/sing-openconnect/apply_order.txt` owns the complete adapter patch order.
Each semantic patch modifies one exact target. The package runner checks hashes,
the reconstructed source digest, and the vendor projection. The adapter rejects
configured client certificates before clearing upstream's internal certificate
selection callback. CA and pin checks remain in the cloned TLS configuration.
The native upstream fixture tests login, packet exchange, and logout through the
infra adapter. A separate fixture rejects explicitly configured certificate callbacks.

Use sing-box's GitHub Actions for generation, formatting, builds, and tests.
**OpenConnect infra generation** checks the exact provider and accepted base,
including whole-module builds/tests and repository guards, then regenerates the
consumer from the pinned module. Infra Actions remain disabled. A private module
read credential is needed only by this generation workflow.
The workflow exports a generated patch with SHA-256 and compressed base64 chunks
in its retained log. Verify its digest before applying it. Its diff includes
tracked deletions as well as added files. This avoids the current artifact quota.

Commit the generated module sums, adapter patches, source digest, vendor files,
and vendor lock together. **H3C OpenConnect** then tests the tracked vendor tree
and builds a source archive without private module access. The existing network
workflow also tests and builds Linux and macOS with `with_openconnect` enabled.
Deployment uses chezmoi's existing `scripts/network-services/deploy.py` with the
verified CI artifact and exact source/hash pins. It does not build on the host.

The current Git contract uses `[<scope>/]<type>/<slug>` and exact two-parent
integration merges. This task uses `openconnect/build/latest-infra`; the provider
uses `network/openconnect/build/latest-infra`. Repository-wide settings use an
empty scope. No owner-DAG bootstrap or new service is part of this update.
