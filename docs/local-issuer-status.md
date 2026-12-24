# Optional local OAuth issuer: modes and state

This page describes how Workrelay 0.7.5 runs its optional self-hosted OAuth
issuer and what private state it needs. To create that state, see
[Local issuer setup](issuer-setup-safety.md).

The existing **external OAuth issuer** remains supported. Optional
`issuer_mode: "self-hosted"` starts only with an explicit `issuer_exposure`
(`"local-only"` or `"public-proxy"`), private provisioned state and an explicit
127.0.0.1/::1 listener. `public-proxy` is a separate opt-in with more
requirements; see the
[gateway reference](mcp-local.md#everyday-first-call-without-the-managed-server-opt-in).
The rest of this page is about `local-only`.

Local-only mode rejects public Host and caller-supplied forwarding
headers; internally it presents the configured issuer identity to the OAuth
provider for local protocol testing. This is **not** a reviewed public tunnel
mode. A reverse proxy can mask its own origin on a loopback hop, so these HTTP
checks alone cannot prove that no one has forwarded the port. Do not forward
this port or claim real browser, HTTPS or Dot/mobile verification.

The issuer uses the pinned `oidc-provider` 9.12.2. Its documented
adapter interface has private SQLite-backed IPC storage (`oidc_adapter.mjs`,
`oidc_store.py`), tested only with synthetic records.
`issuer_policy.mjs` configures one exact client and redirect,
S256 PKCE, canonical single MCP resource, 5-minute RS256 JWT access tokens,
sliding refresh rotation (14-day window, 90-day cap by default), revocation endpoint and disabled dev interactions/registration.
The local gateway synthetic-credential test runs login, consent, code exchange
and an MCP tool call through HTTP simulating a validating HTTPS terminator.
It does **not** exercise a real HTTPS terminator or real ChatGPT client. Use
Node.js 22.11.0 or later. These tests do **not** establish a reviewed production OAuth server.

State format: `issuer_setup.mjs` creates both files in a private 0700 state
directory. `human.json` holds the account ID and password verifier.
`issuer.json` (mode 0600, `version: 1`) holds one persistent private RS256
signing JWK with `kid` in `jwks.keys`, a one-element `cookieKeys`
array (one private random string of at least 32 characters), `accountId`, `origin`, one `clientId`, a one-element
HTTPS `redirectUris` array and, for ChatGPT's client,
`clientRegistration: "chatgpt-cimd"`. Set private MCP config `issuer_mode: "self-hosted"`,
`issuer_exposure: "local-only"`, `issuer_state_dir` to that directory, `public_origin` to the intended exact
HTTPS tunnel origin, `audience` to `${public_origin}/mcp`, and `principal` to
the `human.json` account ID, and copy `clientId`, `redirectUris` and
`clientRegistration`. `node src/workrelay/issuer_setup.mjs reference PRIVATE_DIR`
prints these values, except `issuer_exposure`. The server refuses missing or permissive files.
This is a configuration format description, **not** authorization to activate
any public route or to place signing material in the repository.

Before live activation: independently review the whole issuer and interaction
boundary; verify persistent keys and private data under restart, token/client
revocation expectations, absolute proxy/Host/TLS configuration, and the real
browser and Dot/MCP flow. This repository contains no real credentials.
