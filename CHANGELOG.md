# Changelog

## Unreleased

## 0.5.1 - 2026-11-23

Docs only (plus the reported server version string); no behavior changes.

- README: new "Using from Grok Bot" workflow: starting, reading, waiting on and following sessions with `agent` on every call; how permission asks work with the harness 0.4+ profile (auto-approve, immediate hard denies with a resumable blocker, 15-minute auto-deny, no agent can approve); and the progress-callback setup (the agent creates a webhook routine, the user copies its URL and Authorization header into the chat as secrets, the agent registers them with `notify-register.mjs` or `workrelay_server_notify` under its agent name, workrelay POSTs permission asks, auto-denies, finished, failed and stalled events).
- README and `docs/mcp-local.md`: events are `schema_version` 2 (they said 1), `finished`/`failed`/`permission_asked` carry `task`, the 8 KiB cap, the `permission_auto_denied` event and the `session_notify.permission_park_log` setting it needs, `workrelay_server_wait` and `read` `since`, `resume-interrupted` after a restart. Fixed a broken `#progress-notifications` link.

## 0.5.0 - 2026-11-22

- New MCP tool `workrelay_server_wait {session_id, until?, timeout_seconds?}`: blocks until the session is finished, failed, raises a permission ask, has a child fail, or stalls, capped at 50 s (inside the gateway's 60 s bridge limit). Returns the event (same detection as session notify, now shared as `detectWaitEvent`) or `{status:"timeout", retry_after_seconds}`. Read-only; authorized through the same managed read path as `workrelay_server_read`.
- `workrelay_server_read` returns a `revision` and accepts `since`: when nothing observable changed it returns a one-line `{status:"unchanged", since, retry_after_seconds}`. Read already includes pending permission asks; descriptions, the skill and `docs/mcp-local.md` now say: after start, end the turn and let the webhook wake you; use wait only when you must stay in the turn.
- Session notify events are `schema_version` 2: `finished`, `failed` and `permission_asked` carry `task` (harness self-reported status, checks, and where the harness records them: review verdict, reviewed tree, HEAD before/after, blocker, next action, usage), bounded to 3 tasks. Events are capped at 8 KiB; task detail is slimmed, then dropped (`truncated: true`). Redaction is unchanged.
- Tool audit lines record the self-declared `agent` argument (null if absent). `create`, `message`, `steer` and `resume` without `agent` return a `warnings` entry (warn this release; a later release will reject). `steer` now accepts `agent`.
- Supervision: `resume_interrupted_roots` (CLI `resume-interrupted --owner --restart-id --root ...`) sends one resume message to each root session with interrupted direct children after a restart; idempotent per restart id via a private state file written before the send.
- `resume-interrupted` hardening: `--owner` is enforced per root (session metadata `agentComputerBridgeOwner`; others return `not_owned`), a send is recorded only after a successful POST (`send_failed` is retried on re-run), an exclusive `flock` on `<state>.lock` serializes concurrent runs, and `--all-interrupted` (exclusive with `--root`) selects the owner's root sessions from the private task ledger. New session notify event `permission_auto_denied` (`denials[]` with redacted `rule`/`reason`, `decision:"rejected"`) for notified asks the harness auto-denied (`ask_timeout_denied`/`ask_hard_denied` in the `session_notify.permission_park_log` JSONL) or that were natively rejected.

## 0.4.2 - 2026-11-20

- Fix: the first managed create (and so the first `workrelay_server_start`) for a project directory OpenCode had not touched since it started could fail with `UNEXPECTED_PREPOST`. On such a cold location OpenCode boots the location and answers the target agent lookup (`GET /api/agent/<agent>`) with 404 before its config and plugins have populated the agent registry. A native 404 on that lookup is now retried with bounded backoff (0.5, 1, 2, 4 s) before any POST, re-checking authority on each read. A 2xx with a foreign or malformed definition is still denied at once, and a persistent 404 still denies after the bound.
  - Total retry time is capped by a 20 s monotonic deadline (including the guarded reads), well inside the gateway's 60 s bridge limit.
  - The transport's independent re-resolution of the agent model just before the POST is forwarded also retries a native 404 briefly (0.25, 0.5, 1 s). That covers a location evicted between the lookup and the POST, which previously left the operation `uncertain`.

## 0.4.1 - 2026-11-20

- Fix: managed create failed with `UNEXPECTED_PREPOST` whenever the target agent definition was larger than 64 KiB (e.g. a harness profile with a large permission ruleset). The guarded transport exited before its stdout pipe drained, truncating the response at 65536 bytes. It now exits only after the write is flushed.
- Diagnostics: an `UNEXPECTED_PREPOST` denial now records secret-free evidence in the ledger `guard_diagnostic` column: the exception class (allowlisted, else `other`), a finite transport failure reason (`transport_output_not_json`, `transport_timeout`, ...) and the workrelay module/function/line sites. Never exception text, paths or IDs.
- `workrelay_server_start` records a session as created (and as the agent's latest) only after the create receipt is `created` and the session is natively readable.
  - A create denied before sending returns `error: "create_denied"` with `denial_code`, a per-code `guidance` hint and `create_operation_id`; nothing is recorded as reusable.
  - A retry makes a fresh create attempt (`<operation_id>-c<n>`, at most 20) instead of reusing the denied, never-created session. A store entry left by 0.4.0 pointing at such a session is repaired on the next call.
  - Uncertain, concurrently reserved or unconfirmed creates still reconcile the same create operation (never a duplicate session).
  - Stale denied receipts are walked past even if the attempt counter in `server-start.json` was lost; at most one fresh create is made per call.
  - Caller `operation_id` values ending in `-m` or `-c<n>` are rejected (they could collide with derived IDs).
  - `reuse: true` drops a latest session that no longer exists (native 404) and starts fresh (`rolled_over_from.reason: "gone"`). A session that is only unreadable right now still returns `reuse_session_unreadable`.
- Managed create: a derived session that already exists natively before POST (e.g. ledger row lost) is now marked `uncertain` and reconciled, not denied, so it can never be mistaken for an absent session.

## 0.4.0 - 2026-11-20

- `workrelay_server_message`/`steer`/`resume` now return `queued_behind`: `"ask"` when a live permission ask anywhere in the session tree is pending (only a human operator can answer it), `"busy"` when the session or a child is running, or `null`. Non-null values carry `queued_age_seconds` and `queued_age_source`. For `"ask"` there is also `queued_ask`, with the permission id, the session, the agent, whether it is in a child session, a short redacted summary (at most 120 characters), `parked`, and who can answer it. The state is observed just before the send, from the OpenCode session, active-run and permission APIs. When the harness park log `<harness_state_dir>/telemetry/permission-park.jsonl` exists, it is read (tail only, owner-only file) to mark the ask `parked` and to date it. Otherwise the ask age is a lower bound taken from the gateway's first sighting, which is now shared across the gateway's readers. If the state cannot be observed, the field is `queued_behind: null` with `queue_state: "unavailable"`.
- New tool `workrelay_server_start {project, agent, text, title?, reuse?, operation_id?, notify?}` creates a session and sends its first message in one idempotent call.
  - `project` accepts a `project_id`, a native project name or a root folder name. Duplicate historical IDs for one root resolve to the current handle. Ambiguous matches return candidates.
  - `operation_id` is optional. The automatic ID hashes client, agent, project, text, reuse and the UTC day, so retries return the same session and never create or send twice.
  - `reuse: true` continues the agent's latest session that was started through `workrelay_server_start` for that project. It rolls over to a fresh session when the latest session's context exceeds 150k tokens (from the newest assistant message's token use), or when it is gone or archived. The response then includes `rolled_over_from`.
  - Returns `session_id`, `status`, `created`, `reused`, `queued_behind` and `notify`.
  - Reuse and retry records are kept in the private `server-start.json` next to the managed capability file.
- All existing tools and arguments are unchanged.
- Shorter descriptions for the managed server tools, keeping the key rules: human-only approvals, operation_id reuse, notify onboarding, and that idle is not done. The server instructions point to `workrelay_server_start`. The capabilities journey has a new `start_in_one_call` stage.
- README: a 10-line any-platform agent quickstart at the top. The OpenAI Dots/ChatGPT text has moved to a section near the end.

## 0.3.0 - 2026-11-20

- Default-on listener onboarding: the server instructions and the `workrelay_server_create`/`message`/`resume`/`notify` descriptions tell every new agent, on first use, to run `workrelay_server_notify` `check` (scope `agent`) and, if no listener is shown, register its own (scope `agent`) and test it, with a link to the setup guide. Works on any platform.
- README: prominent "Progress notifications (listen for events)" section near the top (why, 3-step setup, schema link, platform recipes, multi-agent note, stdio tool-list caching note).
- MCP `serverInfo.version` now reports the package version (0.3.0); `package.json` carries the version.

- Per-agent progress listeners for agents that share one MCP connection: `workrelay_server_notify` scope `agent` (`agent: "<stable name>"`, `[A-Za-z0-9._-]{1,64}`) stores a listener keyed by (OAuth `client_id`, agent). `workrelay_server_create`/`message`/`resume` accept an optional `agent` (remembered per session) and attach that agent's listener, falling back to the client listener, then the gateway default (`source: "agent_default"`). check/test/clear support scope `agent`; `notify-register.mjs` gains `--agent`.
- Progress notifications work with any agent platform or receiver (`session_notify`):
  - **Event schema:** `schema_version: 1`, `source`, `server_id`, `project_id`, `directory`, a one-line `summary`, and a `read` hint (`workrelay_server_read`) on every event. The schema is documented.
  - **Signing:** optional Standard Webhooks HMAC signing (`hmac_secret`: `webhook-id`, `webhook-timestamp`, `webhook-signature`). `webhook-id` is stable across retries; the timestamp and signature are fresh on each attempt.
  - **Formats:** `format: "slack"` (`{text}`, escaped) and `format: "text"` (plain text, for ntfy and generic receivers), alongside the default `json`.
  - **Gateway default targets:** `session_notify.default_targets`, matched by session directory (path or glob) and/or OAuth `client_id`. URL, header and HMAC secrets come only from a private `0600` `secrets_file` or from environment variables, are resolved at send time and never enter the config or state file. A placeholder entry with an empty URL is inert.
  - **Automatic attach and opt-out:** a matching default is attached automatically on create/message/resume. A per-call `notify` overrides it. `notify: false` or `workrelay_server_notify` `clear` opts the session out. `set` without `url` re-attaches the default.
  - **Agent awareness:** `workrelay_server_notify` `status` reports the effective target, redacted (source, default name, `url_host`, `configured`, `signed`, `format`, delivery counts), and whether a default is available. The create/message/resume descriptions tell agents to rely on events instead of polling.
- Per-session progress notifications for the delegating agent (`session_notify`, opt-in):
  - **Registering:** pass an optional `notify` to `workrelay_server_create`/`message`/`resume`, or use the new `workrelay_server_notify` tool (set, clear, status). It takes a public HTTPS webhook URL, such as a Grok Bot routine webhook trigger, an optional secret header and an optional stall threshold.
  - **Events:** `permission_asked` (permission id, child session, action, redacted preview, directory; immediate, deduped), `finished`/`failed` (once per run), `child_failed`, `stalled` (default 10 min without progress) and `unobservable`. The last three are limited to one per session per 2 minutes and coalesced. There are no per-step events.
  - **Delivery:** the SSRF-pinned transport shared with Events (public DNS answers only, no redirects). The header is stored only in a private `0600` state file and is never returned or put in a payload. Delivery runs in a background poller with concurrent delivery and longer retries for asks and completion, so failures never affect tool calls or runs.
- Loopback-only live activity view (`/operator/activity` on `operator_approvals.local_listen`):
  - Shows active sessions per project with status and a short redacted tail of tool calls and text. Pending asks get Approve once, Approve always and Deny buttons.
  - Uses the same operator session and directory-bound reply path as the permissions page. The JSON feed needs the session cookie plus a custom header; decisions need Origin plus a session-bound CSRF token. The CSP is strict and nonce-based.
  - The feed renews the operator session while the view is open, up to 2 hours; the page has a Sign out button. Per-session rate limits are applied after the session check.
  - The loopback cookies now use `Path=/operator`.
- New operator-only reader actions `session_watch` and `activity_overview`. They are never reachable from MCP tools.
- Managed create allows Anthropic routes only when the complete `provider_guard_file_hashes.anthropic` pin set is configured, and the pinned guard files currently match before the session is created. Incomplete, malformed or mismatched pins deny the create. Later writes still run full attestation.
- Managed create now stamps the target agent's own configured native model (`GET /api/agent/<agent>` at the creation location) instead of always forcing the profile `model`. The profile model is a fallback only for agents without a model, or an explicit override via `managed_create_model: "profile"`. An unavailable agent definition denies the create; there is no silent fallback. The guarded transport independently re-resolves the model before the native POST. Resolved models pass the same exact-reference, provider and pin checks.
- Read surfaces pending native permission requests across the session tree (per-session lists; the location-scoped global list is not used): `blocked_on_permission`, sanitized `pending_permissions`, `children` with running/idle/blocked status, and an `aggregate_status` that never reports a finished tree while children run or are blocked. Discover adds a compact per-session `tree` summary.
- Read/discover distinguish live permission blocks from stale requests. A stale request is one left on a stopped session: not in `/api/session/active`, and with a terminal `outcome` or `time.idle`. Stale requests are listed under `stale_permissions` (items marked `stale: true`) and in per-child and discover `stale_permission_count`. They no longer set `blocked_on_permission` or make `aggregate_status`/child status `blocked_on_permission`, so an interrupted tree reports `interrupted`. Stale requests are not notified. The operator page labels them and offers only dismissal (deny). The reader refuses `once`/`always` replies to them (`stale_session_stopped`): in OpenCode 2.0.30 such a reply resumes nothing, and `always` would still save a project-wide rule.
- Optional `harness_state_dir`: read reports the opencode-usage-harness task intent and per-check status (self-reported) for the root session; otherwise the reason states the checks are not readable by workrelay.
- Human-only permission approval page at `/operator/permissions` (`operator_approvals`), behind the operator password, single-use CSRF, Origin checks and rate limits. No MCP tool can approve. Optional deduplicated, non-blocking notification hook (`notify_command` / `notify_webhook_url`) sends summary fields only.
- After an OpenCode restart, an attestation failing only `GUARD_PLUGIN_STATE` (per-directory plugins not loaded yet) triggers a plugin load for that directory and is retried after 1 s, 3 s and 6 s before the original denial is returned. Retries happen only before any session/prompt/reply POST is permitted; other denials are never retried. Managed operations record `plugin_warmup_retries`.
- Optional `operator_approvals.local_listen: {"port": N}` (off by default; self-hosted issuer only) opens a second listener bound only to `127.0.0.1:N` with the gateway's lifetime. It serves only `/operator/permissions`, never MCP, OAuth/OIDC, interaction, metadata or JWKS routes, so an operator can reach the page with `ssh -L N:127.0.0.1:N`. It applies the same password, lockout, rate limits, single-use CSRF and 5-minute session. It requires an exact loopback Host and matching `Origin`, and rejects forwarding headers. It uses host-only, path-scoped `HttpOnly; SameSite=Strict` cookies, which are not `__Host-`/`Secure` because the origin is plain-HTTP loopback. Notifications then link to the loopback URL.
- Gateway tool-call audit log (`audit_log`): one JSON line per tool call with ids, duration and a closed status/error category only. Defaults to `<issuer_state_dir>/tool-audit.jsonl`, `0600`, with bounded rotation. Write failures never affect calls.

## 0.2.0 — 2026-11-19

### Native questions and observed delivery

- Recover only proven pre-send question reservations after a dead owner, retaining the same decision and all admission checks.

- Add explicitly authorized, exact-form question replies/dismissals with durable operation identity and no blind replay after uncertain delivery. Native permission approvals remain in the native UI.
- Expose pending questions and read-only native operation reconciliation separately from historical receipt inspection.
- Distinguish current execution and wait state from historical idle outcomes and unverified task completion.

- OAuth renewal/reconnect: documented the reviewed candidate's 300-second access-token and fixed 14-day refresh-family contract, binding checks before token consumption/replay, concurrent duplicate `invalid_grant` handling and atomic family revocation. Fresh consent using the same authorized client/browser can create a new `workrelay:tasks openid` grant after revocation; old grant tokens remain denied. Rotation is strict: lost-response/stale-token replay yields `invalid_grant` and family revocation; transparent retry/grace is not implemented. The intended recovery is explicit reconnect, not client remove/re-add.
- Evidence boundary: isolated tests used a 60-second fixture and did not alter live lifetimes, credentials, scopes or monitoring. Focused groups of 15 and 14 passed. The final unchanged-source elapsed gate passed in 223.686 seconds, covering two expiry/refresh/MCP-read cycles, restart persistence, binding preservation, concurrent refresh/replay revocation, lost-response behavior, same-client fresh-consent recovery and explicit revoke/teardown. An earlier elapsed attempt was terminated before completion and is superseded by this pass. The source candidate based on `20936c6` remains unreleased; `0.1.0` remains immutable. Production deployment and real ChatGPT UI behavior remain unverified.

- Clarify guarded inference routing: new managed sessions use the configured creation-model default; existing sessions are evaluated against their current native catalog resolution and actual pinned OpenAI OAuth integration, with credentials, quota, guard and identity rechecked. This documentation reflects reviewed source behavior but does not claim the current deployed installation or ChatGPT journey accepted the route clarification. Unsupported/ambiguous routes remain fail-closed; no universal model ID, API-key path or fallback is promised.
- Managed client pin: optional `managed_client_id` selects the OAuth client allowed to use the managed tools. It defaults to ChatGPT's CIMD client, so existing bindings are unchanged. In self-hosted mode it must exactly equal the registered `clientId`, and the capability binding `client_id` must match that pin.

## 0.1.0 — reviewed checkpoint

This is an initial reviewed checkpoint, not a claim that the full remote acceptance journey is complete. The checkpoint is based on reviewed source at `41f492326a08021cb521f9f815f8dfa6d46e4dd0`; these notes do not change runtime behavior or represent a new installation.

### Verified within the checkpoint

- A user-reported authenticated remote MCP session discovered and read sessions, inspected capabilities, created work, sent a message and follow-up, steered and resumed, returned to inspect state, and received a completion notification. The reported delivery response was HTTP 200 with one delivered and zero queued; unsubscribe also succeeded. This is bounded user-reported remote evidence, not independent proof of model/agent visibility or every control path.
- Separate controlled local native checks verified needs-input delivery and active-interrupt behavior. They are not proof of those behaviors through ChatGPT.
- Controlled HTTPS receiver checks verified signed delivery, retry/deduplication and cleanup for the exercised native transitions. They do not establish ChatGPT callback setup or the complete installed-client journey.

### Still pending or unverified

- ChatGPT-originated needs-input delivery and active cancellation remain unverified. The prepared native permission fixture was not triggered; the effective-policy application allowlist gap remains an implementation item and is not included in this checkpoint.
- Remote model/agent visibility and the complete current-installed-candidate ChatGPT journey, including its callback provisioning path, remain unverified. Do not infer them from session discovery, completion notification, local probes, or HTTP delivery status.
- Historical authorization denial and token HTTP 400 reports have unknown causes. No retroactive diagnosis or fix is claimed.

Workrelay preserves the configured included-ChatGPT OAuth route, native OpenCode permissions, session ownership, and secret protections. No API-key or paid inference fallback is introduced. See [README](README.md) and [the remote MCP setup and acceptance guide](docs/mcp-local.md) for operating boundaries and the combined acceptance workflow.
