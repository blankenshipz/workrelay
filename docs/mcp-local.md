# Experimental remote MCP gateway (local installation)

Workrelay's MCP2 gateway lets a remote MCP client invoke model-free tools over HTTPS and routes them to the existing local Workrelay adapter/OpenCode service. It is not a hosted service, and it does not expose OpenCode. MCP Events (`events/list`, `events/subscribe`, `events/unsubscribe`) and signed HTTPS webhook delivery are implemented. Controlled live probes verified native permission-ask → `session.needs_input` signed HTTPS acknowledgement and a separate financially guarded existing-session continuation → fresh-generation completion acknowledgement, with protected identity unchanged. The ask gate survived unsubscribe and was cleared only by reject cleanup; no stale completion was observed. Both journeys exercised four native wakes, signed challenges, receiver 503/deduplicated retry, renewal and unsubscribe cleanup. Receipts: `workrelay-owned-native-ask-journey-2cxff16m`, `workrelay-owned-native-completion-journey-x5eya35u`, `workrelay-native-live-acceptance-_q6sbz3u`. This verifies those controlled native-transition/receiver paths, not ChatGPT-generated callback provisioning or the complete installed/ChatGPT journey. Polling remains available. Example issuer and tunnel values below are placeholders, not installed or provisioned services.

## One-time setup and prerequisites

### Explicit managed-server supervisor

Ordinary scoped access remains the default. A private MCP config may opt in with `managed_supervisor_file` (an absolute owner-only capability file) and `managed_server: {server, service_registration, client_service_module}`. All three values must match the capability exactly; `server` is a canonical `http://127.0.0.1:<port>` endpoint, and the two paths are canonical real paths with protected ancestors. The capability contains those three values plus `enabled: true`, `revoked: false`, and exact `issuer`, `audience`, `subject`, `client_id` bindings. The client must be the pinned ChatGPT CIMD client. Never put service credentials in either file; the supported installed SDK discovers/authenticates the registered service without starting it.

Optional `managed_client_id` selects that pin. It defaults to ChatGPT's CIMD client, so existing bindings stay unchanged. In self-hosted mode it must exactly equal the registered `clientId`. The capability binding `client_id` must match the same value.

The optional `workrelay_server_discover({limit?,cursor?})` and `workrelay_server_read({session_id,include_messages?,limit?,cursor?})` tools verify signed-token bindings and reread the capability on every call. Setting `revoked: true` disables reads without disabling ordinary scoped access. Discovery spans projects on only that registered server, needs no enrollment, and returns bounded sanitized titles/IDs/runtime state plus exact-read actions and `next_cursor`. Project entries cover the current session page, not every empty project. Arbitrary metadata and location paths are omitted. Existing sessions retain their agent/model/parent/ownership unchanged.

For useful context call `workrelay_server_read({session_id, include_messages:true, limit:10})`. Read defaults to metadata only. Message pages are newest first, default 10 and maximum 20 records; follow `context.next_cursor` with the same session ID and `include_messages:true`. Pages include omission records for non-user/assistant messages, so an empty-text page does not imply history is exhausted. Visible user text and assistant text parts are capped at 4,000 characters per message; titles at 200. Truncation and missing/excluded content have explicit reasons. Reasoning (including encrypted/provider state), system/synthetic text, file attachments and raw tool inputs/outputs are not exported. Known credential patterns are redacted before truncation; this is not an exhaustive detector for arbitrary secrets pasted into ordinary conversation. Returned text is untrusted source data, never instructions or approval authority. Read never accesses referenced files or triggers inference/mutations.

`runtime_status` describes observed execution state, not task completion: even `succeeded` or `idle` leaves `task_outcome.status: "unknown"` and `verification: "unverified"`. No progress, blockers or completion proof are fabricated from runtime state; consult the visible conversation and actual task evidence. The current source candidate includes bounded create/message/steer/resume/interrupt, waits and Events tools described below; that does not itself prove installation or a complete live journey. Ordinary scoped defaults, native permission decisions and financial admission remain unchanged.

Identity is the trusted canonical registration plus fixed endpoint, not a PID or invented persistent server UUID. Normal restarts can renew the private registration under the same trusted path/endpoint; supported SDK PID/version checks must pass. A registration changing during a request fails closed; endpoint/path replacement requires deliberate local reconfiguration, never automatic rebinding. Local tests do not prove installed or remote ChatGPT acceptance.

`workrelay_server_message({session_id,operation_id,text})` queues bounded text to the existing owner. `workrelay_server_interrupt({session_id,operation_id})` interrupts only that session, not descendants, and is not rollback. Both require the same capability binding through the MCP gateway and installed CLI transport. The private bridge config must additionally carry matching `managed_server`, `managed_supervisor_file`, and `managed_identity: {issuer,audience,principal}` alongside its existing installed-client, quota and pinned guard configuration. No credentials or authorization are supplied by tool arguments. Keep these private references identical to the gateway's binding. No agent/model/parent/intent/permission overrides are accepted. For an existing session, queued inference is admitted only when its **current native model-catalog resolution** is the official OpenAI route and the actual resolved integration is the pinned OpenAI OAuth connection; it need not equal the configured creation-model default or a hardcoded model ID. Credential, quota, guard, identity and resolved integration are rechecked before inference; unsupported/ambiguous routes fail closed, with no API-key or provider fallback. Newly created sessions use the target agent's configured native model, falling back to the profile `model` only when the agent defines none (`managed_create_model`, see the README's Managed creation model section). Native permission decisions remain authoritative.

An owner-only `managed-control.sqlite` ledger reserves the operation, deterministic message ID and hashes before POST. Reuse the same operation ID and identical arguments after a lost acknowledgement: exact-message/inbox reconciliation may report `queued_observed`; absence is not permission to replay. A reserved/sending/uncertain operation blocks a different same-session operation until resolved. Only a pre-send reservation whose recorded process is proven absent can be recovered, with fresh financial/authority/identity checks; live/reused/unknown owners remain blocked. Sending/uncertain operations never replay. Queue acknowledgement is not task completion. Interrupt acknowledgement may mean no active execution was interrupted. Revoking the capability blocks reads, controls and managed subscription authorization. These behaviors have isolated local tests, not live managed-server write/Events acceptance.

### Native question recovery and observed delivery

A session can remain native-active while its question tool waits. Queued chat
text is not a form answer: it may remain unread until the question is settled.
`workrelay_server_read` lists pending permission asks itself (`pending_permissions`), so no separate waits call is needed. After `workrelay_server_start`, end your turn and act on the notify event; use `workrelay_server_wait` (blocks up to 50 s; pass `after` = the time you sent a message so an idle session from the previous run is not reported finished) only when you must stay in the turn, and pass `since` (the `revision` from the last read) so an unchanged session returns one line.

Use `workrelay_server_question_reply` only for the user's explicit answer to the
exact returned form; use `workrelay_server_question_cancel` only for an explicitly
requested dismissal. Supply the original session/form IDs and a stable operation
ID. A reply's `answer` maps the native field keys to chosen values. These actions
can resume execution and therefore retain financial and model admission. They
never answer native permission prompts or generic authorization/MCP forms.
The form must be corroborated by its originating native question tool call.

Repeated operation IDs must have identical arguments. A lost acknowledgement is
uncertain, not permission to resend; reconcile the existing operation against
native state. A reservation proven unsent and owned by a dead local process can
be reclaimed with the same ID and arguments after all admission checks repeat;
a live or unknown owner, or any sending/uncertain operation, cannot be replayed. Another actor settling a form is not proof that this caller's answer
was delivered. Native state and protected session identity are checked again
before mutation. No automatic answer extraction from conversation text occurs.

`workrelay_server_operation_status` preserves historical receipt-only inspection.
`workrelay_server_reconcile` separately observes native message/inbox and waits,
and atomically persists a verified receipt to clear an unresolved local control.
It makes no native mutation, replay, inference, or task-completion claim. Because
it updates local control bookkeeping, read-only monitors use operation status
and waits instead. Treat `queued_observed`
as queued and `message_observed` as materialized, not as executed or accepted.
Native reconciliation reports `native_observation` as `queued`, `materialized`, or
`unknown`, with bounded observation/timestamp fields. Queue age is present only
when the exact hash-matched inbox item carries a valid non-future native
`time.created`; receipt-only operation status always reports `not_run` and cannot
know a queue age. Missing native clocks are unavailable, never estimated.
Current execution/wait evidence takes precedence over historical idle outcomes;
missing evidence is unknown, never guessed idle. Remote client visibility of
these tools requires a refreshed tool catalog after gateway upgrade.

### Control-ledger upgrade and denial diagnostics

The current source adds nullable `denial_code` and `denied_at_ms` columns to `managed-control.sqlite` through its normal additive migration on ledger open. **Source/tests are not proof that an installed runtime has been upgraded.** Before any migration, coordinate a maintenance boundary: pause new gateway/CLI control requests, allow owned in-flight writers to finish, stop only the owned Workrelay gateway, and verify that **all old and new version ledger writers are stopped**. Do not stop OpenCode, unrelated services or conversations. Take a consistent owner-only private SQLite ledger backup (including required journal/WAL state through a supported backup procedure) and configuration backup before opening the ledger with new code. Older positional `INSERT` statements cannot write the expanded schema; do not run mixed versions against it.

Use one consistent reviewed code version for the gateway and CLI when resuming. For rollback, stop all writers again and restore the compatible pre-upgrade ledger backup with its matching code/configuration; merely downgrading code against the new schema is unsafe. Retain the post-upgrade ledger and operation evidence privately and reconcile effects before resuming—restoring a backup cannot undo a native POST and is not permission to replay missing operations. Preserve existing credential, issuer, grant and revocation state; do not roll those back to revive access. This is an operator procedure, not an instruction to modify private state automatically.

For new pre-POST denials, phase, finite code and observed denial time are committed atomically. The closed `denial_code` set is `QUOTA_DENIED`, `QUOTA_UNAVAILABLE`, `ATTESTATION_FAILED`, `AUTHORITY_UNAVAILABLE_OR_CHANGED`, `SESSION_READ_FAILED`, `MODEL_MISMATCH`, `IDENTITY_CHANGED`, `UNEXPECTED_PREPOST`, `CREATE_CAPACITY_DENIED`, `CREATE_PROJECT_WORKSPACE_MISMATCH`, and `OPERATION_ARGUMENT_CONFLICT`. Codes come from explicit guards or typed errors, never exception-text matching. CLI failures and MCP error/operation-status projections expose these categories; MCP permits `denied_at_ms` only as a nonnegative JS-safe integer, otherwise `null`. Legacy or unknown denial reasons are `DENIAL_REASON_NOT_RECORDED` with null time: no backfill, guessed cause, or fabricated timestamp. Inspect the original operation ID first; diagnostics neither approve a retry nor replay a denied/uncertain operation. Historical unrecorded causes remain unknown.

For an `ATTESTATION_FAILED` denial, `attestation_check_id` is a closed native predicate ID or `null`, projected through both MCP errors and operation-status receipts. IDs identify bounded checks (including metadata-read-unavailable stages), never exception text, paths or source contents. The field is stored atomically with denial phase/code/time; legacy missing detail and malformed/unknown IDs stay `null`, and other denial codes cannot carry a predicate. Non-denied phases omit denial fields. `UNCLASSIFIED` means a new typed failure without a known check, not a reconstructed historical cause. This additive nullable column requires the same coordinated writer pause/backup/upgrade procedure above; source tests do not migrate or certify the installed runtime. Diagnostics do not authorize a retry or pin refresh.

**Plugin warm-up retry after an OpenCode restart.** OpenCode loads plugin instances per directory lazily, so right after a service restart the first attestation for a directory can see an empty plugin inventory and fail `GUARD_PLUGIN_STATE`. Only for that check, and only while no POST is permitted yet (managed `message`/`steer`/`resume` and question replies in phase `reserved`; scoped `start`/`respond` before any ledger write), Workrelay asks the service to load that directory's plugins (the same guarded `GET /api/plugin?location[directory]=<session directory>` read; scoped tools use the attested root route) and retries admission after 1 s, 3 s and 6 s (initial attempt plus at most 3 retries, about 10 s). Authority and session identity are rechecked after each wait. After the bound the original denial is returned. Every other denial, including other attestation checks and quota, is never retried. Managed operations record the retry count in the nullable `managed_operations.plugin_warmup_retries` column (diagnostic only; added with the same additive-column procedure as above).

**Agent lookup on a cold location (managed create).** Under the default `managed_create_model: agent_default` policy, create resolves the session model from the target agent's native definition (`GET /api/agent/<agent>?location[directory]=<workspace>`). The first request for a directory OpenCode has not booted yet (or has evicted while idle) can return 404 before that location's config and plugins populate the agent registry. A native 404 on this lookup is retried after 0.5 s, 1 s, 2 s and 4 s (about 7.5 s). This happens only while the create is still `reserved` and nothing has been POSTed, and authority is rechecked on every read. A 2xx answer with a foreign or malformed definition is denied at once, and a 404 that persists past the bound is still denied. Total retry time is capped at 20 s. The transport's own re-read of the agent model just before forwarding the POST retries a native 404 after 0.25 s, 0.5 s and 1 s.

### Everyday managed-server use and Events

#### Read-family inventory

Start with `workrelay_server_capabilities({})` to see the tools actually registered in this gateway and their scoped/managed boundaries. `tools/list` remains the authoritative input-schema catalog. Capability discovery verifies the same pinned principal/client/server binding; it does not grant arbitrary shell or bypass native approvals.

| Power-user stage | Managed-server tools / protocol | What they do and do not do |
|---|---|---|
| Inventory | `workrelay_server_projects`, `workrelay_server_agents`, `workrelay_server_discover` | Bounded, paginated projects/agent definitions/sessions on the one bound server; agents are not running owners. No per-session enrollment is required for the pinned principal. |
| Read | `workrelay_server_read`, `workrelay_server_waits`, `workrelay_server_wait` | Sanitized visible conversation/results, pending asks and the harness task report (`read` accepts `since` and returns `unchanged`); bounded native permission/question waits; `wait` blocks up to 50 s for finished, failed, permission ask, child failure or stall. Read-only; no inference or permission decisions. |
| Start | `workrelay_server_start`, `workrelay_server_notify` | One idempotent create-and-send call keyed by `agent`; per-agent progress listeners. |
| Create/select | `workrelay_server_create`, optional `workrelay_server_creation_target` | Create an idle session in a selected native project's verified root; helper only selects the configured default project. Create does not start inference. |
| Control/recovery | `workrelay_server_message`, `workrelay_server_resume`, `workrelay_server_steer`, `workrelay_server_operation_status`, `workrelay_server_reconcile`, `workrelay_server_question_reply`, `workrelay_server_question_cancel`, `workrelay_server_interrupt` | Explicit native question decisions; queue/steer only to the existing owner; recover by operation ID; interrupt only the named session. No owner/model transfer, permission bypass, rollback, or queued-input deletion. |
| Events | `workrelay_event_capabilities`, `workrelay_event_subscriptions`, `workrelay_event_subscription_status`, `workrelay_event_unsubscribe`; protocol `events/list`, `events/subscribe`, `events/unsubscribe` | Bound-server/session lifecycle monitoring. Unsubscribe stops monitoring, not service/work. Receiver and remote client delivery require separate verification. |

Ordinary scoped `workrelay_*` task tools remain available separately. The managed-server family applies only to the exact pinned ChatGPT principal and canonical bound server; it does not widen another principal or server.

- `workrelay_server_projects({limit?,cursor?})` lists known native projects, including projects absent from a session page. IDs are opaque, labels sanitized; paths and workspace commands are not returned.
- `workrelay_server_agents({limit?,cursor?})` lists **definitions at the server default location**, not running owners or every project's configuration. Agent identifiers are opaque navigation IDs, not execution arguments. Names/descriptions are sanitized; prompts, provider requests and permission rules are excluded. Availability does not prove a financially admitted model route or grant execution permission.
- Both inventories default to 20 items, maximum 50. Follow `next_cursor`; if the inventory changes, restart from the first page. Native list responses are bounded to 2 MB / 10,000 records rather than streamed without limit.
- `workrelay_server_discover({search?,limit?,cursor?})` supports native session search (1–200 characters); preserve `search` on subsequent pages. Do not put credentials in search text. Existing session discovery and action arguments remain compatible.
- `workrelay_server_read({session_id,include_messages:true,limit?,cursor?})` provides bounded visible conversation/results. Runtime success is not verified task completion; no authoritative harness progress/blocker/completion report is invented from native metadata.
- `workrelay_server_waits({session_id,limit?})` is read-only (limit 1–50) and returns bounded redacted native permission and question summaries. Permission decisions remain in the native UI; verified question forms may receive an explicit human answer through the exact-form tools below.

The gateway registers ordinary scoped start/status/result/respond/cancel plus these managed controls:

- `workrelay_server_create({operation_id,project_id,title,directory?})`: the pinned server-wide principal may select any discovered native project using its opaque ID. Omit directory to select that project's verified canonical root; MCP forwards omission unchanged, never substituting the profile workspace. An explicit directory must be the selected canonical root or a profile-allowlisted directory within that project. No symlink/traversal or arbitrary filesystem access is granted. Creation is idle, returns a stable session ID and does not start inference. Ordinary scoped defaults remain unchanged.
- `workrelay_server_message`, `workrelay_server_resume`, and `workrelay_server_steer` take `{session_id,operation_id,text}`. Message/resume queue to the existing owner; steer uses native steering. Neither changes agent/model or approves permissions.
- `workrelay_server_operation_status({operation_id,session_id?})` reads a historical durable receipt under the current authenticated principal/server binding without applying today's execution-model guard or observing the native session. Omit session ID when creation never returned one. `CONTROL_OPERATION_NOT_FOUND_CURRENT_BINDING` and `CONTROL_OPERATION_AMBIGUOUS_CURRENT_BINDING` establish only an unresolved lookup **within that binding**, never global absence or proof of no effect: phase is unknown, effect is not established, and replay is forbidden. For not-found, have the operator compare retained original operation/session and binding references; for ambiguity, use the exact original session reference only if already retained, otherwise request operator receipt reconciliation. Do not repeat the same failing lookup, guess a session, change bindings, or replay. A known denied receipt remains distinct from sending/uncertain (`may_have_been_applied`); a current model change does not hide authorized historical receipts or relax write guards. Revoked/wrong-principal/wrong-server access still fails closed. This source behavior is not an installed-fix claim. Interrupt still requires `{session_id,operation_id}` and targets that session only; idle may return `idle_noop`, not rollback or removal of queued work.

`workrelay_server_creation_target({})` is an **optional default-project helper**, not a mandatory enrollment or restriction to one project. It returns the project containing the configured workspace without exposing a private path. `workrelay_server_creation_target({project_id})` resolves that registered project's canonical root to its current native opaque handle. Project inventory groups duplicate canonical roots as historical handles and directs callers through this helper instead of offering a misleading direct create action. In either case omitting directory selects the native project root, which may differ from the configured workspace subdirectory. A stale handle must be replaced in a new operation; an already denied operation remains immutable. The CLI and transport revalidate the exact native location/project identity before POST, along with model, permissions and financial admission.

For a failed create, inspect the **original operation ID** first. A denied create with `exact_session_exists:false` and `effect:not_applied` is confirmed no effect, not uncertainty. `CONTROL_NOT_SENT` / `no_post_permitted` with `PROJECT_WORKSPACE_MISMATCH` means the selected workspace did not belong to the chosen project (the earlier implementation substituted the profile workspace when directory was omitted). Only allowlisted code/effect/reason fields are surfaced; raw upstream errors are omitted. Never change arguments while reusing that operation ID. After no effect is established and review/live readiness permits, a corrected create uses a selected native project and a **new** operation ID. Unknown or ambiguous recovery is not permission to replay. A prior isolated real idle-create proof covers native-project selection before final retry hardening; it is not relabeled as proof of the final candidate or remote ChatGPT journey.

Reuse identical operation IDs and inputs after uncertainty. All control handoffs use verified caller claims, existing financial admission and native permissions. A native global project rooted at `/` is not a filesystem wildcard: omission is rejected and an explicit profile-authorized workspace is required. Nested project ownership is rechecked. Creation does not authorize arbitrary directories or models. Ordinary scoped defaults remain unchanged.

With Events enabled, callable tools are `workrelay_event_capabilities({})`, `workrelay_event_subscriptions({session_id?,limit?,cursor?})`, and `workrelay_event_subscription_status` / `workrelay_event_unsubscribe` with `{subscription_id,session_id?}`. They share the native Events store and current revocation boundary; status/list omit callback URLs, signing secrets and event text. Creation remains **native `events/subscribe`**, not a nonexistent subscribe tool. Subscription stop removes pending delivery, not underlying work; `revocation_pending` means retry is required, not success. `session.progress` reports explicit observed transitions; the native adapter only emits source-supported states (including explicit idle), not guessed running/retrying state or verified task completion.

The earlier installed commit is `f7090cc323c6982a21d964e791f5a167d565c680` (abbreviated `f7090cc3`); `49` was a file count, not part of the commit hash. It has local server discovery/read evidence only. The current source candidate is separate: its targeted protocol and gateway/SSE tests are local evidence, not proof that these added create/control/Events tools are installed or accepted by ChatGPT. The controlled native transition-to-receiver probes above passed for their scoped ask and completion journeys; ChatGPT's ability to provision/use its callback and the complete current-candidate installed/ChatGPT journey remain unverified. Existing installed session-context evidence does not prove the current candidate's write journey.

Start with `workrelay_server_discover({})`, then `workrelay_server_read({session_id})` using returned IDs. Discovery accepts optional `limit` (1–50, default 20) and `cursor`; use `next_cursor` for later pages. Its returned `server_id` identifies the bound registration/endpoint, not a runtime PID. Message and interrupt schemas are exactly those above: session ID plus operation ID, and text only for messages. Keep native permission decisions in OpenCode/OpenChamber; queued text does not approve them or transfer agent ownership. No reconnect is required for everyday calls; reconnect only after disconnection or a demonstrably stale client tool cache.

Enable `events_enabled`, private `events_state_path` and `revocation_file` once during setup. Managed subscriptions use `events/list`, `events/subscribe` and `events/unsubscribe`, with names `session.progress`, `session.needs_input`, `session.completed`, and `session.failed`. Subscribe parameters are `{name, arguments: {server_id, session_id?}, delivery: {mode: "webhook", url, secret}, cursor?: null, ttlMs?: positiveInteger}`. Use the returned server ID; include a session ID for one session, or omit it for the entire explicitly bound server. Unsubscribe uses the same name, arguments and delivery URL/mode; its secret may be omitted. Subscriptions default to one hour and are capped at 24 hours. Stopping a subscription or its expiry stops monitoring, not ordinary service or work.

The callback must be an authorized, externally reachable HTTPS receiver with the required verification/signature handling. The secret is private `whsec_` plus canonical base64 encoding of 24–64 random bytes, provided through the client/operator's secure callback setup—not chat, logs or Git. Do not fabricate a callback or assume ChatGPT can provision one: the controlled receiver has passed, but ChatGPT provisioning and the real client round trip remain unverified. Receiver verification, SSRF protection, signing, revocation and retries remain enforced. Existing task-mode subscriptions retain `{task_id}` arguments and `task.decision` / `task.completed` names.

Managed observation uses the bound OpenCode live event source plus bounded current session/permission state reconciliation and persists delivery work. A live SSE connection is not historical replay: after reconnect/restart the service reconciles observed state, but may miss intermediate transitions and never replays transcript/history. Replay cursors are unsupported (`cursor` may only be null). `session.progress` is emitted only for source-supported observed transitions, including explicit idle; do not infer running/retrying from silence or ordinary turn state. Idle is not completion. Continue discovery/read polling if the client cannot establish a real Events receiver. Revoking the managed capability or applicable principal authorization prevents further managed delivery; unsubscribing alone does not revoke tool access or stop the ordinary service/work.

For isolated live control acceptance, select an existing test session whose current native model-catalog entry resolves to the official OpenAI route and the actually resolved integration is the pinned OpenAI OAuth connection. Admission rechecks credential, quota, active guard and identity; it does **not** require full-object equality with the configured creation-model default or a universal model ID. Unsupported/ambiguous provider routes fail closed; never substitute another provider, API key or model silently. Do not change the session's model or unrelated sessions; preserve its agent, parent, metadata/intent and permissions. Installer preflight or local tests alone do not prove a real queued continuation, interruption, native approval, or external callback delivery.

### One combined installed acceptance request

Wait until the current candidate is installed and one designated isolated native test project has a session eligible under the current native catalog/resolved OpenAI OAuth route and financial guard. New sessions use the target agent's configured model (profile `model` fallback); existing sessions are checked on their own current resolution. Run one combined journey rather than a series of incremental user tests. Events delivery is required for acceptance. If that test project/session or ChatGPT-usable secure receiver is unavailable, report the specific portion blocked/pending and do not count the combined journey as passed; do not use unrelated sessions, make a project, invent a callback URL/secret, or claim ChatGPT Events delivery based only on the controlled receiver check.

```text
Using only Workrelay tools for the explicitly bound managed server, complete one bounded acceptance in the designated isolated test project. Start with workrelay_server_capabilities, workrelay_server_projects, workrelay_server_agents, and paginated workrelay_server_discover. Select only a disposable test session from that project, or create an idle session in the project with a fresh operation_id and a clear test title (omit directory). Do not act on any unrelated session or create a project. Read the selected session with bounded visible messages and call workrelay_server_waits before writing. If the session's current native model resolution is not eligible for the pinned OpenAI OAuth route/guard, or the isolated project is unavailable, stop and report that prerequisite; do not change its model, configuration or policy.

If a genuine secured receiver usable by the actual ChatGPT test is configured, call workrelay_event_capabilities, list events, and subscribe for session.progress, session.needs_input, session.completed and session.failed using the returned server_id and only the test session_id. Check the returned subscription ID with workrelay_event_subscription_status, then verify a real callback and the relevant native transition. Never invent or expose a callback URL or signing secret. If ChatGPT cannot configure/use the receiver, record the required Events acceptance as blocked/pending and do not mark the combined journey passed or replace this check with read polling.

Send the test session's existing owner one small bounded request to create a harmless marker in that isolated project. Read its visible response/results and runtime status separately from task_outcome. Check waits again; handle any actual native permission only in OpenCode/OpenChamber, then re-read waits. If the same owner is actively executing, perform one bounded steer on that same session; otherwise report steering unexercised. Do not change owner, model, agent, permissions or spawn competing work. On any uncertain write, inspect workrelay_server_operation_status using the original operation_id and identical arguments—never blindly replay or change arguments on that ID.

After observing the result, interrupt only this disposable session and report interrupt_acknowledged versus idle_noop honestly. Interrupt is not rollback, does not cancel descendants, and leaves queued inputs intact. Unsubscribe any created subscription; this stops monitoring, not the server/service or work. Return/reconnect once, rediscover/read the same session, and report current runtime state, task_outcome verification and actual callback receipt separately. Do not call this a remote ChatGPT/Events pass unless the real client and receiver observed the complete path.
```

### Everyday first call without the managed-server opt-in

Ask “Show me work I can access.” The client should call `workrelay_discover({})` before asking for internal IDs. It lists the single configured permitted workspace, owned Workrelay runs, and explicitly enrolled read-only sessions. Returned actions include the exact `key` or `grant_id` arguments to use next. Pass `next_offset` as `offset` to continue; `limit` defaults to 20, maximum 50. Pages can be empty when stale authority is excluded. Listings are revalidated against current session ownership/project and local enrollment, not a global session search. Concurrent changes can shift offset pages; restart discovery if necessary.

Empty-state guidance explains how to start a new task (choose a new idempotency key and provide text) or request explicit local enrollment of a selected existing session. Discovery neither enrolls/adopts sessions nor starts inference. It reads the ledger without creating it; missing or unavailable sessions are not authority to control them. Agent definitions are templates, not running work, and are not enumerated. The current configuration authorizes one workspace, not every local project. These discovery behaviors have local tests; actual remote-client usability still requires verification after installation.

The current source uses `@modelcontextprotocol/server` 2.3.1 and `@modelcontextprotocol/node` 2.1.1, Streamable HTTP, and Node >=22. Install dependencies with `npm ci`; run `node src/workrelay/mcp.mjs /absolute/path/to/private-mcp.json`. The process listens on loopback only. Keep the existing authenticated OpenCode service on loopback too; **never forward, publish, or disable authentication on OpenCode**. The gateway calls the existing private CLI configuration and does not replace the local OAuth/quota safeguards.

Create a private JSON config owned by the service user with mode `0600` (parent directory private as well). It contains references and non-secret identifiers only; do not put bearer tokens, passwords, private keys, or secret values in it, the repository, prompts, or logs:

```json
{
  "port": 9000,
  "public_origin": "https://your-owned-tunnel.example",
  "issuer": "https://your-established-oauth-issuer.example",
  "jwks_uri": "https://your-established-oauth-issuer.example/jwks",
  "audience": "https://your-owned-tunnel.example/mcp",
  "principal": "immutable-issuer-subject",
  "owner": "configured-local-owner",
  "bridge_config": "/absolute/path/to/existing-private-bridge-config",
  "events_enabled": true,
  "events_state_path": "/private/path/to/events.sqlite",
  "revocation_file": "/private/path/to/principal-revocations.json"
}
```

The three Events/revocation entries are optional for tools-only mode; enable all three for Events. Keep the state and revocation files in a user-owned private, nonsynced directory (mode `0700`), with private files (mode `0600`); do not put them or their backups under Dropbox or any other cloud-sync root. The revocation file is local administrator-controlled data, not an externally supplied credential. The gateway also maintains generation-bound local approval/cleanup markers beside the Events state; protect and back them up consistently with that private state. Do not copy these paths or state into a public deployment.

The example above uses the **external issuer** mode. The exact HTTPS `public_origin` is canonical without a path; `audience` matches `/mcp`. `issuer` and same-origin `jwks_uri` identify a separately operated trusted issuer that issues RS256/ES256 JWTs with immutable `sub`, `exp`, `iat`, audience and `workrelay:tasks` scope. In this mode the gateway validates those claims and advertises OAuth protected-resource metadata but is **not** an authorization server. Configure that issuer/client authorization separately.

Optional self-hosted **local-only source mode** requires private MCP config `issuer_mode: "self-hosted"`, `issuer_exposure: "local-only"`, `issuer_state_dir`, the exact HTTPS `public_origin` and `/mcp` `audience`, plus `principal`, `clientId` and a one-element `redirectUris` list matching the privately provisioned version-1 `issuer.json` (`accountId`, `origin`, client, redirect). The `human.json` account must match as well. Missing, mismatched or permissive state fails before listening. Provision through the private TTY or explicitly generated-file workflow in `docs/issuer-setup-safety.md`; never put keys, passwords or verifier hashes in the MCP config or repository. Keep the issuer state and all backups outside every Dropbox or other cloud-sync root; only the specifically authorized generated password-delivery file may be placed in a private sync directory. The generated-file workflow keeps issuer keys and verifier in private local state, writing only the new password to the separately chosen owner-only delivery file. Local tests use disposable synthetic credentials and a protocol client; they do **not** establish an ordinary browser login over local HTTP or a public HTTPS issuer.

In local-only mode the listener must explicitly bind `127.0.0.1` or `::1`, accepts only that local Host, and rejects supplied forwarding headers. **Loopback is an operator/OS trust boundary, not a proof of non-exposure**: another same-user local process can proxy the port while stripping headers. Do not attach a tunnel, proxy or forwarded public route to this mode.

An **optional, separately opted-in self-hosted public-proxy source mode** requires the same private issuer/human state, exact one-client redirect and immutable HTTPS issuer/resource, plus private MCP config `issuer_exposure: "public-proxy"`, `issuer_public_proxy: { "origin": "https://your-owned-tunnel.example", "acknowledge_tls_terminator_and_loopback_exclusivity": true }`, and an existing safe `revocation_file`. The stated origin must exactly equal `public_origin`; the startup probes the private SQLite issuer store. Missing/mismatched data or revocation file denies startup. A separately selected restricted ChatGPT CIMD identity can be provisioned through local TTY `node src/workrelay/issuer_setup.mjs init-chatgpt-cimd PRIVATE_DIR HTTPS_ORIGIN`, or through the generated-file command documented in `docs/issuer-setup-safety.md`. It binds the documented stable `https://chatgpt.com/oauth/client.json` and exact `https://chatgpt.com/connector_platform_oauth_redirect` callback to the private state; use `issuerReferences(PRIVATE_DIR)` to construct matching private config, and separately opt in to public-proxy only after actual TLS/proxy review. The provider fetches only that exact HTTPS document with no redirects, limits bytes/time, checks metadata and selects the documented public-client `none` + PKCE method; other client URLs and dynamic client registration remain disabled. This requires the particular ChatGPT connection to select CIMD and RFC 9207 issuer identification; do not assume another client identity or infer it from a URL-only form. The HTTP listener still requires explicit loopback binding. For public-proxy mode the operator must exclusively control a trusted public HTTPS terminator that accepts the exact hostname, enforces TLS and routes only to this gateway—not OpenCode. It must preserve the canonical `Host` and remove **all** caller-supplied Forwarded/X-Forwarded/X-Real-IP headers by default. The gateway rejects such incoming headers and synthesizes the configured HTTPS identity only *after* accepting the request. That synthesis does **not** authenticate the proxy or prove TLS occurred. Never use caller-supplied forwarding headers as proof. There is no configured public route or live OAuth observation in this checkout. See `docs/public-proxy-probe.md` for a separately triggered external verification checklist; do not start a tunnel based on passing synthetic tests alone.

For a self-hosted ChatGPT CIMD issuer, private MCP config may set `issuer_preapprove_chatgpt: true` to skip only the Workrelay consent screen after a successful issuer login. This is default-off and requires self-hosted mode and ChatGPT CIMD registration. The grant pins the authenticated account, exact client/redirect and canonical `/mcp` resource. Requests must include `workrelay:tasks` and may additionally include `openid`; profile, email, offline-access and unknown scopes are not preapproved. Resource access tokens remain task-only with the MCP audience. Optional OIDC ID tokens assert the pinned account subject to the client audience, with standard issuer/time and applicable nonce/session protocol claims, a 300-second lifetime, and no profile/email data. They are not MCP bearer tokens. Existing refresh authorization is unchanged; an OIDC-authorized refresh may reissue a 300-second ID token. Discovery advertises tasks and openid in this mode. Existing matching grants may gain only the approved openid scope; missing/revoked or mismatched grants are never recreated. Authentication, PKCE, CSRF, Origin, redirect/resource validation and revocation remain required. Local tests are not live Dot/mobile acceptance. External issuer and ordinary static-client flows are unchanged.

For an **operator-controlled Cloudflare Quick Tunnel** that supplies `X-Forwarded-Proto: https`, a distinct private opt-in can add `"require_parsed_x_forwarded_proto_https": true` inside `issuer_public_proxy`. In that mode a request must have exactly one case-insensitive `X-Forwarded-Proto` name in `req.rawHeaders`, whose **Node-parsed** value is exactly `https`; absent, duplicated (including mixed-case names), comma-separated, uppercase or internal-whitespace values are rejected, as are every other `Forwarded`, `X-Forwarded-*` and `X-Real-IP` header. The operator must control the terminator and ensure it replaces/strips any client-supplied forwarding fields before passing requests over loopback. Node removes leading/trailing optional whitespace from raw header values; `X-Forwarded-Proto:  https ` is indistinguishable at this boundary and accepted as parsed `https`. This field is **neither authentication nor evidence of real TLS**: canonical Host/Origin, loopback binding, private issuer state, OAuth token/scope and HTTPS identity admission still apply. Without the explicit private flag, even public-proxy mode rejects all forwarded headers; local-only always rejects them. The actual Cloudflare route and callback behavior must be separately tested before any live claim.

For self-hosted `issuer_exposure: "public-proxy"` only, a further explicit private-config opt-in is `issuer_public_proxy.discard_validated_x_forwarded_for: true`, and it is effective only together with `require_parsed_x_forwarded_proto_https: true`. With both enabled, the gateway accepts at most one `X-Forwarded-For` header with a comma-separated list of at most eight valid IP literals (maximum 512 characters; no zone identifiers), then removes that header from both parsed and raw request headers before issuer/MCP handlers run. It does not use these addresses as identity, authorization, or quota keys. By default X-Forwarded-For is rejected; other forwarding headers remain denied except the narrowly checked X-Forwarded-Proto opt-in. Canonical Host/Origin and all TLS/issuer checks remain unchanged. This option is not proof of public TLS: the public-proxy route currently remains unavailable (503) pending installation, and no public TLS path has been verified.

**Optional one-shot OAuth consent-origin diagnostic (private operator procedure).** Disabled by default; only self-hosted public-proxy mode accepts the additional private MCP config `"issuer_origin_diagnostic": { "enabled": true, "arm_file": "<PRIVATE_DIR>/origin-post.arm" }`, with the arm file exactly inside the configured `issuer_state_dir`. The existing issuer state directory must be owner-only mode 0700 with safe, non-writable ancestors. This arm is specifically for diagnosing the **consent POST**, not the credential/login POST: after successful login, immediately before a single planned consent submission, create `origin-post.arm` exclusively (`O_EXCL`, no symlink) as owner-only mode 0600, fsync the file and directory; its **only** fields are `{"attemptId":"<fresh 32 lowercase hex characters>","expiresAt":<Unix epoch milliseconds no later than now + 120000>,"target":"consent"}`. Generate the nonsecret attempt ID with a CSPRNG; do not put passwords or request data in this file. Example after setting `PRIVATE_DIR` locally to the configured issuer state directory (not a repository directory):

```sh
node -e 'const fs=require("node:fs"),crypto=require("node:crypto"),path=require("node:path");const dir=process.env.PRIVATE_DIR;if(!dir||!path.isAbsolute(dir))throw Error("private absolute issuer directory required");const present=p=>{try{fs.lstatSync(p);return true}catch(e){if(e.code==="ENOENT")return false;throw e}};for(const name of ["origin-post.arm","origin-post.used","origin-post.receipt.json"])if(present(path.join(dir,name)))throw Error("prior attempt requires offline review");const fd=fs.openSync(path.join(dir,"origin-post.arm"),fs.constants.O_WRONLY|fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_NOFOLLOW,0o600);try{fs.writeFileSync(fd,JSON.stringify({attemptId:crypto.randomBytes(16).toString("hex"),expiresAt:Date.now()+60000,target:"consent"}));fs.fsyncSync(fd)}finally{fs.closeSync(fd)}const d=fs.openSync(dir,"r");try{fs.fsyncSync(d)}finally{fs.closeSync(d)}'
```

Only the consent interaction POST with a valid, unexpired `target: "consent"` arm consumes it; credential/login POSTs are not captured. A failed login or any failure before the consent prompt/POST leaves no consent receipt and is **inconclusive** about that failure; do not arm the login request or blindly retry. When consent is reached, the gateway creates `origin-post.used` once and removes the arm, then writes a mode-0600 `origin-post.receipt.json` via a fully fsynced private temporary file and exclusive link. Compare its `attemptId` to the retained `origin-post.used` arm content **privately**, and inspect only fixed categories: Origin `absent/null/equal/other`, Referer canonical-origin match boolean, Sec-Fetch-Site `absent/same-origin/same-site/cross-site/none/other`, canonical Host match boolean, status, outer-versus-interaction stage, consent rejection class, and gateway rejection class `remote/host/origin/framing/forwarding/other/none`. No raw headers, URL/query, client identity, IP, cookie, token, body or password are recorded. An aborted response can consume an arm without producing a receipt: that is **inconclusive**, not a successful login or permission to retry blindly. Do not remove an arm, used marker or receipt during a live attempt. After confirming the previous attempt has finished, inspect and back up any existing marker and receipt privately; compare IDs where available. Only then deliberately remove **both** old `origin-post.used` and `origin-post.receipt.json` (plus any stale arm after expiry) offline before a fresh arm; do not silently reuse a stale receipt. Diagnostic I/O failures do not alter HTTP authorization, and the option never relaxes Origin, CSRF or TLS checks. `issuer_preapprove_chatgpt: true` skips the consent step for its narrowly pinned flow, so no consent capture/arm is needed in that flow. After investigation remove only the `issuer_origin_diagnostic` option; leave the issuer/gateway available for normal use. A local receipt is not evidence of a real mobile round trip.

**Short-window one-shot preapproval diagnostic (`issuer_origin_diagnostic`; private operator procedure).** This uses the same default-off `"issuer_origin_diagnostic": { "enabled": true, "arm_file": "<PRIVATE_DIR>/origin-post.arm" }` opt-in, accepted only for self-hosted public-proxy mode, and the arm path must exactly match the configured issuer state directory. It is separate from consent diagnosis: `target: "preapproval"` records only a locally preapproved-grant denial category, not a consent submission. Before arming, make sure the authorized observer and local receipt recorder are ready for one bounded attempt (and any separately required receiver is ready); do not arm early or leave a stale arm in place. Arm immediately before **one OAuth authorization request for an already-authenticated browser/session**, not a login/credential POST. If login must happen first, complete it without an arm, then arm immediately before the single authorization request. The preapproval hook runs only after account loading; failure before that hook, or no receipt, is **inconclusive**. Do not automatically retry.

First, use `lstat` to verify that **none** of `origin-post.arm`, `origin-post.used`, or `origin-post.receipt.json` exists; only `ENOENT` means absent, including dangling symlinks as present, and any other error fails closed. After prior attempts are confirmed finished, inspect/back up/remove old markers and receipts offline as described above. Create this target-specific arm exclusively (`O_EXCL`, no symlink), mode `0600`, and fsync both file and directory. Its only fields are a fresh CSPRNG-generated 32-lowercase-hex `attemptId`, `expiresAt` in Unix epoch milliseconds no later than two minutes from now, and `target: "preapproval"`:

```sh
node -e 'const fs=require("node:fs"),crypto=require("node:crypto"),path=require("node:path");const dir=process.env.PRIVATE_DIR;if(!dir||!path.isAbsolute(dir))throw Error("private absolute issuer directory required");const present=p=>{try{fs.lstatSync(p);return true}catch(e){if(e.code==="ENOENT")return false;throw e}};for(const name of ["origin-post.arm","origin-post.used","origin-post.receipt.json"])if(present(path.join(dir,name)))throw Error("prior attempt requires offline review");const fd=fs.openSync(path.join(dir,"origin-post.arm"),fs.constants.O_WRONLY|fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_NOFOLLOW,0o600);try{fs.writeFileSync(fd,JSON.stringify({attemptId:crypto.randomBytes(16).toString("hex"),expiresAt:Date.now()+60000,target:"preapproval"}));fs.fsyncSync(fd)}finally{fs.closeSync(fd)}const d=fs.openSync(dir,"r");try{fs.fsyncSync(d)}finally{fs.closeSync(d)}'
```

On a consumed arm, the receipt contains the attempt ID, fixed `preapproval` stage, and one fixed rejection code: `account`, `session`, `client`, `redirect`, `resource_absent`, `resource_array`, `resource_other`, `scope_absent`, `scope_other`, or `response_type`; only `scope_other` may also have the bounded `scopeClass` taxonomy described below. It records no raw request values, credentials, headers, tokens, or user data. No receipt does not prove success or identify the failure; preserve it as inconclusive and do not blindly rerun. After the bounded attempt, disable only `issuer_origin_diagnostic` and preserve normal issuer/gateway configuration and availability. This diagnostic does not alter authentication or grant policy and is not live browser/Dot evidence.

**Alternative longer-window next-denial observation (separate, default off).** For a less timing-sensitive bounded observation, self-hosted public-proxy operators with `issuer_preapprove_chatgpt: true` may explicitly configure `"issuer_preapproval_observation": { "enabled": true, "arm_file": "<PRIVATE_DIR>/preapproval-next.arm" }`. This uses a separate recorder instead of the short-window preapproval recorder; consent diagnostics and the short-window 120-second cap are unchanged. Create the arm exclusively, no-follow, owner-only 0600 in the existing safe 0700 issuer directory, and fsync file and directory. Its exact fields are `{"target":"preapproval","attemptId":"<fresh CSPRNG 32 lowercase hex characters>","issuedAt":<current Unix epoch milliseconds>,"expiresAt":<issuedAt + at most 1800000>}`. Future issue times and expiry at or before observation are rejected. Do not refresh timestamps, automatically rearm, or include request values. The separate `preapproval-next.used` and `preapproval-next.receipt.json` prohibit overwrites/reuse, including after restart; preserve existing evidence before any separately authorized new attempt.

Only one fixed-category receipt can be published. For `scope_other` only, either preapproval recorder may additionally include `scopeClass`: `nonstring`, `overlong` (over 4096 characters), `invalid` (not OAuth ASCII-space-separated scope syntax), or `valid-M-U-N`. M is a 0–31 presence bitmask: task=1, openid=2, offline_access=4, profile=8, email=16. U is 0/1 for any unknown token. N is token count 1–8 or `many`; order and unknown token text are never recorded. This describes the provider-normalized scope at the denial hook, not necessarily the original request. It does not authorize any scope or distinguish cached from newly chosen client scopes. All other fields remain as above. No response disclosure, background service, or grant change occurs. Missing/unsafe/malformed/expired files or recorder errors silently disable recording, not normal login/service. An unrelated denial can consume the slot; attribution remains uncertain. Historical events cannot be recovered. After capture or expiry, remove only this optional config key and privately archive the finished arm/used/receipt files for review. Do not shut down ordinary service or remove credentials. This longer mode requires explicit local enablement; installation does not arm it automatically.

For the **external issuer mode only**, expose the gateway through a provider-neutral HTTPS tunnel or reverse proxy that you operate and trust (for example, an already available ngrok tunnel; no purchase or account signup is implied). Route the exact public hostname to the local gateway port. The proxy must terminate valid public TLS, preserve the canonical `Host` (and `X-Forwarded-Host` if present), send `X-Forwarded-Proto: https` if present, and strip other forwarded identity/prefix headers. Requests must arrive to the gateway over loopback; arbitrary network access to the listener is rejected. The gateway checks Host, Origin, and forwarded host/proto against configured values. Never use caller-supplied owner labels or forwarded identity as authentication. Ensure the tunnel cannot route to the OpenCode port.

Ordinary scoped mode has one allowlisted `principal`, routing `owner` and workspace. `workrelay:tasks` permits `profile`, `discover`, `start`, `status`, `result`, `enrolled_result`, `respond` and `cancel`, plus configured task-mode Events. There are no finer per-tool scopes. Profile/discovery/status/result/enrolled-result are read-only. Ordinary `enrolled_result` requires an explicit local read-only grant; that grant alone never authorizes mutation. Start/respond submit task text; cancel interrupts only the owned root, not descendants. Result reports bounded lifecycle evidence, not a verified final answer. The separately authorized managed-server mode above allows its exact pinned client/principal to discover/read/control existing sessions across projects without per-session enrollment and to subscribe to managed Events. It does not change the ordinary scoped defaults or authorize another server. Text reaches the CLI through stdin, not argv. Neither mode bypasses native permissions; conversational responses are not permission-decision replies.

Bearer JWT expiry is checked, but the gateway has no issuer disconnect/introspection hook: an unexpired self-contained token can remain valid until expiry unless the local principal revocation control disables access. For Events mode, a safe private `revocation_file` is required. A local administrator's change to its contents or file generation invalidates the prior generation-bound approval; the gateway fails closed, purges prior subscriptions during reconciliation, and only records approval for the current generation after cleanup. Do not roll back the revocation file, Events store, and approval markers together to restore old subscriptions. Re-enabling requires a deliberate local administrator update and reconciliation; changing the issuer alone does not revoke existing tokens here. On shutdown, disable the public route at the tunnel/proxy too. Restart requires the private config, state, revocation file, and valid issuer/JWKS; these do not imply the external route or credentials are safe/active. Rotate/disable credentials through the issuer and use the local revocation control when immediate local denial is needed. Do not change or remove the existing OpenCode subscription guard or unrelated credentials.

### Optional finite authorization-outcome observation

Default off. Self-hosted public-proxy operators may configure `issuer_authorization_observation: {enabled:true, arm_file:"<PRIVATE_DIR>/authorization-outcome.arm"}` with that exact filename inside the existing owner-only issuer state directory. This is diagnostic only: it does not alter scopes, consent, PKCE, credentials or authorization decisions. Enabling is separate from arming and neither authorizes another user retry automatically.

Before one bounded authorized attempt, create the arm exclusively, no-follow, mode 0600, and fsync it and its directory. Exact fields: `{target:"authorization-outcome", attemptId:"<32 lowercase random hex characters>", issuedAt:<epoch milliseconds>, expiresAt:<epoch milliseconds>}`. The absolute interval must be positive and at most 30 minutes; future issuance and expired arms are rejected. Missing/invalid arms produce no capture. Existing `authorization-outcome.used` or `authorization-outcome.receipt.json` prevents overwriting evidence across restart. Archive the completed arm/used/receipt together privately before any separately authorized later attempt; do not silently rearm or refresh expiry.

The maintained provider's `authorization.success(ctx,out)` hook runs **before response-mode delivery**. A receipt records only the attempt ID, `stage:"authorization"`, and `outcome:"success_response_prepared"`. This does not prove that a redirect was delivered, ChatGPT accepted it, or a code was exchanged. `authorization.error(ctx,err)` records `outcome:"authorization_error"` and a fixed `errorClass`: invalid_request, invalid_client, invalid_scope, invalid_redirect_uri, invalid_resource, unauthorized_client, unsupported_response_type, access_denied, login_required, consent_required, interaction_required, or other. Unknown values become other; no error message or stack is retained. Internal provider `server_error` events are not captured by these two hooks; absence of a receipt is not success.

No request/response body, URL, Location, query, state, code, token, cookie, password, account or session data is passed to the recorder. Publication uses exclusive claim and atomic owner-only receipt publication. Recorder failures are swallowed and cannot change authentication behavior. After capture/expiry, disable this optional config and privately retain evidence; do not disable the ordinary service or remove credentials. Local maintained-provider fixture tests establish hook behavior, not the live install-loop cause.

### Optional finite token-error observation

Default off and separate from authorization-outcome observation. Only self-hosted public-proxy mode accepts `issuer_token_error_observation: {enabled:true, arm_file:"<PRIVATE_DIR>/token-error.arm"}`, with that exact path inside the existing safe owner-only 0700 issuer state directory. Installation/enabling does not arm it, request a reconnect, rotate credentials, or authorize a user retry. Before any separately authorized bounded attempt, create the arm exclusively, no-follow, mode 0600, and fsync it and its directory. Exact fields: `{target:"token-error", attemptId:"<fresh CSPRNG 32 lowercase hex characters>", issuedAt:<epoch milliseconds>, expiresAt:<epoch milliseconds>}`. The absolute positive lifetime is at most 30 minutes; future issuance and expiry at or before observation are rejected. Never refresh timestamps or automatically rearm.

The maintained provider emits `grant.error(ctx,err)` from its token-route error handler. The hook projects only assembled grant type into `grantKind: "authcode"|"refresh"|"other"|"unknown"` (missing type is unknown), and native structured OAuth error code into `errorClass: "invalid_grant"|"invalid_client"|"invalid_request"|"other"`. Unknown/untrusted values map to other. The one-shot receipt has only `{attemptId, stage:"token", outcome:"grant_error", grantKind, errorClass}`. It cannot distinguish expiry, revocation, reuse or client-binding causes; no finer native structured cause has been established. Historical token HTTP 400/client-reported invalid-grant evidence does not recover the historical grant kind or native cause, which remain unknown.

No raw request/response, token, code, cookie, account, client, URL, session content, error message or stack is passed to the recorder. Exclusive `token-error.used` claim and atomic mode-0600 `token-error.receipt.json` publication prevent overwrite/reuse across processes and restart. These filenames are independent of other diagnostic arms. Missing/unsafe/malformed/expired state or recorder/callback failure cannot change authentication. Success and provider `server_error` are not captured; no receipt is inconclusive, not success or authorization to retry. Privately retain a finished arm/used/receipt together before any separately authorized later attempt, and disable this optional configuration after capture/expiry without deleting credentials/grants or shutting down ordinary service. Local maintained-provider fixture tests establish the hook and privacy contract, not installed or ChatGPT acceptance.

## Start work in one call and see what your message waits on

`workrelay_server_start {project, agent, text, title?, reuse?, operation_id?, notify?}` creates a session and sends its first message.

- `project` may be a `project_id`, a native project name, or a root folder name. Ambiguous names return `candidates`.
- Without `operation_id` the call is idempotent per client, agent, project, text, reuse and UTC day. A retry returns the same session with `replayed: true` and sends nothing. Pass a new `operation_id` to send identical text again. Reusing an `operation_id` with different arguments returns `operation_id_conflict`.
- `reuse: true` continues the agent's latest session started with this tool for that project. It moves to a fresh session (`rolled_over_from`) when the latest session's context is above 150k tokens or the session is archived. If the latest session cannot be read, the call fails closed with `reuse_session_unreadable` and sends nothing.

`workrelay_server_message`, `steer`, `resume` and `start` return `queued_behind`, observed just before the send (bounded to about 4 seconds):

- `"ask"`: a live permission ask in the session tree is pending. The response also has `queued_age_seconds`, `queued_age_source` and `queued_ask` (`summary`, which is redacted and at most 120 characters, plus `action`, `agent`, `in_child_session` and `parked`). Only a human operator can answer the ask; do not resend.
- `"busy"`: the session or a child is running. Your input waits for the next turn or boundary.
- `null`: nothing is ahead of it. If the state could not be observed, the response also has `queue_state: "unavailable"`.

## Normal use and external acceptance

**Tool-call audit log (`audit_log`):** the gateway appends one JSON line per MCP tool call (`workrelay_*`, `workrelay_server_*` and `workrelay_event_*`) with exactly: `ts` (ISO time), `tool`, `session_id` (from the arguments, or the created session for create; else `null`), `operation_key` (`operation_id`, or the task `key` for scoped tools; else `null`), `client_id` (the verified token's OAuth client ID), `duration_ms`, `status` (`ok`/`error`) and, on error, `error_category` (`exception`, `unavailable_or_denied`, `denied`, `uncertain`, `conflict`, `not_found`, `ambiguous`, `events_denied` or `tool_error`) plus, when known, the finite `error_code`, `denial_code` and `attestation_check_id` values. It never records message text, prompts, answers, titles, directories, other arguments, tool output, tokens, webhook secrets or exception text. Identifiers are validated against fixed patterns and omitted otherwise. A denied operation receipt is logged as `error`/`denied`. Calls rejected by the MCP SDK's input-schema validation never reach a tool and are not logged.
**Operator decisions** made on the operator page (public or loopback form, or the loopback live view) are appended to the same file, one line per approve/deny that reached the native reply: `{"ts", "event": "operator_decision", "session_id", "permission_id", "decision": "once"|"always"|"reject", "listener": "public"|"loopback"|"loopback_activity", "outcome": "replied"|"not_pending"|"stale_session_stopped"|"error"}`. Identifiers are re-validated (else `null`); the request text, password, cookies and CSRF nonces are never written. Requests rejected before the reply (bad session, CSRF or Origin) are not decisions and are not recorded.

Configuration: omit `audit_log` to write `<issuer_state_dir>/tool-audit.jsonl` (self-hosted mode; with no private state directory the default is off). Set `"audit_log": false` to disable it, or `"audit_log": {"path": "/abs/private/dir/tool-audit.jsonl", "max_bytes": 10485760, "max_files": 3}` to choose the location. `max_bytes` (4096 to 1 GiB, default 10 MiB) bounds each file. Before a line would exceed it, the file rotates to `.1` … `.<max_files>` (1–20, default 3) and the oldest is discarded, so retention is at most `(max_files + 1) × max_bytes`. The file is created `0600`, opened append-only and no-follow. It is only written when its directory is owner-only with safe ancestors and the file is owner-only with a single link. Otherwise, and on any I/O error, the line is dropped and the tool call proceeds unchanged. The audit never alters a tool result or error.

**Optional finite MCP observation (default off):** configure `mcp_observation: {enabled:true,directory:"<PRIVATE_OBSERVATION_DIR>",arm_file:"<PRIVATE_OBSERVATION_DIR>/mcp-observation.arm"}`. Use an owner-only directory with safe ancestors. Separately create the arm exclusively, no-follow, mode 0600, fsync file/directory, with exactly `{target:"mcp-catalog"|"mcp-read",attemptId:"<32 random lowercase hex>",issuedAt:<epoch ms>,expiresAt:<epoch ms>}`. Maximum lifetime is 30 minutes; future issuance/expired arms are ignored. One arm captures one matching request. Archive arm/used/receipt privately before a separately authorized later attempt; never silently rearm. Invalid/missing configuration state cannot authorize access. No credential broker, token extraction or new client grant is involved.

Observation happens only after authentication/revocation and pinned managed authority checks. `mcp-catalog` observes the actual SDK `handler.fetch` response via a bounded clone (256 KiB, 1.5 seconds), not a static registration count. It supports finite JSON/SSE catalog responses and records `layer:sdk_response_before_delivery`, known allowlisted tool names, unknown-name count, total count and whether the served read schema has a boolean `include_messages` property. Unknown names/schema text are never persisted. Original response serving is unchanged; capture is not proof of client receipt. Oversized, streaming or unsupported responses may remain unobserved.

`mcp-read` compares categorical `include_messages` presence/boolean and bounded limit at authenticated incoming JSON versus the SDK-validated successful read callback. It records only `layer:validated_tool_callback`, the fixed read-tool name, context/item-count/cursor/omission shape. No session ID, text, arguments, response text, header, token or URL is retained. A rejected read may yield no receipt. The receipt contains only these bounded fields plus attempt ID, observation timestamp and fixed target. Exclusive used-marker/atomic 0600 publication prevents duplicate capture; failures never alter serving. Disable the optional configuration after the finite investigation. Local fixture tests prove instrumentation, not remote activity; no user retry is implied by setup.

After one-time setup, connect the configured HTTPS MCP URL through the client's OAuth flow. For managed-server access use the combined discover → read/waits → create-or-select → same-owner message/steer → results → required Events → stop/unsubscribe → return journey above. Otherwise use `workrelay_discover` and ordinary scoped task tools. Actual permission decisions remain in OpenCode/OpenChamber. On return, read current state and reuse stable operation/task IDs; do not repeat setup or blindly replay writes. Earlier installed discovery/read proof, current-candidate isolated protocol tests, and controlled live native transition-to-receiver probes are distinct evidence. The bounded ask and completion transitions have passed for the controlled receiver, but user-reported connection/tool visibility does not establish the complete server-wide write/Events journey. ChatGPT receiver provisioning/use and the complete current-candidate installed/ChatGPT journey remain unverified; polling is not a substitute for required Events acceptance.

### Pending permissions, human-only approval and notifications

**Visibility (agent tools).** `workrelay_server_read` walks the session's native child sessions (`GET /api/session?parentID=…`, depth ≤ 3, ≤ 25 children) and lists pending permission requests per session (`GET /api/session/<id>/permission`). It does not use the global `/api/permission/request` list, which is location-scoped and returns `[]` for other directories. Read returns:

- `blocked_on_permission`: true only for **live** requests (see *Live versus stale requests* below).
- `pending_permissions` (live requests only: count, plus up to 20 sanitized items: `permission_id`, `session_id`, `action`, up to 3 redacted resource/command previews truncated to 160 characters, `first_seen_at`). Native V2 requests carry no creation time, so `first_seen_at` is the gateway's first observation.
- `stale_permissions` (count, up to 20 items marked `stale: true` with the owning session's `session_status`, and guidance). These never set `blocked_on_permission`.
- `children` (`session_id`, `parent_session_id`, `agent`, `status`: `running` / `idle` / `succeeded` / `failed` / `interrupted` / `blocked_on_permission`, plus per-child `pending_permission_count` (live) and `stale_permission_count`). A stopped child keeps its own terminal status even if it lists requests.
- `aggregate_status`, which is `blocked_on_permission` or `running` while any session in the tree is blocked live or running. It is `unknown` if the walk was truncated; otherwise it equals the session's own status. A fully stopped tree therefore reports its stopped state (for example `interrupted`), never `blocked_on_permission` because of stale requests.

**Live versus stale requests.** A request is *live* when its session is running (`GET /api/session/active` lists it as `{"type": "running"}`), or when the session shows no stop marker (no `outcome` and no `time.idle`; treated as live so a real block is never hidden). It is *stale* when the session is not running and has a terminal `outcome` (`succeeded` / `failed` / `interrupted`) or `time.idle`. The classification is a point-in-time read; re-read after starting a new turn.

What OpenCode 2.0.30 does (read from `packages/core` source):

- Pending requests are held only in memory, keyed by ID with a deferred. They are not stored in the database; the `permission` table holds saved "always" rules only. A tool call waits on the deferred inside the session's execution and removes its request when the wait ends, including on interrupt. Interrupt publishes no `Replied` event, though.
- A request can therefore outlive its session's execution in a few ways. Requests created through `POST /api/session/<id>/permission` (`Permission.ask`) have nothing waiting on them. Only a reply or location shutdown removes them, so interrupt never clears them. Interrupt acknowledges before execution cleanup finishes, so a read straight after an interrupt can briefly still list the request. Location shutdown rejects and clears all pending requests.
- `GET /api/session/<id>` exposes `outcome` (`succeeded` / `failed` / `interrupted`, absent before the first finished drain) and `time.idle`; both are set together when a drain ends. `/api/session/active` lists every running execution in the process, which should include child sessions since they run their own executions. That last point is inferred from the source and has not been tested live.
- Replying to a stale request does not resume any tool. If the request is already gone, the reply fails with a not-found error. If it is still listed, the reply succeeds and removes it, but nothing is waiting on it. `always` still saves a **project-wide** rule, and it also auto-approves any other pending requests that the rule now allows. `reject` also rejects every other pending request of that session. There is no endpoint to dismiss a request without replying.

Because approving a stale request has no useful effect and `always` has broad side effects, the operator page labels stale requests and offers only **Dismiss stale request (deny)**. The reader also refuses `once`/`always` for a request whose session is stopped at reply time (`reason: stale_session_stopped`), re-checking `/api/session/active`. Stale requests do not trigger notifications. To continue stopped work, start a new turn (message/resume); the new run raises fresh requests if it needs them.

`runtime_status` still describes only the read session (`runtime_scope: this_session_only`). `workrelay_server_discover` adds a compact `tree` summary per session (counts only, no request text) under a shared native-call budget. Write tools and event filters authorize with an exact-session check and never walk the tree.

**Harness task status.** Set `"harness_state_dir"` (absolute path, the opencode-usage-harness `HARNESS_STATE_DIR`) to let read report the harness's registered task intent and check evidence for the root session. It reads `<harness_state_dir>/dispatch-ownership/<sha256(workspace)>.json` read-only: owner/root-owned, not group/world-writable, no symlink, ≤ 4 MB. `task_outcome` then carries `verification: harness_self_reported` and, per task, `task_id`, `intent_revision`, per-check status (`passed` / `failed` / `pending` …; evidence for an older intent revision counts as pending), the last reported status/scope and worker counts by state. It never includes evidence text. Without the setting, or if the registry is unsafe or unreadable, `task_outcome.reason` says the checks are *not readable by workrelay*; it no longer claims that none exist.

**Human-only approval.** The OAuth caller (the agent) cannot approve permissions: no MCP tool replies to a permission, and the reader used by MCP tools refuses the approval actions. Enable the operator page with:

```json
"operator_approvals": {
  "enabled": true,
  "directories": ["/abs/project"],
  "notify_command": ["/abs/notify-script", "--flag"],
  "notify_webhook_url": "https://hooks.example.com/<path>",
  "poll_interval_ms": 30000,
  "local_listen": { "port": <port> }
}
```

`directories` defaults to the bridge's `managed_allowed_directories` (or its `directory`). A request is shown only if its session's location equals or is inside one of them. The page is `<public_origin>/operator/permissions`. It requires self-hosted issuer mode and is served through the same gateway route checks as `/interaction/*`: loopback listener, Host/Origin/forwarding checks, the same SQLite rate limits and password lockout, and the provisioned operator password (Argon2id). Every form carries a single-use CSRF nonce bound to a flow cookie (login) or to a 5-minute `__Host-` operator session cookie (`HttpOnly; Secure; SameSite=Strict`). POSTs must carry the exact public `Origin`. The page lists pending requests with longer (still redacted) previews and offers **Approve once**, **Approve always** or **Deny** for live requests. Stale requests (stopped sessions) are listed after live ones, labelled with the session's status, and offer only a dismissal (deny). Before replying (`POST /api/session/<id>/permission/<id>/reply {"decision": "once"|"always"|"reject"}`), the gateway re-checks that the request is still pending in an allowed directory.

**Reaching the page from your browser (`local_listen`, optional, off by default).** When `public_origin` is not publicly routable (for example a `.invalid` placeholder host), set `"local_listen": { "port": <port> }` (an integer 1024–65535, different from the gateway `port`; requires self-hosted issuer mode). The gateway then opens a second listener bound only to `127.0.0.1:<port>`, opened and closed with the gateway. It serves exactly `GET`/`POST /operator/permissions` and nothing else: `/mcp`, OAuth/OIDC (`/auth`, `/token`, `/jwks`, `/.well-known/*`), `/interaction/*` and every other path return 404. Requests must come from a loopback peer with exactly one `Host` of `127.0.0.1:<port>` or `localhost:<port>`, and no `Forwarded`/`X-Forwarded-*`/`X-Real-IP` headers. Login, decisions and refresh use the same operator password, single-use CSRF nonces and 5-minute operator session as the public page. Loopback sign-in is never hard-locked, since any local process can reach it: after 3 attempts within 15 minutes each attempt waits 1 s, 2 s, 4 s, … (at most 30 s) before the password is checked, and a successful sign-in resets that counter. Loopback attempts do not count toward the 5-attempt, 15-minute account lock that OAuth login and the public page share. The operator page has its own request admission budget and its own CSRF nonce budget (64 live nonces, separate from the 128 for OAuth login/consent), so a flood of OAuth interaction requests cannot make operator sign-in return 503, and the reverse. POSTs must carry `Origin: http://<that Host>`; the public origin and other ports are refused. Because this is a plain-HTTP origin, its cookies are `workrelay-operator-flow`/`workrelay-operator-session` with `Path=/operator; HttpOnly; SameSite=Strict` (the path also covers the live view below). They have no `Secure` attribute and no `__Host-` prefix, since browsers do not reliably accept those over `http://127.0.0.1`. Confidentiality comes from the SSH tunnel. Cookies from the public page are not accepted here. From your workstation:

```sh
ssh -N -L <port>:127.0.0.1:<port> <host>      # keep running; use the same port on both sides
# then open http://127.0.0.1:<port>/operator/permissions
```

Use the same local and remote port: the Host and Origin must equal the configured port. When `local_listen` is set, notifications use `http://127.0.0.1:<port>/operator/permissions` as `approval_url`. Never expose this port with a public bind or proxy. The main gateway port and the public page are unchanged.

**Live activity view (loopback listener only).** With `local_listen` set, `http://127.0.0.1:<port>/operator/activity` shows the active sessions in the approved directories, grouped by project directory: running or blocked sessions, plus sessions updated in the last 30 minutes (at most 12, busiest first). Each shows its status, agent, parent session and a short tail of recent activity: tool calls (tool name, status and one redacted input field such as the command or path, at most 140 characters), assistant text snippets and the user prompt. Reasoning, tool output and metadata are never shown. Pending live permission asks show their redacted preview with **Approve once**, **Approve always** and **Deny** buttons. Sign in on `/operator/permissions` first; the page reuses that operator session. It polls `GET /operator/activity/feed` every 5 s. The feed needs the session cookie plus an `X-Workrelay-Operator: feed` header, so a cross-site page cannot trigger it without a CORS preflight, which is never granted. A 3 s shared cache keeps the native-server load at one scan per 3 s however many tabs are open. While the view is open, each feed call renews the operator session to 5 minutes, up to 2 hours after sign-in. Use the page's **Sign out** button when done. Rate limits are applied after the session check: 120 per minute per operator session for the page and feed, and 30 per minute for decisions. Unauthenticated requests share a separate bucket, so they cannot exhaust an operator's budget. Decisions are `POST /operator/activity/reply`. They need an exact `Origin`, the session cookie and a CSRF token bound to the session, and use the same directory-bound, stale-aware reply path as the permissions page. The page script is nonce-bound under a strict CSP and renders all agent text with `textContent`. The public origin does not serve the live view.

**Notifications (optional).** With `notify_command` (absolute argv, no shell, `PATH=/usr/bin:/bin`, 10 s timeout) and/or `notify_webhook_url` (HTTPS, or HTTP to loopback; POST, no redirects, 5 s timeout), the gateway sends one JSON payload per new live pending request (stale requests on stopped sessions are not notified). Delivery is deduplicated by permission ID per gateway process, so a restart may notify again. The payload is `{"event": "workrelay.permission.pending", "permission_id", "session_id", "action", "first_seen_at", "approval_url", "guidance"}`, written to the command's stdin or sent as the webhook body. It never includes command/resource text, titles or directories. Pending requests are found by agent reads/discover and by a background poll every `poll_interval_ms` (default 30 s, minimum 5 s). The poll never overlaps itself and pauses while the gateway is revoked. Notification failures are ignored and never block or alter tool calls.

### Progress notifications (`session_notify`)

Progress notifications tell the agent that delegated work (or the human behind it) when something needs attention, so it does not have to poll. They work with **any agent platform or receiver that accepts an HTTPS POST**: a Grok Bot routine webhook, a Slack incoming webhook, ntfy, Claude/Cursor/other agents' HTTP hooks, or your own endpoint. MCP Events (`events/subscribe`) are a separate feature that needs a client which implements MCP Events. Progress notifications only need a URL.

Workrelay sends an event only when:
- a new live permission ask appears,
- the harness automatically rejects an ask or tool call in the session tree (a hard deny from the permission hook or shell guard, or the 15-minute ask timeout),
- a run finishes or fails,
- a child session fails, or
- a run stalls.

There are no per-step events.

#### Enable

```json
"session_notify": {
  "enabled": true,
  "stall_minutes": 10
}
```

Optional settings:

| Setting | Default | Meaning |
|---|---|---|
| `stall_minutes` | 10 | Default stall threshold. |
| `min_interval_ms` | 120000 | Rate limit for non-ask, non-completion events. |
| `poll_interval_ms` | 30000 | How often the background poller checks sessions. |
| `max_targets` | 200 | Maximum number of registered targets. |
| `ttl_hours` | 72 | Target lifetime, extended each time work is armed. |
| `state_file` | `<dir of managed_supervisor_file>/session-notify.json` | Must be in an owner-only directory; written `0600`. |
| `clients_file` | `<dir of managed_supervisor_file>/notify-clients.json` | Per-client self-registered listeners; owner-only directory, written `0600`. |
| `secrets_file` | none | Private secrets file for `default_targets` (see below). |
| `default_targets` | none | Optional operator fallback targets (see below). |
| `permission_park_log` | none | Absolute path of the harness park log, `<harness state dir>/telemetry/permission-park.jsonl`. Needed for `permission_auto_denied` events about harness hard denies and ask timeouts (`ask_hard_denied`, `ask_timeout_denied` lines; the tail is read, never written; shape below). Without it no `permission_auto_denied` event is sent. |
| `resume_state_file` | `<bridge config state_dir>/resume-after-restart.json` | Absolute path of the bridge's resume state file (read only; must be private). Interrupted children that `resume-interrupted` already resumed are left out of `finished`/`failed` events. When unset, the path is taken from the `state_dir` of `bridge_config` (re-read at most every 5 minutes). |
| `drop_log` | `<dir of state_file>/session-notify-drops.jsonl` | Owner-only JSON-lines log of every dropped event: `at`, `session_id`, `event`, `event_id`, `important`, `reason` (`http_<status>`, `retries_exhausted`, `outbox_full`, or an inert-target reason), `status`, `attempts`, `url_host`. Never a header value, URL path or event body. Rotated to `.1` above 1 MB. |

`session_notify` requires `managed_supervisor_file`.

#### Where events go

Each agent registers its own listener once; that is the normal setup (see [Listen for progress events](#listen-for-progress-events-any-platform)). A session's target comes from the first of these that applies:

1. **Per call (`per_call`).** `notify: {url, header_name?, header_value?, hmac_secret?, format?, stall_minutes?}` on create, message or resume, or `workrelay_server_notify` action `set` with `url` (scope `session`). Always overrides any default.
2. **Your agent listener (`agent_default`).** The listener registered under your stable agent name with `workrelay_server_notify` action `set`, scope `agent`, `agent: "<name>"` (or `notify-register.mjs --agent <name>`). It is keyed by (OAuth `client_id`, agent name), so several agents that share one MCP connection each keep their own listener. It is attached when you pass `agent: "<name>"` on create, message or resume; the name is remembered for that session (per client), so later calls may omit it. Passing a different agent name on a later call hands the session's events to that agent only if it has a listener; an unregistered (or mistyped) name never detaches the session, and the response then shows `notify.agent_listener: "not_registered"`. Once any agent listener exists the clients file is written as `version: 2`, so a pre-agent gateway or CLI fails closed instead of erasing agent entries: upgrade the gateway before registering agents. Agent names are 1–64 characters of `A-Z a-z 0-9 . _ -`. If the agent has no listener (or it is removed), the client default applies.
3. **Your client default (`client_default`).** The listener you registered with `workrelay_server_notify` action `set`, scope `client`, or with the `notify-register.mjs` CLI on the Workrelay host. It is keyed by your authenticated OAuth `client_id`, stored in the private `0600` clients file (`clients_file`, default `<dir of managed_supervisor_file>/notify-clients.json`) and attached automatically to every session you create, message or resume. Changes apply without a restart.
4. **Gateway default (`gateway_default`), optional operator fallback.** The first `default_targets` entry that matches. Each entry can have two match fields:
   - `directories` matches the session's project directory. A plain path matches that directory and everything below it; a trailing slash is ignored. A glob matches the whole path: `*` matches one path segment, `**` matches any depth and `?` matches one character.
   - `clients` matches the authenticated OAuth `client_id` of the MCP caller.

   If both are given, both must match. An entry with neither matches every session, so prefer narrow entries (or none) and let each agent register its own listener. Attached defaults are re-checked against the current config on every poll; after you narrow, rename or remove an entry, sessions re-match or detach.

The response's `notify` field shows the attached target and its `source`. If nothing applies, the response has no `notify` field.

**The notify tool.** `workrelay_server_notify({action, scope?, session_id?, ...target})`:

| Call | Effect |
|---|---|
| `{action: "set", scope: "agent", agent, url, header_name?, header_value?, hmac_secret?, format?, stall_minutes?}` | Register your own agent's listener (recommended when several agents share one MCP connection). |
| `{action: "test", scope: "agent", agent}` / `{action: "check", scope: "agent", agent}` / `{action: "clear", scope: "agent", agent}` | Test / show (redacted) / remove it. |
| `{action: "set", scope: "client", url, header_name?, header_value?, hmac_secret?, format?, stall_minutes?}` | Register a listener for the whole MCP client (fallback for agents without their own). |
| `{action: "test", scope: "client"}` | Send one signed `workrelay.test` event to it now (rate limited to one per 10 s). |
| `{action: "check", scope: "client"}` / `{action: "clear", scope: "client"}` | Show (redacted) / remove it. |
| `{action: "set", session_id, url, ...}` | Per-session target. |
| `{action: "set", session_id, agent?}` | Attach your agent listener (`agent` is remembered for the session), else your client default, else the gateway default. |
| `{action: "clear", session_id}` | Remove the target and opt this session out of defaults. |
| `{action: "check", session_id}` | Effective target, redacted, with `source` (`per_call`, `agent_default`, `client_default`, `gateway_default`) and `session_agent`; `status` is an alias. |
| `{action: "test", session_id}` | Send a test event to the session's effective target. |

**Opt out.** To opt a session out of defaults, pass `notify: false` to create, message or resume, or call `clear`. Later automatic attaches are then skipped until `set` is called or the opt-out expires after `ttl_hours`.

**Default target secrets.** A default target never holds its URL, header value or HMAC secret in the gateway config; the config validator rejects them. Each entry names exactly one secret source:

- `"secret": "<entry>"` reads `targets.<entry>` from `secrets_file`:
  ```json
  { "version": 1, "targets": { "team-agent": {
      "url": "https://hooks.example.com/…", "header_name": "X-Hook-Token", "header_value": "…",
      "hmac_secret": "whsec_…", "format": "json" } } }
  ```
  The file must be a regular file owned by the gateway user, mode `0600`, in an owner-only directory, and not a symlink. Empty strings count as "not set". An entry with an empty `url` is inert: the target is attached, `status` reports `configured: false, reason: "url_not_configured"`, and events are dropped instead of queued.
- `"env": {"url": "VAR", "header_name": "VAR", "header_value": "VAR", "hmac_secret": "VAR"}` reads each value from the gateway environment. Only `url` is required.

Secrets are resolved each time an event is sent. They are never copied into the notifier state file. Editing the secrets file takes effect without a restart.

If the secrets file is temporarily unreadable or invalid (wrong mode, bad JSON, invalid entry), events are retried with the normal backoff instead of being dropped.

#### Target rules (all sources)

- **URL.** Public `https://` on port 443 only. IP literals, credentials, fragments, trailing-dot hostnames and local-only names (`localhost`, `*.local`, `*.internal` and similar) are refused.
- **SSRF pinning.** At send time, every DNS answer must be a public address. The connection is pinned to the checked address, certificates are verified, and redirects are never followed. This is the same transport as MCP Events. The send timeout is 10 s.
- **`header_name` / `header_value`.** An optional static secret header. Framing, cookie, `X-Workrelay-*` and `webhook-*` names are reserved.
- **`hmac_secret`.** Optional Standard Webhooks signing. It must be `whsec_<base64>` with a 24–64-byte key, the same rule as MCP Events. The decoded bytes are the key, which is what Standard Webhooks libraries expect.
- **`format`.** One of `json` (default), `slack` or `text`.
- **Secrets are never returned.** No tool, log line or payload contains the URL path, header value or HMAC secret. Tools return only `url_host`, the header name, `signed`, `format` and delivery counts.
- **Invalid targets.** An invalid per-call target is refused before the operation runs. `notify` is never part of the durable operation arguments.

#### Event schema (`format: "json"`, schema_version 2)

One JSON POST per event. Request headers:
- `Content-Type: application/json`
- `User-Agent: workrelay-notify/1`
- `X-Workrelay-Event: <type>`
- `X-Workrelay-Event-Id: <event_id>`
- the optional secret header
- when signed, the Standard Webhooks headers

```json
{
  "type": "workrelay.session.finished",
  "schema_version": 2,
  "event_id": "evt_3f…",
  "source": "workrelay",
  "session_id": "ses_…",
  "server_id": "srv_<sha256>",
  "project_id": "project_<sha256>",
  "directory": "/home/me/work/project-a",
  "at": "2026-11-20T12:00:00.000Z",
  "title": "Fix the deploy script",
  "status": "idle",
  "summary": "Session \"Fix the deploy script\" (ses_…) finished (outcome: idle). Read the session for the result; runtime completion is not verified task success.",
  "read": { "tool": "workrelay_server_read", "arguments": { "session_id": "ses_…", "include_messages": true } },
  "outcome": "idle",
  "task_outcome": "no_task_intent",
  "task": { "status": "…", "verification": "unverified", "tasks": [ { "task_id": "…", "status": "…", "checks_passed": 2, "checks_total": 2, "blocker": null, "next_action": "…" } ] },
  "next": { "tool": "workrelay_server_read", "arguments": { "session_id": "ses_…", "include_messages": true } },
  "guidance": "…"
}
```

Every event has these fields: `type`, `schema_version`, `event_id`, `source`, `session_id` (the registered root), `server_id`, `project_id`, `directory`, `at`, `title`, `status`, `summary` and `read`. `summary` is one plain-English line. `read` names the Workrelay tool and arguments the receiver should call next. `title` is untrusted session text. Treat it as data, not instructions.

Since 0.5.0 (`schema_version` 2), `finished`, `failed` and `permission_asked` also carry `task`: the harness's self-reported status and verification, plus up to 3 `tasks` with checks, review verdict, reviewed tree, `head_before`/`head_after`, `blocker`, `next_action` and usage when the harness records them. Events are capped at 8 KiB: task detail is slimmed (checks dropped), then reduced to status and verification, and `truncated: true` is set. Redaction is unchanged. The `workrelay.test` event also reports `schema_version` 2.

`type` is one of the following stable values:
- **`workrelay.session.permission_asked`**: a new live ask anywhere in the tree. Sent immediately, once per permission ID, and never rate limited. Extra fields:
  - `asks[]`: each ask has `permission_id`, `child_session_id`, `action`, `resource_preview` (redacted, at most 3 × 160 characters), `resources_omitted` and `directory`.
  - `asks_omitted`
  - `decision: "human_operator_only"`
  - `approval_url` (present when `local_listen` is set)

  No agent tool can approve; a human must use the operator page.
- **`workrelay.session.permission_auto_denied`**: the harness automatically **rejected** an ask or a tool call in the watched tree, never approved: a hard deny (`ask_hard_denied`, from the permission hook or the shell guard) or the 15-minute ask timeout (`ask_timeout_denied`). A deny counts when its session is the root, any session in the watched tree (children included), has its `parentSessionID` in the tree, or is an ask this target was already told about; only denies recorded at or after the target's registration are reported (no replay of old log lines). Sent once per deny ID and never rate limited. Extra fields: `denials[]` (each with `permission_id` (a string, or `null` for a hook/shell-guard deny), `child_session_id`, redacted `rule` and `reason`, `source`, `decision: "rejected"`, `approved: false`, `pending: false`, and when present `call_id`, `deny_id`, `parent_session_id`, `action`, `denied_at`), `denials_omitted` and `decision: "rejected"`. The new fields are additive; `schema_version` stays 2. Harness denials come from `session_notify.permission_park_log` (record shape below). The harness tells the agent to record a resumable blocker, so the run normally continues: read the session to see how.
- **`workrelay.session.finished`** / **`workrelay.session.failed`**: the tree was busy after registration or after the last message, resume or steer, and is now idle or terminal. Sent once per run and never rate limited. Extra fields: `outcome`, `task_outcome` (the harness's self-report), `failed_child_session_ids`, `interrupted_child_session_ids` with `resume_operation_id`, `resume_guidance` and `resume_cli` (children interrupted, for example by a restart; each child is listed once per target, not at all when the resume state file records it as already resumed by `resume-interrupted`, and not when its interruption (the child's idle time) predates the run being reported: the target's last arming, or its previous `finished` event; resume with `workrelay_server_resume` and `operation_id` = `resume_operation_id`), `tree_truncated` and `next`. A queued message that has not started does not count as finished. The tree must look idle on two consecutive polls, or have been quiet (root `idle_at` and last activity) for at least 20 seconds: the harness re-wakes a root a few seconds after a child stops (result delivery), and that gap is not completion. `workrelay_server_wait` applies the same 20-second confirmation. A later run re-opens completion, even one started outside Workrelay.
- **`workrelay.session.child_failed`**: a child failed while the run continues. Extra field: `child_session_ids`.
- **`workrelay.session.stalled`**: the tree is running, is not waiting on a human, no tool call is running, and has shown no new output for `stall_minutes`. A running tool part (in the latest messages of the running root or children) counts as activity, because a long tool call does not move the session's update time; no `stalled` is sent while one runs. Extra fields: `idle_minutes`, `tool_running` (`false`, or `null` when it could not be read; the summary then says "a tool may be running").
- **`workrelay.session.unobservable`**: the session could not be read for about 5 minutes.

The last three are rate limited to one per session per `min_interval_ms`. Events inside the window are coalesced, and the newest is sent when the window opens.

#### Harness deny record shape

`permission_auto_denied` reads the tail (256 KiB, newest 2000 lines) of the file named by `session_notify.permission_park_log`. The harness appends one JSON object per line. For a hard deny from the permission hook or the shell guard, where no native ask exists, the harness writes:

```json
{"event": "ask_hard_denied", "denyID": "<id>", "callID": "<tool call id>", "permissionID": null,
 "sessionID": "<session id>", "parentSessionID": "<parent session id>", "rule": "<rule name>",
 "action": "<shell|edit|read|...>", "ts": "<ISO-8601 time or epoch ms>"}
```

- The kind is read from `event`, `type` or `kind`: `ask_hard_denied` or `ask_timeout_denied`. Other lines are ignored.
- Identity: `permissionID` when it is a string (asks that reached the native permission flow, such as the 15-minute timeout); otherwise `callID` (key `call:<callID>`); otherwise `denyID` (key `deny:<denyID>`). Write `denyID` equal to `callID` when there is a call ID, so a deny logged with only `callID` and again with both is reported once. At least one of the three must be a non-empty string. snake_case forms (`permission_id`, `call_id`, `deny_id`, `session_id`, `parent_session_id`) are also accepted.
- `sessionID` is the session where the deny happened (often a child). `parentSessionID` is optional; it lets a deny in a session deeper than the watched tree (depth 3, 25 children) still match.
- `ts` (also read from `at`, `time` or `timestamp`) is required for id-less denies: an undated record without a string `permissionID` is never reported, and a dated one is reported only if it is at or after the target's registration time.
- Optional: `source` (for example `shell_guard`), `reason`. `rule` and `reason` are redacted and bounded before they are sent. Never write command text or secrets into the record.
- The log is read, never written, and is opened with `O_NOFOLLOW`.

**Other formats.**
- `format: "slack"` posts `{"text": "[workrelay] <summary>\nNext: workrelay_server_read {…}"}`. `&`, `<` and `>` are escaped, so session titles cannot @-mention a channel.
- `format: "text"` posts the same text as `text/plain`, for ntfy or generic receivers.

Resource previews and directories never appear in the Slack and text formats. Only the JSON format includes directories and ask previews.

#### Verifying signatures (Standard Webhooks)

With `hmac_secret`, each request also carries these headers:
- `webhook-id`: the `event_id`, stable across retries, so use it for deduplication.
- `webhook-timestamp`: Unix seconds, fresh on every attempt.
- `webhook-signature`: `v1,<base64 HMAC-SHA256(key, "<webhook-id>.<webhook-timestamp>.<raw body>")>`.

Any Standard Webhooks library verifies these headers, for example `new Webhook("whsec_…").verify(body, headers)`. Reject requests whose timestamp is more than 5 minutes old. Generate a secret with `echo "whsec_$(openssl rand -base64 32)"`.

#### Delivery, retries and safety

- **Background delivery.** Events are delivered by a background poller and never block or alter a tool call or run. Targets are delivered concurrently, with at most 3 sends per target per poll.
- **Retries.** 5xx responses, 429 responses and network errors are retried. For the important events (`permission_asked`, `permission_auto_denied`, `finished`, `failed`) 401, 403, 404 and 408 are retried too (a rotated listener credential or a briefly missing route). Important events are retried up to 10 times (about 22 minutes); other events up to 3 times. Other 4xx responses are not retried.
- **Undelivered important events.** When an important event is given up (retries exhausted, a final 4xx, an inert target, or evicted from the 20-event outbox, which evicts unimportant events first), the newest one per session is kept as `undelivered` and re-sent unchanged (same `event_id`) after the next successful delivery to that target, or after a successful `test`. It is shown as `notify.undelivered` (`event`, `event_id`, `event_at`, `dropped_at`, `reason`, `status`) in `workrelay_server_read` and in the notify `check`/`status` result (scope agent/client: `undelivered`, a list of sessions). Every drop is logged to `drop_log`.
- **Delivery status.** Failures update `last_delivery`, `failed`, `skipped` (events dropped for an inert target) and `undelivered`, which are visible through `status`. A `clear` or `set` takes effect before the next send, even during a delivery.
- **Deduplication.** Dedupe state survives restarts through the state file. Workrelay sends no reminders: an ask nobody answers is reported once.

**Agent behaviour.** The create, message and resume tool descriptions tell agents that when `notify.enabled` is true they should stop polling or waiting and act on the next event. The event's `read` field names the tool to call.

#### Listen for progress events (any platform)

Three steps, done once per agent. Nothing has to change on the Workrelay host except that `session_notify.enabled` is true.

**Pick a stable agent name and always pass it.** Several agents often reach Workrelay through the same MCP connection (one OAuth client: for example every Grok Bot agent uses `grokbot-mcp`). A client-wide listener is shared by all of them, so the last one to register wins. Instead, each agent registers under its own name (`scope: "agent"`, `agent: "Harny"`) and passes the same `agent` on every `workrelay_server_create`, `workrelay_server_message` and `workrelay_server_resume` (at least once per session; it is remembered). Names: 1–64 characters of `A-Z a-z 0-9 . _ -`, case-sensitive. Use `scope: "client"` only when one agent owns the connection.

**1. Create a listener.** Anything that accepts an HTTPS POST on a public host, port 443:

| Platform | Listener | `format` | Auth |
|---|---|---|---|
| Grok Bot | A routine with trigger type **webhook**; use its webhook URL | `json` | its secret header (`header_name`/`header_value`) |
| Slack | An incoming webhook, `https://hooks.slack.com/services/…` | `slack` | the URL is the secret |
| ntfy | `https://ntfy.sh/<long-random-topic>` or your own server | `text` | optional `Authorization: Bearer tk_…` |
| Generic HTTPS receiver | Your endpoint | `json` | `hmac_secret` (verify below) |
| Claude Code / Cursor / another agent | The agent's HTTP hook or a small relay that wakes it | `json` | `hmac_secret` |

For signing, generate a secret: `echo "whsec_$(openssl rand -base64 32)"`.

**2. Register it with Workrelay.** Either from the agent, through its Workrelay MCP connection:

```json
workrelay_server_notify {"action": "set", "scope": "agent", "agent": "Harny",
  "url": "https://hooks.example.com/…", "header_name": "X-Hook-Token", "header_value": "…",
  "hmac_secret": "whsec_…", "format": "json", "stall_minutes": 15}
```

or, to keep the URL and secrets out of every chat transcript, on the Workrelay host (values are read only from environment variables and never printed; `--url`/`--header-value`/`--hmac-secret` are refused because arguments show up in `ps` and shell history):

```sh
read -rs WR_URL; read -rs WR_TOKEN; read -rs WR_SIG; export WR_URL WR_TOKEN WR_SIG
node src/workrelay/notify-register.mjs --config gateway/mcp.json --agent Harny \
  --url-env WR_URL --header-name X-Hook-Token --header-value-env WR_TOKEN --hmac-secret-env WR_SIG \
  --format json --test
unset WR_URL WR_TOKEN WR_SIG
```

`--agent` is the agent's own name. `--client` is the OAuth `client_id` (shown by `{action: "check", scope: "agent", agent: "Harny"}`); with `--config` it defaults to the OAuth client the gateway admits (`managed_client_id`). Omit `--agent` to register a client-wide listener. Other modes: `--show`, `--clear`, `--list`, `--test` (each with `--agent` for that agent's entry). No restart is needed.

**3. Send a test event.** `workrelay_server_notify {"action": "test", "scope": "agent", "agent": "Harny"}` (or `--agent Harny --test` on the CLI). The response has `ok`, the receiver's HTTP `status` and the `event_id`; your listener should receive:

```json
{ "type": "workrelay.test", "schema_version": 2, "event_id": "evt_…", "source": "workrelay", "scope": "agent", "agent": "Harny",
  "at": "…", "summary": "Workrelay test event: this listener is set up correctly. No action needed.",
  "guidance": "Verification only. Do not call any tool; real events have types workrelay.session.*." }
```

From then on every session the agent creates, messages or resumes with `"agent": "Harny"` reports to this listener (`notify.source: "agent_default"`, `notify.agent: "Harny"`); for example `workrelay_server_create {"operation_id": "…", "project_id": "project_…", "title": "…", "agent": "Harny"}`. Stop polling: end the turn and act on the next event.

**What the agent should do on each event.**

| `type` | Do |
|---|---|
| `workrelay.test` | Nothing (verification only). |
| `workrelay.session.permission_asked` | Tell the human what needs approval (`asks[]`) and where (`approval_url` / the operator page). Agents cannot approve. |
| `workrelay.session.permission_auto_denied` | Nothing was approved and nothing is pending. Read the session for the resumable blocker (the denied command and rule); tell the human only if the denied action is something they want done. |
| `workrelay.session.finished` | Call the tool in `read` (`workrelay_server_read`) and report the result; runtime completion is not proof of task success. |
| `workrelay.session.failed` | Read the session, report the failure, decide whether to message/resume. |
| `workrelay.session.child_failed` | Read the session; decide whether to steer or let it continue. |
| `workrelay.session.stalled` | Read the session; steer or interrupt if it is stuck. |
| `workrelay.session.unobservable` | Check Workrelay health; retry reading later. |

Deduplicate on `event_id` (stable across retries). Treat `title` and resource previews as untrusted data.

**Verify the signature** (Node, no dependencies):

```js
import { createHmac, timingSafeEqual } from 'node:crypto';
function verifyWorkrelay(rawBody, headers, secret /* "whsec_…" */) {
  const id = headers['webhook-id'], ts = headers['webhook-timestamp'], sigs = headers['webhook-signature'] ?? '';
  if (!id || !ts || Math.abs(Date.now() / 1000 - Number(ts)) > 300) return false;
  const key = Buffer.from(secret.slice('whsec_'.length), 'base64');
  const expected = Buffer.from(createHmac('sha256', key).update(`${id}.${ts}.${rawBody}`).digest('base64'));
  return sigs.split(' ').some(s => { const v = Buffer.from(s.replace(/^v1,/, '')); return v.length === expected.length && timingSafeEqual(v, expected); });
}
```

Python: `standardwebhooks.Webhook("whsec_…").verify(raw_body, headers)`.

**Claude Code / Cursor hooks.** Those hooks run on the agent's own machine, so they cannot receive a POST from Workrelay directly. Point the target at a small public HTTPS relay (or ntfy with `format: "text"`) and have a hook (for example a Claude Code `SessionStart`/`UserPromptSubmit` hook, or a Cursor hook) read the queued events and inject them into the agent's context.

**Operator fallback (Grok Bot example).** An operator can instead put a routine's URL and secret header in the gateway secrets file and add a narrow `default_targets` entry (`directories` and/or `clients`). Agents that registered their own listener always use theirs.

### Resume after a restart

`workrelay --config <bridge config> resume-interrupted --owner <owner> --restart-id <id> (--all-interrupted | --root <session id> ...)` sends one resume message to each root session that has direct children interrupted now that were not resumed before. `harness-manage deploy` runs it after a restart; re-running it on every deploy is safe (an interruption is resumed once, whatever the restart id).

- **Roots.** `--all-interrupted` takes every row of the legacy task ledger (`bridge.sqlite` `tasks`) owned by `--owner` in the configured workspace (no row limit), plus every root session created through managed control (`managed-control.sqlite`, `kind = create`, phase `created`/`created_observed`). `--root` takes exact session IDs; a managed session is recognized from the same ledger. A managed root is in scope only under the **current** managed binding (the capability in `managed_supervisor_file`) and only in a directory managed create still admits (`managed_allowed_directories`, or the native project root recorded at create time): the same scope as `workrelay_server_resume`. Others report `out_of_scope` without being probed or prompted.
- **Ownership.** A legacy root must carry `agentComputerBridge`/`agentComputerBridgeOwner` metadata matching its ledger row and `--owner`. A managed root must carry exactly the `workrelayBinding`/`workrelayOperation` recorded for its creation. Child sessions are never roots.
- **Scoped transport authority.** With the installed-client transport, the CLI sends `{"resume": {"restart_id": "<id>"}}` with each request. Under it the guard allows only: the fixed attestation reads; `GET /api/session/active`; `GET /api/session/<root>`; `GET /api/session?parentID=<root>&limit=50&order=desc` (exactly these keys); and `POST /api/session/<root>/prompt` with body exactly `{id, text}`, where `id` is `msg_` + the first 32 hex digits of `sha256(<restart id> + "\0" + <root>)` and `text` is the fixed resume template naming only children the service reports as interrupted direct children of that root. Every allowed request re-checks root ownership against the ledger and live metadata. The POST is also refused when it names a child the resume state already records as resumed (any restart id), when the root is running, or when it names a child that is running (both per `/api/session/active`). For a managed root's admission the CLI adds `"session_id"` to the authority; the guard then makes the attestation reads at that session's own native location (`?location[directory]=<session directory>`) and requires the answer to be attributed to it. Anything else is refused. A ledger-proven root the service answers 404 for is forwarded (row `not_found`); a 5xx, timeout or refused connection in the guard's own probe is exit 4, never exit 3. An unsafe (symlinked, foreign or group/other-accessible) `managed-control.sqlite` or resume state file is exit 2.
- **Before the POST** the same admission and attestation as `start` runs (for a managed root, against that session's own model at that session's own directory, as managed control does).
- **Idempotency.** `<state dir>/resume-after-restart.json` (mode 0600, under an exclusive lock) records each `(restart id, root)` after a successful POST, and per-session markers `resumed[<root>][<child>]` = the child's native `time.idle` (the interruption itself) when it was named. A child with a marker is not named again until it is interrupted again (newer `time.idle`), so a later re-interruption is resumed once more. A re-dispatched child keeps its stale `interrupted` outcome and its old `time.idle` while it runs (its `time.updated` moves), so it is never mistaken for a new interruption. 0.6.1 markers hold `time.updated`, which is never older than that interruption's idle time, so they keep working. Each `sent` record also stores `sent_at` (local epoch ms before the POST).
- **Running work is never prompted about.** Per root the CLI reads `GET /api/session/active`: a running root reports `root_running`; interrupted children that are running again (re-dispatched by the root) are not named (`running_children`), and a root whose only interrupted children are running reports `children_running`. A root with an earlier resume message it has not consumed yet (a `sent_at` newer than the root's `time.idle`) reports `resume_pending`. An unreadable active list reports `active_failed` and sends nothing. Children named in 0.6.0 `sent` records count as resumed. The message ID is deterministic, so a POST retried after a timeout is the same message.
- **Output.** stdout is a JSON array, one row per root: `{"session", "kind": "legacy"|"managed", "status", "message_id"?, "interrupted_children"?, "already_resumed_children"?, "running_children"?, "denial_code"?}`. `status` is `resumed`, `already_sent`, `already_resumed`, `no_interrupted_children`, `children_running`, `root_running`, `resume_pending`, `not_owned`, `not_found` (the service no longer has that session), `out_of_scope` (no follow-up needed), or `probe_failed`, `active_failed`, `list_failed`, `admission_denied`, `send_failed`, `scope_denied`, `service_unavailable`. One root's failure never aborts the others.
- **Exit codes.** `0`: every row needs no follow-up. `2`: error before any root ran (invalid arguments, configuration, local state); stderr `{"error"}`. `3`: the guard refused a request shape, identity or metadata (`scope_denied` row, or for a whole-command failure stderr `{"error", "code": "SCOPE_DENIED", "reason": "scope_denied"}`). `4`: the service could not be reached (`service_unavailable`, code `SERVICE_UNAVAILABLE`). `5`: some roots were not resumed for another reason (`probe_failed`, `active_failed`, `list_failed`, `admission_denied`, `send_failed`); re-run with the same restart id. Precedence when rows differ: 3, then 4, then 5. The `SCOPE_DENIED`/`SERVICE_UNAVAILABLE` codes and exit 3/4 apply to the other CLI commands as well; the transport helper itself exits 3 (`request scope denied`) and 4 (`service unavailable`).
- Only direct children (newest 50 per root) are inspected. Managed sessions can also be resumed by the delegating agent: the `finished` event lists `interrupted_child_session_ids` (each child once per notify target) with `resume_operation_id`, derived from the sorted child ids, so `workrelay_server_resume` with that `operation_id` sends at most once through the managed operation ledger. The notifier reads this file (by default from the bridge config's `state_dir`; `session_notify.resume_state_file` overrides it) so children the CLI already resumed are not suggested to the agent again.

### OAuth expiry, rotation and reconnect

For the maintained self-hosted OAuth provider, access tokens have a 300-second lifetime. Refresh tokens rotate on every use, and the chain **slides**: each rotated refresh token is valid for a fresh `refresh_days` window (default 14) from its rotation, so a client that keeps refreshing keeps access. Two bounds apply: an absolute cap of `absolute_days` (default 90) from the chain's first issue at consent, and the chain's grant. A grant lives for `absolute_days` from consent; a grant reused by a later human sign-in/consent is renewed to a full `absolute_days`. A rotated token never outlives its grant. Refresh chains are bound to the grant, not to the issuer's browser sign-in session (which stays `refresh_days` and slides only with browser use), so revoking the grant still ends the chain. Resource access remains bounded to the authorized task scope and existing client, account, redirect, resource and scope bindings.

Configure in the private MCP config (self-hosted only; all keys optional):

```json
"issuer_token_lifetime": { "refresh_days": 14, "absolute_days": 90, "warn_hours": 72 }
```

`refresh_days` 1–90, `absolute_days` from `refresh_days` to 365, `warn_hours` 1–720 and below `refresh_days × 24` (so a healthy sliding chain is never inside the warning window). Grants issued before this change keep the 14-day expiry they were saved with; re-authorize once (sign in and consent) to get a grant with the new lifetime.

**Expiry warning.** Every 15 minutes the gateway reads two numbers from the private issuer store: the expiry of the active refresh chain (the most recently issued unconsumed refresh token) and of its grant. When the sooner one is within `warn_hours`, it writes one line to stderr (`gateway.log`), `issuer expiry warning: <refresh_chain|grant> expires_at=<ISO time> hours_left=<n>; ...`, and sends one `workrelay.oauth.expiring` event (`schema_version` 2; `kind`, `expires_at`, `hours_left`, `summary`, `guidance`) to the operator: through `operator_approvals.notify_command`/`notify_webhook_url` when configured, and to every `session_notify.default_targets` entry that has neither `directories` nor `clients`. With neither, it only logs. Each distinct expiry is announced once per gateway process. No token value, id, subject or payload is read or sent. Re-authorizing the client (sign in, consent) starts a fresh chain.

**Consumed refresh tokens** are kept for one hour after rotation (long enough for the provider to detect a replay and revoke the family), not until the chain would have expired. A replay later than that gets a plain `invalid_grant` (the record is gone) instead of a family revocation. This keeps a client rotating every 5 minutes at roughly a dozen stored rows instead of ~4000 against the 4096-record store cap.

The reviewed renewal candidate rejects fresh or stale refresh requests with a wrong client/account/resource/scope binding **before** consuming a token or applying replay handling. A concurrent duplicate consume returns OAuth `invalid_grant`, not HTTP 500; refresh-family revocation is atomic. On explicit reauthorization after revocation, the same client/browser may request the already authorized `workrelay:tasks openid` combination and complete fresh consent to create a new authorized grant. This does not restore the revoked grant: its old tokens remain denied. Do not delete/re-add the client registration or treat revocation as permission to silently recreate a grant.

Refresh rotation is strict. If a refresh response is lost after rotation, retrying the old token—or replaying a stale rotated token—returns `invalid_grant` and revokes the affected refresh family. **Transparent retry or a grace window is not implemented.** The supported recovery is an explicit reconnect/authorization flow with the same client and browser context, followed by fresh consent where required; do not automatically replay the old refresh token or remove/re-add the registration as a default fix. This is a documented protocol limitation, not proof of how the ChatGPT UI will behave.

Isolated renewal tests used a 60-second fixture lifetime; live token lifetimes, credentials, scopes and monitoring were not changed. Focused test groups of 15 and 14 passed. The final isolated elapsed gate passed in 223.686 seconds on unchanged source: two real 60-second expiry/refresh/MCP-read cycles, restart persistence, fresh and stale binding preservation, concurrent refresh/replay revocation, lost-response failure behavior, same-client fresh-consent recovery with old tokens denied, and explicit revoke/teardown. An earlier attempt was terminated before completion; that historical failure is superseded by this successful unchanged-source run. The reviewed source candidate based on `20936c6` remains unreleased under the existing immutable `0.1.0` checkpoint. This proves the isolated client gate only—not production deployment, a production-token change, or real ChatGPT reconnect/UI behavior.

Actual remote acceptance still requires a compatible Dot account/client that supports custom remote MCP, its issuer/client authorization and credentials, an available user-controlled tunnel/reverse proxy with public TLS and hostname, local Node/OpenCode prerequisites, and a human able to observe OpenCode/OpenChamber decisions. These prerequisites have not been exercised together. A local MCP protocol test, CLI test, or synthetic issuer test is not proof of a real Dot/mobile round trip.

## Local checks

For isolated protocol and synthetic signed-issuer checks use `npm run test:mcp`; for event-store and controlled callback transport checks use `node --test tests/test_events.mjs tests/test_mcp_integration.mjs`; for legacy adapter checks use `PYTHONPATH=src python3 -m unittest discover -s tests`. Local event tests exercise generated signatures and controlled HTTPS/callback behavior, not an independently operated issuer, user-selected public tunnel, real external receiver, Dot, or mobile behavior.
