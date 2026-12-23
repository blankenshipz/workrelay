"""Bounded, GET-only supervision of exact OpenCode V2 sessions.

The caller must authenticate the principal BEFORE supplying ``authorized_owner``;
an owner label from tool arguments is not authentication. Ledger rows and the
enrollment database are trusted private local state, never remote request data.
``local_admin_grant`` must come from a private local administrator's explicit
selection, not OAuth claims or tool arguments. Enrollment conveys READ access
only, never ownership transfer, permission reply, feedback, or cancellation.

Client contract: request(method, path) returns the installed V2 JSON envelope.
Only assistant text is returned, labeled untrusted; tool results, reasoning,
permission resources/metadata and provider errors are deliberately omitted.
Redaction is defense in depth, not a guarantee for arbitrary secrets in prose.
"""

import os
import re
import secrets
import subprocess
import json
import time
from pathlib import Path
from urllib.parse import urlencode


class SupervisionError(RuntimeError):
    """Safe diagnostic with no upstream body or transcript included."""


def _require(condition, message):
    if not condition:
        raise SupervisionError(message)


def _identity(sid, owner, workspace):
    _require(isinstance(sid, str) and re.fullmatch(r"ses[A-Za-z0-9_-]{1,160}", sid),
             "invalid session identity")
    _require(isinstance(owner, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,100}", owner),
             "invalid authorized owner")
    workspace = str(workspace)
    _require(Path(workspace).is_absolute() and str(Path(workspace).resolve()) == workspace,
             "workspace must be an explicit canonical absolute path")
    return workspace


def project_worktrees(workspace):
    """Directories of every git worktree of the repository at `workspace`
    (main and linked), from `git worktree list --porcelain`. Empty on error."""
    try:
        out = subprocess.run(["git", "-C", workspace, "worktree", "list", "--porcelain"],
                             capture_output=True, text=True, timeout=5, stdin=subprocess.DEVNULL,
                             env={"PATH": "/usr/bin:/bin", "HOME": os.environ.get("HOME", "/"),
                                  "GIT_CONFIG_NOSYSTEM": "1", "LC_ALL": "C"})
    except (OSError, subprocess.SubprocessError):
        return set()
    if out.returncode != 0:
        return set()
    return {line[len("worktree "):] for line in out.stdout.splitlines() if line.startswith("worktree /")}


def relocated_to_worktree(workspace, directory):
    """True when a legacy session's current directory is another worktree of
    the ledger workspace's repository (Fable dec8 tools H2). An unrelated
    directory never qualifies."""
    if not isinstance(directory, str) or not isinstance(workspace, str) or directory == workspace:
        return False
    if not os.path.isabs(directory) or os.path.normpath(directory) != directory:
        return False
    try:
        if os.path.islink(directory) or not os.path.isdir(directory) or os.path.realpath(directory) != directory:
            return False
    except OSError:
        return False
    trees = project_worktrees(workspace)
    return workspace in trees and directory in trees


def relocation_error(message="session moved outside this project's worktrees"):
    error = SupervisionError(message)
    error.transport_reason = "session_relocated"
    return error


def _session(client, sid, workspace, allow_worktree=False):
    envelope = client.request("GET", f"/api/session/{sid}")
    data = envelope.get("data") if isinstance(envelope, dict) else None
    _require(isinstance(data, dict), "session missing or stale")
    _require(data.get("id") == sid and isinstance(data.get("location"), dict),
             "session identity or workspace mismatch")
    directory = data["location"].get("directory")
    if directory != workspace:
        if not allow_worktree:
            raise SupervisionError("session identity or workspace mismatch")
        if not relocated_to_worktree(workspace, directory):
            raise relocation_error()
        data = {**data, "_relocated": True}
    return data


def _owned(client, row, authorized_owner, workspace):
    _require(isinstance(row, (tuple, list)) and len(row) == 8,
             "trusted task ledger row required")
    key, sid, _, directory, _, _, owner, _ = row
    workspace = _identity(sid, authorized_owner, workspace)
    _require(owner == authorized_owner and directory == workspace,
             "task owner or workspace mismatch")
    # A legacy ledger task may follow its session into another worktree of
    # the same repository; key/owner metadata and the exact id still bind it.
    data = _session(client, sid, workspace, allow_worktree=True)
    metadata = data.get("metadata")
    _require(isinstance(metadata, dict) and
             metadata.get("agentComputerBridge") == key and
             metadata.get("agentComputerBridgeOwner") == owner,
             "session ownership mismatch")
    return data


# key=value and "key": value secrets. A quoted value may contain escaped quotes,
# but never runs over the opening quote of a further secret (password="C:\" token="x y"):
# it then ends at its first quote, and the next secret is matched on its own.
# A single-quoted value goes on only through the shell joins '\'' and '"'"', so a
# command after it (password='a'&&rm) stays visible. An unquoted value stops at a
# further secret only if that one has a value (password=mysecret= does not stop).
_SECRET_KEY = (r"""(?:api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|password|passwd|secret|token"""
               r"""|authorization|cookie|set-cookie)\\?["']?\s*[:=]\s*""")
_NO_NEXT_SECRET = rf"""(?!{_SECRET_KEY}\\?["'])"""
_UNQUOTED = rf"""(?:(?!{_SECRET_KEY}[^\s&,;])[^\s&,;])"""
_SECRET_PAIR = re.compile(rf"""(?i)(["']?{_SECRET_KEY})(?:"""
                          rf"""\\"(?:{_NO_NEXT_SECRET}(?:\\\\\\"|\\[^"\n]|[^"\\\n]))*\\"{_UNQUOTED}*"""
                          rf"""|\\'(?:{_NO_NEXT_SECRET}(?:\\\\\\'|\\[^'\n]|[^'\\\n]))*\\'{_UNQUOTED}*"""
                          rf"""|"(?:{_NO_NEXT_SECRET}(?:\\[^\n]|[^"\\\n]))*"(?a:(?!\w))"""
                          rf"""|"[^"\n]*"{_UNQUOTED}*|'[^'\n]*'(?:(?:\\'|"'")'[^'\n]*')*(?:(?=\\?'){_UNQUOTED}+)?|{_UNQUOTED}+)""")


def redact_text(text, limit=8000):
    """Return bounded text, removing common credential formats before truncation."""
    _require(isinstance(limit, int) and 1 <= limit <= 16000, "invalid text limit")
    if not isinstance(text, str):
        return ""
    # Refuse oversized text rather than truncate an incomplete credential/PEM.
    if len(text) > 64000:
        return "[oversized assistant text omitted]"
    text = re.sub(r"-----BEGIN [^-\n]*PRIVATE KEY-----.*?(?:-----END [^-\n]*PRIVATE KEY-----|\Z)",
                  "[REDACTED PRIVATE KEY]", text, flags=re.S)
    # A header that starts right after a quote ends at the closing quote, if a
    # space, , ; ) } ] | & or the end follows it; otherwise the whole line goes.
    # So a value with a stray quote before such a character is cut there.
    # (?!\s) keeps a long run of spaces after the colon linear.
    text = re.sub(r"""(?i)(?:(?<=(?<!\\)")(?:cookie|set-cookie|authorization)\s*:\s*(?!\s)(?:\\[^\r\n]|[^"\\\r\n])+(?="(?:[\s,;)}\]|&]|\Z))"""
                  r"""|(?<=(?<!\\)')(?:cookie|set-cookie|authorization)\s*:\s*(?!\s)(?:\\[^\r\n]|[^'\\\r\n])+(?='(?:[\s,;)}\]|&]|\Z))"""
                  r"""|(?a:\b)(?:cookie|set-cookie|authorization)\s*:\s*[^\r\n]+)""", "[REDACTED HEADER]", text)
    text = re.sub(r"(?i)(?a:\b)(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+", "[REDACTED AUTH]", text)
    # Same tokens as managedText. ASCII, so a letter such as é or 钥 before one
    # does not hide it. No trailing \b: a secret can end in =.
    text = re.sub(r"(?ai)\b(?:(?:sk-|gh[pousr]_|github_pat_|whsec_)[a-z0-9_+/=-]+|AKIA[a-z0-9]{16}|eyJ[a-z0-9_-]+\.[a-z0-9_-]+\.[a-z0-9_-]+)",
                  "[REDACTED TOKEN]", text)
    text = _SECRET_PAIR.sub(r"\1[REDACTED]", text)
    # user:password@ (or :password@) in a URL of any scheme. A password with an
    # unencoded / or @ runs to the last @ within 256 characters; one without either
    # may have any length. A port is not a password, so one of one to five digits
    # and then / " ' , ) > ] is missed (u:123/x@h). A real [IPv6] host, with or
    # without a %zone, is skipped. Of file:// URLs only the Windows drive form
    # (file://C:/ or file://C:\) is skipped, so a one-letter user whose password
    # starts with a slash is missed (file://u:/secret@h). The bounded scheme and
    # zone, the colon-free user and the 256 limit keep this linear on long hostile
    # text.
    # Also missed: the part of a password after its first 256 characters, if it
    # contains @, stays in the text. A bracketed hex-like user, with or without a
    # %zone, is taken for a host, so [a:b%25x]:1secret@h is missed. \s here also
    # covers \x1c to \x1f and \x85, so those characters end a URL.
    text = re.sub(r"(?i)([a-z][a-z0-9+.-]{0,31}://)(?!(?a:(?<=(?<![a-z0-9+.-])file://)[a-z]:[\\/]))(?!\[[0-9a-f.]*:[0-9a-f:.]*(?a:%[0-9a-z._~%-]{1,64})?\](?::[0-9]|[/?#\s\"',)>\]]|\Z))[^\s/@:]*:(?![0-9]{1,5}[\"',)>\]])(?:(?![0-9]{1,5}(?:[/?#\s]|\Z))\S{1,256}|[^\s/@]+)@",
                  r"\1[REDACTED]@", text)
    return text[:limit]


def _assistant_output(client, sid, max_pages, page_size, text_limit):
    cursor = None
    seen = set()
    for _ in range(max_pages):
        query = {"limit": page_size, "type": "assistant"}
        query.update({"cursor": cursor} if cursor else {"order": "desc"})
        page = client.request("GET", f"/api/session/{sid}/message?{urlencode(query)}")
        _require(isinstance(page, dict) and isinstance(page.get("data"), list) and
                 isinstance(page.get("cursor"), dict), "message page unavailable")
        _require(len(page["data"]) <= page_size, "message page exceeds bound")
        for message in page["data"]:
            _require(isinstance(message, dict), "invalid message projection")
            if message.get("type") != "assistant":
                continue
            _require(isinstance(message.get("id"), str) and
                     re.fullmatch(r"msg_[A-Za-z0-9_-]{1,160}", message["id"]),
                     "invalid message identity")
            # Partial streaming text and reasoning are not a finished response.
            if not isinstance(message.get("time"), dict) or not message["time"].get("completed"):
                continue
            content = message.get("content")
            _require(isinstance(content, list) and len(content) <= 1000,
                     "invalid assistant content")
            text = [part["text"] for part in content if isinstance(part, dict) and
                    part.get("type") == "text" and isinstance(part.get("text"), str)]
            if text:
                if sum(map(len, text)) > 64000:
                    safe = "[oversized assistant text omitted]"
                else:
                    safe = redact_text("\n".join(text), text_limit)
                return {"message_id": message["id"], "text": safe,
                        "trust": "untrusted_assistant_text", "complete": True}, False
        cursor = page["cursor"].get("next")
        if cursor is None:
            return None, False
        _require(isinstance(cursor, str) and 0 < len(cursor) <= 4096 and cursor not in seen,
                 "invalid or repeated message cursor")
        seen.add(cursor)
    return None, True


def _observe(client, session, phase, *, max_pages=5, page_size=20, text_limit=8000):
    _require(type(max_pages) is int and 1 <= max_pages <= 10 and
             type(page_size) is int and 1 <= page_size <= 50 and
             type(text_limit) is int and 1 <= text_limit <= 16000,
             "invalid supervision bounds")
    sid = session["id"]
    # Installed V2 permission.list is session-scoped and NOT paginated. Never use
    # the global permission list, which could disclose another project's data.
    pending = client.request("GET", f"/api/session/{sid}/permission")
    _require(isinstance(pending, dict) and isinstance(pending.get("data"), list) and
             len(pending["data"]) <= 1000, "permission state unavailable or exceeds bound")
    decisions = []
    for item in pending["data"]:
        _require(isinstance(item, dict) and item.get("sessionID") == sid and
                 isinstance(item.get("id"), str) and
                 re.fullmatch(r"per[A-Za-z0-9_-]{1,160}", item["id"]),
                 "permission ownership mismatch")
        decisions.append({"id": item["id"], "kind": "permission"})
    output, bounded = _assistant_output(client, sid, max_pages, page_size, text_limit)
    outcome = session.get("outcome")
    terminal = outcome in ("succeeded", "failed", "interrupted")
    if terminal:
        phase = outcome
    elif decisions:
        phase = "decision_needed"
    elif session.get("time", {}).get("idle"):
        phase = "idle"
    elif phase in ("succeeded", "failed", "interrupted"):
        phase = "unknown"  # ledger alone cannot prove remote completion
    return {"session": sid, "phase": phase, "terminal": terminal,
            "decision_needed": bool(decisions), "decisions": decisions,
            "assistant_output": output, "message_scan_bounded": bounded,
            "evidence": "OpenCode session outcome" if terminal else "OpenCode read-only observation",
            "capabilities": ["read"]}


def owned_result(client, row, authorized_owner, workspace, **bounds):
    """Observe an exact private CLI ledger row (task_row's eight-column tuple)."""
    session = _owned(client, row, authorized_owner, workspace)
    result = _observe(client, session, row[5], **bounds)
    _owned(client, row, authorized_owner, workspace)  # detect stale ownership during read
    return {**result, "key": row[0], "owner": authorized_owner, "access": "owned",
            **({"relocated": True} if session.get("_relocated") else {})}


def _enrollment_table(db):
    db.execute("""CREATE TABLE IF NOT EXISTS supervision_grants (
        grant_id TEXT PRIMARY KEY, session_id TEXT NOT NULL, owner TEXT NOT NULL,
        workspace TEXT NOT NULL, project_id TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0,
        owner_snapshot TEXT NOT NULL DEFAULT ''
    )""")
    if "owner_snapshot" not in {row[1] for row in db.execute("PRAGMA table_info(supervision_grants)")}:
        db.execute("ALTER TABLE supervision_grants ADD COLUMN owner_snapshot TEXT NOT NULL DEFAULT ''")


def _owner_snapshot(session):
    # There is no OpenCode owner-transfer primitive. Preserve the existing
    # metadata/parent identity exactly; never rewrite it to impersonate ownership.
    snapshot = json.dumps({"metadata": session.get("metadata"), "parentID": session.get("parentID")},
                          sort_keys=True, separators=(",", ":"))
    _require(len(snapshot) <= 16000, "owner metadata exceeds enrollment bound")
    return snapshot


def enrollment_row(db, grant_id, authorized_owner, workspace):
    """Resolve only a live local grant; caller never supplies a session ID."""
    _require(isinstance(grant_id, str) and re.fullmatch(r"grant_[0-9a-f]{32}", grant_id),
             "invalid enrollment identity")
    _enrollment_table(db)
    row = db.execute("SELECT session_id,owner,workspace,project_id,revoked,owner_snapshot FROM supervision_grants WHERE grant_id=?",
                     (grant_id,)).fetchone()
    _require(row is not None and not row[4] and bool(row[5]), "enrollment missing or revoked")
    _identity(row[0], authorized_owner, workspace)
    _require(row[1] == authorized_owner and row[2] == str(workspace),
             "enrollment owner or workspace mismatch")
    return row


def grant_enrollment(db, client, session_id, authorized_owner, workspace, *, local_admin_grant):
    """LOCAL ADMIN ONLY: persist an explicit selected-session read-only grant.

    The trusted local grant is exactly {session_id, owner, workspace}; no wildcard
    or owner-label-only enrollment. This function must not be an MCP tool.
    Transactions/commit and private file permissions belong to the caller.
    """
    workspace = _identity(session_id, authorized_owner, workspace)
    _require(local_admin_grant == {"session_id": session_id, "owner": authorized_owner,
                                  "workspace": workspace}, "explicit local admin grant required")
    session = _session(client, session_id, workspace)
    project = session.get("projectID")
    _require(isinstance(project, str) and bool(project), "verified project identity required")
    _enrollment_table(db)
    grant_id = "grant_" + secrets.token_hex(16)
    db.execute("INSERT INTO supervision_grants(grant_id,session_id,owner,workspace,project_id,revoked,owner_snapshot) VALUES(?,?,?,?,?,0,?)",
               (grant_id, session_id, authorized_owner, workspace, project, _owner_snapshot(session)))
    return {"grant_id": grant_id, "session": session_id, "owner": authorized_owner,
            "access": "enrolled_read_only", "capabilities": ["read"]}


def revoke_enrollment(db, grant_id):
    """LOCAL ADMIN ONLY. Revoke without touching the OpenCode session/owner."""
    _enrollment_table(db)
    db.execute("UPDATE supervision_grants SET revoked=1 WHERE grant_id=?", (grant_id,))


def _enrolled(db, client, grant_id, authorized_owner, workspace):
    row = enrollment_row(db, grant_id, authorized_owner, workspace)
    session = _session(client, row[0], row[2])
    _require(session.get("projectID") == row[3], "enrollment project identity mismatch")
    _require(_owner_snapshot(session) == row[5], "existing session owner metadata changed")
    return session


def enrolled_result(db, client, grant_id, authorized_owner, workspace, **bounds):
    """Read a locally enrolled existing session. Never adopt or mutate its owner."""
    session = _enrolled(db, client, grant_id, authorized_owner, workspace)
    result = _observe(client, session, "unknown", **bounds)
    _enrolled(db, client, grant_id, authorized_owner, workspace)
    return {**result, "grant_id": grant_id, "owner": authorized_owner,
            "access": "enrolled_read_only"}


RESUME_TEXT = ("Workrelay: the server restarted and interrupted child session(s) of this task: {children}. "
               "Re-check their state and resume or re-dispatch the interrupted work; do not repeat completed steps.")


def _resume_state(path):
    path = Path(path)
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return {"sent": {}, "resumed": {}}
    if not (isinstance(data, dict) and isinstance(data.get("sent"), dict)):
        return {"sent": {}, "resumed": {}}
    if not isinstance(data.get("resumed"), dict):
        data["resumed"] = {}
    return data


def _child_idle(child):
    """The child's native ``time.idle``: set when a drain ends (with ``outcome``),
    so it identifies one interruption. Unlike ``time.updated`` it does not move
    while a re-dispatched child is running again with the stale outcome."""
    idle = (child.get("time") or {}).get("idle") if isinstance(child.get("time"), dict) else None
    return idle if type(idle) is int and idle >= 0 else None


def resumed_marker(state, root, child):
    """(found, idle_at_resume) for one child of ``root``. Per-session resumed
    markers live in ``state["resumed"][root][child]`` (the child's native
    ``time.idle`` -- the interruption itself -- when its resume was sent, or
    None). 0.6.1 markers hold ``time.updated``, which is >= that interruption's
    idle, so they compare the same way. 0.6.0 state files only have ``sent``
    records (without ``sent_at``); a child named there counts as resumed
    (marker None). A record with ``sent_at`` (0.6.2+) always wrote markers, so
    it never stands in for one that was dropped with a lost send.
    The guarded transport applies the same rule to the same file."""
    markers = state.get("resumed", {}).get(root)
    if isinstance(markers, dict) and child in markers:
        value = markers[child]
        return True, value if type(value) is int else None
    for key, record in state.get("sent", {}).items():
        if (isinstance(key, str) and key.endswith(":" + root) and isinstance(record, dict) and
                type(record.get("sent_at")) is not int and
                isinstance(record.get("children"), list) and child in record["children"]):
            return True, None
    return False, None


def already_resumed(state, root, child):
    """True when this interruption of ``child`` (a native child session dict)
    was already resumed: a marker exists and the child has not been interrupted
    again since (a later re-interruption has a newer ``time.idle`` and is
    resumed again; a child merely running again keeps its old idle)."""
    found, marker = resumed_marker(state, root, child["id"])
    if not found:
        return False
    current = _child_idle(child)
    return marker is None or current is None or current <= marker


# A recorded resume send older than this that the root still has not consumed
# is treated as lost (e.g. accepted, then a second restart before the root ran):
# the root is no longer ``resume_pending``, the children that send named no
# longer count as resumed (``lost_resume``), and the root is resumed again.
RESUME_PENDING_LIMIT_SECONDS = 900
# A root drain that ended ``interrupted`` within this long after the send was
# cut off, possibly while handling the message: the send is lost at once. An
# interruption later than that is about other work; the send was consumed.
RESUME_CUT_OFF_WINDOW_SECONDS = 6 * 3600


def _latest_send(state, root):
    """The newest ``sent`` record to ``root`` that has ``sent_at`` (0.6.2+)."""
    latest = None
    for key, record in state.get("sent", {}).items():
        if (isinstance(key, str) and key.endswith(":" + root) and isinstance(record, dict) and
                type(record.get("sent_at")) is int and (latest is None or record["sent_at"] > latest["sent_at"])):
            latest = record
    return latest


def _cut_off(record, session):
    """The root's last drain ended ``interrupted`` (typically by a second
    restart) at or after this send and at most ``RESUME_CUT_OFF_WINDOW_SECONDS``
    later, possibly while handling the message: no evidence that its children
    were taken care of. A deliberate interrupt looks the same: the root may
    then get one more resume message, which asks it to re-check state first.
    A root cut off later than that in one continuous drain counts as having
    consumed the send; children interrupted again have a newer idle time and
    are still resumed."""
    idle = _child_idle(session) if isinstance(session, dict) else None
    return (idle is not None and session.get("outcome") == "interrupted" and
            record["sent_at"] <= idle <= record["sent_at"] + RESUME_CUT_OFF_WINDOW_SECONDS * 1000)


def _consumed(record, session):
    """The root's last drain ended at or after this send (native ``time.idle``)
    and was not cut off (``_cut_off``)."""
    idle = _child_idle(session) if isinstance(session, dict) else None
    return idle is not None and idle >= record["sent_at"] and not _cut_off(record, session)


def lost_resume(state, root, session, *, now_ms=None, limit_seconds=RESUME_PENDING_LIMIT_SECONDS):
    """The latest send to ``root`` when it is lost, else None: the root was cut
    off after it (``_cut_off``; lost at once), or it is older than
    ``limit_seconds`` and never consumed (``_consumed``). The caller must have
    checked that the root is not running. That check relies on OpenCode listing
    a root blocked on a permission ask as running in ``/api/session/active``
    (a tool waits on an ask only inside a running execution); it is assumed,
    not verified, here. The guarded transport and the notifier apply the same
    rule (session_notify.mjs lostResume)."""
    record = _latest_send(state, root)
    if record is None or _consumed(record, session):
        return None
    if _cut_off(record, session):
        return record
    now_ms = int(time.time() * 1000) if now_ms is None else now_ms
    return record if now_ms - record["sent_at"] > limit_seconds * 1000 else None


def _attempt(record):
    value = record.get("attempt") if isinstance(record, dict) else None
    return value if type(value) is int and value >= 1 else 1


def pending_resume(state, root, session, *, now_ms=None, limit_seconds=RESUME_PENDING_LIMIT_SECONDS):
    """True when an earlier resume message to ``root`` has not been consumed
    yet: a recorded send (``sent_at``, local ms before the POST) and no root
    drain has ended since. A send the root was cut off after (``_cut_off``) is
    not pending but lost. Only records with ``sent_at`` (0.6.2+) count; older
    records cannot be judged.
    A send older than ``limit_seconds`` (at ``now_ms``, default the current
    time) no longer counts as pending: the root is resumed again."""
    record = _latest_send(state, root)
    if record is None:
        return False
    now_ms = int(time.time() * 1000) if now_ms is None else now_ms
    return (now_ms - record["sent_at"] <= limit_seconds * 1000 and
            not _consumed(record, session) and not _cut_off(record, session))


def _running(active, sid):
    entry = active.get(sid)
    return isinstance(entry, dict) and entry.get("type") == "running"


def _save_resume_state(path, state):
    import os
    path = Path(path)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as handle:
        json.dump(state, handle, sort_keys=True)
    os.replace(tmp, path)


def resume_message_id(restart_id, root, attempt=1):
    """Deterministic per (restart, root, attempt): a POST re-sent after a
    timeout is the same native message, never a second resume. ``attempt``
    grows only when the same restart re-sends a lost resume (which must be a
    new native message). The guarded transport recomputes and requires exactly
    this ID."""
    import hashlib
    suffix = f"\0{attempt}" if attempt > 1 else ""
    return "msg_" + hashlib.sha256(f"{restart_id}\0{root}{suffix}".encode()).hexdigest()[:32]


# Per-root statuses. OK statuses need no follow-up; the others make the CLI
# exit non-zero (see cli.resume_exit_code).
# already_resumed: every currently interrupted child was resumed by an earlier
# run (any restart id). not_found: a ledger root the service no longer has.
# out_of_scope: a managed root from a rotated binding or a directory no longer
# allowed (control() would refuse it too); nothing is sent.
# root_running: the root is running now (/api/session/active); a resume would
# queue behind it and land late. resume_pending: an earlier resume message to
# this root has not been consumed yet (within RESUME_PENDING_LIMIT_SECONDS of
# the send). children_running: every interrupted
# child is running again (re-dispatched; its outcome is stale until it idles).
RESUME_OK = frozenset({"resumed", "already_sent", "already_resumed", "no_interrupted_children", "not_owned",
                       "not_found", "out_of_scope", "root_running", "resume_pending", "children_running"})


def _failure_status(exc, default):
    reason = getattr(exc, "transport_reason", None)
    if reason == "scope_denied":
        return "scope_denied"
    if reason == "service_unavailable":
        return "service_unavailable"
    return default


def _root_owned(data, root, owner, managed=None):
    """True only when OpenCode metadata proves the root belongs to this caller:
    the bridge owner label for a legacy ledger task, or the exact managed
    binding/operation recorded in the managed-control ledger."""
    metadata = data.get("metadata") if isinstance(data, dict) else None
    if not (isinstance(data, dict) and data.get("id") == root and isinstance(metadata, dict)) or data.get("parentID"):
        return False
    if managed is not None:
        binding, operation = managed
        return metadata.get("workrelayBinding") == binding and metadata.get("workrelayOperation") == operation
    return (isinstance(metadata.get("agentComputerBridge"), str) and
            metadata.get("agentComputerBridgeOwner") == owner)


def resume_interrupted_roots(client, root_ids, state_path, *, restart_id, owner=None, text=RESUME_TEXT,
                             managed_roots=None, admit=None, in_scope=None,
                             pending_limit_seconds=RESUME_PENDING_LIMIT_SECONDS):
    """After a restart, send ONE resume message to each root with interrupted children.

    Only children that are interrupted now AND were not already resumed (by
    any earlier run, whatever its restart id) are named; a root whose
    interrupted children were all resumed before reports ``already_resumed``
    and gets nothing. Per-child markers persist in ``state_path["resumed"]``.
    Idempotent per (restart_id, root): a send is recorded in the private
    ``state_path`` JSON file only AFTER the POST succeeds (a failed POST is
    retried by a re-run, with the same deterministic message ID). An exclusive
    ``state_path + ".lock"`` flock covers the whole read-check-send-save so
    concurrent runs never double-send. With ``owner``, legacy roots whose
    session metadata does not name that owner are skipped. ``managed_roots``
    maps managed session IDs to their ledger (binding, operation); those roots
    are always verified against that exact metadata. ``admit(session_or_None,
    managed)`` runs the pre-POST admission/attestation and raises to refuse.
    ``in_scope(session_or_None, managed)`` (managed roots; called before the
    probe with None, then with the probed session) returns False for a root the
    current managed authority no longer covers -> ``out_of_scope``.
    Only direct children (parentID filter, newest 50) are inspected. One
    root's failure never aborts the batch. Sessions listed as running by
    ``/api/session/active`` (read once per root) are never prompted about: a
    running root -> ``root_running``; a running child keeps its stale
    ``interrupted`` outcome but is not named. A probed root with an earlier
    resume it has not consumed yet -> ``resume_pending``, for at most
    ``pending_limit_seconds`` after that send; past it, or at once when the
    root was cut off after the send, the send is treated as lost
    (``lost_resume``): the children it named count as not resumed and the root
    is resumed again, also under the same restart id once
    ``pending_limit_seconds`` have passed (then with the next attempt number in
    the message ID; before that a re-run is ``already_sent``). Without a
    probed session (no ``owner``, unmanaged) consumption cannot be judged and a
    sent root stays sent.
    Returns one result per root: resumed | already_sent | already_resumed
    | no_interrupted_children | children_running | root_running | resume_pending
    | not_owned | not_found | out_of_scope | probe_failed | active_failed | list_failed | admission_denied | send_failed
    | scope_denied | service_unavailable.
    """
    import fcntl
    import os
    managed_roots = managed_roots or {}
    _require(isinstance(restart_id, str) and re.fullmatch(r"[A-Za-z0-9._:-]{1,80}", restart_id),
             "invalid restart identity")
    _require(owner is None or isinstance(owner, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,100}", owner),
             "invalid authorized owner")
    for root in root_ids:
        _require(isinstance(root, str) and re.fullmatch(r"ses[A-Za-z0-9_-]{1,160}", root), "invalid session identity")
    lock_fd = os.open(str(state_path) + ".lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        state = _resume_state(state_path)
        results = []
        for root in root_ids:
            key = f"{restart_id}:{root}"
            managed = managed_roots.get(root)
            kind = {"kind": "managed" if managed is not None else "legacy"}
            latest = _latest_send(state, root)
            expired = latest is not None and int(time.time() * 1000) - latest["sent_at"] > pending_limit_seconds * 1000
            if key in state["sent"] and not (expired and (owner is not None or managed is not None)):
                results.append({"session": root, "status": "already_sent", **kind})
                continue
            session = None
            if managed is not None and in_scope is not None:
                # Before any probe: a rotated binding's root is out of scope
                # (the guard would refuse the probe itself).
                try:
                    scoped = in_scope(None, managed)
                except Exception as exc:
                    results.append({"session": root, "status": _failure_status(exc, "probe_failed"), **kind})
                    continue
                if not scoped:
                    results.append({"session": root, "status": "out_of_scope", **kind})
                    continue
            if owner is not None or managed is not None:
                try:
                    envelope = client.request("GET", f"/api/session/{root}")
                except Exception as exc:
                    status = _failure_status(exc, "probe_failed")
                    results.append({"session": root, "status": status, **kind})
                    continue
                if envelope is None:
                    # The service answered 404: a ledger row outliving its session.
                    results.append({"session": root, "status": "not_found", **kind})
                    continue
                session = envelope.get("data") if isinstance(envelope, dict) else None
                if not _root_owned(session, root, owner, managed):
                    results.append({"session": root, "status": "not_owned", **kind})
                    continue
                if managed is not None and in_scope is not None and not in_scope(session, managed):
                    results.append({"session": root, "status": "out_of_scope", **kind})
                    continue
            try:
                envelope = client.request("GET", "/api/session/active")
                active = envelope.get("data") if isinstance(envelope, dict) else None
                _require(isinstance(active, dict) and len(active) <= 10000, "active sessions unavailable")
            except Exception as exc:
                results.append({"session": root, "status": _failure_status(exc, "active_failed"), **kind})
                continue
            if _running(active, root):
                results.append({"session": root, "status": "root_running", **kind})
                continue
            if session is not None and pending_resume(state, root, session,
                                                          limit_seconds=pending_limit_seconds):
                results.append({"session": root, "status": "resume_pending", **kind})
                continue
            lost = (lost_resume(state, root, session, limit_seconds=pending_limit_seconds)
                    if session is not None else None)
            if key in state["sent"] and lost is None:
                results.append({"session": root, "status": "already_sent", **kind})
                continue
            # A lost send resumed nobody: the children it named are judged
            # without its markers. The file only changes once a re-send succeeds.
            lost_children = set(lost["children"]) if lost and isinstance(lost.get("children"), list) else set()
            try:
                page = client.request("GET", "/api/session?" + urlencode({"parentID": root, "limit": 50, "order": "desc"}))
                data = page.get("data") if isinstance(page, dict) else None
                _require(isinstance(data, list) and len(data) <= 50, "child session page unavailable")
            except Exception as exc:
                results.append({"session": root, "status": _failure_status(exc, "list_failed"), **kind})
                continue
            interrupted, idle_at, previously, running = [], {}, [], []
            for child in data:
                if (isinstance(child, dict) and child.get("parentID") == root and isinstance(child.get("id"), str) and
                        re.fullmatch(r"ses[A-Za-z0-9_-]{1,160}", child["id"]) and child.get("outcome") == "interrupted" and
                        child["id"] not in interrupted and child["id"] not in previously and child["id"] not in running):
                    if _running(active, child["id"]):
                        running.append(child["id"])
                    elif child["id"] not in lost_children and already_resumed(state, root, child):
                        previously.append(child["id"])
                    else:
                        interrupted.append(child["id"])
                        idle_at[child["id"]] = _child_idle(child)
            interrupted = interrupted[:10]
            extra = {**({"already_resumed_children": previously[:10]} if previously else {}),
                     **({"running_children": running[:10]} if running else {})}
            if not interrupted:
                if running and not previously:
                    results.append({"session": root, "status": "children_running", **extra, **kind})
                elif previously:
                    results.append({"session": root, "status": "already_resumed", **extra, **kind})
                else:
                    results.append({"session": root, "status": "no_interrupted_children", **kind})
                continue
            if admit is not None:
                try:
                    admit(session, managed)
                except Exception as exc:
                    code = getattr(exc, "denial_code", None)
                    status = _failure_status(exc, "admission_denied")
                    results.append({"session": root, "status": status, "interrupted_children": interrupted, **kind,
                                    **({"denial_code": code} if isinstance(code, str) else {})})
                    continue
            attempt = _attempt(state["sent"][key]) + 1 if key in state["sent"] else 1
            mid = resume_message_id(restart_id, root, attempt)
            sent_at = int(time.time() * 1000)
            try:
                client.request("POST", f"/api/session/{root}/prompt",
                               {"id": mid, "text": text.format(children=", ".join(interrupted))})
            except Exception as exc:
                # Not recorded: a re-run of the same restart retries this root
                # with the same message ID.
                results.append({"session": root, "status": _failure_status(exc, "send_failed"),
                                "interrupted_children": interrupted, **kind})
                continue
            state["sent"][key] = {"message_id": mid, "children": interrupted, "sent_at": sent_at,
                                  **({"attempt": attempt} if attempt > 1 else {})}
            markers = state["resumed"].setdefault(root, {})
            for child in lost_children:
                markers.pop(child, None)
            for child in interrupted:
                markers[child] = idle_at[child]
            _save_resume_state(state_path, state)
            results.append({"session": root, "status": "resumed", "message_id": mid, "interrupted_children": interrupted,
                            **extra, **kind})
        return results
    finally:
        os.close(lock_fd)
