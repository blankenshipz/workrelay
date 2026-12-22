"""Private SQLite backing for oidc-provider's adapter interface.

Only the locally spawned Node issuer may call this stdin JSON IPC. This module
does not expose OAuth endpoints or create accounts. Never echo records/errors.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
import time
from urllib.parse import quote

MAX_RECORDS = 4096
MAX_PAYLOAD_BYTES = 32 * 1024 * 1024
PURGE_BATCH = 16
# At most 128 expired records (32 MiB of existing payload) can be removed in
# one transaction. More legacy expired records are reclaimed on later calls.
MAX_PURGE_BATCHES = 8
MAX_SQLITE_BYTES = 96 * 1024 * 1024
WRITE_ADMISSION_BYTES = 48 * 1024 * 1024
WAL_CHECKPOINT_BYTES = 8 * 1024 * 1024
# A consumed record is kept only long enough for the provider to detect a
# replay of the same token (and revoke its family). Keeping it until chain
# expiry filled MAX_RECORDS: one client rotating every 300 s for 14 days
# leaves ~4000 consumed RefreshToken rows. A replay after this window gets an
# ordinary invalid_grant (record absent) instead of a family revocation.
CONSUMED_RETENTION_SECONDS = 3600
# Whole-command budget (all attempts and SQLite lock waits). Must stay below
# STORE_KILL_MS in oidc_adapter.mjs (10 s, which also covers interpreter
# startup), so a contended call ends here as "busy" and is never SIGKILLed
# in the middle of a retry.
BUDGET_SECONDS = 8.0
TRANSIENT_ATTEMPTS = 3
# Closed failure reasons, the only detail ever written to stderr.
REASONS = ("dir_not_private", "file_not_private", "busy", "too_large", "invalid")


class StoreError(ValueError):
    """Private storage refusal carrying one closed reason, never record data."""

    def __init__(self, reason="invalid"):
        super().__init__("private issuer storage unavailable")
        self.reason = reason if reason in REASONS else "invalid"


def failure_reason(error):
    """Closed reason for any exception; never derived text."""
    if isinstance(error, StoreError):
        return error.reason
    if isinstance(error, sqlite3.OperationalError):
        code = getattr(error, "sqlite_errorcode", None)  # Python >= 3.11
        if code is None:
            return "busy" if re.search(r"\b(locked|busy)\b", str(error)) else "invalid"
        return "busy" if code & 0xFF in (5, 6) else "invalid"  # SQLITE_BUSY, SQLITE_LOCKED
    return "invalid"


def storage_bytes(db):
    base = Path(db.execute("PRAGMA database_list").fetchone()[2])
    total = 0
    wal = 0
    for suffix in ("", "-wal", "-shm"):
        entry = lstat_present(Path(str(base) + suffix))
        if entry is not None:
            require_private_file(entry)
            total += entry.st_size
            if suffix == "-wal":
                wal = entry.st_size
    return total, wal


def require(ok, reason="invalid"):
    if not ok:
        raise StoreError(reason)


def require_private_file(entry):
    require(stat.S_ISREG(entry.st_mode) and entry.st_uid == os.getuid() and
            not entry.st_mode & 0o077, "file_not_private")


def lstat_present(path):
    """lstat, or None when the file does not exist (or vanished meanwhile).

    SQLite deletes -wal/-shm when the last connection closes. Another issuer
    process can do that between an exists() and an lstat(); that is absence,
    not a storage failure (it surfaced as a 500 on a concurrent refresh).
    """
    try:
        return path.lstat()
    except FileNotFoundError:
        return None


def check_file(file):
    entry = lstat_present(file)
    if entry is not None:
        require_private_file(entry)
    return entry


def store_path(directory):
    """Database path after checking the directory, its ancestors and the files."""
    root = Path(directory).expanduser()
    require(root.is_absolute())
    require(not root.is_symlink(), "dir_not_private")
    info = root.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077,
            "dir_not_private")
    # SQLite opens its DB and -wal/-shm files by pathname on this macOS runtime.
    # Refuse every attacker-writable ancestor; only root-owned system symlinks
    # (e.g. macOS /var -> /private/var) may appear in the caller's path.
    for component in (root, *root.parents):
        node = component.lstat()
        if stat.S_ISLNK(node.st_mode):
            require(node.st_uid == 0, "dir_not_private")
        else:
            require(stat.S_ISDIR(node.st_mode) and node.st_uid in (0, os.getuid()) and
                    not node.st_mode & 0o022, "dir_not_private")
    resolved = root.resolve(strict=True)
    for component in (resolved, *resolved.parents):
        node = component.lstat()
        require(stat.S_ISDIR(node.st_mode) and node.st_uid in (0, os.getuid()) and
                not node.st_mode & 0o022, "dir_not_private")
    path = root / "issuer.sqlite"
    for name in (path, Path(str(path) + "-wal"), Path(str(path) + "-shm")):
        check_file(name)
    return path


def set_busy_timeout(db, seconds):
    db.execute(f"PRAGMA busy_timeout={max(1, int(seconds * 1000))}")


def connect_readonly(directory, busy_seconds=BUDGET_SECONDS):
    """Read-only connection for metadata queries, or None when no store exists.

    Never creates the database or schema, and takes no write lock, so it does
    not queue behind token writes.
    """
    path = store_path(directory)
    if lstat_present(path) is None:
        return None
    old = os.umask(0o077)  # SQLite may have to create the -shm index
    try:
        db = sqlite3.connect(f"file:{quote(str(path))}?mode=ro", uri=True,
                             timeout=busy_seconds, isolation_level=None)
        try:
            db.execute("SELECT count(*) FROM sqlite_master").fetchone()  # opens -wal/-shm now
        except BaseException:
            db.close()
            raise
    finally:
        os.umask(old)
    return db


def connect(directory, busy_seconds=BUDGET_SECONDS):
    path = store_path(directory)
    old = os.umask(0o077)
    try:
        db = sqlite3.connect(path, timeout=busy_seconds, isolation_level=None)
    finally:
        os.umask(old)
    try:
        prepare(db, path)
    except BaseException:
        db.close()
        raise
    return db


def prepare(db, path):
    check_file(path)
    db.execute("PRAGMA journal_mode=WAL")
    check_file(Path(str(path) + "-wal"))
    check_file(Path(str(path) + "-shm"))
    require(storage_bytes(db)[0] <= MAX_SQLITE_BYTES, "too_large")
    db.execute("""CREATE TABLE IF NOT EXISTS records (
        model TEXT NOT NULL, id TEXT NOT NULL, payload TEXT NOT NULL,
        expires INTEGER, uid TEXT, user_code TEXT, PRIMARY KEY(model,id))""")
    db.execute("CREATE INDEX IF NOT EXISTS records_uid ON records(model,uid)")
    db.execute("CREATE INDEX IF NOT EXISTS records_user_code ON records(model,user_code)")
    db.execute("""CREATE TABLE IF NOT EXISTS admission (
        source TEXT PRIMARY KEY, window INTEGER NOT NULL, attempts INTEGER NOT NULL)""")


NO_CHAIN = {"refresh_expires": None, "grant_expires": None, "chain": None}


def chain_expiry(db, now):
    """Expiry metadata of the active refresh chain: a plain read, no purge.

    Metadata only (two epoch seconds and an opaque chain key), never ids or
    payload fields: the most recently issued unconsumed refresh token (the
    active chain head) and its grant's expiry.
    """
    # This check doubles as the store's health probe: a store past the write
    # admission limit refuses every token write. The WAL is left out because
    # the next write checkpoints it.
    size, wal = storage_bytes(db)
    require(size - wal <= WRITE_ADMISSION_BYTES, "too_large")
    answer = dict(NO_CHAIN)
    db.execute("BEGIN")  # deferred: one consistent snapshot, no write lock
    try:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='records'").fetchone():
            return answer  # another process is still creating the schema
        head = None
        for content, expires in db.execute(
                """SELECT payload,expires FROM records WHERE model='RefreshToken'
                AND (expires IS NULL OR expires>?)""", (now,)):
            value = json.loads(content)
            iat = value.get("iat")
            if "consumed" in value or type(iat) is not int:
                continue
            if head is None or iat > head[0]:
                head = (iat, value.get("grantId"), value.get("iiat"), expires)
        if head is None:
            return answer
        _, grant, first_issued, answer["refresh_expires"] = head
        if isinstance(grant, str) and 0 < len(grant) <= 256:
            # Opaque dedup key for the expiry watch: a truncated hash, never
            # the grant id itself. iiat (the chain's first issue, unchanged by
            # rotation) tells apart two live chains under one grant.
            key = "workrelay-chain:" + grant + (f":{first_issued}" if type(first_issued) is int else "")
            answer["chain"] = hashlib.sha256(key.encode()).hexdigest()[:16]
            row = db.execute("SELECT expires FROM records WHERE model='Grant' AND id=? AND (expires IS NULL OR expires>?)",
                             (grant, now)).fetchone()
            # A missing grant means the chain is already unusable.
            answer["grant_expires"] = row[0] if row else now
        return answer
    finally:
        db.execute("ROLLBACK")  # nothing was written


def validate(command):
    require(isinstance(command, dict))
    model, action = command.get("model"), command.get("action")
    require(isinstance(model, str) and re.fullmatch(r"[A-Za-z]{2,80}", model))
    require(action in ("upsert", "find", "findByUid", "findByUserCode", "consume", "destroy", "revokeByGrantId", "admit", "expiry"))
    require(action != "expiry" or model == "RefreshToken")
    return model, action


def execute(db, command, now=None):
    model, action = validate(command)
    now = int(time.time()) if now is None else now
    if action == "expiry":
        return chain_expiry(db, now)
    size, wal = storage_bytes(db)
    if wal > WAL_CHECKPOINT_BYTES:
        busy = db.execute("PRAGMA busy_timeout").fetchone()[0]
        db.execute("PRAGMA busy_timeout=100")
        try:
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        finally:
            db.execute(f"PRAGMA busy_timeout={busy}")
        size, _ = storage_bytes(db)
    require(size <= WRITE_ADMISSION_BYTES, "too_large")
    db.execute("BEGIN IMMEDIATE")
    quota_denied = False
    try:
        require(storage_bytes(db)[0] <= WRITE_ADMISSION_BYTES, "too_large")
        # A bounded batch on every request prevents old OAuth artifacts from
        # accumulating forever. The writer lock serializes this and admission
        # across all issuer processes, including after restarts.
        def purge():
            return db.execute("""DELETE FROM records WHERE rowid IN (
                SELECT rowid FROM records WHERE expires IS NOT NULL AND expires<=? LIMIT ?)""",
                              (now, PURGE_BATCH)).rowcount

        if action != "admit":
            purge()
        if action == "admit":
            source = command.get("id")
            require(source in ("127.0.0.1", "::1"))
            kind = command.get("kind", "authorization")
            # Distinct bounded budgets let a burst of discovery/revocation
            # traffic consume neither login nor a pending code exchange.
            limits = {
                "authorization": (32, 24),
                "interaction": (64, 48),
                "token": (48, 36),
                "revocation": (24, 16),
                "discovery": (120, 96),
            }
            require(kind in limits)
            global_key = "global" if kind == "authorization" else "global:" + kind
            remote_key = source if kind == "authorization" else kind + ":" + source
            window = now // 60
            db.execute("DELETE FROM admission WHERE window<?", (window,))
            db.execute("""INSERT INTO admission(source,window,attempts) VALUES(?,?,1)
                ON CONFLICT(source) DO UPDATE SET window=excluded.window,
                attempts=CASE WHEN admission.window=excluded.window THEN admission.attempts+1 ELSE 1 END""", (global_key, window))
            db.execute("""INSERT INTO admission(source,window,attempts) VALUES(?,?,1)
                ON CONFLICT(source) DO UPDATE SET window=excluded.window,
                attempts=CASE WHEN admission.window=excluded.window THEN admission.attempts+1 ELSE 1 END""", (remote_key, window))
            global_count = db.execute("SELECT attempts FROM admission WHERE source=?", (global_key,)).fetchone()[0]
            remote_count = db.execute("SELECT attempts FROM admission WHERE source=?", (remote_key,)).fetchone()[0]
            global_limit, remote_limit = limits[kind]
            answer = global_count <= global_limit and remote_count <= remote_limit
        elif action == "upsert":
            identifier, payload, lifetime = (command.get(k) for k in ("id", "payload", "expiresIn"))
            require(isinstance(identifier, str) and 0 < len(identifier) <= 256 and
                    isinstance(payload, dict) and
                    (lifetime is None or (type(lifetime) is int and 0 < lifetime <= 31536000)))
            content = json.dumps(payload, separators=(",", ":"))
            content_bytes = len(content.encode())
            require(content_bytes <= 262144)
            for attempt in range(MAX_PURGE_BATCHES):
                existing = db.execute("SELECT length(CAST(payload AS BLOB)) FROM records WHERE model=? AND id=?",
                                      (model, identifier)).fetchone()
                count, used = db.execute("SELECT count(*),coalesce(sum(length(CAST(payload AS BLOB))),0) FROM records").fetchone()
                if (count + (existing is None) <= MAX_RECORDS and
                        used - (existing[0] if existing else 0) + content_bytes <= MAX_PAYLOAD_BYTES):
                    break
                if attempt + 1 == MAX_PURGE_BATCHES or not purge():
                    quota_denied = True
                    break
            if not quota_denied:
                db.execute("""INSERT INTO records VALUES(?,?,?,?,?,?) ON CONFLICT(model,id) DO UPDATE SET
                    payload=excluded.payload,expires=excluded.expires,uid=excluded.uid,user_code=excluded.user_code""",
                    (model, identifier, content, now + lifetime if lifetime is not None else None,
                     payload.get("uid"), payload.get("userCode")))
            answer = None
        elif action in ("find", "findByUid", "findByUserCode"):
            field = {"find": "id", "findByUid": "uid", "findByUserCode": "user_code"}[action]
            identifier = command.get("id")
            require(isinstance(identifier, str) and 0 < len(identifier) <= 256)
            row = db.execute(f"SELECT payload FROM records WHERE model=? AND {field}=? AND (expires IS NULL OR expires>?)",
                             (model, identifier, now)).fetchone()
            answer = json.loads(row[0]) if row else None
        elif action == "consume":
            identifier = command.get("id")
            require(isinstance(identifier, str) and 0 < len(identifier) <= 256)
            row = db.execute("SELECT payload FROM records WHERE model=? AND id=? AND (expires IS NULL OR expires>?)",
                             (model, identifier, now)).fetchone()
            value = json.loads(row[0]) if row else None
            if model == "RefreshToken" and (value is None or "consumed" in value):
                # Concurrent requests can both find an unused token before either
                # consumes it. This is a protocol replay, not a storage outage.
                # Match the provider's replay revocation in this same transaction.
                # Deleting Grant also invalidates any late-saved successor; never
                # revive the old grant or permit two successful consumers.
                if value is not None:
                    grant = value.get("grantId")
                    require(isinstance(grant, str) and 0 < len(grant) <= 256)
                    db.execute("DELETE FROM records WHERE model='Grant' AND id=?", (grant,))
                    for record_model, record_id, content in db.execute(
                            "SELECT model,id,payload FROM records").fetchall():
                        if json.loads(content).get("grantId") == grant:
                            db.execute("DELETE FROM records WHERE model=? AND id=?", (record_model, record_id))
                answer = {"error": "refresh_token_unavailable"}
            else:
                require(isinstance(value, dict) and "consumed" not in value)
                value["consumed"] = now
                db.execute("""UPDATE records SET payload=?,
                    expires=min(coalesce(expires, ?), ?) WHERE model=? AND id=?""",
                           (json.dumps(value, separators=(",", ":")),
                            now + CONSUMED_RETENTION_SECONDS, now + CONSUMED_RETENTION_SECONDS,
                            model, identifier))
                answer = None
        elif action == "destroy":
            db.execute("DELETE FROM records WHERE model=? AND id=?", (model, command.get("id")))
            answer = None
        else:
            grant = command.get("grantId")
            require(isinstance(grant, str) and 0 < len(grant) <= 256)
            # JSON payload is authoritative; do not match substrings from unrelated records.
            for identifier, content in db.execute("SELECT id,payload FROM records WHERE model=?", (model,)).fetchall():
                if json.loads(content).get("grantId") == grant:
                    db.execute("DELETE FROM records WHERE model=? AND id=?", (model, identifier))
            answer = None
        db.execute("COMMIT")
    except Exception:
        db.execute("ROLLBACK")
        raise
    # Commit the bounded expired-record cleanup even on quota denial; a legacy
    # over-quota database can then recover across repeated requests/restarts.
    require(not quota_denied, "too_large")
    return answer


def run(directory, command, attempts=TRANSIENT_ATTEMPTS, sleep=time.sleep, budget=BUDGET_SECONDS):
    """connect + execute, retrying only transient SQLite contention.

    execute() runs in one IMMEDIATE transaction and rolls back on any error, so
    a failed attempt changed nothing and retrying it cannot consume a refresh
    token twice. Policy/validation failures (ValueError) are never retried.
    All attempts and their lock waits share `budget` seconds.
    """
    _, action = validate(command)
    deadline = time.monotonic() + budget
    for attempt in range(attempts):
        db = None
        attempt_deadline = time.monotonic() + max(0, deadline - time.monotonic()) / (attempts - attempt)
        try:
            wait = attempt_deadline - time.monotonic()
            db = connect_readonly(directory, wait) if action == "expiry" else connect(directory, wait)
            if db is None:
                return dict(NO_CHAIN)
            set_busy_timeout(db, attempt_deadline - time.monotonic())
            answer = execute(db, command)
        except (sqlite3.OperationalError, FileNotFoundError):
            pause = 0.05 * (attempt + 1)
            if attempt + 1 == attempts or time.monotonic() + pause >= deadline:
                raise
            sleep(pause)
            continue
        finally:
            if db is not None:
                try:
                    db.close()
                except sqlite3.Error:
                    pass  # committed already: never retry (would replay a consume)
        return answer


def main():
    try:
        require(len(sys.argv) == 2)
        raw = sys.stdin.buffer.read(300001)
        require(len(raw) <= 300000)
        text = raw.decode("utf-8")
        command, end = json.JSONDecoder().raw_decode(text)
        require(end == len(text))  # one complete framed command, no trailing data
        answer = run(sys.argv[1], command)
        print(json.dumps(answer, separators=(",", ":")))
        return 0
    except Exception as error:
        print(json.dumps({"error": "private issuer storage unavailable", "reason": failure_reason(error)},
                         separators=(",", ":")), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
