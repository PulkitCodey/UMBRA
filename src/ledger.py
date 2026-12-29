import contextlib, csv, gzip, hashlib, json, os, re, socket, sqlite3, time, urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(os.environ.get("CHANGELEDGER_HOME", r"C:\ChangeLedger"))
DEFAULTS = {"retention_days": 90, "max_rows": 200000, "webhook": "", "webhook_type": "ntfy",
            "notify_min_severity": 3, "cooldown_minutes": 30,
            "spool_limit": 500, "retry_base_seconds": 60, "forward_file": "",
            "ai_url": "http://127.0.0.1:11434/api/chat", "ai_model": "llama3.2"}
SEV = {1: "info", 2: "notice", 3: "warning", 4: "critical"}

MASK = "***REDACTED***"
REDACT = [(re.compile(p, re.I | re.S), r) for p, r in (
    (r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)", MASK),
    (r"\beyJ[\w-]+\.[\w-]+\.[\w-]+", MASK),                                        # JWT
    (r"(\b[a-z][\w+.-]*://[^\s/:@]+:)[^\s/@]+(?=@)", rf"\g<1>{MASK}"),             # URL password
    (r"(\b(?:authorization\s*:\s*)?(?:bearer|basic)\s+)[\w.~+/=-]{8,}", rf"\g<1>{MASK}"),
    (r"((?:password|passwd|pwd|secret|api[_-]?key|token|accountkey)[\"']?\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s;&\"']+)", rf"\g<1>{MASK}"),
    (r"((?:--?|/)(?:password|passwd|pwd|token|secret|api-?key)\s+)(\"[^\"]*\"|'[^']*'|[^\s;\"']+)", rf"\g<1>{MASK}"),
    (r"(\bnet1?(?:\.exe)?\"?\s+user\s+\S+\s+)(?![/*])[^\s;]+", rf"\g<1>{MASK}"),
    (r"(\baws_secret_access_key\s*[:=]\s*)[^\s;&\"']+", rf"\g<1>{MASK}"),
    (r"([?&](?:sig|code|auth|key|session(?:id)?|client_secret)=)[^&#\s;\"']+", rf"\g<1>{MASK}"),
    (r"(/pass(?:word)?:)(\"[^\"]*\"|[^\s;]+)", rf"\g<1>{MASK}"),                  # cmdkey, schtasks-style
    (r"(ConvertTo-SecureString\s+(?:-String\s+)?)('[^']*'|\"[^\"]*\")", rf"\g<1>{MASK}"),
    (r"\bAIza[\w-]{35}", MASK),
    (r"\b(gh[pousr]_|sk-|xox[baprs]-)[\w-]{10,}|\bAKIA[0-9A-Z]{16}\b", MASK),
)]

def redact(text):
    """Scrub secrets before storage or any outbound call."""
    for rx, repl in REDACT:
        text = rx.sub(repl, text)
    return text

@contextlib.contextmanager
def collector_lock():
    """OS-level lock: never goes stale, and is freed automatically if the process dies."""
    with open(ROOT / "collector.lock", "a+") as f:
        try:
            if os.name == "nt":
                import msvcrt
                f.seek(0); msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            yield False
        else:
            yield True   # closing the file releases the lock

def unspoof(value):
    """Stop text such as a web page title from posing as extra `name=value` fields."""
    return re.sub(r"; (?=\w+=)", ";  ", str(value or ""))

def now(): return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")

def config():
    p = ROOT / "config.json"
    return {**DEFAULTS, **(json.loads(p.read_text("utf-8-sig")) if p.exists() else {})}

def connect():
    db = sqlite3.connect(ROOT / "changes.db", timeout=30)
    db.row_factory = sqlite3.Row
    db.executescript("""
    PRAGMA journal_mode=WAL;
    CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, uid TEXT UNIQUE, ts TEXT, host TEXT,
      category TEXT, event_id INTEGER, severity INTEGER, summary TEXT, raw_ref TEXT);
    CREATE INDEX IF NOT EXISTS ix_ts ON events(ts);
    CREATE INDEX IF NOT EXISTS ix_cat ON events(category, ts);
    CREATE INDEX IF NOT EXISTS ix_eid ON events(event_id, ts);
    CREATE TABLE IF NOT EXISTS chain(seq INTEGER PRIMARY KEY, uid TEXT, digest TEXT, pruned INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS state(k TEXT PRIMARY KEY, v TEXT);
    CREATE INDEX IF NOT EXISTS ix_sev ON events(severity, ts);""")
    if not has_fts(db):
        try:                                  # trigram index: fast substring and path search
            db.executescript("""BEGIN IMMEDIATE;
            CREATE VIRTUAL TABLE IF NOT EXISTS fts USING fts5(summary, raw_ref, content='events', content_rowid='id', tokenize='trigram');
            CREATE TRIGGER IF NOT EXISTS fts_add AFTER INSERT ON events BEGIN
              INSERT INTO fts(rowid, summary, raw_ref) VALUES(new.id, new.summary, new.raw_ref); END;
            CREATE TRIGGER IF NOT EXISTS fts_del AFTER DELETE ON events BEGIN
              INSERT INTO fts(fts, rowid, summary, raw_ref) VALUES('delete', old.id, old.summary, old.raw_ref); END;
            CREATE TRIGGER IF NOT EXISTS fts_upd AFTER UPDATE ON events BEGIN
              INSERT INTO fts(fts, rowid, summary, raw_ref) VALUES('delete', old.id, old.summary, old.raw_ref);
              INSERT INTO fts(rowid, summary, raw_ref) VALUES(new.id, new.summary, new.raw_ref); END;
            INSERT INTO fts(fts) VALUES('rebuild');
            COMMIT;""")
        except sqlite3.OperationalError:      # old SQLite or busy database: search falls back to LIKE
            db.rollback()
    return db

def has_fts(db):
    return db.execute("SELECT 1 FROM sqlite_master WHERE name='fts'").fetchone() is not None

def add(db, ts, category, event_id, severity, summary, raw_ref, key=None):
    """Insert once. Returns True only for a new row."""
    uid = hashlib.sha256((key or f"{raw_ref}|{ts}|{event_id}").encode()).hexdigest()
    row = (uid, ts, socket.gethostname(), category, event_id, severity, summary[:8000], raw_ref)
    if db.execute("INSERT OR IGNORE INTO events VALUES(NULL,?,?,?,?,?,?,?,?)", row).rowcount != 1:
        return False
    db.execute("INSERT INTO chain(uid, digest) VALUES(?,?)", (uid, link(last_digest(db), row)))
    return True

def link(previous, row):
    return hashlib.sha256(json.dumps([previous, *row]).encode()).hexdigest()

def last_digest(db):
    r = db.execute("SELECT digest FROM chain ORDER BY seq DESC LIMIT 1").fetchone()
    return r[0] if r else ""

def verify(db):
    """Return a list of tampering problems; empty means the chain is intact."""
    problems, previous = [], ""
    for c in db.execute("SELECT * FROM chain ORDER BY seq"):
        row = db.execute("SELECT uid,ts,host,category,event_id,severity,summary,raw_ref FROM events WHERE uid=?", (c["uid"],)).fetchone()
        if row is None:
            if not c["pruned"]: problems.append(f"deleted: chain #{c['seq']}")
        elif link(previous, tuple(row)) != c["digest"]:
            problems.append(f"altered: chain #{c['seq']}")
        previous = c["digest"]
    for k, digest in db.execute("SELECT k, v FROM state WHERE k LIKE 'archive:%'"):
        path = ROOT / "archive" / k[8:]
        if not path.exists() or file_hash(path) != digest: problems.append(f"archive changed or missing: {k[8:]}")
    return problems

def file_hash(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def forward(db):
    """Append new events as NDJSON to `forward_file` (ideally on another machine)."""
    target = config()["forward_file"]
    if not target: return
    rows = db.execute("SELECT c.seq, c.digest, e.* FROM chain c JOIN events e USING(uid) WHERE c.seq>? ORDER BY c.seq",
                      (int(get(db, "forward:cursor") or 0),)).fetchall()
    if not rows: return
    try:
        with open(target, "a", encoding="utf-8") as f:
            f.writelines(json.dumps(dict(r)) + "\n" for r in rows)
    except OSError as e:
        print("forward failed:", type(e).__name__)
    else:
        put(db, "forward:cursor", rows[-1]["seq"])

def get(db, k):
    r = db.execute("SELECT v FROM state WHERE k=?", (k,)).fetchone()
    return r[0] if r else None

def put(db, k, v): db.execute("INSERT OR REPLACE INTO state VALUES(?,?)", (k, str(v)))

def notify(db, category, event_id, severity, summary):
    c = config()
    if severity < c["notify_min_severity"]: return
    shape = re.sub(r"\d+", "#", summary)          # changing PIDs or times can't dodge the cooldown
    key = "cool:" + hashlib.sha256(f"{category}|{event_id}|{shape}".encode()).hexdigest()
    if time.time() - float(get(db, key) or 0) < c["cooldown_minutes"] * 60: return
    put(db, key, time.time())
    msg = f"[{SEV[severity]}] {socket.gethostname()} {category} {event_id}: {summary[:300]}"
    with open(ROOT / "alerts.log", "a", encoding="utf-8") as f: f.write(f"{now()} {msg}\n")
    if c["webhook"]:                      # queued: flush_spool sends without holding the database
        put(db, f"spool:{time.time_ns()}", msg)

def send(c, msg):
    body, head = msg.encode(), {}
    if c["webhook_type"] == "discord":
        body = json.dumps({"content": msg, "allowed_mentions": {"parse": []}}).encode()
        head = {"Content-Type": "application/json", "User-Agent": "ChangeLedger"}
    try:
        with urllib.request.urlopen(urllib.request.Request(c["webhook"], body, head), timeout=10):
            return True
    except Exception as e:
        print("webhook failed:", type(e).__name__)
        return False

def flush_spool(db, batch=20):
    """Retry undelivered alerts oldest first, backing off exponentially on failure."""
    c = config()
    dropped = db.execute("DELETE FROM state WHERE k IN (SELECT k FROM state WHERE k LIKE 'spool:%' ORDER BY k DESC LIMIT -1 OFFSET ?)", (c["spool_limit"],)).rowcount
    if dropped > 0: put(db, "health:spool_dropped", int(get(db, "health:spool_dropped") or 0) + dropped)
    if not c["webhook"] or time.time() < float(get(db, "backoff:until") or 0): return
    for k, msg in db.execute("SELECT k,v FROM state WHERE k LIKE 'spool:%' ORDER BY k LIMIT ?", (batch,)).fetchall():
        if not send(c, msg):
            tries = int(get(db, "backoff:tries") or 0) + 1
            put(db, "backoff:tries", tries)
            put(db, "backoff:until", time.time() + min(c["retry_base_seconds"] * 2 ** min(tries, 10), 3600))
            break
        db.execute("DELETE FROM state WHERE k=?", (k,))
        put(db, "backoff:tries", 0)
        db.commit()                      # never resend what was already delivered

def prune(db):
    c = config()
    old = (datetime.now(timezone.utc) - timedelta(days=c["retention_days"])).strftime("%Y-%m-%dT%H:%M:%S")
    for where, arg in (("ts<?", old), ("id IN (SELECT id FROM events ORDER BY ts DESC, id DESC LIMIT -1 OFFSET ?)", c["max_rows"])):
        rows = db.execute(f"SELECT c.seq, c.digest, e.* FROM events e JOIN chain c USING(uid) WHERE e.id IN (SELECT id FROM events WHERE {where})", (arg,)).fetchall()
        if rows:                             # archive first: if this write fails, nothing is deleted
            (ROOT / "archive").mkdir(exist_ok=True)
            path = ROOT / "archive" / f"{now()[:7]}.ndjson.gz"
            with gzip.open(path, "at", encoding="utf-8") as f:
                f.writelines(json.dumps(dict(r)) + "\n" for r in rows)
            put(db, "archive:" + path.name, file_hash(path))
        db.execute(f"UPDATE chain SET pruned=1 WHERE uid IN (SELECT uid FROM events WHERE {where})", (arg,))
        db.execute(f"DELETE FROM events WHERE {where}", (arg,))
    db.execute("DELETE FROM state WHERE k LIKE 'cool:%' AND CAST(v AS REAL)<?", (time.time() - 604800,))
    db.execute("PRAGMA optimize")

if __name__ == "__main__":
    db = connect()
    print("integrity:", verify(db) or "OK")
    for k, v in db.execute("SELECT k,v FROM state WHERE k LIKE 'health:%'"): print(k[7:], v)
