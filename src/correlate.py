"""Incremental time-window correlation rules over the ledger."""
import re
from datetime import datetime, timedelta, timezone
import ledger

WINDOW = timedelta(minutes=10)
FMT = "%Y-%m-%dT%H:%M:%S"
ENCODED = "[Encoded PowerShell]%"

def field(summary, name):
    m = re.search(rf"\b{name}=([^;]+)", summary)
    return m[1].lower() if m else None

def before(db, row, where, *args):
    """Events matching `where` in the window leading up to `row`."""
    start = (datetime.strptime(row["ts"], FMT) - WINDOW).strftime(FMT)
    return db.execute(f"SELECT summary FROM events WHERE ts BETWEEN ? AND ? AND {where}",
                      (start, row["ts"], *args)).fetchall()

def brute_force(db, row):
    who = field(row["summary"], "TargetUserName")
    fails = before(db, row, "event_id=4625")
    return who and sum(field(f["summary"], "TargetUserName") == who for f in fails) >= 5

def persistence(db, row):
    return before(db, row, "(summary LIKE ? OR event_id=1102 OR (event_id=104 AND category='audit'))", ENCODED)

def new_account_promoted(db, row):
    sid = field(row["summary"], "MemberSid")
    return sid and any(field(c["summary"], "TargetSid") == sid for c in before(db, row, "event_id=4720"))

RULES = {
    4624: ("Logon succeeded after repeated failures", brute_force),
    4698: ("Task created shortly after encoded PowerShell or a log clear", persistence),
    7045: ("Service created shortly after encoded PowerShell or a log clear", persistence),
    7040: ("Service changed shortly after encoded PowerShell or a log clear", persistence),
    4732: ("New account added to a group", new_account_promoted),
}

def run(db):
    cursor = ledger.get(db, "corr:cursor")
    since = "" if cursor else (datetime.now(timezone.utc) - timedelta(hours=24)).strftime(FMT)
    top = db.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchone()[0]
    ids = ",".join(map(str, RULES))
    rows = db.execute(f"SELECT * FROM events WHERE id>? AND id<=? AND ts>=? AND event_id IN ({ids}) "
                      "AND category!='correlation'", (int(cursor or 0), top, since)).fetchall()
    for row in rows:
        title, matches = RULES[row["event_id"]]
        if not matches(db, row): continue
        summary = f"[{title}] {row['summary']}"
        if ledger.add(db, row["ts"], "correlation", row["event_id"], 4, summary, row["raw_ref"], f"corr|{title}|{row['uid']}"):
            ledger.notify(db, "correlation", row["event_id"], 4, summary)
    ledger.put(db, "corr:cursor", top)
