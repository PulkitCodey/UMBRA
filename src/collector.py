import json, os, re, subprocess, sys, time
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
import csv, datetime as real_dt, glob, io, shutil, sqlite3, tempfile
import ledger, diff_baseline, correlate

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
# channel: {event_id: (category, severity)}
CHANNELS = {
 "Microsoft-Windows-WLAN-AutoConfig/Operational": {8001: ("wifi", 2), 8003: ("wifi", 1)},
 "Microsoft-Windows-NetworkProfile/Operational": {10000: ("network", 1), 10001: ("network", 1)},
 "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational": {21: ("remote", 3), 23: ("remote", 1), 24: ("remote", 1), 25: ("remote", 3)},
 "Microsoft-Windows-Windows Defender/Operational": {1116: ("antivirus", 4), 1117: ("antivirus", 3), 5001: ("antivirus", 4), 5007: ("antivirus", 2)},
 "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall": {2004: ("firewall", 2), 2005: ("firewall", 2), 2006: ("firewall", 2)},
 "System": {6005: ("power", 1), 6006: ("power", 1), 6008: ("power", 3), 1074: ("power", 2), 42: ("power", 1), 107: ("power", 1), 41: ("crash", 3), 1001: ("crash", 3), 19: ("update", 1), 20: ("update", 3), 7045: ("service", 3), 7040: ("service", 2), 7036: ("service", 1), 104: ("audit", 4)},
 "Security": {4634: ("logon", 1), 4647: ("logon", 1), 4800: ("logon", 1), 4801: ("logon", 1), 4663: ("file", 1), 4648: ("logon", 2), 4778: ("remote", 2), 4779: ("remote", 1), 4722: ("account", 2), 4724: ("account", 3), 4725: ("account", 2), 4738: ("account", 2), 4740: ("account", 3), 4719: ("audit", 4), 4616: ("audit", 2), 5140: ("share", 2), 6416: ("usb", 2), 6419: ("usb", 2), 6420: ("usb", 2), 6422: ("usb", 1), 1102: ("audit", 4), 4688: ("process", 1), 4624: ("logon", 1), 4625: ("logon", 3), 4726: ("account", 3), 4698: ("task", 3), 4702: ("task", 2), 4720: ("account", 3), 4732: ("account", 3)},
 "Microsoft-Windows-PrintService/Operational": {307: ("print", 1), 805: ("print", 2)},
 "Microsoft-Windows-BitLocker-API/Management": {788: ("encryption", 2), 796: ("encryption", 3), 845: ("encryption", 3)},
 "Application": {20158: ("vpn", 2), 20159: ("vpn", 1), 20161: ("vpn", 2), 1000: ("crash", 2), 1002: ("crash", 2), 11707: ("install", 2), 11724: ("install", 2), 1033: ("install", 2)},
 "Microsoft-Windows-TaskScheduler/Operational": {106: ("task", 3), 140: ("task", 2), 141: ("task", 2)},
 "Microsoft-Windows-PowerShell/Operational": {4104: ("powershell", 1)},
 "Microsoft-Windows-Sysmon/Operational": {16: ("audit", 3), 10: ("injection", 2), 1: ("process", 1), 7: ("module", 2), 8: ("injection", 4), 9: ("diskaccess", 4), 17: ("pipe", 3), 18: ("pipe", 2), 3: ("network", 1), 2: ("file", 3), 5: ("process", 1), 15: ("file", 2), 23: ("file", 2), 26: ("file", 1), 14: ("registry", 2), 19: ("persistence", 4), 20: ("persistence", 4), 21: ("persistence", 4), 25: ("process", 4), 22: ("dns", 1), 6: ("driver", 3), 11: ("file", 2), 12: ("registry", 2), 13: ("registry", 2)},
}

RULES = [(name, re.compile(rx, re.I)) for name, rx in (
 ("Encoded PowerShell", r"(powershell|pwsh).*\s[-/]e(c|n(c(o(d(e(d(c(o(m(m(a(nd?)?)?)?)?)?)?)?)?)?)?)?)?\s+[A-Za-z0-9+/=]{20}"),
 ("Download from command line", r"DownloadString|DownloadFile|Invoke-WebRequest|certutil.*-urlcache|bitsadmin.*/transfer"),
 ("Defender settings changed", r"(Set|Add)-MpPreference"),
 ("Shadow copies deleted", r"vssadmin.*delete\s+shadows"),
 ("LSASS dump attempt", r"comsvcs(\.dll)?\W+(MiniDump|#\+?24)|procdump.*lsass|sekurlsa::"),
 ("Script run through a Windows tool", r"mshta(\.exe)?\W.*(https?:|javascript:|vbscript:)|regsvr32.*/i:https?:|rundll32.*javascript:"),
 ("Event log cleared from command line", r"wevtutil(\.exe)?\"?\s+cl\s|Clear-EventLog"),
 ("AMSI or event tracing tampering", r"AmsiUtils|amsiInitFailed|EtwEventWrite"),
 ("Added to Administrators", r"TargetSid=S-1-5-32-544"))]

def parse(xml):
    xml = re.sub(r"&#(x0*([0-8BCEF]|1[0-9A-F])|([0-8]|1[124-9]|2\d|3[01]));", " ", xml, flags=re.I)
    for ev in ET.fromstring(xml).findall("e:Event", NS):
        s = ev.find("e:System", NS)
        parts = [f"{d.get('Name') or 'data'}={ledger.unspoof(d.text)}" for d in ev.iterfind(".//e:EventData/e:Data", NS) if d.text]
        ud = ev.find("e:UserData", NS)
        if ud is not None:
            # UserData is a free-form, provider-defined element (TaskScheduler and some Sysmon variants use it
            # instead of EventData), so walk every leaf rather than silently dropping its fields.
            for node in ud.iter():
                if node.text and node.text.strip() and len(list(node)) == 0:
                    tag = node.tag.split("}")[-1]
                    parts.append(f"{tag}={ledger.unspoof(node.text.strip())}")
        yield {"id": int(s.findtext("e:EventID", namespaces=NS)), "rid": s.findtext("e:EventRecordID", namespaces=NS),
               "ts": s.find("e:TimeCreated", NS).get("SystemTime"), "data": "; ".join(parts)}

def ingest(db, channel, events, alert=True):
    new = 0
    for e in events:
        category, sev = CHANNELS[channel][e["id"]]
        summary = ledger.redact(e["data"] or "(no details)")
        hit = next((n for n, rx in RULES if rx.search(summary)), None)
        if not hit and e["id"] in (1, 4688) and own_tool(summary): continue   # never hide a rule hit
        if hit: sev, summary = 4, f"[{hit}] {summary}"
        ref = f"{channel}#{e['rid']}"
        # channel + record id + full timestamp: safe even if IDs restart after a log clear
        if ledger.add(db, e["ts"][:19], category, e["id"], sev, summary, ref):
            new += 1
            if alert: ledger.notify(db, category, e["id"], sev, summary)
    return new

def query_ids(channel, since, chunk):
    ids = " or ".join(f"EventID={i}" for i in chunk)
    q = f"*[System[({ids}) and TimeCreated[@SystemTime>='{since}.000Z']]]"
    p = subprocess.run(["wevtutil", "qe", channel, f"/q:{q}", "/f:xml", "/e:Events", "/uni:true"], capture_output=True)
    if p.returncode: raise OSError(f"wevtutil exit {p.returncode}")
    raw = p.stdout
    return raw.decode("utf-16" if raw[:2] == b"\xff\xfe" else "utf-16-le" if b"\0" in raw[:4] else "utf-8", "replace").lstrip("\ufeff")

def query(channel, since):
    ids = list(CHANNELS[channel])
    for i in range(0, len(ids), 20):  # Windows limits how many IDs one query may name
        yield from parse(query_ids(channel, since, ids[i:i + 20]))

def own_tool(s):
    """The viewer's own helper processes, matched by its exact interpreter as parent."""
    low = s.lower()
    exe = sys.executable.lower()
    return (f"parentprocessname={exe};" in low + ";" or f"parentimage={exe};" in low + ";") and any(f"\\{n}.exe;" in low for n in ("wevtutil", "netstat", "tasklist"))

def ingest_browser(db):
    epoch = real_dt.datetime(1601, 1, 1)
    new = 0
    for hist in (glob.glob(r"C:\Users\*\AppData\Local\Go*\Chrome\User Data\*\History")
                 + glob.glob(r"C:\Users\*\AppData\Local\Microsoft\Edge\User Data\*\History")
                 + glob.glob(r"C:\Users\*\AppData\Local\BraveSoftware\Brave-Browser\User Data\*\History")
                 + glob.glob(r"C:\Users\*\AppData\Local\Vivaldi\User Data\*\History")):
        tmp = cx = None
        try:
            fd, tmp = tempfile.mkstemp(suffix=".sqlite", dir=ledger.ROOT)
            os.close(fd)
            shutil.copy(hist, tmp)
            if os.path.exists(hist + "-wal"): shutil.copy(hist + "-wal", tmp + "-wal")   # newest visits live here
            cx = sqlite3.connect(tmp)
            since = ledger.get(db, "since:web:" + hist)
            floor = int(since) if since else int((real_dt.datetime.now(real_dt.timezone.utc).replace(tzinfo=None) - real_dt.timedelta(days=7) - epoch).total_seconds() * 1e6)
            rows = cx.execute("SELECT url, title, last_visit_time FROM urls WHERE last_visit_time>? ORDER BY last_visit_time", (floor,)).fetchall()
            for url, title, wt in rows:
                ts = (epoch + real_dt.timedelta(microseconds=wt)).strftime("%Y-%m-%dT%H:%M:%S")
                if ledger.add(db, ts, "web", 1, 1, ledger.redact(f"Title={ledger.unspoof(title)}; URL={ledger.unspoof(url)}"), hist, f"{hist}|{wt}|{url}"):
                    new += 1
            if rows: ledger.put(db, "since:web:" + hist, rows[-1][2])
            health(db, "browser:" + hist)
        except (OSError, sqlite3.Error) as e:
            health(db, "browser:" + hist, e)
        finally:
            if cx: cx.close()          # Windows cannot delete an open file
            if tmp:
                for leftover in (tmp, tmp + "-wal", tmp + "-shm"):
                    try: os.remove(leftover)
                    except OSError: pass
    return new

def ingest_appusage(db):
    return sum(ingest_samples(db, d / "appusage.csv") for d in (ledger.ROOT, ledger.ROOT / "inbox"))

def ingest_samples(db, path):
    work = path.with_suffix(".processing")
    new = 0
    # leftover from a failed run, then the rotated file, then the live one
    for source in (work, path.with_suffix(".csv.old"), path):
        if source.is_symlink(): continue   # the inbox is user-writable
        if source != work:
            if work.exists(): break
            try: source.replace(work)
            except OSError: continue
        if not work.exists(): continue
        with open(work, encoding="utf-8-sig", errors="replace") as f:
            rows = [r for r in csv.reader(f, quoting=csv.QUOTE_NONE) if len(r) == 3]
        new += sum(ledger.add(db, ts, "app", 1, 1, ledger.redact(f"Process={proc}; Window={ledger.unspoof(title)}"),
                              "appusage.csv", f"{ts}|{proc}|{title}") for ts, proc, title in rows)
        db.commit()                      # delete only after the rows are safely stored
        work.unlink()
    return new

def main(prune=True):
    """Exit code: 0 = ok, 1 = a working channel failed, 2 = skipped because of the lock."""
    deadline = time.time() + (600 if "--drift" in sys.argv else 0)   # the hourly drift run must not be skipped
    while True:
        with ledger.collector_lock() as got:
            if got: return _main(prune)
        if time.time() >= deadline:
            print("collector: another run is already in progress, skipping")
            return 2
        time.sleep(2)

def health(db, channel, error=None):
    """Record and return the channel's collection health."""
    h = json.loads(ledger.get(db, "health:" + channel) or '{"last_ok": null, "fails": 0, "error": null}')
    if error: h.update(fails=h["fails"] + 1, error=str(error))
    else: h.update(last_ok=ledger.now(), fails=0, error=None)
    ledger.put(db, "health:" + channel, json.dumps(h))
    return h

def _main(prune):
    db = ledger.connect()
    failed = False
    for channel in CHANNELS:
        start = datetime.now(timezone.utc)
        saved = ledger.get(db, "since:" + channel)
        since = saved or (start - timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%S")
        try:
            n = ingest(db, channel, query(channel, since), alert=bool(saved))
            ledger.put(db, "since:" + channel, (start - timedelta(minutes=2)).strftime("%Y-%m-%dT%H:%M:%S"))
            health(db, channel)
            print(f"{channel}: {n} new")
        except (OSError, ET.ParseError) as e:
            h = health(db, channel, e)
            print(f"{channel}: skipped ({e})")
            if h["last_ok"]:             # absent channels are not failures
                failed = True
                if h["fails"] >= 3: ledger.notify(db, "health", 0, 3, f"{channel} has stopped collecting")
        db.commit()
    try: print("web:", ingest_browser(db))
    except Exception as e: print("web: skipped", e)
    try: print("app:", ingest_appusage(db))
    except Exception as e: print("app: skipped", e)
    db.commit()
    if "--drift" in sys.argv and (ledger.ROOT / "current" / "meta.json").exists():
        diff_baseline.run(db)
    correlate.run(db)
    db.commit()
    ledger.forward(db)
    ledger.flush_spool(db)
    if prune: ledger.prune(db)
    db.commit()
    return int(failed)

if __name__ == "__main__":
    sys.exit(main())
