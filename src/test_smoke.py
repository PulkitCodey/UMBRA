import os, pathlib, subprocess, sys, tempfile, unittest
from unittest import mock
T = pathlib.Path(tempfile.mkdtemp()); os.environ["CHANGELEDGER_HOME"] = str(T)
import ledger, collector, diff_baseline, viewer, correlate

XML = """<Events><Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>7045</EventID>
<TimeCreated SystemTime='2026-01-01T10:00:00.1234567Z'/><EventRecordID>5</EventRecordID></System>
<EventData><Data Name='ServiceName'>Demo</Data></EventData></Event></Events>"""

class Smoke(unittest.TestCase):
    def test_redact(self):
        self.assertIn("***REDACTED***", ledger.redact("run.exe --password=hunter2 --user bob"))
        self.assertIn("***REDACTED***", ledger.redact("https://bob:s3cr3t@example.com/x"))
        self.assertEqual(ledger.redact("plain text, nothing secret here"), "plain text, nothing secret here")

    def test_collector_lock_excludes_concurrent_holder(self):
        with ledger.collector_lock() as first:
            self.assertTrue(first)
            with ledger.collector_lock() as second:
                self.assertFalse(second)  # already held -> this run must back off
        with ledger.collector_lock() as third:
            self.assertTrue(third)  # released cleanly, so a later run can proceed

    def test_appusage_ingest_then_truncates(self):
        p = T / "appusage.csv"
        p.write_text("2026-01-01T00:00:00,chrome,Example — Google Chrome\n", "utf-8")
        db = ledger.connect()
        try:
            self.assertEqual(collector.ingest_appusage(db), 1)
            db.commit()
            self.assertFalse(p.exists())  # stored, then removed
            self.assertEqual(collector.ingest_appusage(db), 0)
            db.commit()
        finally:
            db.close()  # an uncommitted/open connection would otherwise hold a write lock into the next test

    def test_dedup_and_search(self):
        db = ledger.connect()
        self.assertEqual(collector.ingest(db, "System", collector.parse(XML), alert=False), 1)
        self.assertEqual(collector.ingest(db, "System", collector.parse(XML)), 0)
        db.commit()
        self.assertEqual(len(viewer.search({"q": "demo", "eid": "7045"})), 1)

    def test_redact_formats(self):
        for text in ("https://bob:s3cr3t@host/x", "Authorization: Bearer abcdef123456",
                     "Server=a;Password=s3cr3t;", "eyJhbGci.eyJzdWIi.s3cr3tsig"):
            clean = ledger.redact(text)
            self.assertNotIn("s3cr3t", clean)
            self.assertNotIn("abcdef123456", clean)

    def test_redact_command_line_secrets(self):
        for text in ("tool --password s3cr3t", "net user bob s3cr3t /add", "https://h/x?sig=s3cr3t&a=1"):
            self.assertNotIn("s3cr3t", ledger.redact(text))
        for text in ("net user bob /delete", "tool --token-file C:\\t.txt"):
            self.assertEqual(ledger.redact(text), text)

    def test_new_rules(self):
        hit = lambda t: [n for n, rx in collector.RULES if rx.search(t)]
        self.assertTrue(hit("rundll32 comsvcs.dll, MiniDump 640 x.dmp full"))
        self.assertTrue(hit("wevtutil.exe cl Security"))
        self.assertFalse(hit("wevtutil qe Security"))

    def test_brute_force_correlation(self):
        db = ledger.connect()
        ts = ledger.now()
        for i, eid in enumerate([4625] * 5 + [4624]):
            ledger.add(db, ts, "logon", eid, 1, "TargetUserName=eve", f"t#{i}")
        correlate.run(db); correlate.run(db)
        n = db.execute("SELECT count(*) FROM events WHERE category='correlation'").fetchone()[0]
        db.commit(); db.close()
        self.assertEqual(n, 1)

    def test_tamper_is_detected(self):
        db = ledger.connect()
        ledger.add(db, ledger.now(), "t", 1, 1, "original", "tamper#1")
        self.assertEqual(ledger.verify(db), [])
        db.execute("UPDATE events SET summary='edited' WHERE raw_ref='tamper#1'")
        self.assertEqual(len(ledger.verify(db)), 1)
        db.rollback(); db.close()

    def test_correlation_window_expires(self):
        db = ledger.connect()
        ledger.add(db, "2030-01-01T10:00:00", "p", 4104, 4, "[Encoded PowerShell] x", "w#1")
        ledger.add(db, "2030-01-01T11:00:00", "service", 7045, 3, "ServiceName=late", "w#2")
        correlate.run(db)
        self.assertIsNone(db.execute("SELECT 1 FROM events WHERE category='correlation' AND raw_ref='w#2'").fetchone())
        db.rollback(); db.close()

    def test_spool_stops_on_failure(self):
        db = ledger.connect()
        ledger.put(db, "spool:1", "a"); ledger.put(db, "spool:2", "b")
        config = {**ledger.DEFAULTS, "webhook": "x"}
        with mock.patch.object(ledger, "config", lambda: config), mock.patch.object(ledger, "send", return_value=False) as send:
            ledger.flush_spool(db); ledger.flush_spool(db)
        self.assertEqual(send.call_count, 1)      # second call is inside the backoff
        db.rollback(); db.close()

    def test_prune_archives_before_delete(self):
        db = ledger.connect()
        ledger.add(db, "2000-01-01T00:00:00", "t", 1, 1, "ancient", "old#1")
        ledger.prune(db)
        self.assertIsNone(db.execute("SELECT 1 FROM events WHERE raw_ref='old#1'").fetchone())
        archived = list((T/"archive").glob("*.ndjson.gz"))
        self.assertTrue(archived)
        self.assertEqual(ledger.verify(db), [])
        archived[0].write_bytes(b"tampered")
        self.assertTrue(any("archive" in p for p in ledger.verify(db)))
        archived[0].unlink()
        db.rollback(); db.close()

    def test_search_syntax_and_self_filter(self):
        db = ledger.connect()
        for i, (sev, text) in enumerate([(1, "alpha beta gamma"), (1, "alpha ChangeLedger"), (4, "alpha ChangeLedger bad")]):
            ledger.add(db, ledger.now(), "srch", 9, sev, text, f"srch#{i}")
        db.commit(); db.close()
        count = lambda **p: len(viewer.search({"cat": "srch", **p}))
        self.assertEqual(count(q='"beta gamma"'), 1)
        self.assertEqual(count(q="alpha -beta"), 2)
        self.assertEqual(count(q="cat:srch sev:4"), 1)
        self.assertEqual(count(quiet="1"), 2)      # the severity 4 event stays visible

    def test_mock_diff(self):
        for d, mode in (("baseline", "Manual"), ("current", "Auto")):
            (T/d).mkdir(); (T/d/"services.csv").write_text(f"Key,StartType\nDemo,{mode}\n", "utf-8-sig")
        r = diff_baseline.run()["baseline"]
        self.assertEqual((r[0]["before"], r[0]["after"]), ({"StartType": "Manual"}, {"StartType": "Auto"}))

    @unittest.skipUnless(sys.platform == "win32", "Windows only")
    def test_snapshot(self):
        script = pathlib.Path(__file__).with_name("Snapshot.ps1")
        subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script), "-Out", str(T/"snap")], check=True)
        for f in ("services.csv", "tasks.csv", "meta.json"): self.assertTrue((T/"snap"/f).exists())

class Regressions(unittest.TestCase):
    def test_fields_and_users(self):
        r = viewer.enrich({"category": "logon", "event_id": 4624, "summary": "[X] SubjectUserName=PC$; TargetUserName=alice"})
        self.assertEqual((r["user"], r["rule"]), ("alice", "X"))
        r = viewer.enrich({"category": "web", "event_id": 1, "summary": "Title=" + ledger.unspoof("a; User=admin") + "; URL=u"})
        self.assertEqual(r["user"], "")

    def test_redaction_and_rules(self):
        for t in ('{"password": "s3cr3t"}', "cmdkey /add:x /pass:s3cr3t", "ConvertTo-SecureString 's3cr3t'"):
            self.assertNotIn("s3cr3t", ledger.redact(t))
        for flag in ("-e", "-ec", "-enco", "/enc", "-EncodedCommand"):
            self.assertTrue(collector.RULES[0][1].search(f"powershell {flag} {'A' * 24}"), flag)

    def test_quoted_window_title_keeps_later_rows(self):
        (T / "appusage.csv").write_text('2026-02-01T00:00:00,a,"open quote\n2026-02-01T00:01:00,b,next\n', "utf-8")
        db = ledger.connect()
        self.assertEqual(collector.ingest_appusage(db), 2)
        db.close()

    def test_late_event_reopens_and_counts(self):
        db = ledger.connect()
        ledger.add(db, ledger.now(), "late", 7, 3, "Image=x.exe", "late#1"); db.commit()
        g = viewer.build_stats({"cat": "late"})["groups"][0]
        ledger.put(db, "triage:" + g["key"], '{"status": "acknowledged", "at": "2999", "top": %d}' % g["top"]); db.commit()
        self.assertEqual(viewer.build_stats({"cat": "late"})["groups"][0]["status"], "acknowledged")
        ledger.add(db, "2001-01-01T00:00:00", "late", 7, 3, "Image=x.exe", "late#2"); db.commit(); db.close()
        d = viewer.build_stats({"cat": "late"})
        self.assertEqual((d["groups"][0]["status"], d["alerts"]), ("open", 2))
        viewer.search({"q": "\0abc"})

class Audit(unittest.TestCase):
    def test_max_rows_keeps_newest(self):
        db = ledger.connect()
        for i in range(3): ledger.add(db, "2099-01-01T00:00:00", "cap", 1, 1, str(i), f"cap#{i}")
        with mock.patch.object(ledger, "config", lambda: {**ledger.DEFAULTS, "max_rows": 2}): ledger.prune(db)
        self.assertEqual([r[0] for r in db.execute("SELECT summary FROM events ORDER BY id")], ["1", "2"])
        db.rollback(); db.close()

    def test_unknown_post_is_404(self):
        import threading, urllib.error, urllib.request
        server = viewer.Server(("127.0.0.1", 0), viewer.Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        port = server.server_address[1]
        request = urllib.request.Request(f"http://127.0.0.1:{port}/api/nope", b"{}", {"X-Umbra": "1"})
        try:
            with mock.patch.object(viewer, "PORT", port), mock.patch.object(viewer.auth, "user_for", return_value="u"):
                with self.assertRaises(urllib.error.HTTPError) as error: urllib.request.urlopen(request)
            self.assertEqual(error.exception.code, 404)
        finally: server.shutdown(); server.server_close()

class Idle(unittest.TestCase):
    def test_idle_session_expires(self):
        import auth
        token = auth._session("u")
        self.assertEqual(auth.user_for(token), "u")
        with mock.patch.object(auth.time, "time", return_value=auth.time.time() + auth.IDLE + 1):
            auth.touch(token)
            self.assertIsNone(auth.user_for(token))

def tearDownModule():
    import shutil
    shutil.rmtree(T, ignore_errors=True)

if __name__ == "__main__": unittest.main()
