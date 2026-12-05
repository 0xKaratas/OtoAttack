import tempfile, threading, unittest
from pathlib import Path
from otoattack import RateLimiter, LockedCookieJar, HTTPClient, SessionMemory, NetworkFailure

class CoreTests(unittest.TestCase):
    def test_rate_limiter_rejects_zero(self):
        with self.assertRaises(ValueError): RateLimiter(0)
    def test_rate_limiter_thread_safe_slots(self):
        limiter=RateLimiter(1000)
        threads=[threading.Thread(target=limiter.wait) for _ in range(8)]
        [t.start() for t in threads]; [t.join() for t in threads]
        self.assertGreater(limiter.next_at, 0)
    def test_cookiejar_concurrent_access(self):
        jar=LockedCookieJar()
        threads=[threading.Thread(target=lambda: (len(jar), list(jar))) for _ in range(20)]
        [t.start() for t in threads]; [t.join() for t in threads]
    def test_tls_verification_enabled(self):
        client=HTTPClient()
        self.assertTrue(client.context.check_hostname)
        self.assertEqual(client.context.verify_mode, 2)
    def test_invalid_url_classification(self):
        client=HTTPClient()
        with self.assertRaises(NetworkFailure) as ctx:
            client.request("ftp://example.com")
        self.assertEqual(ctx.exception.kind,"invalid_url")
    def test_sqlite_memory_persists(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"memory.sqlite3"
            mem=SessionMemory(path); mem.set("sample",{"ok":True})
            self.assertEqual(SessionMemory(path).get("sample"),{"ok":True})
            mem.record_run("https://example.test",{"findings":1})
            self.assertEqual(len(mem.recent_runs()),1)

if __name__=="__main__": unittest.main()
