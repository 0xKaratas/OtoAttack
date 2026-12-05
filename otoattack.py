#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""OtoAttack 2.0.0 — güvenli web yapılandırma denetimi ve raporlama."""
from __future__ import annotations
import argparse, concurrent.futures, datetime, http.cookiejar, json, os, platform
import socket, ssl, sys, threading, time, urllib.error, urllib.parse, urllib.request
from dataclasses import dataclass
from pathlib import Path

VERSION = "2.0.0"
UA = f"OtoAttack/{VERSION} (authorized-audit)"
SECURITY_HEADERS = {
    "strict-transport-security": "HSTS başlığı bulunamadı",
    "content-security-policy": "Content-Security-Policy başlığı bulunamadı",
    "x-frame-options": "X-Frame-Options başlığı bulunamadı",
    "x-content-type-options": "X-Content-Type-Options başlığı bulunamadı",
    "referrer-policy": "Referrer-Policy başlığı bulunamadı",
    "permissions-policy": "Permissions-Policy başlığı bulunamadı",
}

def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")

class NetworkFailure(Exception):
    def __init__(self, kind, message):
        super().__init__(message)
        self.kind = kind

class RateLimiter:
    """Thread-safe shared request-rate limiter."""
    def __init__(self, rate):
        if rate <= 0:
            raise ValueError("rate 0'dan büyük olmalı")
        self.interval = 1.0 / rate
        self.lock = threading.Lock()
        self.next_at = 0.0
    def wait(self):
        with self.lock:
            now_m = time.monotonic()
            slot = max(now_m, self.next_at)
            self.next_at = slot + self.interval
        delay = slot - time.monotonic()
        if delay > 0:
            time.sleep(delay)

class LockedCookieJar(http.cookiejar.CookieJar):
    """CookieJar erişimlerini aynı kilit altında tutar."""
    def __init__(self):
        super().__init__()
        self._jar_lock = threading.RLock()
    def add_cookie_header(self, request):
        with self._jar_lock:
            return super().add_cookie_header(request)
    def extract_cookies(self, response, request):
        with self._jar_lock:
            return super().extract_cookies(response, request)
    def set_cookie(self, cookie):
        with self._jar_lock:
            return super().set_cookie(cookie)
    def clear(self, domain=None, path=None, name=None):
        with self._jar_lock:
            return super().clear(domain, path, name)
    def __iter__(self):
        with self._jar_lock:
            return iter(list(super().__iter__()))
    def __len__(self):
        with self._jar_lock:
            return super().__len__()

@dataclass
class HTTPResponse:
    url: str
    status: int
    headers: dict
    body: bytes
    elapsed: float
    @property
    def text(self):
        return self.body.decode("utf-8", "replace")
    def header(self, name, default=""):
        for key, value in self.headers.items():
            if key.lower() == name.lower():
                return value
        return default

class HTTPClient:
    def __init__(self, rate=2.0, timeout=8.0, max_requests=100, user_agent=UA):
        self.rate = RateLimiter(rate)
        self.timeout = timeout
        self.max_requests = max_requests
        self.user_agent = user_agent
        self.count = 0
        self._count_lock = threading.Lock()
        self.cookies = LockedCookieJar()
        # TLS doğrulaması daima açık; doğrulamayı atlayan fallback yok.
        self.context = ssl.create_default_context()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.cookies),
            urllib.request.HTTPSHandler(context=self.context))
    def request(self, url, method="GET", headers=None):
        if "://" in url and not url.lower().startswith(("http://", "https://")):
            raise NetworkFailure("invalid_url", "Yalnızca HTTP/HTTPS URL desteklenir")
        if not url.lower().startswith(("http://", "https://")):
            url = "https://" + url
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise NetworkFailure("invalid_url", "Geçersiz HTTP/HTTPS URL")
        with self._count_lock:
            if self.count >= self.max_requests:
                raise NetworkFailure("limit", "Maksimum istek sayısına ulaşıldı")
            self.count += 1
        self.rate.wait()
        req_headers = {"User-Agent": self.user_agent, "Accept": "*/*"}
        req_headers.update(headers or {})
        req = urllib.request.Request(url, method=method, headers=req_headers)
        started = time.monotonic()
        try:
            with self.opener.open(req, timeout=self.timeout) as response:
                return HTTPResponse(response.geturl(), response.status,
                                    dict(response.headers.items()), response.read(250_000),
                                    time.monotonic()-started)
        except urllib.error.HTTPError as exc:
            return HTTPResponse(exc.geturl(), exc.code, dict(exc.headers.items()),
                                exc.read(250_000), time.monotonic()-started)
        except ssl.SSLCertVerificationError as exc:
            raise NetworkFailure("tls_certificate", str(exc)) from exc
        except ssl.SSLError as exc:
            raise NetworkFailure("tls", str(exc)) from exc
        except socket.gaierror as exc:
            raise NetworkFailure("dns", str(exc)) from exc
        except TimeoutError as exc:
            raise NetworkFailure("timeout", str(exc)) from exc
        except urllib.error.URLError as exc:
            reason = exc.reason
            if isinstance(reason, socket.gaierror):
                kind = "dns"
            elif isinstance(reason, (TimeoutError, socket.timeout)):
                kind = "timeout"
            elif isinstance(reason, ssl.SSLError):
                kind = "tls"
            else:
                kind = "connection"
            raise NetworkFailure(kind, str(reason)) from exc
        except OSError as exc:
            raise NetworkFailure("connection", str(exc)) from exc

class SessionMemory:
    def __init__(self, path):
        import sqlite3
        self.sqlite3 = sqlite3
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        with self.connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("""CREATE TABLE IF NOT EXISTS memory (
                key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT NOT NULL,
                created_at TEXT NOT NULL, summary TEXT NOT NULL
            )""")
    def connect(self):
        db = self.sqlite3.connect(self.path, timeout=10)
        db.execute("PRAGMA busy_timeout=10000")
        return db
    def set(self, key, value):
        with self.lock, self.connect() as db:
            db.execute("""INSERT INTO memory(key,value,updated_at) VALUES(?,?,?)
                ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at""",
                (key, json.dumps(value, ensure_ascii=False), now()))
    def get(self, key, default=None):
        with self.lock, self.connect() as db:
            row = db.execute("SELECT value FROM memory WHERE key=?", (key,)).fetchone()
        return json.loads(row[0]) if row else default
    def record_run(self, target, summary):
        with self.lock, self.connect() as db:
            db.execute("INSERT INTO runs(target,created_at,summary) VALUES(?,?,?)",
                       (target, now(), json.dumps(summary, ensure_ascii=False)))
    def recent_runs(self, limit=10):
        with self.lock, self.connect() as db:
            rows = db.execute("SELECT id,target,created_at,summary FROM runs ORDER BY id DESC LIMIT ?",
                              (limit,)).fetchall()
        return [{"id":r[0],"target":r[1],"created_at":r[2],"summary":json.loads(r[3])} for r in rows]

class Auditor:
    def __init__(self, args):
        self.args = args
        self.http = HTTPClient(args.rate, args.timeout, args.max_requests, args.user_agent)
        self.memory = SessionMemory(args.memory)
        self.findings = []
    def add(self, title, severity, evidence, recommendation):
        self.findings.append({"title":title,"severity":severity,"evidence":evidence,
                              "recommendation":recommendation,"time":now()})
    def check(self, target):
        url = target if "://" in target else "https://" + target
        result = {"target":target,"checked_at":now(),"checks":[]}
        try:
            response = self.http.request(url)
            result.update({"final_url":response.url,"http_status":response.status,
                           "server":response.header("Server"),"content_type":response.header("Content-Type")})
            self.add("HTTP yanıtı", "info", f"HTTP {response.status} — {response.url}",
                     "Yanıt kodunu uygulamanın beklenen davranışıyla karşılaştırın.")
            headers = {k.lower():v for k,v in response.headers.items()}
            for key, message in SECURITY_HEADERS.items():
                if key not in headers:
                    self.add("Eksik güvenlik başlığı", "low", message,
                             f"{key} başlığını uygun güvenli değerle yapılandırın.")
            if urllib.parse.urlsplit(response.url).scheme == "https":
                self.add("HTTPS erişimi", "info", "HTTPS bağlantısı sertifika doğrulamasıyla kuruldu.",
                         "Sertifika yenileme ve TLS yapılandırmasını düzenli kontrol edin.")
            else:
                self.add("Şifrelenmemiş HTTP", "medium", response.url,
                         "HTTPS kullanın ve HTTP isteklerini HTTPS'e yönlendirin.")
            result["checks"].append("http_headers")
        except NetworkFailure as exc:
            result["network_error"] = {"type":exc.kind,"message":str(exc)}
            self.add("Ağ bağlantısı başarısız", "info", f"{exc.kind}: {exc}",
                     "DNS, bağlantı, zaman aşımı veya sertifika ayarlarını kontrol edin.")
        self.memory.record_run(target, {"findings":len(self.findings),"requests":self.http.count})
        result["findings"] = self.findings
        result["requests"] = self.http.count
        return result

def report(result, outdir):
    path = Path(outdir)
    path.mkdir(parents=True, exist_ok=True)
    (path/"report.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = [f"# OtoAttack {VERSION} Raporu", "", f"- Hedef: {result['target']}",
             f"- Kontrol: {result['checked_at']}", f"- İstek: {result['requests']}", "", "## Bulgular", ""]
    for item in result["findings"]:
        lines += [f"### [{item['severity'].upper()}] {item['title']}",
                  f"- Kanıt: {item['evidence']}", f"- Öneri: {item['recommendation']}", ""]
    (path/"report.md").write_text("\n".join(lines), encoding="utf-8")

EYE = r"""
             .--------------------------------.
         .-'                                    '-.
       .'       .------------------------.          '.
      /        /       .----------.        \           \
     |        |       /   .----.   \        |           |
     |        |      |   |  ()  |   |       |           |
      \        \      \   '----'  /        /           /
       '.       '------------------------'           .'
         '-.                                    .-'
             '--------------------------------'
"""
def menu():
    while True:
        os.system("cls" if os.name=="nt" else "clear") if sys.stdout.isatty() else None
        print("\033[96m"+EYE+"\033[0m")
        print("\033[91m             O T O A T T A C K  "+VERSION+"\033[0m")
        print("\033[96m       SECURE WEB AUDIT  •  REPORT  •  MEMORY\033[0m\n")
        print("\033[91m  [1]\033[0m Güvenli web denetimi")
        print("  [2] Son oturumları göster")
        print("  [3] Hakkında")
        print("  [0] Çıkış")
        choice=input("\nOtoAttack » Seçim: ").strip()
        if choice=="0": return
        if choice=="1":
            target=input("İzinli test hedefi (URL): ").strip()
            if target:
                args=argparse.Namespace(rate=1.0,timeout=8.0,max_requests=30,
                    user_agent=UA,memory="otoattack-data/memory.sqlite3")
                auditor=Auditor(args); result=auditor.check(target)
                report(result,"otoattack-report")
                print("Rapor otoattack-report/ dizinine kaydedildi.")
            input("Devam etmek için Enter...")
        elif choice=="2":
            memory=SessionMemory("otoattack-data/memory.sqlite3")
            for run in memory.recent_runs():
                print(f"#{run['id']} {run['target']} — {run['created_at']}")
            input("Devam etmek için Enter...")
        elif choice=="3":
            print("OtoAttack: güvenli web yapılandırma denetimi ve raporlama aracı.")
            input("Devam etmek için Enter...")

def build_parser():
    p=argparse.ArgumentParser(description="OtoAttack güvenli web denetimi")
    p.add_argument("target", nargs="?")
    p.add_argument("--rate",type=float,default=2.0)
    p.add_argument("--timeout",type=float,default=8.0)
    p.add_argument("--max-requests",type=int,default=100)
    p.add_argument("--out",default="otoattack-report")
    p.add_argument("--memory",default="otoattack-data/memory.sqlite3")
    p.add_argument("--user-agent",default=UA)
    p.add_argument("--menu",action="store_true")
    return p
def main(argv=None):
    args=build_parser().parse_args(argv)
    if args.menu or not args.target:
        menu(); return 0
    if args.rate<=0 or args.timeout<=0 or args.max_requests<1:
        raise SystemExit("--rate, --timeout pozitif; --max-requests en az 1 olmalı")
    auditor=Auditor(args)
    result=auditor.check(args.target)
    report(result,args.out)
    print(f"Tamamlandı: {result['requests']} istek; rapor: {args.out}/")
    return 0
if __name__=="__main__":
    raise SystemExit(main())
