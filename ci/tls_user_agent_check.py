"""Context(match_tls_ua=True) gives the user agent the release of tls= (#58).

navigator.userAgent, a Worker's and the User-Agent request header agree; a user
agent the caller sets wins; without the option nothing changes.
"""
from __future__ import annotations

import http.server
import threading

from ruyijs import Context, Engine

SEEN = []
WINDOWS = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:{}.0) Gecko/20100101 Firefox/{}.0"


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        SEEN.append((self.path, self.headers.get("User-Agent")))
        script = self.path == "/w.js"
        body = b"postMessage([navigator.userAgent, navigator.appVersion].join('|'))" if script else b"<!doctype html><body>x</body>"
        self.send_response(200)
        self.send_header("Content-Type", "text/javascript" if script else "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def read(context, base):
    """The user agents of the page, its Worker, the page's request and the Worker's."""
    SEEN.clear()
    context.configure_clock("system")
    context.navigate(base + "/page")
    context.eval("window.__w = null; window.__k = new Worker('/w.js'); __k.onmessage = e => __w = e.data; void 0")
    for _ in range(400):
        worker = context.eval("window.__w")
        if worker:
            break
        context.advance(25)
    page = context.eval("navigator.userAgent + '|' + navigator.appVersion")
    headers = dict(SEEN)
    return page, worker, headers.get("/page"), headers.get("/w.js")


failed = []


def check(name, got, user_agent):
    page = user_agent + "|5.0 (Windows)"
    ok = got == (page, page, user_agent, user_agent)
    print(f"{'ok  ' if ok else 'FAIL'} {name}: {got[0]}" + ("" if ok else f"\n     {got}"))
    if not ok:
        failed.append(name)


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
threading.Thread(target=server.serve_forever, daemon=True).start()
base = f"http://127.0.0.1:{server.server_address[1]}"
own = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"
with Context(timeout=60) as ctx:
    default = ctx.eval("navigator.userAgent")
for tls, revision in (("100", 100), ("115", 109), ("120", 120), (159, 159), ("162", 162)):
    with Context(tls=tls, match_tls_ua=True, timeout=60) as ctx:
        check(f"tls={tls!r}", read(ctx, base), WINDOWS.format(revision, tls))
with Context(tls="120", timeout=60) as ctx:
    check("tls='120' without the option", read(ctx, base), default)
with Context(match_tls_ua=True, timeout=60) as ctx:
    check("the option without tls", read(ctx, base), default)
with Context(tls="120", match_tls_ua=True, environment={"navigator": {"userAgent": own}}, timeout=60) as ctx:
    check("a user agent in environment", read(ctx, base), own)
with Context(tls="120", match_tls_ua=True, environment={"navigator": {"language": "de"}}, timeout=60) as ctx:
    check("another field in environment", read(ctx, base), WINDOWS.format(120, 120))
with Context(tls="120", match_tls_ua=True, timeout=60) as ctx:
    ctx.configure_fingerprint({"navigator": {"userAgent": own}})
    check("configure_fingerprint afterwards", read(ctx, base), own)
with Engine(timeout=60) as engine, engine.context(tls="115", match_tls_ua=True, timeout=60) as one, \
        engine.context(tls="120", match_tls_ua=True, timeout=60) as two:
    check("Engine session, tls='115'", read(one, base), WINDOWS.format(109, 115))
    check("Engine session, tls='120'", read(two, base), WINDOWS.format(120, 120))
try:
    Context(match_tls_ua="yes")
    failed.append("type check")
except TypeError as error:
    print("ok   a value that is no bool:", error)
server.shutdown()
if failed:
    raise SystemExit(f"tls_user_agent_check FAILED: {failed}")
print("tls_user_agent_check: all passed")
