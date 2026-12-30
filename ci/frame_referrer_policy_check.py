"""An iframe's referrerpolicy hides the embedder as in Firefox (#57): in
Location.ancestorOrigins, document.referrer and the Referer header.

ci/frame_referrer_policy.json holds what Firefox 160 answers (162 answers the
same) for iframes with each value of the attribute, frames inside them,
about:blank and srcdoc documents, and later navigations by src, location, form
and reload. A and C are two ports of 127.0.0.1, B is localhost; "+path" marks a
referrer with more than its origin.
"""
import http.server
import json
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

PARTS = 8
CHILD = """<!doctype html><body><script>(() => {
const name = %s, O = %s, N = o => Object.keys(O).find(k => O[k] === o) || o;
const url = r => r ? N(new URL(r).origin) + (new URL(r).pathname.length > 1 ? '+path' : '') : 'none';
const turn = +(sessionStorage.getItem(name) || 0) + 1; sessionStorage.setItem(name, turn);
top.postMessage({name: turn > 1 ? name + ' again' : name, value: Array.from(location.ancestorOrigins, N).join(' ') + ' | ' + url(document.referrer)}, '*');
const q = new URLSearchParams(location.search);
if (q.get('kid')) {
  const f = document.createElement('iframe'); f.setAttribute('referrerpolicy', q.get('policy')); f.src = O[q.get('kid')] + '/child?name=' + encodeURIComponent(name + ' > ' + q.get('kid') + ' ' + q.get('policy'));
  document.body.appendChild(f);
}
setTimeout(() => {
  if (q.get('go')) location = q.get('go');
  if (q.get('form')) {
    const f = document.createElement('form'), i = document.createElement('input'); f.action = q.get('form'); i.name = 'name'; i.value = q.get('next'); f.appendChild(i);
    document.body.appendChild(f); f.submit();
  }
}, 20);
})()</script></body>"""
SCRIPT = r"""(() => {
const O = %s, PART = %d, PARTS = %d, body = document.body, N = o => Object.keys(O).find(k => O[k] === o) || o; let turn = 0;
window.R = {}; addEventListener('message', e => { if (e.data && e.data.name) R[e.data.name] = e.data.value; });
const mine = () => turn++ %% PARTS === PART, list = l => Array.from(l, N).join(' ');
const child = (o, name, more) => O[o] + '/child?name=' + encodeURIComponent(name) + (more || '');
const add = (name, o, policy, more, then) => {
  if (!mine()) return;
  const f = document.createElement('iframe'); if (policy !== null) f.setAttribute('referrerpolicy', policy);
  if (then) f.onload = () => { f.onload = null; then(f); };
  f.src = child(o, name, more); body.appendChild(f);
};
for (const p of [null, '', 'no-referrer', 'same-origin', 'origin', 'unsafe-url', 'strict-origin', 'origin-when-cross-origin', 'strict-origin-when-cross-origin', 'no-referrer-when-downgrade', 'NO-REFERRER', ' no-referrer', 'bogus'])
  for (const o of 'AB') add(o + ' ' + p, o, p);
for (const p of ['no-referrer', 'same-origin', 'origin']) for (const o of 'AB') for (const kid of 'ABC') for (const k of ['', 'no-referrer', 'same-origin'])
  add([o, p, 'with', kid, k].join(' '), o, p, '&kid=' + kid + '&policy=' + k);
for (const p of ['no-referrer', 'same-origin', 'origin', null]) for (const o of 'AB') for (const to of 'AB') {
  const n = how => [how, o, 'to', to, p].join(' ');
  add(n('location'), o, p, '', f => { f.contentWindow.location = child(to, n('location') + ' 2'); });
  add(n('src'), o, p, '', f => { f.src = child(to, n('src') + ' 2'); });
  add(n('own location'), o, p, '&go=' + encodeURIComponent(child(to, n('own location') + ' 2')));
  add(n('own form'), o, p, '&form=' + encodeURIComponent(O[to] + '/child') + '&next=' + encodeURIComponent(n('own form') + ' 2'));
}
add('src, attribute set first', 'B', null, '', f => { f.referrerPolicy = 'no-referrer'; f.src = child('B', 'src, attribute set first 2'); });
add('location, attribute removed first', 'B', 'no-referrer', '', f => { f.removeAttribute('referrerpolicy'); f.contentWindow.location = child('B', 'location, attribute removed first 2'); });
add('reload, attribute set first', 'A', null, '', f => { f.referrerPolicy = 'no-referrer'; f.contentWindow.location.reload(); });
add('reload, attribute removed first', 'A', 'no-referrer', '', f => { f.removeAttribute('referrerpolicy'); f.contentWindow.location.reload(); });
add('loaded', 'A', null, '', f => { const w = f.contentWindow, a = w.location.ancestorOrigins; f.referrerPolicy = 'no-referrer'; w.location.hash = 'x'; R['attribute set after the load'] = list(w.location.ancestorOrigins) + ' ' + (a === w.location.ancestorOrigins); });
if (mine()) for (const p of [null, 'no-referrer', 'same-origin', 'origin', 'bogus']) {
  const e = document.createElement('iframe'), s = document.createElement('iframe');
  if (p !== null) { e.setAttribute('referrerpolicy', p); s.setAttribute('referrerpolicy', p); }
  body.appendChild(e); e.referrerPolicy = 'no-referrer';
  R['about:blank ' + p] = list(e.contentWindow.location.ancestorOrigins) + ' | ' + (e.contentDocument.referrer || 'none');
  const f = document.createElement('iframe'); f.src = child('B', 'in about:blank ' + p); e.contentDocument.body.appendChild(f);
  s.srcdoc = '<script>top.postMessage({name: "srcdoc ' + p + '", value: Array.from(location.ancestorOrigins, o => o === "' + O.A + '" ? "A" : o).join(" ") + " | " + (document.referrer || "none")}, "*")<\/script>';
  body.appendChild(s);
}
})()"""


class Site:
    """Origins A, B and C, and the Referer header each named document was asked for with."""

    def __init__(self):
        self.origins, self.referers, site = {}, {}, self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                url = urllib.parse.urlsplit(self.path)
                name = urllib.parse.parse_qs(url.query).get("name", [""])[0]
                if name:
                    key = name + " again" if name in site.referers else name
                    site.referers[key] = site.short(self.headers.get("Referer", "none"))
                page = CHILD % (json.dumps(name), json.dumps(site.origins)) if url.path == "/child" else "<!doctype html><body></body>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(page)))
                self.end_headers()
                self.wfile.write(page.encode())

        self.servers = []
        for name, host in (("A", "127.0.0.1"), ("B", "localhost"), ("C", "127.0.0.1")):
            server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            server.daemon_threads = True
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self.origins[name] = f"http://{host}:{server.server_address[1]}"
            self.servers.append(server)

    def short(self, referer):
        for name, origin in self.origins.items():
            if referer.startswith(origin + "/"):
                return name + ("+path" if len(referer) > len(origin) + 1 else "")
        return referer

    def script(self, part, parts=PARTS):
        return SCRIPT % (json.dumps(self.origins), part, parts)


def run(part):
    from ruyijs import Context
    site = Site()
    with Context(timeout=90) as ctx:
        ctx.configure_clock("system")
        ctx.navigate(site.origins["A"] + "/top?x=1")
        # As a page script: a navigation it starts names the page as its referrer.
        ctx.eval("{ const s = document.createElement('script'); s.textContent = " + json.dumps(site.script(part)) + "; document.body.appendChild(s); }")
        count, since, deadline = -1, time.monotonic(), time.monotonic() + 80
        while time.monotonic() < deadline and time.monotonic() - since < 6:
            ctx.advance(50)
            now = ctx.eval("Object.keys(R).length")
            if now != count:
                count, since = now, time.monotonic()
        seen = json.loads(ctx.eval("JSON.stringify(R)"))
    return seen, site.referers


def main():
    expected = json.loads(Path(__file__).with_name("frame_referrer_policy.json").read_text("utf-8"))
    got = {}
    with ThreadPoolExecutor(4) as pool:
        for seen, referers in pool.map(run, range(PARTS)):
            got.update(seen)
            got.update({"Referer of " + name: value for name, value in referers.items()})
    wrong = [name for name in {**expected, **got} if got.get(name) != expected.get(name)]
    for name in wrong:
        print(f"FAIL {name}\n     Firefox: {expected.get(name)}\n     got:     {got.get(name)}")
    print(f"{len(expected) - len(wrong)} of {len(expected)} as Firefox 160")
    if wrong:
        raise SystemExit("frame_referrer_policy_check FAILED")
    print("frame_referrer_policy_check: all passed")


if __name__ == "__main__":
    main()
