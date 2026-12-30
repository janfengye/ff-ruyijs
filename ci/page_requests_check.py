"""What a page asks for and with which headers, and what a scripted click does, as in Firefox.

ci/page_requests.json holds the answers of Firefox 160 for: Accept, Priority,
Referer and Sec-Fetch-* of images, scripts, fetch() and Workers by
referrerpolicy, fetchpriority and priority; images made by innerHTML and its
relatives; links and submit buttons clicked by script; iframes moved in the tree
and what a MutationObserver sees of moves. A is the page's origin, B another
host; "+path" marks a referrer with more than its origin.
"""
import base64
import http.server
import json
import threading
import time
import urllib.parse
from pathlib import Path

GIF = base64.b64decode("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")
FIELDS = ("accept", "priority", "referer", "sec-fetch-dest", "sec-fetch-mode", "sec-fetch-site")
LINKS = """<!doctype html><title>links</title><base href="/dir/"><body><a id=rel href=rel>x</a><a id=nr rel=noreferrer href=/nr>x</a>
<a id=rp referrerpolicy=origin href=/rp>x</a><a id=mail href="mailto:a@b.c">x</a><a id=js href="javascript:void(parent.R.script=%5B1,%22%C3%A9%22%5D.join())">x</a>
<a id=nothing href="javascript:void(0)">x</a><a id=empty href="">x</a><a id=bad href="http://[">x</a><a id=hash href="/links#x">x</a><a id=dl download href=/dl>x</a>
<form action=/sub><button id=sb name=q value=1><b id=sbb>x</b></button></form><map><area id=ar href=/area></map></body>"""
SCRIPT = r"""(async () => {
const O = %s, R = window.R = {}, body = document.body, wait = ms => new Promise(r => setTimeout(r, ms));
const step = async (n, f) => { try { R[n] = await f(); } catch (e) { R[n] = 'ERR ' + e.name; } };
const div = () => body.appendChild(document.createElement('div')), settled = (e, src) => new Promise(r => { e.onload = e.onerror = r; e.src = src; });
const shown = (n, make) => step('image by ' + n, () => { const i = make(); return new Promise(r => { i.addEventListener('load', () => r('load')); i.addEventListener('error', () => r('error')); setTimeout(r, i.expect || 4000, 'nothing'); }); });
const quiet = i => { i.expect = 700; return i; };
for (const p of [null, '', 'no-referrer', 'origin', 'same-origin', 'unsafe-url', 'NO-REFERRER', 'bogus']) for (const o of 'AB') {
  const i = new Image(); if (p !== null) i.referrerPolicy = p; await settled(i, O[o] + '/i?name=' + encodeURIComponent('image ' + o + ' ' + p));
}
{ const i = new Image(), done = settled(i, '/i?name=image,%%20policy%%20set%%20after%%20src'); i.referrerPolicy = 'no-referrer'; await done; }
for (const p of ['auto', 'high', 'low']) {
  for (const mode of ['cors', 'no-cors']) await fetch('/x?name=' + encodeURIComponent('fetch ' + p + ' ' + mode), {priority: p, mode});
  const i = new Image(); i.fetchPriority = p; await settled(i, '/i?name=image%%20priority%%20' + p);
  const s = document.createElement('script'); s.fetchPriority = p; body.append(s); await settled(s, '/s?name=script%%20priority%%20' + p);
}
await fetch(new Request('/x?name=request%%20high', {priority: 'high'})); await fetch(new Request('/x?name=request%%20high,%%20init%%20low', {priority: 'high'}), {priority: 'low'});
await fetch(new Request('/x?name=request%%20high,%%20cloned', {priority: 'high'}).clone()); await fetch('/x?name=own%%20header', {priority: 'high', headers: {Priority: 'u=7'}});
await new Promise(r => { const w = new Worker('/w?name=worker'); w.onmessage = w.onerror = r; });
await Promise.all([
  shown('innerHTML', () => { const d = div(); d.innerHTML = '<img src=/i>'; return d.firstChild; }), shown('innerHTML of a detached element', () => { const d = window.k1 = document.createElement('div'); d.innerHTML = '<p><img src=/i>'; return d.querySelector('img'); }),
  shown('insertAdjacentHTML', () => { const d = div(); d.insertAdjacentHTML('beforeend', '<img src=/i>'); return d.firstChild; }), shown('outerHTML', () => { const d = div(); d.innerHTML = '<i></i>'; d.firstChild.outerHTML = '<img src=/i>'; return d.firstChild; }),
  shown('a contextual fragment', () => (window.k2 = document.createRange().createContextualFragment('<img src=/i>')).firstChild), shown('template contents', () => { const t = window.k3 = document.createElement('template'); t.innerHTML = '<img src=/i>'; return quiet(t.content.firstChild); }),
  shown('DOMParser', () => quiet((window.k4 = new DOMParser().parseFromString('<img src=/i>', 'text/html')).images[0])), shown('innerHTML without src', () => { const d = div(); d.innerHTML = '<img alt=x>'; return quiet(d.firstChild); }), shown('innerHTML with an empty src', () => { const d = div(); d.innerHTML = '<img src="">'; return d.firstChild; }),
]);
const frame = (src, at) => new Promise(r => { const f = document.createElement('iframe'); f.onload = () => { f.onload = null; r(f); }; f.src = src; (at || body).appendChild(f); });
const click = (n, act) => step('click ' + n, async () => {
  const f = await frame('/links'), W = f.contentWindow; let loads = 0; f.onload = () => loads++; act(id => W.document.getElementById(id), W); await wait(900);
  const l = f.contentWindow.location, r = f.contentDocument.referrer; return [loads, l.pathname + l.search + l.hash, r ? new URL(r).pathname : 'none'].join(' ');
});
const mouse = (W, o, type) => new W.MouseEvent(type || 'click', {bubbles: true, cancelable: true, ...o});
const cases = {
  'relative to base': $ => $('rel').click(), 'rel=noreferrer': $ => $('nr').click(), 'referrerpolicy': $ => $('rp').click(), 'mailto': $ => $('mail').click(), 'javascript': $ => $('js').click(), 'javascript:void(0)': $ => $('nothing').click(),
  'empty href': $ => $('empty').click(), 'href that is no address': $ => $('bad').click(), 'fragment': $ => $('hash').click(), 'download': $ => $('dl').click(), 'area': $ => $('ar').click(), 'inside a submit button': $ => $('sbb').click(),
  'on a new link outside the document': ($, W) => { const a = W.document.createElement('a'); a.href = '/new'; a.click(); }, 'prevented': $ => { $('nr').onclick = e => e.preventDefault(); $('nr').click(); }, 'that changes href': $ => { $('nr').onclick = e => { e.target.href = '/changed'; }; $('nr').click(); },
  'that removes the link': $ => { $('nr').onclick = e => e.target.remove(); $('nr').click(); }, 'inside a disabled button': $ => { $('sb').disabled = true; $('sbb').click(); }, 'for a frame that is not there': $ => { $('nr').target = 'nosuch'; $('nr').click(); },
  'dispatched': ($, W) => $('nr').dispatchEvent(mouse(W)), 'dispatched as a plain event': ($, W) => $('nr').dispatchEvent(new W.Event('click', {bubbles: true, cancelable: true})), 'dispatched with ctrl': ($, W) => $('nr').dispatchEvent(mouse(W, {ctrlKey: true})), 'dispatched, middle button': ($, W) => $('nr').dispatchEvent(mouse(W, {button: 1})),
  'dispatched on a submit button': ($, W) => $('sb').dispatchEvent(mouse(W)), 'dispatched inside, not bubbling': ($, W) => { $('nr').innerHTML = '<b id=in>x</b>'; $('in').dispatchEvent(mouse(W, {bubbles: false})); }, 'dispatched mousedown': ($, W) => $('nr').dispatchEvent(mouse(W, {}, 'mousedown')),
};
const names = Object.keys(cases); for (let i = 0; i < names.length; i += 9) await Promise.all(names.slice(i, i + 9).map(n => click(n, cases[n])));
await step('click for a named frame', async () => { const f = await frame('/links'), a = body.appendChild(document.createElement('a')); f.name = 'named'; a.href = '/named'; a.target = 'named'; const loaded = new Promise(r => f.onload = r); a.click(); await loaded; return f.contentWindow.location.pathname + ' ' + new URL(f.contentDocument.referrer).pathname; });
await step('click for the parent frame', async () => { const f = await frame('/links'), g = f.contentDocument.createElement('iframe'); await new Promise(r => { g.onload = r; g.src = '/links'; f.contentDocument.body.append(g); }); const a = g.contentDocument.getElementById('rp'); a.target = '_parent'; const loaded = new Promise(r => f.onload = r); a.click(); await loaded; return f.contentWindow.location.pathname; });
const move = (n, act) => step('iframe ' + n, async () => { const d = div(), f = await frame('/x', d); f.contentWindow.mark = 1; let loads = 0; f.onload = () => loads++; act(f, d); await wait(600); return loads + ' ' + typeof f.contentWindow.mark; });
await Promise.all([move('moved', (f, d) => div().append(f)), move('moved with its parent', (f, d) => div().append(d)), move('inserted before itself', (f, d) => d.insertBefore(f, f)), move('left alone while a sibling moves', (f, d) => { const p = document.createElement('p'); d.prepend(p); d.append(p); }), move('removed and put back', (f, d) => { f.remove(); d.append(f); }),
  step('about:blank iframe moved', async () => { const f = document.createElement('iframe'); div().append(f); f.contentWindow.mark = 1; let loads = 0; f.onload = () => loads++; div().append(f); const now = loads; await wait(50); return [now, loads, typeof f.contentWindow.mark].join(' '); })]);
await step('MutationObserver records of nodes moved', async () => {
  const d = div(), records = []; d.innerHTML = '<p id=o><i id=m1></i><i id=m2></i><i id=m3></i></p><p id=t><b id=t1></b></p>';
  const o = new MutationObserver(l => l.forEach(r => records.push([r.target.id, '-' + Array.from(r.removedNodes, n => n.id), '+' + Array.from(r.addedNodes, n => n.id), r.previousSibling && r.previousSibling.id, r.nextSibling && r.nextSibling.id].join())));
  o.observe(d, {childList: true, subtree: true}); const $ = id => document.getElementById(id);
  for (const act of [() => $('t').append($('m1')), () => $('t').prepend($('m2'), $('m3')), () => $('t1').after($('m1')), () => $('t1').before($('t1')), () => $('t1').replaceWith($('m2')), () => $('o').appendChild($('m3'))]) { act(); await wait(0); records.push('/'); }
  o.disconnect(); return records.join(' ');
});
window.finished = true;
})().catch(e => { R.fatal = String(e); window.finished = true; })"""


class Site:
    def __init__(self):
        self.requests, self.origins, site = {}, {}, self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                url = urllib.parse.urlsplit(self.path)
                name = urllib.parse.parse_qs(url.query).get("name", [""])[0]
                if name:
                    site.requests["request: " + name] = {
                        key.lower(): site.short(value) if key.lower() == "referer" else value
                        for key, value in self.headers.items() if key.lower() in FIELDS}
                kind, page = {
                    "/i": ("image/gif", GIF), "/s": ("text/javascript", b""), "/links": ("text/html", LINKS.encode()),
                    "/w": ("text/javascript", b"importScripts('/s?name=importScripts'); fetch('/x?name=fetch%20in%20a%20worker', {priority: 'low'}).then(() => postMessage(1))"),
                }.get(url.path, ("text/html", b"<!doctype html><body>x</body>"))
                self.send_response(200)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(page)))
                self.end_headers()
                self.wfile.write(page)

        for name, host in (("A", "127.0.0.1"), ("B", "localhost")):
            server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            server.daemon_threads = True
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self.origins[name] = f"http://{host}:{server.server_address[1]}"

    def short(self, referer):
        for name, origin in self.origins.items():
            if referer.startswith(origin + "/"):
                return name + ("+path" if len(referer) > len(origin) + 1 else "")
        return referer

    def script(self):
        return SCRIPT % json.dumps(self.origins)


def main():
    from ruyijs import Context
    expected, site = json.loads(Path(__file__).with_name("page_requests.json").read_text("utf-8")), Site()
    with Context(timeout=110) as ctx:
        ctx.configure_clock("system")
        ctx.navigate(site.origins["A"] + "/top?x=1")
        ctx.eval("{ const s = document.createElement('script'); s.textContent = " + json.dumps(site.script()) + "; document.body.appendChild(s); }")
        deadline = time.monotonic() + 100
        while ctx.eval("!!window.finished") is not True and time.monotonic() < deadline:
            ctx.advance(20)
        got = {**json.loads(ctx.eval("JSON.stringify(R)")), **site.requests}
    # What the host clicks opens in the one tab there is.
    with Context(timeout=60) as ctx:
        ctx.configure_clock("system")
        ctx.navigate(site.origins["A"] + "/links")
        ctx.eval("document.getElementById('nr').target = '_blank'; document.getElementById('nr').click(); void 0")
        ctx.advance(200)
        stayed = ctx.eval("location.pathname")
        ctx.click("document.getElementById('nr')")
        for _ in range(100):
            ctx.advance(20)
            if ctx.eval("location.pathname") != "/links":
                break
        tabs = [stayed, ctx.eval("location.pathname")]
    wrong = [name for name in {**expected, **got} if got.get(name) != expected.get(name)]
    for name in wrong:
        print(f"FAIL {name}\n     Firefox: {expected.get(name)}\n     got:     {got.get(name)}")
    print(f"{len(expected) - len([n for n in wrong if n in expected])} of {len(expected)} as Firefox 160")
    print(f"{'ok  ' if tabs == ['/links', '/nr'] else 'FAIL'} a link for a new tab, clicked by script and by the host: {tabs}")
    if wrong or tabs != ["/links", "/nr"]:
        raise SystemExit("page_requests_check FAILED")
    print("page_requests_check: all passed")


if __name__ == "__main__":
    main()
