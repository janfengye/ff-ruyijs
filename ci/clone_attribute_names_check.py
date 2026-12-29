"""Copies of an element keep attribute names that contain a colon (PR #61).

`:value`, `v-bind:title` and the like are ordinary attributes in no namespace.
Every copy goes through one path: cloneNode, importNode, adoption by another
document, template contents and Range. The expected values are Firefox 162's.
"""
from __future__ import annotations

import json

from ruyijs import Context

SCRIPT = r"""JSON.stringify((() => {
  const r = {}, step = (k, f) => { try { r[k] = f(); } catch (e) { r[k] = e.name + ': ' + e.message; } };
  const show = n => Array.from(n.attributes, a => [a.name, a.namespaceURI, a.prefix, a.localName, a.value]);
  const deep = n => [n, ...n.querySelectorAll('*')].map(show);
  const make = m => { const d = document.createElement('div'); d.innerHTML = m; return d.firstChild; };
  const other = () => document.implementation.createHTMLDocument('');
  const markup = {
    html: '<p :value="item" v-bind:title="label" @click="go" #default="d" xlink:href="#z" href="h" a:b:c="3">t<b :key="i">u</b></p>',
    svg: '<svg viewBox="0 0 1 1" :width="w" xlink:href="#a" href="#b" xml:space="preserve"><a xlink:title="t" title="n" :title="m"></a></svg>',
  };
  for (const [k, m] of Object.entries(markup)) {
    const want = JSON.stringify(deep(make(m)));
    const same = (name, f) => step(k + ' ' + name, () => { const got = JSON.stringify(deep(f())); return got === want || got; });
    r[k + ' source'] = show(make(m));
    same('cloneNode', () => make(m).cloneNode(true));
    same('template content', () => make('<template>' + m + '</template>').content.firstChild);
    same('cloned nested template', () => make('<template><template v-slot:x="2">' + m + '</template></template>').cloneNode(true).content.firstChild.content.firstChild);
    same('importNode', () => document.importNode(make('<template>' + m + '</template>').content, true).firstChild);
    same('adoptNode', () => other().adoptNode(make(m)));
    same('append to another document', () => other().body.appendChild(make(m)));
    same('Range.cloneContents', () => { const h = document.createElement('div'); h.innerHTML = m; const g = document.createRange(); g.selectNodeContents(h); return g.cloneContents().firstChild; });
    step(k + ' shallow clone', () => JSON.stringify(show(make(m).cloneNode(false))) === JSON.stringify(show(make(m))));
    step(k + ' isEqualNode', () => make(m).cloneNode(true).isEqualNode(make(m)));
  }
  step('same local name in three namespaces', () => {
    const e = document.createElement('i');
    e.setAttribute('href', 'plain'); e.setAttribute('x:href', 'colon');
    e.setAttributeNS('urn:x', 'x:href', 'ns'); e.setAttributeNS('urn:y', 'href', 'nsy');
    return show(e.cloneNode());
  });
  step('setAttributeNS still refuses', () => {
    try { document.createElement('i').setAttributeNS(null, 'a:b', 1); return 'accepted'; } catch (e) { return e.name; }
  });
  return r;
})())"""

XLINK, XML = "http://www.w3.org/1999/xlink", "http://www.w3.org/XML/1998/namespace"
plain = lambda name, value: [name, None, None, name, value]
EXPECTED = {
    "html source": [plain(":value", "item"), plain("v-bind:title", "label"), plain("@click", "go"), plain("#default", "d"),
                    plain("xlink:href", "#z"), plain("href", "h"), plain("a:b:c", "3")],
    "svg source": [plain("viewBox", "0 0 1 1"), plain(":width", "w"), ["xlink:href", XLINK, "xlink", "href", "#a"],
                   plain("href", "#b"), ["xml:space", XML, "xml", "space", "preserve"]],
    "same local name in three namespaces": [plain("href", "plain"), plain("x:href", "colon"),
                                            ["x:href", "urn:x", "x", "href", "ns"], ["href", "urn:y", None, "href", "nsy"]],
    "setAttributeNS still refuses": "NamespaceError",
}

with Context(timeout=30) as ctx:
    ctx.load_page("https://offline.invalid/clone-attributes/", "<!doctype html><body></body>")
    result = json.loads(ctx.eval(SCRIPT))
failed = []
for name, got in result.items():
    ok = got == EXPECTED.get(name, True)
    print(f"{'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f"  {json.dumps(got)[:300]}"))
    if not ok:
        failed.append(name)
if failed or len(result) != 22:
    raise SystemExit(f"clone attribute names FAILED ({len(result)} steps): {failed}")
print("clone attribute names: all match Firefox")
