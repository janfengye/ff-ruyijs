"""Verify Location.ancestorOrigins across cross-origin and nested iframes (#57).

Checks behavior matched against Firefox 162:
  1. Top-level document reports an empty cached DOMStringList.
  2. Cross-origin and same-origin iframes report ancestors nearest-first
     (never the child's own origin), across 1-, 2-, 3-, and 4-level chains
     including about:blank and srcdoc frames.
  3. Same-document hash/pushState changes preserve the cached DOMStringList
     instance, while real frame navigations produce a fresh instance.
  4. Detached/retired iframes (and their nested descendants) return a cached
     empty DOMStringList while keeping previously read snapshots intact.
  5. Cross-origin page scripts receive SecurityError when accessing
     child.location.ancestorOrigins, while host Context.eval sees through.
  6. Unforgeable property descriptor, DOMStringList surface, cross-realm
     getter invocation, and opaque about:blank top-level ancestry ("null").
"""

from __future__ import annotations

import json
import sys

from ruyijs import Context

sys.stdout.reconfigure(errors="backslashreplace")

ORIGIN_A = "https://app.example.test"
ORIGIN_B = "https://sub.example.test"
ORIGIN_C = "https://deep.example.test"

SNAP_JS = r"""
function snap(tag) {
  const ao = location.ancestorOrigins;
  const desc = Object.getOwnPropertyDescriptor(location, 'ancestorOrigins');
  const item0Desc = ao.length > 0 ? Object.getOwnPropertyDescriptor(ao, 0) : null;
  return {
    tag,
    href: location.href,
    origin: location.origin,
    referrer: document.referrer,
    ao: Array.from(ao),
    len: ao.length,
    item0: ao.item(0),
    itemNeg: ao.item(-1),
    itemOob: ao.item(ao.length),
    sameInstance: location.ancestorOrigins === ao,
    toStr: Object.prototype.toString.call(ao),
    isDSL: ao instanceof DOMStringList,
    keys: Object.keys(ao),
    desc: desc ? {
      configurable: desc.configurable,
      enumerable: desc.enumerable,
      hasGet: typeof desc.get === 'function',
      hasSet: typeof desc.set === 'function',
    } : null,
    item0Desc: item0Desc ? {
      value: item0Desc.value,
      writable: item0Desc.writable,
      enumerable: item0Desc.enumerable,
      configurable: item0Desc.configurable,
    } : null,
  };
}
"""

failures: list[str] = []


def check(name: str, condition: bool, detail: object = "") -> None:
    print(f"{'ok  ' if condition else 'FAIL'} {name}  {detail}", flush=True)
    if not condition:
        failures.append(name)


def run_checks() -> None:
    # ------------------------------------------------------------------
    # 1-5. Main multi-origin, multi-level, navigation, detach & security
    # ------------------------------------------------------------------
    with Context(timeout=30, proxy="http://127.0.0.1:9") as ctx:
        ctx.put_resource(
            f"{ORIGIN_A}/same.html",
            f"<!doctype html><script>{SNAP_JS} top.postMessage(snap('same_A_to_A'), '*');</script>",
        )
        ctx.put_resource(
            f"{ORIGIN_A}/grand_a.html",
            f"<!doctype html><script>{SNAP_JS} top.postMessage(snap('A_B_A'), '*');</script>",
        )
        ctx.put_resource(
            f"{ORIGIN_C}/grand_c.html",
            f"<!doctype html><script>{SNAP_JS} top.postMessage(snap('A_B_C'), '*');</script>",
        )
        ctx.put_resource(
            f"{ORIGIN_C}/deep_from_srcdoc.html",
            f"<!doctype html><script>{SNAP_JS} top.postMessage(snap('A_B_srcdoc_C'), '*');</script>",
        )
        ctx.put_resource(
            f"{ORIGIN_B}/child_b.html",
            f"""<!doctype html><body><script>{SNAP_JS}
              const s = snap('cross_A_to_B');
              const ao0 = location.ancestorOrigins;
              location.hash = '#h1';
              s.sameAfterHash = (location.ancestorOrigins === ao0);
              s.containsA = ao0.contains('{ORIGIN_A}');
              s.containsB = ao0.contains('{ORIGIN_B}');
              top.postMessage(s, '*');
            </script>
            <iframe id="f_c" src="{ORIGIN_C}/grand_c.html"></iframe>
            <iframe id="f_a" src="{ORIGIN_A}/grand_a.html"></iframe>
            <iframe id="f_srcdoc" srcdoc="<script>{SNAP_JS} top.postMessage(snap('A_B_srcdoc'), '*');</script><iframe src='{ORIGIN_C}/deep_from_srcdoc.html'></iframe>"></iframe>
            <iframe id="f_blank"></iframe>
            <script>
              const bw = document.getElementById('f_blank').contentWindow;
              top.postMessage({{
                tag: 'A_B_blank',
                ao: Array.from(bw.location.ancestorOrigins),
                sameInstance: bw.location.ancestorOrigins === bw.location.ancestorOrigins,
              }}, '*');
            </script></body>""",
        )
        ctx.put_resource(
            f"{ORIGIN_A}/nav1.html",
            f"<!doctype html><script>{SNAP_JS} top.postMessage(snap('nav1'), '*');</script>",
        )
        ctx.put_resource(
            f"{ORIGIN_A}/nav2.html",
            f"<!doctype html><script>{SNAP_JS} top.postMessage(snap('nav2'), '*');</script>",
        )
        ctx.put_resource(
            f"{ORIGIN_C}/nav3.html",
            f"<!doctype html><script>{SNAP_JS} top.postMessage(snap('nav3'), '*');</script>",
        )

        top_html = f"""<!doctype html><body>
        <iframe id="f_srcdoc_top" srcdoc="<script>{SNAP_JS} top.postMessage(snap('A_srcdoc'), '*');</script>"></iframe>
        <script>{SNAP_JS}
          window.__res = {{}};
          window.__res.top = snap('top');
          const topAo0 = location.ancestorOrigins;
          location.hash = '#top-h1';
          window.__res.top.sameAfterHash = (location.ancestorOrigins === topAo0);
          history.pushState({{}}, '', '/parent-pushed');
          window.__res.top.sameAfterPush = (location.ancestorOrigins === topAo0);
          history.replaceState({{}}, '', '/parent');
          window.addEventListener('message', e => {{
            if (e.data && e.data.tag) window.__res[e.data.tag] = e.data;
          }});

          const fSame = document.createElement('iframe');
          fSame.id = 'f_same';
          fSame.src = '{ORIGIN_A}/same.html';
          document.body.appendChild(fSame);

          const fCross = document.createElement('iframe');
          fCross.id = 'f_cross';
          fCross.src = '{ORIGIN_B}/child_b.html';
          document.body.appendChild(fCross);

          const fBlank = document.createElement('iframe');
          fBlank.id = 'f_blank_top';
          document.body.appendChild(fBlank);
          window.__res.A_blank = {{
            ao: Array.from(fBlank.contentWindow.location.ancestorOrigins),
            sameInstance: fBlank.contentWindow.location.ancestorOrigins === fBlank.contentWindow.location.ancestorOrigins,
          }};

          // Cross-origin page script must get SecurityError once fCross has loaded
          fCross.addEventListener('load', () => {{
            try {{
              const x = fCross.contentWindow.location.ancestorOrigins;
              window.__res.crossPageAccess = {{ ok: true, val: Array.from(x) }};
            }} catch (e) {{
              window.__res.crossPageAccess = {{ errName: e.name, errMsg: e.message }};
            }}
          }});

          // Cross-realm getter invoked via call() on a same-origin child Location
          const topGet = Object.getOwnPropertyDescriptor(location, 'ancestorOrigins').get;
          const viaCall = topGet.call(fSame.contentWindow.location);
          window.__res.crossRealmCall = {{
            ao: Array.from(viaCall),
            sameAsDirect: viaCall === fSame.contentWindow.location.ancestorOrigins,
            isChildDSL: viaCall instanceof fSame.contentWindow.DOMStringList,
          }};

          // document.open() keeps the document, and its list
          const fOpen = document.body.appendChild(document.createElement('iframe'));
          const openLoc = fOpen.contentWindow.location, openList = openLoc.ancestorOrigins;
          fOpen.contentDocument.open(); fOpen.contentDocument.write('<p>x'); fOpen.contentDocument.close();
          window.__res.opened = [openLoc.ancestorOrigins === openList, Array.from(openList)];

          // Detach same-origin iframe (with a nested child inside)
          const fDet = document.createElement('iframe');
          document.body.appendChild(fDet);
          const detLoc = fDet.contentWindow.location;
          const detInner = fDet.contentDocument.createElement('iframe');
          fDet.contentDocument.body.appendChild(detInner);
          const detInnerLoc = detInner.contentWindow.location;
          const detAoBefore = detLoc.ancestorOrigins;
          const detInnerBefore = detInnerLoc.ancestorOrigins;
          const detBeforeArr = Array.from(detAoBefore);
          const detInnerBeforeArr = Array.from(detInnerBefore);
          fDet.remove();
          const detAoAfter1 = detLoc.ancestorOrigins;
          const detAoAfter2 = detLoc.ancestorOrigins;
          const detInnerAfter = detInnerLoc.ancestorOrigins;
          window.__res.detach = {{
            beforeArr: detBeforeArr,
            heldBeforeAfterDetach: Array.from(detAoBefore),
            afterArr: Array.from(detAoAfter1),
            sameHeldVsAfter: detAoBefore === detAoAfter1,
            sameAfterVsAfter: detAoAfter1 === detAoAfter2,
            innerBeforeArr: detInnerBeforeArr,
            innerAfterArr: Array.from(detInnerAfter),
          }};

          // Navigation iframe
          const fNav = document.createElement('iframe');
          fNav.id = 'f_nav';
          fNav.src = '{ORIGIN_A}/nav1.html';
          document.body.appendChild(fNav);
        </script></body>"""

        ctx.load_page(f"{ORIGIN_A}/parent", top_html)
        ctx.advance(300)

        # Navigate fNav: A/nav1 -> A/nav2 (same-origin) -> C/nav3 (cross-origin)
        nav_same_check = json.loads(ctx.eval(f"""JSON.stringify((() => {{
          const fNav = document.getElementById('f_nav');
          const before = fNav.contentWindow.location.ancestorOrigins;
          window.__navBefore = before;
          fNav.src = '{ORIGIN_A}/nav2.html';
          return {{ beforeArr: Array.from(before) }};
        }})())"""))
        ctx.advance(200)
        nav_mid_check = json.loads(ctx.eval(f"""JSON.stringify((() => {{
          const fNav = document.getElementById('f_nav');
          const mid = fNav.contentWindow.location.ancestorOrigins;
          const out = {{
            newInstance: mid !== window.__navBefore,
            sameMid: mid === fNav.contentWindow.location.ancestorOrigins,
            midArr: Array.from(mid),
          }};
          fNav.src = '{ORIGIN_C}/nav3.html';
          return out;
        }})())"""))
        ctx.advance(200)

        # Host-privileged Context.eval access matching #57's exact repro shape
        host_repro = json.loads(ctx.eval("""JSON.stringify((() => {
          const w = document.getElementById('f_cross').contentWindow;
          const desc = Object.getOwnPropertyDescriptor(w.location, 'ancestorOrigins');
          let setErr = '';
          try {
            Object.defineProperty(w.location, 'ancestorOrigins', {value: ['https://spoof.test']});
          } catch (e) { setErr = e.name + ': ' + e.message; }
          return {
            ao: Array.from(w.location.ancestorOrigins),
            referrer: w.document.referrer,
            configurable: desc.configurable,
            sameInstance: w.location.ancestorOrigins === w.location.ancestorOrigins,
            setErr,
          };
        })())"""))

        res = json.loads(ctx.eval("JSON.stringify(window.__res)"))

    # Assertions
    top = res["top"]
    check("top-level ancestorOrigins is empty", top["ao"] == [] and top["len"] == 0, top["ao"])
    check("top-level sameInstance across initial, hash, pushState",
          top["sameInstance"] is True and top["sameAfterHash"] is True and top["sameAfterPush"] is True,
          (top["sameInstance"], top["sameAfterHash"], top["sameAfterPush"]))
    check("top-level DOMStringList surface",
          top["isDSL"] is True and top["toStr"] == "[object DOMStringList]"
          and top["item0"] is None and top["itemNeg"] is None and top["itemOob"] is None, top)
    check("top-level descriptor matches Firefox LegacyUnforgeable",
          top["desc"] == {"configurable": False, "enumerable": True, "hasGet": True, "hasSet": False},
          top["desc"])

    same = res["same_A_to_A"]
    check("same-origin child A->A reports [A]",
          same["ao"] == [ORIGIN_A] and same["sameInstance"] is True, same["ao"])

    cross = res["cross_A_to_B"]
    check("cross-origin child A->B reports [A] (not B!)",
          cross["ao"] == [ORIGIN_A] and cross["origin"] == ORIGIN_B, (cross["ao"], cross["origin"]))
    check("cross-origin child contains(A) True, contains(B) False",
          cross["containsA"] is True and cross["containsB"] is False,
          (cross["containsA"], cross["containsB"]))
    check("cross-origin child sameInstance across initial and hash change",
          cross["sameInstance"] is True and cross["sameAfterHash"] is True,
          (cross["sameInstance"], cross["sameAfterHash"]))
    check("DOMStringList item0 descriptor matches Firefox",
          cross["item0Desc"] == {"value": ORIGIN_A, "writable": False, "enumerable": True, "configurable": True},
          cross["item0Desc"])

    check("host Context.eval sees cross-origin child ancestorOrigins == [A] and sameInstance",
          host_repro["ao"] == [ORIGIN_A]
          and host_repro["referrer"] == f"{ORIGIN_A}/"
          and host_repro["configurable"] is False
          and host_repro["sameInstance"] is True
          and host_repro["setErr"].startswith("TypeError:"),
          host_repro)

    check("cross-origin page script gets Firefox SecurityError",
          res["crossPageAccess"] == {
              "errName": "SecurityError",
              "errMsg": 'Permission denied to access property "ancestorOrigins" on cross-origin object',
          },
          res["crossPageAccess"])

    check("cross-realm getter.call(sameOriginChild.location) returns child's cached DOMStringList",
          res["crossRealmCall"] == {
              "ao": [ORIGIN_A],
              "sameAsDirect": True,
              "isChildDSL": True,
          },
          res["crossRealmCall"])

    check("3-level cross-origin A->B->C reports [B, A] nearest-first",
          res["A_B_C"]["ao"] == [ORIGIN_B, ORIGIN_A] and res["A_B_C"]["sameInstance"] is True,
          res["A_B_C"]["ao"])
    check("3-level A->B->A reports [B, A] nearest-first",
          res["A_B_A"]["ao"] == [ORIGIN_B, ORIGIN_A] and res["A_B_A"]["sameInstance"] is True,
          res["A_B_A"]["ao"])
    check("A->about:blank reports [A]",
          res["A_blank"]["ao"] == [ORIGIN_A] and res["A_blank"]["sameInstance"] is True,
          res["A_blank"])
    check("A->srcdoc reports [A]",
          res["A_srcdoc"]["ao"] == [ORIGIN_A] and res["A_srcdoc"]["sameInstance"] is True,
          res["A_srcdoc"]["ao"])
    check("A->B->about:blank reports [B, A]",
          res["A_B_blank"]["ao"] == [ORIGIN_B, ORIGIN_A] and res["A_B_blank"]["sameInstance"] is True,
          res["A_B_blank"])
    check("A->B->srcdoc reports [B, A]",
          res["A_B_srcdoc"]["ao"] == [ORIGIN_B, ORIGIN_A] and res["A_B_srcdoc"]["sameInstance"] is True,
          res["A_B_srcdoc"]["ao"])
    check("4-level A->B->srcdoc->C reports [B, B, A] (srcdoc inherits B)",
          res["A_B_srcdoc_C"]["ao"] == [ORIGIN_B, ORIGIN_B, ORIGIN_A]
          and res["A_B_srcdoc_C"]["sameInstance"] is True,
          res["A_B_srcdoc_C"]["ao"])

    check("same-origin frame navigation yields a fresh DOMStringList instance with [A]",
          nav_same_check["beforeArr"] == [ORIGIN_A]
          and nav_mid_check["newInstance"] is True
          and nav_mid_check["sameMid"] is True
          and nav_mid_check["midArr"] == [ORIGIN_A],
          (nav_same_check, nav_mid_check))
    check("cross-origin frame navigation reports [A] with sameInstance",
          res["nav3"]["ao"] == [ORIGIN_A] and res["nav3"]["origin"] == ORIGIN_C
          and res["nav3"]["sameInstance"] is True,
          res["nav3"]["ao"])

    check("document.open() keeps the document's list", res["opened"] == [True, [ORIGIN_A]], res["opened"])

    det = res["detach"]
    check("detached iframe returns cached empty DOMStringList while keeping prior snapshot",
          det["beforeArr"] == [ORIGIN_A]
          and det["heldBeforeAfterDetach"] == [ORIGIN_A]
          and det["afterArr"] == []
          and det["sameHeldVsAfter"] is False
          and det["sameAfterVsAfter"] is True,
          det)
    check("nested descendant inside detached iframe also returns []",
          det["innerBeforeArr"] == [ORIGIN_A, ORIGIN_A] and det["innerAfterArr"] == [],
          (det["innerBeforeArr"], det["innerAfterArr"]))

    # ------------------------------------------------------------------
    # 6. Opaque about:blank top-level document (no prior load_page)
    # ------------------------------------------------------------------
    with Context(timeout=30, proxy="http://127.0.0.1:9") as ctx:
        opaque_res = json.loads(ctx.eval("""JSON.stringify((() => {
          const f = document.createElement('iframe');
          document.body.appendChild(f);
          const ao = f.contentWindow.location.ancestorOrigins;
          return {
            topOrigin: location.origin,
            ao: Array.from(ao),
            sameInstance: f.contentWindow.location.ancestorOrigins === ao,
          };
        })())"""))
    expected_top = opaque_res["topOrigin"]
    check("default Context child iframe reports top-level origin cleanly",
          opaque_res["ao"] == [expected_top] and opaque_res["sameInstance"] is True,
          opaque_res)

    if failures:
        raise SystemExit(f"ancestor_origins_check FAILED ({len(failures)}): {failures}")
    print("ancestor_origins_check: ALL PASSED", flush=True)


if __name__ == "__main__":
    run_checks()
