"""crypto.subtle answers as Firefox does (#59): Ed25519, X25519, PBKDF2, HKDF,
RSASSA-PKCS1-v1_5, RSA-PSS and RSA-OAEP keys.

ci/webcrypto/*.js run about 800 operations on fixed keys: generateKey, import and
export in every format, signatures, derivation, and the error of each refusal.
firefox.json holds the results of Firefox 162; a long one is kept as a hash. Four
follow the source of Firefox 160 instead, where the releases differ: 160 exports
PBKDF2 keys and accepts a repeated JsonWebKey.key_ops entry.

One difference is deliberate (REFUSED): Firefox imports the spki or pkcs8 of an
X25519 key as an Ed25519 key and the reverse. WebCrypto asks for a DataError.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

from ruyijs import Context

HERE = Path(__file__).resolve().parent / "webcrypto"
REFUSED = {"X25519 xa import other key type", "Ed25519 import of the other curve", "Ed25519 import of the other private curve",
           "X25519 import of the other curve", "X25519 import of the other private curve"}
KEYS = (HERE / "keys.json").read_text("utf-8").strip()
sys.stdout.reconfigure(errors="backslashreplace")


def short(value):
    if len(json.dumps(value, ensure_ascii=False)) <= 90:
        return value
    text = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()[:32]


def run(name):
    source = (HERE / f"{name}.js").read_text("utf-8").strip().replace("KEYS", KEYS, 1)
    with Context(timeout=100) as ctx:
        ctx.load_page("https://offline.invalid/", "<!doctype html><body></body>")
        ctx.eval(f"window.__out = null; {source}.then(v => __out = v, e => __out = JSON.stringify({{fatal: String(e)}})); void 0")
        for _ in range(200):
            text = ctx.eval("window.__out")
            if text:
                return json.loads(text)
            ctx.advance(10)
    raise SystemExit(f"{name}: no result")


WORKER = """onmessage = async () => {
  try {
    const s = crypto.subtle, k = await s.generateKey('Ed25519', true, ['sign', 'verify']), d = new Uint8Array(3);
    const x = await s.generateKey('X25519', false, ['deriveBits']);
    postMessage([await s.verify('Ed25519', k.publicKey, await s.sign('Ed25519', k.privateKey, d), d),
                 (await s.deriveBits({name: 'X25519', public: x.publicKey}, x.privateKey, 256)).byteLength]);
  } catch (e) { postMessage(String(e)); }
};"""

failed = 0
expected = json.loads((HERE / "firefox.json").read_text("utf-8"))
for name, wanted in expected.items():
    wanted = {k: "ERR DataError" if k in REFUSED else v for k, v in wanted.items()}
    got = run(name)
    wrong = [k for k in {**wanted, **got} if short(got.get(k, "missing")) != wanted.get(k, "missing")]
    print(f"{'FAIL' if wrong else 'ok  '} {name}: {len(wanted) - len(wrong)} of {len(wanted)} as expected")
    for key in wrong:
        print(f"     {key}\n       expected {str(wanted.get(key, 'missing'))[:300]}\n       got      {str(got.get(key, 'missing'))[:300]}")
    failed += len(wrong)
with Context(timeout=60) as ctx:
    ctx.put_resource("https://offline.invalid/w.js", WORKER)
    ctx.load_page("https://offline.invalid/", "<!doctype html><body></body>")
    ctx.eval("window.__w = null; const w = new Worker('/w.js'); w.onmessage = e => __w = JSON.stringify(e.data); w.postMessage(0); void 0")
    for _ in range(400):
        answer = ctx.eval("window.__w")
        if answer:
            break
        ctx.advance(10)
print(f"{'ok  ' if answer == '[true,32]' else 'FAIL'} Ed25519 and X25519 in a Worker: {answer}")
if failed or answer != "[true,32]":
    raise SystemExit("webcrypto_check FAILED")
print("webcrypto_check: all as Firefox, except the deliberate refusals")
