"""The Firefox 161 and 162 entries of the pinned runtime's necko version tables.

necko/_firefox.py and necko/_tls_profiles.py come unchanged from the runtime
runtime.json pins and end at Firefox 160. Firefox 161 and 162 send the same
ClientHello, HTTP/2 SETTINGS and WINDOW_UPDATE as 160 (all three captured), so
both get 160's profile. ci/package/runtime.py
(Windows), tools/build_necko_linux.py, tools/build_necko_darwin.py and
tools/build.py (a local helper) apply it. A changed upstream file fails the
build; a file that already carries the edit is left as it is.
"""
from pathlib import Path

PATCHES = {
    "necko/_firefox.py": ("    for version in range(100, 161)\n", "    for version in range(100, 163)\n"),
    "necko/_tls_profiles.py": ('    "160": _P7,\n', '    "160": _P7,\n    "161": _P7,\n    "162": _P7,\n'),
}


def apply(name, text):
    """`text` of `name` (LF line endings) with the edit made; unchanged when already made."""
    old, new = PATCHES[name]
    if new in text:
        return text
    if text.count(old) != 1:
        raise ValueError(f"{name}: the Firefox version table has changed")
    return text.replace(old, new)


def install(site):
    """Edit the necko package in `site` in place; each file keeps its line endings."""
    written = []
    for name in PATCHES:
        path = Path(site) / name
        raw = path.read_bytes()
        crlf = raw.count(b"\r\n") * 2 > raw.count(b"\n")
        text = apply(name, raw.decode("utf-8").replace("\r\n", "\n"))
        path.write_bytes((text.replace("\n", "\r\n") if crlf else text).encode("utf-8"))
        written.append(path)
    return written
