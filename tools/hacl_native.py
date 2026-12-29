"""The frozen HACL* sources of vendor/hacl-curve25519 (X25519 and Ed25519)."""
import hashlib
import json

DIRECTORY = "vendor/hacl-curve25519"
INCLUDES = ("", "/verified", "/verified/karamel/include", "/verified/karamel/krmllib/dist/minimal")


def inputs(root):
    """Every file of the directory; the upstream ones are checked against manifest.json."""
    source = root / DIRECTORY
    for row in json.loads((source / "manifest.json").read_text("utf-8"))["files"]:
        if hashlib.sha256((source / row["path"]).read_bytes()).hexdigest() != row["sha256"]:
            raise ValueError("HACL* source differs from the frozen manifest: " + row["path"])
    return [path for path in source.rglob("*") if path.is_file()]


def include_flags(root):
    return ["-I" + str(root / (DIRECTORY + suffix)) for suffix in INCLUDES]
