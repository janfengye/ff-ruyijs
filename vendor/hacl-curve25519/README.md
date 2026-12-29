# HACL* Curve25519 and Ed25519

The verified C sources Firefox's NSS uses for X25519 and Ed25519, copied
unchanged from `security/nss/lib/freebl/verified` of the Firefox 160.0 release
(MIT and Apache-2.0, see each file). `manifest.json` lists every file with its
source path and SHA-256; `tools/hacl_native.py` checks them before a build.

`Hacl_Hash_SHA2_shim.h` is ruyiJS's own: it stands where NSS has a header of
the same name and sends the SHA-512 calls to the realm's digest backend.
`src/web_crypto/okp_backend.cpp` includes the two C files.
