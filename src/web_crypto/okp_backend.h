// Ed25519 and X25519 (RFC 8032, RFC 7748) over Firefox's verified HACL* code
// (vendor/hacl-curve25519). Byte vectors in and out; keys are 32 bytes.
#ifndef RUYIJS_WEB_CRYPTO_OKP_BACKEND_H
#define RUYIJS_WEB_CRYPTO_OKP_BACKEND_H
#include <cstdint>
#include <vector>
#include "domain/crypto/okp_der.h"
namespace ruyijs::web_crypto {
// Fills key->x from key->d.
bool OkpDerivePublic(domain::crypto::OkpKey* key);
bool Ed25519Sign(const std::vector<uint8_t>& seed, const std::vector<uint8_t>& message, std::vector<uint8_t>* out);
bool Ed25519Verify(const std::vector<uint8_t>& point, const std::vector<uint8_t>& message,
                   const std::vector<uint8_t>& signature, bool* valid);
// False for an all-zero secret: the peer's point has a small order.
bool X25519Secret(const std::vector<uint8_t>& scalar, const std::vector<uint8_t>& point, std::vector<uint8_t>* out);
// NSS refuses these points when a public key is imported.
bool X25519PointAllowed(const std::vector<uint8_t>& point);
}
#endif
