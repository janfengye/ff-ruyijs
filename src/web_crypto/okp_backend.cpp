#include "web_crypto/okp_backend.h"
#include <algorithm>
#include <limits>
#if defined(__clang__)
#pragma clang diagnostic ignored "-Weverything"
#endif
// C sources, as Firefox has them (tools/hacl_native.py adds the include paths).
#include "verified/Hacl_Curve25519_51.c"
#include "verified/Hacl_Ed25519.c"
namespace ruyijs::web_crypto {
namespace {
using ruyijs::domain::crypto::kOkpBytes;
using ruyijs::domain::crypto::OkpCurve;
using Bytes = std::vector<uint8_t>;
uint8_t* In(const Bytes& bytes) {  // HACL* takes its inputs without const and never writes them
  static uint8_t empty = 0;
  return bytes.empty() ? &empty : const_cast<uint8_t*>(bytes.data());
}
bool Fits(const Bytes& message) { return message.size() <= std::numeric_limits<uint32_t>::max() - 64; }
}  // namespace
bool OkpDerivePublic(domain::crypto::OkpKey* key) {
  if (key->d.size() != kOkpBytes) return false;
  key->x.assign(kOkpBytes, 0);
  hacl_digest_failed = false;
  if (key->curve == OkpCurve::Ed25519) Hacl_Ed25519_secret_to_public(key->x.data(), In(key->d));
  else Hacl_Curve25519_51_secret_to_public(key->x.data(), In(key->d));
  return !hacl_digest_failed;
}
bool Ed25519Sign(const Bytes& seed, const Bytes& message, Bytes* out) {
  if (seed.size() != kOkpBytes || !Fits(message)) return false;
  out->assign(64, 0);
  hacl_digest_failed = false;
  Hacl_Ed25519_sign(out->data(), In(seed), uint32_t(message.size()), In(message));
  return !hacl_digest_failed;
}
bool Ed25519Verify(const Bytes& point, const Bytes& message, const Bytes& signature, bool* valid) {
  *valid = false;
  if (point.size() != kOkpBytes || !Fits(message)) return false;
  if (signature.size() != 64) return true;
  hacl_digest_failed = false;
  *valid = Hacl_Ed25519_verify(In(point), uint32_t(message.size()), In(message), In(signature));
  if (hacl_digest_failed) *valid = false;
  return !hacl_digest_failed;
}
bool X25519Secret(const Bytes& scalar, const Bytes& point, Bytes* out) {
  if (scalar.size() != kOkpBytes || point.size() != kOkpBytes) return false;
  out->assign(kOkpBytes, 0);
  return Hacl_Curve25519_51_ecdh(out->data(), In(scalar), In(point));
}
bool X25519PointAllowed(const Bytes& point) {
  // security/nss/lib/freebl/ecl/ecp_25519.c, ec_Curve25519_pt_validate.
  static const Bytes kOrder8a = {0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a,
                                 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00};
  static const Bytes kOrder8b = {0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef, 0x5b,
                                 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f, 0x11, 0x57};
  if (point.size() != kOkpBytes) return false;
  const auto same = [&](Bytes base, uint8_t first, uint8_t last) { base.front() = first; base.back() = last; return point == base; };
  const Bytes zeros(kOkpBytes, 0), ones(kOkpBytes, 0xff);
  if (same(zeros, 0, 0) || same(zeros, 1, 0) || same(kOrder8a, 0xe0, 0x00) || same(kOrder8a, 0xcd, 0x80) ||
      same(kOrder8b, 0x5f, 0x57) || same(kOrder8b, 0x4c, 0xd7)) return false;
  for (uint8_t first : {0xec, 0xed, 0xee}) if (same(ones, first, 0x7f)) return false;  // p - 1, p, p + 1
  for (uint8_t first : {0xd9, 0xda, 0xdb}) if (same(ones, first, 0xff)) return false;  // 2p - 1, 2p, 2p + 1
  return true;
}
}  // namespace ruyijs::web_crypto
