#ifndef RUYIJS_DOMAIN_CRYPTO_OKP_DER_H
#define RUYIJS_DOMAIN_CRYPTO_OKP_DER_H
// SubjectPublicKeyInfo and PKCS #8 of Ed25519 and X25519 keys (RFC 8410).
#include <cstddef>
#include <cstdint>
#include <vector>

#include "domain/crypto/ec_der.h"

namespace ruyijs::domain::crypto {

inline constexpr size_t kOkpBytes = 32;
enum class OkpCurve : uint8_t { Ed25519 = 1, X25519 = 2 };
// The public point and, for a private key, the seed or scalar.
struct OkpKey { OkpCurve curve = OkpCurve::Ed25519; std::vector<uint8_t> x, d; };

inline std::vector<uint8_t> OkpAlgorithm(OkpCurve curve) {
  return der::Tlv(0x30, der::Tlv(0x06, {0x2b, 0x65, uint8_t(curve == OkpCurve::Ed25519 ? 0x70 : 0x6e)}));
}
inline std::vector<uint8_t> EncodeOkpSpki(const OkpKey& key) {
  return der::Tlv(0x30, der::Cat({OkpAlgorithm(key.curve), der::Tlv(0x03, der::Cat({{0x00}, key.x}))}));
}
inline std::vector<uint8_t> EncodeOkpPkcs8(const OkpKey& key) {
  return der::Tlv(0x30, der::Cat({der::Tlv(0x02, {0x00}), OkpAlgorithm(key.curve), der::Tlv(0x04, der::Tlv(0x04, key.d))}));
}
inline bool IsOkpAlgorithm(const uint8_t* data, size_t body, size_t size, OkpCurve curve) {
  const auto expected = OkpAlgorithm(curve);  // SEQUENCE header of two bytes, then the body
  if (size != expected.size() - 2) return false;
  for (size_t i = 0; i < size; ++i) if (data[body + i] != expected[2 + i]) return false;
  return true;
}
inline bool DecodeOkpSpki(const uint8_t* data, size_t size, OkpCurve curve, OkpKey* out) {
  uint8_t tag; size_t body, length, b, s;
  der::Reader top{data, size, 0};
  if (!top.Next(&tag, &body, &length) || tag != 0x30 || top.at != size) return false;
  der::Reader seq{data, body + length, body};
  if (!seq.Next(&tag, &b, &s) || tag != 0x30 || !IsOkpAlgorithm(data, b, s, curve) ||
      !seq.Next(&tag, &b, &s) || tag != 0x03 || s != 1 + kOkpBytes || data[b] != 0 || seq.at != body + length) return false;
  *out = {curve, std::vector<uint8_t>(data + b + 1, data + b + s), {}};
  return true;
}
// The private value only: the caller derives the public point. Attributes and
// the public key of version 1, and bytes after the structure, are ignored, as
// in Firefox.
inline bool DecodeOkpPkcs8(const uint8_t* data, size_t size, OkpCurve curve, OkpKey* out) {
  uint8_t tag; size_t body, length, b, s;
  der::Reader top{data, size, 0};
  if (!top.Next(&tag, &body, &length) || tag != 0x30) return false;
  der::Reader seq{data, body + length, body};
  if (!seq.Next(&tag, &b, &s) || tag != 0x02 || s != 1 || data[b] > 1 ||
      !seq.Next(&tag, &b, &s) || tag != 0x30 || !IsOkpAlgorithm(data, b, s, curve) ||
      !seq.Next(&tag, &b, &s) || tag != 0x04) return false;
  der::Reader octets{data, b + s, b};
  if (!octets.Next(&tag, &b, &s) || tag != 0x04 || s != kOkpBytes) return false;
  *out = {curve, {}, std::vector<uint8_t>(data + b, data + b + s)};
  return true;
}

}  // namespace ruyijs::domain::crypto
#endif
