#ifndef RUYIJS_DOMAIN_CRYPTO_RSA_PRIVATE_H
#define RUYIJS_DOMAIN_CRYPTO_RSA_PRIVATE_H
// The private half of an RSA key: its CRT values, the check an imported key has
// to pass, the private operation, and the PKCS #8 form (RFC 5208 around
// RFC 8017's RSAPrivateKey).
#include <cstddef>
#include <cstdint>
#include <vector>

#include "domain/crypto/ec_der.h"
#include "domain/crypto/rsa_key.h"
#include "domain/crypto/rsa_spki.h"

namespace ruyijs::domain::crypto {

struct RsaCrt {
  std::vector<uint8_t> exponent1, exponent2, coefficient;  // dp, dq, qi
};

inline bool Load(const std::vector<uint8_t>& bytes, BigUInt* out) {
  return !bytes.empty() && bytes.size() <= kMaxModulusBytes && out->FromBytes(bytes.data(), bytes.size());
}

// dp, dq and qi of a consistent key: n = p * q, e * d = 1 modulo p - 1 and
// q - 1. False for any other key, which NSS refuses to import too.
inline bool RsaCrtOf(const RsaKey& key, RsaCrt* out) {
  BigUInt n, e, d, p, q, one, product, quotient, rest, less, dp, dq, qi, q_mod_p;
  if (!Load(key.modulus, &n) || !Load(key.exponent, &e) || !Load(key.private_exponent, &d) ||
      !Load(key.prime1, &p) || !Load(key.prime2, &q)) return false;
  one.SetUint(1);
  if (!p.IsOdd() || p.IsOne() || !q.IsOdd() || q.IsOne() || !e.IsOdd() || e.IsOne() ||
      p.Compare(q) == 0 || d.Compare(n) >= 0 || p.size + q.size > kMaxLimbs) return false;
  Mul(p, q, &product);
  if (product.Compare(n) != 0) return false;
  const struct { const BigUInt& prime; BigUInt* exponent; } halves[] = {{p, &dp}, {q, &dq}};
  for (const auto& half : halves) {
    if (!Sub(half.prime, one, &less) || !DivMod(d, less, &quotient, half.exponent) ||
        !MulMod(*half.exponent, e, less, &rest) || !rest.IsOne()) return false;
  }
  if (!DivMod(q, p, &quotient, &q_mod_p) || !ModInverseOdd(q_mod_p, p, &qi)) return false;
  *out = {BytesOf(dp), BytesOf(dq), BytesOf(qi)};
  return true;
}

// input^d mod n through the two primes (RFC 8017, 5.1.2). The result is checked
// with the public exponent, so a wrong half can never leave the function.
inline bool RsaPrivate(const RsaKey& key, const uint8_t* input, size_t size, std::vector<uint8_t>* out) {
  RsaCrt crt;
  BigUInt n, e, p, q, dp, dq, qi, value, m1, m2, m2_mod_p, difference, h, product, result, check, quotient;
  if (!RsaCrtOf(key, &crt) || size > kMaxModulusBytes || !Load(key.modulus, &n) || !Load(key.exponent, &e) ||
      !Load(key.prime1, &p) || !Load(key.prime2, &q) || !Load(crt.exponent1, &dp) || !Load(crt.exponent2, &dq) ||
      !Load(crt.coefficient, &qi) || !value.FromBytes(input, size) || value.Compare(n) >= 0) return false;
  if (!ModPow(value, dp, p, &m1) || !ModPow(value, dq, q, &m2) || !DivMod(m2, p, &quotient, &m2_mod_p)) return false;
  SubMod(m1, m2_mod_p, p, &difference);
  if (!MulMod(difference, qi, p, &h)) return false;
  Mul(h, q, &product);
  Add(product, m2, &result);
  if (!ModPow(result, e, n, &check) || check.Compare(value) != 0) return false;
  out->assign(key.modulus.size(), 0);
  result.ToBytes(out->data(), out->size());
  return true;
}

namespace der {
// AlgorithmIdentifier of rsaEncryption, with its NULL parameters.
inline const std::vector<uint8_t> kRsaAlgorithm = {0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
                                                   0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00};
}  // namespace der

inline bool EncodeRsaPkcs8(const RsaKey& key, std::vector<uint8_t>* out) {
  RsaCrt crt;
  if (!RsaCrtOf(key, &crt)) return false;
  const auto numbers = der::Tlv(0x30, der::Cat({der::Tlv(0x02, {0x00}), DerInteger(key.modulus), DerInteger(key.exponent),
      DerInteger(key.private_exponent), DerInteger(key.prime1), DerInteger(key.prime2), DerInteger(crt.exponent1),
      DerInteger(crt.exponent2), DerInteger(crt.coefficient)}));
  *out = der::Tlv(0x30, der::Cat({der::Tlv(0x02, {0x00}), der::kRsaAlgorithm, der::Tlv(0x04, numbers)}));
  return true;
}

// Bytes after the PrivateKeyInfo are ignored, as in Firefox.
inline bool DecodeRsaPkcs8(const uint8_t* data, size_t size, RsaKey* out) {
  uint8_t tag; size_t body, length, b, s;
  der::Reader top{data, size, 0};
  if (!top.Next(&tag, &body, &length) || tag != 0x30) return false;
  der::Reader seq{data, body + length, body};
  if (!seq.Next(&tag, &b, &s) || tag != 0x02 || s != 1 || data[b] != 0 || !seq.Next(&tag, &b, &s) || tag != 0x30) return false;
  der::Reader algorithm{data, b + s, b};
  if (!algorithm.Next(&tag, &b, &s) || tag != 0x06 || s != 9) return false;
  for (size_t i = 0; i < s; ++i) if (data[b + i] != der::kRsaAlgorithm[4 + i]) return false;
  if (!seq.Next(&tag, &b, &s) || tag != 0x04) return false;
  der::Reader octets{data, b + s, b};
  if (!octets.Next(&tag, &b, &s) || tag != 0x30) return false;
  size_t at = b;
  const size_t end = b + s;
  if (at + 3 > end || data[at] != 0x02 || data[at + 1] != 1 || data[at + 2] != 0) return false;  // two-prime version
  at += 3;
  RsaKey key;
  RsaCrt given, crt;
  for (auto* number : {&key.modulus, &key.exponent, &key.private_exponent, &key.prime1, &key.prime2,
                       &given.exponent1, &given.exponent2, &given.coefficient})
    if (!ReadInteger(data, end, &at, number)) return false;
  if (!RsaCrtOf(key, &crt) || crt.exponent1 != given.exponent1 || crt.exponent2 != given.exponent2 ||
      crt.coefficient != given.coefficient) return false;
  *out = key;
  return true;
}

}  // namespace ruyijs::domain::crypto
#endif
