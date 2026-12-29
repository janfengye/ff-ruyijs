#ifndef RUYIJS_DOMAIN_CRYPTO_RSA_SIGNATURE_H
#define RUYIJS_DOMAIN_CRYPTO_RSA_SIGNATURE_H
// RSASSA-PKCS1-v1_5 and RSASSA-PSS (RFC 8017, 8.1 and 8.2) over a message
// digest the caller computed. MGF1 uses the message's hash, as WebCrypto does.
#include <cstddef>
#include <cstdint>
#include <vector>

#include "domain/crypto/rsa_oaep.h"
#include "domain/crypto/rsa_private.h"

namespace ruyijs::domain::crypto {

// EMSA-PKCS1-v1_5: 00 01 FF.. 00 DigestInfo. The digest's length names its hash.
inline bool Pkcs1Encode(const std::vector<uint8_t>& digest, size_t size, std::vector<uint8_t>* out) {
  std::vector<uint8_t> oid;
  switch (digest.size()) {
    case 20: oid = {0x2b, 0x0e, 0x03, 0x02, 0x1a}; break;
    case 32: oid = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01}; break;
    case 48: oid = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02}; break;
    case 64: oid = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03}; break;
    default: return false;
  }
  const auto info = der::Tlv(0x30, der::Cat({der::Tlv(0x30, der::Cat({der::Tlv(0x06, oid), {0x05, 0x00}})),
                                             der::Tlv(0x04, digest)}));
  if (size < info.size() + 11) return false;
  out->assign(size, 0xff);
  (*out)[0] = 0x00;
  (*out)[1] = 0x01;
  (*out)[size - info.size() - 1] = 0x00;
  for (size_t i = 0; i < info.size(); ++i) (*out)[size - info.size() + i] = info[i];
  return true;
}

// H = Hash(eight zero bytes || digest || salt).
inline bool PssHash(const OaepHash& sha, const std::vector<uint8_t>& digest, const uint8_t* salt, size_t salt_size,
                    uint8_t* out) {
  std::vector<uint8_t> input(8, 0);
  input.insert(input.end(), digest.begin(), digest.end());
  input.insert(input.end(), salt, salt + salt_size);
  return sha.digest(input.data(), input.size(), out);
}

// EMSA-PSS for a modulus of `bits` bits; the block has as many bytes as the modulus.
inline bool PssEncode(const OaepHash& sha, const std::vector<uint8_t>& digest, size_t salt_size, size_t bits,
                      RandomBytes random, std::vector<uint8_t>* out) {
  const size_t used = bits - 1, size = (used + 7) / 8, whole = (bits + 7) / 8;
  if (digest.size() != sha.size || salt_size > size || size < sha.size + salt_size + 2) return false;
  std::vector<uint8_t> salt(salt_size), block(size, 0);
  if (salt_size && !random(salt.data(), salt.size())) return false;
  const size_t masked = size - sha.size - 1;
  std::vector<uint8_t> mask(masked);
  if (!PssHash(sha, digest, salt.data(), salt_size, block.data() + masked) ||
      !Mgf1(sha, block.data() + masked, sha.size, mask.data(), masked)) return false;
  block[masked - salt_size - 1] = 0x01;
  for (size_t i = 0; i < salt_size; ++i) block[masked - salt_size + i] = salt[i];
  for (size_t i = 0; i < masked; ++i) block[i] ^= mask[i];
  block[0] &= uint8_t(0xff >> (8 * size - used));
  block[size - 1] = 0xbc;
  out->assign(whole - size, 0);
  out->insert(out->end(), block.begin(), block.end());
  return true;
}

inline bool PssVerify(const OaepHash& sha, const std::vector<uint8_t>& digest, size_t salt_size, size_t bits,
                      const std::vector<uint8_t>& encoded) {
  const size_t used = bits - 1, size = (used + 7) / 8, whole = (bits + 7) / 8;
  if (encoded.size() != whole || digest.size() != sha.size || salt_size > size || size < sha.size + salt_size + 2) return false;
  if (whole != size && encoded[0]) return false;
  std::vector<uint8_t> block(encoded.end() - ptrdiff_t(size), encoded.end());
  const size_t masked = size - sha.size - 1;
  const uint8_t first = uint8_t(0xff >> (8 * size - used));
  if (block[size - 1] != 0xbc || (block[0] & uint8_t(~first))) return false;
  std::vector<uint8_t> mask(masked), expected(kMaxHashBytes);
  if (!Mgf1(sha, block.data() + masked, sha.size, mask.data(), masked)) return false;
  for (size_t i = 0; i < masked; ++i) block[i] ^= mask[i];
  block[0] &= first;
  const size_t one = masked - salt_size - 1;
  for (size_t i = 0; i < one; ++i) if (block[i]) return false;
  if (block[one] != 0x01 || !PssHash(sha, digest, block.data() + one + 1, salt_size, expected.data())) return false;
  uint8_t difference = 0;
  for (size_t i = 0; i < sha.size; ++i) difference |= uint8_t(expected[i] ^ block[masked + i]);
  return difference == 0;
}

inline size_t RsaBits(const RsaKey& key) {
  BigUInt n;
  return Load(key.modulus, &n) ? n.BitLength() : 0;
}
inline bool RsaSign(const RsaKey& key, const std::vector<uint8_t>& block, std::vector<uint8_t>* out) {
  return RsaPrivate(key, block.data(), block.size(), out);
}
// The encoded block a signature opens to; false for one that is no number below n.
inline bool RsaOpen(const RsaKey& key, const std::vector<uint8_t>& signature, std::vector<uint8_t>* block) {
  return signature.size() == key.modulus.size() &&
         RsaApply(key, key.exponent, signature.data(), signature.size(), block);
}

}  // namespace ruyijs::domain::crypto
#endif
