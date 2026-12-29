// The SHA-512 calls of verified/Hacl_Ed25519.c, answered by the realm's digest
// backend. NSS's own shim of this name calls freebl. C++: the one unit that
// includes the C sources is src/web_crypto/okp_backend.cpp.
#pragma once
#include <cstdint>
#include <initializer_list>
#include <utility>
#include <vector>

#include "web_crypto/digest_backend.h"

namespace ruyijs::web_crypto {
// Set when a digest failed; okp_backend.cpp then drops the whole result.
inline thread_local bool hacl_digest_failed = false;
inline void HaclSha512(uint8_t* out, std::initializer_list<std::pair<const uint8_t*, size_t>> parts) {
  std::vector<uint8_t> input;
  for (const auto& part : parts) input.insert(input.end(), part.first, part.first + part.second);
  DigestBytes digest;
  if (!ComputeDigest(HashAlgorithm::Sha512, input.data(), input.size(), &digest)) hacl_digest_failed = true;
  for (size_t i = 0; i < 64; ++i) out[i] = digest.data[i];
}
}  // namespace ruyijs::web_crypto

static inline void sha512_pre_msg(uint8_t* hash, uint8_t* prefix, uint32_t len, uint8_t* input) {
  ruyijs::web_crypto::HaclSha512(hash, {{prefix, 32}, {input, len}});
}
static inline void sha512_pre_pre2_msg(uint8_t* hash, uint8_t* prefix, uint8_t* prefix2, uint32_t len, uint8_t* input) {
  ruyijs::web_crypto::HaclSha512(hash, {{prefix, 32}, {prefix2, 32}, {input, len}});
}
static inline void Hacl_Streaming_SHA2_hash_512(uint8_t* secret, uint32_t len, uint8_t* expanded) {
  ruyijs::web_crypto::HaclSha512(expanded, {{secret, len}});
}
