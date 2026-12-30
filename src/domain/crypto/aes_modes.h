#ifndef RUYIJS_DOMAIN_CRYPTO_AES_MODES_H
#define RUYIJS_DOMAIN_CRYPTO_AES_MODES_H
// AES-CTR (NIST SP 800-38A), AES-GCM with any IV (SP 800-38D) and AES key wrap
// (RFC 3394) over a block cipher the caller supplies: `blocks(in, out, size)`
// runs whole 16-byte blocks through one key in one direction and may work in place.
#include <cstddef>
#include <cstdint>
#include <utility>
#include <vector>

namespace ruyijs::domain::crypto {

inline constexpr size_t kAesBlock = 16;

// The low `bits` bits of `counter` count, the rest stay. False when the input
// needs more than 2^bits - 2 blocks, which is NSS's limit (freebl, CTR_Update).
template <class Blocks>
bool AesCtr(const Blocks& blocks, const std::vector<uint8_t>& counter, unsigned bits, const std::vector<uint8_t>& input,
            std::vector<uint8_t>* out) {
  if (counter.size() != kAesBlock || !bits || bits > 8 * kAesBlock) return false;
  if (bits < 32 && input.size() > ((uint64_t(1) << bits) - 2) * kAesBlock) return false;
  std::vector<uint8_t> block = counter, stream;
  stream.reserve((input.size() + kAesBlock - 1) / kAesBlock * kAesBlock);
  while (stream.size() < input.size()) {
    stream.insert(stream.end(), block.begin(), block.end());
    unsigned left = bits;
    for (size_t i = kAesBlock; i-- > 0 && left;) {
      const uint8_t mask = left >= 8 ? 0xff : uint8_t((1u << left) - 1);
      const uint8_t next = uint8_t((block[i] & mask) + 1) & mask;
      block[i] = uint8_t((block[i] & ~mask) | next);
      if (next) break;  // no carry
      left -= left >= 8 ? 8 : left;
    }
  }
  if (!stream.empty() && !blocks(stream.data(), stream.data(), stream.size())) return false;
  out->resize(input.size());
  for (size_t i = 0; i < input.size(); ++i) (*out)[i] = uint8_t(input[i] ^ stream[i]);
  return true;
}

// GHASH of whole and zero-padded blocks under the hash key `h`.
class Ghash {
 public:
  explicit Ghash(const uint8_t* h) : high_(Load(h)), low_(Load(h + 8)) {}
  void Update(const uint8_t* data, size_t size) {
    for (size_t at = 0; at < size; at += kAesBlock) {
      uint8_t block[kAesBlock] = {};
      for (size_t i = 0; i < kAesBlock && at + i < size; ++i) block[i] = data[at + i];
      Mix(Load(block), Load(block + 8));
    }
  }
  void Lengths(size_t first, size_t second) { Mix(uint64_t(first) * 8, uint64_t(second) * 8); }
  std::vector<uint8_t> Finish() const {
    std::vector<uint8_t> out(kAesBlock);
    for (int i = 0; i < 8; ++i) { out[i] = uint8_t(yh_ >> (56 - 8 * i)); out[8 + i] = uint8_t(yl_ >> (56 - 8 * i)); }
    return out;
  }
 private:
  static uint64_t Load(const uint8_t* p) { uint64_t v = 0; for (int i = 0; i < 8; ++i) v = v << 8 | p[i]; return v; }
  void Mix(uint64_t high, uint64_t low) {
    high ^= yh_; low ^= yl_;
    uint64_t zh = 0, zl = 0, vh = high_, vl = low_;
    for (int i = 0; i < 128; ++i) {
      const uint64_t take = 0 - ((i < 64 ? high >> (63 - i) : low >> (127 - i)) & 1);
      zh ^= vh & take; zl ^= vl & take;
      const uint64_t carry = 0 - (vl & 1);
      vl = vl >> 1 | vh << 63;
      vh = vh >> 1 ^ (carry & 0xe100000000000000u);
    }
    yh_ = zh; yl_ = zl;
  }
  uint64_t high_, low_, yh_ = 0, yl_ = 0;
};

// Encryption returns ciphertext || tag, decryption takes it. `encrypt_block` is
// the cipher in the encrypting direction for both.
template <class Blocks>
bool AesGcmAnyIv(const Blocks& encrypt_block, const std::vector<uint8_t>& iv, const std::vector<uint8_t>& aad, size_t tag_size,
                 const std::vector<uint8_t>& input, bool encrypt, std::vector<uint8_t>* out) {
  if (iv.empty() || tag_size < 4 || tag_size > kAesBlock || (!encrypt && input.size() < tag_size)) return false;
  uint8_t h[kAesBlock] = {};
  if (!encrypt_block(h, h, kAesBlock)) return false;
  std::vector<uint8_t> first(kAesBlock, 0);
  if (iv.size() == 12) {
    for (size_t i = 0; i < 12; ++i) first[i] = iv[i];
    first[15] = 1;
  } else {
    Ghash hash(h);
    hash.Update(iv.data(), iv.size());
    hash.Lengths(0, iv.size());
    first = hash.Finish();
  }
  std::vector<uint8_t> counter = first, text(input.begin(), input.end() - ptrdiff_t(encrypt ? 0 : tag_size)), result;
  for (size_t i = kAesBlock; i-- > 12;) if (++counter[i]) break;
  if (!AesCtr(encrypt_block, counter, 32, text, &result)) return false;
  const std::vector<uint8_t>& cipher = encrypt ? result : text;
  Ghash hash(h);
  hash.Update(aad.data(), aad.size());
  hash.Update(cipher.data(), cipher.size());
  hash.Lengths(aad.size(), cipher.size());
  std::vector<uint8_t> tag = hash.Finish();
  if (!encrypt_block(first.data(), first.data(), kAesBlock)) return false;
  for (size_t i = 0; i < kAesBlock; ++i) tag[i] ^= first[i];
  if (encrypt) {
    result.insert(result.end(), tag.begin(), tag.begin() + ptrdiff_t(tag_size));
  } else {
    uint8_t difference = 0;
    for (size_t i = 0; i < tag_size; ++i) difference |= uint8_t(tag[i] ^ input[text.size() + i]);
    if (difference) return false;
  }
  *out = std::move(result);
  return true;
}

// The wrapped form is eight bytes longer. A key of one 64-bit half is refused,
// as RFC 3394 and NSS do.
inline constexpr uint8_t kWrapValue = 0xa6;
inline bool WrappableSize(size_t size) { return size >= 16 && size % 8 == 0; }

template <class Blocks>
bool AesKeyWrap(const Blocks& encrypt, const std::vector<uint8_t>& key, std::vector<uint8_t>* out) {
  if (!WrappableSize(key.size())) return false;
  const size_t halves = key.size() / 8;
  std::vector<uint8_t> r(8, kWrapValue);
  r.insert(r.end(), key.begin(), key.end());
  uint8_t block[kAesBlock];
  for (uint64_t step = 1; step <= 6 * halves; ++step) {
    uint8_t* const half = r.data() + 8 * ((step - 1) % halves + 1);
    for (int i = 0; i < 8; ++i) { block[i] = r[i]; block[8 + i] = half[i]; }
    if (!encrypt(block, block, kAesBlock)) return false;
    for (int i = 0; i < 8; ++i) { r[i] = uint8_t(block[i] ^ (step >> (56 - 8 * i))); half[i] = block[8 + i]; }
  }
  *out = std::move(r);
  return true;
}

// False when the integrity value does not come back.
template <class Blocks>
bool AesKeyUnwrap(const Blocks& decrypt, const std::vector<uint8_t>& wrapped, std::vector<uint8_t>* out) {
  if (wrapped.size() < 24 || wrapped.size() % 8) return false;
  const size_t halves = wrapped.size() / 8 - 1;
  std::vector<uint8_t> r = wrapped;
  uint8_t block[kAesBlock];
  for (uint64_t step = 6 * halves; step > 0; --step) {
    uint8_t* const half = r.data() + 8 * ((step - 1) % halves + 1);
    for (int i = 0; i < 8; ++i) { block[i] = uint8_t(r[i] ^ (step >> (56 - 8 * i))); block[8 + i] = half[i]; }
    if (!decrypt(block, block, kAesBlock)) return false;
    for (int i = 0; i < 8; ++i) { r[i] = block[i]; half[i] = block[8 + i]; }
  }
  uint8_t difference = 0;
  for (int i = 0; i < 8; ++i) difference |= uint8_t(r[i] ^ kWrapValue);
  if (difference) return false;
  out->assign(r.begin() + 8, r.end());
  return true;
}

}  // namespace ruyijs::domain::crypto
#endif
