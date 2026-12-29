#ifndef RUYIJS_DOMAIN_CRYPTO_MONTGOMERY_H
#define RUYIJS_DOMAIN_CRYPTO_MONTGOMERY_H
// Modular exponentiation for an odd modulus: Montgomery products over 64-bit
// words with a fixed four-bit window. An RSA private operation is a few
// thousand products, where one Knuth division per product took most of the time.
#include <cstddef>
#include <cstdint>
#include <vector>

#include "domain/crypto/big_uint_division.h"

namespace ruyijs::domain::crypto {

class Montgomery {
 public:
  // `modulus` has to be odd and greater than one; Load() shifts a value of its
  // size by as many words again, which has to fit a BigUInt.
  bool Init(const BigUInt& modulus) {
    if (!modulus.IsOdd() || modulus.IsOne()) return false;
    words_ = (modulus.size + 1) / 2;
    if (words_ * 4 > kMaxLimbs) return false;
    value_ = modulus;
    modulus_ = Words(modulus);
    // Newton's iteration: each step doubles the correct low bits of m^-1.
    uint64_t inverse = modulus_[0];
    for (int i = 0; i < 6; ++i) inverse *= 2 - modulus_[0] * inverse;
    negative_inverse_ = 0 - inverse;
    return true;
  }
  // base^exponent mod modulus.
  bool Pow(const BigUInt& base, const BigUInt& exponent, BigUInt* out) const {
    BigUInt one, quotient, reduced;
    one.SetUint(1);
    if (!DivMod(base, value_, &quotient, &reduced)) return false;
    std::vector<std::vector<uint64_t>> power(16);
    if (!Load(one, &power[0]) || !Load(reduced, &power[1])) return false;
    std::vector<uint64_t> scratch(words_ + 2);
    for (size_t i = 2; i < power.size(); ++i) {
      power[i].resize(words_);
      Multiply(power[i - 1], power[1], &scratch, &power[i]);
    }
    std::vector<uint64_t> result = power[0];
    for (size_t nibble = (exponent.BitLength() + 3) / 4; nibble-- > 0;) {
      for (int i = 0; i < 4; ++i) Multiply(result, result, &scratch, &result);
      const size_t at = nibble / 8;
      const uint32_t digit = at < exponent.size ? (exponent.limb[at] >> (nibble % 8 * 4)) & 15u : 0;
      if (digit) Multiply(result, power[digit], &scratch, &result);
    }
    std::vector<uint64_t> unit(words_);
    unit[0] = 1;
    Multiply(result, unit, &scratch, &result);  // out of Montgomery form
    BigUInt plain;
    for (size_t i = 0; i < words_; ++i) {
      plain.limb[2 * i] = uint32_t(result[i]);
      plain.limb[2 * i + 1] = uint32_t(result[i] >> 32);
    }
    plain.size = 2 * words_;
    plain.Trim();
    *out = plain;
    return true;
  }

 private:
  __extension__ typedef unsigned __int128 Wide;

  std::vector<uint64_t> Words(const BigUInt& value) const {
    std::vector<uint64_t> words(words_);
    for (size_t i = 0; i < words_; ++i)
      words[i] = uint64_t(value.limb[2 * i]) | uint64_t(value.limb[2 * i + 1]) << 32;
    return words;
  }
  // value * 2^(64 * words) mod modulus, for a value below the modulus.
  bool Load(const BigUInt& value, std::vector<uint64_t>* out) const {
    const size_t shift = 2 * words_;
    BigUInt wide, quotient, rest;
    if (value.size + shift > kMaxLimbs) return false;
    for (size_t i = 0; i < value.size; ++i) wide.limb[i + shift] = value.limb[i];
    wide.size = value.size ? value.size + shift : 0;
    if (!DivMod(wide, value_, &quotient, &rest)) return false;
    *out = Words(rest);
    return true;
  }
  // a * b / 2^(64 * words) mod modulus (coarsely integrated operand scanning).
  void Multiply(const std::vector<uint64_t>& a, const std::vector<uint64_t>& b,
                std::vector<uint64_t>* scratch, std::vector<uint64_t>* out) const {
    const size_t n = words_;
    const uint64_t* const m = modulus_.data();
    uint64_t* const t = scratch->data();
    for (size_t i = 0; i < n + 2; ++i) t[i] = 0;
    for (size_t i = 0; i < n; ++i) {
      uint64_t carry = 0;
      for (size_t j = 0; j < n; ++j) {
        const Wide sum = Wide(a[j]) * b[i] + t[j] + carry;
        t[j] = uint64_t(sum);
        carry = uint64_t(sum >> 64);
      }
      Wide top = Wide(t[n]) + carry;
      t[n] = uint64_t(top);
      t[n + 1] = uint64_t(top >> 64);
      const uint64_t factor = t[0] * negative_inverse_;
      carry = uint64_t((Wide(factor) * m[0] + t[0]) >> 64);
      for (size_t j = 1; j < n; ++j) {
        const Wide sum = Wide(factor) * m[j] + t[j] + carry;
        t[j - 1] = uint64_t(sum);
        carry = uint64_t(sum >> 64);
      }
      top = Wide(t[n]) + carry;
      t[n - 1] = uint64_t(top);
      t[n] = t[n + 1] + uint64_t(top >> 64);
    }
    // t < 2 * modulus: one conditional subtraction.
    bool subtract = t[n] != 0;
    if (!subtract) {
      subtract = true;
      for (size_t i = n; i-- > 0;)
        if (t[i] != m[i]) { subtract = t[i] > m[i]; break; }
    }
    uint64_t borrow = 0;
    for (size_t i = 0; i < n; ++i) {
      const Wide value = Wide(t[i]) - (subtract ? m[i] : 0) - borrow;
      (*out)[i] = uint64_t(value);
      borrow = uint64_t(value >> 64) ? 1 : 0;
    }
  }

  size_t words_ = 0;
  BigUInt value_;
  std::vector<uint64_t> modulus_;
  uint64_t negative_inverse_ = 0;  // -modulus^-1 mod 2^64
};

}  // namespace ruyijs::domain::crypto
#endif
