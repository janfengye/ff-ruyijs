// What the key algorithms added after EC and AES share: JsonWebKey reading, key
// data that may be bytes or a JsonWebKey, and the key deriveKey() makes.
#ifndef RUYIJS_WEB_CRYPTO_JWK_H
#define RUYIJS_WEB_CRYPTO_JWK_H
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>
#include "web_crypto/crypto_key.h"
#include "web_crypto/rsa.h"
namespace ruyijs::web_crypto {
struct Jwk {
  std::map<std::string, std::string> text;  // the string members present
  std::optional<bool> ext;
  std::optional<std::vector<std::string>> key_ops;
  bool Has(const char* name) const { return text.count(name) != 0; }
  // A base64url member; false when it is absent or malformed.
  bool Bytes(const char* name, std::vector<uint8_t>* out) const;
};
// importKey's data: bytes, or the members of any other object. A JsonWebKey that
// does not convert is a DataError.
struct KeyData { bool is_jwk = false; std::vector<uint8_t> bytes; Jwk jwk; };
bool ReadKeyData(JSContext* cx, JS::HandleObject subtle, JS::HandleValue value, KeyData* out);
// The checks every algorithm makes after its own: `alg` (when `expected` is
// given), `ext` and `key_ops`.
bool JwkCompatible(JSContext* cx, const Jwk& jwk, const char* expected, bool extractable, JS::HandleObject usages, bool* ok);
// importKey/exportKey's format argument and its conversion.
bool ReadFormat(JSContext* cx, JS::HandleValue value, std::string* format);
bool ReturnBytes(JSContext* cx, const std::vector<uint8_t>& bytes, JS::MutableHandleValue result);
// {privateKey, publicKey}
bool ReturnKeyPair(JSContext* cx, JS::HandleObject privateKey, JS::HandleObject publicKey, JS::MutableHandleValue result);
// A dictionary member that is an unsigned long with [EnforceRange].
bool UnsignedMember(JSContext* cx, JS::HandleObject dictionary, const char* name, uint32_t* out, bool* valid);
// The key argument of an operation: a CryptoKey of `name` with `usage`.
bool UsableKey(JSContext* cx, JS::HandleObject subtle, JS::HandleValue value, const std::string& name, const char* usage,
               JS::MutableHandleObject key);
// deriveBits' length argument: nothing for null and undefined.
bool ReadBitLength(JSContext* cx, JS::HandleValue value, std::optional<uint32_t>* bits);
// deriveKey's target: its name and the length it asks for (none for HKDF, PBKDF2
// and algorithms deriveKey cannot make, which DerivedKey refuses).
bool ReadDerivedKeyType(JSContext* cx, JS::HandleObject subtle, JS::HandleValue type, std::string* name,
                        std::optional<uint32_t>* bits);
bool DerivedKey(JSContext* cx, JS::HandleObject subtle, const std::string& name, JS::HandleValue type,
                const std::vector<uint8_t>& raw, bool extractable, JS::HandleValue usages, JS::MutableHandleValue result);
SubtleStatus OkpOperation(JSContext* cx, JS::HandleObject subtle, unsigned operation, const JS::CallArgs& args,
                          JS::MutableHandleValue result);
SubtleStatus KdfOperation(JSContext* cx, JS::HandleObject subtle, unsigned operation, const JS::CallArgs& args,
                          JS::MutableHandleValue result);
// kdf.cpp: an HKDF or PBKDF2 key over raw bytes; hmac.cpp: an HMAC key.
bool KdfKeyFromRaw(JSContext* cx, JS::HandleObject subtle, const std::string& name, const std::vector<uint8_t>& raw,
                   bool extractable, JS::HandleValue usages, JS::MutableHandleValue result);
bool HmacKeyFromRaw(JSContext* cx, JS::HandleObject subtle, JS::HandleValue type, const std::vector<uint8_t>& raw,
                    bool extractable, JS::HandleValue usages, JS::MutableHandleValue result);
}
#endif
