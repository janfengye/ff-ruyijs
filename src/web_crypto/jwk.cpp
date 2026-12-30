#include "web_crypto/jwk.h"
#include <algorithm>
#include <cmath>
#include "mozilla/Span.h"
#include "mozilla/Utf8.h"
#include "runtime/runtime.h"
#include "web_crypto/ec.h"
#include "js/Array.h"
#include "js/Conversions.h"
#include "js/Exception.h"
#include "js/JSON.h"
#include "js/Object.h"
#include "js/PropertyAndElement.h"
namespace ruyijs::web_crypto {
namespace {
bool ReadJwk(JSContext* cx, JS::HandleValue value, Jwk* out) {
  // JsonWebKey's members, read in the order WebIDL converts a dictionary.
  for (const char* name : {"alg", "crv", "d", "dp", "dq", "e", "ext", "k", "key_ops", "kty", "n", "p", "q", "qi", "use", "x", "y"}) {
    const std::string member = name;
    if (member == "ext" || member == "key_ops") {
      JS::RootedObject object(cx, &value.toObject());
      JS::RootedValue item(cx);
      if (!JS_GetProperty(cx, object, name, &item)) return false;
      if (item.isUndefined()) continue;
      if (member == "ext") { out->ext = JS::ToBoolean(item); continue; }
      uint32_t length = 0;
      bool array = false;
      if (!JS::IsArrayObject(cx, item, &array)) return false;
      if (!array) return CryptoTypeError(cx, "JsonWebKey.key_ops must be a sequence");
      JS::RootedObject list(cx, &item.toObject());
      if (!JS::GetArrayLength(cx, list, &length)) return false;
      out->key_ops.emplace();
      for (uint32_t i = 0; i < length; ++i) {
        std::string text;
        if (!JS_GetElement(cx, list, i, &item)) return false;
        JS::RootedString string(cx, JS::ToString(cx, item));
        if (!string || !ToUTF8(cx, string, &text)) return false;
        out->key_ops->push_back(std::move(text));
      }
      continue;
    }
    std::string text;
    bool present = false;
    if (!StringMember(cx, value, name, &text, &present)) return false;
    if (present) out->text.emplace(member, std::move(text));
  }
  return true;
}
}  // namespace
bool Jwk::Bytes(const char* name, std::vector<uint8_t>* out) const {
  const auto found = text.find(name);
  return found != text.end() && FromBase64Url(found->second, out);
}
bool ReadKeyData(JSContext* cx, JS::HandleObject subtle, JS::HandleValue value, KeyData* out) {
  if (!value.isObject()) return CryptoTypeError(cx, "importKey requires key data");
  JS::RootedObject buffer(cx);
  if (CryptoBuffer(cx, value, &buffer)) return RsaBytes(cx, value, &out->bytes);
  JS_ClearPendingException(cx);
  out->is_jwk = true;
  if (ReadJwk(cx, value, &out->jwk) && out->jwk.Has("kty")) return true;
  if (JS_IsThrowingOutOfMemory(cx)) return false;
  JS_ClearPendingException(cx);
  return SubtleError(cx, subtle, "DataError");
}
bool JwkCompatible(JSContext* cx, const Jwk& jwk, const char* expected, bool extractable, JS::HandleObject usages, bool* ok) {
  *ok = false;
  const auto alg = jwk.text.find("alg");
  if (expected && alg != jwk.text.end() && alg->second != expected) return true;
  if (extractable && jwk.ext && !*jwk.ext) return true;
  if (jwk.key_ops) {
    uint32_t length = 0;
    if (!JS::GetArrayLength(cx, usages, &length)) return false;
    JS::RootedValue item(cx);
    for (uint32_t i = 0; i < length; ++i) {
      std::string name;
      if (!JS_GetElement(cx, usages, i, &item)) return false;
      JS::RootedString text(cx, JS::ToString(cx, item));
      if (!text || !ToUTF8(cx, text, &name)) return false;
      if (std::find(jwk.key_ops->begin(), jwk.key_ops->end(), name) == jwk.key_ops->end()) return true;
    }
  }
  *ok = true;
  return true;
}
bool ReadSymmetricKey(JSContext* cx, JS::HandleObject subtle, const JS::CallArgs& args, KeyData* out) {
  std::string format;
  if (!ReadFormat(cx, args.get(0), &format)) return false;
  if (format != "raw" && format != "jwk") return SubtleError(cx, subtle, "NotSupportedError");
  if (!ReadKeyData(cx, subtle, args.get(1), out)) return false;
  if (out->is_jwk && format == "raw") return SubtleError(cx, subtle, "SyntaxError");
  if (out->is_jwk && !out->jwk.Bytes("k", &out->bytes)) return SubtleError(cx, subtle, "DataError");
  return !out->bytes.empty() || SubtleError(cx, subtle, "DataError");
}
bool SymmetricKeyAllowed(JSContext* cx, JS::HandleObject subtle, const Jwk* jwk, const char* use, const std::string& alg,
                         bool extractable, JS::HandleObject usages, uint32_t count) {
  if (jwk && jwk->Has("use") && jwk->text.at("use") != use) return SubtleError(cx, subtle, "DataError");
  if (!count) return SubtleError(cx, subtle, "SyntaxError");
  bool ok = true;
  if (jwk && !JwkCompatible(cx, *jwk, alg.c_str(), extractable, usages, &ok)) return false;
  return ok || SubtleError(cx, subtle, "DataError");
}
bool JwkToJson(JSContext* cx, JS::HandleObject jwk, std::vector<uint8_t>* out) {
  // Every value is base64url or a WebCrypto name, so nothing needs escaping.
  std::string json = "{", text;
  for (const char* name : {"alg", "crv", "d", "dp", "dq", "e", "ext", "k", "key_ops", "kty", "n", "p", "q", "qi", "x", "y"}) {
    bool own = false;
    JS::RootedValue value(cx);
    if (!JS_HasOwnProperty(cx, jwk, name, &own)) return false;
    if (!own) continue;
    if (!JS_GetProperty(cx, jwk, name, &value)) return false;
    json += (json.size() > 1 ? ",\"" : "\"") + std::string(name) + "\":";
    if (value.isBoolean()) { json += value.toBoolean() ? "true" : "false"; continue; }
    if (value.isString()) {
      JS::RootedString string(cx, value.toString());
      if (!ToUTF8(cx, string, &text)) return false;
      json += "\"" + text + "\"";
      continue;
    }
    JS::RootedObject list(cx, &value.toObject());
    uint32_t length = 0;
    if (!JS::GetArrayLength(cx, list, &length)) return false;
    json += "[";
    for (uint32_t i = 0; i < length; ++i) {
      if (!JS_GetElement(cx, list, i, &value)) return false;
      JS::RootedString string(cx, value.toString());
      if (!ToUTF8(cx, string, &text)) return false;
      json += (i ? ",\"" : "\"") + text + "\"";
    }
    json += "]";
  }
  json += "}";
  out->assign(json.begin(), json.end());
  return true;
}
bool JwkFromJson(JSContext* cx, JS::HandleObject subtle, const std::vector<uint8_t>& json, JS::MutableHandleValue out) {
  const char* const text = reinterpret_cast<const char*>(json.data());
  if (json.empty() || !mozilla::IsUtf8(mozilla::Span(text, json.size()))) return SubtleError(cx, subtle, "DataError");
  JS::RootedString string(cx, JS_NewStringCopyUTF8N(cx, JS::UTF8Chars(text, json.size())));
  if (!string) return false;
  if (!JS_ParseJSON(cx, string, out)) {
    if (JS_IsThrowingOutOfMemory(cx)) return false;
    JS_ClearPendingException(cx);
    return SubtleError(cx, subtle, "DataError");
  }
  if (!out.isObject()) return SubtleError(cx, subtle, "DataError");
  // Members the page put on Object.prototype are no part of the key.
  JS::RootedObject object(cx, &out.toObject());
  return JS_SetPrototype(cx, object, nullptr);
}
bool ReadFormat(JSContext* cx, JS::HandleValue value, std::string* format) {
  JS::RootedString text(cx, JS::ToString(cx, value));
  return text && ToUTF8(cx, text, format);
}
bool ReturnBytes(JSContext* cx, const std::vector<uint8_t>& bytes, JS::MutableHandleValue result) {
  JS::RootedObject buffer(cx, RsaBuffer(cx, bytes));
  if (!buffer) return false;
  result.setObject(*buffer);
  return true;
}
bool ReturnKeyPair(JSContext* cx, JS::HandleObject privateKey, JS::HandleObject publicKey, JS::MutableHandleValue result) {
  JS::RootedObject pair(cx, JS_NewPlainObject(cx));
  // CryptoKeyPair is a dictionary: members materialize in lexicographic order.
  if (!privateKey || !publicKey || !pair || !JS_DefineProperty(cx, pair, "privateKey", privateKey, JSPROP_ENUMERATE) ||
      !JS_DefineProperty(cx, pair, "publicKey", publicKey, JSPROP_ENUMERATE)) return false;
  result.setObject(*pair);
  return true;
}
bool UnsignedMember(JSContext* cx, JS::HandleObject dictionary, const char* name, uint32_t* out, bool* valid) {
  JS::RootedValue value(cx);
  double number = 0;
  *valid = false;
  if (!JS_GetProperty(cx, dictionary, name, &value)) return false;
  if (value.isUndefined()) return true;
  if (!JS::ToNumber(cx, value, &number)) return false;
  number = std::trunc(number);
  if (!(number >= 0 && number <= 4294967295.0)) return true;  // also NaN
  *out = uint32_t(number);
  *valid = true;
  return true;
}
bool UsableKey(JSContext* cx, JS::HandleObject subtle, JS::HandleValue value, const std::string& name, const char* usage,
               JS::MutableHandleObject key) {
  if (!value.isObject() || JS::GetClass(&value.toObject()) != &kCryptoKeyClass)
    return CryptoTypeError(cx, "WebCrypto requires a CryptoKey");
  key.set(&value.toObject());
  std::string algorithm;
  bool present = false;
  if (!KeyAlgorithmName(cx, value, &algorithm) || !HasUsage(cx, key, usage, &present)) return false;
  return (algorithm == name && present) || SubtleError(cx, subtle, "InvalidAccessError");
}
bool ReadBitLength(JSContext* cx, JS::HandleValue value, std::optional<uint32_t>* bits) {
  bits->reset();
  if (value.isNullOrUndefined()) return true;
  uint32_t number = 0;
  if (!JS::ToUint32(cx, value, &number)) return false;
  *bits = number;
  return true;
}
bool ReadDerivedKeyType(JSContext* cx, JS::HandleObject subtle, JS::HandleValue type, std::string* name,
                        std::optional<uint32_t>* bits) {
  bits->reset();
  if (!CryptoAlgorithmName(cx, type, name)) {
    if (JS_IsThrowingOutOfMemory(cx)) return false;
    JS_ClearPendingException(cx);
    return SubtleError(cx, subtle, "SyntaxError");
  }
  static const char* const known[] = {"AES-CBC", "AES-CTR", "AES-GCM", "AES-KW", "SHA-1", "SHA-256", "SHA-384", "SHA-512", "HMAC", "HKDF",
      "PBKDF2", "RSASSA-PKCS1-V1_5", "RSA-OAEP", "RSA-PSS", "ECDH", "ECDSA", "ED25519", "X25519", "P-256", "P-384", "P-521"};
  if (std::none_of(std::begin(known), std::end(known), [&](const char* k) { return *name == k; }))
    return SubtleError(cx, subtle, "SyntaxError");
  const bool aes = name->rfind("AES-", 0) == 0;
  if (!aes && *name != "HMAC") return true;
  JS::RootedObject dictionary(cx, type.isObject() ? &type.toObject() : nullptr);
  uint32_t length = 0;
  bool valid = false;
  if (aes) {
    if (!dictionary) return SubtleError(cx, subtle, "SyntaxError");
    if (!UnsignedMember(cx, dictionary, "length", &length, &valid)) return false;
    if (!valid) return CryptoTypeError(cx, "AesDerivedKeyParams requires length");
    if (length != 128 && length != 192 && length != 256) return SubtleError(cx, subtle, "OperationError");
    *bits = length;
    return true;
  }
  if (!dictionary) return CryptoTypeError(cx, "HmacDerivedKeyParams requires a hash");
  HashAlgorithm hash = HashAlgorithm::Sha256;
  bool known_hash = false;
  if (!ReadHash(cx, type, &hash, &known_hash) || !UnsignedMember(cx, dictionary, "length", &length, &valid)) return false;
  if (valid) { *bits = length; return true; }
  if (!known_hash) return SubtleError(cx, subtle, "SyntaxError");
  *bits = hash == HashAlgorithm::Sha384 || hash == HashAlgorithm::Sha512 ? 1024 : 512;
  return true;
}
bool DerivedKey(JSContext* cx, JS::HandleObject subtle, const std::string& name, JS::HandleValue type,
                const std::vector<uint8_t>& raw, bool extractable, JS::HandleValue usages, JS::MutableHandleValue result) {
  if (IsAes(name)) return AesKeyFromRaw(cx, subtle, name, raw, extractable, usages, result);
  if (name == "HMAC") return HmacKeyFromRaw(cx, subtle, type, raw, extractable, usages, result);
  if (name == "HKDF" || name == "PBKDF2") return KdfKeyFromRaw(cx, subtle, name, raw, extractable, usages, result);
  return SubtleError(cx, subtle, "NotSupportedError");
}
}  // namespace ruyijs::web_crypto
