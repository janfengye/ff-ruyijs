// AES-CBC, AES-CTR, AES-GCM and AES-KW secret keys (generateKey, importKey and
// exportKey raw and jwk) and their encryption; the key bytes are the material.
// Errors and their order follow Firefox's AesTask, AesKwTask,
// GenerateSymmetricKeyTask and ImportSymmetricKeyTask.
#include "domain/crypto/aes_modes.h"
#include "web_crypto/ec.h"
#include "web_crypto/cng_backend.h"
#include "web_crypto/crypto_key.h"
#include "web_crypto/jwk.h"
#include "runtime/runtime.h"
#include "js/Conversions.h"
#include "js/Object.h"
#include "js/PropertyAndElement.h"
namespace ruyijs::web_crypto {
namespace {
enum { kEncrypt = 0, kDecrypt = 1, kGenerate = 5, kImport = 8, kExport = 9 };
bool ValidLength(size_t bytes) { return bytes == 16 || bytes == 24 || bytes == 32; }
bool Usages(JSContext* cx, JS::HandleObject subtle, JS::HandleValue requested, const std::string& name,
            JS::MutableHandleObject out, uint32_t* count) {
  if (name == "AES-KW") return ReadKeyUsages(cx, subtle, requested, {"wrapKey", "unwrapKey"}, {"wrapKey", "unwrapKey"}, out, count);
  return ReadKeyUsages(cx, subtle, requested, {"encrypt", "decrypt", "wrapKey", "unwrapKey"},
                       {"encrypt", "decrypt", "wrapKey", "unwrapKey"}, out, count);
}
JSObject* NewAesKey(JSContext* cx, JS::HandleObject subtle, const std::string& name, bool extractable,
                    const std::vector<uint8_t>& raw, JS::HandleObject usages) {
  JS::RootedObject algorithm(cx, JS_NewPlainObject(cx));
  if (!algorithm || !DefineString(cx, algorithm, "name", name) ||
      !JS_DefineProperty(cx, algorithm, "length", uint32_t(raw.size() * 8), JSPROP_ENUMERATE)) return nullptr;
  return NewCryptoKey(cx, subtle, "secret", extractable, algorithm, usages, raw);
}
std::string JwkAlg(const std::string& name, size_t bytes) { return "A" + std::to_string(bytes * 8) + name.substr(4); }
// A BufferSource member: `present` without `valid` for a value of another type.
bool Source(JSContext* cx, JS::HandleObject dictionary, const char* member, std::vector<uint8_t>* out, bool* present, bool* valid) {
  JS::RootedValue value(cx);
  JS::RootedObject buffer(cx);
  *present = *valid = false;
  if (!JS_GetProperty(cx, dictionary, member, &value)) return false;
  if (value.isUndefined()) return true;
  *present = true;
  if (!CryptoBuffer(cx, value, &buffer)) { JS_ClearPendingException(cx); return true; }
  *valid = true;
  return RsaBytes(cx, value, out);
}
bool Crypt(JSContext* cx, JS::HandleObject subtle, const JS::CallArgs& args, const std::string& name, bool encrypt,
           JS::MutableHandleValue result) {
  JS::RootedObject key(cx, &args[1].toObject());  // checked with its usage by the caller
  std::vector<uint8_t> data, out;
  return RsaBytes(cx, args.get(2), &data) && AesTransform(cx, subtle, args.get(0), name, key, data, encrypt, &out) &&
         ReturnBytes(cx, out, result);
}
bool Generate(JSContext* cx, JS::HandleObject subtle, const JS::CallArgs& args, const std::string& name,
              JS::MutableHandleValue result) {
  if (!args.get(0).isObject()) return SubtleError(cx, subtle, "SyntaxError");
  JS::RootedObject params(cx, &args[0].toObject()), usages(cx);
  uint32_t bits = 0, count = 0;
  bool valid = false;
  if (!UnsignedMember(cx, params, "length", &bits, &valid)) return false;
  if (!valid) return CryptoTypeError(cx, "AesKeyGenParams requires length");
  if (bits != 128 && bits != 192 && bits != 256) return SubtleError(cx, subtle, "OperationError");
  if (!Usages(cx, subtle, args.get(2), name, &usages, &count)) return false;
  if (!count) return SubtleError(cx, subtle, "SyntaxError");
  std::vector<uint8_t> raw(bits / 8);
  if (!RsaRandom(raw.data(), raw.size())) return SubtleError(cx, subtle, "OperationError");
  JS::RootedObject key(cx, NewAesKey(cx, subtle, name, JS::ToBoolean(args.get(1)), raw, usages));
  if (!key) return false;
  result.setObject(*key);
  return true;
}
bool Import(JSContext* cx, JS::HandleObject subtle, const JS::CallArgs& args, const std::string& name,
            JS::MutableHandleValue result) {
  KeyData data;
  return ReadSymmetricKey(cx, subtle, args, &data) &&
         AesKeyFromRaw(cx, subtle, name, data.bytes, JS::ToBoolean(args.get(3)), args.get(4), result, data.is_jwk ? &data.jwk : nullptr);
}
bool Export(JSContext* cx, JS::HandleObject subtle, const JS::CallArgs& args, const std::string& name,
            JS::MutableHandleValue result) {
  std::string format;
  JS::RootedObject key(cx, &args[1].toObject());
  std::vector<uint8_t> raw;
  if (!ReadFormat(cx, args.get(0), &format)) return false;
  if (!JS::GetReservedSlot(key, KeyExtractable).toBoolean()) return SubtleError(cx, subtle, "InvalidAccessError");
  if (!ReadKeyMaterial(cx, key, &raw)) return SubtleError(cx, subtle, "OperationError");
  if (format == "raw") return ReturnBytes(cx, raw, result);
  if (format != "jwk") return SubtleError(cx, subtle, "NotSupportedError");
  JS::RootedObject jwk(cx, JS_NewPlainObject(cx)), ops(cx, KeyOps(cx, key));
  if (!jwk || !ops || !DefineString(cx, jwk, "alg", JwkAlg(name, raw.size())) ||
      !JS_DefineProperty(cx, jwk, "ext", JS::TrueHandleValue, JSPROP_ENUMERATE) || !DefineString(cx, jwk, "k", Base64Url(raw)) ||
      !JS_DefineProperty(cx, jwk, "key_ops", ops, JSPROP_ENUMERATE) || !DefineString(cx, jwk, "kty", "oct")) return false;
  result.setObject(*jwk);
  return true;
}
}  // namespace
bool IsAes(const std::string& name) { return name == "AES-CBC" || name == "AES-CTR" || name == "AES-GCM" || name == "AES-KW"; }
bool AesTransform(JSContext* cx, JS::HandleObject subtle, JS::HandleValue algorithm, const std::string& name, JS::HandleObject key,
                  const std::vector<uint8_t>& data, bool encrypt, std::vector<uint8_t>* out) {
  std::string own;
  JS::RootedValue keyValue(cx, JS::ObjectValue(*key));
  if (!KeyAlgorithmName(cx, keyValue, &own)) return false;
  if (own != name) return SubtleError(cx, subtle, "InvalidAccessError");
  std::vector<uint8_t> raw, iv, aad;
  if (!ReadKeyMaterial(cx, key, &raw)) return SubtleError(cx, subtle, "OperationError");
  if (name == "AES-KW") {
    if (data.empty() || data.size() % 8) return SubtleError(cx, subtle, "DataError");
    const AesBlocks blocks(raw, encrypt);
    return (encrypt ? domain::crypto::AesKeyWrap(blocks, data, out) : domain::crypto::AesKeyUnwrap(blocks, data, out)) ||
           SubtleError(cx, subtle, "OperationError");
  }
  // Each task reports parameters that do not convert with an error of its own.
  const char* const invalid = name == "AES-CBC" ? "InvalidAccessError" : name == "AES-CTR" ? "SyntaxError" : "OperationError";
  if (!algorithm.isObject()) return SubtleError(cx, subtle, invalid);
  JS::RootedObject params(cx, &algorithm.toObject());
  bool present = false, valid = false;
  if (!Source(cx, params, name == "AES-CTR" ? "counter" : "iv", &iv, &present, &valid)) return false;
  if (!valid) return SubtleError(cx, subtle, invalid);
  bool ok = false;
  if (name == "AES-CBC") {
    // CommonCrypto and CNG decrypt a partial or a missing last block without a word.
    ok = iv.size() == 16 && (encrypt || (!data.empty() && data.size() % 16 == 0)) && AesCbc(raw, iv, data, encrypt, out);
  } else if (name == "AES-CTR") {
    uint32_t bits = 0;
    if (!UnsignedMember(cx, params, "length", &bits, &valid)) return false;
    if (!valid || bits > 255) return SubtleError(cx, subtle, invalid);  // an octet
    ok = domain::crypto::AesCtr(AesBlocks(raw, true), iv, bits, data, out);
  } else {
    JS::RootedValue tag(cx);
    uint32_t bits = 128;
    if (!Source(cx, params, "additionalData", &aad, &present, &valid)) return false;
    if (present && !valid) return SubtleError(cx, subtle, invalid);
    if (!JS_GetProperty(cx, params, "tagLength", &tag)) return false;
    if (!tag.isUndefined()) {
      if (!UnsignedMember(cx, params, "tagLength", &bits, &valid)) return false;
      if (!valid) return SubtleError(cx, subtle, invalid);
    }
    ok = (bits == 32 || bits == 64 || (bits >= 96 && bits <= 128 && bits % 8 == 0)) &&
         AesGcm(raw, iv, aad, bits / 8, data, encrypt, out);
  }
  return ok || SubtleError(cx, subtle, "OperationError");
}
bool AesKeyFromRaw(JSContext* cx, JS::HandleObject subtle, const std::string& name,
                   const std::vector<uint8_t>& raw, bool extractable, JS::HandleValue requested,
                   JS::MutableHandleValue result, const Jwk* jwk) {
  JS::RootedObject usages(cx);
  uint32_t count = 0;
  if (!Usages(cx, subtle, requested, name, &usages, &count)) return false;
  if (!ValidLength(raw.size())) return SubtleError(cx, subtle, "DataError");
  if (!SymmetricKeyAllowed(cx, subtle, jwk, "enc", JwkAlg(name, raw.size()), extractable, usages, count)) return false;
  JS::RootedObject key(cx, NewAesKey(cx, subtle, name, extractable, raw, usages));
  if (!key) return false;
  result.setObject(*key);
  return true;
}
SubtleStatus AesOperation(JSContext* cx, JS::HandleObject subtle, unsigned operation,
                          const JS::CallArgs& args, JS::MutableHandleValue result) {
  std::string name;
  bool ok = false;
  switch (operation) {
    case kEncrypt: case kDecrypt: case kGenerate: ok = CryptoAlgorithmName(cx, args.get(0), &name); break;
    case kImport: ok = CryptoAlgorithmName(cx, args.get(2), &name); break;
    case kExport: ok = KeyAlgorithmName(cx, args.get(1), &name); break;
    default: return SubtleStatus::kUnsupported;
  }
  if (!ok) return SubtleStatus::kFailed;
  if (!IsAes(name) || (operation <= kDecrypt && name == "AES-KW")) return SubtleStatus::kUnsupported;
  switch (operation) {
    case kEncrypt: case kDecrypt: ok = Crypt(cx, subtle, args, name, operation == kEncrypt, result); break;
    case kGenerate: ok = Generate(cx, subtle, args, name, result); break;
    case kImport: ok = Import(cx, subtle, args, name, result); break;
    case kExport: ok = Export(cx, subtle, args, name, result); break;
  }
  return ok ? SubtleStatus::kHandled : SubtleStatus::kFailed;
}
}  // namespace ruyijs::web_crypto
