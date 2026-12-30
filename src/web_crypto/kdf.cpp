// PBKDF2 and HKDF (importKey, deriveBits, deriveKey); the key bytes are the
// material. Errors and their order follow Firefox's DerivePbkdfBitsTask and
// DeriveHkdfBitsTask.
#include "web_crypto/cng_backend.h"
#include "web_crypto/ec.h"
#include "web_crypto/jwk.h"
#include "runtime/runtime.h"
#include "js/Conversions.h"
#include "js/Object.h"
#include "js/PropertyAndElement.h"
namespace ruyijs::web_crypto {
namespace {
enum { kDeriveKey = 6, kDeriveBits = 7, kImport = 8, kExport = 9 };
bool Hkdf(HashAlgorithm hash, const Bytes& key, const Bytes& salt, const Bytes& info, size_t size, Bytes* out) {
  Bytes secret, block;
  if (!Hmac(hash, salt, key, &secret) || size > 255 * secret.size()) return false;
  out->clear();
  for (uint8_t counter = 1; out->size() < size; ++counter) {
    Bytes input = block;
    input.insert(input.end(), info.begin(), info.end());
    input.push_back(counter);
    if (!Hmac(hash, secret, input, &block)) return false;
    out->insert(out->end(), block.begin(), block.end());
  }
  out->resize(size);
  return true;
}
// A required BufferSource member.
bool Source(JSContext* cx, JS::HandleObject params, const char* name, Bytes* out, bool* valid) {
  JS::RootedValue value(cx);
  JS::RootedObject buffer(cx);
  *valid = false;
  if (!JS_GetProperty(cx, params, name, &value)) return false;
  if (!CryptoBuffer(cx, value, &buffer)) { JS_ClearPendingException(cx); return true; }
  *valid = true;
  return RsaBytes(cx, value, out);
}
bool Bits(JSContext* cx, JS::HandleObject subtle, const JS::CallArgs& args, bool pbkdf2, std::optional<uint32_t> bits, Bytes* out) {
  JS::RootedObject key(cx, &args[1].toObject()), params(cx, args.get(0).isObject() ? &args[0].toObject() : nullptr);
  const auto invalid = [&] {
    return pbkdf2 ? SubtleError(cx, subtle, "SyntaxError") : CryptoTypeError(cx, "HkdfParams requires hash, info and salt");
  };
  if (!params) return invalid();
  JS::RootedValue hashValue(cx);
  Bytes secret, salt, info;
  uint32_t iterations = 0;
  bool hasSalt = false, second = false, known = false;
  if (!JS_GetProperty(cx, params, "hash", &hashValue)) return false;
  if (!(pbkdf2 ? UnsignedMember(cx, params, "iterations", &iterations, &second) : Source(cx, params, "info", &info, &second)) ||
      !Source(cx, params, "salt", &salt, &hasSalt)) return false;
  if (hashValue.isUndefined() || !hasSalt || !second) return invalid();
  if (!bits || *bits % 8) return SubtleError(cx, subtle, "OperationError");
  HashAlgorithm hash = HashAlgorithm::Sha256;
  if (!ReadHash(cx, args[0], &hash, &known)) return false;
  if (!known) return SubtleError(cx, subtle, "NotSupportedError");
  if ((pbkdf2 && !iterations) || !ReadKeyMaterial(cx, key, &secret)) return SubtleError(cx, subtle, "OperationError");
  const size_t size = *bits / 8;
  out->clear();
  if (!size) return true;
  return (pbkdf2 ? Pbkdf2(hash, secret, salt, iterations, size, out) : Hkdf(hash, secret, salt, info, size, out)) ||
         SubtleError(cx, subtle, "OperationError");
}
bool Derive(JSContext* cx, JS::HandleObject subtle, const JS::CallArgs& args, const std::string& name, bool key,
            JS::MutableHandleValue result) {
  JS::RootedObject base(cx);
  std::optional<uint32_t> bits;
  std::string target;
  Bytes out;
  if (!UsableKey(cx, subtle, args.get(1), name, key ? "deriveKey" : "deriveBits", &base)) return false;
  if (!(key ? ReadDerivedKeyType(cx, subtle, args.get(2), &target, &bits) : ReadBitLength(cx, args.get(2), &bits))) return false;
  if (key && !bits) return SubtleError(cx, subtle, "NotSupportedError");  // no length to derive
  if (!Bits(cx, subtle, args, name == "PBKDF2", bits, &out)) return false;
  return key ? DerivedKey(cx, subtle, target, args.get(2), out, JS::ToBoolean(args.get(3)), args.get(4), result)
             : ReturnBytes(cx, out, result);
}
bool Import(JSContext* cx, JS::HandleObject subtle, const JS::CallArgs& args, const std::string& name, JS::MutableHandleValue result) {
  std::string format;
  if (!ReadFormat(cx, args.get(0), &format)) return false;
  if (format != "raw" && format != "jwk") return SubtleError(cx, subtle, "NotSupportedError");
  KeyData data;
  if (!ReadKeyData(cx, subtle, args.get(1), &data)) return false;
  if (data.is_jwk && format == "raw") return SubtleError(cx, subtle, "SyntaxError");
  if (data.is_jwk && !data.jwk.Bytes("k", &data.bytes)) return SubtleError(cx, subtle, "DataError");
  const bool extractable = JS::ToBoolean(args.get(3));
  if (!KdfKeyFromRaw(cx, subtle, name, data.bytes, extractable, args.get(4), result)) return false;
  if (!data.is_jwk) return true;
  JS::RootedObject usages(cx, &JS::GetReservedSlot(&result.toObject(), KeyUsages).toObject());
  bool ok = false;
  if (!JwkCompatible(cx, data.jwk, "", extractable, usages, &ok)) return false;
  // No `use` value goes with a derivation key.
  return (ok && !data.jwk.Has("use")) || SubtleError(cx, subtle, "DataError");
}
// Firefox 160 exports PBKDF2 keys, and HKDF keys not at all; wrapKey takes both.
bool Export(JSContext* cx, JS::HandleObject subtle, const JS::CallArgs& args, const std::string& name, JS::MutableHandleValue result) {
  std::string format;
  JS::RootedObject key(cx, &args[1].toObject());
  if (!ReadFormat(cx, args.get(0), &format)) return false;
  if (!JS::GetReservedSlot(key, KeyExtractable).toBoolean()) return SubtleError(cx, subtle, "InvalidAccessError");
  if (name != "PBKDF2") return SubtleError(cx, subtle, "NotSupportedError");
  return KdfExport(cx, subtle, key, format, result);
}
}  // namespace
bool KdfExport(JSContext* cx, JS::HandleObject subtle, JS::HandleObject key, const std::string& format, JS::MutableHandleValue result) {
  Bytes raw;
  if (!ReadKeyMaterial(cx, key, &raw)) return SubtleError(cx, subtle, "OperationError");
  if (format == "raw" && !raw.empty()) return ReturnBytes(cx, raw, result);
  if (format != "jwk") return SubtleError(cx, subtle, "NotSupportedError");
  JS::RootedObject jwk(cx, JS_NewPlainObject(cx)), ops(cx, KeyOps(cx, key));
  if (!jwk || !ops || !JS_DefineProperty(cx, jwk, "ext", JS::TrueHandleValue, JSPROP_ENUMERATE) ||
      !DefineString(cx, jwk, "k", Base64Url(raw)) || !JS_DefineProperty(cx, jwk, "key_ops", ops, JSPROP_ENUMERATE) ||
      !DefineString(cx, jwk, "kty", "oct")) return false;
  result.setObject(*jwk);
  return true;
}
bool KdfKeyFromRaw(JSContext* cx, JS::HandleObject subtle, const std::string& name, const std::vector<uint8_t>& raw,
                   bool extractable, JS::HandleValue requested, JS::MutableHandleValue result) {
  JS::RootedObject usages(cx), algorithm(cx, JS_NewPlainObject(cx));
  uint32_t count = 0;
  if (!ReadKeyUsages(cx, subtle, requested, {"deriveKey", "deriveBits"}, {"deriveKey", "deriveBits"}, &usages, &count)) return false;
  if (!count) return SubtleError(cx, subtle, "SyntaxError");
  if (!algorithm || !DefineString(cx, algorithm, "name", name)) return false;
  JS::RootedObject key(cx, NewCryptoKey(cx, subtle, "secret", extractable, algorithm, usages, raw));
  if (!key) return false;
  result.setObject(*key);
  return true;
}
SubtleStatus KdfOperation(JSContext* cx, JS::HandleObject subtle, unsigned operation, const JS::CallArgs& args,
                          JS::MutableHandleValue result) {
  std::string name;
  if (operation < kDeriveKey || operation > kExport) return SubtleStatus::kUnsupported;
  if (!(operation == kExport ? KeyAlgorithmName(cx, args.get(1), &name)
                             : CryptoAlgorithmName(cx, args.get(operation == kImport ? 2 : 0), &name))) return SubtleStatus::kFailed;
  if (name != "PBKDF2" && name != "HKDF") return SubtleStatus::kUnsupported;
  const bool ok = operation == kImport ? Import(cx, subtle, args, name, result)
      : operation == kExport ? Export(cx, subtle, args, name, result)
                             : Derive(cx, subtle, args, name, operation == kDeriveKey, result);
  return ok ? SubtleStatus::kHandled : SubtleStatus::kFailed;
}
}  // namespace ruyijs::web_crypto
