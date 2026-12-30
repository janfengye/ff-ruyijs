// wrapKey: exportKey, then an encryption; unwrapKey: a decryption, then
// importKey. Errors and their order follow Firefox's CreateWrapKeyTask,
// CreateUnwrapKeyTask, WrapKeyTask and UnwrapKeyTask.
#include "web_crypto/ec.h"
#include "web_crypto/jwk.h"
#include "runtime/runtime.h"
#include "js/Array.h"
#include "js/Conversions.h"
#include "js/Object.h"
#include "js/PropertyAndElement.h"
namespace ruyijs::web_crypto {
namespace {
enum { kImport = 8, kExport = 9 };
bool IsKey(JS::HandleValue value) { return value.isObject() && JS::GetClass(&value.toObject()) == &kCryptoKeyClass; }
bool Transform(JSContext* cx, JS::HandleObject subtle, JS::HandleValue algorithm, const std::string& name, JS::HandleObject key,
               const std::vector<uint8_t>& data, bool encrypt, std::vector<uint8_t>* out) {
  return name == "RSA-OAEP" ? RsaOaepTransform(cx, subtle, algorithm, key, data, encrypt, out)
                            : AesTransform(cx, subtle, algorithm, name, key, data, encrypt, out);
}
bool Usable(JSContext* cx, JS::HandleObject subtle, JS::HandleObject key, const char* usage) {
  bool present = false;
  if (!HasUsage(cx, key, usage, &present)) return false;
  return present || SubtleError(cx, subtle, "InvalidAccessError");
}
}  // namespace
bool WrapKey(JSContext* cx, JS::HandleObject subtle, const JS::CallArgs& args, JS::MutableHandleValue result) {
  if (!IsKey(args.get(1)) || !IsKey(args.get(2))) return CryptoTypeError(cx, "WebCrypto requires a CryptoKey");
  JS::RootedObject key(cx, &args[1].toObject()), wrapping(cx, &args[2].toObject());
  std::string format, name, algorithm;
  if (!ReadFormat(cx, args.get(0), &format)) return false;
  if (!KnownKeyFormat(format)) return SubtleError(cx, subtle, "SyntaxError");
  if (!Usable(cx, subtle, wrapping, "wrapKey")) return false;
  if (!JS::GetReservedSlot(key, KeyExtractable).toBoolean()) return SubtleError(cx, subtle, "InvalidAccessError");
  if (!CryptoAlgorithmName(cx, args.get(3), &algorithm) || !KeyAlgorithmName(cx, args.get(1), &name)) return false;
  if (!IsAes(algorithm) && algorithm != "RSA-OAEP") return SubtleError(cx, subtle, "NotSupportedError");
  JS::RootedValue exported(cx);
  if (name == "HKDF" || name == "PBKDF2") {
    if (!KdfExport(cx, subtle, key, format, &exported)) return false;
  } else {
    JS::RootedValueArray<4> vp(cx);  // callee, this, format, key
    vp[2].set(args.get(0)); vp[3].set(args.get(1));
    if (!SubtleDispatch(cx, subtle, kExport, JS::CallArgsFromVp(2, vp.begin()), &exported)) return false;
  }
  std::vector<uint8_t> bytes, out;
  JS::RootedObject object(cx, &exported.toObject());
  if (!(format == "jwk" ? JwkToJson(cx, object, &bytes) : RsaBytes(cx, exported, &bytes))) return false;
  return Transform(cx, subtle, args.get(3), algorithm, wrapping, bytes, true, &out) && ReturnBytes(cx, out, result);
}
bool UnwrapKey(JSContext* cx, JS::HandleObject subtle, const JS::CallArgs& args, JS::MutableHandleValue result) {
  std::vector<uint8_t> wrapped, bytes;
  std::string format, name, algorithm;
  if (!ReadFormat(cx, args.get(0), &format) || !RsaBytes(cx, args.get(1), &wrapped)) return false;
  if (!IsKey(args.get(2))) return CryptoTypeError(cx, "WebCrypto requires a CryptoKey");
  JS::RootedObject unwrapping(cx, &args[2].toObject()), known(cx);
  uint32_t count = 0;
  if (!Usable(cx, subtle, unwrapping, "unwrapKey") ||
      !ReadKeyUsages(cx, subtle, args.get(6), {"encrypt", "decrypt", "sign", "verify", "deriveKey", "deriveBits", "wrapKey", "unwrapKey"},
                     {}, &known, &count) || !CryptoAlgorithmName(cx, args.get(4), &name)) return false;
  const bool importable = IsAes(name) || IsRsa(name) || name == "HMAC" || name == "HKDF" || name == "ECDH" || name == "ECDSA" ||
                          name == "ED25519" || name == "X25519";
  if (!importable) return SubtleError(cx, subtle, "NotSupportedError");
  if (!CryptoAlgorithmName(cx, args.get(3), &algorithm)) return false;
  if (!IsAes(algorithm) && algorithm != "RSA-OAEP") return SubtleError(cx, subtle, "NotSupportedError");
  if (!Transform(cx, subtle, args.get(3), algorithm, unwrapping, wrapped, false, &bytes)) return false;
  JS::RootedValueArray<7> vp(cx);  // callee, this, format, key data, algorithm, extractable, usages
  vp[2].set(args.get(0)); vp[4].set(args.get(4)); vp[5].set(args.get(5)); vp[6].set(args.get(6));
  if (!(format == "jwk" ? JwkFromJson(cx, subtle, bytes, vp[3]) : ReturnBytes(cx, bytes, vp[3]))) return false;
  return SubtleDispatch(cx, subtle, kImport, JS::CallArgsFromVp(5, vp.begin()), result);
}
}  // namespace ruyijs::web_crypto
