// RSA encryption (RSA-OAEP) and signatures (RSA-PSS, RSASSA-PKCS1-v1_5) with a
// CryptoKey of this realm.
#include "domain/crypto/rsa_oaep.h"
#include "domain/crypto/rsa_signature.h"
#include "runtime/runtime.h"
#include "web_crypto/jwk.h"
#include "web_crypto/rsa.h"
#include "js/Object.h"
#include "js/PropertyAndElement.h"

namespace ruyijs::web_crypto {
namespace rsa = ruyijs::domain::crypto;
namespace {
// The key's own hash (CryptoKey.algorithm.hash) drives every RSA algorithm.
bool ReadKey(JSContext* cx, JS::HandleObject subtle, JS::HandleObject key, rsa::RsaKey* material, rsa::OaepHash* hash) {
  std::string name;
  if (!ReadRsaKey(cx, key, material) || !RsaKeyHash(cx, key, &name)) return SubtleError(cx, subtle, "OperationError");
  *hash = OaepHashFor(name);
  return hash->size || SubtleError(cx, subtle, "OperationError");
}
}  // namespace

bool RsaOaepTransform(JSContext* cx, JS::HandleObject subtle, JS::HandleValue algorithm, JS::HandleObject key,
                      const std::vector<uint8_t>& data, bool encrypt, std::vector<uint8_t>* out) {
  std::string name;
  JS::RootedValue keyValue(cx, JS::ObjectValue(*key));
  if (!KeyAlgorithmName(cx, keyValue, &name)) return false;
  if (name != "RSA-OAEP") return SubtleError(cx, subtle, "InvalidAccessError");
  std::vector<uint8_t> label;
  if (algorithm.isObject()) {  // a string names the algorithm without a label
    JS::RootedObject params(cx, &algorithm.toObject()), buffer(cx);
    JS::RootedValue value(cx);
    if (!JS_GetProperty(cx, params, "label", &value)) return false;
    if (!value.isUndefined()) {
      if (!CryptoBuffer(cx, value, &buffer)) { JS_ClearPendingException(cx); return SubtleError(cx, subtle, "OperationError"); }
      if (!RsaBytes(cx, value, &label)) return false;
    }
  }
  rsa::RsaKey material;
  rsa::OaepHash hash;
  if (!ReadKey(cx, subtle, key, &material, &hash)) return false;
  return (encrypt ? rsa::RsaOaepEncrypt(material, hash, data.data(), data.size(), label, RsaRandom, out)
                  : rsa::RsaOaepDecrypt(material, hash, data.data(), data.size(), label, out)) ||
         SubtleError(cx, subtle, "OperationError");
}

bool RsaCryptOperation(JSContext* cx, JS::HandleObject subtle, const JS::CallArgs& args, bool encrypt,
                       JS::MutableHandleValue result) {
  JS::RootedObject key(cx, &args[1].toObject());  // checked with its usage by the caller
  std::vector<uint8_t> input, output;
  return RsaBytes(cx, args.get(2), &input) && RsaOaepTransform(cx, subtle, args.get(0), key, input, encrypt, &output) &&
         ReturnBytes(cx, output, result);
}

bool RsaSignOperation(JSContext* cx, JS::HandleObject subtle, const JS::CallArgs& args, const std::string& name,
                      bool verify, JS::MutableHandleValue result) {
  JS::RootedObject key(cx);
  rsa::RsaKey material;
  rsa::OaepHash hash;
  std::vector<uint8_t> data, signature, block, expected;
  if (!UsableKey(cx, subtle, args.get(1), name, verify ? "verify" : "sign", &key) ||
      !RsaBytes(cx, args.get(verify ? 3 : 2), &data) || (verify && !RsaBytes(cx, args.get(2), &signature))) return false;
  const bool pss = name == "RSA-PSS";
  uint32_t salt = 0;
  if (pss) {
    bool valid = false;
    if (args.get(0).isObject()) {
      JS::RootedObject params(cx, &args[0].toObject());
      if (!UnsignedMember(cx, params, "saltLength", &salt, &valid)) return false;
    }
    if (!valid) return SubtleError(cx, subtle, "SyntaxError");
  }
  if (!ReadKey(cx, subtle, key, &material, &hash)) return false;
  std::vector<uint8_t> digest(hash.size);
  if (!hash.digest(data.data(), data.size(), digest.data())) return SubtleError(cx, subtle, "OperationError");
  const size_t bits = rsa::RsaBits(material);
  if (verify) {
    const bool valid = bits && rsa::RsaOpen(material, signature, &block) &&
        (pss ? rsa::PssVerify(hash, digest, salt, bits, block)
             : rsa::Pkcs1Encode(digest, material.modulus.size(), &expected) && block == expected);
    result.setBoolean(valid);
    return true;
  }
  const bool ok = bits && (pss ? rsa::PssEncode(hash, digest, salt, bits, RsaRandom, &block)
                               : rsa::Pkcs1Encode(digest, material.modulus.size(), &block)) &&
      rsa::RsaSign(material, block, &signature);
  return ok ? ReturnBytes(cx, signature, result) : SubtleError(cx, subtle, "OperationError");
}

}  // namespace ruyijs::web_crypto
