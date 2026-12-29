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

bool RsaCryptOperation(JSContext* cx, JS::HandleObject subtle, const JS::CallArgs& args, bool encrypt,
                       JS::MutableHandleValue result) {
  JS::RootedObject key(cx);
  rsa::RsaKey material;
  rsa::OaepHash hash;
  std::vector<uint8_t> input, output;
  if (!UsableKey(cx, subtle, args.get(1), "RSA-OAEP", encrypt ? "encrypt" : "decrypt", &key) ||
      !ReadKey(cx, subtle, key, &material, &hash) || !RsaBytes(cx, args.get(2), &input)) return false;
  const bool ok = encrypt
      ? rsa::RsaOaepEncrypt(material, hash, input.data(), input.size(), RsaRandom, &output)
      : rsa::RsaOaepDecrypt(material, hash, input.data(), input.size(), &output);
  return ok ? ReturnBytes(cx, output, result) : SubtleError(cx, subtle, "OperationError");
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
