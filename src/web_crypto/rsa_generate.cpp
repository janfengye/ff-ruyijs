// generateKey, importKey (spki, pkcs8, jwk) and exportKey for the three RSA
// algorithms. Errors and their order follow Firefox's GenerateAsymmetricKeyTask,
// ImportRsaKeyTask and ExportKeyTask.
#include "domain/crypto/rsa_private.h"
#include "domain/crypto/rsa_spki.h"
#include "runtime/runtime.h"
#include "web_crypto/ec.h"
#include "web_crypto/jwk.h"
#include "web_crypto/rsa.h"
#include "js/Conversions.h"
#include "js/Object.h"
#include "js/PropertyAndElement.h"

namespace ruyijs::web_crypto {
namespace {

namespace rsa = ruyijs::domain::crypto;

// The usages of one half of a key. For a key pair a usage of the other half is
// left out, for a single key it is a SyntaxError.
bool Usages(JSContext* cx, JS::HandleObject subtle, JS::HandleValue requested, const std::string& name, bool priv,
            bool pair, JS::MutableHandleObject out, uint32_t* count) {
  if (name == "RSA-OAEP") {
    if (pair) {
      if (priv) return ReadKeyUsages(cx, subtle, requested, {"encrypt", "decrypt", "wrapKey", "unwrapKey"}, {"decrypt", "unwrapKey"}, out, count);
      return ReadKeyUsages(cx, subtle, requested, {"encrypt", "decrypt", "wrapKey", "unwrapKey"}, {"encrypt", "wrapKey"}, out, count);
    }
    if (priv) return ReadKeyUsages(cx, subtle, requested, {"decrypt", "unwrapKey"}, {"decrypt", "unwrapKey"}, out, count);
    return ReadKeyUsages(cx, subtle, requested, {"encrypt", "wrapKey"}, {"encrypt", "wrapKey"}, out, count);
  }
  if (pair) return ReadKeyUsages(cx, subtle, requested, {"sign", "verify"}, {priv ? "sign" : "verify"}, out, count);
  return ReadKeyUsages(cx, subtle, requested, {priv ? "sign" : "verify"}, {"sign", "verify"}, out, count);
}

std::string JwkAlgorithm(const std::string& name, const std::string& hash) {
  const std::string bits = hash.substr(4);  // "SHA-256" -> "256"
  if (name == "RSA-OAEP") return bits == "1" ? name : name + "-" + bits;
  return (name == "RSA-PSS" ? "PS" : "RS") + bits;
}

bool FromJwk(const Jwk& jwk, rsa::RsaKey* key) {
  const auto kty = jwk.text.find("kty");
  std::vector<uint8_t> dp, dq, qi;
  if (kty == jwk.text.end() || kty->second != "RSA" || !jwk.Bytes("n", &key->modulus) || !jwk.Bytes("e", &key->exponent)) return false;
  for (auto* number : {&key->modulus, &key->exponent}) *number = rsa::IntegerValue(number->data(), number->size());
  if (key->modulus.empty() || key->exponent.empty() || key->modulus.size() > rsa::kMaxModulusBytes) return false;
  if (!jwk.Has("d")) return true;
  if (!jwk.Bytes("d", &key->private_exponent) || !jwk.Bytes("p", &key->prime1) || !jwk.Bytes("q", &key->prime2) ||
      !jwk.Bytes("dp", &dp) || !jwk.Bytes("dq", &dq) || !jwk.Bytes("qi", &qi)) return false;
  for (auto* number : {&key->private_exponent, &key->prime1, &key->prime2, &dp, &dq, &qi})
    *number = rsa::IntegerValue(number->data(), number->size());
  rsa::RsaCrt crt;
  return rsa::RsaCrtOf(*key, &crt) && crt.exponent1 == dp && crt.exponent2 == dq && crt.coefficient == qi;
}

}  // namespace

bool RsaGenerateOperation(JSContext* cx, JS::HandleObject subtle, const JS::CallArgs& args, const std::string& name,
                          JS::MutableHandleValue result) {
  if (!args.get(0).isObject()) return SubtleError(cx, subtle, "SyntaxError");
  JS::RootedObject dictionary(cx, &args[0].toObject());
  JS::RootedValue hashValue(cx), exponentValue(cx);
  uint32_t bits = 0;
  bool valid = false;
  std::string hash;
  if (!JS_GetProperty(cx, dictionary, "hash", &hashValue) || !UnsignedMember(cx, dictionary, "modulusLength", &bits, &valid) ||
      !JS_GetProperty(cx, dictionary, "publicExponent", &exponentValue)) return false;
  if (hashValue.isUndefined() || !valid || exponentValue.isUndefined())
    return CryptoTypeError(cx, "RsaHashedKeyGenParams requires hash, modulusLength and publicExponent");
  std::vector<uint8_t> exponent;
  if (!RsaBytes(cx, exponentValue, &exponent) || !CryptoAlgorithmName(cx, hashValue, &hash)) return false;
  if (!OaepHashFor(hash).size) return SubtleError(cx, subtle, "NotSupportedError");
  if (exponent.size() > 4) return SubtleError(cx, subtle, "InvalidAccessError");  // an unsigned long of NSS on Windows
  JS::RootedObject publicUsages(cx), privateUsages(cx);
  uint32_t unused = 0, count = 0;
  if (!Usages(cx, subtle, args.get(2), name, false, true, &publicUsages, &unused) ||
      !Usages(cx, subtle, args.get(2), name, true, true, &privateUsages, &count)) return false;
  if (!rsa::ValidRsaParameters(bits, exponent)) return SubtleError(cx, subtle, "OperationError");
  if (!count) return SubtleError(cx, subtle, "SyntaxError");
  rsa::RsaKey key;
  if (!rsa::GenerateRsaKey(bits, exponent, RsaRandom, &key)) return SubtleError(cx, subtle, "OperationError");
  const rsa::RsaKey half{key.modulus, key.exponent, {}, {}, {}};
  JS::RootedObject publicKey(cx, NewRsaKey(cx, subtle, name, true, half, publicUsages, hash));
  JS::RootedObject privateKey(cx, NewRsaKey(cx, subtle, name, JS::ToBoolean(args.get(1)), key, privateUsages, hash));
  return ReturnKeyPair(cx, privateKey, publicKey, result);
}

bool RsaImportOperation(JSContext* cx, JS::HandleObject subtle, const JS::CallArgs& args, const std::string& name,
                        JS::MutableHandleValue result) {
  std::string format, hash;
  bool present = false;
  if (!ReadFormat(cx, args.get(0), &format)) return false;
  // Any trouble with the hash is a DataError here.
  if (args.get(2).isObject()) {
    JS::RootedObject dictionary(cx, &args[2].toObject());
    JS::RootedValue value(cx);
    if (!JS_GetProperty(cx, dictionary, "hash", &value)) return false;
    present = !value.isUndefined();
    if (present && !CryptoAlgorithmName(cx, value, &hash)) return false;
  }
  if (!present || !OaepHashFor(hash).size) return SubtleError(cx, subtle, "DataError");
  KeyData data;
  if (!ReadKeyData(cx, subtle, args.get(1), &data)) return false;
  if (data.is_jwk && format != "jwk") return SubtleError(cx, subtle, "SyntaxError");
  rsa::RsaKey key;
  bool ok = false;
  const auto& b = data.bytes;
  if (format == "spki") ok = rsa::DecodeSpki(b.data(), b.size(), &key);
  else if (format == "pkcs8") ok = rsa::DecodeRsaPkcs8(b.data(), b.size(), &key);
  else if (format == "jwk") ok = data.is_jwk && FromJwk(data.jwk, &key);
  else return SubtleError(cx, subtle, "SyntaxError");
  if (!ok) return SubtleError(cx, subtle, "DataError");
  const bool extractable = JS::ToBoolean(args.get(3));
  JS::RootedObject usages(cx);
  uint32_t count = 0;
  if (!Usages(cx, subtle, args.get(4), name, key.HasPrivate(), false, &usages, &count)) return false;
  if (key.HasPrivate() && !count) return SubtleError(cx, subtle, "SyntaxError");
  if (data.is_jwk) {
    if (!JwkCompatible(cx, data.jwk, JwkAlgorithm(name, hash).c_str(), extractable, usages, &ok)) return false;
    if (!ok) return SubtleError(cx, subtle, "DataError");
  }
  JS::RootedObject imported(cx, NewRsaKey(cx, subtle, name, extractable, key, usages, hash));
  if (!imported) return false;
  result.setObject(*imported);
  return true;
}

bool RsaExportOperation(JSContext* cx, JS::HandleObject subtle, const JS::CallArgs& args, const std::string& name,
                        JS::MutableHandleValue result) {
  std::string format, hash;
  JS::RootedObject object(cx, &args[1].toObject());
  if (!ReadFormat(cx, args.get(0), &format)) return false;
  if (!JS::GetReservedSlot(object, KeyExtractable).toBoolean()) return SubtleError(cx, subtle, "InvalidAccessError");
  rsa::RsaKey key;
  if (!ReadRsaKey(cx, object, &key) || !RsaKeyHash(cx, object, &hash)) return SubtleError(cx, subtle, "OperationError");
  const bool priv = key.HasPrivate();
  std::vector<uint8_t> der;
  if (format == "spki" && !priv) return rsa::EncodeSpki(key, &der) ? ReturnBytes(cx, der, result) : SubtleError(cx, subtle, "OperationError");
  if (format == "pkcs8" && priv) return rsa::EncodeRsaPkcs8(key, &der) ? ReturnBytes(cx, der, result) : SubtleError(cx, subtle, "OperationError");
  if (format != "jwk") return SubtleError(cx, subtle, "NotSupportedError");
  rsa::RsaCrt crt;
  if (priv && !rsa::RsaCrtOf(key, &crt)) return SubtleError(cx, subtle, "OperationError");
  // JsonWebKey is a dictionary: members appear in lexicographic order.
  JS::RootedObject jwk(cx, JS_NewPlainObject(cx)), ops(cx, KeyOps(cx, object));
  const auto number = [&](const char* member, const std::vector<uint8_t>& value) { return DefineString(cx, jwk, member, Base64Url(value)); };
  if (!jwk || !ops || !DefineString(cx, jwk, "alg", JwkAlgorithm(name, hash)) ||
      (priv && (!number("d", key.private_exponent) || !number("dp", crt.exponent1) || !number("dq", crt.exponent2))) ||
      !number("e", key.exponent) || !JS_DefineProperty(cx, jwk, "ext", JS::TrueHandleValue, JSPROP_ENUMERATE) ||
      !JS_DefineProperty(cx, jwk, "key_ops", ops, JSPROP_ENUMERATE) || !DefineString(cx, jwk, "kty", "RSA") || !number("n", key.modulus) ||
      (priv && (!number("p", key.prime1) || !number("q", key.prime2) || !number("qi", crt.coefficient)))) return false;
  result.setObject(*jwk);
  return true;
}

}  // namespace ruyijs::web_crypto
