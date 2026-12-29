// Ed25519 (generateKey, sign, verify) and X25519 (generateKey, deriveBits,
// deriveKey), with raw, spki, pkcs8 and jwk import and export. Errors and their
// order follow Firefox's ImportOKPKeyTask, ExportKeyTask and DeriveX25519BitsTask.
#include "web_crypto/ec.h"
#include "web_crypto/jwk.h"
#include "web_crypto/okp_backend.h"
#include "runtime/runtime.h"
#include "js/Conversions.h"
#include "js/Object.h"
#include "js/PropertyAndElement.h"
namespace ruyijs::web_crypto {
namespace okp = ruyijs::domain::crypto;
namespace {
enum { kSign = 2, kVerify = 3, kGenerate = 5, kDeriveKey = 6, kDeriveBits = 7, kImport = 8, kExport = 9 };
const char* Name(okp::OkpCurve curve) { return curve == okp::OkpCurve::Ed25519 ? "Ed25519" : "X25519"; }
// Material: curve, private flag, x, d.
JSObject* NewKey(JSContext* cx, JS::HandleObject subtle, const okp::OkpKey& key, bool extractable, JS::HandleObject usages) {
  JS::RootedObject algorithm(cx, JS_NewPlainObject(cx));
  if (!algorithm || !DefineString(cx, algorithm, "name", Name(key.curve))) return nullptr;
  std::vector<uint8_t> material{uint8_t(key.curve), uint8_t(!key.d.empty())};
  material.insert(material.end(), key.x.begin(), key.x.end());
  material.insert(material.end(), key.d.begin(), key.d.end());
  return NewCryptoKey(cx, subtle, key.d.empty() ? "public" : "private", extractable, algorithm, usages, material);
}
bool ReadKey(JSContext* cx, JS::HandleObject object, okp::OkpKey* out) {
  std::vector<uint8_t> m;
  const size_t n = okp::kOkpBytes;
  if (!ReadKeyMaterial(cx, object, &m) || m.size() < 2 || m.size() != 2 + (m[1] ? 2 : 1) * n) return false;
  *out = {okp::OkpCurve(m[0]), std::vector<uint8_t>(m.begin() + 2, m.begin() + 2 + n), std::vector<uint8_t>(m.begin() + 2 + n, m.end())};
  return true;
}
bool Usages(JSContext* cx, JS::HandleObject subtle, JS::HandleValue requested, okp::OkpCurve curve, bool priv, bool pair,
            JS::MutableHandleObject out, uint32_t* count) {
  if (curve == okp::OkpCurve::Ed25519) {
    if (pair) return ReadKeyUsages(cx, subtle, requested, {"sign", "verify"}, {priv ? "sign" : "verify"}, out, count);
    return ReadKeyUsages(cx, subtle, requested, {priv ? "sign" : "verify"}, {"sign", "verify"}, out, count);
  }
  if (priv) return ReadKeyUsages(cx, subtle, requested, {"deriveKey", "deriveBits"}, {"deriveKey", "deriveBits"}, out, count);
  if (pair) return ReadKeyUsages(cx, subtle, requested, {"deriveKey", "deriveBits"}, {}, out, count);
  return ReadKeyUsages(cx, subtle, requested, {}, {}, out, count);
}
bool Generate(JSContext* cx, JS::HandleObject subtle, const JS::CallArgs& args, okp::OkpCurve curve, JS::MutableHandleValue result) {
  JS::RootedObject publicUsages(cx), privateUsages(cx);
  uint32_t unused = 0, count = 0;
  if (!Usages(cx, subtle, args.get(2), curve, false, true, &publicUsages, &unused) ||
      !Usages(cx, subtle, args.get(2), curve, true, true, &privateUsages, &count)) return false;
  if (!count) return SubtleError(cx, subtle, "SyntaxError");
  okp::OkpKey key{curve, {}, std::vector<uint8_t>(okp::kOkpBytes)};
  if (!RsaRandom(key.d.data(), key.d.size()) || !OkpDerivePublic(&key)) return SubtleError(cx, subtle, "OperationError");
  JS::RootedObject privateKey(cx, NewKey(cx, subtle, key, JS::ToBoolean(args.get(1)), privateUsages));
  JS::RootedObject publicKey(cx, NewKey(cx, subtle, {curve, key.x, {}}, true, publicUsages));
  return ReturnKeyPair(cx, privateKey, publicKey, result);
}
bool FromJwk(const Jwk& jwk, okp::OkpCurve curve, okp::OkpKey* key) {
  const auto kty = jwk.text.find("kty"), crv = jwk.text.find("crv"), alg = jwk.text.find("alg");
  if (kty == jwk.text.end() || kty->second != "OKP" || crv == jwk.text.end() || crv->second != Name(curve) ||
      !jwk.Bytes("x", &key->x) || key->x.size() != okp::kOkpBytes) return false;
  if (jwk.Has("d") && (!jwk.Bytes("d", &key->d) || key->d.size() != okp::kOkpBytes)) return false;
  return curve != okp::OkpCurve::Ed25519 || alg == jwk.text.end() || alg->second == "EdDSA" || alg->second == "Ed25519";
}
bool Import(JSContext* cx, JS::HandleObject subtle, const JS::CallArgs& args, okp::OkpCurve curve, JS::MutableHandleValue result) {
  std::string format;
  KeyData data;
  if (!ReadFormat(cx, args.get(0), &format) || !ReadKeyData(cx, subtle, args.get(1), &data)) return false;
  okp::OkpKey key{curve, {}, {}};
  bool ok = false;
  const auto& b = data.bytes;
  if (format == "jwk") ok = data.is_jwk && FromJwk(data.jwk, curve, &key);
  else if (format == "raw") { ok = b.size() == okp::kOkpBytes; key.x = b; }
  else if (format == "spki") ok = okp::DecodeOkpSpki(b.data(), b.size(), curve, &key);
  else if (format == "pkcs8") ok = okp::DecodeOkpPkcs8(b.data(), b.size(), curve, &key) && OkpDerivePublic(&key);
  else return SubtleError(cx, subtle, "NotSupportedError");
  const bool priv = !key.d.empty(), extractable = JS::ToBoolean(args.get(3));
  if (!ok || (!priv && curve == okp::OkpCurve::X25519 && !X25519PointAllowed(key.x))) return SubtleError(cx, subtle, "DataError");
  JS::RootedObject usages(cx);
  uint32_t count = 0;
  if (!Usages(cx, subtle, args.get(4), curve, priv, false, &usages, &count)) return false;
  if (priv && !count) return SubtleError(cx, subtle, "SyntaxError");
  if (format == "jwk") {
    if (!JwkCompatible(cx, data.jwk, nullptr, extractable, usages, &ok)) return false;
    if (!ok) return SubtleError(cx, subtle, "DataError");
  }
  JS::RootedObject imported(cx, NewKey(cx, subtle, key, extractable, usages));
  if (!imported) return false;
  result.setObject(*imported);
  return true;
}
bool Export(JSContext* cx, JS::HandleObject subtle, const JS::CallArgs& args, JS::MutableHandleValue result) {
  std::string format;
  JS::RootedObject object(cx, &args[1].toObject());
  okp::OkpKey key;
  if (!ReadFormat(cx, args.get(0), &format)) return false;
  if (!JS::GetReservedSlot(object, KeyExtractable).toBoolean()) return SubtleError(cx, subtle, "InvalidAccessError");
  if (!ReadKey(cx, object, &key)) return SubtleError(cx, subtle, "OperationError");
  const bool priv = !key.d.empty();
  if (format == "raw" && !priv) return ReturnBytes(cx, key.x, result);
  if (format == "spki" && !priv) return ReturnBytes(cx, okp::EncodeOkpSpki(key), result);
  if (format == "pkcs8" && priv) return ReturnBytes(cx, okp::EncodeOkpPkcs8(key), result);
  if (format != "jwk") return SubtleError(cx, subtle, "NotSupportedError");
  // JsonWebKey is a dictionary: members appear in lexicographic order.
  JS::RootedObject jwk(cx, JS_NewPlainObject(cx)), ops(cx, KeyOps(cx, object));
  if (!jwk || !ops || (key.curve == okp::OkpCurve::Ed25519 && !DefineString(cx, jwk, "alg", "Ed25519")) ||
      !DefineString(cx, jwk, "crv", Name(key.curve)) || (priv && !DefineString(cx, jwk, "d", Base64Url(key.d))) ||
      !JS_DefineProperty(cx, jwk, "ext", JS::TrueHandleValue, JSPROP_ENUMERATE) ||
      !JS_DefineProperty(cx, jwk, "key_ops", ops, JSPROP_ENUMERATE) || !DefineString(cx, jwk, "kty", "OKP") ||
      !DefineString(cx, jwk, "x", Base64Url(key.x))) return false;
  result.setObject(*jwk);
  return true;
}
bool Sign(JSContext* cx, JS::HandleObject subtle, const JS::CallArgs& args, bool verify, JS::MutableHandleValue result) {
  JS::RootedObject object(cx);
  std::vector<uint8_t> data, signature;
  okp::OkpKey key;
  if (!UsableKey(cx, subtle, args.get(1), "ED25519", verify ? "verify" : "sign", &object) ||
      !RsaBytes(cx, args.get(verify ? 3 : 2), &data) || (verify && !RsaBytes(cx, args.get(2), &signature))) return false;
  if (!ReadKey(cx, object, &key)) return SubtleError(cx, subtle, "OperationError");
  if (verify) {
    bool valid = false;
    if (!Ed25519Verify(key.x, data, signature, &valid)) return SubtleError(cx, subtle, "OperationError");
    result.setBoolean(valid);
    return true;
  }
  return Ed25519Sign(key.d, data, &signature) ? ReturnBytes(cx, signature, result) : SubtleError(cx, subtle, "OperationError");
}
// The shared secret of the base key and algorithm.public, cut to `bits`.
bool Secret(JSContext* cx, JS::HandleObject subtle, const JS::CallArgs& args, std::optional<uint32_t> bits, std::vector<uint8_t>* secret) {
  JS::RootedObject base(cx, &args[1].toObject()), params(cx, args.get(0).isObject() ? &args[0].toObject() : nullptr);
  okp::OkpKey mine, theirs;
  if (!ReadKey(cx, base, &mine)) return SubtleError(cx, subtle, "OperationError");
  if (bits && *bits % 8) return SubtleError(cx, subtle, "DataError");
  JS::RootedValue peer(cx);
  if (params && !JS_GetProperty(cx, params, "public", &peer)) return false;
  if (!peer.isObject() || JS::GetClass(&peer.toObject()) != &kCryptoKeyClass) return SubtleError(cx, subtle, "SyntaxError");
  std::string algorithm;
  if (!KeyAlgorithmName(cx, peer, &algorithm)) return false;
  JS::RootedObject object(cx, &peer.toObject());
  if (algorithm != "X25519" || !ReadKey(cx, object, &theirs) || !theirs.d.empty()) return SubtleError(cx, subtle, "InvalidAccessError");
  if (!X25519Secret(mine.d, theirs.x, secret) || (bits && *bits / 8 > secret->size())) return SubtleError(cx, subtle, "OperationError");
  if (bits) secret->resize(*bits / 8);
  return true;
}
bool Derive(JSContext* cx, JS::HandleObject subtle, const JS::CallArgs& args, bool key, JS::MutableHandleValue result) {
  JS::RootedObject base(cx);
  std::optional<uint32_t> bits;
  std::string target;
  std::vector<uint8_t> secret;
  if (!UsableKey(cx, subtle, args.get(1), "X25519", key ? "deriveKey" : "deriveBits", &base)) return false;
  if (!(key ? ReadDerivedKeyType(cx, subtle, args.get(2), &target, &bits) : ReadBitLength(cx, args.get(2), &bits)) ||
      !Secret(cx, subtle, args, bits, &secret)) return false;
  return key ? DerivedKey(cx, subtle, target, args.get(2), secret, JS::ToBoolean(args.get(3)), args.get(4), result)
             : ReturnBytes(cx, secret, result);
}
}  // namespace
SubtleStatus OkpOperation(JSContext* cx, JS::HandleObject subtle, unsigned operation, const JS::CallArgs& args,
                          JS::MutableHandleValue result) {
  std::string name;
  if (operation < kSign || operation == 4 || operation > kExport) return SubtleStatus::kUnsupported;
  if (!(operation == kExport ? KeyAlgorithmName(cx, args.get(1), &name)
                             : CryptoAlgorithmName(cx, args.get(operation == kImport ? 2 : 0), &name))) return SubtleStatus::kFailed;
  if (name != "ED25519" && name != "X25519") return SubtleStatus::kUnsupported;
  const auto curve = name == "ED25519" ? okp::OkpCurve::Ed25519 : okp::OkpCurve::X25519;
  const bool signs = operation == kSign || operation == kVerify, derives = operation == kDeriveKey || operation == kDeriveBits;
  if ((signs && curve == okp::OkpCurve::X25519) || (derives && curve == okp::OkpCurve::Ed25519)) return SubtleStatus::kUnsupported;
  bool ok = false;
  switch (operation) {
    case kGenerate: ok = Generate(cx, subtle, args, curve, result); break;
    case kSign: case kVerify: ok = Sign(cx, subtle, args, operation == kVerify, result); break;
    case kDeriveKey: case kDeriveBits: ok = Derive(cx, subtle, args, operation == kDeriveKey, result); break;
    case kImport: ok = Import(cx, subtle, args, curve, result); break;
    case kExport: ok = Export(cx, subtle, args, result); break;
  }
  return ok ? SubtleStatus::kHandled : SubtleStatus::kFailed;
}
}  // namespace ruyijs::web_crypto
