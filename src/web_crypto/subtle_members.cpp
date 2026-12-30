#include "web_crypto/subtle.h"
#include "web_crypto/rsa.h"
#include "web_crypto/ec.h"
#include "web_crypto/jwk.h"
#include "jsfriendapi.h"
#include "js/CallAndConstruct.h"
#include "js/Exception.h"
#include "js/Object.h"
#include "js/Promise.h"
#include "js/Wrapper.h"
namespace ruyijs::web_crypto {
namespace {
const JSErrorFormatString* ErrorFormat(void*, unsigned) {
  static const JSErrorFormatString format{"RUYIJS_CRYPTO", "{0}", 1, JSEXN_TYPEERR};
  return &format;
}
bool Brand(JSContext* cx, JS::HandleValue value, const JSClass* shape, JS::MutableHandleObject object) {
  object.set(value.isObject() ? js::CheckedUnwrapStatic(&value.toObject()) : nullptr);
  return (object && JS::GetClass(object) == shape) ||
         CryptoTypeError(cx, "WebCrypto member called on an incompatible receiver");
}
bool RejectPending(JSContext* cx, JS::HandleObject promise) {
  if (JS_IsThrowingOutOfMemory(cx) || !JS_IsExceptionPending(cx)) return false;
  JS::RootedValue error(cx);
  if (!JS_GetPendingException(cx, &error)) return false;
  JS_ClearPendingException(cx);
  return JS::RejectPromise(cx, promise, error);
}
}
bool CryptoTypeError(JSContext* cx, const char* message) {
  JS_ReportErrorNumberASCII(cx, ErrorFormat, nullptr, 0, message);
  return false;
}
bool SubtleError(JSContext* cx, JS::HandleObject self, const char* name) {
  JS::RootedValue constructor(cx, JS::GetReservedSlot(self, 0));
  JS::RootedString text(cx, JS_NewStringCopyZ(cx, name));
  JS::RootedValueArray<2> args(cx);
  JS::RootedObject error(cx);
  if (!text || !JS_WrapValue(cx, &constructor)) return false;
  args[0].setString(text); args[1].setString(text);
  if (!JS::Construct(cx, constructor, args, &error)) return false;
  JS::RootedValue result(cx, JS::ObjectValue(*error));
  JS_SetPendingException(cx, result);
  return false;
}
bool SubtleGet(JSContext* cx, unsigned argc, JS::Value* vp) {
  auto args = JS::CallArgsFromVp(argc, vp);
  JS::RootedObject self(cx);
  if (!Brand(cx, args.thisv(), &kCryptoClassDefinition, &self)) return false;
  args.rval().set(JS::GetReservedSlot(self, 0));
  return JS_WrapValue(cx, args.rval());
}
bool KeyGet(JSContext* cx, unsigned argc, JS::Value* vp) {
  auto args = JS::CallArgsFromVp(argc, vp);
  JS::RootedObject self(cx);
  if (!Brand(cx, args.thisv(), &kCryptoKeyClass, &self)) return false;
  unsigned slot = unsigned(js::GetFunctionNativeReserved(&args.callee(), 0).toInt32());
  args.rval().set(JS::GetReservedSlot(self, slot));
  return JS_WrapValue(cx, args.rval());
}
bool KnownKeyFormat(const std::string& format) {
  return format == "raw" || format == "spki" || format == "pkcs8" || format == "jwk" || format == "raw-public" || format == "raw-seed";
}
// Key algorithms are delegated to their owner; every name this realm does not
// implement keeps the previous NotSupportedError rejection.
bool SubtleDispatch(JSContext* cx, JS::HandleObject self, unsigned op, const JS::CallArgs& args,
                    JS::MutableHandleValue value) {
  for (auto owner : {&EcOperation, &AesOperation, &HmacOperation, &RsaOperation, &OkpOperation, &KdfOperation}) {
    switch (owner(cx, self, op, args, value)) {
      case SubtleStatus::kHandled: return true;
      case SubtleStatus::kFailed: return false;
      default: break;
    }
  }
  return SubtleError(cx, self, "NotSupportedError");
}
namespace {
bool Routed(JSContext* cx, JS::HandleObject self, unsigned op, const JS::CallArgs& args,
            JS::MutableHandleValue value) {
  if (op == 10) return WrapKey(cx, self, args, value);
  if (op == 11) return UnwrapKey(cx, self, args, value);
  // Checks Firefox makes before it looks at the algorithm: the key has to be a
  // CryptoKey with the operation's usage, a key format one WebCrypto knows.
  static const char* const usage[] = {"encrypt", "decrypt", "sign", "verify", nullptr, nullptr, "deriveKey", "deriveBits"};
  if ((op < 8 && usage[op]) || op == 9) {
    if (!args.get(1).isObject() || JS::GetClass(&args[1].toObject()) != &kCryptoKeyClass)
      return CryptoTypeError(cx, "WebCrypto requires a CryptoKey");
    JS::RootedObject key(cx, &args[1].toObject());
    bool present = true;
    if (op != 9 && !HasUsage(cx, key, usage[op], &present)) return false;
    if (!present) return SubtleError(cx, self, "InvalidAccessError");
  }
  if (op == 8 || op == 9) {
    std::string format;
    if (!ReadFormat(cx, args.get(0), &format)) return false;
    if (!KnownKeyFormat(format)) return SubtleError(cx, self, "SyntaxError");
  }
  return SubtleDispatch(cx, self, op, args, value);
}
}
bool SubtleMethod(JSContext* cx, unsigned argc, JS::Value* vp) {
  auto args = JS::CallArgsFromVp(argc, vp);
  JS::RootedObject self(cx);
  if (!Brand(cx, args.thisv(), &kSubtleClass, &self)) {
    JS::RootedValue error(cx);
    if (!JS_GetPendingException(cx, &error)) return false;
    JS_ClearPendingException(cx);
    JS::RootedObject promise(cx, JS::NewPromiseObject(cx, nullptr));
    if (!promise || !JS::RejectPromise(cx, promise, error)) return false;
    args.rval().setObject(*promise); return true;
  }
  unsigned op = unsigned(js::GetFunctionNativeReserved(&args.callee(), 0).toInt32());
  JS::RootedValue result(cx);
  {
    JSAutoRealm realm(cx, self);
    JS::RootedObject promise(cx, JS::NewPromiseObject(cx, nullptr));
    JS::RootedValue algorithm(cx, args.get(0)), data(cx, args.get(1)), value(cx);
    if (!promise || !JS_WrapValue(cx, &algorithm) || !JS_WrapValue(cx, &data)) return false;
    bool ok = argc < kSubtleOperations[op].length ?
        CryptoTypeError(cx, "Insufficient arguments for WebCrypto operation") :
        op == 4 ? Digest(cx, self, algorithm, data, &value) : Routed(cx, self, op, args, &value);
    if (!(ok ? JS::ResolvePromise(cx, promise, value) : RejectPending(cx, promise))) return false;
    result.setObject(*promise);
  }
  if (!JS_WrapValue(cx, &result)) return false;
  args.rval().set(result); return true;
}
}
