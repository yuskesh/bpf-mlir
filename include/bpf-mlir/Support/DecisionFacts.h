// Internal decision identities and records; never an ELF wire format.
#ifndef BPF_MLIR_SUPPORT_DECISIONFACTS_H
#define BPF_MLIR_SUPPORT_DECISIONFACTS_H

#include "bpf-mlir/Support/EffectFacts.h"
#include "mlir/IR/Builders.h"
#include "mlir/IR/BuiltinAttributes.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/Support/raw_ostream.h"
#include <map>
#include <optional>

namespace bpfmlir::decisions {
inline constexpr llvm::StringLiteral kCertificates =
    "ebpf.decision_certificates";
inline constexpr llvm::StringLiteral kOrigin = "ebpf.decision_origin";
inline constexpr llvm::StringLiteral kFragment = "bpfabi.decision_fragment";
inline constexpr llvm::StringLiteral kBranch = "bpfabi.decision_branch";
inline constexpr llvm::StringLiteral kCallable = "bpfabi.decision_callable";
inline constexpr llvm::StringLiteral kCall = "bpfabi.decision_call";
inline constexpr llvm::StringLiteral kVerified = "bpfabi.decisions_verified";
inline bool reserved(llvm::StringRef name) {
  return name == kCertificates || name == kOrigin || name == kFragment ||
         name == kBranch || name == kCallable || name == kCall ||
         name == kVerified;
}
inline bool witnessMatches(mlir::Attribute captured, unsigned captures,
                           mlir::Attribute actual, mlir::Attribute verified) {
  return captures == 1 && captured && captured == actual &&
         mlir::isa_and_nonnull<mlir::UnitAttr>(verified);
}
// The LSM hooks whose prior verdict may be forwarded, and the context slot
// that carries it: the slot after the hook's arguments. Every other hook has
// none.
inline std::optional<int64_t> priorVerdictSlot(llvm::StringRef kind,
                                               llvm::StringRef attach) {
  if (kind == "lsm" && attach == "file_open")
    return 1;
  if (kind == "lsm_s" && attach == "bprm_check_security")
    return 1;
  if (kind == "lsm" && attach == "socket_connect")
    return 3;
  return std::nullopt;
}
// The policy action is a conditional i32 denial paired with a zero allow.
inline bool isI32VerdictSelect(mlir::Value value) {
  auto *op = value.getDefiningOp();
  if (!op || !value.getType().isSignlessInteger(32) ||
      op->getNumOperands() != 3 ||
      !op->getOperand(0).getType().isSignlessInteger(1))
    return false;
  auto name = op->getName().getStringRef();
  return name == "arith.select" || name == "llvm.select";
}
inline mlir::DictionaryAttr site(mlir::Builder &b, llvm::StringRef owner,
                                 int64_t ordinal) {
  return b.getDictionaryAttr(
      {b.getNamedAttr("owner", b.getStringAttr(owner)),
       b.getNamedAttr("ordinal", b.getI64IntegerAttr(ordinal))});
}
inline mlir::DictionaryAttr callable(mlir::Builder &b, llvm::StringRef owner,
                                     int64_t region = -1) {
  return b.getDictionaryAttr(
      {b.getNamedAttr("owner", b.getStringAttr(owner)),
       b.getNamedAttr("region", b.getI64IntegerAttr(region))});
}
inline mlir::DictionaryAttr
fragment(mlir::Builder &b, mlir::DictionaryAttr site, llvm::StringRef role) {
  return b.getDictionaryAttr({b.getNamedAttr("site", site),
                              b.getNamedAttr("role", b.getStringAttr(role))});
}
inline void copyFragment(mlir::Operation *from, mlir::Operation *to) {
  if (auto fragment = from->getAttr(kFragment)) {
    to->setAttr(kFragment, fragment);
  } else if (auto origin = from->getAttrOfType<mlir::DictionaryAttr>(kOrigin)) {
    mlir::Builder b(from->getContext());
    to->setAttr(kFragment, bpfmlir::decisions::fragment(b, origin, "only"));
  }
}
inline void copyIdentity(mlir::Operation *from, mlir::Operation *to,
                         llvm::StringRef name) {
  if (auto attr = from->getAttr(name))
    to->setAttr(name, attr);
}
// Order dependency records by tag and then their declared component order.
// The canonical spelling is internal and must not use pointer identities.
inline std::string keyOrder(mlir::DictionaryAttr key) {
  std::string order;
  llvm::raw_string_ostream out(order);
  auto tag = key.getAs<mlir::StringAttr>("tag");
  if (!tag)
    return {};
  out << tag.getValue() << '\0';
  llvm::SmallVector<llvm::StringRef> fields;
  auto t = tag.getValue();
  if (t == "field")
    fields = {"structure", "path", "access"};
  else if (t == "path-origin")
    fields = {"structure", "path"};
  else if (t == "argument")
    fields = {"family", "index"};
  else if (t == "memory")
    fields = {"space", "symbol", "cell"};
  else if (t == "result")
    fields = {"api", "callee", "index"};
  else if (t == "output")
    fields = {"api", "callee", "argument"};
  else if (t == "outcome")
    fields = {"api", "callee", "role"};
  for (auto field : fields) {
    if (auto number = mlir::dyn_cast<mlir::IntegerAttr>(key.get(field))) {
      std::string decimal = std::to_string(number.getInt());
      out << std::string(20 - decimal.size(), '0') << decimal;
    } else
      key.get(field).print(out);
    out << '\0';
  }
  return order;
}
struct Dependencies {
  std::map<std::string, mlir::DictionaryAttr> keys;
  void add(mlir::DictionaryAttr key) { keys.emplace(keyOrder(key), key); }
  void merge(const Dependencies &other) {
    keys.insert(other.keys.begin(), other.keys.end());
  }
  mlir::ArrayAttr array(mlir::Builder &b) const {
    llvm::SmallVector<mlir::Attribute> values;
    for (auto &[order, key] : keys)
      values.push_back(key);
    return b.getArrayAttr(values);
  }
};
inline mlir::DictionaryAttr memoryKey(mlir::Builder &b, llvm::StringRef space,
                                      llvm::StringRef symbol,
                                      llvm::StringRef cell = "") {
  return b.getDictionaryAttr({b.getNamedAttr("tag", b.getStringAttr("memory")),
                              b.getNamedAttr("space", b.getStringAttr(space)),
                              b.getNamedAttr("symbol", b.getStringAttr(symbol)),
                              b.getNamedAttr("cell", b.getStringAttr(cell))});
}
inline mlir::DictionaryAttr resultKey(mlir::Builder &b, llvm::StringRef api,
                                      llvm::StringRef callee, int64_t index) {
  return b.getDictionaryAttr(
      {b.getNamedAttr("tag", b.getStringAttr("result")),
       b.getNamedAttr("api", b.getStringAttr(api)),
       b.getNamedAttr("callee", b.getStringAttr(callee)),
       b.getNamedAttr("index", b.getI64IntegerAttr(index))});
}
inline mlir::DictionaryAttr argumentKey(mlir::Builder &b,
                                        llvm::StringRef family, int64_t index) {
  return b.getDictionaryAttr(
      {b.getNamedAttr("tag", b.getStringAttr("argument")),
       b.getNamedAttr("family", b.getStringAttr(family)),
       b.getNamedAttr("index", b.getI64IntegerAttr(index))});
}
inline mlir::DictionaryAttr outcomeKey(mlir::Builder &b, llvm::StringRef api,
                                       llvm::StringRef callee,
                                       llvm::StringRef role) {
  return b.getDictionaryAttr({b.getNamedAttr("tag", b.getStringAttr("outcome")),
                              b.getNamedAttr("api", b.getStringAttr(api)),
                              b.getNamedAttr("callee", b.getStringAttr(callee)),
                              b.getNamedAttr("role", b.getStringAttr(role))});
}
inline mlir::DictionaryAttr outputKey(mlir::Builder &b, llvm::StringRef api,
                                      llvm::StringRef callee,
                                      int64_t argument) {
  return b.getDictionaryAttr(
      {b.getNamedAttr("tag", b.getStringAttr("output")),
       b.getNamedAttr("api", b.getStringAttr(api)),
       b.getNamedAttr("callee", b.getStringAttr(callee)),
       b.getNamedAttr("argument", b.getI64IntegerAttr(argument))});
}
inline mlir::DictionaryAttr
filePathOriginKey(mlir::Builder &b) {
  return b.getDictionaryAttr(
      {b.getNamedAttr("tag", b.getStringAttr("path-origin")),
       b.getNamedAttr("structure", b.getStringAttr("file")),
       b.getNamedAttr("path", b.getStringAttr("f_path"))});
}
inline mlir::DictionaryAttr
exactExecPathKey(mlir::Builder &b, llvm::StringRef literal) {
  return b.getDictionaryAttr({
      b.getNamedAttr("tag", b.getStringAttr("exec-path-exact")),
      b.getNamedAttr("literal", b.getStringAttr(literal))});
}
// The ordered decision steps of an IPv4 TCP connect rule (ConnectRule.h).
inline mlir::DictionaryAttr connectRuleKey(mlir::Builder &b,
                                           llvm::StringRef steps) {
  return b.getDictionaryAttr({
      b.getNamedAttr("tag", b.getStringAttr("connect-ipv4-rule")),
      b.getNamedAttr("steps", b.getStringAttr(steps))});
}
inline mlir::DictionaryAttr
fieldKey(mlir::Builder &b, llvm::StringRef structure, llvm::StringRef path) {
  std::string full = (structure + "." + path).str();
  std::string access = "unclassified:" + full;
  for (llvm::StringRef prefix = full; prefix.size() > structure.size() + 1;
       prefix = prefix.rsplit('.').first) {
    auto it = effects::table().fields.find(prefix.str());
    if (it != effects::table().fields.end()) {
      access = it->second;
      break;
    }
  }
  return b.getDictionaryAttr(
      {b.getNamedAttr("tag", b.getStringAttr("field")),
       b.getNamedAttr("structure", b.getStringAttr(structure)),
       b.getNamedAttr("path", b.getStringAttr(path)),
       b.getNamedAttr("access", b.getStringAttr(access))});
}
} // namespace bpfmlir::decisions
#endif
