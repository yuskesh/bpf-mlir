#include "bpf-mlir/Target/EBPF/EffectFormat.h"
#include "bpf-mlir/Support/EffectFacts.h"
#include "bpf-mlir/Support/ProgramKinds.h"
#include "mlir/IR/Attributes.h"
#include <map>
#include <set>

using namespace llvm;
namespace ebpf {
namespace {
Error bad(const Twine &message) {
  return createStringError(inconvertibleErrorCode(),
                           "effects format: " + message);
}
std::string hex(StringRef bytes) {
  static constexpr char digits[] = "0123456789abcdef";
  if (bytes.empty())
    return "-";
  std::string out;
  for (unsigned char c : bytes.bytes()) {
    out += digits[c >> 4];
    out += digits[c & 15];
  }
  return out;
}
bool token(StringRef value) {
  return !value.empty() &&
         llvm::all_of(value, [](unsigned char c) { return c > 32 && c < 127; });
}
bool identifier(StringRef value) {
  if (value.empty())
    return false;
  for (auto [i, c] : llvm::enumerate(value))
    if (!(c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
          (i && c >= '0' && c <= '9')))
      return false;
  return true;
}
bool unclassifiedLabel(StringRef value) {
  value.consume_front("unclassified:");
  auto [strct, path] = value.split('.');
  if (!identifier(strct) || path.empty())
    return false;
  while (!path.empty()) {
    auto [part, rest] = path.split('.');
    StringRef field = part.split('[').first;
    if (!identifier(field))
      return false;
    StringRef indices = part.drop_front(field.size());
    while (!indices.empty()) {
      if (!indices.consume_front("["))
        return false;
      size_t close = indices.find(']');
      if (close == StringRef::npos)
        return false;
      StringRef number = indices.take_front(close);
      if (number.empty() ||
          !llvm::all_of(number, [](char c) { return c >= '0' && c <= '9'; }))
        return false;
      indices = indices.drop_front(close + 1);
    }
    if (path.ends_with("."))
      return false;
    path = rest;
  }
  return true;
}
} // namespace
Expected<std::string> serializeEffects(mlir::ArrayAttr certificates) {
  if (!certificates || certificates.empty())
    return bad("empty certificate collection");
  std::map<std::string, mlir::DictionaryAttr> programs;
  for (mlir::Attribute a : certificates) {
    auto r = mlir::dyn_cast<mlir::DictionaryAttr>(a);
    if (!r)
      return bad("expected certificate dictionary");
    for (StringRef key : {"name", "kind", "attach"})
      if (!r.getAs<mlir::StringAttr>(key))
        return bad("missing or invalid " + key);
    if (r.size() != 8)
      return bad("expected exactly eight certificate fields");
    StringRef name = r.getAs<mlir::StringAttr>("name").getValue();
    if (name.empty() || name.contains('\0'))
      return bad("invalid program name");
    if (!bpfmlir::lookupProgramKind(
            r.getAs<mlir::StringAttr>("kind").getValue()))
      return bad("unknown program kind");
    if (r.getAs<mlir::StringAttr>("attach").getValue().contains('\0'))
      return bad("invalid attach value");
    if (!programs.emplace(name.str(), r).second)
      return bad("duplicate program");
  }
  std::string text = "ebpf-effects 1\ntable " +
                     std::to_string(bpfmlir::effects::table().version) +
                     " sha256 " + bpfmlir::effects::table().sha256.str() + "\n";
  for (auto &[name, r] : programs) {
    text += "program " + hex(name) + " " +
            r.getAs<mlir::StringAttr>("kind").getValue().str() + " " +
            hex(r.getAs<mlir::StringAttr>("attach").getValue()) + "\n";
    std::map<std::string, std::set<std::string>> sets;
    for (auto [key, row] :
         {std::pair<StringRef, StringRef>{"effects", "effect"},
          {"access", "access"},
          {"classes", "class"},
          {"helpers", "helper"},
          {"kfuncs", "kfunc"}}) {
      auto values = r.getAs<mlir::ArrayAttr>(key);
      if (!values)
        return bad("missing or invalid " + key);
      StringRef previous;
      for (mlir::Attribute a : values) {
        auto v = mlir::dyn_cast<mlir::StringAttr>(a);
        if (!v || !token(v.getValue()))
          return bad("invalid token in " + key);
        StringRef word = v.getValue();
        if (!previous.empty() && word <= previous)
          return bad(key + " must be sorted unique");
        previous = word;
        if (key == "effects" &&
            !bpfmlir::effects::table().classes.count(word.str()))
          return bad("unknown effect " + word);
        if (key == "helpers" && !bpfmlir::effects::helperFacts(word))
          return bad("unknown helper " + word);
        if (key == "kfuncs" && !bpfmlir::effects::kfuncFacts(word))
          return bad("unknown kfunc " + word);
        if (key == "classes") {
          bool found = false;
          for (const auto &[e, tags] : bpfmlir::effects::table().classes)
            found |= tags.count(word.str()) != 0;
          if (!found)
            return bad("unknown class " + word);
        }
        if (key == "access" && !word.starts_with("unclassified:") &&
            !bpfmlir::effects::table().accessLabels.count(word.str()))
          return bad("unknown access " + word);
        if (key == "access" && word.starts_with("unclassified:") &&
            !unclassifiedLabel(word))
          return bad("invalid unclassified access token");
        sets[key.str()].insert(word.str());
        text += row.str() + " " + word.str() + "\n";
      }
    }
    std::set<std::string> classes;
    for (const auto &e : sets["effects"]) {
      const auto &tags = bpfmlir::effects::table().classes.at(e);
      classes.insert(tags.begin(), tags.end());
    }
    if (classes != sets["classes"])
      return bad("class set differs from inferred effects");
  }
  return text;
}
} // namespace ebpf
