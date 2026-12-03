// Shared effect-table facts for source inference and lowering verification.
#ifndef BPF_MLIR_SUPPORT_EFFECTFACTS_H
#define BPF_MLIR_SUPPORT_EFFECTFACTS_H

#include "llvm/ADT/StringRef.h"
#include "llvm/ADT/Twine.h"
#include <map>
#include <optional>
#include <set>
#include <string>

namespace bpfmlir::effects {
inline constexpr llvm::StringLiteral kCertificates = "ebpf.effect_certificates";
inline constexpr llvm::StringLiteral kVerified = "bpfabi.effects_verified";
inline constexpr llvm::StringLiteral kTailSlots = "ebpf.effect_tail_slots";

struct Facts {
  std::set<std::string> effects;
  std::set<std::string> access;
};
inline std::set<std::string> split(llvm::StringRef text) {
  std::set<std::string> result;
  while (!text.empty()) {
    auto [head, rest] = text.split(',');
    if (!head.empty())
      result.insert(head.str());
    text = rest;
  }
  return result;
}
struct Table {
  int version = 0;
  std::set<std::string> accessLabels;
  llvm::StringRef sha256;
  std::map<std::string, Facts> helpers, kfuncs;
  std::map<std::string, std::string> fields;
  std::map<std::string, std::set<std::string>> verdicts, classes;
  Table() {
#define EBPF_EFFECT_TABLE_VERSION(V) version = V;
#define EBPF_EFFECT_TABLE_SHA256(S) sha256 = S;
#define EBPF_EFFECT_ACCESS(LABEL) accessLabels.insert(LABEL);
#define EBPF_EFFECT_FIELD(NAME, ACCESS) fields[NAME] = ACCESS;
#define EBPF_EFFECT(NAME, TAGS) classes[NAME] = split(TAGS);
#define EBPF_EFFECT_HELPER(NAME, EFFECTS, ACCESS)                              \
  helpers[NAME] = Facts{split(EFFECTS), split(ACCESS)};
#define EBPF_EFFECT_KFUNC(NAME, EFFECTS, ACCESS)                               \
  kfuncs[NAME] = Facts{split(EFFECTS), split(ACCESS)};
#define EBPF_EFFECT_VERDICT(FAMILY, VALUE, EFFECTS)                            \
  verdicts[std::string(FAMILY) + ":" + VALUE] = split(EFFECTS);
#include "bpf-mlir/Support/EffectTable.inc"
  }
};
inline const Table &table() {
  static const Table value;
  return value;
}
inline std::optional<Facts> helperFacts(llvm::StringRef name) {
  auto it = table().helpers.find(name.str());
  return it == table().helpers.end() ? std::nullopt
                                     : std::optional<Facts>(it->second);
}
inline std::optional<Facts> kfuncFacts(llvm::StringRef name) {
  auto it = table().kfuncs.find(name.str());
  return it == table().kfuncs.end() ? std::nullopt
                                    : std::optional<Facts>(it->second);
}
inline std::optional<std::set<std::string>>
verdictEffects(llvm::StringRef family, llvm::StringRef value) {
  auto it = table().verdicts.find((family + ":" + value).str());
  return it == table().verdicts.end()
             ? std::nullopt
             : std::optional<std::set<std::string>>(it->second);
}
} // namespace bpfmlir::effects
#endif
