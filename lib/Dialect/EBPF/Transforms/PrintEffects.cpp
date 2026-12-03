//===- PrintEffects.cpp - read-only effect summary diagnostics --------------===//
//
// Explicitly requested by ebpf-print-effects, never in the default pipeline.
// Preserve all analyses and leave operations, values, attributes and CFG
// unchanged. The output format is specified in docs/effect_summary.md; change
// that document and the lit tests together.
//===----------------------------------------------------------------------===//
#include "bpf-mlir/Dialect/EBPF/Transforms/EffectSummary.h"
#include "bpf-mlir/Dialect/EBPF/Transforms/Passes.h"
#include "bpf-mlir/Target/EBPF/Schema.h"

#include "bpf-mlir/Dialect/EBPF/IR/EBPFDialect.h"

#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/raw_ostream.h"

namespace mlir {
namespace ebpf {
#define GEN_PASS_DEF_EBPFPRINTEFFECTS
#include "bpf-mlir/Dialect/EBPF/Transforms/Passes.h.inc"
} // namespace ebpf
} // namespace mlir

using namespace mlir;
using namespace mlir::ebpf;

namespace {

std::string joined(const std::set<std::string> &s) {
  if (s.empty())
    return "-";
  std::string out;
  for (const std::string &x : s) {
    if (!out.empty())
      out += ",";
    out += x;
  }
  return out;
}

struct EBPFPrintEffectsPass : public mlir::ebpf::impl::EBPFPrintEffectsBase<EBPFPrintEffectsPass> {
  using EBPFPrintEffectsBase::EBPFPrintEffectsBase;

  void runOnOperation() override {
    ModuleOp module = getOperation();
    std::optional<::ebpf::Schema> schema;
    if (failed(loadEffectSchema(module, schemaPath, "ebpf-print-effects", schema)))
      return signalPassFailure();
    FailureOr<std::vector<ProgramEffects>> progs = summarizeProgramEffects(module, schema ? &*schema : nullptr);
    if (failed(progs))
      return signalPassFailure();
    llvm::raw_ostream &os = llvm::errs();
    os << "EFFECT-TABLE version=" << effectTableVersion() << " sha256=" << effectTableSHA256() << "\n";
    if (progs->empty())
      os << "EFFECTS none\n";
    for (const ProgramEffects &p : *progs) {
      os << "EFFECTS @" << p.name << " kind=" << p.kind << " attach=" << (p.attach.empty() ? "-" : p.attach)
         << " effects=" << joined(p.summary.effects) << " access=" << joined(p.summary.access)
         << " classes=" << joined(p.classes);
      if (p.slotsFromModule)
        os << " slots=module";
      os << "\n";
    }
    markAllAnalysesPreserved();
  }
};

} // namespace

namespace mlir {
namespace ebpf {
#define GEN_PASS_DEF_EBPFPRINTDECISIONS
#include "bpf-mlir/Dialect/EBPF/Transforms/Passes.h.inc"
} // namespace ebpf
} // namespace mlir

namespace {

std::string joinedKeys(const std::map<std::string, Operation *> &m) {
  std::set<std::string> s;
  for (const auto &kv : m)
    s.insert(kv.first);
  return joined(s);
}

// One line per enforcing decision of each program whose summary has the class
// tag enforce:
//   DECISION @<program> #<i> <operation> effects=<e,...> deps=<d,...|->[ always-<e>...| no-deps]
//   DECISION @<program> none
struct EBPFPrintDecisionsPass : public mlir::ebpf::impl::EBPFPrintDecisionsBase<EBPFPrintDecisionsPass> {
  using EBPFPrintDecisionsBase::EBPFPrintDecisionsBase;

  void runOnOperation() override {
    ModuleOp module = getOperation();
    std::optional<::ebpf::Schema> schema;
    if (failed(loadEffectSchema(module, schemaPath, "ebpf-print-decisions", schema)))
      return signalPassFailure();
    FailureOr<std::vector<ProgramEffects>> progs =
        summarizeProgramEffects(module, schema ? &*schema : nullptr, "ebpf-print-decisions");
    if (failed(progs))
      return signalPassFailure();
    llvm::raw_ostream &os = llvm::errs();
    for (const ProgramEffects &p : *progs) {
      if (!p.classes.count("enforce"))
        continue;
      FailureOr<std::vector<Decision>> ds = programDecisions(p.program, "ebpf-print-decisions");
      if (failed(ds))
        return signalPassFailure();
      if (ds->empty())
        os << "DECISION @" << p.name << " none\n";
      for (auto [i, d] : llvm::enumerate(*ds)) {
        os << "DECISION @" << p.name << " #" << i << " " << d.op->getName() << " effects=" << joined(d.effects)
           << " deps=" << joinedKeys(d.deps);
        for (const std::string &e : d.always)
          os << " always-" << e;
        if (d.noDeps() && d.always.empty())
          os << " no-deps";
        os << "\n";
      }
    }
    markAllAnalysesPreserved();
  }
};

} // namespace
