//===- VerifyEffects.cpp - effect ceilings and decision dependencies --------===//
//
// A stage-1 check. For each ebpf.program that declares an effect ceiling, an
// access ceiling or its expected decision dependencies (decides_on), compare
// the inferred effect summary and decision slices with the declaration. A
// module without any of the three attributes is not analysed, so the pass
// cannot change or refuse an input that does not use them. The pass never
// changes the IR.
//===----------------------------------------------------------------------===//
#include "bpf-mlir/Dialect/EBPF/Transforms/EffectSummary.h"
#include "bpf-mlir/Dialect/EBPF/Transforms/Passes.h"
#include "bpf-mlir/Target/EBPF/Schema.h"

#include "bpf-mlir/Dialect/EBPF/IR/EBPFDialect.h"

#include "llvm/ADT/StringSet.h"

namespace mlir {
namespace ebpf {
#define GEN_PASS_DEF_EBPFVERIFYEFFECTS
#include "bpf-mlir/Dialect/EBPF/Transforms/Passes.h.inc"
} // namespace ebpf
} // namespace mlir

using namespace mlir;
using namespace mlir::ebpf;

namespace {

constexpr llvm::StringLiteral kPass = "ebpf-verify-effects";

std::string listText(ArrayAttr a) {
  std::string s = "[";
  for (auto [i, x] : llvm::enumerate(a)) {
    if (i)
      s += ", ";
    s += "\"" + cast<StringAttr>(x).getValue().str() + "\"";
  }
  return s + "]";
}

std::string joinSet(const std::set<std::string> &s) {
  std::string out;
  for (const std::string &x : s)
    out += (out.empty() ? "" : ", ") + x;
  return out.empty() ? "none" : out;
}

// Note where an origin operation outside the program's own body is reached from.
void noteClosure(InFlightDiagnostic &d, Operation *origin, ProgramOp prog) {
  if (origin->getParentOfType<ProgramOp>() != prog)
    d.attachNote(prog.getLoc()) << "reached from program @" << prog.getSymName()
                                << " through its calls, callbacks or tail-call slots";
}

struct EBPFVerifyEffectsPass : public mlir::ebpf::impl::EBPFVerifyEffectsBase<EBPFVerifyEffectsPass> {
  using EBPFVerifyEffectsBase::EBPFVerifyEffectsBase;

  bool bad = false;

  void checkEffects(const ProgramEffects &p, ProgramOp prog) {
    ArrayAttr ceiling = prog.getEffectCeilingAttr();
    llvm::StringSet<> allowed;
    for (Attribute a : ceiling)
      allowed.insert(cast<StringAttr>(a).getValue());
    for (const std::string &e : p.summary.effects) {
      std::set<std::string> tags = effectTags(e);
      bool ok = allowed.count(e) ||
                (!tags.empty() && llvm::all_of(tags, [&](const std::string &t) { return allowed.count(t) != 0; }));
      if (ok)
        continue;
      Operation *origin = p.effectOrigin.count(e) ? p.effectOrigin.at(e) : prog.getOperation();
      InFlightDiagnostic d = origin->emitError()
                             << kPass << ": effect " << e << " (class " << joinSet(tags) << ") of program @"
                             << prog.getSymName() << " is outside its effect ceiling " << listText(ceiling)
                             << "; it is brought in by " << origin->getName();
      noteClosure(d, origin, prog);
      d.attachNote(prog.getLoc()) << "the effect ceiling that excludes " << e << " is declared on program @" << prog.getSymName();
      bad = true;
    }
  }

  void checkAccess(const ProgramEffects &p, ProgramOp prog) {
    ArrayAttr ceiling = prog.getAccessCeilingAttr();
    llvm::StringSet<> allowed;
    for (Attribute a : ceiling)
      allowed.insert(cast<StringAttr>(a).getValue());
    for (const std::string &l : p.summary.access) {
      if (allowed.count(l))
        continue;
      Operation *origin = p.accessOrigin.count(l) ? p.accessOrigin.at(l) : prog.getOperation();
      InFlightDiagnostic d = origin->emitError()
                             << kPass << ": access " << l << " of program @" << prog.getSymName()
                             << " is outside its access ceiling " << listText(ceiling) << "; it is read by "
                             << origin->getName();
      noteClosure(d, origin, prog);
      d.attachNote(prog.getLoc()) << "the access ceiling that excludes " << l << " is declared on program @" << prog.getSymName();
      bad = true;
    }
  }

  void checkDecisions(ProgramOp prog) {
    ArrayAttr stated = prog.getDecidesOnAttr();
    FailureOr<std::vector<Decision>> ds = programDecisions(prog, kPass);
    if (failed(ds)) {
      bad = true;
      return;
    }
    if (ds->empty()) {
      prog.emitError() << kPass << ": program @" << prog.getSymName() << " states decides_on " << listText(stated)
                       << " but has no enforcing decision (no operation of its body has an effect of class enforce)";
      bad = true;
      return;
    }
    std::set<std::string> want;
    for (Attribute a : stated)
      want.insert(cast<StringAttr>(a).getValue().str());
    std::map<std::string, Operation *> got;
    for (const Decision &d : *ds)
      for (const auto &[k, op] : d.deps)
        got.emplace(k, op);
    // A decision with no dependency while the program states one: whatever it
    // selects, it reads nothing. always-<effect> when the outcome is also
    // established, no-deps (with the possible effects) otherwise.
    if (!want.empty())
      for (const Decision &d : *ds)
        if (d.noDeps()) {
          std::string flags;
          for (const std::string &e : d.always)
            flags += (flags.empty() ? "always-" : ", always-") + e;
          if (flags.empty())
            flags = "no-deps";
          InFlightDiagnostic diag = d.op->emitError()
                                    << kPass << ": " << flags << ": this decision (possible effects "
                                    << joinSet(d.effects) << ") depends on no read, but program @" << prog.getSymName()
                                    << " states decides_on " << listText(stated);
          diag.attachNote(prog.getLoc()) << "decides_on is declared on program @" << prog.getSymName();
          bad = true;
        }
    std::set<std::string> missing, extra;
    for (const std::string &w : want)
      if (!got.count(w))
        missing.insert(w);
    for (const auto &kv : got)
      if (!want.count(kv.first))
        extra.insert(kv.first);
    if (missing.empty() && extra.empty())
      return;
    InFlightDiagnostic diag = prog.emitError() << kPass << ": the decision dependencies of program @" << prog.getSymName()
                                               << " differ from its decides_on " << listText(stated) << ": missing "
                                               << joinSet(missing) << "; unexpected " << joinSet(extra);
    for (const std::string &x : extra)
      diag.attachNote(got.at(x)->getLoc()) << "dependency " << x << " comes from " << got.at(x)->getName();
    bad = true;
  }

  void runOnOperation() override {
    ModuleOp module = getOperation();
    markAllAnalysesPreserved();
    bool any = false;
    module.walk([&](ProgramOp p) {
      if (p.getEffectCeilingAttr() || p.getAccessCeilingAttr() || p.getDecidesOnAttr())
        any = true;
    });
    if (!any)
      return; // nothing declared: nothing to analyse
    std::optional<::ebpf::Schema> schema;
    if (failed(loadEffectSchema(module, schemaPath, kPass, schema)))
      return signalPassFailure();
    FailureOr<std::vector<ProgramEffects>> progs = summarizeProgramEffects(module, schema ? &*schema : nullptr, kPass);
    if (failed(progs))
      return signalPassFailure();
    for (const ProgramEffects &p : *progs) {
      auto prog = cast<ProgramOp>(p.program);
      if (prog.getEffectCeilingAttr())
        checkEffects(p, prog);
      if (prog.getAccessCeilingAttr())
        checkAccess(p, prog);
      if (prog.getDecidesOnAttr())
        checkDecisions(prog);
    }
    if (bad)
      signalPassFailure();
  }
};

} // namespace
