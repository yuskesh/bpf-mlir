// Freeze source facts before region expansion; lowering must not enlarge them.
#include "bpf-mlir/Dialect/EBPF/IR/EBPFDialect.h"
#include "bpf-mlir/Dialect/EBPF/Transforms/EffectSummary.h"
#include "bpf-mlir/Dialect/EBPF/Transforms/Passes.h"
#include "bpf-mlir/Support/EffectFacts.h"
#include "bpf-mlir/Target/EBPF/Schema.h"
#include "mlir/IR/Builders.h"

namespace mlir::ebpf {
#define GEN_PASS_DEF_EBPFCAPTUREEFFECTS
#include "bpf-mlir/Dialect/EBPF/Transforms/Passes.h.inc"
} // namespace mlir::ebpf

using namespace mlir;
namespace {
struct EBPFCaptureEffectsPass
    : mlir::ebpf::impl::EBPFCaptureEffectsBase<EBPFCaptureEffectsPass> {
  using EBPFCaptureEffectsBase::EBPFCaptureEffectsBase;
  void runOnOperation() override {
    ModuleOp module = getOperation();
    bool opted = false;
    for (auto program : module.getOps<mlir::ebpf::ProgramOp>())
      opted |= program->hasAttr("effect_ceiling") ||
               program->hasAttr("access_ceiling") ||
               program->hasAttr("decides_on");
    if (!opted)
      return;
    if (module->hasAttr(bpfmlir::effects::kCertificates) ||
        module->hasAttr(bpfmlir::effects::kVerified) ||
        module->hasAttr(bpfmlir::effects::kTailSlots)) {
      module.emitError(
          "ebpf-capture-effects: source cannot supply an effect certificate");
      return signalPassFailure();
    }
    std::optional<::ebpf::Schema> schema;
    if (failed(mlir::ebpf::loadEffectSchema(module, schemaPath,
                                            "ebpf-capture-effects", schema)))
      return signalPassFailure();
    auto summaries = mlir::ebpf::summarizeProgramEffects(
        module, schema ? &*schema : nullptr, "ebpf-capture-effects");
    if (failed(summaries))
      return signalPassFailure();
    Builder builder(module.getContext());
    SmallVector<Attribute> records;
    NamedAttrList tailSlots;
    for (const auto &p : *summaries) {
      if (!p.program->hasAttr("effect_ceiling") &&
          !p.program->hasAttr("access_ceiling") &&
          !p.program->hasAttr("decides_on"))
        continue;
      NamedAttrList record;
      record.set("name", builder.getStringAttr(p.name));
      record.set("kind", builder.getStringAttr(p.kind));
      record.set("attach", builder.getStringAttr(p.attach));
      auto add = [&](StringRef key, const std::set<std::string> &values) {
        SmallVector<StringRef> strings;
        for (const auto &v : values)
          strings.push_back(v);
        record.set(key, builder.getStrArrayAttr(strings));
      };
      add("effects", p.summary.effects);
      add("access", p.summary.access);
      add("classes", p.classes);
      add("helpers", p.summary.helpers);
      add("kfuncs", p.summary.kfuncs);
      records.push_back(record.getDictionary(module.getContext()));
      SmallVector<StringRef> slots;
      for (const auto &name : p.tailSlotPrograms)
        slots.push_back(name);
      tailSlots.set(p.name, builder.getStrArrayAttr(slots));
    }
    module->setAttr(bpfmlir::effects::kCertificates,
                    builder.getArrayAttr(records));
    module->setAttr(bpfmlir::effects::kTailSlots,
                    tailSlots.getDictionary(module.getContext()));
  }
};
} // namespace
