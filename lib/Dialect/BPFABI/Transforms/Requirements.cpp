//===- Requirements.cpp - per-program kernel capability requirements --------===//
//
// Compiler decisions do not depend on kernel versions. Record required program
// types and helpers for ObjectEmitter's .ebpf_requirements; precheck matches
// them with target capabilities before load.
//
// Count helpers transitively through llvm.call and function-address edges
// (bpf_loop callbacks). bpfabi.subprogram functions have no independent
// requirements because programs are the load units. Keep llvm.call distinct
// from bpfabi.helper_call. ObjectEmitter owns map requirements, since it
// determines emitted maps from schema.
//===----------------------------------------------------------------------===//
#include "bpf-mlir/Dialect/BPFABI/Transforms/Passes.h"

#include "bpf-mlir/Dialect/BPFABI/IR/BPFABIDialect.h"
#include "bpf-mlir/Dialect/BPFABI/KernelABI.h"
#include "bpf-mlir/Support/CheckResult.h"
#include "bpf-mlir/Support/DPathTargets.h"

#include "mlir/Dialect/LLVMIR/LLVMDialect.h"
#include "llvm/ADT/STLExtras.h"

#include "llvm/ADT/StringMap.h"
#include "llvm/ADT/StringSet.h"
#include "llvm/Support/Format.h"

#include <functional>
#include <map>
#include <set>

namespace mlir {
namespace bpfabi {
#define GEN_PASS_DEF_BPFABIREQUIREMENTS
#include "bpf-mlir/Dialect/BPFABI/Transforms/Passes.h.inc"
} // namespace bpfabi
} // namespace mlir

using namespace mlir;
using namespace mlir::bpfabi;
using bpfmlir::CheckTally;
using bpfmlir::CheckVerdict;

namespace {

struct BPFABIRequirementsPass
    : public mlir::bpfabi::impl::BPFABIRequirementsBase<BPFABIRequirementsPass> {
  using BPFABIRequirementsBase::BPFABIRequirementsBase;

  void runOnOperation() override {
    ModuleOp module = getOperation();
    CheckTally tally;
    Builder b(module.getContext());

    llvm::StringMap<LLVM::LLVMFuncOp> subprograms;
    module.walk([&](LLVM::LLVMFuncOp fn) {
      if (!fn.isExternal() && fn->hasAttr("bpfabi.subprogram"))
        subprograms[fn.getName()] = fn;
    });
    // Collect subprograms transitively reachable from fn, excluding fn itself.
    // Calls to programs or undefined functions are explicit errors.
    auto reachable = [&](LLVM::LLVMFuncOp fn, llvm::StringSet<> &seen) {
      bool ok = true;
      std::function<void(LLVM::LLVMFuncOp)> go = [&](LLVM::LLVMFuncOp f) {
        f.walk([&](LLVM::CallOp call) {
          auto callee = call.getCallee();
          auto it = callee ? subprograms.find(*callee) : subprograms.end();
          if (it == subprograms.end()) {
            call.emitOpError() << "calls something that is not a subprogram of "
                                  "this module; cannot attribute its requirements";
            ok = false;
            return;
          }
          if (seen.insert(*callee).second)
            go(it->second);
        });
        // Function-address loads form edges; addresses of map globals do not.
        f.walk([&](LLVM::AddressOfOp addr) {
          auto it = subprograms.find(addr.getGlobalName());
          if (it != subprograms.end() && seen.insert(addr.getGlobalName()).second)
            go(it->second);
        });
      };
      go(fn);
      return ok;
    };
    llvm::StringSet<> reachedByAny;

    module.walk([&](LLVM::LLVMFuncOp fn) {
      if (fn.isExternal() || fn->hasAttr("bpfabi.subprogram"))
        return;
      auto progType = fn->getAttrOfType<StringAttr>("bpfabi.prog_type");
      if (!progType) {
        // Helper requirements need a known program type; fail explicitly if
        // lowering produced an unclassified function that calls helpers.
        bool calls = false;
        fn.walk([&](HelperCallOp) { calls = true; });
        if (calls) {
          fn.emitOpError() << "calls helpers but has no bpfabi.prog_type; "
                              "cannot record its requirements";
          tally.add(CheckVerdict::Rejected);
        }
        return;
      }
      if (!lookupProgType(progType.getValue())) {
        fn.emitOpError() << "program type \"" << progType.getValue()
                         << "\" is not in the UAPI table";
        tally.add(CheckVerdict::Rejected);
        return;
      }
      tally.add(CheckVerdict::Conditional); // Target support for the program type.

      std::set<std::string> helpers; // Unique name order for reproducibility.
      fn.walk([&](HelperCallOp call) { helpers.insert(call.getCallee().str()); });
      llvm::StringSet<> seen;
      if (!reachable(fn, seen)) {
        tally.add(CheckVerdict::Rejected);
        return;
      }
      // Reachable bpfabi.nonnull_args require verifier interpretation of arg:nonnull.
      bool needsNonnull = false;
      for (const auto &e : seen) {
        reachedByAny.insert(e.getKey());
        LLVM::LLVMFuncOp sub = subprograms[e.getKey()];
        sub.walk([&](HelperCallOp call) { helpers.insert(call.getCallee().str()); });
        if (auto nn = sub->getAttrOfType<DenseBoolArrayAttr>("bpfabi.nonnull_args"))
          needsNonnull |= llvm::is_contained(nn.asArrayRef(), true);
      }
      SmallVector<Attribute> names;
      for (const std::string &h : helpers) {
        names.push_back(b.getStringAttr(h));
        tally.add(CheckVerdict::Conditional); // Target helper support for this program type.
      }
      SmallVector<NamedAttribute> req{
          b.getNamedAttr("prog_type", progType),
          b.getNamedAttr("helpers", b.getArrayAttr(names)),
      };
      std::set<std::string> helperTargets;
      bool targetBad = false;
      for (const auto &e : seen)
        subprograms[e.getKey()].walk([&](HelperCallOp call) {
          if (call.getCallee() == "d_path") {
            fn.emitOpError("transitive d_path has no exact target-specific dependency");
            targetBad = true;
          }
        });
      // d_path is permitted per attach target: the verifier rejects it from a hook that is not on
      // the kernel's d_path allowlist (measured on 7.1.8, 6.12.111 and 6.6.157 for a
      // vfs_getattr_nosec fentry), while the generic tracing-helper probe loads against one fixed
      // fentry target and cannot answer for another. So the row names the exact hook and
      // argument, and a d_path reached only through a subprogram would hide that row and is
      // rejected above.
      fn.walk([&](HelperCallOp call) {
        auto target = call->getAttrOfType<StringAttr>("bpfabi.helper_target");
        if (!target && call.getCallee() != "d_path")
          return;
        auto h = lookupHelper(call.getCallee());
        if (!target || call.getCallee() != "d_path" || !h || progType.getValue() != "tracing" ||
            !ebpf::isDPathHelperTarget(target.getValue())) {
          call.emitOpError("d_path needs the exact typed helper_target dependency of a permitted fentry target");
          targetBad = true;
          return;
        }
        helperTargets.insert(h->name.str() + "\t" + std::to_string(h->id) + "\t" + target.getValue().str());
      });
      if (targetBad) {
        tally.add(CheckVerdict::Rejected);
        return;
      }
      if (!helperTargets.empty()) {
        SmallVector<StringRef> refs(helperTargets.begin(), helperTargets.end());
        req.push_back(b.getNamedAttr("helper_targets", b.getStrArrayAttr(refs)));
        tally.add(CheckVerdict::Conditional);
      }
      if (needsNonnull) {
        // Require semantic interpretation of generic mem argument tags, not just BTF kind acceptance.
        // Why a semantic row: a 6.6.157 verifier accepts the DECL_TAG kind but does not read
        // arg:nonnull, so a global callee that reads the pointer without a check is rejected
        // there ("mem_or_null"), while 7.1.8 and 6.12.111 read the tag. The BTF feature row
        // cannot tell these apart; the loader decides with a paired probe load (XDP programs
        // only; other program types are Unknown and stop the load).
        req.push_back(b.getNamedAttr("arg_tags", b.getStrArrayAttr({"arg:nonnull mem"})));
        tally.add(CheckVerdict::Conditional);
      }
      // Context accesses occur only in entry program bodies. Record unique sorted
      // attach-type/struct/field/mode/width tuples; kernel-version-dependent
      // verifier support is queried through ctx_access before load.
      std::set<std::string> ctxAccess;
      fn.walk([&](Operation *op) {
        std::string mode;
        if (isa<CtxFieldLoadOp>(op))
          mode = "r";
        else if (isa<CtxFieldStoreOp>(op))
          mode = "w";
        else
          return;
        auto get = [&](StringRef n) { return op->getAttrOfType<StringAttr>(n).getValue().str(); };
        ctxAccess.insert(get("attach_type") + " " + get("strct") + " " + get("field") + " " + mode + " " +
                         std::to_string(op->getAttrOfType<IntegerAttr>("field_bytes").getInt()));
      });
      if (!ctxAccess.empty()) {
        SmallVector<StringRef> v(ctxAccess.begin(), ctxAccess.end());
        req.push_back(b.getNamedAttr("ctx_access", b.getStrArrayAttr(v)));
        for (size_t i = 0; i < ctxAccess.size(); ++i)
          tally.add(CheckVerdict::Conditional); // Target verifier support for this access.
      }
      // the private ctx read is part of tpbuf, not an implicit ctxaccess row.
      // The buffer pointer comes from args[0] of a raw_tp_writable context. On 7.1.8 the verifier
      // types an 8-byte read of args[0] as a tracepoint buffer and records the largest access
      // end, and attach fails with EINVAL when that end exceeds the target's writable size
      // (kernel source reading). The row therefore carries the access type only; the loader
      // checks the target's pointee and writable size.
      bool tpbuf = false;
      fn.walk([&](Operation *op) { tpbuf |= isa<TpBufferLoadOp, TpBufferStoreOp>(op); });
      if (tpbuf) {
        req.push_back(b.getNamedAttr("tpbuf", b.getStringAttr("i32")));
        tally.add(CheckVerdict::Conditional); // target pointee and writable_size are live facts.
      }
      // Unique sorted kfunc names from the program and reachable subprograms.
      // ObjectEmitter records ABI signatures for pre-load matching against
      // target BTF FUNC_PROTO: both presence and signature are kernel capabilities.
      std::set<std::string> kfuncs;
      fn.walk([&](KfuncCallOp call) { kfuncs.insert(call.getCallee().str()); });
      for (const auto &e : seen)
        subprograms[e.getKey()].walk([&](KfuncCallOp call) { kfuncs.insert(call.getCallee().str()); });
      if (!kfuncs.empty()) {
        SmallVector<StringRef> v(kfuncs.begin(), kfuncs.end());
        req.push_back(b.getNamedAttr("kfuncs", b.getStrArrayAttr(v)));
        for (size_t i = 0; i < kfuncs.size(); ++i)
          tally.add(CheckVerdict::Conditional); // Target presence of this kfunc with the required signature.
      }
      // fib_lookup flag masks, unique and sorted by mask, as
      // "<name> <mask>". The op is own-entry only (program bodies), so only the
      // program function is walked; whether the target's helper accepts the
      // mask for this program type is a live fact queried before load.
      std::map<int64_t, std::string> fibFlags;
      bool fibBad = false;
      fn.walk([&](HelperCallOp call) {
        auto name = call->getAttrOfType<StringAttr>("bpfabi.fib_flags");
        if (!name)
          return;
        std::optional<int64_t> mask = lookupFibFlag(name.getValue());
        if (!mask) {
          call.emitOpError() << "fib flag \"" << name.getValue() << "\" is not in the UAPI table";
          fibBad = true;
          return;
        }
        fibFlags.emplace(*mask, name.getValue().str());
      });
      if (fibBad) {
        tally.add(CheckVerdict::Rejected);
        return;
      }
      if (!fibFlags.empty()) {
        SmallVector<std::string> v;
        for (const auto &[mask, name] : fibFlags)
          v.push_back(name + " " + std::to_string(mask));
        SmallVector<StringRef> refs(v.begin(), v.end());
        req.push_back(b.getNamedAttr("fib_flags", b.getStrArrayAttr(refs)));
        for (size_t i = 0; i < fibFlags.size(); ++i)
          tally.add(CheckVerdict::Conditional); // Target fib_lookup acceptance of this mask.
      }
      // CO-RE enum constants the program or a
      // reached subprogram / callback reads, "<enum> <name>", sorted; the
      // loader checks that the target BTF has each (coreenum) — the value is
      // the target's, written by the loader's relocation.
      std::set<std::string> enums;
      auto addEnum = [&](CoreEnumValueOp ec) { enums.insert((ec.getEnumName() + " " + ec.getName()).str()); };
      fn.walk(addEnum);
      for (const auto &e : seen)
        subprograms[e.getKey()].walk(addEnum);
      if (!enums.empty()) {
        SmallVector<StringRef> v(enums.begin(), enums.end());
        req.push_back(b.getNamedAttr("core_enums", b.getStrArrayAttr(v)));
        for (size_t i = 0; i < enums.size(); ++i)
          tally.add(CheckVerdict::Conditional); // Target BTF has this enum constant.
      }
      // the reached subprograms / callbacks, sorted. Not a
      // requirement itself (no tally): ObjectEmitter attributes the kfield rows
      // its CO-RE expansion finds in a subprogram to every program reaching it —
      // the same reach as the helper / kfunc / coreenum rows above.
      if (!seen.empty()) {
        std::set<std::string> subs;
        for (const auto &e : seen)
          subs.insert(e.getKey().str());
        SmallVector<StringRef> v(subs.begin(), subs.end());
        req.push_back(b.getNamedAttr("subprograms", b.getStrArrayAttr(v)));
      }
      // Accesses to kernel BTF memory ("<ebpf op>\t<struct>.<field>"), in the
      // program and every subprogram / callback it reaches: ObjectEmitter refuses
      // them under a license that is not GPL-compatible (the kernel refuses them
      // at load). Not a requirement row and no tally.
      std::set<std::string> btfAccess;
      auto addAccess = [&](Operation *o, StringRef sname, StringRef field) {
        if (auto tag = o->getAttrOfType<StringAttr>("bpfabi.btf_access"))
          btfAccess.insert((tag.getValue() + "\t" + sname + "." + field).str());
      };
      auto collect = [&](LLVM::LLVMFuncOp f) {
        f.walk([&](CoreFieldLoadOp o) { addAccess(o, o.getStructName(), o.getField()); });
        f.walk([&](CoreFieldAddrOp o) { addAccess(o, o.getStructName(), o.getField()); });
      };
      collect(fn);
      for (const auto &e : seen)
        collect(subprograms[e.getKey()]);
      if (!btfAccess.empty()) {
        SmallVector<StringRef> v(btfAccess.begin(), btfAccess.end());
        req.push_back(b.getNamedAttr("btf_access", b.getStrArrayAttr(v)));
      }
      fn->setAttr("bpfabi.requires", b.getDictionaryAttr(req));
    });

    // Unreachable subprogram requirements have no owning program. Source call
    // graph verification should reject them; fail explicitly if they reach here.
    for (auto &e : subprograms)
      if (!reachedByAny.contains(e.getKey())) {
        e.getValue().emitOpError()
            << "is a subprogram that no program reaches; its requirements "
               "cannot be attributed";
        tally.add(CheckVerdict::Rejected);
      }

    if (report)
      module.emitRemark() << "bpfabi-requirements: " << tally.str();
    if (tally.rejected)
      signalPassFailure();
  }
};

} // namespace
