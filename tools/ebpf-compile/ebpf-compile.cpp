// Compile .mlir plus canonical schema into BTF-enabled BPF ELF:
//   ebpf-compile input.mlir --schema schema.json -o program.bpf.o
// Schema and ownership checks run by default before staged lowering and emission.
#include "Provenance.h"
#include "bpf-mlir/Dialect/BTF/Transforms/Passes.h"
#include "llvm/Config/llvm-config.h"
#include "bpf-mlir/Dialect/EBPF/IR/EBPFDialect.h"
#include "bpf-mlir/Version.inc"
#include "bpf-mlir/Dialect/Policy/PolicyDialect.h"
#include "bpf-mlir/Dialect/EBPF/Transforms/ArithLegality.h"
#include "bpf-mlir/Dialect/EBPF/Transforms/Passes.h"
#include "bpf-mlir/Support/EffectFacts.h"
#include "bpf-mlir/Support/DecisionFacts.h"
#include "bpf-mlir/Target/EBPF/ObjectEmitter.h"
#include "bpf-mlir/Target/EBPF/Schema.h"

#include "llvm/ADT/SmallString.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringExtras.h"
#include "llvm/Support/SHA256.h"

#include "mlir/Conversion/ArithToLLVM/ArithToLLVM.h"
#include "mlir/Conversion/ReconcileUnrealizedCasts/ReconcileUnrealizedCasts.h"
#include "mlir/Dialect/Arith/IR/Arith.h"
#include "mlir/Dialect/ControlFlow/IR/ControlFlow.h"
#include "mlir/Dialect/Func/IR/FuncOps.h"
#include "mlir/Dialect/LLVMIR/LLVMDialect.h"
#include "mlir/Dialect/SCF/IR/SCF.h"
#include "mlir/IR/MLIRContext.h"
#include "mlir/IR/OwningOpRef.h"
#include "mlir/IR/Verifier.h"
#include "mlir/Parser/Parser.h"
#include "mlir/Pass/PassManager.h"
#include "mlir/Pass/PassInstrumentation.h"

#include "llvm/Support/CommandLine.h"
#include "llvm/Support/ErrorHandling.h"
#include <cstdlib>
#include "llvm/Support/InitLLVM.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/Path.h"
#include "llvm/Support/ToolOutputFile.h"
#include "llvm/Support/raw_ostream.h"

#include <optional>

using namespace llvm;

static cl::opt<std::string> inputFile(cl::Positional, cl::desc("<input .mlir>"),
                                      cl::Required);
static cl::opt<std::string> schemaFile("schema",
                                       cl::desc("canonical schema (JSON)"),
                                       cl::Required);
static cl::opt<std::string> outputFile("o", cl::desc("output .bpf.o"),
                                       cl::Required);
static cl::opt<std::string> policyPredicateFile(
    "write-policy-predicate",
    cl::desc("experimental: write a checked policy predicate fixture to a new file"),
    cl::value_desc("file"));
static cl::opt<std::string> provenanceFile(
    "write-provenance", cl::desc("experimental: write an opt-in checked compiler provenance bundle"),
    cl::value_desc("file"));
// Optionally retain debug-enabled LLVM IR before codegen for developer comparisons.
static cl::opt<std::string> dumpLLVMIR("dump-llvm-ir",
                                       cl::desc("write LLVM IR before codegen (development)"),
                                       cl::value_desc("file"));
// Optional present-region cost TSV; does not change the ELF.
static cl::opt<std::string> reportPresentCost("report-present-cost",
                                              cl::desc("write present-region instruction estimates as TSV (diagnostic: program, reservation order, estimate, block count)"),
                                              cl::value_desc("file"));
// An absent destination is identified by its real parent and final name.
static std::error_code canonicalOutputPath(StringRef path,
                                           SmallVectorImpl<char> &result) {
  auto ec = sys::fs::real_path(path, result);
  if (!ec || ec != std::errc::no_such_file_or_directory)
    return ec;

  sys::fs::file_status status;
  ec = sys::fs::status(path, status, /*follow=*/false);
  if (!ec)
    return std::make_error_code(std::errc::invalid_argument);
  if (ec != std::errc::no_such_file_or_directory)
    return ec;

  StringRef parent = sys::path::parent_path(path);
  ec = sys::fs::real_path(parent.empty() ? StringRef(".") : parent, result);
  if (!ec)
    sys::path::append(result, sys::path::filename(path));
  return ec;
}

static bool checkPredicateBundleOutputs() {
  StringRef predicate = policyPredicateFile.getValue();
  if (predicate.empty() || predicate == "-") {
    errs() << "ebpf-compile: --write-policy-predicate requires a separate file\n";
    return false;
  }
  sys::fs::file_status status;
  auto ec = sys::fs::status(predicate, status, /*follow=*/false);
  if (ec != std::errc::no_such_file_or_directory) {
    errs() << "ebpf-compile: cannot create predicate fixture " << predicate
           << ": " << (ec ? ec.message() : "destination already exists") << "\n";
    return false;
  }
  struct OutputIdentity {
    StringRef path;
    SmallString<256> canonical;
    std::optional<sys::fs::UniqueID> file;
  };
  SmallVector<OutputIdentity, 4> outputs;
  for (StringRef path : {predicate, StringRef(outputFile.getValue()),
                         StringRef(dumpLLVMIR.getValue()),
                         StringRef(reportPresentCost.getValue())}) {
    if (path.empty())
      continue;
    OutputIdentity output{path, {}, std::nullopt};
    if (path == "-") {
      output.canonical = path;
      ec = sys::fs::status(1, status); // The inherited stdout descriptor.
    } else {
      ec = canonicalOutputPath(path, output.canonical);
      if (ec) {
        errs() << "ebpf-compile: cannot resolve output " << path
               << ": " << ec.message() << "\n";
        return false;
      }
      ec = sys::fs::status(output.canonical, status);
    }
    if (!ec)
      output.file = status.getUniqueID();
    else if (ec != std::errc::no_such_file_or_directory) {
      errs() << "ebpf-compile: cannot inspect output " << path
             << ": " << ec.message() << "\n";
      return false;
    }
    for (const OutputIdentity &other : outputs) {
      if (output.canonical != other.canonical &&
          (!output.file || output.file != other.file))
        continue;
      if (other.path == predicate)
        errs() << "ebpf-compile: predicate fixture aliases another output: "
               << path << "\n";
      else
        errs() << "ebpf-compile: output paths alias: " << other.path
               << " and " << path << "\n";
      return false;
    }
    outputs.push_back(std::move(output));
  }
  return true;
}

// Outline reservations above this cost; threshold 1 selects all in tests.
static cl::opt<uint64_t> presentOutlineThreshold("present-outline-threshold", cl::init(23552),
                                                 cl::desc("outline reservation present regions whose instruction estimate exceeds this threshold into internal functions"));
// C3 conversion is enabled by default; =false selects the older conversion.
// Debug auto preserves explicit frontend op locations in BTF line_info/DWARF;
// off removes them all.
// testing only (hidden) — skip the BPF CO-RE relocation passes so the
// emitter's leftover-intrinsic check must stop the compile.
static cl::opt<bool> testSkipCoreRelocationPass("test-skip-core-relocation-pass", cl::init(false), cl::Hidden,
                                                cl::desc("testing only: skip the CO-RE relocation passes (the compile must fail)"));
static cl::opt<std::string> lineInfoOpt("line-info", cl::init("auto"),
                                        cl::desc("auto (frontend-explicit op locations in line_info) | off (remove all)"));
static cl::opt<bool> tuneSinkWindowLoads("tune-sink-window-loads", cl::init(true),
                                         cl::desc("sink packet.window_load immediately before its first use"));
static cl::opt<bool> tuneSkipFullCoverMemset("tune-skip-full-cover-memset", cl::init(true),
                                             cl::desc("omit memset when record.make covers every byte"));
static cl::opt<bool> tuneStoreRecordDirect("tune-store-record-direct", cl::init(false),
                                           cl::desc("store record.make fields directly into the reservation when store_record is its only use"));
static cl::opt<bool> tuneStoreRecordMerge("tune-store-record-merge", cl::init(true),
                                          cl::desc("merge adjacent constant fields into wider stores, including direct record stores (enabled by default)"));
static cl::opt<bool> tuneShareKeySlot("tune-share-key-slot", cl::init(false),
                                      cl::desc("share one scalar map-key spill slot per function and integer width"));
// Why: stack use no longer grows with the number of map operations. The
// verifier's processed-instruction count rises in some programs (up to +194 on 6.6).
static cl::opt<bool> tuneSpillLifetime("tune-spill-lifetime", cl::init(true),
                                       cl::desc("mark scalar map key/value spill slots with lifetimes to allow slot reuse (enabled by default; false restores v0.15.0 output)"));
static cl::opt<bool> tuneWindowLoadNested("tune-window-load-nested", cl::init(true),
                                          cl::desc("replace constant-offset packet.load dominated by in_range with window_load (enabled by default)"));
// Warn about ref.index forms rejected by some non-root loaders, without
// changing the ELF or successful exit status.
// Why: the rejection comes from a constant index and an unknown index reaching
// the same pointer addition along different paths (a loop induction variable
// behaves the same). Loaders without CAP_PERFMON hit it on 6.12 and 6.6, and
// only in part on 7.1.8. In the repository's inputs, all 8 that drew the
// warning were rejected for non-root loaders.
static cl::opt<bool> warnNonrootIndex("warn-nonroot-index", cl::init(true),
                                      cl::desc("warn about ref.index index shapes that non-root loaders may reject (mixed constant/unknown values and non-unrolled loop values)"));
// opt-in (default off) warning about non-atomic read-modify-writes of
// shared map values and .bss globals within one function (rules).
static cl::opt<bool> warnSharedRMW("warn-shared-rmw", cl::init(false),
                                   cl::desc("warn when a value loaded from a shared (not per-CPU) map value or .bss global reaches a write of the same location in the same function (non-atomic read-modify-write; default off)"));
static cl::opt<bool> tuneThreadI1Join("tune-thread-i1-join", cl::init(false),
                                      cl::desc("thread constant i1 joins per arm at the end of stage 2"));
// Scope: the barrier helps only loaders without CAP_PERFMON on 7.1.8; it has no
// effect on 6.12 or 6.6.
static cl::opt<bool> tuneBackedgeSpill("tune-backedge-spill", cl::init(true),
                                       cl::desc("S (enabled by default; false restores v1.12.0 output): volatile-store the IV into a dedicated stack slot on each back-edge loop iteration "
                                                "(speculative-path barrier for loaders without CAP_PERFMON on 7.1.8 — avoids the bounded loop's 8193 jumps)"));
// On its own it makes some loop families too large to load, so enable it only
// together with the back-edge spill option above.
static cl::opt<bool> tuneBackedgeRotate("tune-backedge-rotate", cl::init(false),
                                        cl::desc("R (disabled by default): rotate back-edge loops (entry only guards the bound 0 < n; "
                                                 "the latch tests i + 1 -> i < n -> i < N before the body — one fewer speculative push on the constant-trip main path)"));
// Why: a loop body cannot capture a borrow from outside the loop, so a repeated
// lookup inside it leaves a NULL branch; on 7.1.8 that branch contributes to the
// 8193-jumps rejection. Only array maps are covered. Extending this to per-CPU
// or hash maps, or across callbacks, needs its own proof and negative controls.
static cl::opt<bool> tuneReuseDominatedLookup("tune-reuse-dominated-lookup", cl::init(true),
                                              cl::desc("(enabled by default; false restores the previous output): at stage 2, reuse a dominating present "
                                                       "lookup of the same array map and key SSA values instead of a repeated lookup and its NULL branch"));
// The rule is fixed (a 2-byte NET_IP_ALIGN offset); it consults neither the
// kernel version nor the architecture.
static cl::opt<bool> tuneAlignedPacketLoad("tune-aligned-packet-load", cl::init(true),
                                           cl::desc("read a packet of width W at a constant offset off with (2 + off) mod W = 0 as one wide load "
                                                    "(accepted by the strict-alignment verifier, NET_IP_ALIGN = 2); other reads stay bytewise (enabled by default; false restores v1.19-style bytewise reads)"));
// Why: it removes the speculative-path rejection of a checked index in loaders
// without CAP_PERFMON on 6.12 and 6.6. The result is independent of register
// allocation only when the mask range fits inside the array in the value; the
// warning below reports arrays where it does not.
static cl::opt<bool> tuneMaskCheckedIndex("tune-mask-checked-index", cl::init(true),
                                          cl::desc("barrier, mask and recheck each ref.index index on the true edge of its range check (enabled by default)"));
// Warn when a masked ref.index range can exceed the record; do not alter ELF
// or turn the warning into a compilation failure.
static cl::opt<bool> warnIndexMaskFit("warn-index-mask-fit", cl::init(true),
                                      cl::desc("warn if an index mask can extend outside the record (diagnostic only; does not change output)"));
static cl::opt<bool> tuneMaskSkipConstantIndex("tune-mask-skip-constant-index", cl::init(true),
                                               cl::desc("omit the mask and recheck for dimensions with a direct constant index (such as an unrolled IV), enabled by default"));
static cl::opt<std::string> targetProfile("target-profile", cl::init(""),
                                          cl::desc("target profile (kernel/profiles/*.tsv — named facts); check program-kind legality at compile time; empty defers target checks to load"));
static cl::opt<std::string> licenseOpt("license", cl::init("GPL"),
                                       cl::desc("license section contents"));

namespace prov = bpfmlir::provenance;

static const std::pair<StringRef, cl::opt<bool> *> provenanceTuning[] = {
    {"tune_sink_window_loads", &tuneSinkWindowLoads},
    {"tune_skip_full_cover_memset", &tuneSkipFullCoverMemset},
    {"tune_store_record_direct", &tuneStoreRecordDirect},
    {"tune_store_record_merge", &tuneStoreRecordMerge},
    {"tune_share_key_slot", &tuneShareKeySlot},
    {"tune_spill_lifetime", &tuneSpillLifetime},
    {"tune_window_load_nested", &tuneWindowLoadNested},
    {"warn_nonroot_index", &warnNonrootIndex},
    {"warn_shared_rmw", &warnSharedRMW},
    {"tune_thread_i1_join", &tuneThreadI1Join},
    {"tune_backedge_spill", &tuneBackedgeSpill},
    {"tune_backedge_rotate", &tuneBackedgeRotate},
    {"tune_reuse_dominated_lookup", &tuneReuseDominatedLookup},
    {"tune_aligned_packet_load", &tuneAlignedPacketLoad},
    {"tune_mask_checked_index", &tuneMaskCheckedIndex},
    {"warn_index_mask_fit", &warnIndexMaskFit},
    {"tune_mask_skip_constant_index", &tuneMaskSkipConstantIndex},
};

static bool checkProvenanceOptions(ArrayRef<const char *> args) {
  for (StringRef arg : args) {
    if (arg.starts_with("@"))
      return false;
    if (!arg.starts_with("-"))
      continue;
    StringRef option = arg.ltrim('-').split('=').first;
    if (option == "o" || option == "schema" || option == "write-policy-predicate" ||
        option == "write-provenance" || option == "license" ||
        option == "line-info" || option == "present-outline-threshold")
      continue;
    if (!llvm::any_of(provenanceTuning, [&](const auto &entry) {
          return option == entry.second->ArgStr;
        }))
      return false;
  }
  return policyPredicateFile.getNumOccurrences() == 1 && licenseOpt == "GPL" &&
         targetProfile.empty() && dumpLLVMIR.empty() && reportPresentCost.empty() &&
         presentOutlineThreshold > 0 && presentOutlineThreshold <= 23552 &&
         !inputFile.empty() && inputFile != "-" && !schemaFile.empty() && schemaFile != "-";
}

static bool checkFreshProvenanceOutputs(SmallVectorImpl<std::string> &names) {
  for (StringRef path : {StringRef(outputFile.getValue()),
                         StringRef(policyPredicateFile.getValue()),
                         StringRef(provenanceFile.getValue())}) {
    sys::fs::file_status status;
    auto error = sys::fs::status(path, status, /*follow=*/false);
    if (path.empty() || path == "-" ||
        error != std::errc::no_such_file_or_directory) {
      errs() << "ebpf-compile: provenance requires fresh file destinations: "
             << path << "\n";
      return false;
    }
    SmallString<256> canonical;
    error = canonicalOutputPath(path, canonical);
    if (error || llvm::is_contained(names, canonical.str().str())) {
      errs() << "ebpf-compile: provenance output paths alias or cannot resolve: "
             << path << "\n";
      return false;
    }
    names.push_back(canonical.str().str());
  }
  return true;
}

static std::string renderProvenance(const prov::Capture &capture,
                                    StringRef executableHash, StringRef policy,
                                    StringRef schemaHash, StringRef predicate,
                                    bool enforcing) {
  std::string bytes;
  raw_string_ostream stream(bytes);
  json::OStream out(stream);
  out.object([&] {
    out.attribute("provenance", 1);
    out.attributeObject("compiler", [&] {
      out.attribute("name", "ebpf-compile");
      out.attribute("commit", BPF_MLIR_COMMIT);
      out.attribute("binary_sha256", executableHash);
      out.attribute("llvm", LLVM_VERSION_STRING);
    });
    out.attributeArray("pipeline", [&] {
      for (const auto &pass : capture.pipeline)
        out.value(pass);
    });
    out.attributeObject("options", [&] {
      out.attribute("architecture", "x86_64");
      out.attribute("target_profile", nullptr);
      out.attribute("license", licenseOpt.getValue());
      out.attribute("line_info", lineInfoOpt.getValue());
      out.attribute("present_outline_threshold", presentOutlineThreshold.getValue());
      out.attributeObject("tune", [&] {
        for (const auto &[key, option] : provenanceTuning)
          out.attribute(key, option->getValue());
      });
    });
    out.attributeObject("inputs", [&] {
      out.attribute("policy_sha256", prov::digest(policy));
      out.attribute("schema_sha256", schemaHash);
    });
    out.attribute("predicate_sha256", prov::digest(predicate));
    out.attributeObject("ir_chain", [&] {
      for (auto [i, stage] : llvm::enumerate(prov::stages))
        out.attribute(stage, capture.hashes[i]);
    });
    out.attributeObject("check_outcomes", [&] {
      out.attribute("policy", json::Array{"policy"});
      out.attribute("ownership", json::Array{"ebpf"});
      out.attribute("schema", json::Array{"ebpf"});
      out.attribute("structured", json::Array{"structured"});
      out.attribute("effects", json::Array{"ebpf", "bpfabi"});
      if (enforcing)
        out.attribute("decision_dependencies", json::Array{"ebpf", "bpfabi"});
      else
        out.attribute("decision_dependencies", "not applicable");
      out.attribute("btf", json::Array{"llvm"});
    });
  });
  stream << '\n';
  return bytes;
}

// Accept only high-level input: downstream dialects could bypass stage checks
// and requirements derivation.
class EffectCaptureWitness : public mlir::PassInstrumentation {
public:
  EffectCaptureWitness(mlir::Attribute &captured, mlir::Attribute &tailSlots, unsigned &count)
      : captured(captured), tailSlots(tailSlots), count(count) {}
  void runAfterPass(mlir::Pass *pass, mlir::Operation *op) override {
    if (pass->getArgument() == "ebpf-capture-effects") {
      captured = op->getAttr(bpfmlir::effects::kCertificates);
      tailSlots = op->getAttr(bpfmlir::effects::kTailSlots);
      ++count;
    }
  }
private:
  mlir::Attribute &captured;
  mlir::Attribute &tailSlots;
  unsigned &count;
};

class DecisionCaptureWitness : public mlir::PassInstrumentation {
public:
  DecisionCaptureWitness(mlir::Attribute &captured, unsigned &count)
      : captured(captured), count(count) {}
  void runAfterPass(mlir::Pass *pass, mlir::Operation *op) override {
    if (pass->getArgument() == "ebpf-capture-decisions") {
      captured = op->getAttr(bpfmlir::decisions::kCertificates);
      ++count;
    }
  }
private:
  mlir::Attribute &captured;
  unsigned &count;
};
class CheckPolicyDecisions
    : public mlir::PassWrapper<CheckPolicyDecisions,
                               mlir::OperationPass<mlir::ModuleOp>> {
public:
  MLIR_DEFINE_EXPLICIT_INTERNAL_INLINE_TYPE_ID(CheckPolicyDecisions)
  explicit CheckPolicyDecisions(mlir::DictionaryAttr expected)
      : expected(expected) {}
  void runOnOperation() override {
    if (mlir::failed(mlir::policy::checkFileOpenDecisions(getOperation(), expected)))
      signalPassFailure();
  }

private:
  mlir::DictionaryAttr expected;
};

static bool containsDecisionAttribute(mlir::Attribute value) {
  if (auto dict = mlir::dyn_cast<mlir::DictionaryAttr>(value)) {
    for (mlir::NamedAttribute attr : dict)
      if (bpfmlir::decisions::reserved(attr.getName()) || containsDecisionAttribute(attr.getValue())) return true;
  } else if (auto array = mlir::dyn_cast<mlir::ArrayAttr>(value)) {
    for (mlir::Attribute attr : array) if (containsDecisionAttribute(attr)) return true;
  }
  return false;
}

static mlir::LogicalResult verifyHighLevelBody(mlir::Operation *owner) {
  for (mlir::Region &region : owner->getRegions())
    for (mlir::Block &block : region)
      for (mlir::Operation &op : block) {
        llvm::StringRef dialect = op.getName().getDialectNamespace();
        if (dialect != "ebpf" && dialect != "arith" && dialect != "scf") {
          op.emitOpError() << "is not a supported ebpf-compile input operation; "
                             "expected ebpf, arith, or scf dialect";
          return mlir::failure();
        }
        if (mlir::failed(verifyHighLevelBody(&op)))
          return mlir::failure();
      }
  return mlir::success();
}

// Only ebpf-expand-regions may create Stage2InternalOp operations, whose set
// is defined in td. Reject all of them before op verification: handwritten
// packet windows or tail-call regions could bypass high-level input checks.
static mlir::LogicalResult rejectStage2Ops(mlir::ModuleOp module) {
  bool bad = false;
  module.walk<mlir::WalkOrder::PreOrder>([&](mlir::ebpf::Stage2InternalOp op) {
    bad = true;
    op->emitOpError() << "is a stage ② op produced by ebpf-expand-regions, not an ebpf-compile input; write "
                      << op.getStage1Form() << " instead";
  });
  return mlir::failure(bad);
}

static mlir::LogicalResult verifyHighLevelInput(mlir::ModuleOp module) {
  bool reserved = false;
  module.walk([&](mlir::Operation *op) {
    if (containsDecisionAttribute(op->getAttrDictionary())) {
      op->emitError("source cannot supply an internal decision certificate, origin or verification marker");
      reserved = true;
    }
    for (mlir::NamedAttribute attr : op->getAttrs())
      if (attr.getName().getValue() == "ebpf.effect_certificates" ||
          attr.getName().getValue() == "bpfabi.effects_verified" ||
          attr.getName().getValue() == "ebpf.effect_tail_slots") {
        op->emitError("source cannot supply an internal effect certificate or verification marker");
        reserved = true;
      }
  });
  if (reserved) return mlir::failure();
  for (mlir::Operation &op : module.getBody()->getOperations()) {
    if (!mlir::isa<mlir::ebpf::ProgramOp, mlir::ebpf::SubprogramOp,
                   mlir::ebpf::TimerCallbackOp, mlir::ebpf::UserRingbufCallbackOp>(op)) { // user_ringbuf callback.
      op.emitOpError() << "is not a supported top-level ebpf-compile input; "
                         "expected ebpf.program, ebpf.func, ebpf.timer.callback or "
                         "ebpf.user_ringbuf.callback";
      return mlir::failure();
    }
    if (mlir::failed(verifyHighLevelBody(&op)))
      return mlir::failure();
  }
  return mlir::success();
}

// LLVM BPF report_fatal_error bypasses LLVMContext diagnostics. Large present
// regions can exceed the signed 16-bit branch offset (32767 instructions).
// Save the largest reservation's location/size before lowering, install a
// handler only during emission, delete partial output and exit 1 instead of
// aborting. The fatal handler must not return.
namespace {
struct FatalContext {
  std::string largestLoc;
  uint64_t largestSize = 0;
  std::string outputPath;
};
FatalContext gFatal;

void onLLVMFatal(void *, const char *reason, bool) {
  StringRef why(reason);
  if (why.contains("Branch target out of insn range") && gFatal.largestSize > 0) {
    errs() << gFatal.largestLoc << ": error: 'ebpf.ringbuf.reserve' op the "
           << gFatal.largestSize
           << "-byte event makes a branch in the generated code longer than a "
              "BPF jump can reach (32767 instructions) — LLVM stopped with \""
           << why
           << "\". The work of a reservation is moved to its own function when its "
              "estimated size is over the outline threshold (--present-outline-threshold, "
              "the present-region estimate), but a single branch in the generated code is still too long; make "
              "the work inside one branch smaller or split the event\n";
  } else {
    errs() << "ebpf-compile: error: LLVM stopped the BPF code generation: "
           << why << "\n";
  }
  errs().flush();
  if (!gFatal.outputPath.empty())
    (void)sys::fs::remove(gFatal.outputPath);
  std::_Exit(1);
}
} // namespace

int main(int argc, char **argv) {
  // Standard LLVM signal, stack-trace and shutdown setup.
  InitLLVM init(argc, argv);
  // Embed version/commit from gen-version so callers can match compiler and modules.
  cl::AddExtraVersionPrinter([](raw_ostream &os) {
    os << "bpf-mlir " << BPF_MLIR_DESCRIBE << " (commit " << BPF_MLIR_COMMIT << ")\n";
  });
  cl::ParseCommandLineOptions(argc, argv, "ebpf object compiler\n");

  // Create MLIRContext before any early return, including schema checks.
  // Returning without ever creating one reproduced a cleanup double free;
  // InitLLVM changes the symptom but does not fix it. Creating the context
  // first avoids it.
  mlir::DialectRegistry registry;
  registry.insert<mlir::policy::PolicyDialect>();
  registry.insert<mlir::ebpf::EBPFDialect, mlir::bpfabi::BPFABIDialect,
                  mlir::btf::BTFDialect,
                  mlir::func::FuncDialect,
                  mlir::arith::ArithDialect, mlir::cf::ControlFlowDialect,
                  mlir::scf::SCFDialect, mlir::LLVM::LLVMDialect>();
  mlir::MLIRContext ctx(registry);
  ctx.loadAllAvailableDialects();
  // Keep <loc>: <severity>: <message> formatting and attached notes, including
  // target-unsupported reasons omitted by the default note printer.
  ctx.getDiagEngine().registerHandler([](mlir::Diagnostic &d) {
    auto sev = [](mlir::DiagnosticSeverity k) {
      switch (k) {
      case mlir::DiagnosticSeverity::Error: return "error";
      case mlir::DiagnosticSeverity::Warning: return "warning";
      case mlir::DiagnosticSeverity::Remark: return "remark";
      case mlir::DiagnosticSeverity::Note: return "note";
      }
      return "note";
    };
    errs() << d.getLocation() << ": " << sev(d.getSeverity()) << ": " << d << "\n";
    for (mlir::Diagnostic &n : d.getNotes())
      errs() << n.getLocation() << ": note: " << n << "\n";
    return mlir::success();
  });

  bool writeProvenance = provenanceFile.getNumOccurrences() != 0;
  SmallVector<std::string, 3> outputNames;
  std::string executableHash;
  std::unique_ptr<MemoryBuffer> policyBuf;
  if (writeProvenance) {
    if (!checkFreshProvenanceOutputs(outputNames))
      return 1;
    StringRef commit = BPF_MLIR_COMMIT;
    StringRef description = BPF_MLIR_DESCRIBE;
    if (!checkProvenanceOptions(ArrayRef<const char *>(argv + 1, argc - 1)) ||
        commit.size() != 40 || !llvm::all_of(commit, [](char c) {
          return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        }) || description.ends_with("-dirty") ||
        StringRef(LLVM_VERSION_STRING) != "23.1.1") {
      errs() << "ebpf-compile: unsupported provenance profile or compiler identity\n";
      return 1;
    }
    auto executable = MemoryBuffer::getFile("/proc/self/exe");
    auto source = MemoryBuffer::getFile(inputFile, false, true, /*IsVolatile=*/true);
    if (!executable || !source) {
      errs() << "ebpf-compile: cannot read provenance compiler or policy input\n";
      return 1;
    }
    executableHash = prov::digest((*executable)->getBuffer());
    policyBuf = std::move(*source);
  }
  auto schemaBuf = MemoryBuffer::getFile(schemaFile, false, true, /*IsVolatile=*/writeProvenance);
  if (!schemaBuf) {
    errs() << "ebpf-compile: cannot read " << schemaFile << ": "
           << schemaBuf.getError().message() << "\n";
    return 1;
  }
  auto schema = ebpf::Schema::parseJSON((*schemaBuf)->getBuffer());
  if (!schema) {
    errs() << "ebpf-compile: invalid schema: "
           << toString(schema.takeError()) << "\n";
    return 1;
  }

  // Delay verification until internal stage-2 input has been rejected by name,
  // so input-contract diagnostics precede operation-verifier errors.
  mlir::ParserConfig parseConfig(&ctx, /*verifyAfterParse=*/false);
  auto module = writeProvenance
      ? mlir::parseSourceString<mlir::ModuleOp>(policyBuf->getBuffer(), parseConfig, inputFile)
      : mlir::parseSourceFile<mlir::ModuleOp>(inputFile, parseConfig);
  if (!module)
    return 1;
  if (mlir::failed(rejectStage2Ops(*module)))
    return 1;
  if (mlir::failed(mlir::verify(*module)))
    return 1;
  std::string predicateFixture;
  bool writePredicate = policyPredicateFile.getNumOccurrences() != 0;
  if (writePredicate && !writeProvenance && !checkPredicateBundleOutputs())
    return 1;
  prov::Capture capture;
  if (writeProvenance) {
    capture.pipeline = {"policy-source-verify", "policy-lower-file-open"};
    capture.saveMLIR(0, module->getOperation());
  }
  auto policyExpected = mlir::policy::lowerFileOpenPolicy(
      *module, writePredicate ? &predicateFixture : nullptr);
  if (mlir::failed(policyExpected))
    return 1;
  if (writePredicate && predicateFixture.empty()) {
    errs() << "ebpf-compile: --write-policy-predicate requires a policy rule\n";
    return 1;
  }
  if (mlir::failed(verifyHighLevelInput(*module)))
    return 1;
  // Reject arithmetic shapes that can produce LLVM UB/poison unless value
  // ranges prove safety. See docs/arith_contract.md.
  if (mlir::failed(mlir::ebpf::verifyArithLegality(*module)))
    return 1;
  // Save the largest reservation's source location before lowering for fatal diagnostics.
  module->walk([&](mlir::ebpf::RingbufReserveOp r) {
    auto ty = mlir::cast<mlir::ebpf::MaybeReservationType>(r.getResult().getType());
    uint64_t size = 0;
    if (auto rt = mlir::dyn_cast<mlir::ebpf::RecordType>(ty.getRecordType()))
      size = rt.getSize();
    if (size > gFatal.largestSize) {
      gFatal.largestSize = size;
      std::string s;
      llvm::raw_string_ostream os(s);
      r.getLoc().print(os);
      gFatal.largestLoc = s;
    }
  });

  bool expectEffects = false;
  for (auto program : module->getOps<mlir::ebpf::ProgramOp>())
    expectEffects |= program->hasAttr("effect_ceiling") || program->hasAttr("access_ceiling") ||
                     program->hasAttr("decides_on");
  std::string pipelineSchema = schemaFile;
  std::unique_ptr<ToolOutputFile> schemaSnapshot;
  if (writeProvenance) {
    auto programs = module->getOps<mlir::ebpf::ProgramOp>();
    if (!expectEffects || !llvm::hasSingleElement(programs) ||
        !(*programs.begin())->hasAttr("effect_ceiling") ||
        !(*programs.begin())->hasAttr("access_ceiling")) {
      errs() << "ebpf-compile: provenance requires one checked file-open program\n";
      return 1;
    }
    SmallString<256> path;
    int fd;
    if (auto error = sys::fs::createTemporaryFile("ebpf-schema", "json", fd, path)) {
      errs() << "ebpf-compile: cannot stage schema: " << error.message() << "\n";
      return 1;
    }
    schemaSnapshot = std::make_unique<ToolOutputFile>(path, fd);
    if (auto error = prov::writeClosed(*schemaSnapshot, (*schemaBuf)->getBuffer())) {
      errs() << "ebpf-compile: cannot stage schema: " << error.message() << "\n";
      return 1;
    }
    pipelineSchema = path.str().str();
  }
  mlir::Attribute capturedEffects, capturedTailSlots;
  unsigned captures = 0, decisionCaptures = 0;
  mlir::Attribute capturedDecisions;
  mlir::PassManager pm(&ctx);
  if (writeProvenance)
    pm.addInstrumentation(std::make_unique<prov::PassCapture>(
        capture, static_cast<bool>(*policyExpected)));
  if (expectEffects)
    pm.addInstrumentation(std::make_unique<DecisionCaptureWitness>(capturedDecisions, decisionCaptures));
  if (expectEffects)
    pm.addInstrumentation(std::make_unique<EffectCaptureWitness>(capturedEffects, capturedTailSlots, captures));
  pm.addPass(mlir::ebpf::createEBPFVerifyOwnership());
  // Verify subprogram reachability, non-recursion and call depth.
  pm.addPass(mlir::ebpf::createEBPFVerifyCallGraph());
  // the context-dependent ops of each ebpf.func, per reaching context
  // (kind level; the member and sleepable rules are in ebpf-verify-schema).
  pm.addPass(mlir::ebpf::createEBPFVerifyCallContexts());
  {
    mlir::ebpf::EBPFVerifySchemaOptions o;
    o.schemaPath = pipelineSchema;
    pm.addPass(mlir::ebpf::createEBPFVerifySchema(o));
  }
  // Build schema-derived @records/@kernel BTF types in the high-level stage
  // and check kptr/kfield against them.
  {
    mlir::btf::EBPFBuildBTFTypesOptions o;
    o.schemaPath = pipelineSchema;
    pm.addPass(mlir::btf::createEBPFBuildBTFTypes(o));
  }
  pm.addPass(mlir::ebpf::createEBPFVerifyKPtr());
  // Check record types and field accesses against @records declarations.
  pm.addPass(mlir::ebpf::createEBPFVerifyRecords());
  // Effect and access ceilings and the expected decision dependencies of each
  // program. A module without those attributes is not analysed.
  {
    mlir::ebpf::EBPFVerifyEffectsOptions o;
    o.schemaPath = pipelineSchema;
    pm.addPass(mlir::ebpf::createEBPFVerifyEffects(o));
  }
  {
    mlir::ebpf::EBPFCaptureEffectsOptions o;
    o.schemaPath = pipelineSchema;
    pm.addPass(mlir::ebpf::createEBPFCaptureEffects(o));
  }
  {
    mlir::ebpf::EBPFCaptureDecisionsOptions o;
    o.schemaPath = pipelineSchema;
    pm.addPass(mlir::ebpf::createEBPFCaptureDecisions(o));
  }
  if (*policyExpected)
    pm.addPass(std::make_unique<CheckPolicyDecisions>(*policyExpected));
  // Nonblocking warnings leave IR unchanged.
  if (warnNonrootIndex)
    pm.addPass(mlir::ebpf::createEBPFWarnNonrootIndex());
  if (warnSharedRMW)
    pm.addPass(mlir::ebpf::createEBPFWarnSharedRMW());
  // Staged high-level-to-LLVM lowering, including each stage's exit checks.
  {
    mlir::ebpf::TuneOptions tune;
    tune.sinkWindowLoads = tuneSinkWindowLoads;
    tune.skipFullCoverMemset = tuneSkipFullCoverMemset;
    tune.storeRecordDirect = tuneStoreRecordDirect;
    tune.storeRecordMerge = tuneStoreRecordMerge;
    tune.shareKeySlot = tuneShareKeySlot;
    tune.spillLifetime = tuneSpillLifetime;
    tune.maskCheckedIndex = tuneMaskCheckedIndex;
    tune.maskSkipConstantIndex = tuneMaskSkipConstantIndex;
    tune.windowLoadNested = tuneWindowLoadNested;
    tune.threadI1Join = tuneThreadI1Join;
    tune.warnIndexMaskFit = warnIndexMaskFit;
    tune.backedgeSpill = tuneBackedgeSpill;
    tune.backedgeRotate = tuneBackedgeRotate;
    tune.alignedPacketLoad = tuneAlignedPacketLoad;
    tune.reuseDominatedLookup = tuneReuseDominatedLookup;
    mlir::ebpf::buildEBPFToLLVMPipeline(pm, tune, targetProfile, pipelineSchema);
  }
  pm.addPass(mlir::createArithToLLVMConversionPass());
  pm.addPass(mlir::createReconcileUnrealizedCastsPass());
  // Lower schema-derived BTF IR into MLIR debug attributes; ObjectEmitter
  // does not construct these types.
  {
    mlir::btf::EBPFBuildBTFOptions o;
    o.schemaPath = pipelineSchema;
    o.license = licenseOpt;
    pm.addPass(mlir::btf::createEBPFBuildBTF(o));
  }
  // Check BTF kind, linkage and context rules before emission; violations
  // must stop loudly.
  pm.addPass(mlir::btf::createBTFVerify());
  if (lineInfoOpt != "auto" && lineInfoOpt != "off") {
    errs() << "ebpf-compile: --line-info must be auto or off, got " << lineInfoOpt << "\n";
    return 1;
  }
  {
    mlir::btf::ConvertBTFToLLVMDIOptions o;
    o.lineInfo = lineInfoOpt == "auto";
    pm.addPass(mlir::btf::createConvertBTFToLLVMDI(o));
  }
  if (mlir::failed(pm.run(*module)))
    return 1;
  // A lowering that drops or widens the captured record cannot turn the
  // absence of evidence into a successful unannotated compile.
  if (expectEffects &&
      (captures != 1 || !capturedEffects || !capturedTailSlots ||
       module->getOperation()->getAttr(bpfmlir::effects::kTailSlots) != capturedTailSlots ||
       module->getOperation()->getAttr(bpfmlir::effects::kCertificates) != capturedEffects ||
       !module->getOperation()->getAttrOfType<mlir::UnitAttr>(bpfmlir::effects::kVerified))) {
    errs() << "ebpf-compile: internal lowering defect: source effect certificates were changed, lost or not verified\n";
    return 1;
  }

  if (expectEffects &&
      !bpfmlir::decisions::witnessMatches(capturedDecisions, decisionCaptures,
          module->getOperation()->getAttr(bpfmlir::decisions::kCertificates),
          module->getOperation()->getAttr(bpfmlir::decisions::kVerified))) {
    errs() << "ebpf-compile: internal lowering defect: source decision certificates were changed, lost or not verified\n";
    return 1;
  }
  // Correspondence has already been independently checked. These attributes
  // are compiler-only and must not affect backend names, debug info or ELF.
  module->walk([](mlir::Operation *op) {
    namespace d = bpfmlir::decisions;
    for (llvm::StringRef name : {d::kOrigin, d::kFragment, d::kBranch, d::kCallable, d::kCall})
      op->removeAttr(name);
  });

  if (writeProvenance) {
    std::string llvmText;
    raw_string_ostream llvmOut(llvmText);
    SmallVector<char, 0> object;
    raw_svector_ostream objectOut(object);
    bool ranCore = false;
    ebpf::Diagnostics diags;
    diags.sink = [](StringRef m) { errs() << "ebpf-compile: " << m << "\n"; };
    std::string schemaHash = prov::digest((*schemaBuf)->getBuffer());
    {
      ScopedFatalErrorHandler fatal(onLLVMFatal, nullptr);
      if (mlir::failed(ebpf::emitObject(*module, *schema, schemaHash,
              objectOut, diags, licenseOpt, nullptr, nullptr,
              presentOutlineThreshold, false, &llvmOut, &ranCore)))
        return 1;
    }
    capture.pipeline.append({"translate-llvm", "prepare-object", "outline-present"});
    if (ranCore)
      capture.pipeline.push_back("bpf-core-pipeline-start");
    capture.pipeline.append({"bpf-codegen", "finish-elf"});
    capture.save(4, prov::printedDigest(llvmText));
    StringRef objectBytes(object.data(), object.size());
    capture.save(5, prov::digest(objectBytes));
    if (!capture.complete() || llvmText.empty() || object.empty()) {
      errs() << "ebpf-compile: missing or duplicate provenance boundary\n";
      return 1;
    }
    std::string record = renderProvenance(capture, executableHash,
        policyBuf->getBuffer(), schemaHash, predicateFixture, static_cast<bool>(*policyExpected));
    if (auto error = prov::publish({{outputNames[0], objectBytes},
                                    {outputNames[1], predicateFixture},
                                    {outputNames[2], record}})) {
      errs() << "ebpf-compile: cannot publish provenance bundle: " << error.message() << "\n";
      return 1;
    }
    return 0;
  }

  std::error_code ec;
  ToolOutputFile out(outputFile, ec, sys::fs::OF_None);
  if (ec) {
    errs() << "ebpf-compile: cannot open " << outputFile << ": "
           << ec.message() << "\n";
    return 1;
  }

  ebpf::Diagnostics diags;
  diags.sink = [](StringRef m) { errs() << "ebpf-compile: " << m << "\n"; };
  // Hash exact schema file bytes, independently checked by bindgen against ELF.
  std::string schemaSHA256 = toHex(
      SHA256::hash(arrayRefFromStringRef((*schemaBuf)->getBuffer())),
      /*LowerCase=*/true);
  std::unique_ptr<ToolOutputFile> irOut;
  if (!dumpLLVMIR.empty()) {
    irOut = std::make_unique<ToolOutputFile>(dumpLLVMIR, ec, sys::fs::OF_Text);
    if (ec) {
      errs() << "ebpf-compile: cannot open " << dumpLLVMIR << ": " << ec.message() << "\n";
      return 1;
    }
  }
  std::unique_ptr<ToolOutputFile> costOut;
  if (!reportPresentCost.empty()) {
    costOut = std::make_unique<ToolOutputFile>(reportPresentCost, ec, sys::fs::OF_Text);
    if (ec) {
      errs() << "ebpf-compile: cannot open " << reportPresentCost << ": " << ec.message() << "\n";
      return 1;
    }
    costOut->keep(); // Retain diagnostics even when codegen exits through the fatal handler.
  }
  gFatal.outputPath = outputFile;
  {
    llvm::ScopedFatalErrorHandler fatal(onLLVMFatal, nullptr);
    if (mlir::failed(ebpf::emitObject(*module, *schema, schemaSHA256, out.os(),
                                       diags, licenseOpt,
                                       irOut ? &irOut->os() : nullptr,
                                       costOut ? &costOut->os() : nullptr,
                                       presentOutlineThreshold, testSkipCoreRelocationPass)))
      return 1;
  }
  if (writePredicate) {
    out.os().flush();
    if (out.os().has_error()) {
      errs() << "ebpf-compile: cannot write ELF: "
             << out.os().error().message() << "\n";
      out.os().clear_error();
      return 1;
    }
    int fd;
    ec = sys::fs::openFileForWrite(policyPredicateFile, fd,
                                   sys::fs::CD_CreateNew);
    if (ec) {
      errs() << "ebpf-compile: cannot create predicate fixture "
             << policyPredicateFile << ": " << ec.message() << "\n";
      return 1;
    }
    ToolOutputFile predicateOut(policyPredicateFile, fd);
    predicateOut.os() << predicateFixture;
    predicateOut.os().close();
    if (predicateOut.os().has_error()) {
      errs() << "ebpf-compile: cannot write predicate fixture "
             << policyPredicateFile << ": "
             << predicateOut.os().error().message() << "\n";
      predicateOut.os().clear_error();
      return 1;
    }
    predicateOut.keep();
  }
  if (irOut)
    irOut->keep();
  out.keep();
  return 0;
}
