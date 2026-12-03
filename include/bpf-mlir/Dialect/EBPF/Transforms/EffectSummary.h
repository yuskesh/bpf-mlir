//===- EffectSummary.h - per-program effect summary -------------*- C++ -*-===//
//
// The atomic effects, semantic-access labels and class tags of an eBPF program,
// computed from the ebpf ops of its body and closed over the functions it
// calls, the callbacks it registers (loop, map iteration, find_vma, timer and
// user ring buffer callbacks) and the programs of its tail-call slots.
//
// The facts come from the effect table (abi/effects.tsv, rendered into
// EffectTable.inc): helper and kfunc effects, field access labels, verdict
// effects and the class tags of each effect. The op -> helper / kfunc / effect
// mapping is a table in EffectSummary.cpp keyed by operation name, so that the
// set of classified operations can be compared with the registered ones.
//
// Nothing is treated as pure by default: an operation without a row, a helper
// or kfunc without a table row and a verdict value without a row are errors.
// A field without a row gets the access label unclassified:<struct>.<field>.
//
// The summary is a compiler fact about the source program. It is not checked
// by this source analysis. The optional stage-3 checker independently compares
// its observable subset against captured facts; no ELF or kernel proof follows.
//===----------------------------------------------------------------------===//
#ifndef BPF_MLIR_DIALECT_EBPF_TRANSFORMS_EFFECTSUMMARY_H
#define BPF_MLIR_DIALECT_EBPF_TRANSFORMS_EFFECTSUMMARY_H

#include "mlir/IR/BuiltinOps.h"
#include "mlir/IR/MLIRContext.h"
#include "mlir/Support/LLVM.h"
#include "llvm/ADT/StringRef.h"

#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace ebpf {
class Schema;
} // namespace ebpf

namespace mlir::ebpf {

struct EffectSummary {
  std::set<std::string> effects;
  std::set<std::string> access;
  std::set<std::string> helpers;
  std::set<std::string> kfuncs;
  void merge(const EffectSummary &o) {
    effects.insert(o.effects.begin(), o.effects.end());
    access.insert(o.access.begin(), o.access.end());
    helpers.insert(o.helpers.begin(), o.helpers.end());
    kfuncs.insert(o.kfuncs.begin(), o.kfuncs.end());
  }
};

struct ProgramEffects {
  Operation *program = nullptr;
  std::string name;
  std::string kind;
  std::string attach;
  EffectSummary summary;
  std::set<std::string> classes;
  // The operation that brings each effect and each access label in: the first
  // one in the program's own body (in walk order), else the first one in the
  // other callables of the closure, in module order.
  std::map<std::string, Operation *> effectOrigin;
  std::map<std::string, Operation *> accessOrigin;
  // The tail-call slot programs came from the module (no schema was given):
  // every program of the same kind, an over-approximation.
  bool slotsFromModule = false;
  // Program entries reached through tail-call edges in the closure. Unlike
  // an ordinary callee, a slot retains its own attach-specific return meaning.
  std::set<std::string> tailSlotPrograms;
};

// An enforcing decision of a program: an operation of the program's own body
// whose own effects include an effect with the class tag "enforce".
struct Decision {
  Operation *op = nullptr;
  std::set<std::string> effects; // the enforcing effects of the operation
  // The dependency strings, each with the first operation found that gives it:
  // <label>:<struct>.<field>, unclassified:<struct>.<field>, <label>, or
  // <effect>:<operation name without "ebpf.">.
  std::map<std::string, Operation *> deps;
  // The decision is inside a tail_call / redirect fallback, which runs on a
  // run-time outcome that is not a read.
  bool afterRuntimeOutcome = false;
  // No dependency and not after a run-time outcome (printed no-deps when the
  // outcome is not also established).
  bool noDeps() const { return deps.empty() && !afterRuntimeOutcome; }
  // The enforcing effects the analysis establishes on every run (printed
  // always-<effect>): a decision directly in the program body with no
  // dependency that is a literal ebpf.verdict, an ebpf.return of a literal,
  // or an ebpf.verdict.if whose condition is a literal selecting an enforcing
  // action. Empty otherwise, even with no dependency.
  std::set<std::string> always;
};

// The enforcing decisions of one ebpf.program, in walk order, with their
// backward slices. The slice follows operands; result i of a region
// operation (its operands, which choose the arm, and operand i of each arm's
// terminator); region arguments (the parent's operands and handed-back values,
// per iteration value for a loop); and result i of ebpf.call (the callee's
// returned value i, and only the actual arguments of the parameters that
// value reaches). It does not follow memory: a value
// stored to a map, a global or the stack and loaded back ends at the load.
FailureOr<std::vector<Decision>> programDecisions(Operation *program, llvm::StringRef passName = "ebpf-verify-effects");

// Read the schema at path into out (nothing for an empty path). An unreadable
// or invalid schema is an error on the module, naming the pass.
LogicalResult loadEffectSchema(ModuleOp module, llvm::StringRef path, llvm::StringRef passName,
                               std::optional<::ebpf::Schema> &out);

// The class tags of one effect (empty for an unknown effect).
std::set<std::string> effectTags(llvm::StringRef effect);

// Summarize every ebpf.program of the module, in module order. With a schema,
// tail-call slots are the declared prog_array slots; without one, every program
// of the same kind in the module. Unclassified operations, helpers, kfuncs and
// verdict values are reported on the operation and give failure.
FailureOr<std::vector<ProgramEffects>> summarizeProgramEffects(ModuleOp module, const ::ebpf::Schema *schema,
                                                         llvm::StringRef passName = "ebpf-print-effects");

// The class tags of a set of effects (the union of each effect's tags).
std::set<std::string> effectClasses(const std::set<std::string> &effects);

int effectTableVersion();
llvm::StringRef effectTableSHA256();

// Whether the op table has a row for this operation name (for example
// "ebpf.packet.load"). Operations of the arith and scf dialects and the cf
// branches are classified as having no effect of their own.
bool hasEffectClassification(llvm::StringRef opName);

// Check the op table against the effect table: every effect, helper and kfunc
// an op row names must exist in the effect table. Returns the first problem.
std::optional<std::string> checkEffectOpTable();

// Registered ebpf operations without an op-table row (sorted).
std::vector<std::string> unclassifiedRegisteredOps(MLIRContext &ctx);

} // namespace mlir::ebpf

#endif // BPF_MLIR_DIALECT_EBPF_TRANSFORMS_EFFECTSUMMARY_H
