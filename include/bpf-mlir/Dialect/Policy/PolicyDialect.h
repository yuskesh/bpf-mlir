#ifndef BPF_MLIR_DIALECT_POLICY_POLICYDIALECT_H
#define BPF_MLIR_DIALECT_POLICY_POLICYDIALECT_H

#include "mlir/Bytecode/BytecodeOpInterface.h"
#include "mlir/IR/BuiltinOps.h"
#include "mlir/IR/Dialect.h"
#include "mlir/IR/OpDefinition.h"
#include "mlir/IR/SymbolTable.h"
#include <string>

#include "bpf-mlir/Dialect/Policy/PolicyDialect.h.inc"

#define GET_TYPEDEF_CLASSES
#include "bpf-mlir/Dialect/Policy/PolicyTypes.h.inc"

#define GET_OP_CLASSES
#include "bpf-mlir/Dialect/Policy/PolicyOps.h.inc"

namespace mlir::policy {
void registerPolicyPasses();

// A null result means the input is an ordinary eBPF module. Otherwise the
// result is the independently derived policy expectation kept by the compiler.
// When requested, serialize the checked operands before removing the rule.
FailureOr<DictionaryAttr> lowerFileOpenPolicy(ModuleOp module,
                                              std::string *predicateFixture = nullptr);
LogicalResult checkFileOpenDecisions(ModuleOp module, DictionaryAttr expected);
} // namespace mlir::policy

#endif
