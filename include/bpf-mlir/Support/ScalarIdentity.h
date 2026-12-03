// The lowering's instruction-free, tied scalar register barrier.
#ifndef BPF_MLIR_SUPPORT_SCALARIDENTITY_H
#define BPF_MLIR_SUPPORT_SCALARIDENTITY_H
#include "mlir/Dialect/LLVMIR/LLVMDialect.h"
namespace bpfmlir {
inline bool scalarIdentity(mlir::LLVM::InlineAsmOp op) {
  return op && op.getNumOperands() == 1 && op.getNumResults() == 1 &&
         mlir::isa<mlir::IntegerType>(op.getOperand(0).getType()) &&
         op.getOperand(0).getType() == op.getResult(0).getType() &&
         op.getAsmString().empty() && op.getConstraints() == "=r,0" &&
         op.getHasSideEffects() && !op.getIsAlignStack() &&
         op.getTailCallKind() == mlir::LLVM::tailcallkind::TailCallKind::None &&
         !op.getAsmDialect() && !op.getOperandAttrs();
}
} // namespace bpfmlir
#endif
