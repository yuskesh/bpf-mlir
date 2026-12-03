// Deterministic effect evidence container, independent of the table version.
#ifndef BPF_MLIR_TARGET_EBPF_EFFECTFORMAT_H
#define BPF_MLIR_TARGET_EBPF_EFFECTFORMAT_H
#include "mlir/IR/BuiltinAttributes.h"
#include "llvm/Support/Error.h"
#include <string>
namespace ebpf {
inline constexpr llvm::StringLiteral kEffectsSection = ".ebpf_effects";
llvm::Expected<std::string> serializeEffects(mlir::ArrayAttr certificates);
} // namespace ebpf
#endif
