// Public ebpf dialect declarations.
#ifndef BPF_MLIR_DIALECT_EBPF_IR_EBPFDIALECT_H
#define BPF_MLIR_DIALECT_EBPF_IR_EBPFDIALECT_H

#include "mlir/Bytecode/BytecodeOpInterface.h"
#include "mlir/IR/BuiltinTypes.h"
#include "mlir/IR/Dialect.h"
#include "mlir/IR/OpDefinition.h"
#include "mlir/IR/SymbolTable.h"
#include "mlir/Interfaces/SideEffectInterfaces.h"

#include "bpf-mlir/Dialect/EBPF/IR/EBPFOpsDialect.h.inc"

namespace mlir {
namespace ebpf {
// Declare resources only for packet reads/writes and reservation stores.
// ref/field/elem accesses (normal and once) and helper operations keep unknown
// effects; do not accidentally make them appear pure.
struct PacketResource : public SideEffects::Resource::Base<PacketResource> {
  MLIR_DEFINE_EXPLICIT_INTERNAL_INLINE_TYPE_ID(PacketResource)
  llvm::StringRef getName() const final { return "ebpf.packet"; }
};
struct ReservationResource : public SideEffects::Resource::Base<ReservationResource> {
  MLIR_DEFINE_EXPLICIT_INTERNAL_INLINE_TYPE_ID(ReservationResource)
  llvm::StringRef getName() const final { return "ebpf.reservation"; }
};
// arena window reads/writes (arena.load / arena.store) — kept apart from
// the packet resource so packet optimizations (C1 / W1) never treat an arena
// access as a packet access or the other way round.
struct ArenaResource : public SideEffects::Resource::Base<ArenaResource> {
  MLIR_DEFINE_EXPLICIT_INTERNAL_INLINE_TYPE_ID(ArenaResource)
  llvm::StringRef getName() const final { return "ebpf.arena"; }
};
// The TCP header options of the segment a sock_ops callback sees or builds:
// load_hdr_opt reads them; store_hdr_opt and reserve_hdr_opt write them, so no
// pass moves or merges a load across a store or a reservation.
struct SockOpsHdrResource : public SideEffects::Resource::Base<SockOpsHdrResource> {
  MLIR_DEFINE_EXPLICIT_INTERNAL_INLINE_TYPE_ID(SockOpsHdrResource)
  llvm::StringRef getName() const final { return "ebpf.sock_ops_hdr"; }
};
// The fresh buffer load_hdr_opt fills. Only load_hdr_opt writes it and no op
// reads it; the write keeps an unused load_hdr_opt (a read-only op would be
// trivially dead).
struct SockOpsOptBufResource : public SideEffects::Resource::Base<SockOpsOptBufResource> {
  MLIR_DEFINE_EXPLICIT_INTERNAL_INLINE_TYPE_ID(SockOpsOptBufResource)
  llvm::StringRef getName() const final { return "ebpf.sock_ops_opt_buf"; }
};
} // namespace ebpf
} // namespace mlir

#define GET_TYPEDEF_CLASSES
#include "bpf-mlir/Dialect/EBPF/IR/EBPFOpsTypes.h.inc"

#include "bpf-mlir/Dialect/EBPF/IR/EBPFOpsInterfaces.h.inc"

#define GET_OP_CLASSES
#include "bpf-mlir/Dialect/EBPF/IR/EBPFOps.h.inc"

namespace mlir {
namespace ebpf {

// Enumerate known values in verifier diagnostics so users see valid choices.
bool isKnownProgramKind(llvm::StringRef kind);
bool isKnownMapKind(llvm::StringRef kind);
// Verdicts come from this program's ProgramAttaches.def row; omitted attach is empty.
bool isVerdictAllowedFor(llvm::StringRef programKind, llvm::StringRef attach, llvm::StringRef action);
bool supportsPacketAccess(llvm::StringRef programKind);
std::string knownProgramKinds();
std::string knownMapKinds();
std::string knownVerdicts(llvm::StringRef programKind, llvm::StringRef attach);
// Shared kind-to-UAPI program type mapping for ABI lowering and target legality.
// fentry/fexit/tp_btf use tracing; user probes use kprobe.
llvm::StringRef programTypeOf(llvm::StringRef kind);

// Return a stage-2 callback symbol for bpf_loop/for_each_map_elem, else null.
// Call-graph checks, callback-kind selection and expansion share these edges.
inline FlatSymbolRefAttr callbackOf(Operation *op) {
  if (auto bl = llvm::dyn_cast<BpfLoopOp>(op))
    return bl.getCallbackAttr();
  if (auto fe = llvm::dyn_cast<ForEachMapElemOp>(op))
    return fe.getCallbackAttr();
  if (auto fv = llvm::dyn_cast<FindVmaCallOp>(op)) // 
    return fv.getCallbackAttr();
  return {};
}

// whether op lowers to a helper / kfunc that may sleep (SleepableOps.def
// rows). ebpf.rcu.region rejects these inside it; stage ③ refuses to emit a
// sleeping callee for an op outside the table.
bool opMightSleep(Operation *op);

// The producer of a !ebpf.str_buf value that a consumer (ebpf.str_buf.eq /
// strtol / strtoul) must refuse: the first defining op reached from v, through
// the yields of ebpf.if / ebpf.ref.check / ebpf.kptr.check / ebpf.kref.check,
// that is not one of the sysctl readers (the producers that define all N
// bytes). A block argument of a block with predecessors (after stage 2) is
// followed through each predecessor's BranchOpInterface operand; an entry-block
// argument, or one whose predecessor is not a branch, returns the op that owns
// the block (or that terminator). nullptr when every reaching producer is a
// sysctl reader. allArms = false follows only the first region of each merge
// and the first predecessor; it is a test-only mode that shows the unit test
// catches a one-arm walker.
Operation *strBufRefusedProducer(Value v, bool allArms = true);

// The provenance of a borrowed socket value or of a kernel pointer cast from
// one, along the SSA def-use chain at stage ①:
//   Context: derived from ebpf.skb.sk (lives for the whole invocation);
//   Owned: derived from an owned !ebpf.sock_ref; owner is that reference (the
//     present block argument of ebpf.sock.ref_check).
// The transfer edges are the three casts and the six networking sk.to_*
// (operand to result), ebpf.sk.check and ebpf.kptr.check (operand to the present
// block argument). Any other value has kind None. The walk follows the chain
// to its end with no depth limit; a chain that revisits a value (only in
// malformed IR) gives Unknown, which every caller refuses (fail closed).
// ebpf-verify-ownership applies the release rule of the owned values.
struct SocketProvenance {
  enum Kind { None, Context, Owned, Unknown } kind = None;
  Value owner;
};
SocketProvenance socketProvenance(Value v);

} // namespace ebpf
} // namespace mlir

#endif // BPF_MLIR_DIALECT_EBPF_IR_EBPFDIALECT_H
