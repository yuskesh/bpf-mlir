//===- VerifyABI.cpp - kernel ABI stage exit checks -------------------------===//
//
// Match explicit ABI numbers against KernelABI.h, independently of lowering
// that emits from the same table. This catches lowering defects and malformed
// handwritten ABI IR, including wrong context widths. Match return shapes
// (void/integer/pointer); unresolved table nullability remains Unknown.
// Nullable helper results may be used only under the non-null checked edge,
// independently verifying the structure established by earlier stages.
//===----------------------------------------------------------------------===//
#include "bpf-mlir/Dialect/BPFABI/Transforms/Passes.h"

#include "bpf-mlir/Dialect/BPFABI/IR/BPFABIDialect.h"
#include "bpf-mlir/Dialect/BPFABI/KernelABI.h"
#include "bpf-mlir/Support/CheckResult.h"
#include "bpf-mlir/Support/EffectFacts.h"
#include "bpf-mlir/Support/ProgramKinds.h"

#include "mlir/Dialect/LLVMIR/LLVMDialect.h"
#include "mlir/IR/Dominance.h"
#include "mlir/IR/Matchers.h"
#include "llvm/ADT/SmallBitVector.h"
#include "llvm/ADT/SmallPtrSet.h"

namespace mlir {
namespace bpfabi {
#define GEN_PASS_DEF_BPFABIVERIFY
#include "bpf-mlir/Dialect/BPFABI/Transforms/Passes.h.inc"
} // namespace bpfabi
} // namespace mlir

using namespace mlir;
using namespace mlir::bpfabi;
using bpfmlir::CheckTally;
using bpfmlir::CheckVerdict;

namespace {

CheckVerdict checkHelper(HelperCallOp op) {
  const HelperABI *h = lookupHelper(op.getCallee());
  if (!h) {
    op.emitOpError() << "helper \"" << op.getCallee()
                     << "\" is not in the UAPI table";
    return CheckVerdict::Rejected;
  }
  if (static_cast<int64_t>(op.getId()) != h->id) {
    op.emitOpError() << "helper \"" << h->name << "\" has id " << h->id
                     << " in the UAPI table, but the IR calls id "
                     << op.getId();
    return CheckVerdict::Rejected;
  }
  auto [minArgs, maxArgs] = helperArgumentRange(*h);
  if (op.getArgs().size() < minArgs || op.getArgs().size() > maxArgs) {
    auto diag = op.emitOpError();
    diag << "helper \"" << h->name << "\" takes " << minArgs;
    if (minArgs != maxArgs)
      diag << ".." << maxArgs;
    diag << " argument(s), got " << op.getArgs().size();
    return CheckVerdict::Rejected;
  }
  // Return shape.
  bool shapeOk = false;
  switch (h->retKind) {
  case RetKind::Void:
    shapeOk = op.getNumResults() == 0;
    break;
  case RetKind::Int:
    shapeOk = op.getNumResults() == 1 && op.getResult(0).getType().isInteger();
    break;
  case RetKind::Ptr:
    shapeOk = op.getNumResults() == 1 &&
              isa<LLVM::LLVMPointerType>(op.getResult(0).getType());
    break;
  }
  if (!shapeOk) {
    const char *want = h->retKind == RetKind::Void  ? "no result (void)"
                       : h->retKind == RetKind::Int ? "one integer result"
                                                    : "one pointer result";
    op.emitOpError() << "helper \"" << h->name << "\" returns " << want
                     << " according to the UAPI table";
    return CheckVerdict::Rejected;
  }
  bool wantNullable = h->retKind == RetKind::Ptr && h->markNullable();
  if (op.getRetNullable() != wantNullable) {
    op.emitOpError() << "helper \"" << h->name << "\" "
                     << (wantNullable ? "can return NULL" : "never returns NULL")
                     << " according to the UAPI table, but the IR marks it "
                     << (op.getRetNullable() ? "nullable" : "non-null");
    return CheckVerdict::Rejected;
  }
  // Unknown table nullability remains Unknown even though IR conservatively
  // models the result as nullable; do not report Verified.
  if (h->retKind == RetKind::Ptr && h->nullability == Nullability::Unknown)
    return CheckVerdict::Unknown;
  return CheckVerdict::Verified;
}

// Match kfunc argument count, return shape and ret_null flag against ABI rows.
// Availability and signatures remain kernel-dependent, so table agreement is
// Unknown here rather than Verified; loading must establish acceptance.
CheckVerdict checkKfunc(KfuncCallOp op) {
  const KfuncABI *k = lookupKfunc(op.getCallee());
  if (!k) {
    op.emitOpError() << "kfunc \"" << op.getCallee() << "\" is not in the UAPI table";
    return CheckVerdict::Rejected;
  }
  if (op.getArgs().size() != k->paramList().size()) {
    op.emitOpError() << "kfunc \"" << k->name << "\" takes " << k->paramList().size() << " argument(s), got " << op.getArgs().size();
    return CheckVerdict::Rejected;
  }
  llvm::StringRef ret = k->ret;
  bool shapeOk = ret == "void" ? op.getNumResults() == 0
                 : ret.starts_with("*") ? op.getNumResults() == 1 && isa<LLVM::LLVMPointerType>(op.getResult(0).getType())
                                        : op.getNumResults() == 1 && op.getResult(0).getType().isInteger();
  if (!shapeOk) {
    op.emitOpError() << "kfunc \"" << k->name << "\" returns " << ret << " according to the UAPI table";
    return CheckVerdict::Rejected;
  }
  bool wantNullable = ret.starts_with("*") && k->hasFlag("ret_null");
  if (op.getRetNullable() != wantNullable) {
    op.emitOpError() << "kfunc \"" << k->name << "\" " << (wantNullable ? "can return NULL" : "never returns NULL")
                     << " according to the UAPI table, but the IR marks it " << (op.getRetNullable() ? "nullable" : "non-null");
    return CheckVerdict::Rejected;
  }
  return CheckVerdict::Unknown;
}

// Recognize icmp ne r,null in either operand order; eq also sets *isEq.
bool isNullTestOf(Value cond, Value r, bool *isEq) {
  auto cmp = cond.getDefiningOp<LLVM::ICmpOp>();
  if (!cmp)
    return false;
  auto isZero = [](Value v) { return v.getDefiningOp<LLVM::ZeroOp>() != nullptr; };
  bool match = (cmp.getLhs() == r && isZero(cmp.getRhs())) ||
               (cmp.getRhs() == r && isZero(cmp.getLhs()));
  if (!match)
    return false;
  if (cmp.getPredicate() == LLVM::ICmpPredicate::ne) {
    *isEq = false;
    return true;
  }
  if (cmp.getPredicate() == LLVM::ICmpPredicate::eq) {
    *isEq = true;
    return true;
  }
  return false;
}

// Require nullable helper result r to be used only below its non-null edge:
// cond_br(icmp ne r,null)'s true successor, or eq's false successor, with that
// edge as the successor's sole predecessor. The check's own icmp is allowed.
template <typename CallT> CheckVerdict checkNullGuard(CallT op, DominanceInfo &dom, const char *what = "helper") {
  Value r = op.getResult(0);
  SmallVector<Block *> guarded;
  for (Operation *user : r.getUsers()) {
    bool isEq = false;
    if (user->getNumResults() != 1 || !isNullTestOf(user->getResult(0), r, &isEq))
      continue;
    for (Operation *br : user->getResult(0).getUsers()) {
      auto cbr = dyn_cast<LLVM::CondBrOp>(br);
      if (!cbr || cbr.getCondition() != user->getResult(0))
        continue;
      Block *safe = isEq ? cbr.getFalseDest() : cbr.getTrueDest();
      Block *other = isEq ? cbr.getTrueDest() : cbr.getFalseDest();
      if (safe != other && safe->getSinglePredecessor() == cbr->getBlock())
        guarded.push_back(safe);
    }
  }
  for (Operation *user : r.getUsers()) {
    bool isEq = false;
    if (user->getNumResults() == 1 && isNullTestOf(user->getResult(0), r, &isEq))
      continue;
    // Passing to an explicitly nullable argument is not a dereference; the
      // callee owns checking it (bpfabi.nullable_args from maybe_ref arguments).
    if (auto call = dyn_cast<LLVM::CallOp>(user); call && call.getCallee()) {
      auto callee = SymbolTable::lookupNearestSymbolFrom<LLVM::LLVMFuncOp>(
          call, call.getCalleeAttr());
      auto nullable = callee ? callee->getAttrOfType<DenseBoolArrayAttr>(
                                   "bpfabi.nullable_args")
                             : DenseBoolArrayAttr();
      if (nullable) {
        bool allNullable = true;
        for (auto [i, v] : llvm::enumerate(call.getArgOperands()))
          if (v == r && (i >= (size_t)nullable.size() || !nullable[i]))
            allNullable = false;
        if (allNullable)
          continue;
      }
    }
    bool ok = llvm::any_of(guarded, [&](Block *g) {
      return dom.dominates(g, user->getBlock());
    });
    if (!ok) {
      auto d = user->emitOpError()
               << "uses the result of " << what << " \"" << op.getCallee()
               << "\", which can return NULL, on a path that has not "
                  "checked it for NULL";
      d.attachNote(op.getLoc())
          << "the kernel rejects this (e.g. `R1 type=ringbuf_mem_or_null "
             "expected=ringbuf_mem`)";
      return CheckVerdict::Rejected;
    }
  }
  return CheckVerdict::Verified;
}

CheckVerdict checkCtxMeta(CtxMetaOp op) {
  auto ctx = lookupMetaCtx(op.getKind());
  if (!ctx) {
    op.emitOpError() << "program kind \"" << op.getKind() << "\" has no data_meta in the UAPI table";
    return CheckVerdict::Rejected;
  }
  if (static_cast<int64_t>(op.getFieldBytes()) != ctx->fieldBytes ||
      static_cast<int64_t>(op.getMetaOffset()) != ctx->metaOffset ||
      static_cast<int64_t>(op.getDataOffset()) != ctx->dataOffset) {
    auto d = op.emitOpError() << "the " << op.getKind() << " context reads data_meta at offset " << op.getMetaOffset()
                              << " / data at offset " << op.getDataOffset() << " with " << op.getFieldBytes()
                              << "-byte loads, but the UAPI table says offsets " << ctx->metaOffset << " / " << ctx->dataOffset
                              << " with " << ctx->fieldBytes << "-byte fields";
    d.attachNote() << "the kernel rejects a context access whose width does not match the field";
    return CheckVerdict::Rejected;
  }
  return CheckVerdict::Verified;
}

CheckVerdict checkCtxPacket(CtxPacketOp op) {
  auto ctx = lookupPacketCtx(op.getKind());
  if (!ctx) {
    op.emitOpError() << "program kind \"" << op.getKind()
                     << "\" has no packet in the UAPI table";
    return CheckVerdict::Rejected;
  }
  if (static_cast<int64_t>(op.getFieldBytes()) != ctx->fieldBytes ||
      static_cast<int64_t>(op.getDataOffset()) != ctx->dataOffset ||
      static_cast<int64_t>(op.getDataEndOffset()) != ctx->dataEndOffset) {
    auto d = op.emitOpError()
             << "the " << op.getKind() << " context reads data at offset "
             << op.getDataOffset() << " / data_end at offset "
             << op.getDataEndOffset() << " with " << op.getFieldBytes()
             << "-byte loads, but the UAPI table says offsets "
             << ctx->dataOffset << " / " << ctx->dataEndOffset << " with "
             << ctx->fieldBytes << "-byte fields";
    d.attachNote() << "the kernel rejects a context access whose width does "
                      "not match the field (e.g. `invalid bpf_context access "
                      "off=4 size=8`)";
    return CheckVerdict::Rejected;
  }
  return CheckVerdict::Verified;
}

// Context integer offsets follow ABI ctxfield rows; widths/modes follow
// capability rows. Fixed UAPI offsets are Verified across targets.
template <typename OpT>
CheckVerdict checkCtxField(OpT op, StringRef mode, Type valueType, std::optional<int64_t> index = std::nullopt) {
  const StructFieldABI *f = lookupStructField(op.getStrct(), op.getField());
  const CtxAccessABI *a = lookupCtxAccess(op.getProgType(), op.getAttachType(), op.getStrct(), op.getField(), mode);
  int64_t bytes = static_cast<int64_t>(op.getFieldBytes());
  // BTF struct-pointer context fields are eight-byte pointer reads. Flexible
  // arrays (count zero) require index in 0..kMaxFlexCtxIndex-1 and offset
  // field_offset+index*element_width. Other fields are single, unindexed values.
  bool btfPtr = mode == "r" && isa<LLVM::LLVMPointerType>(valueType) &&
                lookupCtxBTFPtr(op.getProgType(), op.getAttachType(), op.getStrct(), op.getField());
  // Fixed-length arrays (count > 1) are readable element by element only
  // with a capability row (checked through `a` below) and an index below count.
  bool idxOK = f && (f->count == 0   ? index && *index >= 0 && *index < kMaxFlexCtxIndex
                     : f->count == 1 ? !index
                                     : mode == "r" && index && *index >= 0 && *index < f->count);
  int64_t want = f ? f->offset + (index ? *index * f->bytes : 0) : -1;
  bool shapeOk = idxOK && (btfPtr ? (f->kind == "ptr" && bytes == 8)
                                  : (f->kind == "int" && valueType.isInteger(static_cast<unsigned>(bytes * 8))));
  if (!shapeOk || !a || static_cast<int64_t>(op.getOffset()) != want || bytes != a->bytes) {
    op.emitOpError() << "accesses " << op.getStrct() << "." << op.getField() << " (" << mode << ") at offset " << op.getOffset() << " with "
                     << bytes << " bytes, which the UAPI table (ctxfield) and the ctx access table (" << op.getProgType() << " / "
                     << op.getAttachType() << ") do not allow";
    return CheckVerdict::Rejected;
  }
  return CheckVerdict::Verified;
}

// Socket-object field reads follow the UAPI ctxfield rows (offset, element
// width, count) and the socket access table (kind, field, width). Each
// mismatch is named. Fixed UAPI offsets are Verified; whether the target
// kernel accepts the read is not judged (no requirements row).
CheckVerdict checkSockField(SockFieldLoadOp op) {
  auto reject = [&](const Twine &why) {
    op.emitOpError() << "reads " << op.getKind() << " " << op.getStrct() << "." << op.getField() << " at offset "
                     << static_cast<int64_t>(op.getOffset()) << " with " << static_cast<int64_t>(op.getFieldBytes()) << " bytes: " << why;
    return CheckVerdict::Rejected;
  };
  if (!isa<LLVM::LLVMPointerType>(op.getSk().getType()))
    return reject("the socket operand is not a pointer");
  const SockAccessABI *a = lookupSockAccess(op.getKind(), op.getField());
  if (!a)
    return reject("no row of the socket access table for this kind and field");
  if (a->strct != op.getStrct())
    return reject("the " + op.getKind() + " rows read struct " + a->strct.str());
  const StructFieldABI *f = lookupStructField(op.getStrct(), op.getField());
  // Defensive: the socket access table is checked to hold integer ctxfields
  // only, so no table row reaches this branch.
  if (!f || f->kind != "int")
    return reject("not an integer ctxfield of the UAPI table");
  int64_t bytes = static_cast<int64_t>(op.getFieldBytes());
  if (bytes != a->bytes || bytes != f->bytes)
    return reject("the declared width is " + Twine(a->bytes) + " bytes");
  if (!op.getResult().getType().isInteger(static_cast<unsigned>(bytes * 8)))
    return reject("the result is not i" + Twine(bytes * 8));
  // Compare before subtracting: off - f->offset could overflow for an offset
  // near INT64_MIN.
  int64_t off = static_cast<int64_t>(op.getOffset());
  int64_t base = static_cast<int64_t>(f->offset);
  if (off < base || (off - base) % f->bytes != 0 || (off - base) / f->bytes >= f->count)
    return reject("not the field offset " + Twine(f->offset) +
                  (f->count > 1 ? " plus an element index 0.." + Twine(f->count - 1) + " times " + Twine(f->bytes) : Twine("")));
  return CheckVerdict::Verified;
}

CheckVerdict checkReturn(ReturnOp op) {
  // Resolve attachment verdicts through the enclosing function section.
  // Handwritten ABI without a matching section may fall back only when every
  // row for the kind shares a family; ambiguity returns nullopt and fails below.
  const bpfmlir::ProgramAttachInfo *row = nullptr;
  if (auto fn = op->getParentOfType<LLVM::LLVMFuncOp>(); fn && fn.getSection()) {
    std::string attach;
    const bpfmlir::ProgramAttachInfo *r = nullptr;
    if (const bpfmlir::ProgramKindInfo *k = bpfmlir::kindOfSection(*fn.getSection(), attach, &r); k && k->name == op.getKind())
      row = r;
  }
  auto v = lookupVerdictValue(op.getKind(), row, op.getAction());
  if (!v) {
    op.emitOpError() << "verdict \"" << op.getAction()
                     << "\" is not in the UAPI table for program kind \""
                     << op.getKind() << "\"";
    return CheckVerdict::Rejected;
  }
  if (static_cast<int32_t>(op.getValue()) != *v) {
    op.emitOpError() << "verdict \"" << op.getAction() << "\" is " << *v
                     << " in the UAPI table, but the IR returns "
                     << op.getValue();
    return CheckVerdict::Rejected;
  }
  return CheckVerdict::Verified;
}

// Tracing arguments read kTracingArgBytes (eight) bytes at 8*index.
CheckVerdict checkCtxArg(CtxArgOp op) {
  if (static_cast<int64_t>(op.getFieldBytes()) != kTracingArgBytes ||
      static_cast<int64_t>(op.getOffset()) !=
          kTracingArgBytes * static_cast<int64_t>(op.getIndex())) {
    op.emitOpError() << "tracing argument " << op.getIndex() << " is read at offset "
                     << op.getOffset() << " with " << op.getFieldBytes()
                     << "-byte loads, but it lives at offset "
                     << kTracingArgBytes * static_cast<int64_t>(op.getIndex())
                     << " with " << kTracingArgBytes << " bytes";
    return CheckVerdict::Rejected;
  }
  return CheckVerdict::Verified;
}

// Probe arguments use architecture-specific ABI offsets/sizes. Agreement is
// Conditional: ctxfield requirements must match target BTF pt_regs before load.
CheckVerdict checkKprobeArg(KprobeArgOp op) {
  // n=0 selects the kretprobe/uretprobe return register from ABI kproberet.
  const KprobeArgABI *k = op.getN() == 0 ? lookupKprobeRet(op.getArch()) : lookupKprobeArg(op.getArch(), static_cast<int>(op.getN()));
  if (!k) {
    op.emitOpError() << "argument " << op.getN() << " has no register on arch \"" << op.getArch() << "\" in the UAPI table";
    return CheckVerdict::Rejected;
  }
  if (static_cast<int64_t>(op.getOffset()) != k->offset || static_cast<int64_t>(op.getFieldBytes()) != k->bytes) {
    op.emitOpError() << "argument " << op.getN() << " is read at offset " << op.getOffset() << " with " << op.getFieldBytes()
                     << " bytes, but the UAPI table puts it in " << k->uapiField << " at offset " << k->offset << " with " << k->bytes
                     << " bytes";
    return CheckVerdict::Rejected;
  }
  return CheckVerdict::Conditional;
}

// CO-RE field offsets resolve from target BTF at load. This stage establishes
// only the declared integer width; field presence, width and sign remain
// Conditional and are recorded as kfield requirements.
// Why the width and sign must not be taken as checked: the loader's CO-RE relocation rewrites
// only the offset and compares neither integer width nor signedness, and an absent field becomes
// a poison value instead of an error. A read declared narrower than the target field passes the
// verifier and silently reads the low bits (measured on 7.1.8, 6.12.111 and 6.6.157 with the
// requirement match switched off); a wider read is rejected by the verifier. Only the kfield
// requirement match guards width and sign.
CheckVerdict checkCoreFieldLoad(CoreFieldLoadOp op) {
  if (!isa<LLVM::LLVMPointerType>(op.getPtr().getType())) {
    op.emitOpError() << "reads through a non-pointer";
    return CheckVerdict::Rejected;
  }
  if (isa<LLVM::LLVMPointerType>(op.getResult().getType())) // Pointer field.
    return CheckVerdict::Conditional;
  auto rt = dyn_cast<IntegerType>(op.getResult().getType());
  unsigned w = rt ? rt.getWidth() : 0;
  if (w != 8 && w != 16 && w != 32 && w != 64) {
    op.emitOpError() << "only 8 / 16 / 32 / 64-bit CO-RE field reads are supported";
    return CheckVerdict::Rejected;
  }
  return CheckVerdict::Conditional;
}

// an arena window address is made only on the true edge of its range
// compare — its block's sole predecessor ends in llvm.cond_br on
// `icmp ule offset, <constant size − len>` with this block as the true
// destination. The size comes from the schema (③); the shape is checked here.
// Verified means the shape only: the constant is not compared with size - len, and the base is
// not checked to be the arena's user_vm_start read.
CheckVerdict checkArenaAddr(ArenaAddrOp op) {
  Block *blk = op->getBlock();
  Block *pred = blk->getSinglePredecessor();
  auto br = pred ? dyn_cast<LLVM::CondBrOp>(pred->getTerminator()) : LLVM::CondBrOp();
  auto cmp = br ? br.getCondition().getDefiningOp<LLVM::ICmpOp>() : LLVM::ICmpOp();
  APInt lim;
  if (!br || br.getTrueDest() != blk || br.getFalseDest() == blk || !cmp || cmp.getPredicate() != LLVM::ICmpPredicate::ule ||
      cmp.getLhs() != op.getOffset() || !matchPattern(cmp.getRhs(), m_ConstantInt(&lim))) {
    op.emitOpError() << "the arena address must be made only in the block entered through the true edge of "
                        "`icmp ule <offset>, <size - len>` on the same offset";
    return CheckVerdict::Rejected;
  }
  return CheckVerdict::Verified;
}

static bool isIntegerConstant(Value value, uint64_t expected) {
  APInt number;
  return matchPattern(value, m_ConstantInt(&number)) &&
         number.getActiveBits() <= 64 && number.getZExtValue() == expected;
}

static bool compares(Value condition, LLVM::ICmpPredicate pred, Value lhs,
                     int64_t rhs) {
  auto cmp = condition.getDefiningOp<LLVM::ICmpOp>();
  return cmp && cmp.getPredicate() == pred && cmp.getLhs() == lhs &&
         isIntegerConstant(cmp.getRhs(), rhs);
}

static bool byteAt(Value value, Value buffer, unsigned offset) {
  auto load = value.getDefiningOp<LLVM::LoadOp>();
  auto gep = load ? load.getAddr().getDefiningOp<LLVM::GEPOp>() : LLVM::GEPOp();
  if (!gep || !value.getType().isInteger(8) || gep.getBase() != buffer ||
      !gep.getElemType().isInteger(8) || gep.getIndices().size() != 1)
    return false;
  auto index = dyn_cast<IntegerAttr>(*gep.getIndices().begin());
  return index && index.getInt() == offset;
}

// The match join can receive one computed predicate, from the last comparator
// block. Every other incoming edge must carry false.
static bool matchInputs(Block *join, LLVM::BrOp match) {
  for (Block *pred : join->getPredecessors()) {
    Operation *term = pred->getTerminator();
    if (term == match.getOperation())
      continue;
    auto falseInput = [](ValueRange values) {
      return values.size() == 1 && isIntegerConstant(values.front(), 0);
    };
    if (auto jump = dyn_cast<LLVM::BrOp>(term)) {
      if (!falseInput(jump.getDestOperands()))
        return false;
    } else if (auto branch = dyn_cast<LLVM::CondBrOp>(term)) {
      if ((branch.getTrueDest() == join && !falseInput(branch.getTrueDestOperands())) ||
          (branch.getFalseDest() == join && !falseInput(branch.getFalseDestOperands())))
        return false;
    } else {
      return false;
    }
  }
  return true;
}

static bool checkFilenameMatch(HelperCallOp read, Block *join) {
  using Pred = LLVM::ICmpPredicate;
  Value status = read.getResult(0), buffer = read.getArgs()[0];
  auto extent = dyn_cast<LLVM::CondBrOp>(read->getBlock()->getTerminator());
  auto bounds = extent ? extent.getCondition().getDefiningOp<LLVM::AndOp>()
                       : LLVM::AndOp();
  if (!bounds || extent.getFalseDest() != join ||
      !compares(bounds.getLhs(), Pred::sge, status, 2) ||
      !compares(bounds.getRhs(), Pred::sle, status, 63))
    return false;

  // Follow the status-indexed scan. Only the edge checking NUL at the
  // reported end can enter the comparator. Each other byte is checked first.
  auto next = [](LLVM::CondBrOp branch, bool truth) -> Block * {
    Block *dest = truth ? branch.getTrueDest() : branch.getFalseDest();
    return dest != branch->getBlock() &&
                   dest->getSinglePredecessor() == branch->getBlock() &&
                   branch.getTrueDest() != branch.getFalseDest()
               ? dest
               : nullptr;
  };
  Block *scan = next(extent, true);
  Block *literal = nullptr;
  unsigned length = 0;
  llvm::SmallPtrSet<Block *, 32> terminators;
  for (unsigned i = 0; i < 64; ++i) {
    if (!scan)
      return false;
    auto branch = dyn_cast<LLVM::CondBrOp>(scan->getTerminator());
    if (!branch)
      return false;
    if (i == 63) {
      auto last = branch.getCondition().getDefiningOp<LLVM::AndOp>();
      auto nul = last ? last.getRhs().getDefiningOp<LLVM::ICmpOp>() : LLVM::ICmpOp();
      if (!literal || branch.getTrueDest() != literal || branch.getFalseDest() != join ||
          !nul || !compares(last.getLhs(), Pred::eq, status, 64) ||
          !byteAt(nul.getLhs(), buffer, i) ||
          !compares(last.getRhs(), Pred::eq, nul.getLhs(), 0))
        return false;
      terminators.insert(scan);
      break;
    }

    if (!compares(branch.getCondition(), Pred::eq, status, i + 1))
      return false;
    Block *continuation = next(branch, false);
    auto valid = continuation ? dyn_cast<LLVM::CondBrOp>(continuation->getTerminator())
                              : LLVM::CondBrOp();
    auto byte = valid ? valid.getCondition().getDefiningOp<LLVM::ICmpOp>()
                      : LLVM::ICmpOp();
    if (!byte || valid.getFalseDest() != join || !byteAt(byte.getLhs(), buffer, i) ||
        !compares(valid.getCondition(), i ? Pred::ne : Pred::eq, byte.getLhs(),
                  i ? 0 : '/'))
      return false;
    if (branch.getTrueDest() != join) {
      Block *end = next(branch, true);
      auto nul = end ? dyn_cast<LLVM::CondBrOp>(end->getTerminator())
                     : LLVM::CondBrOp();
      if (!nul || nul.getFalseDest() != join ||
          !compares(nul.getCondition(), Pred::eq, byte.getLhs(), 0))
        return false;
      if (!literal) {
        literal = nul.getTrueDest();
        length = i;
      }
      if (literal != nul.getTrueDest())
        return false;
      terminators.insert(end);
    } else if (literal) {
      return false;
    }
    scan = next(valid, true);
  }

  if (!literal || literal == join || length == 0 || length > 62)
    return false;
  for (Block *pred : literal->getPredecessors())
    if (!terminators.contains(pred))
      return false;

  Block *compare = literal;
  for (unsigned i = 0; i < length; ++i) {
    auto branch = dyn_cast<LLVM::CondBrOp>(compare->getTerminator());
    auto equal = branch ? branch.getCondition().getDefiningOp<LLVM::ICmpOp>()
                        : LLVM::ICmpOp();
    APInt character;
    if (!equal || branch.getFalseDest() != join || equal.getPredicate() != Pred::eq ||
        !byteAt(equal.getLhs(), buffer, i) ||
        equal.getLhs().getDefiningOp()->getBlock() != compare ||
        !matchPattern(equal.getRhs(), m_ConstantInt(&character)) ||
        character.isZero() || (i == 0 && character != '/') ||
        (i > 0 && i + 1 == length && character == '/'))
      return false;
    compare = next(branch, true);
    if (!compare || compare == join)
      return false;
  }

  auto match = dyn_cast<LLVM::BrOp>(compare->getTerminator());
  if (!match || match.getDest() != join || match.getDestOperands().size() != 1)
    return false;
  Value boundary = match.getDestOperands().front();
  LLVM::OrOp child;
  if (length != 1) {
    child = boundary.getDefiningOp<LLVM::OrOp>();
    if (!child)
      return false;
    boundary = child.getLhs();
  }
  auto end = boundary.getDefiningOp<LLVM::ICmpOp>();
  return end && byteAt(end.getLhs(), buffer, length) &&
         end.getLhs().getDefiningOp()->getBlock() == compare &&
         compares(boundary, Pred::eq, end.getLhs(), 0) &&
         (!child || compares(child.getRhs(), Pred::eq, end.getLhs(), '/')) &&
         matchInputs(join, match);
}

static bool checkFilenameEvent(LLVM::LLVMFuncOp fn, HelperCallOp read,
                               HelperCallOp pointerRead) {
  HelperCallOp event;
  for (Block &block : fn.getBody()) {
    Operation *term = block.getTerminator();
    if (auto ret = dyn_cast<ReturnOp>(term)) {
      if (ret.getKind() != "fentry" || ret.getAction() != "done" || ret.getValue() != 0)
        return false;
    } else if (!isa<LLVM::BrOp, LLVM::CondBrOp>(term)) {
      return false;
    }
    for (Operation &op : block) {
      if (isa<LLVM::CallOp, LLVM::CallIntrinsicOp, LLVM::InlineAsmOp, KfuncCallOp>(op))
        return false;
      auto helper = dyn_cast<HelperCallOp>(op);
      if (!helper || helper == read || helper == pointerRead)
        continue;
      if (event || helper.getCallee() != "ringbuf_output" || helper.getId() != 130)
        return false;
      event = helper;
    }
  }
  if (!event || event.getArgs().size() != 4 ||
      !isIntegerConstant(event.getArgs()[2], 4) || !isIntegerConstant(event.getArgs()[3], 0))
    return false;
  auto map = event.getArgs()[0].getDefiningOp<LLVM::AddressOfOp>();
  auto tag = event.getArgs()[1].getDefiningOp<LLVM::AllocaOp>();
  auto array = tag ? dyn_cast<LLVM::LLVMArrayType>(tag.getElemType())
                   : LLVM::LLVMArrayType();
  if (!map || map.getGlobalName() != "events" || !array ||
      array.getNumElements() != 4 || !array.getElementType().isInteger(8) ||
      !isIntegerConstant(tag.getArraySize(), 1))
    return false;
  LLVM::StoreOp init;
  for (OpOperand &use : tag.getResult().getUses()) {
    if (use.getOwner() == event.getOperation() && use.getOperandNumber() == 1)
      continue;
    auto gep = dyn_cast<LLVM::GEPOp>(use.getOwner());
    if (!gep || init || gep.getBase() != tag.getResult() ||
        !gep.getElemType().isInteger(8) || gep.getIndices().size() != 1 ||
        !gep.getResult().hasOneUse())
      return false;
    auto index = dyn_cast<IntegerAttr>(*gep.getIndices().begin());
    init = dyn_cast<LLVM::StoreOp>(*gep.getResult().user_begin());
    if (!index || index.getInt() != 0 || !init || init.getAddr() != gep.getResult() ||
        !init.getValue().getType().isInteger(32) || !isIntegerConstant(init.getValue(), 1))
      return false;
  }

  Block *emit = event->getBlock();
  Block *join = emit->getSinglePredecessor();
  auto gate = join ? dyn_cast<LLVM::CondBrOp>(join->getTerminator()) : LLVM::CondBrOp();
  auto done = dyn_cast<LLVM::BrOp>(emit->getTerminator());
  return init && init->getBlock() == emit && init->isBeforeInBlock(event) &&
         gate && join->getNumArguments() == 1 && gate.getCondition() == join->getArgument(0) &&
         gate.getTrueDest() == emit && gate.getFalseDest() != emit &&
         done && done.getDest() == gate.getFalseDest() &&
         isa<ReturnOp>(done.getDest()->getTerminator()) &&
         checkFilenameMatch(read, join);
}

// Bind the address-only relocation to the guarded source slot and its
// single no-fault reader before the emitter checks the translated helper call.
CheckVerdict checkFilenameAddress(CoreFieldAddrOp address) {
  auto reject = [&]() {
    address.emitOpError("requires guarded slot 1 and one eight-byte no-fault read of filename.name");
    return CheckVerdict::Rejected;
  };
  auto fn = address->getParentOfType<LLVM::LLVMFuncOp>();
  auto cast = address.getPtr().getDefiningOp<LLVM::IntToPtrOp>();
  auto slot = cast ? cast.getArg().getDefiningOp<CtxArgOp>() : CtxArgOp();
  if (!fn || fn.getSection() != std::optional<StringRef>("fentry/do_file_open") ||
      fn.getBody().empty() || fn.getBody().front().getNumArguments() == 0 ||
      !slot || !slot.getResult().getType().isInteger(64) || slot.getIndex() != 1 ||
      slot.getCtx() != fn.getBody().front().getArgument(0) ||
      !address.getResult().hasOneUse())
    return reject();
  auto &use = *address.getResult().use_begin();
  auto read = dyn_cast<HelperCallOp>(use.getOwner());
  APInt width;
  if (!read || read.getCallee() != "probe_read_kernel" ||
      read.getArgs().size() != 3 || use.getOperandNumber() != 2 ||
      !matchPattern(read.getArgs()[1], m_ConstantInt(&width)) || width != 8)
    return reject();

  DominanceInfo dom(fn);
  auto guardedBy = [&](Operation *consumer, LLVM::ICmpPredicate pred,
                       Value lhs, int64_t rhs) {
    for (Block &block : fn.getBody()) {
      auto branch = dyn_cast<LLVM::CondBrOp>(block.getTerminator());
      if (!branch || branch.getTrueDest() == branch.getFalseDest() ||
          branch.getTrueDest()->getSinglePredecessor() != &block ||
          !dom.dominates(branch.getTrueDest(), consumer->getBlock()))
        continue;
      auto cmp = branch.getCondition().getDefiningOp<LLVM::ICmpOp>();
      APInt value;
      if (cmp && cmp.getPredicate() == pred && cmp.getLhs() == lhs &&
          matchPattern(cmp.getRhs(), m_ConstantInt(&value)) &&
          value == APInt(64, rhs, true))
        return true;
    }
    return false;
  };
  for (Operation *consumer : {address.getOperation(), read.getOperation()})
    if (!guardedBy(consumer, LLVM::ICmpPredicate::ne, slot.getResult(), 0) ||
        !guardedBy(consumer, LLVM::ICmpPredicate::ult, slot.getResult(), -4095))
      return reject();
  Value destination = read.getArgs()[0];
  auto allocation = destination.getDefiningOp<LLVM::AllocaOp>();
  APInt count;
  if (!allocation || !allocation.getElemType().isInteger(64) ||
      !matchPattern(allocation.getArraySize(), m_ConstantInt(&count)) || count != 1 ||
      read.getNumResults() != 1 || !read.getResult(0).getType().isInteger(64))
    return reject();
  LLVM::StoreOp init;
  LLVM::LoadOp loaded;
  for (auto &user : destination.getUses()) {
    if (user.getOwner() == read.getOperation() && user.getOperandNumber() == 0)
      continue;
    if (auto store = dyn_cast<LLVM::StoreOp>(user.getOwner()); store && !init &&
        store.getAddr() == destination && store.getValue().getType().isInteger(64) &&
        matchPattern(store.getValue(), m_Zero())) {
      init = store;
    } else if (auto load = dyn_cast<LLVM::LoadOp>(user.getOwner()); load && !loaded &&
               load.getResult().getType().isInteger(64)) {
      loaded = load;
    } else {
      return reject();
    }
  }
  if (!init || !loaded || !dom.properlyDominates(init.getOperation(), read.getOperation()) ||
      !guardedBy(loaded, LLVM::ICmpPredicate::eq, read.getResult(0), 0))
    return reject();

  LLVM::IntToPtrOp namePointer;
  for (Operation *user : loaded.getResult().getUsers()) {
    if (isa<LLVM::ICmpOp>(user))
      continue;
    auto pointer = dyn_cast<LLVM::IntToPtrOp>(user);
    if (!pointer || namePointer)
      return reject();
    namePointer = pointer;
  }
  if (!namePointer || !namePointer.getResult().hasOneUse())
    return reject();
  auto &nameUse = *namePointer.getResult().use_begin();
  auto readString = dyn_cast<HelperCallOp>(nameUse.getOwner());
  APInt capacity;
  if (!readString || readString.getCallee() != "probe_read_kernel_str" ||
      readString.getArgs().size() != 3 || nameUse.getOperandNumber() != 2 ||
      !matchPattern(readString.getArgs()[1], m_ConstantInt(&capacity)) || capacity != 64 ||
      !guardedBy(readString, LLVM::ICmpPredicate::ne, loaded.getResult(), 0))
    return reject();
  auto stringBuffer = readString.getArgs()[0].getDefiningOp<LLVM::AllocaOp>();
  if (!stringBuffer || stringBuffer == allocation ||
      !matchPattern(stringBuffer.getArraySize(), m_ConstantInt(&count)) || count != 1)
    return reject();
  auto array = dyn_cast<LLVM::LLVMArrayType>(stringBuffer.getElemType());
  if (!array || !array.getElementType().isInteger(64) || array.getNumElements() != 8)
    return reject();
  if (readString.getNumResults() != 1 ||
      !readString.getResult(0).getType().isInteger(64))
    return reject();
  auto validExtent = [&](Operation *consumer) {
    for (Block &block : fn.getBody()) {
      auto branch = dyn_cast<LLVM::CondBrOp>(block.getTerminator());
      if (!branch || branch.getTrueDest() == branch.getFalseDest() ||
          branch.getTrueDest()->getSinglePredecessor() != &block ||
          !dom.dominates(branch.getTrueDest(), consumer->getBlock()))
        continue;
      auto both = branch.getCondition().getDefiningOp<LLVM::AndOp>();
      if (!both)
        continue;
      auto bound = [&](Value value, LLVM::ICmpPredicate pred, unsigned limit) {
        auto cmp = value.getDefiningOp<LLVM::ICmpOp>();
        APInt rhs;
        return cmp && cmp.getPredicate() == pred &&
               cmp.getLhs() == readString.getResult(0) &&
               matchPattern(cmp.getRhs(), m_ConstantInt(&rhs)) && rhs == limit;
      };
      if (bound(both.getLhs(), LLVM::ICmpPredicate::sge, 2) &&
          bound(both.getRhs(), LLVM::ICmpPredicate::sle, 63))
        return true;
    }
    return false;
  };
  llvm::SmallBitVector initialized(8);
  for (auto &user : stringBuffer.getResult().getUses()) {
    if (user.getOwner() == readString.getOperation() && user.getOperandNumber() == 0)
      continue;
    auto gep = dyn_cast<LLVM::GEPOp>(user.getOwner());
    if (!gep || gep.getBase() != stringBuffer.getResult() ||
        gep.getIndices().size() != 1 || !gep.getResult().hasOneUse())
      return reject();
    auto offset = dyn_cast<IntegerAttr>(*gep.getIndices().begin());
    if (!offset || offset.getInt() < 0)
      return reject();
    int64_t index = offset.getInt();
    Operation *access = *gep.getResult().user_begin();
    if (auto init = dyn_cast<LLVM::StoreOp>(access)) {
      if (!gep.getElemType().isInteger(64) || index >= 8 ||
          initialized.test(index) || init.getAddr() != gep.getResult() ||
          !init.getValue().getType().isInteger(64) ||
          !matchPattern(init.getValue(), m_Zero()) ||
          !dom.properlyDominates(init.getOperation(), readString.getOperation()))
        return reject();
      initialized.set(index);
    } else if (auto byte = dyn_cast<LLVM::LoadOp>(access)) {
      if (!gep.getElemType().isInteger(8) || index >= 64 ||
          !byte.getResult().getType().isInteger(8) || !validExtent(access))
        return reject();
    } else {
      return reject();
    }
  }
  if (!initialized.all())
    return reject();
  if (!checkFilenameEvent(fn, readString, read)) {
    address.emitOpError("requires one gated four-byte filename event and neutral returns");
    return CheckVerdict::Rejected;
  }
  return CheckVerdict::Conditional;
}

struct BPFABIVerifyPass
    : public mlir::bpfabi::impl::BPFABIVerifyBase<BPFABIVerifyPass> {
  using BPFABIVerifyBase::BPFABIVerifyBase;

  void runOnOperation() override {
    ModuleOp module = getOperation();
    CheckTally tally;
    module.walk([&](Operation *op) {
      if (auto h = dyn_cast<HelperCallOp>(op)) {
        CheckVerdict v = checkHelper(h);
        tally.add(v);
        if (v != CheckVerdict::Rejected && h.getRetNullable() &&
            h.getNumResults() == 1) {
          Operation *fn = h->getParentWithTrait<OpTrait::IsIsolatedFromAbove>();
          DominanceInfo dom(fn);
          tally.add(checkNullGuard(h, dom));
        }
      }
      else if (auto kf = dyn_cast<KfuncCallOp>(op)) {
        CheckVerdict v = checkKfunc(kf);
        tally.add(v);
        if (v != CheckVerdict::Rejected && kf.getRetNullable() && kf.getNumResults() == 1) {
          Operation *fn = kf->getParentWithTrait<OpTrait::IsIsolatedFromAbove>();
          DominanceInfo dom(fn);
          tally.add(checkNullGuard(kf, dom, "kfunc"));
        }
      }
      else if (auto c = dyn_cast<CtxPacketOp>(op))
        tally.add(checkCtxPacket(c));
      else if (auto cm = dyn_cast<CtxMetaOp>(op))
        tally.add(checkCtxMeta(cm));
      else if (auto r = dyn_cast<ReturnOp>(op))
        tally.add(checkReturn(r));
      else if (auto a = dyn_cast<CtxArgOp>(op))
        tally.add(checkCtxArg(a));
      else if (auto f = dyn_cast<CoreFieldLoadOp>(op))
        tally.add(checkCoreFieldLoad(f));
      else if (auto aa = dyn_cast<ArenaAddrOp>(op))
        tally.add(checkArenaAddr(aa));
      else if (auto address = dyn_cast<CoreFieldAddrOp>(op);
               address && address.getStructName() == "filename" &&
               address.getField() == "name")
        tally.add(checkFilenameAddress(address));
      else if (isa<CoreFieldAddrOp, CoreExistsOp, CoreFieldOffsetOp>(op)) // core_exists and core_field_offset are Conditional on the loader resolving the relocation.
        tally.add(CheckVerdict::Conditional); // Conditional on target BTF matching the kfield byte-array requirement.
      else if (auto tp = dyn_cast<TpBufferLoadOp>(op))
        tally.add(succeeded(tp.verify()) ? CheckVerdict::Conditional : CheckVerdict::Rejected);
      else if (auto tp = dyn_cast<TpBufferStoreOp>(op))
        tally.add(succeeded(tp.verify()) ? CheckVerdict::Conditional : CheckVerdict::Rejected);
      else if (auto cl = dyn_cast<CtxFieldLoadOp>(op))
        tally.add(checkCtxField(cl, "r", cl.getResult().getType(),
                                cl.getIndex() ? std::optional<int64_t>(static_cast<int64_t>(*cl.getIndex())) : std::nullopt));
      else if (auto cs = dyn_cast<CtxFieldStoreOp>(op))
        tally.add(checkCtxField(cs, "w", cs.getValue().getType()));
      else if (auto sf = dyn_cast<SockFieldLoadOp>(op))
        tally.add(checkSockField(sf));
      else if (auto k = dyn_cast<KprobeArgOp>(op))
        tally.add(checkKprobeArg(k));
    });
    // A captured observer cannot silently lose its reader during lowering.
    // The effect pass separately validates the frozen certificate and entry.
    if (auto records = module->getAttrOfType<ArrayAttr>(bpfmlir::effects::kCertificates))
      for (Attribute item : records) {
        auto record = dyn_cast<DictionaryAttr>(item);
        if (!record)
          continue;
        auto kind = record.getAs<StringAttr>("kind");
        auto attach = record.getAs<StringAttr>("attach");
        if (!kind || kind.getValue() != "fentry" || !attach ||
            attach.getValue() != "do_file_open")
          continue;
        auto access = record.getAs<ArrayAttr>("access");
        if (!access || llvm::none_of(access, [](Attribute token) {
              auto name = dyn_cast<StringAttr>(token);
              return name && name.getValue() == "unclassified:filename.name";
            }))
          continue;
        auto name = record.getAs<StringAttr>("name");
        auto fn = name ? module.lookupSymbol<LLVM::LLVMFuncOp>(name.getValue())
                       : LLVM::LLVMFuncOp();
        unsigned count = 0;
        if (fn)
          fn.walk([&](CoreFieldAddrOp address) {
            if (address.getStructName() == "filename" && address.getField() == "name")
              ++count;
          });
        if (count != 1) {
          module.emitError("captured filename observer requires exactly one filename.name reader");
          tally.add(CheckVerdict::Rejected);
        }
      }
    if (report)
      module.emitRemark() << "bpfabi-verify: " << tally.str();
    if (tally.rejected)
      signalPassFailure();
  }
};

} // namespace
