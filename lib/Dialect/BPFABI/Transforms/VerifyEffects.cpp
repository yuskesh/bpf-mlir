// Compare raw stage-3 operations with immutable, per-entry stage-1 facts.
#include "bpf-mlir/Dialect/BPFABI/IR/BPFABIDialect.h"
#include "bpf-mlir/Dialect/BPFABI/KernelABI.h"
#include "bpf-mlir/Dialect/BPFABI/Transforms/Passes.h"
#include "bpf-mlir/Support/EffectFacts.h"
#include "bpf-mlir/Support/ScalarIdentity.h"
#include "bpf-mlir/Support/ProgramKinds.h"
#include "bpf-mlir/Target/EBPF/Schema.h"
#include "mlir/IR/Dominance.h"
#include "mlir/IR/Matchers.h"
#include "mlir/Interfaces/ControlFlowInterfaces.h"
#include "mlir/Interfaces/DataLayoutInterfaces.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/DenseSet.h"
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/StringSet.h"
#include "llvm/Support/MemoryBuffer.h"
#include <set>

namespace mlir::bpfabi {
#define GEN_PASS_DEF_BPFABIVERIFYEFFECTS
#include "bpf-mlir/Dialect/BPFABI/Transforms/Passes.h.inc"
} // namespace mlir::bpfabi
using namespace mlir;
using namespace mlir::bpfabi;
namespace facts = bpfmlir::effects;
namespace {
enum Origin : unsigned { Nonpacket = 1, Packet = 2, Unknown = 4, Scalar = 8 };
struct Cell {
  Value root;
  int64_t offset = 0;
  bool operator==(const Cell &b) const {
    return root == b.root && offset == b.offset;
  }
};
using Strings = std::set<std::string>;
bool matchesForwardSection(LLVM::LLVMFuncOp fn, StringRef kind,
                           StringRef attach) {
  const auto *info = bpfmlir::lookupProgramKind(kind);
  if (!info || !fn.getSection())
    return false;
  if (auto type = fn->getAttrOfType<StringAttr>("bpfabi.prog_type"))
    if (type.getValue() != info->progType)
      return false;
  for (const auto *row : bpfmlir::attachRowsOf(*info))
    if (bpfmlir::lookupProgramAttach(*info, attach, row->flags) == row &&
        bpfmlir::sectionOf(*row, attach) == *fn.getSection())
      return true;
  return false;
}
bool matchesSchemaBinding(const ::ebpf::Program *decl, StringRef kind,
                          StringRef attach) {
  if (!decl)
    return true; // No independent target declaration: section check only.
  StringRef target = decl->attachTargets.empty()
                         ? StringRef(decl->attachTarget)
                         : StringRef(decl->attachTargets.front());
  return decl->kind == kind && target == attach;
}
std::optional<int64_t> integer(Value v) {
  APInt n;
  if (matchPattern(v, m_ConstantInt(&n)) && n.getBitWidth() <= 64)
    return n.getSExtValue();
  if (Operation *op = v.getDefiningOp()) {
    StringRef name = op->getName().getStringRef();
    if (name == "llvm.zext" || name == "llvm.sext" || name == "llvm.trunc" ||
        name == "arith.extui" || name == "arith.extsi" ||
        name == "arith.trunci") {
      auto input = integer(op->getOperand(0));
      auto inType = dyn_cast<IntegerType>(op->getOperand(0).getType());
      auto outType = dyn_cast<IntegerType>(v.getType());
      if (input && inType && outType && inType.getWidth() <= 64 &&
          outType.getWidth() <= 64) {
        APInt bits(inType.getWidth(), static_cast<uint64_t>(*input));
        return (name == "llvm.sext" || name == "arith.extsi"
                    ? bits.sextOrTrunc(outType.getWidth())
                    : bits.zextOrTrunc(outType.getWidth()))
            .getSExtValue();
      }
    }
  }
  return std::nullopt;
}
bool pointer(Type t) { return isa<LLVM::LLVMPointerType>(t); }
unsigned width(Type t) {
  if (pointer(t))
    return 64;
  if (auto i = dyn_cast<IntegerType>(t))
    return i.getWidth();
  return 0;
}
struct Checker {
  ModuleOp module;
  LLVM::LLVMFuncOp entry;
  std::string name, kind, attach;
  Strings effects, helpers, kfuncs;
  SmallVector<LLVM::LLVMFuncOp> closure;
  SmallVector<LLVM::LLVMFuncOp> programRoots;
  llvm::SmallPtrSet<Operation *, 16> seen;
  llvm::DenseMap<Value, unsigned> origins;
  llvm::DenseMap<Value, SmallVector<Value>> incoming;
  llvm::DenseMap<Operation *, SmallVector<Operation *>> invocations;
  DominanceInfo dominance;
  DataLayout layout;
  bool bad = false;
  Checker(ModuleOp m, LLVM::LLVMFuncOp f, StringRef n, StringRef k, StringRef a)
      : module(m), entry(f), name(n), kind(k), attach(a), dominance(m),
        layout(m) {}
  void fail(Operation *op, const Twine &message) {
    op->emitError() << "internal lowering defect in @" << name << ": "
                    << message;
    bad = true;
  }
  void effect(Operation *op, StringRef e) {
    if (!effects.count(e.str()))
      fail(op, "undeclared effect '" + e + "'");
  }
  unsigned get(Value v) { return origins.lookup(v); }
  void join(Value v, unsigned bits, bool &changed) {
    unsigned old = get(v);
    origins[v] = old | bits;
    changed |= old != origins[v];
  }
  LLVM::LLVMFuncOp function(StringRef symbol) {
    return module.lookupSymbol<LLVM::LLVMFuncOp>(symbol);
  }
  LLVM::LLVMFuncOp functionPointer(Value v) {
    if (auto addr = v.getDefiningOp<LLVM::AddressOfOp>())
      return function(addr.getGlobalName());
    if (auto cast = v.getDefiningOp<LLVM::BitcastOp>())
      return functionPointer(cast.getArg());
    return {};
  }
  void bind(LLVM::LLVMFuncOp callee, ValueRange args, Operation *call) {
    if (!callee || callee.isExternal()) {
      fail(call, "unresolved stage-3 call");
      return;
    }
    std::string programAttach;
    if (callee.getSection() &&
        bpfmlir::kindOfSection(*callee.getSection(), programAttach)) {
      fail(call, "calls a program entry as a subprogram");
      return;
    }
    if (callee.getNumArguments() != args.size()) {
      fail(call, "stage-3 call arity differs");
      return;
    }
    invocations[callee].push_back(call);
    for (auto [formal, actual] : llvm::zip(callee.getArguments(), args))
      incoming[formal].push_back(actual);
    visit(callee);
  }
  void visit(LLVM::LLVMFuncOp fn) {
    if (!seen.insert(fn).second)
      return;
    closure.push_back(fn);
    fn.walk([&](Operation *op) {
      if (auto call = dyn_cast<LLVM::CallOp>(op)) {
        if (!call.getCallee()) {
          fail(op, "unresolved indirect stage-3 call");
          return;
        }
        auto f = function(*call.getCallee());
        bind(f, call.getArgOperands(), op);
        if (f && !f.isExternal()) {
          // Returns can be in any block, not only the entry block.
          f.walk([&](LLVM::ReturnOp ret) {
            if (ret.getNumOperands() == call.getNumResults())
              for (auto [result, value] :
                   llvm::zip(call.getResults(), ret.getOperands()))
                incoming[result].push_back(value);
          });
        }
      }
      if (auto branch = dyn_cast<BranchOpInterface>(op))
        for (unsigned i = 0; i < op->getNumSuccessors(); ++i) {
          auto operands = branch.getSuccessorOperands(i);
          if (operands.getProducedOperandCount()) {
            fail(op, "untracked produced block argument");
            continue;
          }
          for (auto [formal, actual] :
               llvm::zip(op->getSuccessor(i)->getArguments(),
                         operands.getForwardedOperands()))
            incoming[formal].push_back(actual);
        }
      if (auto helper = dyn_cast<HelperCallOp>(op)) {
        StringRef h = helper.getCallee();
        auto args = helper.getArgs();
        int callbackIndex =
            h == "find_vma" ? 2
            : (h == "loop" || h == "for_each_map_elem" ||
               h == "timer_set_callback" || h == "user_ringbuf_drain")
                ? 1
                : -1;
        if (callbackIndex >= 0) {
          auto cb = args.size() > static_cast<unsigned>(callbackIndex)
                        ? functionPointer(args[callbackIndex])
                        : LLVM::LLVMFuncOp{};
          unsigned arity = h == "for_each_map_elem"                         ? 4
                           : (h == "timer_set_callback" || h == "find_vma") ? 3
                                                                            : 2;
          if (!cb || cb.isExternal() || cb.getNumArguments() != arity) {
            fail(op, "unresolved callback argument binding");
            return;
          }
          std::string callbackAttach;
          if (cb.getSection() &&
              bpfmlir::kindOfSection(*cb.getSection(), callbackAttach)) {
            fail(op, "uses a program entry as a callback");
            return;
          }
          invocations[cb].push_back(op);
          for (Value formal : cb.getArguments())
            origins[formal] = pointer(formal.getType()) ? Nonpacket : Scalar;
          if (h == "loop")
            origins[cb.getArgument(0)] = Scalar;
          // Only this formal is the actual caller-provided capture. Other
          // arguments are kernel ABI map/key/value/task/vma/dynptr roots.
          if (h != "timer_set_callback") {
            unsigned contextIndex = h == "find_vma" ? 3 : 2;
            unsigned formalIndex = h == "for_each_map_elem" ? 3
                                   : h == "find_vma"        ? 2
                                                            : 1;
            if (args.size() <= contextIndex) {
              fail(op, "callback context missing");
              return;
            }
            origins.erase(cb.getArgument(formalIndex));
            incoming[cb.getArgument(formalIndex)].push_back(args[contextIndex]);
          }
          visit(cb);
        }
        for (Value arg : helper.getArgs()) {
          auto cb = functionPointer(arg);
          if (!cb)
            continue;
          if (callbackIndex < 0 || arg != args[callbackIndex])
            fail(op, "untracked callback argument binding");
        }
      }
    });
  }
  // Constant byte offsets are computed from the actual GEP element layout.
  std::optional<int64_t> gepOffset(LLVM::GEPOp gep) {
    int64_t offset = 0;
    Type type = gep.getElemType();
    unsigned pos = 0;
    for (auto index : gep.getIndices()) {
      std::optional<int64_t> n;
      if (auto attr = dyn_cast<IntegerAttr>(index))
        n = attr.getInt();
      else
        n = integer(cast<Value>(index));
      if (!n)
        return std::nullopt;
      if (pos++ == 0)
        offset += *n * layout.getTypeSize(type).getFixedValue();
      else if (auto arr = dyn_cast<LLVM::LLVMArrayType>(type)) {
        type = arr.getElementType();
        offset += *n * layout.getTypeSize(type).getFixedValue();
      } else if (auto st = dyn_cast<LLVM::LLVMStructType>(type)) {
        if (st.isOpaque() || *n < 0 ||
            static_cast<size_t>(*n) >= st.getBody().size())
          return std::nullopt;
        uint64_t at = 0;
        for (int64_t j = 0; j <= *n; ++j) {
          Type field = st.getBody()[j];
          unsigned align =
              st.isPacked() ? 1 : layout.getTypeABIAlignment(field);
          at = llvm::alignTo(at, align);
          if (j != *n)
            at += layout.getTypeSize(field).getFixedValue();
        }
        offset += at;
        type = st.getBody()[*n];
      } else
        return std::nullopt;
    }
    return offset;
  }
  std::optional<Cell> cell(Value v, llvm::SmallPtrSetImpl<void *> &active) {
    if (!active.insert(v.getAsOpaquePointer()).second)
      return std::nullopt;
    auto finish = [&](std::optional<Cell> c) {
      active.erase(v.getAsOpaquePointer());
      return c;
    };
    if (v.getDefiningOp<LLVM::AllocaOp>())
      return finish(Cell{v, 0});
    if (auto gep = v.getDefiningOp<LLVM::GEPOp>()) {
      auto c = cell(gep.getBase(), active);
      auto off = gepOffset(gep);
      if (c && off) {
        c->offset += *off;
        return finish(c);
      }
      return finish(std::nullopt);
    }
    if (auto cast = v.getDefiningOp<LLVM::BitcastOp>())
      return finish(cell(cast.getArg(), active));
    auto it = incoming.find(v);
    if (it != incoming.end() && !it->second.empty()) {
      std::optional<Cell> result;
      for (Value source : it->second) {
        auto c = cell(source, active);
        if (!c || (result && !(*result == *c)))
          return finish(std::nullopt);
        result = c;
      }
      return finish(result);
    }
    return finish(std::nullopt);
  }
  std::optional<Cell> cell(Value v) {
    llvm::SmallPtrSet<void *, 16> active;
    return cell(v, active);
  }
  bool captureArgument(Operation *op, Value arg) {
    auto h = dyn_cast<HelperCallOp>(op);
    if (!h)
      return false;
    return ((h.getCallee() == "loop" || h.getCallee() == "for_each_map_elem" ||
             h.getCallee() == "user_ringbuf_drain") &&
            h.getArgs().size() == 4 && arg == h.getArgs()[2]) ||
           (h.getCallee() == "find_vma" && h.getArgs().size() == 5 &&
            arg == h.getArgs()[3]);
  }
  bool allocationEscapes(Value root) {
    llvm::DenseSet<Value> aliases{root};
    bool changed;
    do {
      changed = false;
      for (const auto &pair : incoming)
        for (Value actual : pair.second)
          if (aliases.contains(actual))
            changed |= aliases.insert(pair.first).second;
      SmallVector<Value> current(aliases.begin(), aliases.end());
      for (Value alias : current)
        for (Operation *user : alias.getUsers()) {
          if (isa<LLVM::BitcastOp, LLVM::GEPOp>(user)) {
            if (user->getOperand(0) == alias)
              changed |= aliases.insert(user->getResult(0)).second;
          }
        }
    } while (changed);
    for (Value alias : aliases)
      for (Operation *user : alias.getUsers()) {
        if (auto load = dyn_cast<LLVM::LoadOp>(user)) {
          if (load.getAddr() == alias)
            continue;
        }
        if (auto store = dyn_cast<LLVM::StoreOp>(user)) {
          if (store.getValue() == alias)
            return true;
          if (store.getAddr() == alias)
            continue;
        }
        if (isa<LLVM::BitcastOp, LLVM::GEPOp, LLVM::ICmpOp>(user))
          continue;
        if (isa<LLVM::LifetimeStartOp, LLVM::LifetimeEndOp>(user))
          continue;
        if (isa<BranchOpInterface>(user))
          continue;
        if (captureArgument(user, alias))
          continue;
        // Integer reconstruction, returning/storing the allocation address or
        // passing it to an arbitrary call is outside the exact-cell proof.
        return true;
      }
    return false;
  }
  // A pointer reload requires one exact, full-width dominating initialization.
  // Multiple/partial/unknown writes to that allocation are deliberately
  // refused.
  Value initialized(LLVM::LoadOp load) {
    auto target = cell(load.getAddr());
    if (!target || allocationEscapes(target->root))
      return {};
    LLVM::StoreOp initialization;
    SmallVector<Operation *> lifetimeBoundaries;
    bool uncertain = false;
    for (auto fn : closure)
      fn.walk([&](Operation *op) {
        if (auto store = dyn_cast<LLVM::StoreOp>(op)) {
          auto c = cell(store.getAddr());
          if (!c) {
            if (get(store.getAddr()) == Packet)
              return;
            Value base = store.getAddr();
            while (auto gep = base.getDefiningOp<LLVM::GEPOp>())
              base = gep.getBase();
            // A write through this very reload cannot alias its stack cell
            // when its full-width initializer is independently a packet root.
            if (base == load.getResult() && initialization &&
                get(initialization.getValue()) == Packet)
              return;
            uncertain = true;
            return;
          }
          if (c->root != target->root)
            return;
          uint64_t size =
              layout.getTypeSize(store.getValue().getType()).getFixedValue();
          uint64_t wanted = layout.getTypeSize(load.getType()).getFixedValue();
          if (c->offset + static_cast<int64_t>(size) <= target->offset ||
              target->offset + static_cast<int64_t>(wanted) <= c->offset)
            return;
          if (*c == *target && size == wanted && !initialization)
            initialization = store;
          else
            uncertain = true;
        } else if (isa<LLVM::LifetimeStartOp, LLVM::LifetimeEndOp>(op)) {
          auto c = cell(op->getOperand(0));
          if (!c)
            uncertain = true;
          else if (c->root == target->root)
            lifetimeBoundaries.push_back(op);
        } else if (isa<LLVM::CallOp, HelperCallOp, KfuncCallOp>(op)) {
          for (Value arg : op->getOperands()) {
            auto c = cell(arg);
            if (!c || c->root != target->root)
              continue;
            // The only accepted escape is the callback registration itself.
            if (!captureArgument(op, arg))
              uncertain = true;
          }
        } else if (isa<LLVM::MemcpyOp, LLVM::MemmoveOp, LLVM::MemsetOp,
                       LLVM::AtomicRMWOp, LLVM::AtomicCmpXchgOp,
                       LLVM::InlineAsmOp>(op)) {
          uncertain = true;
        }
      });
    if (!initialization || uncertain)
      return {};
    auto initFn = initialization->getParentOfType<LLVM::LLVMFuncOp>();
    auto loadFn = load->getParentOfType<LLVM::LLVMFuncOp>();
    SmallVector<Operation *> consumers;
    if (initFn == loadFn) {
      if (!dominance.dominates(initialization, load))
        return {};
      consumers.push_back(load);
    } else {
      auto found = invocations.find(loadFn);
      if (found == invocations.end() || found->second.empty())
        return {};
      for (Operation *call : found->second)
        if (call->getParentOfType<LLVM::LLVMFuncOp>() != initFn ||
            !dominance.dominates(initialization, call))
          return {};
        else
          consumers.push_back(call);
    }
    for (Operation *boundary : lifetimeBoundaries) {
      // Whole-allocation overlap is conservative. Accept only a boundary in
      // the initializer's own linear block: before the full-width store, or
      // after every consumption in a terminal block. Dominance alone cannot
      // justify ignoring an end after a load: a backedge may reload next time.
      Block *block = initialization->getBlock();
      if (boundary->getBlock() != block)
        return {};
      if (boundary->isBeforeInBlock(initialization))
        continue;
      if (block->getTerminator()->getNumSuccessors() != 0)
        return {};
      for (Operation *consumer : consumers)
        if (consumer->getBlock() != block ||
            !consumer->isBeforeInBlock(boundary))
          return {};
    }
    return initialization.getValue();
  }
  unsigned derive(Value v) {
    auto in = incoming.find(v);
    if (in != incoming.end()) {
      unsigned result = 0;
      for (Value a : in->second)
        result |= get(a);
      return result;
    }
    Operation *op = v.getDefiningOp();
    if (!op)
      return 0;
    StringRef n = op->getName().getStringRef();
    if (isa<LLVM::AllocaOp, LLVM::AddressOfOp>(op))
      return Nonpacket;
    if (isa<CtxPacketOp, CtxMetaOp>(op))
      return Packet;
    if (auto gep = dyn_cast<LLVM::GEPOp>(op))
      return get(gep.getBase());
    if (isa<LLVM::BitcastOp>(op))
      return get(op->getOperand(0));
    if (isa<LLVM::PtrToIntOp, LLVM::IntToPtrOp>(op))
      return width(op->getOperand(0).getType()) >= 64 &&
                     width(v.getType()) >= 64
                 ? (get(op->getOperand(0)) & ~Scalar) |
                       ((get(op->getOperand(0)) & Scalar) ? Unknown : 0)
                 : Unknown;
    if (isa<LLVM::SelectOp>(op) || n == "arith.select")
      return get(op->getOperand(1)) | get(op->getOperand(2));
    if (auto load = dyn_cast<LLVM::LoadOp>(op)) {
      // Track 64-bit integer spills too, to preserve lossless pointer
      // roundtrips.
      if (pointer(v.getType()) || width(v.getType()) == 64) {
        if (Value init = initialized(load))
          return get(init);
        // Bottom remains unresolved until the fixed point. Prematurely adding
        // Unknown here would poison a valid spill before its roots propagate.
        return pointer(v.getType()) ? 0 : Scalar;
      }
      return Scalar;
    }
    if (isa<LLVM::AddOp, LLVM::SubOp>(op) || n == "arith.addi" ||
        n == "arith.subi") {
      unsigned a = get(op->getOperand(0)), b = get(op->getOperand(1));
      if (!a || !b)
        return 0;
      if (a == Scalar && b == Scalar)
        return Scalar;
      if (width(v.getType()) < 64)
        return Unknown;
      if (a != Scalar && b == Scalar)
        return a;
      if ((isa<LLVM::AddOp>(op) || n == "arith.addi") && a == Scalar &&
          b != Scalar)
        return b;
      return Unknown;
    }
    if (auto helper = dyn_cast<HelperCallOp>(op)) {
      if (!pointer(v.getType()))
        return Scalar;
      // Explicit ABI-known nonpacket producers, never arbitrary pointer calls.
      StringRef h = helper.getCallee();
      return llvm::StringSwitch<unsigned>(h)
          .Cases({"map_lookup_elem", "map_lookup_percpu_elem",
                  "map_lookup_and_delete_elem"},
                 Nonpacket)
          .Cases(
              {"ringbuf_reserve", "get_current_task", "get_current_task_btf"},
              Nonpacket)
          .Cases({"sk_storage_get", "task_storage_get", "inode_storage_get"},
                 Nonpacket)
          .Default(Unknown);
    }
    if (isa<CoreFieldAddrOp, CoreFieldLoadOp>(op))
      return pointer(v.getType()) ? Nonpacket : Scalar;
    if (pointer(v.getType()))
      return Unknown;
    if (n == "llvm.mlir.constant")
      return Scalar;
    // Arithmetic unrelated to a pointer is scalar; operations on pointer bits
    // lose provenance instead of establishing a new nonpacket address.
    unsigned result = Scalar;
    for (Value operand : op->getOperands())
      if (get(operand) & (Packet | Nonpacket | Unknown))
        result = Unknown;
    return result;
  }
  void solve() {
    for (auto root : programRoots)
      for (Value arg : root.getArguments())
        origins[arg] = pointer(arg.getType()) ? Nonpacket : Scalar;
    bool changed;
    do {
      changed = false;
      for (auto fn : closure) {
        for (Block &block : fn.getBody())
          for (Value arg : block.getArguments())
            if (&block != &entry.getBody().front())
              join(arg, derive(arg), changed);
        fn.walk([&](Operation *op) {
          for (Value v : op->getResults())
            join(v, derive(v), changed);
        });
      }
    } while (changed);
    // Unresolved cyclic components are unknown, then propagate that fact.
    for (auto fn : closure) {
      for (Block &b : fn.getBody())
        for (Value a : b.getArguments())
          if (!get(a))
            origins[a] = Unknown;
      fn.walk([&](Operation *op) {
        for (Value v : op->getResults())
          if (!get(v))
            origins[v] = Unknown;
      });
    }
    do {
      changed = false;
      for (auto fn : closure) {
        for (Block &b : fn.getBody())
          for (Value a : b.getArguments())
            if (&b != &entry.getBody().front())
              join(a, derive(a), changed);
        fn.walk([&](Operation *op) {
          for (Value v : op->getResults())
            join(v, derive(v), changed);
        });
      }
    } while (changed);
  }
  void memory(Operation *op, Value addr, bool write) {
    unsigned p = get(addr);
    if (p == Packet)
      effect(op, write ? "write.packet" : "read.packet");
    else if (p != Nonpacket)
      fail(op, "unknown address provenance");
  }
  void callFacts(Operation *op, StringRef callee, bool helper) {
    if (!(helper ? helpers : kfuncs).count(callee.str())) {
      fail(op, Twine("undeclared ") + (helper ? "helper '" : "kfunc '") +
                   callee + "'");
      return;
    }
    auto f = helper ? facts::helperFacts(callee) : facts::kfuncFacts(callee);
    if (!f) {
      fail(op, "unclassified call identity '" + callee + "'");
      return;
    }
    for (auto &e : f->effects)
      effect(op, e);
    if (helper && (callee == "send_signal" || callee == "send_signal_thread")) {
      auto sig =
          op->getNumOperands() ? integer(op->getOperand(0)) : std::nullopt;
      if (!sig || *sig == 9)
        effect(op, "kill");
    }
    if (helper && (callee == "sk_storage_get" || callee == "task_storage_get" ||
                   callee == "inode_storage_get")) {
      auto flags =
          op->getNumOperands() > 3 ? integer(op->getOperand(3)) : std::nullopt;
      auto create = lookupStorageFlag("create");
      if (!create) {
        fail(op, "storage create flag is absent from the UAPI table");
        return;
      }
      if (!flags || (*flags & *create))
        effect(op, "write.map");
    }
  }
  void verdict(Operation *op, StringRef family, StringRef value) {
    auto es = facts::verdictEffects(family, value);
    if (!es) {
      fail(op, "unclassified verdict '" + family + ":" + value + "'");
      return;
    }
    for (auto &e : *es)
      effect(op, e);
  }
  void check(Operation *op) {
    if (auto barrier = dyn_cast<LLVM::InlineAsmOp>(op))
      if (bpfmlir::scalarIdentity(barrier)) return;
    if (isa<LLVM::LifetimeStartOp, LLVM::LifetimeEndOp>(op)) {
      if (!cell(op->getOperand(0)))
        fail(op, "lifetime marker requires a resolved stack allocation");
      return;
    }
    if (auto h = dyn_cast<HelperCallOp>(op))
      return callFacts(op, h.getCallee(), true);
    if (auto k = dyn_cast<KfuncCallOp>(op))
      return callFacts(op, k.getCallee(), false);
    if (auto load = dyn_cast<LLVM::LoadOp>(op))
      return memory(op, load.getAddr(), false);
    if (auto store = dyn_cast<LLVM::StoreOp>(op))
      return memory(op, store.getAddr(), true);
    if (auto x = dyn_cast<LLVM::AtomicRMWOp>(op)) {
      memory(op, x.getPtr(), false);
      return memory(op, x.getPtr(), true);
    }
    if (auto x = dyn_cast<LLVM::AtomicCmpXchgOp>(op)) {
      memory(op, x.getPtr(), false);
      return memory(op, x.getPtr(), true);
    }
    if (auto x = dyn_cast<LLVM::MemcpyOp>(op)) {
      memory(op, x.getDst(), true);
      return memory(op, x.getSrc(), false);
    }
    if (auto x = dyn_cast<LLVM::MemmoveOp>(op)) {
      memory(op, x.getDst(), true);
      return memory(op, x.getSrc(), false);
    }
    if (auto x = dyn_cast<LLVM::MemsetOp>(op))
      return memory(op, x.getDst(), true);
    if (auto ret = dyn_cast<ReturnOp>(op)) {
      auto fn = ret->getParentOfType<LLVM::LLVMFuncOp>();
      std::string target;
      const bpfmlir::ProgramAttachInfo *row = nullptr;
      auto *k = fn.getSection()
                    ? bpfmlir::kindOfSection(*fn.getSection(), target, &row)
                    : nullptr;
      if (!k || k->name != ret.getKind() || !row) {
        fail(op, "unclassified verdict family");
        return;
      }
      SmallVector<StringRef> subset;
      return verdict(op, bpfmlir::verdictFamily(*row, subset), ret.getAction());
    }
    if (auto ret = dyn_cast<LLVM::ReturnOp>(op)) {
      auto fn = ret->getParentOfType<LLVM::LLVMFuncOp>();
      if (!llvm::is_contained(programRoots, fn) || ret.getNumOperands() == 0)
        return;
      std::string target;
      auto *k = fn.getSection()
                    ? bpfmlir::kindOfSection(*fn.getSection(), target)
                    : nullptr;
      if (!k) {
        fail(op, "unclassified integer return family");
        return;
      }
      std::string family = ("int." + k->name).str();
      std::string low = family + "." + target;
      bool bit = facts::table().verdicts.count(low + ":lsb0");
      if (bit)
        family = low;
      auto n = integer(ret.getOperand(0));
      if (n)
        verdict(op, family,
                bit ? ((*n & 1) ? "lsb1" : "lsb0") : (*n ? "nonzero" : "zero"));
      else {
        verdict(op, family, bit ? "lsb0" : "zero");
        verdict(op, family, bit ? "lsb1" : "nonzero");
      }
      return;
    }
    if (isa<CtxFieldStoreOp, TpBufferStoreOp>(op))
      return effect(op, "write.ctx");
    if (isa<CtxFieldLoadOp, TpBufferLoadOp>(op))
      return effect(op, "read.ctx");
    if (isa<CtxArgOp, KprobeArgOp, CoreFieldLoadOp>(op))
      return effect(op, "read.kernel");
    if (isa<CoreFieldAddrOp>(op))
      return effect(op, "read.kernel");
    StringRef n = op->getName().getStringRef();
    // This closed structural classifier is intentionally not a dialect
    // wildcard.
    static const llvm::StringSet<> pure = {"llvm.func",
                                           "llvm.mlir.constant",
                                           "llvm.mlir.zero",
                                           "llvm.mlir.undef",
                                           "llvm.mlir.poison",
                                           "llvm.mlir.addressof",
                                           "llvm.alloca",
                                           "llvm.getelementptr",
                                           "llvm.bitcast",
                                           "llvm.ptrtoint",
                                           "llvm.inttoptr",
                                           "llvm.add",
                                           "llvm.sub",
                                           "llvm.mul",
                                           "llvm.udiv",
                                           "llvm.sdiv",
                                           "llvm.urem",
                                           "llvm.srem",
                                           "llvm.and",
                                           "llvm.or",
                                           "llvm.xor",
                                           "llvm.shl",
                                           "llvm.lshr",
                                           "llvm.ashr",
                                           "llvm.icmp",
                                           "llvm.select",
                                           "llvm.trunc",
                                           "llvm.zext",
                                           "llvm.sext",
                                           "llvm.br",
                                           "llvm.cond_br",
                                           "llvm.switch",
                                           "llvm.call",
                                           "bpfabi.ctx_packet",
                                           "bpfabi.ctx_meta",
                                           "arith.constant",
                                           "arith.addi",
                                           "arith.subi",
                                           "arith.muli",
                                           "arith.divsi",
                                           "arith.divui",
                                           "arith.remsi",
                                           "arith.remui",
                                           "arith.andi",
                                           "arith.ori",
                                           "arith.xori",
                                           "arith.shli",
                                           "arith.shrsi",
                                           "arith.shrui",
                                           "arith.cmpi",
                                           "arith.extsi",
                                           "arith.extui",
                                           "arith.trunci",
                                           "arith.select",
                                           "bpfabi.core_enum_value",
                                           "bpfabi.core_exists",
                                           "bpfabi.core_field_offset"};
    if (pure.contains(n))
      return;
    fail(op, "untracked stage-3 operation '" + n + "'");
  }
  void run() {
    programRoots.insert(programRoots.begin(), entry);
    for (auto root : programRoots)
      visit(root);
    if (bad)
      return;
    solve();
    for (auto fn : closure)
      fn.walk([&](Operation *op) { check(op); });
  }
};
struct BPFABIVerifyEffectsPass
    : mlir::bpfabi::impl::BPFABIVerifyEffectsBase<BPFABIVerifyEffectsPass> {
  using BPFABIVerifyEffectsBase::BPFABIVerifyEffectsBase;
  void runOnOperation() override {
    ModuleOp module = getOperation();
    module->removeAttr(facts::kVerified);
    Attribute raw = module->getAttr(facts::kCertificates);
    if (!raw)
      return;
    auto records = dyn_cast<ArrayAttr>(raw);
    if (!records || records.empty()) {
      module.emitError("malformed stage-1 effect certificates");
      return signalPassFailure();
    }
    std::optional<::ebpf::Schema> schema;
    if (!schemaPath.empty()) {
      auto buffer = llvm::MemoryBuffer::getFile(schemaPath);
      if (!buffer) {
        module.emitError("bpfabi-verify-effects: cannot read schema: ")
            << buffer.getError().message();
        return signalPassFailure();
      }
      auto parsed = ::ebpf::Schema::parseJSON((*buffer)->getBuffer());
      if (!parsed) {
        module.emitError("bpfabi-verify-effects: invalid schema: ")
            << llvm::toString(parsed.takeError());
        return signalPassFailure();
      }
      schema = std::move(*parsed);
    }
    llvm::StringSet<> names;
    for (Attribute item : records) {
      auto d = dyn_cast<DictionaryAttr>(item);
      auto n = d ? d.getAs<StringAttr>("name") : StringAttr{};
      auto k = d ? d.getAs<StringAttr>("kind") : StringAttr{};
      auto a = d ? d.getAs<StringAttr>("attach") : StringAttr{};
      auto fn = n ? module.lookupSymbol<LLVM::LLVMFuncOp>(n.getValue())
                  : LLVM::LLVMFuncOp{};
      if (!d || d.size() != 8 || !n || !k || !a || !fn || fn.isExternal() ||
          !names.insert(n.getValue()).second) {
        module.emitError("malformed or unresolved stage-1 effect certificate");
        return signalPassFailure();
      }
      Checker checker(module, fn, n.getValue(), k.getValue(), a.getValue());
      if (!matchesForwardSection(fn, k.getValue(), a.getValue())) {
        module.emitError(
            "effect certificate program identity differs from stage-3 entry");
        return signalPassFailure();
      }
      if (!matchesSchemaBinding(schema ? schema->program(n.getValue())
                                       : nullptr,
                                k.getValue(), a.getValue())) {
        module.emitError(
            "effect certificate program binding differs from schema");
        return signalPassFailure();
      }
      Strings claimedClasses;
      for (StringRef key :
           {"effects", "access", "classes", "helpers", "kfuncs"}) {
        auto array = d.getAs<ArrayAttr>(key);
        Strings values;
        if (!array) {
          module.emitError("malformed effect certificate array");
          return signalPassFailure();
        }
        for (Attribute v : array) {
          auto s = dyn_cast<StringAttr>(v);
          if (!s || !values.insert(s.getValue().str()).second) {
            module.emitError("malformed or duplicate effect certificate token");
            return signalPassFailure();
          }
        }
        for (const auto &value : values) {
          bool valid =
              key == "effects"   ? facts::table().classes.count(value) != 0
              : key == "helpers" ? facts::helperFacts(value).has_value()
              : key == "kfuncs"  ? facts::kfuncFacts(value).has_value()
              : key == "classes"
                  ? llvm::any_of(facts::table().classes,
                                 [&](const auto &row) {
                                   return row.second.count(value) != 0;
                                 })
                  : facts::table().accessLabels.count(value) ||
                        (StringRef(value).starts_with("unclassified:") &&
                         StringRef(value).drop_front(13).contains('.'));
          if (!valid) {
            module.emitError("unknown effect certificate token: ") << value;
            return signalPassFailure();
          }
        }
        if (key == "effects")
          checker.effects = values;
        if (key == "helpers")
          checker.helpers = values;
        if (key == "kfuncs")
          checker.kfuncs = values;
        if (key == "classes")
          claimedClasses = values;
      }
      Strings actualClasses;
      for (auto &e : checker.effects) {
        const auto &tags = facts::table().classes.at(e);
        actualClasses.insert(tags.begin(), tags.end());
      }
      if (actualClasses != claimedClasses) {
        module.emitError("effect certificate class set differs");
        return signalPassFailure();
      }
      auto allSlots =
          module->getAttrOfType<DictionaryAttr>("ebpf.effect_tail_slots");
      auto slots =
          allSlots ? allSlots.getAs<ArrayAttr>(n.getValue()) : ArrayAttr{};
      if (checker.helpers.count("tail_call") && !slots) {
        module.emitError("missing captured tail-slot closure");
        return signalPassFailure();
      }
      llvm::StringSet<> slotNames;
      if (slots)
        for (Attribute slot : slots) {
          auto symbol = dyn_cast<StringAttr>(slot);
          auto slotFn =
              symbol ? module.lookupSymbol<LLVM::LLVMFuncOp>(symbol.getValue())
                     : LLVM::LLVMFuncOp{};
          std::string slotAttach;
          auto *slotKind =
              slotFn && slotFn.getSection()
                  ? bpfmlir::kindOfSection(*slotFn.getSection(), slotAttach)
                  : nullptr;
          if (!symbol || !slotFn || slotFn.isExternal() || !slotKind ||
              slotKind->name != k.getValue() ||
              !slotNames.insert(symbol.getValue()).second) {
            module.emitError("malformed captured tail-slot closure");
            return signalPassFailure();
          }
          if (slotFn != fn)
            checker.programRoots.push_back(slotFn);
        }
      checker.run();
      if (checker.bad)
        return signalPassFailure();
    }
    module->setAttr(facts::kVerified, UnitAttr::get(module.getContext()));
  }
};
} // namespace
