// Freeze source decision occurrences before expansion. Raw lowering must
// independently recover each alternative's dependencies, not copy them.
#include "bpf-mlir/Dialect/BPFABI/KernelABI.h"
#include "bpf-mlir/Dialect/EBPF/IR/EBPFDialect.h"
#include "bpf-mlir/Dialect/EBPF/Transforms/EffectSummary.h"
#include "bpf-mlir/Dialect/EBPF/Transforms/Passes.h"
#include "bpf-mlir/Support/ConnectRule.h"
#include "bpf-mlir/Support/DecisionFacts.h"
#include "bpf-mlir/Support/EffectFacts.h"
#include "bpf-mlir/Support/ProgramKinds.h"
#include "bpf-mlir/Target/EBPF/Schema.h"
#include "mlir/IR/Matchers.h"
#include "mlir/IR/SymbolTable.h"
#include "llvm/ADT/StringSwitch.h"
#include <memory>

namespace mlir::ebpf {
#define GEN_PASS_DEF_EBPFCAPTUREDECISIONS
#include "bpf-mlir/Dialect/EBPF/Transforms/Passes.h.inc"
} // namespace mlir::ebpf

using namespace mlir;
using namespace mlir::ebpf;
namespace d = bpfmlir::decisions;
namespace {
bool opted(ProgramOp p) {
  return p->hasAttr("effect_ceiling") || p->hasAttr("access_ceiling") ||
         p->hasAttr("decides_on");
}
bool injected(Attribute attr) {
  if (auto dict = dyn_cast<DictionaryAttr>(attr)) {
    for (NamedAttribute a : dict)
      if (d::reserved(a.getName()) || injected(a.getValue()))
        return true;
  } else if (auto array = dyn_cast<ArrayAttr>(attr)) {
    for (Attribute a : array)
      if (injected(a))
        return true;
  }
  return false;
}
bool scalarArithmetic(StringRef name) {
  return llvm::StringSwitch<bool>(name)
      .Cases({"arith.constant", "arith.addi", "arith.subi", "arith.muli"}, true)
      .Cases({"arith.divsi", "arith.divui", "arith.remsi", "arith.remui"}, true)
      .Cases({"arith.andi", "arith.ori", "arith.xori", "arith.shli"}, true)
      .Cases({"arith.shrui", "arith.shrsi", "arith.cmpi", "arith.select"}, true)
      .Cases({"arith.extui", "arith.extsi", "arith.trunci"}, true)
      .Cases({"arith.minsi", "arith.minui", "arith.maxsi", "arith.maxui"}, true)
      .Cases({"arith.index_cast", "arith.index_castui"}, true)
      .Default(false);
}
bool sourceSelection(StringRef name) {
  return llvm::StringSwitch<bool>(name)
      .Cases({"scf.if", "ebpf.if", "ebpf.kptr.check", "ebpf.kref.check",
              "ebpf.ref.check", "ebpf.sk.check", "ebpf.packet.check"},
             true)
      .Default(false);
}
std::optional<StringRef> pointee(Type type) {
  if (auto p = dyn_cast<KPtrType>(type))
    return p.getStructName();
  if (auto p = dyn_cast<KRefType>(type))
    return p.getStructName();
  if (auto p = dyn_cast<RcuPtrType>(type))
    return p.getStructName();
  if (auto p = dyn_cast<KAddrType>(type))
    return p.getStructName();
  return std::nullopt;
}
// This source analysis deliberately has no dependency on the old diagnostic
// string domain. Each producer supplies its own typed value channel.
struct SourceSlice {
  struct Context {
    Operation *owner;
    Context *parent = nullptr;
    llvm::DenseMap<Value, Value> actuals;
    llvm::DenseSet<Value> emptyFormals;
    llvm::DenseMap<Operation *, std::unique_ptr<Context>> calls;
    explicit Context(Operation *owner, Context *parent = nullptr)
        : owner(owner), parent(parent) {}
  };
  Builder &b;
  ProgramOp program;
  const ::ebpf::Schema *schema;
  d::Dependencies deps;
  llvm::DenseMap<Context *, llvm::DenseSet<Value>> seen;
  Context root;
  Context *start;
  bool bad = false;
  SourceSlice(Builder &b, ProgramOp program, const ::ebpf::Schema *schema,
              Context *context = nullptr)
      : b(b), program(program), schema(schema), root(program),
        start(context ? context : &root) {}
  StringRef mapSymbol(Value v, Context &context, unsigned depth = 0) {
    if (depth > 64)
      return {};
    if (auto arg = dyn_cast<BlockArgument>(v)) {
      if (arg.getOwner()->getParentOp() == context.owner && context.parent) {
        auto actual = context.actuals.find(v);
        if (actual != context.actuals.end())
          return mapSymbol(actual->second, *context.parent, depth + 1);
      }
      if (auto p = dyn_cast<ProgramOp>(arg.getOwner()->getParentOp())) {
        auto symbols = p.getMapSymbolsAttr();
        if (arg.getArgNumber() && symbols &&
            arg.getArgNumber() <= symbols.size())
          if (auto symbol =
                  dyn_cast<FlatSymbolRefAttr>(symbols[arg.getArgNumber() - 1]))
            return symbol.getValue();
      }
      Operation *parent = arg.getOwner()->getParentOp();
      if (isa<RefCheckOp>(parent) && arg.getArgNumber() == 0)
        return mapSymbol(parent->getOperand(0), context, depth + 1);
    }
    Operation *op = v.getDefiningOp();
    if (op && isa<MapLookupOp, MapLookupPercpuOp, StorageGetOp>(op))
      return mapSymbol(op->getOperand(0), context, depth + 1);
    return {};
  }
  void unknown(Operation *op, StringRef why) {
    if (!bad)
      op->emitError() << "ebpf-capture-decisions: " << why;
    bad = true;
  }
  void loopSelectors(LoopOp loop, Context &context) {
    loop.getBody().walk([&](Operation *term) {
      if (term->getParentOfType<LoopOp>() != loop)
        return;
      if (auto yield = dyn_cast<LoopYieldOp>(term)) {
        if (yield.getStop())
          value(yield.getStop(), context);
      } else if (isa<BreakOp, ContinueOp>(term)) {
        for (Operation *parent = term->getParentOp(); parent && parent != loop;
             parent = parent->getParentOp()) {
          if (!sourceSelection(parent->getName().getStringRef())) {
            unknown(parent, "unsupported source loop exit selector");
            return;
          }
          for (Value operand : parent->getOperands())
            value(operand, context);
        }
      }
    });
  }
  void loopValue(LoopOp loop, unsigned index, Context &context) {
    if (loop.getCallback()) {
      unknown(loop, "mutable callback result requires an explicit "
                    "reaching-definition contract");
      return;
    }
    if (loop.getBound())
      value(loop.getBound(), context);
    loopSelectors(loop, context);
    if (index >= loop.getInits().size()) {
      unknown(loop, "source loop result index differs");
      return;
    }
    value(loop.getInits()[index], context);
    loop.getBody().walk([&](Operation *term) {
      if (term->getParentOfType<LoopOp>() != loop)
        return;
      if (auto yield = dyn_cast<LoopYieldOp>(term)) {
        if (index >= yield.getValues().size()) {
          unknown(term, "source loop yield index differs");
          return;
        }
        value(yield.getValues()[index], context);
        if (yield.getStop())
          value(yield.getStop(), context);
      } else if (isa<BreakOp, ContinueOp>(term)) {
        if (index >= term->getNumOperands()) {
          unknown(term, "source loop exit index differs");
          return;
        }
        value(term->getOperand(index), context);
        for (Operation *parent = term->getParentOp(); parent && parent != loop;
             parent = parent->getParentOp()) {
          if (!sourceSelection(parent->getName().getStringRef())) {
            unknown(parent, "unsupported source loop exit selector");
            return;
          }
          for (Value operand : parent->getOperands())
            value(operand, context);
        }
      }
    });
  }
  void value(Value v) { value(v, *start); }
  void value(Value v, Context &context) {
    Operation *location = v.getDefiningOp();
    if (!location)
      location = cast<BlockArgument>(v).getOwner()->getParentOp();
    if (context.parent && location != context.owner &&
        !context.owner->isProperAncestor(location)) {
      value(v, *context.parent);
      return;
    }
    // Structured loop recurrence is a finite monotone set closure. Revisit no
    // value twice in the same call context; do not share this set across calls.
    if (!seen[&context].insert(v).second)
      return;
    if (auto arg = dyn_cast<BlockArgument>(v)) {
      if (arg.getOwner()->getParentOp() == context.owner &&
          arg.getOwner()->isEntryBlock()) {
        if (context.parent) {
          if (context.emptyFormals.count(v))
            return;
          auto actual = context.actuals.find(v);
          if (actual == context.actuals.end())
            unknown(context.owner, "missing source actual argument binding");
          else
            value(actual->second, *context.parent);
        }
      } else {
        Operation *parent = arg.getOwner()->getParentOp();
        if (auto loop = dyn_cast_or_null<LoopOp>(parent);
            loop && arg.getOwner()->isEntryBlock()) {
          if (loop.getBound())
            value(loop.getBound(), context);
          if (arg.getArgNumber())
            loopValue(loop, arg.getArgNumber() - 1, context);
        } else if (parent &&
                   sourceSelection(parent->getName().getStringRef()) &&
                   arg.getArgNumber() == 0 && parent->getNumOperands()) {
          value(parent->getOperand(0), context);
          if (parent->getName().getStringRef() == "ebpf.packet.check")
            for (Value operand : parent->getOperands())
              value(operand, context);
        } else
          unknown(program, "unsupported source region or call binding");
      }
    } else {
      auto result = cast<OpResult>(v);
      Operation *op = result.getOwner();
      StringRef name = op->getName().getStringRef();
      if (scalarArithmetic(name)) {
        for (Value operand : op->getOperands())
          value(operand, context);
      } else if (auto call = dyn_cast<CallOp>(op)) {
        auto callee = SymbolTable::lookupNearestSymbolFrom<SubprogramOp>(
            op, call.getCalleeAttr());
        bool recursive = false;
        for (Context *ancestor = &context; ancestor;
             ancestor = ancestor->parent)
          recursive |= ancestor->owner == callee.getOperation();
        if (!callee || recursive || callee.getBody().empty() ||
            callee.getBody().front().getNumArguments() !=
                call.getArgs().size()) {
          unknown(op, "unresolved or recursive source call binding");
        } else {
          auto &child = context.calls[op];
          if (!child) {
            child = std::make_unique<Context>(callee, &context);
            for (auto [formal, actual] : llvm::zip(
                     callee.getBody().front().getArguments(), call.getArgs()))
              child->actuals[formal] = actual;
          }
          bool found = false;
          callee.walk([&](ReturnOp ret) {
            if (ret->getParentOp() != callee)
              return;
            if (result.getResultNumber() >= ret->getNumOperands()) {
              unknown(ret, "source return arity differs");
              return;
            }
            found = true;
            value(ret->getOperand(result.getResultNumber()), *child);
          });
          if (!found)
            unknown(op, "source callee has no matching return");
        }
      } else if (auto loop = dyn_cast<LoopOp>(op)) {
        loopValue(loop, result.getResultNumber(), context);
      } else if (sourceSelection(name)) {
        if (op->getNumOperands() == 0 || op->getNumRegions() != 2) {
          unknown(op, "unsupported source selection shape");
        } else {
          for (Value operand : op->getOperands())
            value(operand, context);
          for (Region &region : op->getRegions()) {
            if (!region.hasOneBlock() || region.empty() ||
                region.front().empty() ||
                (region.front().back().getName().getStringRef() !=
                     "scf.yield" &&
                 region.front().back().getName().getStringRef() !=
                     "ebpf.yield" &&
                 region.front().back().getName().getStringRef() !=
                     "ebpf.if.yield") ||
                result.getResultNumber() >=
                    region.front().back().getNumOperands()) {
              unknown(op, "unsupported source selection yield");
              continue;
            }
            value(region.front().back().getOperand(result.getResultNumber()),
                  context);
          }
        }
      } else if (name == "ebpf.task.pid_tgid" || name == "ebpf.task.uid_gid" ||
                 name == "ebpf.task.current_btf" ||
                 name == "ebpf.task.current_raw" || name == "ebpf.random.u32") {
        StringRef callee =
            llvm::StringSwitch<StringRef>(name)
                .Case("ebpf.task.pid_tgid", "get_current_pid_tgid")
                .Case("ebpf.task.uid_gid", "get_current_uid_gid")
                .Case("ebpf.task.current_btf", "get_current_task_btf")
                .Case("ebpf.task.current_raw", "get_current_task")
                .Case("ebpf.random.u32", "get_prandom_u32")
                .Default("");
        deps.add(d::resultKey(b, "helper", callee, result.getResultNumber()));
      } else if (isa<MapLookupOp, MapLookupPercpuOp>(op)) {
        auto symbol = mapSymbol(op->getOperand(0), context);
        const ::ebpf::Map *decl = nullptr;
        if (schema)
          for (const auto &map : schema->maps())
            if (map.symbol == symbol)
              decl = &map;
        if (!decl || !decl->key ||
            !std::holds_alternative<::ebpf::IntType>(decl->key->v))
          unknown(op, "map lookup requires a declared scalar key");
        else {
          deps.add(d::resultKey(b, "helper",
                                isa<MapLookupOp>(op) ? "map_lookup_elem"
                                                     : "map_lookup_percpu_elem",
                                0));
          for (Value operand : op->getOperands())
            value(operand, context);
        }
      } else if (auto get = dyn_cast<StorageGetOp>(op)) {
        // Only a non-creating task_storage lookup owned by the current task:
        // its read is the helper result, the owner is get_current_task_btf.
        auto symbol = mapSymbol(get.getMap(), context);
        const ::ebpf::Map *decl = nullptr;
        if (schema)
          for (const auto &map : schema->maps())
            if (map.symbol == symbol)
              decl = &map;
        if (!decl || decl->kind != ::ebpf::MapKind::TaskStorage ||
            get.getCreateIfMissing() ||
            !get.getOwner().getDefiningOp<TaskCurrentBtfOp>())
          unknown(op, "storage lookup requires a non-creating task_storage lookup of the current task");
        else {
          deps.add(d::resultKey(b, "helper", "task_storage_get", 0));
          value(get.getMap(), context);
          value(get.getOwner(), context);
        }
      } else if (auto load = dyn_cast<RefFieldLoadOp>(op)) {
        // One declared integer field of a local-storage record value, named
        // by its path; the raw side finds the same field by offset and width.
        auto symbol = mapSymbol(op->getOperand(0), context);
        const ::ebpf::Map *decl = nullptr;
        if (schema)
          for (const auto &map : schema->maps())
            if (map.symbol == symbol)
              decl = &map;
        const ::ebpf::Field *field = nullptr;
        if (decl && decl->kind == ::ebpf::MapKind::TaskStorage && decl->value)
          if (const auto *ref = std::get_if<::ebpf::RecordRefType>(&decl->value->v))
            for (const auto &record : schema->records())
              if (record.symbol == ref->symbol)
                for (const auto &f : record.fields)
                  if (f.name == load.getField())
                    field = &f;
        const auto *type = field ? std::get_if<::ebpf::IntType>(&field->type.v) : nullptr;
        if (!type || !load.getResult().getType().isInteger(type->bits))
          unknown(op, "storage value read requires a declared integer field of a task_storage record");
        else {
          deps.add(d::memoryKey(b, "map", symbol, field->name));
          value(op->getOperand(0), context);
        }
      } else if (auto load = dyn_cast<RefLoadOp>(op)) {
        auto symbol = mapSymbol(op->getOperand(0), context);
        const ::ebpf::Map *decl = nullptr;
        if (schema)
          for (const auto &map : schema->maps())
            if (map.symbol == symbol)
              decl = &map;
        const auto *type = decl && decl->value
                               ? std::get_if<::ebpf::IntType>(&decl->value->v)
                               : nullptr;
        if (!type || !load.getResult().getType().isInteger(type->bits))
          unknown(op, "map value read requires a declared whole scalar cell");
        else {
          deps.add(d::memoryKey(b, "map", symbol));
          value(op->getOperand(0), context);
        }
      } else if (auto load = dyn_cast<GlobalLoadOp>(op)) {
        const auto *decl = schema ? schema->global(load.getName()) : nullptr;
        if (!decl || decl->isRecord() || decl->isKptr() ||
            (decl->isKaddr()
                 ? !isa<KAddrType>(load.getResult().getType())
                 : !load.getResult().getType().isInteger(decl->type.bits)))
          unknown(op, "global read requires a declared scalar cell");
        else
          deps.add(d::memoryKey(b, "global", load.getName()));
      } else if (name == "ebpf.ctx.field") {
        auto ctx = dyn_cast<ContextType>(op->getOperand(0).getType());
        const auto *kind =
            ctx ? bpfmlir::lookupProgramKind(ctx.getKind()) : nullptr;
        auto field = op->getAttrOfType<StringAttr>("field");
        if (!kind || !field || StringRef(kind->ctxStruct) == "-")
          unknown(op, "unsupported context field identity");
        else {
          deps.add(d::fieldKey(b, kind->ctxStruct, field.getValue()));
          value(op->getOperand(0), context);
        }
      } else if (name == "ebpf.ctx.arg" || name == "ebpf.kprobe.arg" ||
                 name == "ebpf.uprobe.arg") {
        auto index = op->getAttrOfType<IntegerAttr>(
            name == "ebpf.ctx.arg" ? "index" : "n");
        if (!index || index.getInt() < 0 || !op->getNumOperands())
          unknown(op, "unsupported source argument identity");
        else {
          auto ctx = dyn_cast<ContextType>(op->getOperand(0).getType());
          if (!ctx)
            unknown(op, "source argument has no typed entry context");
          else
            deps.add(d::argumentKey(b, ctx.getKind(), index.getInt()));
          value(op->getOperand(0), context);
        }
      } else if (name == "ebpf.kfield.load" || name == "ebpf.kfield.ptr" ||
                 name == "ebpf.kfield.strncmp") {
        auto structure = op->getNumOperands()
                             ? pointee(op->getOperand(0).getType())
                             : std::nullopt;
        auto field = op->getAttrOfType<StringAttr>("field");
        if (!structure || !field)
          unknown(op, "unresolved source kernel field identity");
        else {
          deps.add(d::fieldKey(b, *structure, field.getValue()));
          if (name == "ebpf.kfield.strncmp")
            deps.add(d::resultKey(b, "helper", "strncmp", 0));
          for (Value operand : op->getOperands())
            value(operand, context);
        }
      } else if (name == "ebpf.kernel.read_scalar" ||
                 name == "ebpf.kaddr.read") {
        bool payload = result.getResultNumber() ==
                       (name == "ebpf.kernel.read_scalar" ? 0u : 1u);
        if (payload) {
          deps.add(d::outputKey(b, "helper", "probe_read_kernel", 0));
          deps.add(
              d::outcomeKey(b, "helper", "probe_read_kernel", "output-write"));
          if (name == "ebpf.kernel.read_scalar")
            deps.add(d::resultKey(b, "helper", "probe_read_kernel", 0));
          else {
            auto structure = pointee(op->getOperand(0).getType());
            auto field = op->getAttrOfType<StringAttr>("field");
            if (!structure || !field)
              unknown(op, "unresolved source probe field payload");
            else
              deps.add(d::fieldKey(b, *structure, field.getValue()));
          }
        } else
          deps.add(d::resultKey(b, "helper", "probe_read_kernel", 0));
        for (Value operand : op->getOperands())
          value(operand, context);
      } else if (auto deny = dyn_cast<ConnectIPv4DenyOp>(op)) {
        // The three hook arguments, the fields the rule reads, and the
        // ordered steps of the rule derived from the reviewed prefix.
        auto prefix = bpfmlir::connect::parseIPv4Prefix(deny.getPrefix());
        std::optional<bpfmlir::connect::IPv6Prefix> prefix6;
        if (deny.getPrefix6())
          prefix6 = bpfmlir::connect::parseIPv6Prefix(*deny.getPrefix6());
        if (!prefix || deny.getPrefix6().has_value() != prefix6.has_value()) {
          unknown(op, "connect rule prefix does not parse");
        } else {
          for (int64_t index = 0; index < 3; ++index)
            deps.add(d::argumentKey(b, program.getKind(), index));
          deps.add(d::fieldKey(b, "socket", "type"));
          deps.add(d::fieldKey(b, "socket", "sk"));
          deps.add(d::fieldKey(b, "sock", "sk_protocol"));
          deps.add(d::fieldKey(b, "sockaddr", "sa_family"));
          deps.add(d::fieldKey(b, "sockaddr", "sa_data"));
          // The mapped path's bounded copy: its output bytes, the status it
          // tests and the write itself.
          if (deny.coversMapped()) {
            deps.add(d::outputKey(b, "helper", "probe_read_kernel", 0));
            deps.add(d::resultKey(b, "helper", "probe_read_kernel", 0));
            deps.add(d::outcomeKey(b, "helper", "probe_read_kernel", "output-write"));
          }
          const auto *read = bpfabi::lookupHelper("probe_read_kernel");
          deps.add(d::connectRuleKey(
              b, bpfmlir::connect::steps(*prefix,
                                         deny.coversNativeIPv6()
                                             ? bpfmlir::connect::Coverage::IPv4MappedIPv6
                                         : deny.coversMapped()
                                             ? bpfmlir::connect::Coverage::IPv4Mapped
                                             : bpfmlir::connect::Coverage::IPv4,
                                         read ? read->id : -1,
                                         prefix6 ? &*prefix6 : nullptr)));
          value(deny.getCtx(), context);
        }
      } else if (auto match = dyn_cast<FilePathMatchOp>(op)) {
        deps.add(d::filePathOriginKey(b));
        deps.add(d::resultKey(b, "kfunc", "bpf_path_d_path", 0));
        if (result.getResultNumber() == 1) {
          if (program.getKind() == "lsm_s")
            deps.add(d::exactExecPathKey(b, match.getLiteral()));
          deps.add(d::outputKey(b, "kfunc", "bpf_path_d_path", 1));
          deps.add(d::outcomeKey(b, "kfunc", "bpf_path_d_path", "output-write"));
        }
        value(match.getFile(), context);
      } else if (isa<TaskCommMatchOp>(op)) {
        deps.add(d::resultKey(b, "helper", "get_current_comm", 0));
        if (result.getResultNumber() == 1) {
          deps.add(d::outputKey(b, "helper", "get_current_comm", 0));
          deps.add(d::outcomeKey(b, "helper", "get_current_comm", "output-write"));
        }
      } else if (auto call = dyn_cast<KfuncCallOp>(op)) {
        if (!bpfmlir::effects::kfuncFacts(call.getCallee()))
          unknown(op, "unclassified source kfunc result");
        else {
          deps.add(d::resultKey(b, "kfunc", call.getCallee(),
                                result.getResultNumber()));
          for (Value operand : call.getArgs())
            value(operand, context);
        }
      } else if (name == "ebpf.packet.load" ||
                 name == "ebpf.packet.window_load") {
        deps.add(b.getDictionaryAttr(
            {b.getNamedAttr("tag", b.getStringAttr("packet"))}));
        for (Value operand : op->getOperands())
          value(operand, context);
      } else {
        unknown(op, "unsupported source dependency producer");
      }
    }
  }
};

// Source occurrences belong to the nearest synchronous callback or original
// callable. A frame is a call path, not a union over all callers of a function.
Operation *lexicalCallable(Operation *op) {
  for (Operation *p = op->getParentOp(); p; p = p->getParentOp())
    if (isa<ProgramOp, SubprogramOp>(p) ||
        (isa<LoopOp>(p) && p->hasAttr("callback")))
      return p;
  return nullptr;
}
struct SourceGraph {
  struct Callable {
    Operation *owner;
    DictionaryAttr id;
    SmallVector<Operation *> ops;
    SmallVector<Attribute> sites;
  };
  struct Frame {
    int64_t id;
    Callable *callable;
    Frame *parent;
    Operation *invocation;
    StringRef mode;
    ArrayAttr edges;
    std::unique_ptr<SourceSlice::Context> context;
  };
  Builder &b;
  ModuleOp module;
  ProgramOp entry;
  const ::ebpf::Schema *schema;
  llvm::DenseMap<Operation *, DictionaryAttr> sites;
  std::map<std::pair<std::string, int64_t>, std::unique_ptr<Callable>>
      callables;
  SmallVector<std::unique_ptr<Frame>> frames;
  SmallVector<std::tuple<Operation *, StringRef, Attribute>> annotations;
  bool bad = false;
  SourceGraph(Builder &b, ModuleOp module, ProgramOp entry,
              const ::ebpf::Schema *schema)
      : b(b), module(module), entry(entry), schema(schema) {
    for (Operation &owner : module.getBody()->getOperations()) {
      if (!isa<ProgramOp, SubprogramOp>(owner))
        continue;
      auto symbol =
          owner.getAttrOfType<StringAttr>(SymbolTable::getSymbolAttrName());
      int64_t ordinal = 0;
      owner.walk<WalkOrder::PreOrder>([&](Operation *op) {
        if (op != &owner)
          sites[op] = d::site(b, symbol.getValue(), ordinal++);
      });
    }
    add(entry, nullptr, nullptr, "", {});
  }
  void fail(Operation *op, Twine why) {
    if (!bad)
      op->emitError() << "ebpf-capture-decisions: " << why;
    bad = true;
  }
  Callable *info(Operation *owner) {
    DictionaryAttr id;
    if (isa<ProgramOp, SubprogramOp>(owner))
      id = d::callable(
          b, owner->getAttrOfType<StringAttr>(SymbolTable::getSymbolAttrName())
                 .getValue());
    else {
      auto site = sites.lookup(owner);
      if (!site) {
        fail(owner, "missing source callback site");
        return nullptr;
      }
      id = d::callable(b, site.getAs<StringAttr>("owner").getValue(),
                       site.getAs<IntegerAttr>("ordinal").getInt());
    }
    auto key = std::make_pair(id.getAs<StringAttr>("owner").getValue().str(),
                              id.getAs<IntegerAttr>("region").getInt());
    auto &stored = callables[key];
    if (stored)
      return stored.get();
    stored = std::make_unique<Callable>();
    stored->owner = owner;
    stored->id = id;
    owner->walk<WalkOrder::PreOrder>([&](Operation *op) {
      if (op == owner || lexicalCallable(op) != owner)
        return;
      stored->ops.push_back(op);
      stored->sites.push_back(sites.lookup(op));
    });
    annotations.emplace_back(owner, d::kCallable, id);
    return stored.get();
  }
  Frame *add(Operation *owner, Frame *parent, Operation *via, StringRef mode,
             SmallVector<Attribute> path) {
    Callable *callee = info(owner);
    if (!callee)
      return nullptr;
    for (Frame *p = parent; p; p = p->parent)
      if (p->callable->id == callee->id) {
        fail(via, "unsupported cyclic source invocation graph");
        return nullptr;
      }
    if (parent) {
      auto edge =
          b.getDictionaryAttr({b.getNamedAttr("site", sites.lookup(via)),
                               b.getNamedAttr("mode", b.getStringAttr(mode)),
                               b.getNamedAttr("target", callee->id)});
      path.push_back(edge);
      annotations.emplace_back(via, d::kCall, edge);
    }
    auto frame = std::make_unique<Frame>();
    frame->id = frames.size();
    frame->callable = callee;
    frame->parent = parent;
    frame->invocation = via;
    frame->mode = mode;
    frame->edges = b.getArrayAttr(path);
    frame->context = std::make_unique<SourceSlice::Context>(
        owner, parent ? parent->context.get() : nullptr);
    Frame *current = frame.get();
    frames.push_back(std::move(frame));
    if (parent) {
      auto &context = *current->context;
      if (auto call = dyn_cast<CallOp>(via)) {
        auto fn = cast<SubprogramOp>(owner);
        if (fn.getBody().front().getNumArguments() != call.getArgs().size())
          fail(via, "source actual/formal arity differs");
        else
          for (auto [formal, actual] :
               llvm::zip(fn.getBody().front().getArguments(), call.getArgs()))
            context.actuals[formal] = actual;
      } else if (auto loop = dyn_cast<LoopOp>(via)) {
        auto args = loop.getBody().front().getArguments();
        if (args.size() != loop.getInits().size() + 1)
          fail(via, "source callback arity differs");
        else {
          if (loop.getBound())
            context.actuals[args[0]] = loop.getBound();
          else
            context.emptyFormals.insert(args[0]);
          for (unsigned i = 1; i < args.size(); ++i)
            context.actuals[args[i]] = loop.getInits()[i - 1];
        }
      } else if (isa<TailCallOp>(via)) {
        auto prog = cast<ProgramOp>(owner);
        auto args = prog.getBody().front().getArguments();
        if (args.empty())
          fail(via, "source tail entry has no context");
        else {
          context.actuals[args[0]] = via->getOperand(0);
          for (Value map : args.drop_front())
            context.emptyFormals.insert(map);
        }
      }
    }
    for (Operation *op : callee->ops) {
      if (auto call = dyn_cast<CallOp>(op)) {
        auto target = SymbolTable::lookupNearestSymbolFrom<SubprogramOp>(
            op, call.getCalleeAttr());
        if (!target)
          fail(op, "unresolved source direct callee");
        else
          add(target, current, op, "call", path);
      } else if (auto loop = dyn_cast<LoopOp>(op); loop && loop.getCallback()) {
        add(op, current, op, "bpf_loop", path);
      } else if (isa<TailCallOp>(op)) {
        if (!isa<ProgramOp>(callee->owner) ||
            op->getParentOp() != callee->owner) {
          fail(op,
               "source tail control requires a top-level program terminator");
          continue;
        }
        auto prog = op->getParentOfType<ProgramOp>();
        auto map = dyn_cast<BlockArgument>(op->getOperand(1));
        APInt index;
        const ::ebpf::Map *decl = nullptr;
        if (schema && prog && map &&
            map.getOwner() == &prog.getBody().front() &&
            map.getArgNumber() > 0) {
          auto symbols = prog.getMapSymbolsAttr();
          if (symbols && map.getArgNumber() - 1 < symbols.size()) {
            auto symbol =
                dyn_cast<FlatSymbolRefAttr>(symbols[map.getArgNumber() - 1]);
            if (symbol)
              for (const auto &m : schema->maps())
                if (m.symbol == symbol.getValue())
                  decl = &m;
          }
        }
        if (!decl || !matchPattern(op->getOperand(2), m_ConstantInt(&index)) ||
            index.getActiveBits() > 32) {
          fail(op, "tail origin requires one fixed declared slot");
          continue;
        }
        Operation *target = nullptr;
        for (const auto &slot : decl->slots)
          if (slot.index == index.getZExtValue())
            target = module.lookupSymbol<ProgramOp>(slot.program);
        if (!target)
          fail(op, "fixed source tail slot is absent");
        else
          add(target, current, op, "tail", path);
      }
    }
    return current;
  }
  ArrayAttr callableRecords() {
    SmallVector<Attribute> out;
    for (auto &[id, callable] : callables)
      out.push_back(b.getDictionaryAttr(
          {b.getNamedAttr("id", callable->id),
           b.getNamedAttr("sites", b.getArrayAttr(callable->sites))}));
    return b.getArrayAttr(out);
  }
  ArrayAttr frameRecords() {
    SmallVector<Attribute> out;
    for (const auto &frame : frames)
      out.push_back(b.getDictionaryAttr(
          {b.getNamedAttr("id", b.getI64IntegerAttr(frame->id)),
           b.getNamedAttr("root", entry.getSymNameAttr()),
           b.getNamedAttr("edges", frame->edges)}));
    return b.getArrayAttr(out);
  }
};
void controls(SourceSlice &slice, Operation *op, SourceGraph::Frame &frame) {
  for (Operation *parent = op->getParentOp();
       parent && parent != frame.callable->owner;
       parent = parent->getParentOp()) {
    StringRef name = parent->getName().getStringRef();
    if (sourceSelection(name)) {
      for (Value operand : parent->getOperands())
        slice.value(operand, *frame.context);
    } else if (auto loop = dyn_cast<LoopOp>(parent)) {
      if (loop.getUnroll()) {
        slice.unknown(parent, "unrolled enforcing source decisions need a "
                              "separate clone contract");
        return;
      }
      if (loop.getBound())
        slice.value(loop.getBound(), *frame.context);
      slice.loopSelectors(loop, *frame.context);
    } else if (isa<TailCallOp>(parent)) {
      slice.deps.add(d::outcomeKey(slice.b, "helper", "tail_call", "failure"));
      for (Value operand : parent->getOperands())
        slice.value(operand, *frame.context);
    } else {
      slice.unknown(parent, "unsupported source controlling region");
      return;
    }
  }
}
struct EBPFCaptureDecisionsPass
    : mlir::ebpf::impl::EBPFCaptureDecisionsBase<EBPFCaptureDecisionsPass> {
  using EBPFCaptureDecisionsBase::EBPFCaptureDecisionsBase;
  void runOnOperation() override {
    ModuleOp module = getOperation();
    bool bad = false;
    module.walk([&](Operation *op) {
      if (injected(op->getAttrDictionary())) {
        op->emitError(
            "ebpf-capture-decisions: source cannot supply decision evidence");
        bad = true;
      }
    });
    if (bad)
      return signalPassFailure();
    SmallVector<ProgramOp> programs;
    for (ProgramOp p : module.getOps<ProgramOp>())
      if (opted(p))
        programs.push_back(p);
    if (programs.empty())
      return;
    llvm::sort(programs, [](ProgramOp a, ProgramOp b) {
      return a.getSymName() < b.getSymName();
    });
    Builder b(module.getContext());
    std::optional<::ebpf::Schema> schema;
    if (failed(loadEffectSchema(module, schemaPath, "ebpf-capture-decisions",
                                schema)))
      return signalPassFailure();
    SmallVector<Attribute> records;
    SmallVector<std::pair<Operation *, DictionaryAttr>> origins;
    SmallVector<std::tuple<Operation *, StringRef, Attribute>> annotations;
    for (ProgramOp p : programs) {
      SourceGraph graph(b, module, p, schema ? &*schema : nullptr);
      if (graph.bad)
        return signalPassFailure();
      SmallVector<Attribute> captured;
      for (const auto &frame : graph.frames) {
        auto decisions =
            programDecisions(frame->callable->owner, "ebpf-capture-decisions");
        if (failed(decisions))
          return signalPassFailure();
        ProgramOp identity = dyn_cast<ProgramOp>(frame->callable->owner);
        if (!identity)
          identity = p;
        const auto *attach = bpfmlir::lookupProgramAttach(
            identity.getKind(), identity.getAttachValue(),
            identity.getAttachFlags());
        if (!attach) {
          p.emitError("ebpf-capture-decisions: unresolved program identity");
          return signalPassFailure();
        }
        SmallVector<StringRef> subset;
        StringRef family = bpfmlir::verdictFamily(*attach, subset);
        for (const Decision &decision : *decisions) {
          Operation *op = decision.op;
          if (lexicalCallable(op) != frame->callable->owner)
            continue;
          auto verdict = dyn_cast<VerdictOp>(op);
          auto branch = dyn_cast<VerdictIfOp>(op);
          auto store = dyn_cast<CtxFieldStoreOp>(op);
          auto ret = dyn_cast<ReturnOp>(op);
          auto signal = dyn_cast<TaskSendSignalOp>(op);
          auto threadSignal = dyn_cast<TaskSendSignalThreadOp>(op);
          auto prior = dyn_cast<PreservePriorOp>(op);
          auto kfunc = dyn_cast<KfuncCallOp>(op);
          if (!verdict && !branch && !store && !ret && !signal &&
              !threadSignal && !kfunc && !prior) {
            op->emitError(
                "ebpf-capture-decisions: unsupported source decision contract");
            return signalPassFailure();
          }
          SourceSlice slice{b, p, schema ? &*schema : nullptr,
                            frame->context.get()};
          if (prior || isa<PreservePriorOp>(p.getBody().front().front()))
            slice.deps.add(d::argumentKey(b, p.getKind(), d::priorVerdictSlot(p.getKind(), p.getAttach().value_or("")).value_or(1)));
          for (Value v : op->getOperands())
            slice.value(v);
          controls(slice, op, *frame);
          for (auto *child = frame.get(); child->parent;
               child = child->parent) {
            controls(slice, child->invocation, *child->parent);
            if (child->mode == "bpf_loop") {
              auto loop = cast<LoopOp>(child->invocation);
              if (loop.getBound())
                slice.value(loop.getBound(), *child->parent->context);
              slice.loopSelectors(loop, *child->context);
              slice.deps.add(d::outcomeKey(b, "helper", "loop", "callback"));
            } else if (child->mode == "tail")
              for (Value operand : child->invocation->getOperands())
                slice.value(operand, *child->parent->context);
          }
          if (slice.bad)
            return signalPassFailure();
          SmallVector<Attribute> alternatives;
          auto addSink = [&](StringRef role, DictionaryAttr sink) {
            alternatives.push_back(b.getDictionaryAttr(
                {b.getNamedAttr("role", b.getStringAttr(role)),
                 b.getNamedAttr("sink", sink),
                 b.getNamedAttr("count", b.getI64IntegerAttr(1)),
                 b.getNamedAttr("deps", slice.deps.array(b))}));
          };
          auto addAlternative = [&](StringRef role, Attribute action) {
            addSink(role,
                    b.getDictionaryAttr(
                        {b.getNamedAttr("form", b.getStringAttr("verdict")),
                         b.getNamedAttr("family", b.getStringAttr(family)),
                         b.getNamedAttr("action", action)}));
          };
          auto exactFileOpenAction = [&]() {
            if (!ret || !isa<PreservePriorOp>(p.getBody().front().front()) ||
                !d::isI32VerdictSelect(ret.getValue()))
              return false;
            auto *select = ret.getValue().getDefiningOp();
            APInt deny, allow;
            return matchPattern(select->getOperand(1), m_ConstantInt(&deny)) &&
                   matchPattern(select->getOperand(2), m_ConstantInt(&allow)) &&
                   deny.isAllOnes() && allow.isZero();
          };
          if (prior)
            addSink("only", b.getDictionaryAttr({
                b.getNamedAttr("form", b.getStringAttr("prior-forward"))}));
          else if (verdict)
            addAlternative("only", verdict->getAttr("action"));
          else if (branch) {
            addAlternative("then", branch->getAttr("then_action"));
            addAlternative("else", branch->getAttr("else_action"));
          } else if (store) {
            const auto *kind = bpfmlir::lookupProgramKind(identity.getKind());
            const auto *field = kind ? bpfabi::lookupStructField(
                                           kind->ctxStruct, store.getField())
                                     : nullptr;
            if (!field) {
              op->emitError(
                  "ebpf-capture-decisions: unresolved context write layout");
              return signalPassFailure();
            }
            addSink(
                "only",
                b.getDictionaryAttr(
                    {b.getNamedAttr("form", b.getStringAttr("context-write")),
                     b.getNamedAttr("structure",
                                    b.getStringAttr(kind->ctxStruct)),
                     b.getNamedAttr("path", store.getFieldAttr()),
                     b.getNamedAttr("width", b.getI64IntegerAttr(
                                                 store.getValue()
                                                     .getType()
                                                     .getIntOrFloatBitWidth() /
                                                 8))}));
          } else if (ret && identity.getKind() == "lsm" &&
                     identity.getAttachValue() == "file_open" &&
                     !identity.getSleepable() && exactFileOpenAction()) {
            addSink("only", b.getDictionaryAttr({
                b.getNamedAttr("form", b.getStringAttr("file-open-deny"))}));
          } else if (ret) {
            std::string integerFamily = ("int." + identity.getKind()).str();
            std::string lowBit =
                integerFamily + "." + identity.getAttachValue().str();
            bool bit =
                bpfmlir::effects::table().verdicts.count(lowBit + ":lsb0");
            if (bit)
              integerFamily = lowBit;
            APInt constant;
            std::set<std::string> classes;
            if (matchPattern(ret.getValue(), m_ConstantInt(&constant)))
              classes.insert(bit ? (constant[0] ? "lsb1" : "lsb0")
                                 : (constant.isZero() ? "zero" : "nonzero"));
            else
              classes = bit ? std::set<std::string>{"lsb0", "lsb1"}
                            : std::set<std::string>{"nonzero", "zero"};
            SmallVector<StringRef> values;
            for (const auto &c : classes) {
              if (!bpfmlir::effects::verdictEffects(integerFamily, c)) {
                op->emitError("ebpf-capture-decisions: unresolved integer "
                              "return contract");
                return signalPassFailure();
              }
              values.push_back(c);
            }
            addSink(
                "only",
                b.getDictionaryAttr(
                    {b.getNamedAttr("form", b.getStringAttr("integer-return")),
                     b.getNamedAttr("family", b.getStringAttr(integerFamily)),
                     b.getNamedAttr("classes", b.getStrArrayAttr(values))}));
          } else {
            StringRef callee = signal         ? "send_signal"
                               : threadSignal ? "send_signal_thread"
                                              : kfunc.getCallee();
            SmallVector<StringRef> effects;
            for (const auto &effect : decision.effects)
              effects.push_back(effect);
            addSink(
                "only",
                b.getDictionaryAttr(
                    {b.getNamedAttr(
                         "form", b.getStringAttr(kfunc ? "kfunc" : "helper")),
                     b.getNamedAttr("callee", b.getStringAttr(callee)),
                     b.getNamedAttr("effects", b.getStrArrayAttr(effects))}));
          }
          captured.push_back(b.getDictionaryAttr(
              {b.getNamedAttr("frame", b.getI64IntegerAttr(frame->id)),
               b.getNamedAttr("site", graph.sites.lookup(op)),
               b.getNamedAttr("source_op",
                              b.getStringAttr(op->getName().getStringRef())),
               b.getNamedAttr("alternatives", b.getArrayAttr(alternatives))}));
          origins.emplace_back(op, graph.sites.lookup(op));
        }
      }
      records.push_back(b.getDictionaryAttr(
          {b.getNamedAttr("internal_version", b.getI64IntegerAttr(1)),
           b.getNamedAttr("entry", p.getSymNameAttr()),
           b.getNamedAttr("kind", b.getStringAttr(p.getKind())),
           b.getNamedAttr("attach", b.getStringAttr(p.getAttachValue())),
           b.getNamedAttr("table_version",
                          b.getI64IntegerAttr(effectTableVersion())),
           b.getNamedAttr("table_sha256", b.getStringAttr(effectTableSHA256())),
           b.getNamedAttr("callables", graph.callableRecords()),
           b.getNamedAttr("frames", graph.frameRecords()),
           b.getNamedAttr("decisions", b.getArrayAttr(captured))}));
      annotations.append(graph.annotations.begin(), graph.annotations.end());
    }
    for (auto [op, site] : origins)
      op->setAttr(d::kOrigin, site);
    for (auto [op, name, value] : annotations)
      op->setAttr(name, value);
    module->setAttr(d::kCertificates, b.getArrayAttr(records));
  }
};
} // namespace
