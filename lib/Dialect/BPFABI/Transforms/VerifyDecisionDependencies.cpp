// Re-derive data and control dependencies from raw stage-3 operations.
// Correspondence tags identify an expected occurrence, never its dependencies.
#include "bpf-mlir/Dialect/BPFABI/IR/BPFABIDialect.h"
#include "bpf-mlir/Dialect/BPFABI/KernelABI.h"
#include "bpf-mlir/Dialect/BPFABI/Transforms/Passes.h"
#include "bpf-mlir/Support/ConnectRule.h"
#include "bpf-mlir/Support/DecisionFacts.h"
#include "bpf-mlir/Support/EffectFacts.h"
#include "bpf-mlir/Support/ProgramKinds.h"
#include "bpf-mlir/Support/ScalarIdentity.h"
#include "bpf-mlir/Target/EBPF/Schema.h"
#include "mlir/Dialect/ControlFlow/IR/ControlFlowOps.h"
#include "mlir/IR/Dominance.h"
#include "mlir/IR/Matchers.h"
#include "mlir/IR/SymbolTable.h"
#include "mlir/Interfaces/ControlFlowInterfaces.h"
#include "mlir/Interfaces/DataLayoutInterfaces.h"
#include "llvm/ADT/DenseSet.h"
#include "llvm/ADT/ScopeExit.h"
#include "llvm/ADT/StringSwitch.h"
#include "llvm/Support/Error.h"
#include "llvm/Support/MathExtras.h"
#include "llvm/Support/MemoryBuffer.h"
#include <csignal>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <tuple>

namespace mlir::bpfabi {
#define GEN_PASS_DEF_BPFABIVERIFYDECISIONS
#include "bpf-mlir/Dialect/BPFABI/Transforms/Passes.h.inc"
} // namespace mlir::bpfabi
using namespace mlir;
using namespace mlir::bpfabi;
namespace d = bpfmlir::decisions;
namespace e = bpfmlir::effects;
namespace {
using Site = std::pair<std::string, int64_t>;
using Callable = std::pair<std::string, int64_t>;
using Occurrence = std::tuple<int64_t, Site, std::string>;
StringRef text(DictionaryAttr record, StringRef field) {
  if (!record)
    return {};
  auto value = record.getAs<StringAttr>(field);
  return value ? value.getValue() : StringRef{};
}
int64_t number(DictionaryAttr record, StringRef field) {
  if (!record)
    return -2;
  auto value = record.getAs<IntegerAttr>(field);
  return value ? value.getInt() : -2;
}
bool keys(DictionaryAttr record, std::initializer_list<StringRef> fields) {
  if (!record || record.size() != fields.size())
    return false;
  return llvm::all_of(fields,
                      [&](StringRef name) { return !!record.get(name); });
}
bool integerField(DictionaryAttr record, StringRef name, int64_t minimum = 0) {
  if (!record)
    return false;
  auto n = record.getAs<IntegerAttr>(name);
  return n && n.getType().isInteger(64) && n.getInt() >= minimum;
}
bool stringField(DictionaryAttr record, StringRef name,
                 bool allowEmpty = false) {
  if (!record)
    return false;
  auto s = record.getAs<StringAttr>(name);
  return s && (allowEmpty || !s.getValue().empty());
}
bool strings(ArrayAttr values, bool allowEmpty = true) {
  if (!values || (!allowEmpty && values.empty()))
    return false;
  StringRef previous;
  bool first = true;
  for (Attribute attr : values) {
    auto s = dyn_cast<StringAttr>(attr);
    if (!s || s.getValue().empty() || (!first && previous >= s.getValue()))
      return false;
    first = false;
    previous = s.getValue();
  }
  return true;
}
bool site(DictionaryAttr record) {
  return keys(record, {"owner", "ordinal"}) && stringField(record, "owner") &&
         integerField(record, "ordinal");
}
Site siteID(DictionaryAttr record) {
  return {text(record, "owner").str(), number(record, "ordinal")};
}
bool callable(DictionaryAttr record) {
  return keys(record, {"owner", "region"}) && stringField(record, "owner") &&
         integerField(record, "region", -1);
}
Callable callableID(DictionaryAttr record) {
  return {text(record, "owner").str(), number(record, "region")};
}
bool dependency(DictionaryAttr record, Builder &b) {
  if (!stringField(record, "tag"))
    return false;
  StringRef tag = text(record, "tag");
  if (tag == "packet")
    return keys(record, {"tag"});
  if (tag == "path-origin")
    return record == d::filePathOriginKey(b);
  if (tag == "connect-ipv4-rule")
    return keys(record, {"tag", "steps"}) && stringField(record, "steps");
  if (tag == "exec-path-exact") {
    StringRef literal = text(record, "literal");
    return keys(record, {"tag", "literal"}) &&
           literal.starts_with("/") && literal.size() <= 63 &&
           !literal.contains('\0');
  }
  if (tag == "field")
    return keys(record, {"tag", "structure", "path", "access"}) &&
           stringField(record, "structure") && stringField(record, "path") &&
           stringField(record, "access") &&
           d::fieldKey(b, text(record, "structure"), text(record, "path")) ==
               record;
  if (tag == "argument")
    return keys(record, {"tag", "family", "index"}) &&
           stringField(record, "family") && integerField(record, "index") &&
           bpfmlir::lookupProgramKind(text(record, "family"));
  if (tag == "memory")
    return keys(record, {"tag", "space", "symbol", "cell"}) &&
           (text(record, "space") == "map" ||
            text(record, "space") == "global") &&
           stringField(record, "symbol") && stringField(record, "cell", true);
  if (tag != "result" && tag != "output" && tag != "outcome")
    return false;
  StringRef last = tag == "result"   ? "index"
                   : tag == "output" ? "argument"
                                     : "role";
  if (!keys(record, {"tag", "api", "callee", last}) ||
      !stringField(record, "callee"))
    return false;
  StringRef api = text(record, "api"), callee = text(record, "callee");
  if (api != "helper" && api != "kfunc")
    return false;
  if (api == "helper" ? !e::helperFacts(callee) : !e::kfuncFacts(callee))
    return false;
  if (tag == "result")
    return integerField(record, "index") && number(record, "index") == 0;
  if (tag == "output") {
    if (api == "kfunc" && callee == "bpf_path_d_path")
      return integerField(record, "argument", 1) &&
             number(record, "argument") == 1;
    const auto *abi = api == "helper" ? lookupHelper(callee) : nullptr;
    return integerField(record, "argument") && abi &&
           static_cast<uint64_t>(number(record, "argument")) < abi->numArgs;
  }
  if (api == "kfunc")
    return callee == "bpf_path_d_path" &&
           text(record, "role") == "output-write";
  return stringField(record, "role") && api == "helper" &&
         (((callee == "probe_read_kernel" || callee == "probe_read_user" ||
            callee == "get_current_comm") &&
           text(record, "role") == "output-write") ||
          (callee == "tail_call" && text(record, "role") == "failure") ||
          (callee == "loop" && text(record, "role") == "callback"));
}
bool dependencies(ArrayAttr records, Builder &b) {
  if (!records)
    return false;
  std::string previous;
  bool first = true;
  for (Attribute attr : records) {
    auto dict = dyn_cast<DictionaryAttr>(attr);
    if (!dict || !dependency(dict, b))
      return false;
    std::string order = d::keyOrder(dict);
    if (!first && previous >= order)
      return false;
    first = false;
    previous = std::move(order);
  }
  return true;
}
bool sink(DictionaryAttr record) {
  if (!stringField(record, "form"))
    return false;
  StringRef form = text(record, "form");
  if (form == "prior-forward" || form == "file-open-deny")
    return keys(record, {"form"});
  if (form == "verdict")
    return keys(record, {"form", "family", "action"}) &&
           stringField(record, "family") && stringField(record, "action") &&
           !!e::verdictEffects(text(record, "family"), text(record, "action"));
  if (form == "integer-return") {
    auto classes = record.getAs<ArrayAttr>("classes");
    if (!keys(record, {"form", "family", "classes"}) ||
        !text(record, "family").starts_with("int.") || !strings(classes, false))
      return false;
    return llvm::all_of(classes, [&](Attribute value) {
      return !!e::verdictEffects(text(record, "family"),
                                 cast<StringAttr>(value).getValue());
    });
  }
  if (form == "context-write")
    return keys(record, {"form", "structure", "path", "width"}) &&
           stringField(record, "structure") && stringField(record, "path") &&
           integerField(record, "width", 1) &&
           (number(record, "width") == 1 || number(record, "width") == 2 ||
            number(record, "width") == 4 || number(record, "width") == 8);
  if (form != "helper" && form != "kfunc")
    return false;
  if (!keys(record, {"form", "callee", "effects"}) ||
      !stringField(record, "callee") ||
      !strings(record.getAs<ArrayAttr>("effects"), false))
    return false;
  auto facts = form == "helper" ? e::helperFacts(text(record, "callee"))
                                : e::kfuncFacts(text(record, "callee"));
  if (!facts)
    return false;
  for (Attribute attr : record.getAs<ArrayAttr>("effects")) {
    auto it = e::table().classes.find(cast<StringAttr>(attr).getValue().str());
    if (it == e::table().classes.end() || !it->second.count("enforce"))
      return false;
  }
  return true;
}
struct Expected {
  DictionaryAttr sink;
  ArrayAttr deps;
  StringRef sourceOp;
};
struct Certificate {
  StringRef entry, kind, attach;
  std::map<Callable, std::set<Site>> callables;
  std::map<int64_t, ArrayAttr> frames;
  std::map<int64_t, Callable> frameCallable;
  std::map<Occurrence, Expected> expected;
};
LogicalResult parseCertificate(ModuleOp module, DictionaryAttr record,
                               Certificate &out) {
  Builder b(module.getContext());
  auto fail = [&]() -> LogicalResult {
    return module.emitError(
        "bpfabi-verify-decisions: malformed decision certificate");
  };
  if (!keys(record,
            {"internal_version", "entry", "kind", "attach", "table_version",
             "table_sha256", "callables", "frames", "decisions"}) ||
      !integerField(record, "internal_version", 1) ||
      number(record, "internal_version") != 1 ||
      !stringField(record, "entry") || !stringField(record, "kind") ||
      !stringField(record, "attach", true) ||
      !integerField(record, "table_version", 1) ||
      number(record, "table_version") != e::table().version ||
      text(record, "table_sha256") != e::table().sha256 ||
      !record.getAs<ArrayAttr>("callables") ||
      !record.getAs<ArrayAttr>("frames") ||
      !record.getAs<ArrayAttr>("decisions"))
    return fail();
  out.entry = text(record, "entry");
  out.kind = text(record, "kind");
  out.attach = text(record, "attach");
  if (!bpfmlir::lookupProgramKind(out.kind))
    return fail();
  std::optional<Callable> previousCallable;
  for (Attribute attr : record.getAs<ArrayAttr>("callables")) {
    auto spec = dyn_cast<DictionaryAttr>(attr);
    if (!keys(spec, {"id", "sites"}) ||
        !callable(spec.getAs<DictionaryAttr>("id")) ||
        !spec.getAs<ArrayAttr>("sites"))
      return fail();
    auto id = callableID(spec.getAs<DictionaryAttr>("id"));
    if (previousCallable && *previousCallable >= id)
      return fail();
    previousCallable = id;
    auto &sites = out.callables[id];
    std::optional<Site> previousSite;
    for (Attribute s : spec.getAs<ArrayAttr>("sites")) {
      auto value = dyn_cast<DictionaryAttr>(s);
      if (!site(value))
        return fail();
      auto sid = siteID(value);
      if (sid.first != id.first || (previousSite && *previousSite >= sid))
        return fail();
      previousSite = sid;
      sites.insert(sid);
    }
  }
  if (!out.callables.count({out.entry.str(), -1}))
    return fail();
  int64_t nextFrame = 0;
  llvm::DenseSet<Attribute> paths;
  for (Attribute attr : record.getAs<ArrayAttr>("frames")) {
    auto frame = dyn_cast<DictionaryAttr>(attr);
    if (!keys(frame, {"id", "root", "edges"}) || !integerField(frame, "id") ||
        number(frame, "id") != nextFrame++ ||
        text(frame, "root") != out.entry || !frame.getAs<ArrayAttr>("edges"))
      return fail();
    auto edges = frame.getAs<ArrayAttr>("edges");
    // Attribute pointer identity is used only for duplicate detection, not
    // order.
    if (!paths.insert(edges).second)
      return fail();
    Callable current{out.entry.str(), -1};
    std::set<Callable> ancestors{current};
    for (Attribute a : edges) {
      auto edge = dyn_cast<DictionaryAttr>(a);
      if (!keys(edge, {"site", "mode", "target"}) ||
          !site(edge.getAs<DictionaryAttr>("site")) ||
          !callable(edge.getAs<DictionaryAttr>("target")))
        return fail();
      StringRef mode = text(edge, "mode");
      if (mode != "call" && mode != "bpf_loop" && mode != "tail")
        return fail();
      if (!out.callables[current].count(
              siteID(edge.getAs<DictionaryAttr>("site"))))
        return fail();
      current = callableID(edge.getAs<DictionaryAttr>("target"));
      if (!out.callables.count(current) || !ancestors.insert(current).second)
        return fail();
    }
    if (number(frame, "id") == 0 && !edges.empty())
      return fail();
    out.frames[number(frame, "id")] = edges;
    out.frameCallable[number(frame, "id")] = current;
  }
  if (out.frames.empty())
    return fail();
  std::optional<std::pair<int64_t, Site>> previousDecision;
  for (Attribute attr : record.getAs<ArrayAttr>("decisions")) {
    auto decision = dyn_cast<DictionaryAttr>(attr);
    if (!keys(decision, {"frame", "site", "source_op", "alternatives"}) ||
        !integerField(decision, "frame") ||
        !site(decision.getAs<DictionaryAttr>("site")) ||
        !stringField(decision, "source_op") ||
        !decision.getAs<ArrayAttr>("alternatives"))
      return fail();
    int64_t frame = number(decision, "frame");
    Site id = siteID(decision.getAs<DictionaryAttr>("site"));
    auto order = std::make_pair(frame, id);
    if (!out.frames.count(frame) ||
        !out.callables[out.frameCallable[frame]].count(id) ||
        (previousDecision && *previousDecision >= order))
      return fail();
    previousDecision = order;
    StringRef op = text(decision, "source_op");
    bool branch = op == "ebpf.verdict.if";
    bool accepted =
        branch || op == "ebpf.verdict" || op == "ebpf.return" ||
        op == "ebpf.lsm.preserve_prior" ||
        op == "ebpf.ctx.field.store" || op == "ebpf.task.send_signal" ||
        op == "ebpf.task.send_signal_thread" || op == "ebpf.kfunc.call";
    auto alternatives = decision.getAs<ArrayAttr>("alternatives");
    if (!accepted || alternatives.size() != (branch ? 2 : 1))
      return fail();
    for (auto [index, attr] : llvm::enumerate(alternatives)) {
      auto alt = dyn_cast<DictionaryAttr>(attr);
      if (!keys(alt, {"role", "sink", "count", "deps"}) ||
          text(alt, "role") !=
              (branch ? (index == 0 ? "then" : "else") : "only") ||
          !integerField(alt, "count", 1) || number(alt, "count") != 1 ||
          !sink(alt.getAs<DictionaryAttr>("sink")) ||
          !dependencies(alt.getAs<ArrayAttr>("deps"), b))
        return fail();
      StringRef form = text(alt.getAs<DictionaryAttr>("sink"), "form");
      if ((branch || op == "ebpf.verdict") ? form != "verdict"
          : op == "ebpf.return"            ? form != "integer-return" && form != "file-open-deny"
          : op == "ebpf.lsm.preserve_prior" ? form != "prior-forward"
          : op == "ebpf.ctx.field.store"   ? form != "context-write"
          : op == "ebpf.kfunc.call"        ? form != "kfunc"
                                           : form != "helper")
        return fail();
      out.expected.emplace(Occurrence{frame, id, text(alt, "role").str()},
                           Expected{alt.getAs<DictionaryAttr>("sink"),
                                    alt.getAs<ArrayAttr>("deps"), op});
    }
  }
  return success();
}

// Compute postdominators with an explicit virtual exit. This treats both raw
// branch edges as possible, even when a condition is a literal. Non-exiting
// reachable CFG components are outside the closed proof domain.
struct CFG {
  SmallVector<Block *> blocks;
  std::map<Block *, unsigned> index;
  std::vector<std::set<unsigned>> post;
  bool valid = true;
  explicit CFG(LLVM::LLVMFuncOp fn) {
    SmallVector<Block *> work;
    if (fn.isExternal()) {
      valid = false;
      return;
    }
    work.push_back(&fn.getBody().front());
    while (!work.empty()) {
      Block *block = work.pop_back_val();
      if (index.count(block))
        continue;
      index[block] = blocks.size();
      blocks.push_back(block);
      if (block->empty()) {
        valid = false;
        return;
      }
      Operation *term = block->getTerminator();
      for (Block *succ : term->getSuccessors())
        work.push_back(succ);
      if (term->getNumSuccessors() == 0 && !isa<ReturnOp, LLVM::ReturnOp>(term))
        valid = false;
      if (term->getNumSuccessors() > 1 &&
          !isa<LLVM::CondBrOp, cf::CondBranchOp>(term))
        valid = false;
    }
    if (!valid)
      return;
    const unsigned exit = blocks.size();
    std::set<unsigned> reachesExit;
    for (unsigned i = 0; i < exit; ++i)
      if (!blocks[i]->getTerminator()->getNumSuccessors())
        reachesExit.insert(i);
    bool changed;
    do {
      changed = false;
      for (unsigned i = 0; i < exit; ++i)
        for (Block *succ : blocks[i]->getTerminator()->getSuccessors())
          if (reachesExit.count(index.at(succ)))
            changed |= reachesExit.insert(i).second;
    } while (changed);
    if (reachesExit.size() != exit) {
      valid = false;
      return;
    }
    std::set<unsigned> all;
    for (unsigned i = 0; i <= exit; ++i)
      all.insert(i);
    post.resize(exit + 1, all);
    post[exit] = {exit};
    do {
      changed = false;
      for (unsigned i = 0; i < exit; ++i) {
        auto *term = blocks[i]->getTerminator();
        std::set<unsigned> next = all;
        if (!term->getNumSuccessors())
          next = post[exit];
        for (Block *succ : term->getSuccessors()) {
          std::set<unsigned> intersection;
          auto &p = post[index.at(succ)];
          std::set_intersection(
              next.begin(), next.end(), p.begin(), p.end(),
              std::inserter(intersection, intersection.end()));
          next = std::move(intersection);
        }
        next.insert(i);
        if (next != post[i]) {
          post[i] = std::move(next);
          changed = true;
        }
      }
    } while (changed);
  }
  SmallVector<Operation *> controllers(Block *block) const {
    SmallVector<Operation *> result;
    auto target = index.find(block);
    if (target == index.end())
      return result;
    for (Block *source : blocks) {
      Operation *term = source->getTerminator();
      if (term->getNumSuccessors() < 2)
        continue;
      unsigned count = 0;
      for (Block *succ : term->getSuccessors())
        count += post[index.at(succ)].count(target->second);
      if (count && count != term->getNumSuccessors())
        result.push_back(term);
    }
    return result;
  }
  bool reaches(Block *start, Block *target) const {
    llvm::DenseSet<Block *> seen;
    SmallVector<Block *> work{start};
    while (!work.empty()) {
      auto *block = work.pop_back_val();
      if (block == target)
        return true;
      if (!seen.insert(block).second)
        continue;
      for (Block *succ : block->getTerminator()->getSuccessors())
        work.push_back(succ);
    }
    return false;
  }
};
std::optional<APInt> constantInteger(Value value, unsigned depth = 0) {
  if (depth > 16)
    return std::nullopt;
  APInt n;
  if (matchPattern(value, m_ConstantInt(&n)))
    return n;
  Operation *op = value.getDefiningOp();
  if (!op || op->getNumOperands() != 1 || !isa<IntegerType>(value.getType()))
    return std::nullopt;
  StringRef name = op->getName().getStringRef();
  if (name != "arith.extui" && name != "arith.extsi" &&
      name != "arith.trunci" && name != "llvm.zext" && name != "llvm.sext" &&
      name != "llvm.trunc")
    return std::nullopt;
  auto source = constantInteger(op->getOperand(0), depth + 1);
  if (!source)
    return std::nullopt;
  unsigned width = cast<IntegerType>(value.getType()).getWidth();
  return name == "arith.extsi" || name == "llvm.sext"
             ? source->sextOrTrunc(width)
             : source->zextOrTrunc(width);
}
LLVM::AddressOfOp exactSymbol(Value value) {
  llvm::DenseSet<Value> seen;
  while (seen.insert(value).second) {
    if (auto address = value.getDefiningOp<LLVM::AddressOfOp>())
      return address;
    if (auto cast = value.getDefiningOp<LLVM::BitcastOp>()) {
      value = cast.getArg();
      continue;
    }
    if (auto cast = value.getDefiningOp<LLVM::IntToPtrOp>()) {
      auto source = cast.getArg().getDefiningOp<LLVM::PtrToIntOp>();
      if (!source || !source.getResult().getType().isInteger(64))
        return {};
      value = source.getArg();
      continue;
    }
    return {};
  }
  return {};
}
struct RawFrame {
  int64_t id;
  LLVM::LLVMFuncOp fn;
  RawFrame *parent;
  Operation *invocation;
  StringRef mode;
  ArrayAttr path;
  StringRef kind, attach;
  bool program;
  CFG cfg;
  DominanceInfo dominance;
  llvm::DenseMap<Value, Value> actuals;
  llvm::DenseMap<Operation *, RawFrame *> children;
  SmallVector<Operation *> tails;
  RawFrame(int64_t id, LLVM::LLVMFuncOp fn, RawFrame *parent,
           Operation *invocation, StringRef mode, ArrayAttr path,
           StringRef kind, StringRef attach, bool program)
      : id(id), fn(fn), parent(parent), invocation(invocation), mode(mode),
        path(path), kind(kind), attach(attach), program(program), cfg(fn),
        dominance(fn) {}
};
struct RawGraph {
  ModuleOp module;
  const Certificate &cert;
  const ::ebpf::Schema *schema;
  Builder b;
  std::map<int64_t, std::unique_ptr<RawFrame>> frames;
  bool bad = false;
  RawGraph(ModuleOp module, const Certificate &cert,
           const ::ebpf::Schema *schema)
      : module(module), cert(cert), schema(schema), b(module.getContext()) {
    auto fn = module.lookupSymbol<LLVM::LLVMFuncOp>(cert.entry);
    add(fn, nullptr, nullptr, "", b.getArrayAttr({}), cert.kind, cert.attach,
        true);
    if (frames.size() != cert.frames.size())
      fail(module, "missing raw invocation frame");
  }
  void fail(Operation *op, Twine why) {
    if (!bad)
      op->emitError() << "bpfabi-verify-decisions: " << why;
    bad = true;
  }
  RawFrame *add(LLVM::LLVMFuncOp fn, RawFrame *parent, Operation *via,
                StringRef mode, ArrayAttr path, StringRef kind,
                StringRef attach, bool program) {
    if (!fn || fn.isExternal()) {
      fail(via ? via : module, "unresolved raw callable");
      return nullptr;
    }
    auto actual = fn->getAttrOfType<DictionaryAttr>(d::kCallable);
    if (!callable(actual) || !cert.callables.count(callableID(actual)) ||
        (number(actual, "region") == -1 &&
         fn.getSymName() != text(actual, "owner"))) {
      fail(fn, "raw callable identity differs");
      return nullptr;
    }
    int64_t id = -1;
    for (const auto &[candidate, edges] : cert.frames)
      if (path == edges)
        id = candidate;
    if (id < 0 || cert.frameCallable.at(id) != callableID(actual)) {
      fail(via ? via : fn, "foreign raw invocation path");
      return nullptr;
    }
    if (frames.count(id)) {
      fail(via, "duplicate raw invocation frame");
      return nullptr;
    }
    auto frame = std::make_unique<RawFrame>(id, fn, parent, via, mode, path,
                                            kind, attach, program);
    RawFrame *current = frame.get();
    frames[id] = std::move(frame);
    if (!current->cfg.valid) {
      fail(fn, "unsupported raw invocation CFG");
      return nullptr;
    }
    if (parent) {
      if (auto call = dyn_cast<LLVM::CallOp>(via)) {
        if (call.getArgOperands().size() != fn.getNumArguments()) {
          fail(via, "raw direct call arity differs");
          return nullptr;
        }
        for (auto [formal, operand] :
             llvm::zip(fn.getArguments(), call.getArgOperands()))
          current->actuals[formal] = operand;
      } else if (auto helper = dyn_cast<HelperCallOp>(via)) {
        if (mode == "bpf_loop") {
          if (fn.getNumArguments() != 2 ||
              !fn.getArgument(0).getType().isInteger(64) ||
              !isa<LLVM::LLVMPointerType>(fn.getArgument(1).getType()) ||
              fn.getSection()) {
            fail(via, "raw loop callback ABI differs");
            return nullptr;
          }
          current->actuals[fn.getArgument(0)] = helper.getArgs()[0];
          current->actuals[fn.getArgument(1)] = helper.getArgs()[2];
        } else {
          if (fn.getNumArguments() != 1) {
            fail(via, "unsupported raw tail entry ABI");
            return nullptr;
          }
          current->actuals[fn.getArgument(0)] = helper.getArgs()[0];
        }
      }
      parent->children[via] = current;
    }
    auto invoke = [&](Operation *op, LLVM::LLVMFuncOp target,
                      StringRef expectedMode, StringRef targetKind,
                      StringRef targetAttach, bool targetProgram) {
      auto edge = op->getAttrOfType<DictionaryAttr>(d::kCall);
      auto owner = callableID(actual);
      if (!keys(edge, {"site", "mode", "target"}) ||
          !site(edge.getAs<DictionaryAttr>("site")) ||
          text(edge, "mode") != expectedMode ||
          !callable(edge.getAs<DictionaryAttr>("target")) ||
          !cert.callables.at(owner).count(
              siteID(edge.getAs<DictionaryAttr>("site"))) ||
          !target || target->getAttr(d::kCallable) != edge.get("target")) {
        fail(op, "raw call binding differs");
        return;
      }
      SmallVector<Attribute> next(path.begin(), path.end());
      next.push_back(edge);
      add(target, current, op, expectedMode, b.getArrayAttr(next), targetKind,
          targetAttach, targetProgram);
    };
    for (Block *block : current->cfg.blocks)
      for (Operation &operation : *block) {
        Operation *op = &operation;
        if (auto call = dyn_cast<LLVM::CallOp>(op)) {
          if (!call.getCallee()) {
            fail(op, "unresolved raw indirect call");
            continue;
          }
          auto target =
              module.lookupSymbol<LLVM::LLVMFuncOp>(*call.getCallee());
          if (target && target.getSection()) {
            fail(op, "raw direct call targets a program");
            continue;
          }
          invoke(op, target, "call", kind, attach, false);
        } else if (auto helper = dyn_cast<HelperCallOp>(op)) {
          StringRef callee = helper.getCallee();
          if (callee == "loop" || callee == "tail_call") {
            const auto *abi = lookupHelper(callee);
            if (!abi || helper.getArgs().size() != abi->numArgs ||
                helper.getId() != static_cast<uint64_t>(abi->id)) {
              fail(op, "raw invocation helper ABI differs");
              continue;
            }
            if (callee == "loop") {
              auto symbol = exactSymbol(helper.getArgs()[1]);
              auto target = symbol ? module.lookupSymbol<LLVM::LLVMFuncOp>(
                                         symbol.getGlobalName())
                                   : LLVM::LLVMFuncOp{};
              invoke(op, target, "bpf_loop", kind, attach, false);
            } else {
              if (!current->program) {
                fail(op, "tail-bearing non-entry callable is outside the "
                         "closed control contract");
                continue;
              }
              auto map = exactSymbol(helper.getArgs()[1]);
              auto index = constantInteger(helper.getArgs()[2]);
              const ::ebpf::Map *decl = nullptr;
              if (schema && map)
                for (const auto &candidate : schema->maps())
                  if (candidate.symbol == map.getGlobalName())
                    decl = &candidate;
              if (!decl ||
                  StringRef(::ebpf::mapKindSpelling(decl->kind)) !=
                      "prog_array" ||
                  !index || index->getActiveBits() > 32) {
                fail(op, "raw tail map/index is not a fixed declared slot");
                continue;
              }
              StringRef targetName;
              for (const auto &slot : decl->slots)
                if (slot.index == index->getZExtValue())
                  targetName = slot.program;
              auto target = module.lookupSymbol<LLVM::LLVMFuncOp>(targetName);
              if (!target || !target.getSection()) {
                fail(op, "raw fixed tail slot is absent");
                continue;
              }
              std::string targetAttach;
              const auto *targetKind =
                  bpfmlir::kindOfSection(*target.getSection(), targetAttach);
              if (!targetKind) {
                fail(op, "raw tail entry has no program identity");
                continue;
              }
              if (const auto *programDecl = schema->program(targetName)) {
                StringRef declaredAttach =
                    programDecl->attachTargets.empty()
                        ? StringRef(programDecl->attachTarget)
                        : StringRef(programDecl->attachTargets.front());
                if (programDecl->kind != targetKind->name) {
                  fail(op, "raw tail kind differs from schema");
                  continue;
                }
                targetAttach = declaredAttach.str();
              }
              invoke(op, target, "tail", targetKind->name, targetAttach, true);
              current->tails.push_back(op);
            }
          } else if (callee == "for_each_map_elem" || callee == "find_vma" ||
                     callee == "timer_set_callback" ||
                     callee == "user_ringbuf_drain") {
            fail(op, "unsupported raw callback invocation contract");
          } else if (op->hasAttr(d::kCall)) {
            fail(op, "call origin attached to a non-invocation helper");
          }
        } else if (op->hasAttr(d::kCall)) {
          fail(op, "call origin attached to a non-invocation operation");
        }
      }
    // A bypass/failure join needs a CFG with a non-returning success edge.
    // Ordinary postdominance would lose both the outcome and its selector.
    // The initial source subset has only failure-dominated continuations.
    for (Operation *tail : current->tails) {
      // The empty path to this block is harmless, but a real backedge can
      // repeat a sink before the attempt after its earlier failure.
      for (Block *successor :
           tail->getBlock()->getTerminator()->getSuccessors())
        if (current->cfg.reaches(successor, tail->getBlock()))
          fail(tail, "tail-attempt block has a nonempty CFG backedge");
      for (Block *block : current->cfg.blocks) {
        if (block == tail->getBlock())
          continue;
        if (current->cfg.reaches(tail->getBlock(), block) &&
            !current->dominance.dominates(tail, &block->front()))
          fail(tail, "conditional or merged tail continuation is outside the "
                     "closed control contract");
      }
    }
    return current;
  }
};
enum class Space {
  Unknown,
  Scalar,
  Context,
  Stack,
  Packet,
  Map,
  Global,
  Kernel,
  Field,
  Literal,
  Function
};
struct Address {
  Space space = Space::Unknown;
  Value root;
  RawFrame *frame = nullptr;
  std::optional<int64_t> offset;
  std::string symbol, structure, field;
  bool same(const Address &other) const {
    return space == other.space && root == other.root && frame == other.frame &&
           offset == other.offset && symbol == other.symbol &&
           structure == other.structure && field == other.field;
  }
};
struct Addresses {
  RawGraph &graph;
  DataLayout layout;
  llvm::DenseMap<RawFrame *, llvm::DenseMap<Value, Address>> memo;
  llvm::DenseMap<RawFrame *, llvm::DenseSet<Value>> active;
  explicit Addresses(RawGraph &graph) : graph(graph), layout(graph.module) {}
  std::optional<int64_t> bytes(Type type) {
    if (!isa<IntegerType, LLVM::LLVMPointerType, LLVM::LLVMArrayType,
             LLVM::LLVMStructType>(type))
      return std::nullopt;
    if (auto array = dyn_cast<LLVM::LLVMArrayType>(type)) {
      auto element = bytes(array.getElementType());
      if (!element)
        return std::nullopt;
      uint64_t alignment = layout.getTypeABIAlignment(array.getElementType());
      if (!alignment || alignment > INT64_MAX)
        return std::nullopt;
      uint64_t stride = *element;
      uint64_t padding = (alignment - stride % alignment) % alignment;
      if (stride > INT64_MAX - padding)
        return std::nullopt;
      stride += padding;
      if (stride &&
          array.getNumElements() > static_cast<uint64_t>(INT64_MAX) / stride)
        return std::nullopt;
    }
    if (auto structure = dyn_cast<LLVM::LLVMStructType>(type)) {
      if (structure.isOpaque())
        return std::nullopt;
      uint64_t extent = 0, maximumAlignment = 1;
      for (Type field : structure.getBody()) {
        auto fieldBytes = bytes(field);
        if (!fieldBytes)
          return std::nullopt;
        uint64_t alignment =
            structure.isPacked() ? 1 : layout.getTypeABIAlignment(field);
        if (!alignment || alignment > INT64_MAX)
          return std::nullopt;
        maximumAlignment = std::max(maximumAlignment, alignment);
        uint64_t padding = (alignment - extent % alignment) % alignment;
        if (extent > INT64_MAX - padding ||
            *fieldBytes > INT64_MAX - static_cast<int64_t>(extent + padding))
          return std::nullopt;
        extent += padding + *fieldBytes;
      }
      if (extent > INT64_MAX - (maximumAlignment - extent % maximumAlignment) %
                                   maximumAlignment)
        return std::nullopt;
    }
    auto size = layout.getTypeSize(type);
    if (size.isScalable() || size.getFixedValue() > INT64_MAX)
      return std::nullopt;
    return static_cast<int64_t>(size.getFixedValue());
  }
  std::optional<int64_t> extent(const Address &address) {
    auto allocation = address.root
                          ? address.root.getDefiningOp<LLVM::AllocaOp>()
                          : LLVM::AllocaOp{};
    if (address.space != Space::Stack || !allocation)
      return std::nullopt;
    auto count = constantInteger(allocation.getArraySize());
    auto element = bytes(allocation.getElemType());
    int64_t result;
    if (!count || count->isNegative() || count->getActiveBits() > 63 ||
        !element ||
        llvm::MulOverflow(static_cast<int64_t>(count->getZExtValue()), *element,
                          result))
      return std::nullopt;
    return result;
  }
  bool within(const Address &address, int64_t width) {
    auto limit = extent(address);
    return limit && address.offset && width > 0 && width <= *limit &&
           *address.offset >= 0 && *address.offset <= *limit - width;
  }
  std::optional<int64_t> gepOffset(LLVM::GEPOp gep) {
    int64_t offset = 0;
    Type type = gep.getElemType();
    unsigned position = 0;
    for (auto index : gep.getIndices()) {
      std::optional<int64_t> n;
      if (auto attr = dyn_cast<IntegerAttr>(index))
        n = attr.getInt();
      else if (auto c = constantInteger(cast<Value>(index));
               c && c->getBitWidth() <= 64)
        n = c->getSExtValue();
      if (!n)
        return std::nullopt;
      int64_t delta = 0;
      if (position++ == 0) {
        auto size = bytes(type);
        if (!size || llvm::MulOverflow(*n, *size, delta))
          return std::nullopt;
      } else if (auto array = dyn_cast<LLVM::LLVMArrayType>(type)) {
        type = array.getElementType();
        auto size = bytes(type);
        if (!size || llvm::MulOverflow(*n, *size, delta))
          return std::nullopt;
      } else if (auto structure = dyn_cast<LLVM::LLVMStructType>(type)) {
        if (structure.isOpaque() || *n < 0 ||
            static_cast<uint64_t>(*n) >= structure.getBody().size())
          return std::nullopt;
        uint64_t at = 0;
        for (int64_t j = 0; j <= *n; ++j) {
          Type field = structure.getBody()[j];
          unsigned alignment =
              structure.isPacked() ? 1 : layout.getTypeABIAlignment(field);
          if (at > INT64_MAX - alignment)
            return std::nullopt;
          at = llvm::alignTo(at, alignment);
          if (j != *n) {
            auto size = bytes(field);
            if (!size || static_cast<uint64_t>(*size) > INT64_MAX - at)
              return std::nullopt;
            at += *size;
          }
        }
        delta = at;
        type = structure.getBody()[*n];
      } else
        return std::nullopt;
      if (llvm::AddOverflow(offset, delta, offset))
        return std::nullopt;
    }
    return offset;
  }
  Address get(Value value, RawFrame &frame) {
    auto old = memo[&frame].find(value);
    if (old != memo[&frame].end())
      return old->second;
    if (!active[&frame].insert(value).second)
      return {};
    Address result = compute(value, frame);
    active[&frame].erase(value);
    memo[&frame][value] = result;
    return result;
  }
  Address compute(Value value, RawFrame &frame) {
    if (auto pointer = dyn_cast<LLVM::LLVMPointerType>(value.getType());
        pointer && pointer.getAddressSpace() != 0)
      return {};
    if (auto argument = dyn_cast<BlockArgument>(value)) {
      if (argument.getOwner() == &frame.fn.getBody().front()) {
        if (frame.parent) {
          auto actual = frame.actuals.find(value);
          return actual == frame.actuals.end()
                     ? Address{}
                     : get(actual->second, *frame.parent);
        }
        if (argument.getArgNumber() == 0 &&
            isa<LLVM::LLVMPointerType>(value.getType()))
          return {Space::Context, value, &frame, 0, {}, {}, {}};
        return {};
      }
      std::optional<Address> joined;
      for (Block *pred : argument.getOwner()->getPredecessors()) {
        if (!frame.cfg.index.count(pred))
          continue;
        auto *term = pred->getTerminator();
        auto branch = dyn_cast<BranchOpInterface>(term);
        if (!branch)
          return {};
        for (unsigned i = 0; i < term->getNumSuccessors(); ++i) {
          if (term->getSuccessor(i) != argument.getOwner())
            continue;
          auto operands = branch.getSuccessorOperands(i);
          if (operands.getProducedOperandCount() ||
              argument.getArgNumber() >= operands.getForwardedOperands().size())
            return {};
          Address next = get(
              operands.getForwardedOperands()[argument.getArgNumber()], frame);
          if (next.space == Space::Unknown || (joined && !joined->same(next)))
            return {};
          joined = next;
        }
      }
      return joined.value_or(Address{});
    }
    Operation *op = value.getDefiningOp();
    if (!op)
      return {};
    if (auto allocation = dyn_cast<LLVM::AllocaOp>(op)) {
      auto count = constantInteger(allocation.getArraySize());
      auto element = bytes(allocation.getElemType());
      int64_t extent;
      if (!count || count->isNegative() || count->getActiveBits() > 63 ||
          !element ||
          llvm::MulOverflow(static_cast<int64_t>(count->getZExtValue()),
                            *element, extent))
        return {};
      return {Space::Stack, value, &frame, 0, {}, {}, {}};
    }
    if (auto gep = dyn_cast<LLVM::GEPOp>(op)) {
      Address base = get(gep.getBase(), frame);
      auto offset = gepOffset(gep);
      int64_t sum;
      if (base.offset && offset &&
          !llvm::AddOverflow(*base.offset, *offset, sum))
        base.offset = sum;
      else
        base.offset.reset();
      return base;
    }
    if (auto cast = dyn_cast<LLVM::BitcastOp>(op))
      return get(cast.getArg(), frame);
    if (auto cast = dyn_cast<LLVM::PtrToIntOp>(op))
      return cast.getResult().getType().isInteger(64)
                 ? get(cast.getArg(), frame)
                 : Address{};
    if (auto cast = dyn_cast<LLVM::IntToPtrOp>(op)) {
      Address base = cast.getArg().getType().isInteger(64)
                         ? get(cast.getArg(), frame)
                         : Address{};
      return base.space == Space::Scalar ? Address{} : base;
    }
    if (auto packet = dyn_cast<CtxPacketOp>(op)) {
      Address base = get(packet.getCtx(), frame);
      auto abi = lookupPacketCtx(frame.kind);
      if (base.space != Space::Context || !base.offset || *base.offset != 0 ||
          base.frame->kind != frame.kind || packet.getKind() != frame.kind ||
          !abi ||
          packet.getDataOffset() != static_cast<uint64_t>(abi->dataOffset) ||
          packet.getDataEndOffset() !=
              static_cast<uint64_t>(abi->dataEndOffset) ||
          packet.getFieldBytes() != static_cast<uint64_t>(abi->fieldBytes))
        return {};
      return {Space::Packet, value, &frame, 0, {}, {}, {}};
    }
    if (auto field = dyn_cast<CoreFieldAddrOp>(op))
      return {Space::Field,
              value,
              &frame,
              0,
              {},
              field.getStructName().str(),
              field.getField().str()};
    if (isa<CoreFieldLoadOp, CtxArgOp, CtxFieldLoadOp>(op) &&
        isa<LLVM::LLVMPointerType>(value.getType()))
      return {Space::Kernel, value, &frame, 0, {}, {}, {}};
    if (isa<CoreFieldLoadOp, CtxArgOp, CtxFieldLoadOp, KprobeArgOp>(op) &&
        isa<IntegerType>(value.getType()))
      return {Space::Scalar, {}, nullptr, {}, {}, {}, {}};
    if (auto barrier = dyn_cast<LLVM::InlineAsmOp>(op);
        barrier && bpfmlir::scalarIdentity(barrier))
      return get(barrier.getOperand(0), frame);
    if (auto address = dyn_cast<LLVM::AddressOfOp>(op)) {
      StringRef symbol = address.getGlobalName();
      if (graph.module.lookupSymbol<LLVM::LLVMFuncOp>(symbol))
        return {Space::Function, value, &frame, 0, symbol.str(), {}, {}};
      if (graph.schema) {
        for (const auto &map : graph.schema->maps())
          if (map.symbol == symbol)
            return {Space::Map, value, &frame, 0, symbol.str(), {}, {}};
        if (graph.schema->global(symbol))
          return {Space::Global, value, &frame, 0, symbol.str(), {}, {}};
      }
      auto global = graph.module.lookupSymbol<LLVM::GlobalOp>(symbol);
      if (global && global.getSection() == std::optional<StringRef>(".rodata"))
        return {Space::Literal, value, &frame, 0, symbol.str(), {}, {}};
      return {};
    }
    if (auto helper = dyn_cast<HelperCallOp>(op)) {
      const auto *abi = lookupHelper(helper.getCallee());
      if (!abi || static_cast<uint64_t>(abi->id) != helper.getId())
        return {};
      if (abi->retKind == RetKind::Int)
        return {Space::Scalar, {}, nullptr, {}, {}, {}, {}};
      if (helper.getCallee() == "get_current_task" ||
          helper.getCallee() == "get_current_task_btf")
        return {Space::Kernel, value, &frame, 0, {}, {}, {}};
      if ((helper.getCallee() == "map_lookup_elem" ||
           helper.getCallee() == "map_lookup_percpu_elem") &&
          !helper.getArgs().empty()) {
        Address map = get(helper.getArgs()[0], frame);
        if (map.space == Space::Map && map.offset && *map.offset == 0 &&
            map.root.getDefiningOp<LLVM::AddressOfOp>())
          return {Space::Map, value, &frame, 0, map.symbol, {}, {}};
      }
      // A task_storage value is a map value rooted at the helper result.
      if (helper.getCallee() == "task_storage_get" &&
          !helper.getArgs().empty()) {
        Address map = get(helper.getArgs()[0], frame);
        if (map.space == Space::Map && map.offset && *map.offset == 0 &&
            map.root.getDefiningOp<LLVM::AddressOfOp>())
          return {Space::Map, value, &frame, 0, map.symbol, {}, {}};
      }
      return {};
    }
    StringRef name = op->getName().getStringRef();
    if (name == "llvm.icmp" || name == "arith.cmpi")
      return {Space::Scalar, {}, nullptr, {}, {}, {}, {}};
    if ((name == "llvm.add" || name == "llvm.sub" || name == "arith.addi" ||
         name == "arith.subi") &&
        op->getNumOperands() == 2) {
      Address left = get(op->getOperand(0), frame),
              right = get(op->getOperand(1), frame);
      bool subtract = name.ends_with("sub") || name == "arith.subi";
      if (!subtract && left.space == Space::Scalar)
        std::swap(left, right);
      if (left.space != Space::Scalar && left.space != Space::Unknown &&
          right.space == Space::Scalar) {
        unsigned scalar =
            get(op->getOperand(1), frame).space == Space::Scalar ? 1 : 0;
        auto number = constantInteger(op->getOperand(scalar));
        int64_t sum;
        if (number && number->getBitWidth() <= 64 && left.offset &&
            !(subtract
                  ? llvm::SubOverflow(*left.offset, number->getSExtValue(), sum)
                  : llvm::AddOverflow(*left.offset, number->getSExtValue(),
                                      sum)))
          left.offset = sum;
        else
          left.offset.reset();
        return left;
      }
    }
    if (isa<IntegerType>(value.getType())) {
      // Scalar arithmetic is not allowed to launder address bits through a
      // narrowing or arbitrary operation into a newly trusted pointer root.
      for (Value operand : op->getOperands())
        if (get(operand, frame).space != Space::Scalar)
          return {};
      return {Space::Scalar, {}, nullptr, {}, {}, {}, {}};
    }
    return {};
  }
};
bool rawArithmetic(StringRef name) {
  return llvm::StringSwitch<bool>(name)
      .Cases({"arith.constant", "arith.addi", "arith.subi", "arith.muli",
              "arith.divsi", "arith.divui", "arith.remsi", "arith.remui",
              "arith.andi", "arith.ori", "arith.xori", "arith.shli",
              "arith.shrsi", "arith.shrui", "arith.cmpi", "arith.extsi",
              "arith.extui", "arith.trunci", "arith.select"},
             true)
      .Cases({"llvm.mlir.constant", "llvm.mlir.zero", "llvm.add",
              "llvm.sub",           "llvm.mul",       "llvm.sdiv",
              "llvm.udiv",          "llvm.srem",      "llvm.urem",
              "llvm.and",           "llvm.or",        "llvm.xor",
              "llvm.shl",           "llvm.lshr",      "llvm.ashr",
              "llvm.icmp",          "llvm.select",    "llvm.trunc",
              "llvm.zext",          "llvm.sext",      "llvm.ptrtoint",
              "llvm.inttoptr",      "llvm.bitcast",   "llvm.getelementptr"},
             true)
      .Default(false);
}
bool contextLayout(RawFrame &frame, StringRef progType, StringRef attachType,
                   StringRef structure, StringRef fieldName, uint64_t offset,
                   uint64_t width, Type valueType, StringRef mode,
                   std::optional<uint64_t> index = std::nullopt) {
  const auto *kind = bpfmlir::lookupProgramKind(frame.kind);
  if (!kind || kind->progType != progType || kind->ctxStruct != structure)
    return false;
  bool attachMatches = false;
  for (const auto *row : bpfmlir::attachRowsOf(*kind))
    if (bpfmlir::lookupProgramAttach(*kind, frame.attach, row->flags) == row &&
        bpfmlir::attachTypeOf(*row, frame.attach) == attachType)
      attachMatches = true;
  const auto *field = lookupStructField(structure, fieldName);
  const auto *access =
      lookupCtxAccess(progType, attachType, structure, fieldName, mode);
  if (!attachMatches || !field || !access || field->offset < 0 ||
      field->bytes <= 0 || width != static_cast<uint64_t>(access->bytes))
    return false;
  if (field->count == 1
          ? index.has_value()
          : (!index || *index >= static_cast<uint64_t>(field->count == 0
                                                           ? kMaxFlexCtxIndex
                                                           : field->count)))
    return false;
  if (mode == "w" && index)
    return false;
  uint64_t expected = static_cast<uint64_t>(field->offset);
  if (index) {
    if (*index > (UINT64_MAX - expected) / static_cast<uint64_t>(field->bytes))
      return false;
    expected += *index * static_cast<uint64_t>(field->bytes);
  }
  if (offset != expected)
    return false;
  if (isa<LLVM::LLVMPointerType>(valueType))
    return mode == "r" && field->kind == "ptr" && width == 8 &&
           lookupCtxBTFPtr(progType, attachType, structure, fieldName);
  return field->kind == "int" && width <= 8 && valueType.isInteger(width * 8);
}
struct RawSlice {
  Builder &b;
  LLVM::LLVMFuncOp fn;
  const Certificate &cert;
  const ::ebpf::Schema *schema;
  RawGraph &graph;
  RawFrame &root;
  Addresses addresses;
  d::Dependencies deps;
  llvm::DenseMap<RawFrame *, llvm::DenseSet<Value>> seen;
  llvm::DenseMap<RawFrame *, llvm::DenseSet<Block *>> controlSeen;
  llvm::DenseMap<RawFrame *, llvm::DenseSet<Operation *>> operationControlSeen;
  bool bad = false;
  RawSlice(Builder &b, const Certificate &cert, const ::ebpf::Schema *schema,
           RawGraph &graph, RawFrame &root)
      : b(b), fn(root.fn), cert(cert), schema(schema), graph(graph), root(root),
        addresses(graph) {}
  void fail(Operation *op, Twine why) {
    if (!bad)
      op->emitError() << "bpfabi-verify-decisions: " << why;
    bad = true;
  }
  void control(Block *block, RawFrame &frame) {
    if (!controlSeen[&frame].insert(block).second)
      return;
    for (Operation *branch : frame.cfg.controllers(block)) {
      value(branch->getOperand(0), frame);
      control(branch->getBlock(), frame);
    }
  }
  void control(Operation *op) { control(op, root); }
  void control(Operation *op, RawFrame &frame) {
    if (!operationControlSeen[&frame].insert(op).second)
      return;
    control(op->getBlock(), frame);
    if (frame.parent) {
      control(frame.invocation, *frame.parent);
      if (frame.mode == "bpf_loop") {
        deps.add(d::outcomeKey(b, "helper", "loop", "callback"));
        value(cast<HelperCallOp>(frame.invocation).getArgs()[0], *frame.parent);
        // A callback's stop/continue return selects later invocations of the
        // same static sink. Do not assume that the helper always continues.
        for (Block *block : frame.cfg.blocks) {
          if (auto ret = dyn_cast<LLVM::ReturnOp>(block->getTerminator())) {
            if (ret.getNumOperands() != 1) {
              fail(ret, "callback stop result is unresolved");
              continue;
            }
            value(ret.getOperand(0), frame);
            control(ret, frame);
          }
        }
      } else if (frame.mode == "tail")
        for (Value operand : frame.invocation->getOperands())
          value(operand, *frame.parent);
    }
    for (Operation *tail : frame.tails)
      if (tail != op && frame.dominance.dominates(tail, op)) {
        deps.add(d::outcomeKey(b, "helper", "tail_call", "failure"));
        for (Value operand : tail->getOperands())
          value(operand, frame);
      }
  }
  const ::ebpf::KernelField *kernelField(StringRef structure, StringRef path) {
    if (!schema)
      return nullptr;
    const auto *type = schema->kernelType(structure);
    while (type) {
      auto [first, rest] = path.split('.');
      const auto *field = type->field(first);
      if (!field)
        return nullptr;
      if (rest.empty())
        return field;
      if (field->embedded.empty())
        return nullptr;
      type = schema->kernelType(field->embedded);
      path = rest;
    }
    return nullptr;
  }
  bool literal(Value v) {
    auto address = v.getDefiningOp<LLVM::AddressOfOp>();
    auto global =
        address ? fn->getParentOfType<ModuleOp>().lookupSymbol<LLVM::GlobalOp>(
                      address.getGlobalName())
                : LLVM::GlobalOp{};
    auto bytes = global ? global->getAttrOfType<StringAttr>("ebpf.trace_format")
                        : StringAttr{};
    auto type = global ? dyn_cast<LLVM::LLVMArrayType>(global.getGlobalType())
                       : LLVM::LLVMArrayType{};
    return global &&
           global.getSection() == std::optional<StringRef>(".rodata") &&
           bytes && type && type.getElementType().isInteger(8) &&
           type.getNumElements() == bytes.getValue().size() + 1 &&
           !global.getValueAttr() && global.getInitializerRegion().empty();
  }
  bool closedAllocation(const Address &target, StringRef bufferWriter = {}) {
    llvm::DenseMap<RawFrame *, llvm::DenseSet<Value>> seenAliases;
    SmallVector<std::pair<Value, RawFrame *>> work{{target.root, target.frame}};
    auto add = [&](Value value, RawFrame *frame) {
      if (seenAliases[frame].insert(value).second)
        work.emplace_back(value, frame);
    };
    seenAliases[target.frame].insert(target.root);
    while (!work.empty()) {
      auto [alias, frame] = work.pop_back_val();
      for (OpOperand &use : alias.getUses()) {
        Operation *op = use.getOwner();
        if (!frame->cfg.index.count(op->getBlock()))
          continue;
        if (auto store = dyn_cast<LLVM::StoreOp>(op)) {
          if (use.getOperandNumber() == 0)
            return false;
          Address at = addresses.get(store.getAddr(), *frame);
          auto width = addresses.bytes(store.getValue().getType());
          if (at.space != Space::Stack || at.root != target.root ||
              at.frame != target.frame || !width ||
              !addresses.within(at, *width))
            return false;
        } else if (auto load = dyn_cast<LLVM::LoadOp>(op)) {
          Address at = addresses.get(load.getAddr(), *frame);
          auto width = addresses.bytes(load.getResult().getType());
          if (at.space != Space::Stack || at.root != target.root ||
              at.frame != target.frame || !width ||
              !addresses.within(at, *width))
            return false;
        } else if (auto call = dyn_cast<LLVM::CallOp>(op)) {
          if (!bufferWriter.empty())
            return false;
          RawFrame *child = frame->children.lookup(op);
          if (!child)
            return false;
          for (auto [formal, actual] : child->actuals)
            if (actual == alias)
              add(formal, child);
        } else if (auto helper = dyn_cast<HelperCallOp>(op)) {
          if (!bufferWriter.empty()) {
            if (bufferWriter != "get_current_comm" ||
                helper.getCallee() != bufferWriter || use.getOperandNumber() != 0 ||
                frame != target.frame)
              return false;
            continue;
          }
          unsigned index = use.getOperandNumber();
          StringRef name = helper.getCallee();
          if (name == "loop" && index == 2) {
            RawFrame *child = frame->children.lookup(op);
            if (!child || child->fn.getNumArguments() != 2)
              return false;
            add(child->fn.getArgument(1), child);
          } else if (((name == "map_lookup_elem" ||
                       name == "map_lookup_percpu_elem" ||
                       name == "map_delete_elem") &&
                      index == 1) ||
                     (name == "map_update_elem" &&
                      (index == 1 || index == 2)) ||
                     ((name == "probe_read_kernel" ||
                       name == "probe_read_user") &&
                      index == 0)) {
            // Bounded read/write details are checked at the actual consumer.
            Address at = addresses.get(alias, *frame);
            if (at.space != Space::Stack || at.root != target.root ||
                at.frame != target.frame || !addresses.within(at, 1))
              return false;
          } else
            return false;
        } else if (auto call = dyn_cast<KfuncCallOp>(op)) {
          if (bufferWriter != "bpf_path_d_path" ||
              call.getCallee() != bufferWriter ||
              use.getOperandNumber() != 1 || frame != target.frame)
            return false;
        } else if (isa<LLVM::LifetimeStartOp, LLVM::LifetimeEndOp>(op)) {
          Address at = addresses.get(alias, *frame);
          if (at.space != Space::Stack || at.root != target.root ||
              at.frame != target.frame || !at.offset)
            return false;
        } else if (auto branch = dyn_cast<BranchOpInterface>(op)) {
          for (unsigned i = 0; i < op->getNumSuccessors(); ++i) {
            auto operands = branch.getSuccessorOperands(i);
            if (operands.getProducedOperandCount())
              return false;
            for (auto [formal, actual] :
                 llvm::zip(op->getSuccessor(i)->getArguments(),
                           operands.getForwardedOperands()))
              if (actual == alias)
                add(formal, frame);
          }
        } else if (isa<LLVM::ICmpOp>(op) ||
                   op->getName().getStringRef() == "arith.cmpi") {
          // A comparison does not copy address bits into a pointer alias.
        } else if (isa<LLVM::GEPOp, LLVM::BitcastOp, LLVM::PtrToIntOp,
                       LLVM::IntToPtrOp>(op) ||
                   rawArithmetic(op->getName().getStringRef()) ||
                   (isa<LLVM::InlineAsmOp>(op) &&
                    bpfmlir::scalarIdentity(cast<LLVM::InlineAsmOp>(op)))) {
          for (Value result : op->getResults())
            add(result, frame);
        } else
          return false;
      }
    }
    return true;
  }
  // True when a boundary can reach the consumer without another full
  // initialization, including a backedge after an earlier static load.
  bool reachesWithout(Operation *boundary, Operation *consumer,
                      Operation *initialization, RawFrame &frame) {
    llvm::DenseSet<Operation *> visited;
    SmallVector<Operation *> work;
    if (Operation *next = boundary->getNextNode())
      work.push_back(next);
    while (!work.empty()) {
      Operation *op = work.pop_back_val();
      if (op == initialization || !visited.insert(op).second)
        continue;
      if (op == consumer)
        return true;
      if (Operation *next = op->getNextNode())
        work.push_back(next);
      else
        for (Block *successor : op->getSuccessors())
          if (frame.cfg.index.count(successor) && !successor->empty())
            work.push_back(&successor->front());
    }
    return false;
  }
  bool pathResolverOrigin(KfuncCallOp call, RawFrame &frame) {
    bool exec = frame.kind == "lsm_s" && frame.attach == "bprm_check_security";
    if ((!exec && (frame.kind != "lsm" || frame.attach != "file_open")) ||
        call.getArgs().size() != 3 || call.getNumResults() != 1 ||
        !call.getResult(0).getType().isInteger(32) ||
        !call.getArgs()[2].getType().isInteger(64))
      return false;
    auto count = constantInteger(call.getArgs()[2]);
    auto buffer = addresses.get(call.getArgs()[1], frame);
    auto origin = call.getArgs()[0].getDefiningOp<CoreFieldAddrOp>();
    if (!count || *count != 64 || buffer.space != Space::Stack ||
        buffer.frame != &frame || !buffer.offset || *buffer.offset != 0 ||
        addresses.extent(buffer) != 64 || !origin || origin.getStructName() != "file" ||
        origin.getField() != "f_path")
      return false;
    Value source = origin.getPtr();
    auto fileLoad = exec ? source.getDefiningOp<CoreFieldLoadOp>()
                         : CoreFieldLoadOp{};
    if (exec) {
      const auto *bprm = schema ? schema->kernelType("linux_binprm") : nullptr;
      const auto *bprmFile = bprm ? bprm->field("file") : nullptr;
      if (!fileLoad || fileLoad.getStructName() != "linux_binprm" ||
          fileLoad.getField() != "file" || !bprmFile ||
          bprmFile->ptrTo != "file")
        return false;
      source = fileLoad.getPtr();
    }
    auto arg = source.getDefiningOp<CtxArgOp>();
    const auto *file = schema ? schema->kernelType("file") : nullptr;
    const auto *field = file ? file->field("f_path") : nullptr;
    const auto *entry = schema ? schema->program(frame.fn.getSymName()) : nullptr;
    if (!field || field->embedded != "path" || !schema->kernelType("path") ||
        !entry || entry->kind != frame.kind || entry->attachTarget != frame.attach ||
        (exec && (entry->args.size() != 1 ||
                  (entry->args[0] != "linux_binprm" && entry->args[0] != "linux_binprm?"))) ||
        !arg || arg.getIndex() != 0 || arg.getOffset() != 0 ||
        arg.getFieldBytes() != 8 || arg.getCtx() != frame.fn.getArgument(0))
      return false;
    auto checkedBefore = [&](Value pointer, Operation *use) {
      for (Block *block : frame.cfg.blocks) {
        auto branch = dyn_cast<LLVM::CondBrOp>(block->getTerminator());
        if (!branch || branch.getTrueDest() == branch.getFalseDest())
          continue;
        auto cmp = branch.getCondition().getDefiningOp<LLVM::ICmpOp>();
        if (cmp && cmp.getPredicate() == LLVM::ICmpPredicate::ne &&
            cmp.getLhs() == pointer &&
            cmp.getRhs().getDefiningOp<LLVM::ZeroOp>() &&
            branch.getTrueDest()->getSinglePredecessor() == block &&
            frame.dominance.dominates(branch.getTrueDest(), use->getBlock()))
          return true;
      }
      return false;
    };
    return exec ? checkedBefore(source, fileLoad) &&
                      checkedBefore(origin.getPtr(), call)
                : checkedBefore(source, call);
  }

  bool resolverBufferRead(const Address &target, int64_t width,
                      Operation *consumer, RawFrame &frame) {
    SmallVector<Operation *> writers;
    SmallVector<LLVM::StoreOp> stores;
    bool lifetime = false;
    auto inAllocation = [&](Value value) {
      Address address = addresses.get(value, frame);
      return address.space == Space::Stack && address.root == target.root &&
             address.frame == &frame;
    };
    if (target.frame != &frame)
      return false;
    for (Block *block : frame.cfg.blocks)
      for (Operation &operation : *block) {
        if (auto call = dyn_cast<KfuncCallOp>(operation);
            call && call.getCallee() == "bpf_path_d_path" &&
            call.getArgs().size() >= 2 && inAllocation(call.getArgs()[1]))
          writers.push_back(call);
        if (auto call = dyn_cast<HelperCallOp>(operation);
            call && call.getCallee() == "get_current_comm" &&
            !call.getArgs().empty() && inAllocation(call.getArgs()[0]))
          writers.push_back(call);
        if (auto store = dyn_cast<LLVM::StoreOp>(operation);
            store && inAllocation(store.getAddr()))
          stores.push_back(store);
        if (isa<LLVM::LifetimeStartOp, LLVM::LifetimeEndOp>(operation) &&
            inAllocation(operation.getOperand(0)))
          lifetime = true;
      }
    if (writers.empty())
      return false;
    Operation *writer = writers.front();
    auto path = dyn_cast<KfuncCallOp>(writer);
    auto comm = dyn_cast<HelperCallOp>(writer);
    StringRef name = path ? "bpf_path_d_path" : "get_current_comm";
    unsigned capacity = path ? 64 : 16;
    unsigned outputArgument = path ? 1 : 0;
    auto validWriter = [&] {
      if (path)
        return pathResolverOrigin(path, frame);
      const auto *abi = lookupHelper(name);
      if (frame.kind != "lsm" || frame.attach != "file_open" ||
          !abi || comm.getId() != static_cast<uint64_t>(abi->id) ||
          comm.getArgs().size() != 2 || comm.getNumResults() != 1 ||
          !comm.getResult(0).getType().isInteger(64) ||
          !comm.getArgs()[1].getType().isInteger(64))
        return false;
      auto count = constantInteger(comm.getArgs()[1]);
      return count && *count == capacity;
    };
    auto cycles = [&](Block *block) {
      return llvm::any_of(block->getTerminator()->getSuccessors(),
                          [&](Block *successor) {
                            return frame.cfg.reaches(successor, block);
                          });
    };
    if (writers.size() != 1 || lifetime || width != 1 ||
        addresses.extent(target) != capacity || stores.size() != capacity / 8 ||
        !closedAllocation(target, name) || !validWriter() ||
        cycles(writer->getBlock()) || cycles(consumer->getBlock()) ||
        !frame.dominance.dominates(writer, consumer)) {
      fail(consumer, "invalid private resolver buffer definition");
      return true;
    }
    auto buffer = addresses.get(writer->getOperand(outputArgument), frame);
    if (!buffer.offset || *buffer.offset != 0) {
      fail(writer, "resolver writer must use the whole private buffer");
      return true;
    }
    std::set<int64_t> initialized;
    for (auto store : stores) {
      auto address = addresses.get(store.getAddr(), frame);
      auto zero = constantInteger(store.getValue());
      if (!address.offset || *address.offset < 0 || *address.offset > capacity - 8 ||
          *address.offset % 8 || !initialized.insert(*address.offset).second ||
          !store.getValue().getType().isInteger(64) || !zero ||
          !zero->isZero() || cycles(store->getBlock()) ||
          !frame.dominance.dominates(store, writer)) {
        fail(store, "invalid resolver buffer zero initialization");
        return true;
      }
    }
    Value status = writer->getResult(0);
    auto comparison = [&](Value value, LLVM::ICmpPredicate pred, int64_t n) {
      auto cmp = value.getDefiningOp<LLVM::ICmpOp>();
      if (!cmp || cmp.getPredicate() != pred || cmp.getLhs() != status)
        return false;
      auto constant = constantInteger(cmp.getRhs());
      return constant && *constant == static_cast<uint64_t>(n);
    };
    bool range = false;
    std::set<int64_t> continued;
    for (Block *block : frame.cfg.blocks) {
      auto branch = dyn_cast<LLVM::CondBrOp>(block->getTerminator());
      if (!branch || branch.getTrueDest() == branch.getFalseDest())
        continue;
      auto edgeDominates = [&](Block *dest) {
        return dest->getSinglePredecessor() == block &&
               frame.dominance.dominates(dest, consumer->getBlock());
      };
      if (comm && edgeDominates(branch.getTrueDest()) &&
          comparison(branch.getCondition(), LLVM::ICmpPredicate::eq, 0))
        range = true;
      auto andOp = branch.getCondition().getDefiningOp<LLVM::AndOp>();
      if (path && andOp && edgeDominates(branch.getTrueDest()) &&
          comparison(andOp.getLhs(), LLVM::ICmpPredicate::sge, 2) &&
          comparison(andOp.getRhs(), LLVM::ICmpPredicate::sle, 64))
        range = true;
      if (path && edgeDominates(branch.getFalseDest()))
        for (int64_t n = 2; n <= *target.offset; ++n)
          if (comparison(branch.getCondition(), LLVM::ICmpPredicate::eq, n))
            continued.insert(n);
    }
    if (!range || (path && continued.size() !=
                      static_cast<size_t>(std::max<int64_t>(0, *target.offset - 1)))) {
      fail(consumer, "resolver byte read lacks its status or length guard");
      return true;
    }
    if (path) {
      deps.add(d::filePathOriginKey(b));
      value(writer->getOperand(0), frame);
    }
    StringRef api = path ? "kfunc" : "helper";
    deps.add(d::outputKey(b, api, name, outputArgument));
    deps.add(d::outcomeKey(b, api, name, "output-write"));
    return true;
  }

  void privateRead(Value pointer, int64_t width, Operation *consumer,
                   RawFrame &frame) {
    Address target = addresses.get(pointer, frame);
    if (target.space != Space::Stack || !addresses.within(target, width)) {
      fail(consumer, "unresolved private read address or extent");
      return;
    }
    if (resolverBufferRead(target, width, consumer, frame))
      return;
    if (!closedAllocation(target)) {
      fail(consumer, "private allocation escapes the closed memory contract");
      return;
    }
    struct Definition {
      LLVM::StoreOp store;
      RawFrame *frame;
      Address address;
      int64_t width;
    };
    struct HelperDefinition {
      HelperCallOp call;
      RawFrame *frame;
      Address address;
      int64_t width;
    };
    struct Boundary {
      Operation *op;
      RawFrame *frame;
    };
    SmallVector<Definition> stores;
    SmallVector<HelperDefinition> helpers;
    SmallVector<Boundary> boundaries;
    for (auto &[id, stored] : graph.frames) {
      RawFrame &other = *stored;
      for (Block *block : other.cfg.blocks)
        for (Operation &operation : *block) {
          Operation *op = &operation;
          if (auto store = dyn_cast<LLVM::StoreOp>(op)) {
            Address at = addresses.get(store.getAddr(), other);
            if (at.space != Space::Stack || at.root != target.root ||
                at.frame != target.frame)
              continue;
            auto bytes = addresses.bytes(store.getValue().getType());
            if (!bytes || !addresses.within(at, *bytes)) {
              fail(op, "partial or ambiguous private definition");
              return;
            }
            bool overlaps = *at.offset < *target.offset + width &&
                            *target.offset < *at.offset + *bytes;
            if (!overlaps)
              continue;
            stores.push_back({store, &other, at, *bytes});
          } else if (isa<LLVM::LifetimeStartOp, LLVM::LifetimeEndOp>(op)) {
            Address at = addresses.get(op->getOperand(0), other);
            if (at.space == Space::Stack && at.root == target.root &&
                at.frame == target.frame)
              boundaries.push_back({op, &other});
          } else if (auto helper = dyn_cast<HelperCallOp>(op)) {
            if (helper.getCallee() == "probe_read_kernel" ||
                helper.getCallee() == "probe_read_user") {
              if (helper.getArgs().size() != 3) {
                fail(op, "bounded helper definition ABI differs");
                return;
              }
              Address at = addresses.get(helper.getArgs()[0], other);
              if (at.space == Space::Stack && at.root == target.root &&
                  at.frame == target.frame) {
                auto count = constantInteger(helper.getArgs()[1]);
                if (!count || count->isNegative() ||
                    count->getActiveBits() > 63 ||
                    !addresses.within(at, count->getZExtValue())) {
                  fail(op, "bounded helper definition shape differs");
                  return;
                }
                int64_t n = count->getZExtValue();
                if (*at.offset < *target.offset + width &&
                    *target.offset < *at.offset + n)
                  helpers.push_back({helper, &other, at, n});
              }
            }
          }
        }
    }
    if (stores.empty()) {
      fail(consumer, "uninitialized private cell");
      return;
    }
    if (stores.size() != 1) {
      fail(consumer, "unsupported reaching-definition selection");
      return;
    }
    auto definition = stores.front();
    if (helpers.empty() && (*definition.address.offset != *target.offset ||
                            definition.width != width)) {
      fail(definition.store, "partial or ambiguous private definition");
      return;
    }
    Operation *at = consumer;
    RawFrame *scope = &frame;
    while (scope != definition.frame && scope->parent) {
      at = scope->invocation;
      scope = scope->parent;
    }
    if (scope != definition.frame ||
        !scope->dominance.dominates(definition.store, at)) {
      fail(consumer, "private initialization does not dominate its consumer");
      return;
    }
    for (auto boundary : boundaries)
      if (boundary.frame != definition.frame ||
          reachesWithout(boundary.op, at, definition.store,
                         *definition.frame)) {
        fail(boundary.op, "private definition crosses a lifetime boundary");
        return;
      }
    if (!helpers.empty()) {
      auto extent = addresses.extent(target);
      auto initial = constantInteger(definition.store.getValue());
      auto allocation = target.root.getDefiningOp<LLVM::AllocaOp>();
      uint64_t alignment = allocation.getAlignment().value_or(
          addresses.layout.getTypeABIAlignment(allocation.getElemType()));
      // A 16-byte copy: one probe_read_kernel fills a whole private 16-byte
      // object and the consumer reads one byte of it. Per consumer, this
      // checks that the 8-byte slot holding that byte has exactly one
      // aligned zero store dominating the read; the slot a consumer does
      // not read is not checked here. Only this exercised shape is accepted.
      bool byteCopy = helpers.size() == 1 && extent && *extent == 16 &&
                      width == 1 &&
                      helpers.front().call.getCallee() == "probe_read_kernel" &&
                      helpers.front().width == *extent &&
                      *helpers.front().address.offset == 0 &&
                      *definition.address.offset == (*target.offset & ~int64_t(7));
      if (helpers.size() != 1 || !extent || (*extent != 8 && !byteCopy) ||
          alignment < 8 || !initial || !initial->isZero() ||
          definition.width != 8 ||
          (!byteCopy && (*definition.address.offset != 0 || *target.offset != 0)) ||
          (width != 1 && width != 2 && width != 4 && width != 8)) {
        fail(consumer,
             "probe definition requires one aligned zero initializer");
        return;
      }
      auto producer = helpers.front();
      const auto *abi = lookupHelper(producer.call.getCallee());
      if (!abi || producer.call.getId() != static_cast<uint64_t>(abi->id) ||
          producer.frame != definition.frame ||
          producer.width != (byteCopy ? *extent : width) ||
          *producer.address.offset != 0) {
        fail(producer.call, "bounded helper definition shape differs");
        return;
      }
      if (!scope->dominance.dominates(definition.store, producer.call) ||
          !scope->dominance.dominates(producer.call, at)) {
        fail(producer.call, "helper output does not dominate its consumer");
        return;
      }
      deps.add(d::outputKey(b, "helper", producer.call.getCallee(), 0));
      deps.add(d::outcomeKey(b, "helper", producer.call.getCallee(),
                             "output-write"));
      Value source = producer.call.getArgs()[2];
      // A CO-RE address becomes a field read only at this actual SDK read.
      Value stripped = source;
      if (auto cast = stripped.getDefiningOp<LLVM::PtrToIntOp>();
          cast && cast.getResult().getType().isInteger(64))
        stripped = cast.getArg();
      if (auto field = stripped.getDefiningOp<CoreFieldAddrOp>()) {
        const auto *decl = kernelField(field.getStructName(), field.getField());
        int64_t fieldWidth =
            decl ? (!decl->ptrTo.empty() || decl->voidPtr ? 8
                                                          : decl->type.bits / 8)
                 : 0;
        if (!decl || !decl->embedded.empty() || decl->arrayCount ||
            fieldWidth != width) {
          fail(producer.call,
               "probe source field shape requires matching schema");
          return;
        }
        deps.add(d::fieldKey(b, field.getStructName(), field.getField()));
      }
      value(source, *producer.frame);
      value(producer.call.getArgs()[1], *producer.frame);
      control(producer.call, *producer.frame);
      // Do not add the return/status key here. The actual SSA selector must
      // retain it independently; otherwise status-loss would be hidden.
    }
    value(definition.store.getValue(), *definition.frame);
    control(definition.store, *definition.frame);
  }
  // Describe a compared value of the connect rule from its raw producers:
  // context slots, CO-RE field loads through them, one byte inside a CO-RE
  // array address, and a constant mask of such a byte. Anything else is "".
  std::string connectSubject(Value v, RawFrame &frame) {
    if (auto arg = dyn_cast<BlockArgument>(v)) {
      if (connectBytes && arg.getOwner() == connectBytes)
        return "b" + std::to_string(arg.getArgNumber());
      return "";
    }
    Operation *op = v.getDefiningOp();
    if (!op)
      return "";
    if (connectRead && op == connectRead.getOperation() &&
        connectRead->getNumResults() == 1)
      return "read.status";
    if (auto load = dyn_cast<LLVM::LoadOp>(op)) {
      // A byte of the private buffer that the bounded read filled, read
      // after it.
      Value addr = load.getAddr();
      int64_t at = 0;
      if (auto gep = addr.getDefiningOp<LLVM::GEPOp>()) {
        auto offset = addresses.gepOffset(gep);
        if (!offset || gep.getElemType() != IntegerType::get(gep.getContext(), 8))
          addr = Value();
        else {
          at = *offset;
          addr = gep.getBase();
        }
      }
      if (connectRead && addr && addr == connectReadBuffer &&
          load.getResult().getType().isInteger(8) &&
          frame.dominance.properlyDominates(connectRead.getOperation(), op))
        return "stack+" + std::to_string(at);
    }
    if (auto arg = dyn_cast<CtxArgOp>(op)) {
      if (arg.getCtx() != frame.fn.getBody().front().getArgument(0) ||
          arg.getOffset() != arg.getIndex() * 8 || arg.getFieldBytes() != 8)
        return "";
      return "arg" + std::to_string(arg.getIndex());
    }
    if (auto trunc = dyn_cast<LLVM::TruncOp>(op)) {
      auto width = dyn_cast<IntegerType>(trunc.getResult().getType());
      std::string inner = connectSubject(trunc.getArg(), frame);
      if (!width || inner.empty() || !trunc.getArg().getType().isInteger(64))
        return "";
      return inner + ".i" + std::to_string(width.getWidth());
    }
    if (auto load = dyn_cast<CoreFieldLoadOp>(op)) {
      std::string base = connectSubject(load.getPtr(), frame);
      if (base.empty())
        return "";
      return base + "->" + load.getStructName().str() + "." +
             load.getField().str();
    }
    if (auto both = dyn_cast<LLVM::AndOp>(op)) {
      auto mask = constantInteger(both.getRhs());
      std::string inner = connectSubject(both.getLhs(), frame);
      if (!mask || inner.empty() || !both.getResult().getType().isInteger(8))
        return "";
      return inner + "&" + std::to_string(mask->getZExtValue());
    }
    if (auto load = dyn_cast<LLVM::LoadOp>(op)) {
      auto gep = load.getAddr().getDefiningOp<LLVM::GEPOp>();
      auto field = gep ? gep.getBase().getDefiningOp<CoreFieldAddrOp>()
                       : CoreFieldAddrOp{};
      auto offset = gep ? addresses.gepOffset(gep) : std::nullopt;
      if (!load.getResult().getType().isInteger(8) || !field || !offset ||
          gep.getElemType() != IntegerType::get(gep.getContext(), 8))
        return "";
      std::string base = connectSubject(field.getPtr(), frame);
      if (base.empty())
        return "";
      return base + "->" + field.getStructName().str() + "." +
             field.getField().str() + "+" + std::to_string(*offset);
    }
    return "";
  }
  // The bounded read of the mapped path, its private buffer and the join of
  // the four address bytes, while connectRule walks one rule.
  HelperCallOp connectRead;
  Value connectReadBuffer;
  Block *connectBytes = nullptr;
  // The native IPv6 block: the one target of the discriminator's not-mapped
  // edges, when the rule has native IPv6 coverage.
  Block *connectNative = nullptr;
  // Describe the bounded copy of the mapped path: probe_read_kernel into the
  // whole of one private stack object whose only other users are byte loads,
  // with a constant size, from a constant byte offset of the address
  // argument. Anything else is "".
  std::string connectReadText(HelperCallOp call, RawFrame &frame) {
    const auto *abi = lookupHelper("probe_read_kernel");
    if (call.getCallee() != "probe_read_kernel" || !abi ||
        call.getId() != static_cast<uint64_t>(abi->id) ||
        call.getArgs().size() != 3 || call->getNumResults() != 1)
      return "";
    auto alloca = call.getArgs()[0].getDefiningOp<LLVM::AllocaOp>();
    auto array = alloca ? dyn_cast<LLVM::LLVMArrayType>(alloca.getElemType())
                        : LLVM::LLVMArrayType{};
    auto count = alloca ? constantInteger(alloca.getArraySize()) : std::nullopt;
    if (!array || !array.getElementType().isInteger(8) || !count || !count->isOne())
      return "";
    Value buffer = alloca.getResult();
    // A byte load after the copy, or one 8-byte zero store before it.
    auto byteLoad = [&](Operation *user, Value addr) {
      if (auto store = dyn_cast<LLVM::StoreOp>(user)) {
        auto zero = constantInteger(store.getValue());
        return store.getAddr() == addr && zero && zero->isZero() &&
               zero->getBitWidth() == 64 &&
               frame.dominance.properlyDominates(user, call.getOperation());
      }
      auto load = dyn_cast<LLVM::LoadOp>(user);
      return load && load.getAddr() == addr && load.getResult().getType().isInteger(8) &&
             frame.dominance.properlyDominates(call.getOperation(), user);
    };
    // Every 8-byte slot of the buffer has exactly one zero initializer.
    std::map<int64_t, int> initializers;
    auto initializer = [&](Operation *user, int64_t at) {
      if (isa<LLVM::StoreOp>(user))
        ++initializers[at];
    };
    for (OpOperand &use : buffer.getUses()) {
      Operation *user = use.getOwner();
      if (user == call.getOperation() && use.getOperandNumber() == 0)
        continue;
      initializer(user, 0);
      if (byteLoad(user, buffer) || isa<LLVM::LifetimeStartOp, LLVM::LifetimeEndOp>(user))
        continue;
      auto gep = dyn_cast<LLVM::GEPOp>(user);
      if (!gep || gep.getBase() != buffer || !addresses.gepOffset(gep) ||
          !llvm::all_of(gep.getResult().getUsers(),
                        [&](Operation *u) { return byteLoad(u, gep.getResult()); }))
        return "";
      for (Operation *u : gep.getResult().getUsers())
        initializer(u, *addresses.gepOffset(gep));
    }
    std::string inits;
    for (int64_t at = 0; at < array.getNumElements(); at += 8) {
      if (initializers[at] != 1)
        return "";
      inits += (at ? "," : "") + std::to_string(at);
    }
    if (static_cast<int64_t>(initializers.size()) != array.getNumElements() / 8)
      return "";
    auto size = constantInteger(call.getArgs()[1]);
    auto src = call.getArgs()[2].getDefiningOp<LLVM::GEPOp>();
    auto from = src ? addresses.gepOffset(src) : std::nullopt;
    if (!size || size->isNegative() || !src || !from ||
        src.getElemType() != IntegerType::get(src.getContext(), 8))
      return "";
    std::string base = connectSubject(src.getBase(), frame);
    if (base.empty())
      return "";
    connectReadBuffer = buffer;
    return "read probe_read_kernel id=" + std::to_string(abi->id) + " dst=stack[0," +
           std::to_string(array.getNumElements()) + ") zero=" + inits +
           " size=" + std::to_string(size->getSExtValue()) + " src=" + base + "+" +
           std::to_string(*from);
  }
  // Rebuild the ordered steps of the IPv4 TCP connect rule from the chain of
  // conditional branches that leaves into this i1 join, each exit carrying a
  // constant. The text is compared with the source's steps, built from the
  // reviewed prefix; a changed constant, predicate, operand, order or exit
  // value changes the text. Nothing is added when the shape does not match.
  // With IPv4-mapped coverage the family test forks: each side is walked to
  // its branch into one block of four i8 arguments, which then continues the
  // chain; the fork, the bounded read and both sides' four bytes are part of
  // the text.
  void connectRule(BlockArgument joinArg, RawFrame &frame) {
    namespace c = bpfmlir::connect;
    Block *join = joinArg.getOwner();
    if (frame.kind != "lsm" || frame.attach != "socket_connect" ||
        !joinArg.getType().isInteger(1) || join->getNumArguments() != 1)
      return;
    llvm::SmallPtrSet<Block *, 32> preds;
    for (Block *pred : join->getPredecessors())
      preds.insert(pred);
    // The head is the predecessor that dominates every other predecessor.
    Block *head = nullptr;
    for (Block *candidate : preds) {
      if (!llvm::all_of(preds, [&](Block *other) {
            return other == candidate || frame.dominance.dominates(candidate, other);
          }))
        continue;
      if (head)
        return;
      head = candidate;
    }
    if (!head)
      return;
    auto exitConstant = [&](ValueRange operands) -> std::optional<bool> {
      if (operands.size() != 1)
        return std::nullopt;
      auto value = constantInteger(operands.front());
      if (!value || value->getBitWidth() != 1)
        return std::nullopt;
      return !value->isZero();
    };
    connectRead = {};
    connectReadBuffer = {};
    connectBytes = nullptr;
    connectNative = nullptr;
    auto reset = llvm::make_scope_exit([&] {
      connectRead = {};
      connectReadBuffer = {};
      connectBytes = nullptr;
      connectNative = nullptr;
    });
    std::string out;
    auto add = [&](const std::string &text) {
      out += (out.empty() ? "" : ";") + text;
    };
    llvm::SmallPtrSet<Block *, 32> visited;
    enum class End { Fail, Join, Bytes };
    // Walk from block until the chain exits into the join (Join) or branches
    // into a block of four i8 arguments (Bytes: that block and the branching
    // block are returned).
    std::function<End(Block *, bool, Block *&, Block *&)> walk =
        [&](Block *block, bool fork, Block *&bytes, Block *&last) -> End {
      for (;;) {
        if (!visited.insert(block).second)
          return End::Fail;
        for (Operation &op : block->without_terminator()) {
          auto call = dyn_cast<HelperCallOp>(&op);
          if (!call)
            continue;
          if (connectRead)
            return End::Fail;
          std::string text = connectReadText(call, frame);
          if (text.empty())
            return End::Fail;
          connectRead = call;
          add(text);
        }
        Operation *term = block->getTerminator();
        if (auto br = dyn_cast<LLVM::BrOp>(term)) {
          if (br.getDest() == join) {
            auto value = exitConstant(br.getDestOperands());
            if (!value)
              return End::Fail;
            add(std::string("end=") + (*value ? "1" : "0"));
            return End::Join;
          }
          Block *dest = br.getDest();
          if (dest == connectBytes || dest->getNumArguments() != 4 ||
              br.getDestOperands().size() != 4)
            return End::Fail;
          std::string text = "bytes=";
          for (auto [i, operand] : llvm::enumerate(br.getDestOperands())) {
            std::string subject = connectSubject(operand, frame);
            if (subject.empty() || !operand.getType().isInteger(8))
              return End::Fail;
            text += (i ? "," : "") + subject;
          }
          add(text);
          bytes = dest;
          last = block;
          return End::Bytes;
        }
        auto edge = dyn_cast<LLVM::CondBrOp>(term);
        auto cmp = edge ? edge.getCondition().getDefiningOp<LLVM::ICmpOp>()
                        : LLVM::ICmpOp{};
        if (!edge || !cmp || edge.getTrueDest() == edge.getFalseDest())
          return End::Fail;
        std::string subject = connectSubject(cmp.getLhs(), frame);
        int64_t constant = 0;
        if (cmp.getRhs().getDefiningOp<LLVM::ZeroOp>() &&
            isa<LLVM::LLVMPointerType>(cmp.getLhs().getType())) {
          constant = 0;
        } else if (auto number = constantInteger(cmp.getRhs())) {
          constant = number->getBitWidth() == 8
                         ? static_cast<int64_t>(number->getZExtValue())
                         : number->getSExtValue();
        } else
          return End::Fail;
        StringRef predicate =
            cmp.getPredicate() == LLVM::ICmpPredicate::eq    ? "eq"
            : cmp.getPredicate() == LLVM::ICmpPredicate::slt ? "slt"
                                                             : "";
        if (subject.empty() || predicate.empty())
          return End::Fail;
        bool exitWhen = edge.getTrueDest() == join;
        if (!fork && !exitWhen && edge.getFalseDest() != join) {
          // An edge into the native IPv6 block: the continuation has this
          // block as its single predecessor, the other side is the one
          // native block, shared by every such edge, without arguments.
          Block *onTrue = edge.getTrueDest(), *onFalse = edge.getFalseDest();
          bool trueNext = onTrue->getSinglePredecessor() == block;
          bool falseNext = onFalse->getSinglePredecessor() == block;
          if (trueNext == falseNext || !edge.getTrueDestOperands().empty() ||
              !edge.getFalseDestOperands().empty())
            return End::Fail;
          Block *native = trueNext ? onFalse : onTrue;
          if (native->getNumArguments() != 0 ||
              (connectNative && connectNative != native))
            return End::Fail;
          connectNative = native;
          add(c::stepToNative(subject, predicate, constant, !trueNext));
          block = trueNext ? onTrue : onFalse;
          continue;
        }
        if (!exitWhen && edge.getFalseDest() != join) {
          // The family fork: both sides end in the same block of four bytes,
          // reached from exactly those two sides.
          Block *onTrue = edge.getTrueDest(), *onFalse = edge.getFalseDest();
          if (!fork || !edge.getTrueDestOperands().empty() ||
              !edge.getFalseDestOperands().empty() ||
              onTrue->getSinglePredecessor() != block ||
              onFalse->getSinglePredecessor() != block)
            return End::Fail;
          add(subject + " " + predicate.str() + " " + std::to_string(constant) + " fork");
          Block *bytesT = nullptr, *bytesF = nullptr, *lastT = nullptr, *lastF = nullptr;
          add("path=T");
          if (walk(onTrue, false, bytesT, lastT) != End::Bytes)
            return End::Fail;
          add("path=F");
          if (walk(onFalse, false, bytesF, lastF) != End::Bytes)
            return End::Fail;
          llvm::SmallPtrSet<Block *, 4> into;
          for (Block *pred : bytesT->getPredecessors())
            into.insert(pred);
          if (bytesT != bytesF || lastT == lastF || into.size() != 2 ||
              !into.count(lastT) || !into.count(lastF) ||
              llvm::range_size(bytesT->getPredecessors()) != 2)
            return End::Fail;
          if (connectNative) {
            // Every edge into the native block was walked above; the block
            // is then walked to its own exit into the decision.
            if (!llvm::all_of(connectNative->getPredecessors(),
                              [&](Block *pred) { return visited.count(pred); }))
              return End::Fail;
            add(c::kNativeIPv6Exit.str());
            Block *bytesN = nullptr, *lastN = nullptr;
            if (walk(connectNative, false, bytesN, lastN) != End::Join)
              return End::Fail;
          }
          add("join");
          connectBytes = bytesT;
          block = bytesT;
          fork = false;
          continue;
        }
        auto value = exitConstant(exitWhen ? edge.getTrueDestOperands()
                                           : edge.getFalseDestOperands());
        Block *next = exitWhen ? edge.getFalseDest() : edge.getTrueDest();
        if (!value || next->getSinglePredecessor() != block)
          return End::Fail;
        add(c::step(subject, predicate, constant, exitWhen, *value));
        block = next;
      }
    };
    Block *bytes = nullptr, *last = nullptr;
    if (walk(head, true, bytes, last) != End::Join)
      return;
    if (!llvm::all_of(preds, [&](Block *pred) { return visited.count(pred); }))
      return;
    deps.add(d::connectRuleKey(b, out));
  }
  // Reconstruct the exact-path witness from the compared values and
  // dominating equality edges, independently of lowering annotations.
  void exactExecPath(LLVM::AndOp both, RawFrame &frame) {
    if (frame.kind != "lsm_s" || frame.attach != "bprm_check_security")
      return;
    auto terminator = both.getLhs().getDefiningOp<LLVM::ICmpOp>();
    auto length = both.getRhs().getDefiningOp<LLVM::ICmpOp>();
    if (!terminator || !length ||
        terminator.getPredicate() != LLVM::ICmpPredicate::eq ||
        length.getPredicate() != LLVM::ICmpPredicate::eq)
      return;
    auto resolver = length.getLhs().getDefiningOp<KfuncCallOp>();
    auto count = constantInteger(length.getRhs());
    auto nul = constantInteger(terminator.getRhs());
    auto end = terminator.getLhs().getDefiningOp<LLVM::LoadOp>();
    if (!resolver || resolver.getCallee() != "bpf_path_d_path" ||
        !pathResolverOrigin(resolver, frame) || !count || count->ult(2) ||
        count->ugt(64) || !nul || !nul->isZero() || !end ||
        !end.getResult().getType().isInteger(8))
      return;
    Address buf = addresses.get(resolver.getArgs()[1], frame);
    Address endByte = addresses.get(end.getAddr(), frame);
    if (endByte.root != buf.root || endByte.frame != &frame ||
        !endByte.offset || *endByte.offset != static_cast<int64_t>(count->getZExtValue() - 1))
      return;

    auto finish = dyn_cast<LLVM::BrOp>(both->getBlock()->getTerminator());
    if (!finish || finish.getDestOperands().empty() ||
        finish.getDestOperands().front() != both.getResult())
      return;
    std::string literal(static_cast<size_t>(count->getZExtValue() - 1), '\0');
    for (Block *block : frame.cfg.blocks) {
      auto edge = dyn_cast<LLVM::CondBrOp>(block->getTerminator());
      if (!edge || edge.getTrueDest() == edge.getFalseDest() ||
          edge.getTrueDest()->getSinglePredecessor() != block ||
          !frame.dominance.dominates(edge.getTrueDest(), both->getBlock()))
        continue;
      auto cmp = edge.getCondition().getDefiningOp<LLVM::ICmpOp>();
      if (!cmp || cmp.getPredicate() != LLVM::ICmpPredicate::eq)
        continue;
      auto byte = cmp.getLhs().getDefiningOp<LLVM::LoadOp>();
      auto expected = constantInteger(cmp.getRhs());
      if (!byte || !byte.getResult().getType().isInteger(8) ||
          !expected || expected->isZero())
        continue;
      Address at = addresses.get(byte.getAddr(), frame);
      if (at.root != buf.root || at.frame != &frame || !at.offset ||
          *at.offset < 0 || static_cast<size_t>(*at.offset) >= literal.size())
        continue;
      auto args = edge.getFalseDestOperands();
      auto mismatch = !args.empty() ? constantInteger(args.front())
                                       : std::nullopt;
      if (edge.getFalseDest() != finish.getDest() ||
          !mismatch || !mismatch->isZero())
        return;
      char &slot = literal[*at.offset];
      char wanted = static_cast<char>(expected->getZExtValue());
      if (slot && slot != wanted)
        return;
      slot = wanted;
    }
    if (literal.front() == '/' && literal.find('\0') == std::string::npos)
      deps.add(d::exactExecPathKey(b, literal));
  }
  void value(Value v) { value(v, root); }
  void value(Value v, RawFrame &frame) {
    if (!seen[&frame].insert(v).second)
      return;
    auto fn = frame.fn;
    auto &cfg = frame.cfg;
    if (auto argument = dyn_cast<BlockArgument>(v)) {
      Block *block = argument.getOwner();
      if (block == &fn.getBody().front()) {
        if (frame.parent) {
          auto actual = frame.actuals.find(v);
          if (actual == frame.actuals.end())
            fail(fn, "unresolved raw actual/formal binding");
          else
            value(actual->second, *frame.parent);
        } else if (argument.getArgNumber() != 0)
          fail(fn, "unresolved raw function argument binding");
        return;
      }
      connectRule(argument, frame);
      for (Block *pred : block->getPredecessors()) {
        if (!cfg.index.count(pred))
          continue;
        auto *term = pred->getTerminator();
        auto branch = dyn_cast<BranchOpInterface>(term);
        if (!branch) {
          fail(term, "unresolved raw phi predecessor");
          continue;
        }
        control(term, frame);
        // Selecting the incoming definition is data dependence on the edge,
        // including the two-edges-to-one-block case, not only block control.
        if (term->getNumSuccessors() > 1)
          value(term->getOperand(0), frame);
        for (unsigned i = 0; i < term->getNumSuccessors(); ++i) {
          if (term->getSuccessor(i) != block)
            continue;
          auto inputs = branch.getSuccessorOperands(i);
          if (inputs.getProducedOperandCount() ||
              argument.getArgNumber() >= inputs.getForwardedOperands().size()) {
            fail(term, "unresolved raw phi binding");
            continue;
          }
          value(inputs.getForwardedOperands()[argument.getArgNumber()], frame);
        }
      }
      return;
    }
    auto result = cast<OpResult>(v);
    Operation *op = result.getOwner();
    StringRef name = op->getName().getStringRef();
    if (rawArithmetic(name)) {
      if (auto both = dyn_cast<LLVM::AndOp>(op))
        exactExecPath(both, frame);
      for (Value operand : op->getOperands())
        value(operand, frame);
    } else if (auto call = dyn_cast<LLVM::CallOp>(op)) {
      RawFrame *child = frame.children.lookup(op);
      if (!child) {
        fail(op, "unresolved raw result invocation");
        return;
      }
      bool found = false;
      for (Block *block : child->cfg.blocks) {
        auto ret = dyn_cast<LLVM::ReturnOp>(block->getTerminator());
        if (!ret)
          continue;
        if (result.getResultNumber() >= ret.getNumOperands()) {
          fail(op, "raw callee return arity differs");
          continue;
        }
        found = true;
        value(ret.getOperand(result.getResultNumber()), *child);
        control(ret, *child);
      }
      if (!found)
        fail(op, "raw callee has no result definition");
    } else if (auto load = dyn_cast<LLVM::LoadOp>(op)) {
      auto width = addresses.bytes(load.getResult().getType());
      if (!width ||
          !isa<IntegerType, LLVM::LLVMPointerType>(load.getResult().getType()))
        fail(op, "unsupported private load width");
      else {
        Address address = addresses.get(load.getAddr(), frame);
        if (address.space == Space::Field && address.offset &&
            load.getResult().getType().isInteger(8) && *width == 1) {
          // One byte inside a declared array of 8-bit kernel integers.
          auto field = kernelField(address.structure, address.field);
          if (!field || !field->arrayCount || field->type.bits != 8 ||
              *address.offset < 0 ||
              static_cast<uint64_t>(*address.offset) >= field->arrayCount) {
            fail(op, "kernel byte read requires a declared 8-bit array field");
            return;
          }
          deps.add(d::fieldKey(b, address.structure, address.field));
          value(load.getAddr(), frame);
        } else if (address.space == Space::Packet &&
            isa<IntegerType>(load.getResult().getType()) && *width <= 8) {
          deps.add(b.getDictionaryAttr(
              {b.getNamedAttr("tag", b.getStringAttr("packet"))}));
          value(load.getAddr(), frame);
        } else if (address.space == Space::Map ||
                   address.space == Space::Global) {
          int64_t expectedWidth = 0;
          // A task_storage record value: one declared integer field, found by
          // its exact offset and width, is its own named cell.
          if (schema && address.offset && address.space == Space::Map) {
            auto helper = address.root.getDefiningOp<HelperCallOp>();
            const ::ebpf::Field *cell = nullptr;
            if (helper && helper.getCallee() == "task_storage_get")
              for (const auto &map : schema->maps())
                if (map.symbol == address.symbol &&
                    map.kind == ::ebpf::MapKind::TaskStorage && map.value)
                  if (const auto *ref = std::get_if<::ebpf::RecordRefType>(&map.value->v))
                    for (const auto &record : schema->records())
                      if (record.symbol == ref->symbol)
                        for (const auto &f : record.fields)
                          if (f.offset == static_cast<uint64_t>(*address.offset))
                            cell = &f;
            if (helper && helper.getCallee() == "task_storage_get") {
              const auto *type = cell ? std::get_if<::ebpf::IntType>(&cell->type.v) : nullptr;
              if (!type || type->bits / 8 != *width) {
                fail(op, "storage read requires a declared integer field of a task_storage record");
                return;
              }
              deps.add(d::memoryKey(b, "map", address.symbol, cell->name));
              value(load.getAddr(), frame);
              return;
            }
          }
          if (schema && address.offset && *address.offset == 0) {
            if (address.space == Space::Map &&
                address.root.getDefiningOp<HelperCallOp>()) {
              for (const auto &map : schema->maps())
                if (map.symbol == address.symbol && map.value)
                  if (const auto *type =
                          std::get_if<::ebpf::IntType>(&map.value->v))
                    expectedWidth = type->bits / 8;
            } else if (address.space == Space::Global) {
              if (const auto *global = schema->global(address.symbol);
                  global && !global->isRecord() && !global->isKptr())
                expectedWidth = global->isKaddr() ? 8 : global->type.bits / 8;
            }
          }
          if (expectedWidth != *width) {
            fail(op, "shared read requires a declared whole scalar cell");
            return;
          }
          deps.add(d::memoryKey(b,
                                address.space == Space::Map ? "map" : "global",
                                address.symbol));
          value(load.getAddr(), frame);
        } else
          privateRead(load.getAddr(), *width, op, frame);
      }
    } else if (auto address = dyn_cast<LLVM::AddressOfOp>(op)) {
      Address resolved = addresses.get(v, frame);
      if (resolved.space != Space::Map && resolved.space != Space::Global &&
          resolved.space != Space::Literal && resolved.space != Space::Function)
        fail(op, "unresolved named address dependency");
    } else if (isa<LLVM::AllocaOp>(op)) {
      Address address = addresses.get(v, frame);
      if (address.space != Space::Stack)
        fail(op, "unresolved private allocation extent");
    } else if (auto call = dyn_cast<HelperCallOp>(op)) {
      const auto *abi = lookupHelper(call.getCallee());
      if (!abi || static_cast<uint64_t>(abi->id) != call.getId() ||
          call.getNumResults() != 1 || call.getArgs().size() != abi->numArgs) {
        fail(op, "raw helper ABI differs");
        return;
      }
      deps.add(d::resultKey(b, "helper", call.getCallee(),
                            result.getResultNumber()));
      if (call.getCallee() == "map_lookup_elem" ||
          call.getCallee() == "map_lookup_percpu_elem") {
        Address mapAddress = addresses.get(call.getArgs()[0], frame);
        const ::ebpf::IntType *key = nullptr;
        if (schema && mapAddress.space == Space::Map && mapAddress.offset &&
            *mapAddress.offset == 0 &&
            mapAddress.root.getDefiningOp<LLVM::AddressOfOp>())
          for (const auto &map : schema->maps())
            if (map.symbol == mapAddress.symbol && map.key)
              key = std::get_if<::ebpf::IntType>(&map.key->v);
        if (!key) {
          fail(op, "map lookup requires a declared scalar key");
          return;
        }
        privateRead(call.getArgs()[1], key->bits / 8, op, frame);
        value(call.getArgs()[0], frame);
        for (Value operand : call.getArgs().drop_front(2))
          value(operand, frame);
      } else if (call.getCallee() == "strncmp") {
        auto args = call.getArgs();
        auto field = args[0].getDefiningOp<CoreFieldAddrOp>();
        APInt length;
        const auto *decl =
            field ? kernelField(field.getStructName(), field.getField())
                  : nullptr;
        if (!field || !decl || !decl->arrayCount || decl->type.bits != 8 ||
            !matchPattern(args[1], m_ConstantInt(&length)) ||
            length.isNegative() || length.getActiveBits() > 63 ||
            length.getZExtValue() > decl->arrayCount || !literal(args[2])) {
          fail(op, "unresolved bounded readonly strncmp consumption");
          return;
        }
        deps.add(d::fieldKey(b, field.getStructName(), field.getField()));
        value(args[0], frame);
        value(args[1], frame);
      } else
        for (Value operand : call.getArgs())
          value(operand, frame);
    } else if (auto call = dyn_cast<KfuncCallOp>(op)) {
      if (!e::kfuncFacts(call.getCallee())) {
        fail(op, "unclassified raw kfunc result");
        return;
      }
      deps.add(
          d::resultKey(b, "kfunc", call.getCallee(), result.getResultNumber()));
      if (call.getCallee() == "bpf_path_d_path") {
        if (!pathResolverOrigin(call, frame)) {
          fail(call, "file path resolver origin or ABI differs");
          return;
        }
        deps.add(d::filePathOriginKey(b));
      }
      for (Value operand : call.getArgs())
        value(operand, frame);
    } else if (auto load = dyn_cast<CtxFieldLoadOp>(op)) {
      Address base = addresses.get(load.getCtx(), frame);
      const auto *kind = bpfmlir::lookupProgramKind(frame.kind);
      const auto *field =
          kind ? lookupStructField(kind->ctxStruct, load.getField()) : nullptr;
      if (base.space != Space::Context || !base.offset || *base.offset != 0 ||
          base.frame->kind != frame.kind || !field ||
          !contextLayout(frame, load.getProgType(), load.getAttachType(),
                         load.getStrct(), load.getField(), load.getOffset(),
                         load.getFieldBytes(), load.getResult().getType(), "r",
                         load.getIndex())) {
        fail(op, "raw context read root or layout differs");
        return;
      }
      deps.add(d::fieldKey(b, load.getStrct(), load.getField()));
      value(load.getCtx(), frame);
    } else if (auto load = dyn_cast<CoreFieldLoadOp>(op)) {
      Address base = addresses.get(load.getPtr(), frame);
      auto field = kernelField(load.getStructName(), load.getField());
      bool pointer = isa<LLVM::LLVMPointerType>(load.getResult().getType());
      if (base.space != Space::Kernel || !base.offset || *base.offset != 0 ||
          !field ||
          (pointer
               ? field->ptrTo.empty()
               : (!field->ptrTo.empty() || !field->embedded.empty() ||
                  field->arrayCount ||
                  !load.getResult().getType().isInteger(field->type.bits)))) {
        fail(op, "kernel field read shape requires matching schema");
        return;
      }
      deps.add(d::fieldKey(b, load.getStructName(), load.getField()));
      value(load.getPtr(), frame);
    } else if (auto arg = dyn_cast<CtxArgOp>(op)) {
      Address base = addresses.get(arg.getCtx(), frame);
      if (base.space != Space::Context || !base.offset || *base.offset != 0 ||
          base.frame->kind != frame.kind ||
          !bpfmlir::kindAllows(frame.kind, "ctx.arg") ||
          arg.getIndex() > INT64_MAX / 8 ||
          arg.getOffset() != arg.getIndex() * 8 || arg.getFieldBytes() != 8) {
        fail(op, "raw context argument root or layout differs");
        return;
      }
      deps.add(d::argumentKey(b, frame.kind, arg.getIndex()));
      value(arg.getCtx(), frame);
    } else if (auto arg = dyn_cast<KprobeArgOp>(op)) {
      Address base = addresses.get(arg.getCtx(), frame);
      if (base.space != Space::Context || !base.offset || *base.offset != 0 ||
          base.frame->kind != frame.kind ||
          (!bpfmlir::kindAllows(frame.kind, "kprobe.arg") &&
           !bpfmlir::kindAllows(frame.kind, "uprobe.arg"))) {
        fail(op, "raw probe argument root or layout differs");
        return;
      }
      const auto *decl =
          schema ? schema->program(base.frame->fn.getSymName()) : nullptr;
      if (!decl || decl->arch.empty() || arg.getArch() != decl->arch) {
        fail(op, "raw probe argument requires matching schema architecture");
        return;
      }
      const auto *abi = arg.getN() <= INT_MAX
                            ? lookupKprobeArg(decl->arch, arg.getN())
                            : nullptr;
      if (!abi ||
          arg.getOffset() != static_cast<uint64_t>(abi->offset) ||
          arg.getFieldBytes() != static_cast<uint64_t>(abi->bytes)) {
        fail(op, "raw probe argument root or layout differs");
        return;
      }
      deps.add(d::argumentKey(b, frame.kind, arg.getN()));
      value(arg.getCtx(), frame);
    } else if (auto address = dyn_cast<CoreFieldAddrOp>(op)) {
      // An address is not a read of the pointed-to bytes.
      value(address.getPtr(), frame);
    } else if (isa<CtxPacketOp>(op)) {
      // packet.check bounds establish an address root, not a packet read.
      if (addresses.get(v, frame).space != Space::Packet) {
        fail(op, "raw packet context root or layout differs");
        return;
      }
      for (Value operand : op->getOperands())
        value(operand, frame);
    } else if (auto barrier = dyn_cast<LLVM::InlineAsmOp>(op)) {
      if (!bpfmlir::scalarIdentity(barrier))
        fail(op, "untracked scalar identity barrier");
      else
        value(barrier.getOperand(0), frame);
    } else {
      fail(op, "unsupported raw dependency producer '" + name + "'");
    }
  }
};
bool enforcing(const std::set<std::string> &effects) {
  for (const auto &effect : effects) {
    auto it = e::table().classes.find(effect);
    if (it != e::table().classes.end() && it->second.count("enforce"))
      return true;
  }
  return false;
}
bool forwardIdentity(LLVM::LLVMFuncOp fn, StringRef expectedKind,
                     StringRef expectedAttach) {
  const auto *kind = bpfmlir::lookupProgramKind(expectedKind);
  if (!kind || !fn.getSection())
    return false;
  if (auto actual = fn->getAttrOfType<StringAttr>("bpfabi.prog_type"))
    if (actual.getValue() != kind->progType)
      return false;
  for (const auto *row : bpfmlir::attachRowsOf(*kind))
    if (bpfmlir::lookupProgramAttach(*kind, expectedAttach, row->flags) ==
            row &&
        bpfmlir::sectionOf(*row, expectedAttach) == *fn.getSection())
      return true;
  return false;
}
struct Checker {
  ModuleOp module;
  Builder b;
  const Certificate &cert;
  const ::ebpf::Schema *schema;
  LLVM::LLVMFuncOp fn;
  RawGraph graph;
  Addresses addresses;
  bool bad = false;
  std::set<Occurrence> matched;
  Checker(ModuleOp module, const Certificate &cert, LLVM::LLVMFuncOp fn,
          const ::ebpf::Schema *schema)
      : module(module), b(module.getContext()), cert(cert), schema(schema),
        fn(fn), graph(module, cert, schema), addresses(graph) {}
  void fail(Operation *op, Twine why) {
    op->emitError() << "bpfabi-verify-decisions: " << why;
    bad = true;
  }
  bool exactPriorForward(LLVM::ReturnOp ret, RawFrame &frame) {
    bool exec = frame.kind == "lsm_s" && frame.attach == "bprm_check_security";
    bool connect = frame.kind == "lsm" && frame.attach == "socket_connect";
    auto priorSlot = d::priorVerdictSlot(frame.kind, frame.attach);
    if (!frame.program || !priorSlot ||
        ret.getNumOperands() != 1 || !ret.getOperand(0).getType().isInteger(32))
      return false;
    auto *decl = schema ? schema->program(frame.fn.getSymName()) : nullptr;
    auto nullableOrNot = [](const std::string &got, StringRef want) {
      return got == want || got == (want + "?").str();
    };
    StringRef argument = exec ? "linux_binprm" : "file";
    if (connect) {
      if (!decl || decl->args.size() != 3 ||
          !nullableOrNot(decl->args[0], "socket") ||
          !nullableOrNot(decl->args[1], "sockaddr") || decl->args[2] != "i32")
        return false;
    } else if (!decl || decl->args.size() != 1 ||
               !nullableOrNot(decl->args[0], argument))
      return false;
    auto prior = ret.getOperand(0).getDefiningOp<LLVM::TruncOp>();
    auto slot = prior ? prior.getArg().getDefiningOp<CtxArgOp>() : CtxArgOp{};
    Block &entry = frame.fn.getBody().front();
    auto branch = dyn_cast<LLVM::CondBrOp>(entry.getTerminator());
    if (!slot || slot.getIndex() != *priorSlot ||
        slot.getOffset() != *priorSlot * 8 ||
        slot.getFieldBytes() != 8 || !slot.getResult().getType().isInteger(64) ||
        slot.getCtx() != entry.getArgument(0) || !entry.hasNoPredecessors() ||
        !branch || branch.getTrueDest() != ret->getBlock() ||
        branch.getFalseDest() == ret->getBlock() ||
        ret->getBlock()->getSinglePredecessor() != &entry ||
        (!exec && &ret->getBlock()->front() != ret.getOperation()))
      return false;
    if (exec)
      for (Operation &op : ret->getBlock()->without_terminator()) {
        auto call = dyn_cast<HelperCallOp>(op);
        if (call && (call.getCallee() == "get_current_pid_tgid" ||
                     call.getCallee() == "ktime_get_ns" ||
                     (call.getCallee() == "ringbuf_output" &&
                      call.getNumResults() == 1 && call.getResult(0).use_empty())))
          continue;
        if (auto store = dyn_cast<LLVM::StoreOp>(op)) {
          Address dest = addresses.get(store.getAddr(), frame);
          if (dest.space != Space::Stack || dest.frame != &frame)
            return false;
        } else if (!isa<LLVM::ConstantOp, LLVM::GEPOp, LLVM::AddressOfOp>(op))
          return false;
      }
    auto nonzero = branch.getCondition().getDefiningOp<LLVM::ICmpOp>();
    if (!nonzero || nonzero.getPredicate() != LLVM::ICmpPredicate::ne ||
        nonzero.getLhs() != prior.getResult())
      return false;
    auto zero = constantInteger(nonzero.getRhs());
    if (!zero || !zero->isZero())
      return false;
    for (Operation &op : entry.without_terminator()) {
      // A map argument's address computation reads nothing.
      if (auto address = dyn_cast<LLVM::AddressOfOp>(op)) {
        auto global = frame.fn->getParentOfType<ModuleOp>()
                          .lookupSymbol<LLVM::GlobalOp>(address.getGlobalName());
        if (global && global.getSection() == std::optional<StringRef>(".maps"))
          continue;
        return false;
      }
      if (&op != slot.getOperation() && &op != prior.getOperation() &&
          &op != nonzero.getOperation() &&
          !isa<LLVM::AllocaOp, LLVM::ConstantOp>(op))
        return false;
    }
    return true;
  }
  bool exactFileOpenAction(LLVM::ReturnOp ret, RawFrame &frame) {
    if (frame.kind != "lsm" || frame.attach != "file_open" ||
        !d::isI32VerdictSelect(ret.getOperand(0)))
      return false;
    auto branch = dyn_cast<LLVM::CondBrOp>(
        frame.fn.getBody().front().getTerminator());
    auto prior = branch ? dyn_cast<LLVM::ReturnOp>(
                              branch.getTrueDest()->getTerminator())
                        : LLVM::ReturnOp{};
    if (!prior || !exactPriorForward(prior, frame))
      return false;
    auto constantArm = [](Value value) {
      // Lowering may pass the constant through the scalar register barrier.
      if (auto barrier = value.getDefiningOp<LLVM::InlineAsmOp>();
          barrier && bpfmlir::scalarIdentity(barrier))
        value = barrier->getOperand(0);
      return constantInteger(value);
    };
    auto *select = ret.getOperand(0).getDefiningOp();
    auto deny = constantArm(select->getOperand(1));
    auto allow = constantArm(select->getOperand(2));
    return deny && allow && deny->isAllOnes() && allow->isZero();
  }
  DictionaryAttr signature(Operation *op, bool &isEnforcing, RawFrame &frame) {
    isEnforcing = false;
    if (auto ret = dyn_cast<ReturnOp>(op)) {
      const auto *kind = bpfmlir::lookupProgramKind(frame.kind);
      const auto *row =
          kind ? bpfmlir::lookupProgramAttach(*kind, frame.attach) : nullptr;
      SmallVector<StringRef> subset;
      StringRef family =
          row ? bpfmlir::verdictFamily(*row, subset) : StringRef{};
      auto effects = e::verdictEffects(family, ret.getAction());
      auto value = lookupVerdictValue(frame.kind, row, ret.getAction());
      if (!effects || !value || ret.getKind() != frame.kind ||
          ret.getValue() != static_cast<uint32_t>(*value)) {
        fail(op, "raw verdict identity differs");
        return {};
      }
      isEnforcing = enforcing(*effects);
      return b.getDictionaryAttr(
          {b.getNamedAttr("form", b.getStringAttr("verdict")),
           b.getNamedAttr("family", b.getStringAttr(family)),
           b.getNamedAttr("action", ret.getActionAttr())});
    }
    if (auto store = dyn_cast<CtxFieldStoreOp>(op)) {
      Address base = addresses.get(store.getCtx(), frame);
      const auto *kind = bpfmlir::lookupProgramKind(frame.kind);
      const auto *field =
          kind ? lookupStructField(kind->ctxStruct, store.getField()) : nullptr;
      if (base.space != Space::Context || !base.offset || *base.offset != 0 ||
          base.frame->kind != frame.kind || !field ||
          !contextLayout(frame, store.getProgType(), store.getAttachType(),
                         store.getStrct(), store.getField(), store.getOffset(),
                         store.getFieldBytes(), store.getValue().getType(),
                         "w")) {
        fail(op, "raw context write root or layout differs");
        return {};
      }
      isEnforcing = true;
      return b.getDictionaryAttr(
          {b.getNamedAttr("form", b.getStringAttr("context-write")),
           b.getNamedAttr("structure", store.getStrctAttr()),
           b.getNamedAttr("path", store.getFieldAttr()),
           b.getNamedAttr("width", store.getFieldBytesAttr())});
    }
    if (auto ret = dyn_cast<LLVM::ReturnOp>(op)) {
      if (!frame.program)
        return {};
      if (exactPriorForward(ret, frame)) {
        isEnforcing = true;
        return b.getDictionaryAttr({
            b.getNamedAttr("form", b.getStringAttr("prior-forward"))});
      }
      if (ret.getNumOperands() != 1) {
        fail(op, "unsupported integer return shape");
        return {};
      }
      if (exactFileOpenAction(ret, frame)) {
        isEnforcing = true;
        return b.getDictionaryAttr({
            b.getNamedAttr("form", b.getStringAttr("file-open-deny"))});
      }
      std::string family = "int." + frame.kind.str();
      std::string low = family + "." + frame.attach.str();
      bool bit = e::table().verdicts.count(low + ":lsb0");
      if (bit)
        family = low;
      APInt constant;
      std::set<std::string> classes;
      if (matchPattern(ret.getOperand(0), m_ConstantInt(&constant)))
        classes.insert(bit ? (constant[0] ? "lsb1" : "lsb0")
                           : (constant.isZero() ? "zero" : "nonzero"));
      else
        classes = bit ? std::set<std::string>{"lsb0", "lsb1"}
                      : std::set<std::string>{"nonzero", "zero"};
      SmallVector<StringRef> values;
      for (const auto &value : classes) {
        auto effects = e::verdictEffects(family, value);
        if (!effects) {
          fail(op, "unclassified integer return family");
          return {};
        }
        isEnforcing |= enforcing(*effects);
        values.push_back(value);
      }
      return b.getDictionaryAttr(
          {b.getNamedAttr("form", b.getStringAttr("integer-return")),
           b.getNamedAttr("family", b.getStringAttr(family)),
           b.getNamedAttr("classes", b.getStrArrayAttr(values))});
    }
    StringRef callee;
    bool helper = false;
    if (auto call = dyn_cast<HelperCallOp>(op)) {
      callee = call.getCallee();
      helper = true;
      const auto *abi = lookupHelper(callee);
      if (!abi) {
        fail(op, "unclassified raw helper ABI");
        return {};
      }
      auto range = helperArgumentRange(*abi);
      bool resultShape =
          abi->retKind == RetKind::Void
              ? call.getNumResults() == 0
              : call.getNumResults() == 1 &&
                    (abi->retKind == RetKind::Ptr
                         ? isa<LLVM::LLVMPointerType>(
                               call.getResult(0).getType())
                         : isa<IntegerType>(call.getResult(0).getType()));
      if (call.getId() != static_cast<uint64_t>(abi->id) ||
          call.getArgs().size() < range.first ||
          call.getArgs().size() > range.second || !resultShape ||
          call.getRetNullable() !=
              (abi->retKind == RetKind::Ptr && abi->markNullable())) {
        fail(op, "raw helper ABI differs");
        return {};
      }
    }
    if (auto call = dyn_cast<KfuncCallOp>(op))
      callee = call.getCallee();
    if (!callee.empty()) {
      auto facts = helper ? e::helperFacts(callee) : e::kfuncFacts(callee);
      if (!facts) {
        fail(op, "unclassified raw call");
        return {};
      }
      auto callEffects = facts->effects;
      if (helper &&
          (callee == "send_signal" || callee == "send_signal_thread")) {
        auto signal = op->getNumOperands() ? constantInteger(op->getOperand(0))
                                           : std::nullopt;
        if (!signal || signal->getActiveBits() > 64 ||
            signal->getZExtValue() == SIGKILL)
          callEffects.insert("kill");
      }
      SmallVector<StringRef> effects;
      for (const auto &effect : callEffects)
        if (enforcing({effect}))
          effects.push_back(effect);
      isEnforcing = !effects.empty();
      if (!isEnforcing)
        return {};
      return b.getDictionaryAttr(
          {b.getNamedAttr("form", b.getStringAttr(helper ? "helper" : "kfunc")),
           b.getNamedAttr("callee", b.getStringAttr(callee)),
           b.getNamedAttr("effects", b.getStrArrayAttr(effects))});
    }
    if (auto atomic = dyn_cast<LLVM::AtomicRMWOp>(op)) {
      Address address = addresses.get(atomic.getPtr(), frame);
      const ::ebpf::IntType *scalar = nullptr;
      if (schema && address.space == Space::Map && address.offset &&
          *address.offset == 0 && address.root.getDefiningOp<HelperCallOp>())
        for (const auto &map : schema->maps())
          if (map.symbol == address.symbol && map.value)
            scalar = std::get_if<::ebpf::IntType>(&map.value->v);
      if (!scalar || (scalar->bits != 32 && scalar->bits != 64) ||
          !atomic.getVal().getType().isInteger(scalar->bits) ||
          !atomic.getRes().use_empty() ||
          atomic.getBinOp() != LLVM::AtomicBinOp::add ||
          atomic.getOrdering() != LLVM::AtomicOrdering::monotonic ||
          enforcing({"write.map"}))
        fail(op, "unsupported non-enforcing scalar map atomic");
      return {};
    }
    if (auto store = dyn_cast<LLVM::StoreOp>(op)) {
      Address address = addresses.get(store.getAddr(), frame);
      auto width = addresses.bytes(store.getValue().getType());
      if (address.space == Space::Stack && width &&
          addresses.within(address, *width))
        return {};
      if (address.space == Space::Packet && width && *width > 0 &&
          *width <= 8 && isa<IntegerType>(store.getValue().getType()))
        return {};
      if (address.space == Space::Context)
        fail(op,
             "untyped raw context write is outside the closed sink contract");
      else
        fail(op, "unsupported raw write address or extent");
      return {};
    }
    StringRef name = op->getName().getStringRef();
    if (rawArithmetic(name) ||
        isa<LLVM::CallOp, LLVM::LoadOp, LLVM::AllocaOp, LLVM::AddressOfOp,
            LLVM::BrOp, LLVM::CondBrOp, cf::BranchOp, cf::CondBranchOp,
            LLVM::LifetimeStartOp, LLVM::LifetimeEndOp, CtxPacketOp, CtxArgOp,
            KprobeArgOp, CoreFieldLoadOp, CoreFieldAddrOp, CtxFieldLoadOp>(
            op) ||
        (isa<LLVM::InlineAsmOp>(op) &&
         bpfmlir::scalarIdentity(cast<LLVM::InlineAsmOp>(op))))
      return {};
    fail(op, "untracked stage-3 operation '" + name + "'");
    return {};
  }
  bool checkBranch(Site site, StringRef role, Operation *sink,
                   RawFrame &frame) {
    auto &cfg = frame.cfg;
    SmallVector<Operation *> branches;
    for (Block *block : cfg.blocks) {
      Operation *branch = block->getTerminator();
      auto marker = branch->getAttrOfType<DictionaryAttr>(d::kBranch);
      if (!marker)
        continue;
      if (!keys(marker, {"site"}) ||
          !::site(marker.getAs<DictionaryAttr>("site"))) {
        fail(branch, "malformed decision branch marker");
        continue;
      }
      if (siteID(marker.getAs<DictionaryAttr>("site")) == site)
        branches.push_back(branch);
    }
    if (branches.size() != 1 ||
        !isa<LLVM::CondBrOp, cf::CondBranchOp>(branches.front())) {
      fail(sink,
           "decision alternative has no unique actual conditional branch");
      return false;
    }
    auto *branch = branches.front();
    unsigned edge = role == "then" ? 0 : 1;
    if (!cfg.reaches(branch->getSuccessor(edge), sink->getBlock()) ||
        cfg.reaches(branch->getSuccessor(1 - edge), sink->getBlock())) {
      fail(sink, "decision alternative disagrees with actual branch edge");
      return false;
    }
    return true;
  }
  void run() {
    if (graph.bad) {
      bad = true;
      return;
    }
    for (const auto &[id, stored] : graph.frames) {
      RawFrame &frame = *stored;
      auto fn = frame.fn;
      auto &cfg = frame.cfg;
      if (frame.program && !forwardIdentity(fn, frame.kind, frame.attach)) {
        fail(fn, "entry identity differs");
        continue;
      }
      if (schema && frame.program)
        if (const auto *decl = schema->program(fn.getSymName())) {
          StringRef target = decl->attachTargets.empty()
                                 ? StringRef(decl->attachTarget)
                                 : StringRef(decl->attachTargets.front());
          if (decl->kind != frame.kind || target != frame.attach) {
            fail(fn, "independent schema entry binding differs");
            return;
          }
        }
      for (Block *block : cfg.blocks)
        for (Operation &operation : *block) {
          Operation *op = &operation;
          if (op->hasAttr(d::kBranch)) {
            auto marker = op->getAttrOfType<DictionaryAttr>(d::kBranch);
            auto sourceSite = marker ? marker.getAs<DictionaryAttr>("site")
                                     : DictionaryAttr{};
            if (!keys(marker, {"site"}) || !site(sourceSite) ||
                !isa<LLVM::CondBrOp, cf::CondBranchOp>(op) ||
                !cert.expected.count({frame.id, siteID(sourceSite), "then"}) ||
                !cert.expected.count({frame.id, siteID(sourceSite), "else"}))
              fail(op, "malformed or foreign raw branch marker");
          }
          bool isEnforcing;
          DictionaryAttr actual = signature(op, isEnforcing, frame);
          auto fragment = op->getAttrOfType<DictionaryAttr>(d::kFragment);
          if (!fragment) {
            if (op->hasAttr(d::kFragment))
              fail(op, "malformed decision fragment");
            else if (isEnforcing)
              fail(op, "orphan raw enforcing sink");
            continue;
          }
          if (!actual || !keys(fragment, {"site", "role"}) ||
              !site(fragment.getAs<DictionaryAttr>("site")) ||
              !stringField(fragment, "role")) {
            fail(op, "malformed or non-sink decision fragment");
            continue;
          }
          Site id = siteID(fragment.getAs<DictionaryAttr>("site"));
          StringRef role = text(fragment, "role");
          Occurrence occurrence{frame.id, id, role.str()};
          auto expected = cert.expected.find(occurrence);
          if (expected == cert.expected.end()) {
            fail(op, "foreign decision occurrence");
            continue;
          }
          if (!matched.insert(occurrence).second) {
            fail(op, "duplicate decision fragment");
            continue;
          }
          if (actual != expected->second.sink) {
            fail(op, "raw decision action or sink signature differs");
            continue;
          }
          if (role != "only" && !checkBranch(id, role, op, frame))
            continue;
          RawSlice slice(b, cert, schema, graph, frame);
          for (Value operand : op->getOperands())
            slice.value(operand);
          slice.control(op);
          bad |= slice.bad;
          if (!slice.bad && slice.deps.array(b) != expected->second.deps)
            fail(op, "decision dependencies differ");
        }
    }
    if (matched.size() != cert.expected.size())
      fail(fn, "missing decision fragment");
  }
};
struct BPFABIVerifyDecisionsPass
    : mlir::bpfabi::impl::BPFABIVerifyDecisionsBase<BPFABIVerifyDecisionsPass> {
  using BPFABIVerifyDecisionsBase::BPFABIVerifyDecisionsBase;
  void runOnOperation() override {
    ModuleOp module = getOperation();
    module->removeAttr(d::kVerified);
    Attribute attr = module->getAttr(d::kCertificates);
    if (!attr)
      return;
    auto records = dyn_cast<ArrayAttr>(attr);
    if (!records || records.empty()) {
      module.emitError(
          "bpfabi-verify-decisions: malformed decision certificate array");
      return signalPassFailure();
    }
    SmallVector<Certificate> certificates;
    std::optional<::ebpf::Schema> schema;
    if (!schemaPath.empty()) {
      auto buffer = llvm::MemoryBuffer::getFile(schemaPath);
      if (!buffer) {
        module.emitError("bpfabi-verify-decisions: cannot read schema: ")
            << buffer.getError().message();
        return signalPassFailure();
      }
      auto parsed = ::ebpf::Schema::parseJSON((*buffer)->getBuffer());
      if (!parsed) {
        module.emitError("bpfabi-verify-decisions: invalid schema: ")
            << llvm::toString(parsed.takeError());
        return signalPassFailure();
      }
      schema = std::move(*parsed);
    }
    StringRef previous;
    for (Attribute record : records) {
      Certificate cert;
      if (failed(
              parseCertificate(module, dyn_cast<DictionaryAttr>(record), cert)))
        return signalPassFailure();
      if (!previous.empty() && previous >= cert.entry) {
        module.emitError(
            "bpfabi-verify-decisions: unordered or duplicate entry");
        return signalPassFailure();
      }
      previous = cert.entry;
      certificates.push_back(std::move(cert));
    }
    bool bad = false;
    for (const auto &cert : certificates) {
      auto fn = module.lookupSymbol<LLVM::LLVMFuncOp>(cert.entry);
      if (!fn || fn.isExternal()) {
        module.emitError("bpfabi-verify-decisions: missing captured entry");
        return signalPassFailure();
      }
      Checker checker(module, cert, fn, schema ? &*schema : nullptr);
      checker.run();
      bad |= checker.bad;
    }
    if (bad)
      return signalPassFailure();
    module->setAttr(d::kVerified, UnitAttr::get(module.getContext()));
  }
};
} // namespace
