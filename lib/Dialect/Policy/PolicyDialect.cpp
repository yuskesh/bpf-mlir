#include "bpf-mlir/Dialect/Policy/PolicyDialect.h"
#include "bpf-mlir/Support/DecisionFacts.h"

#include "mlir/Dialect/Arith/IR/Arith.h"
#include "mlir/IR/DialectImplementation.h"
#include "mlir/Parser/Parser.h"
#include "mlir/Pass/Pass.h"
#include "llvm/ADT/StringExtras.h"
#include "llvm/ADT/TypeSwitch.h"

#include "bpf-mlir/Dialect/Policy/PolicyDialect.cpp.inc"
#define GET_TYPEDEF_CLASSES
#include "bpf-mlir/Dialect/Policy/PolicyTypes.cpp.inc"
#define GET_OP_CLASSES
#include "bpf-mlir/Dialect/Policy/PolicyOps.cpp.inc"

using namespace mlir;
using namespace mlir::policy;
namespace d = bpfmlir::decisions;

void PolicyDialect::initialize() {
  addTypes<EventType, PathType, CommType>();
  addOperations<RuleOp, SubjectOp, FieldOp, PrefixOp, EqualOp, DecideOp, ObserveOp>();
}

namespace {
struct FileOpenContract {
  static constexpr llvm::StringLiteral subject = "file_open";
  static constexpr llvm::StringLiteral kind = "lsm";
  static constexpr llvm::StringLiteral path = "path";
  static constexpr llvm::StringLiteral comm = "task.comm";
};

struct RuleInputs {
  StringAttr path;
  StringAttr comm;
  bool observe = false;
};

std::string serializePredicate(const RuleInputs &inputs) {
  std::string bytes;
  llvm::raw_string_ostream out(bytes);
  out << R"({"predicate_format":1,"operator":"component_prefix","literal_hex":")"
      << llvm::toHex(inputs.path.getValue(), /*LowerCase=*/true) << '"';
  if (inputs.comm)
    out << R"(,"comm_eq_hex":")"
        << llvm::toHex(inputs.comm.getValue(), /*LowerCase=*/true) << '"';
  out << "}\n";
  return bytes;
}

FailureOr<RuleInputs> readRule(RuleOp rule) {
  Block &body = rule.getBody().front();
  auto *action = &body.back();
  auto observe = dyn_cast<ObserveOp>(action);
  auto decide = dyn_cast<DecideOp>(action);
  if ((!observe && !decide) || body.getNumArguments() != 0)
    return rule.emitOpError("requires a closed body ending in policy.decide or policy.observe");
  if (observe) {
    if (rule.getIntent().value_or("") != "observe" ||
        rule.getFilenameSemantics().value_or("") != "unresolved_entry_filename" ||
        !rule.getObserverOptIn().value_or(false))
      return rule.emitOpError("observer requires explicit observe intent, unresolved_entry_filename semantics and opt-in");
  } else if (rule.getIntent().value_or("deny") != "deny" ||
             rule.getFilenameSemantics().value_or("resolved_file_path") != "resolved_file_path" ||
             rule.getObserverOptIn().value_or(false)) {
    return rule.emitOpError("deny requires resolved_file_path semantics without observer opt-in");
  }

  llvm::SmallPtrSet<Operation *, 8> used{action};
  SubjectOp subject;
  auto fieldName = [&](Value value, StringRef name) -> LogicalResult {
    auto field = value.getDefiningOp<FieldOp>();
    if (!field || field.getName() != name)
      return action->emitOpError(
          "predicate does not use its required policy field");
    auto origin = field.getEvent().getDefiningOp<SubjectOp>();
    if (!origin || origin.getName() != FileOpenContract::subject)
      return action->emitOpError("unsupported policy subject");
    if (subject && subject != origin)
      return action->emitOpError("requires one shared policy subject");
    subject = origin;
    used.insert(field);
    used.insert(origin);
    return success();
  };

  Value condition = observe ? observe.getCondition() : decide.getCondition();
  RuleInputs inputs;
  inputs.observe = static_cast<bool>(observe);
  if (auto both = condition.getDefiningOp<arith::AndIOp>()) {
    if (observe)
      return action->emitOpError("observer accepts only a filename prefix");
    auto equal = both.getRhs().getDefiningOp<EqualOp>();
    if (!equal)
      return action->emitOpError(
          "requires path prefix followed by comm equality");
    if (failed(fieldName(equal.getComm(), FileOpenContract::comm)))
      return failure();
    inputs.comm = equal.getLiteralAttr();
    StringRef literal = inputs.comm.getValue();
    if (literal.empty() || literal.size() >= 16 || literal.contains('\0'))
      return equal.emitOpError("requires a literal of 1 to 15 non-NUL bytes");
    used.insert(both);
    used.insert(equal);
    condition = both.getLhs();
  }
  auto prefix = condition.getDefiningOp<PrefixOp>();
  if (!prefix)
    return action->emitOpError("requires a path prefix predicate");
  if (failed(fieldName(prefix.getPath(), observe ? "filename" : FileOpenContract::path)))
    return failure();
  inputs.path = prefix.getLiteralAttr();
  // The byte matcher treats a final slash as part of the literal and then
  // requires NUL or another slash after it, so "/srv/data/" would match
  // neither the directory nor its children. Reject it at the typed interface.
  // The root "/" stays an exact-only rule.
  StringRef pathLiteral = inputs.path.getValue();
  if (pathLiteral.size() > 1 && pathLiteral.ends_with("/")) {
    StringRef trimmed = pathLiteral.rtrim('/');
    return prefix.emitOpError("requires a directory prefix without a "
                              "trailing slash; write \"")
           << (trimmed.empty() ? StringRef("/") : trimmed) << "\" instead of \""
           << pathLiteral << "\"";
  }
  used.insert(prefix);

  for (Operation &op : body)
    if (!used.contains(&op) || !op.getDiscardableAttrs().empty())
      return op.emitOpError(
          "operation or attribute is outside the file-open policy");
  if (!rule->getDiscardableAttrs().empty())
    return rule.emitOpError("unsupported policy rule attribute");
  return inputs;
}

DictionaryAttr expectedDecisions(RuleOp rule, const RuleInputs &inputs) {
  Builder b(rule.getContext());
  d::Dependencies prior, deny;
  prior.add(d::argumentKey(b, FileOpenContract::kind, 1));
  deny.merge(prior);
  deny.add(d::argumentKey(b, FileOpenContract::kind, 0));
  deny.add(d::filePathOriginKey(b));
  auto addReader = [&](StringRef api, StringRef function, int64_t buffer) {
    deny.add(d::resultKey(b, api, function, 0));
    deny.add(d::outputKey(b, api, function, buffer));
    deny.add(d::outcomeKey(b, api, function, "output-write"));
  };
  addReader("kfunc", "bpf_path_d_path", 1);
  if (inputs.comm)
    addReader("helper", "get_current_comm", 0);
  return b.getDictionaryAttr({
      b.getNamedAttr("entry", rule.getSymNameAttr()),
      b.getNamedAttr("prior", prior.array(b)),
      b.getNamedAttr("deny", deny.array(b)),
  });
}

// Print arbitrary literals as MLIR attributes before parsing the fixed EBPF
// template. This preserves the policy bytes and escapes delimiters.
OwningOpRef<ModuleOp> buildProgram(RuleOp rule, const RuleInputs &inputs) {
  std::string ir;
  llvm::raw_string_ostream out(ir);
  out << "ebpf.program @" << rule.getSymNameAttr();
  if (inputs.observe) {
    out << " \"fentry\" attach \"do_file_open\" effects " << rule.getEffects()
        << " access " << rule.getAccess() << R"( {
^entry(%ctx: !ebpf.ctx<"fentry">):
  %matched = ebpf.kernel.entry_filename_match %ctx, )"
        << inputs.path << R"( : !ebpf.ctx<"fentry">
  scf.if %matched {
    %tag = arith.constant 1 : i32
    %record = ebpf.record.make ["tag"] (%tag) : (i32) -> !ebpf.record<"filename_match", 4>
    %status = ebpf.ringbuf.output "events", %record : !ebpf.record<"filename_match", 4> -> i64
  }
  ebpf.verdict "done"
}
)";
    return parseSourceString<ModuleOp>(ir, rule.getContext(), "policy.file_open.observe");
  }
  out << " \"" << FileOpenContract::kind << "\" attach \""
      << FileOpenContract::subject << "\" effects " << rule.getEffects()
      << " access " << rule.getAccess() << R"( {
^entry(%ctx: !ebpf.ctx<"lsm">):
  ebpf.lsm.preserve_prior %ctx : !ebpf.ctx<"lsm">
  %file = ebpf.ctx.arg %ctx[0] : !ebpf.ctx<"lsm"> -> !ebpf.kptr_or_null<"file">
  %match = ebpf.kptr.check %file : !ebpf.kptr_or_null<"file"> -> i1 present {
  ^checked(%p: !ebpf.kptr<"file">):
    %status, %path_ok = ebpf.kernel.file_path_match %p, )"
      << inputs.path << R"( : !ebpf.kptr<"file">
)";
  if (inputs.comm)
    out << R"(    %both = scf.if %path_ok -> (i1) {
      %comm_status, %comm_ok = ebpf.task.comm_match )"
        << inputs.comm << R"(
      scf.yield %comm_ok : i1
    } else {
      %false = arith.constant false
      scf.yield %false : i1
    }
    ebpf.yield %both : i1
)";
  else
    out << "    ebpf.yield %path_ok : i1\n";
  out << R"(  } absent {
    %false = arith.constant false
    ebpf.yield %false : i1
  }
  %deny = arith.constant -1 : i32
  %allow = arith.constant 0 : i32
  %verdict = arith.select %match, %deny, %allow : i32
  ebpf.return %verdict : i32
}
)";
  return parseSourceString<ModuleOp>(ir, rule.getContext(), "policy.file_open");
}
} // namespace

FailureOr<DictionaryAttr> mlir::policy::lowerFileOpenPolicy(
    ModuleOp module, std::string *predicateFixture) {
  auto rules = module.getOps<RuleOp>();
  if (rules.empty())
    return DictionaryAttr{};
  RuleOp rule = *rules.begin();
  if (!llvm::hasSingleElement(module.getBody()->getOperations()) ||
      !module->getAttrs().empty())
    return rule.emitOpError("requires a module containing one policy rule");
  auto inputs = readRule(rule);
  if (failed(inputs))
    return failure();

  DictionaryAttr expected = inputs->observe ? DictionaryAttr{} : expectedDecisions(rule, *inputs);
  auto program = buildProgram(rule, *inputs);
  if (!program)
    return rule.emitOpError("could not lower the file-open rule");
  module.getBody()->getOperations().splice(module.getBody()->end(),
                                           program->getBody()->getOperations());
  if (predicateFixture)
    *predicateFixture = serializePredicate(*inputs);
  rule.erase();
  return expected;
}

LogicalResult mlir::policy::checkFileOpenDecisions(ModuleOp module,
                                                   DictionaryAttr expected) {
  Builder b(module.getContext());
  auto differs = [&]() {
    return module.emitError("policy-to-stage-1 decision occurrence differs");
  };
  auto records = module->getAttrOfType<ArrayAttr>(d::kCertificates);
  if (!records || records.size() != 1)
    return differs();
  auto record = dyn_cast<DictionaryAttr>(records[0]);
  if (!record || record.get("entry") != expected.get("entry") ||
      record.get("kind") != b.getStringAttr(FileOpenContract::kind) ||
      record.get("attach") != b.getStringAttr(FileOpenContract::subject))
    return differs();
  auto occurrences = record.getAs<ArrayAttr>("decisions");
  if (!occurrences || occurrences.size() != 2)
    return differs();

  for (auto [index, name] :
       llvm::enumerate(ArrayRef<StringRef>{"prior", "deny"})) {
    auto occurrence = dyn_cast<DictionaryAttr>(occurrences[index]);
    if (!occurrence || occurrence.get("frame") != b.getI64IntegerAttr(0) ||
        occurrence.get("source_op") !=
            b.getStringAttr(index == 0 ? "ebpf.lsm.preserve_prior"
                                       : "ebpf.return"))
      return differs();
    auto site = occurrence.getAs<DictionaryAttr>("site");
    if (!site || site.get("owner") != expected.get("entry"))
      return differs();
    auto ordinal = site.getAs<IntegerAttr>("ordinal");
    if (!ordinal ||
        (index == 0 ? ordinal.getInt() != 0 : ordinal.getInt() <= 0))
      return differs();
    auto alternatives = occurrence.getAs<ArrayAttr>("alternatives");
    if (!alternatives || alternatives.size() != 1)
      return differs();
    auto alternative = dyn_cast<DictionaryAttr>(alternatives[0]);
    auto sink = b.getDictionaryAttr({b.getNamedAttr(
        "form",
        b.getStringAttr(index == 0 ? "prior-forward" : "file-open-deny"))});
    if (!alternative || alternative.get("role") != b.getStringAttr("only") ||
        alternative.get("count") != b.getI64IntegerAttr(1) ||
        alternative.get("sink") != sink ||
        alternative.get("deps") != expected.get(name))
      return differs();
  }
  return success();
}

namespace {
class LowerFileOpenPolicyPass
    : public PassWrapper<LowerFileOpenPolicyPass, OperationPass<ModuleOp>> {
public:
  MLIR_DEFINE_EXPLICIT_INTERNAL_INLINE_TYPE_ID(LowerFileOpenPolicyPass)
  StringRef getArgument() const override { return "policy-lower-file-open"; }
  StringRef getDescription() const override {
    return "Lower a typed file-open policy to stage-1 EBPF for inspection";
  }
  void runOnOperation() override {
    if (failed(lowerFileOpenPolicy(getOperation())))
      signalPassFailure();
  }
};
} // namespace

void mlir::policy::registerPolicyPasses() {
  PassRegistration<LowerFileOpenPolicyPass>();
}
