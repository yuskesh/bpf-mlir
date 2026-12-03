include "mlir/IR/AttrTypeBase.td"
include "mlir/IR/OpBase.td"
include "mlir/IR/SymbolInterfaces.td"

def Policy_Dialect : Dialect {
  let name = "policy";
  let summary = "Typed security policy rules lowered to ebpf operations";
  let description = [{
    Experimental: not part of the v1 promise; may change in a later minor version.
  }];
  let cppNamespace = "::mlir::policy";
  let useDefaultTypePrinterParser = 1;
}

class Policy_Type<string name, string spelling> : TypeDef<Policy_Dialect, name> {
  let mnemonic = spelling;
}
def Policy_Event : Policy_Type<"Event", "event">;
def Policy_Path : Policy_Type<"Path", "path">;
def Policy_Comm : Policy_Type<"Comm", "comm">;

class Policy_Op<string name, list<Trait> traits = []> :
    Op<Policy_Dialect, name, traits>;

def Policy_RuleOp : Policy_Op<"rule", [IsolatedFromAbove, SingleBlock, Symbol]> {
  let arguments = (ins SymbolNameAttr:$sym_name, StrArrayAttr:$effects,
                       StrArrayAttr:$access, OptionalAttr<StrAttr>:$intent,
                       OptionalAttr<StrAttr>:$filename_semantics,
                       OptionalAttr<BoolAttr>:$observer_opt_in);
  let regions = (region SizedRegion<1>:$body);
}

def Policy_SubjectOp : Policy_Op<"subject"> {
  let arguments = (ins StrAttr:$name);
  let results = (outs Policy_Event:$event);
}

def Policy_FieldOp : Policy_Op<"field"> {
  let arguments = (ins Policy_Event:$event, StrAttr:$name);
  let results = (outs AnyTypeOf<[Policy_Path, Policy_Comm]>:$field);
}

def Policy_PrefixOp : Policy_Op<"match.prefix"> {
  let arguments = (ins Policy_Path:$path, StrAttr:$literal);
  let results = (outs I1:$matched);
}

def Policy_EqualOp : Policy_Op<"match.eq"> {
  let arguments = (ins Policy_Comm:$comm, StrAttr:$literal);
  let results = (outs I1:$matched);
}

def Policy_DecideOp : Policy_Op<"decide", [Terminator, HasParent<"RuleOp">]> {
  let arguments = (ins I1:$condition);
}

def Policy_ObserveOp : Policy_Op<"observe", [Terminator, HasParent<"RuleOp">]> {
  let arguments = (ins I1:$condition);
}
