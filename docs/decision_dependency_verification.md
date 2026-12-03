# Decision-dependency translation validation

> **Experimental:** not part of the v1 promise; may change in a later minor version (see [release scope](release_scope.md#experimental-surfaces-not-in-the-v1-promise)).

For programs with `effects`, `access` or `decides_on` attributes, the compiler
captures an internal decision inventory before region expansion and re-derives
its dependencies after kernel-ABI lowering. Empty attributes also opt in.
Unannotated programs receive no new dependency check. This is separate from the
public phase-2 diagnostic slice and the effect-inclusion check.

An occurrence identifies an entry, an invocation path, an original callable and
source operation, and an alternative such as the true or false verdict edge.
Stage 3 enumerates actual enforcing sinks, resolves their actions and compares
exact dependency sets for every occurrence. Missing, duplicate, foreign and
orphan sinks fail. Keeping a correct sibling cannot rescue a broken clone.
Correspondence tags identify an expected occurrence; they do not supply its
actual dependency set.

## Internal representation

The internal version is 1, independent of both the effect-table version and
`.ebpf_effects` format 1. The compiler-private module attribute
`ebpf.decision_certificates` contains a sorted array of dictionaries with:

- `internal_version`, `entry`, `kind`, `attach`, `table_version`, `table_sha256`;
- `callables`: original callable identities and source-site inventories;
- `frames`: acyclic direct-call, synchronous-loop and fixed tail-slot paths;
- `decisions`: frame/site/source-op records with action, count and dependency
  records for each alternative.

A callable is `(owner, region)`; region -1 names the original function and other
values identify generated source callback regions. A source site is
`(owner, ordinal)`. A decision alternative has role `only`, `then` or `else`,
count 1, an independently checked sink signature, and a sorted unique read set.
The first implementation refuses unsupported unrolled enforcing clones.

Read keys distinguish exact context/kernel field paths, argument families and
indices, packet reads, named scalar map/global cells, helper/kfunc results,
bounded helper output data and invocation/write/failure outcomes. Fields retain
their full path even when two paths share an access label. Address computation
alone does not read a field. Result channels are distinct from output-memory
channels and from the choice of a possible output definition.

Unused monotonic integer-add atomics on an actual scalar map lookup result
are classified as non-enforcing `write.map` only at offset zero and matching
declared 32/64-bit width. Descriptor/private/context/unknown targets, another
operation, a width mismatch or a used result are refused. This does not add an
atomic-result read channel or weaken private-definition checks.

The compiler validates exact private field names, types, ordering, references
and the closed producer/sink contracts. These attributes are not an ELF interface. Source input cannot supply their
names, including keys nested in dictionaries or arrays. The compiler retains
an immutable copy of the original capture and requires the same object plus a
stage-3 verified marker. Correspondence attributes are removed before emission.
Neither the ELF effect format/table nor the public `decides_on` syntax changes.

## Initial proof domain

The source and raw analyses are independent. Raw slices follow actual SSA
values, CFG selectors, incoming block arguments, direct-call actual/formal
bindings and program returns. Each invocation has its own frame. A loop's exit
selector can affect a later iteration even if the sink's own argument is
constant; unused carried values do not automatically enter its read set.

Private spills and readonly callback captures require one exact full-width
initializing store dominating the consumer or callback invocation, with no
competing/overlapping write, escape or intervening lifetime transition. A
field-controlled choice between two constant stores is an explicit unsupported
reaching-definition selection, not successful empty equality. The proof checks
backedges and rejects arithmetic that cannot establish an extent or address.

The initial bounded helper outputs are `probe_read_kernel` and
`probe_read_user`, with an eight-byte zero-initialized private destination and
constant consumed size 1, 2, 4 or 8. One matching helper must dominate the read.
Its possible write supplies an output key and a write-outcome key. The actual
SSA status enters the set only if it is actually used; a status-based select
cannot be removed merely because the helper is a possible writer.

Whole scalar map/global reads are named opaque boundaries. Map lookup keys
are actual SDK reads of the initialized key bytes, not just their addresses.
There is no shared-memory SSA or inter-program value proof. Packet accesses
need a proven entry-context root and matching ABI layout. Typed context and
argument reads retain their physical channel; tracing slot 1 is not pt_regs
argument 1. Probe argument layout is checked against the architecture declared in
the schema for the entry that owns the context pointer. A missing or conflicting
architecture is refused. Unknown reads, memory definitions, callbacks and writes
are refused.
The only admitted inline assembly is the compiler's instruction-free tied
single-integer register barrier; changed instructions or clobbers are refused.

Synchronous `bpf_loop` capture and fixed, schema-declared acyclic tail slots
have explicit invocation contracts. A tail continuation reachable by both an
attempt-failure edge and a bypass is refused: the initial raw CFG does not
model a non-returning success edge at that join. Any nonempty CFG path back
to the attempt block is also refused, including a same-block self-backedge
that could repeat an earlier sink. Tails in non-entry callees
are also refused, so they cannot silently affect subsequent caller sinks.
The source form already requires a top-level terminating tail; straight-line
fallbacks and the tested conditional-attempt form with a disjoint bypass-pass
return remain supported.
Mutable callback results, asynchronous
callbacks, unresolved slots and other unmodeled producers are unsupported.
Current source placement rules still forbid signals inside helper callbacks;
the raw callback controls test the verifier boundary without changing that rule.

## Limits

Equal read sets do not establish an equal predicate, constant, arithmetic
expression, polarity, number of runtime reads or dynamic object identity.
Substituting a read site with the same canonical token is not distinguished.
Arbitrary coordinated reassignment of code, tags and matching dependencies is
not ruled out. Unknown proofs fail closed in this initial subset.

The check runs before LLVM optimization/code generation and does not validate
those later transformations. It performs no kernel call and makes no loader
admission or kernel-acceptance claim. `.ebpf_effects` remains a stage-1 effect
summary; it does not serialize this dependency proof. Loader-side work proceeds
independently.
