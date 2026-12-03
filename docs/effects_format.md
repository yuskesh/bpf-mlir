# `.ebpf_effects` format

> **Experimental:** not part of the v1 promise; may change in a later minor version (see [release scope](release_scope.md#experimental-surfaces-not-in-the-v1-promise)).

## 1. Purpose and trust boundary

The optional ELF section `.ebpf_effects` records **stage-1 inferred compiler facts** for opted-in program entries. A program opts in by carrying any of the existing `effects`, `access` or `decides_on` attributes, including empty arrays. The recorded set is the inferred summary, not the author-declared ceiling. The stage-3 re-check compares independently visible lowered effects and helper/kfunc identities against the captured source facts before emission.

A missing section means no effect evidence. It does not mean an empty effect set. In a mixed module the section records only opted-in entries; an omitted entry is unverified. An empty-effect program has a `program` row but no `effect` rows. The container does not record a kernel capability, admission result or policy predicate proof.

**Open lowering obligation:** stage-3 decision-dependency equality is the phase-3b follow-up to lowering-contracts §2.1. This section does not certify it. Map-value pointer loads/stores are source-level claims, not independently re-derived stage-3 memory effects. LLVM optimisation and code generation after stage 3 require the future ELF-side validation in the loader. Source summaries use the conservative call/callback/tail-slot closure described below.

## 2. Encoding and two independent versions

The payload is deterministic UTF-8 text using ASCII structural tokens. Each row ends in LF, including the last. One ASCII space separates columns. No leading/trailing spaces, blank rows, comments, NUL, BOM, CRLF or payload padding. The section is `SHT_PROGBITS`, non-allocated and non-writable, alignment 1. It has no runtime address and no relocations. Container offsets and section-name bookkeeping may change when the section is added; executable, relocation, BTF and requirements payloads do not.

The first two rows are mandatory and occur exactly once:

```
ebpf-effects 1
table <version> sha256 <hash>
```

- `1` is the **container format version**: row structures, required columns, ordering and encoding. Changing one of these requires a new format version.
- `<version>` is the **effect-table version**, canonical positive decimal without leading zeroes, taken from `abi/effects.tsv` and its generated table.
- `<hash>` is the exact SHA-256 of that table's source bytes, 64 lowercase hexadecimal digits. A table edit must update its version as well as its generated hash. A matching version alone does not establish table identity.

This is independent of `.ebpf_requirements`, its format version, and its judgement policy version. Emitting effect metadata does not raise any of those versions.

## 3. Program groups and rows

At least one group follows the headers. Groups are strictly ordered by the original program symbol's byte sequence, before hex encoding. Each begins:

```
program <symbol-hex> <kind> <attach-hex-or-dash>
```

`<symbol-hex>` is the nonempty original symbol's bytes as lowercase hex (two digits per byte). `<kind>` is the compiler program-kind table's spelling. `<attach-hex-or-dash>` is the same hex encoding for a nonempty attach string; exactly `-` means an empty attach. For example `a` is `61`, `z space` is `7a207370616365`, and `x/y` is `782f79`. Hex avoids quoting, whitespace and sentinel ambiguities. Duplicate or empty symbols are invalid. Symbol and attach bytes contain no NUL. The program symbol names the entry function, independently of the ELF section name or any called function.

The attach value is the source entry's scalar attach value; for a multi-probe source list, the current capture records its first name, not the complete list. A literal ELF section may omit that value (for example a sockmap target). Stage 3 validates the forward section mapping and, when a schema program declaration exists, also compares its independently declared kind and scalar/first target. Without such an independent binding, section agreement does not prove an omitted target. The immutable capture witness protects the source claim against lowering changes; it does not add missing ELF evidence. A future reader must not infer an entire multi-target list from this field.

Each group then has these optional row classes, in this fixed order:

| Row | Columns | Meaning |
| --- | --- | --- |
| `effect` | `effect <name>` | One inferred atomic effect from the canonical table |
| `access` | `access <label>` | One inferred semantic-access label, or a named `unclassified:<struct>.<field>` |
| `class` | `class <name>` | One derived class tag; the complete union of the tags of the group's atomic effects |
| `helper` | `helper <name>` | One helper identity permitted by the stage-1 operation mapping, using the UAPI table name without `bpf_` |
| `kfunc` | `kfunc <name>` | One kfunc identity permitted by the stage-1 operation mapping |

Within each row class values are strictly increasing by byte order, with no duplicates. Values are nonempty printable ASCII tokens without whitespace. Effects, labels, classes, helpers and kfuncs must belong to the identified table, except the explicitly named unclassified access form. Empty sets have no rows. A group's end is the next `program` row or the end of the payload. No separate end marker exists.

The helper/kfunc sets are conservative source-permitted sets, not a statement that every listed call remains in machine code. Both the identity set and mapped effects are checked: a different pure helper is not permitted just because its effect set is empty. Called functions, registered callbacks and declared tail-call slots contribute to the entry's source summary. External tail-call slots filled at runtime remain outside the compiler's module knowledge.

Example (the hash is illustrative):

```
ebpf-effects 1
table 1 sha256 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
program 6f6273 xdp -
effect read.map
class observe
helper map_lookup_elem
```

## 4. Emission and validation

Source capture occurs before region expansion. The compiler's internal certificate attributes are not source input: `ebpf-compile` rejects an attempt to supply a certificate or a verification marker. Stage 3 fails closed on an untracked operation, unresolved call or unknown address provenance in a checked closure; it does not infer purity from missing classification. Each opted-in entry is checked separately, including shared callees and generated callbacks. An extra helper/kfunc or visible effect is a named compiler-defect diagnostic, not a user ceiling error.

Only after the stage-3 check succeeds is the captured record serialized and appended to the ELF. A reserved section/symbol collision is refused. Objects with no opted-in entry never take this emission branch and retain their original ELF bytes. Two independent compiles with identical input and schema must emit identical complete objects, including these records.

## 5. Reader contract and compatibility

A future conforming reader must reject an unknown format version or row kind, malformed encoding/columns, duplicate or out-of-order rows, inconsistent derived classes, an unknown vocabulary entry, and a table version/hash pair it does not recognize. It must bind each record to an actual ELF entry and cannot treat omitted entries or an absent section as pure. These are format requirements for the next loader phase, **not claims that bml currently enforces them**. Loader-side ELF call re-derivation, class admission and mutation checks are separate work.
