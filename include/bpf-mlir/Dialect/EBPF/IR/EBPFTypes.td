// eBPF-specific types that standard dialects cannot express. Arithmetic uses
// arith; control/subprograms use ebpf.loop/if/func/call, not cf/func input.
// Descriptions are canonical; see docs/reference/ebpf_types.md. The dialect
// definition lives here because EBPFOps.td is the single add_mlir_dialect root
// and its includes need the dialect declaration first.

#ifndef EBPF_TYPES
#define EBPF_TYPES

include "mlir/IR/AttrTypeBase.td"
include "mlir/IR/OpBase.td"

def EBPF_Dialect : Dialect {
  let name = "ebpf";
  let cppNamespace = "::mlir::ebpf";
  let summary = "a general dialect for eBPF ownership, maps and attach contracts";
  let description = [{
    This dialect contains no source-language vocabulary. Language-specific features belong in frontend extension layers.

    **Module attribute** `ebpf.scx_kfuncs = "insert"`: declares the sched_ext kfunc family the `ebpf.scx.*` ops call (`include/bpf-mlir/Support/ScxContract.def`). A module with an `ebpf.scx.*` op must carry it; its only value is `"insert"`, and it is only on the top-level module. Other module attributes are unchanged.
  }];
  let useDefaultTypePrinterParser = 1;
  // checks the module attribute ebpf.scx_kfuncs (other ebpf.* attributes pass).
  let hasOperationAttrVerify = 1;
}

class EBPF_Type<string name, string typeMnemonic>
    : TypeDef<EBPF_Dialect, name> {
  let mnemonic = typeMnemonic;
}

// Semantics, constraints and evidence: docs/reference/ebpf_types.md.
def EBPF_ContextType : EBPF_Type<"Context", "ctx"> {
  let summary = "an eBPF program context carrying its attach kind";
  let description = [{
    **Meaning**: `!ebpf.ctx<"kind">` identifies the program context and its attach kind. The kind selects available operations, including packet access, tracing arguments, pt_regs and return values. Kinds include xdp, tp_btf, fentry, fexit, kprobe, uprobe and sched_cls. The type itself does not validate the kind; the program and operation verifiers do.

    **Where it appears**: only as the first entry-block argument of `ebpf.program`, with the matching program kind. It cannot be another program argument or an `ebpf.func` parameter. It may be captured by a loop. Operations check the kind: ctx.arg (tp_btf), ctx.retval (fexit), kprobe.arg (kprobe), uprobe.arg (uprobe), stack.kernel_id/perf.output (fentry), packet.load/packet.check (xdp/sched_cls), and XDP operations such as adjust_head, adjust_tail and tail_call.

    **Evidence**: F01, F20, F21, F22, F23, F24, F25. Tracing, entry/exit and probe argument fixtures cover the corresponding context forms.
  }];
  let parameters = (ins StringRefParameter<"program kind">:$kind);
  let assemblyFormat = "`<` $kind `>`";
}

// Semantics, constraints and evidence: docs/reference/ebpf_types.md.
def EBPF_MapType : EBPF_Type<"Map", "map"> {
  let summary = "a BPF map handle with kind, key type and value type";
  let description = [{
    **Meaning**: `!ebpf.map<"kind", K, V>` carries the map kind and key/value types. Operation verifiers use these parameters to check keys and values. Capacity, flags and BTF declarations belong to the schema; the IR carries a handle.

    **Where it appears**: program entry arguments after the context, and function entry arguments after typed parameters. They correspond positionally to `maps [@...]`; ebpf-verify-schema checks kind/key/value. For array_of_maps/hash_of_maps, the value parameter is the inner map handle type and must match the schema's `inner` template. `ebpf.map.inner` produces the inner handle only inside its checked region.

    Uses include map operations, redirect_map, tail_call, stack.kernel_id, perf.output, timer.init and storage.get/delete. Handles can be captured by loops and passed to bpf_loop callbacks. Kinds include hash, array, percpu_array, percpu_hash, lru_hash, lru_percpu_hash, devmap, lpm_trie, prog_array, stack_trace, perf_event_array, sockmap, sockhash, reuseport_sockarray, sk_storage, task_storage, inode_storage, cgrp_storage, array_of_maps, hash_of_maps, queue, stack, bloom_filter, cpumap, xskmap, devmap_hash and cgroup_array. cgroup_array is restricted to task.under_cgroup/skb.under_cgroup; cpumap to redirect_map. xskmap/devmap_hash support redirect_map and dedicated scalar XDP lookup. sockmap/sockhash support sk_skb/sk_msg attach, dedicated redirect/sock_ops update, and XDP socket lookup/delete; generic lookup/update/atomic are rejected. The four local-storage kinds support only storage.get/delete. ringbuf is addressed by name in ringbuf.reserve rather than a handle.

    Keyless queue/stack/bloom_filter maps use MLIR `none` as their key type, for example `!ebpf.map<"queue", none, i32>`, and support only map.push/pop/peek and bloom.peek.

    The attach-time cgroup storage kinds cgroup_storage / percpu_cgroup_storage take a u64 key or a 16-byte record key (u64 at 0, u32 at 8) and are used only by ebpf.cgroup_storage.get.

    **Unsupported**: the UAPI alias spellings cgroup_storage_deprecated / percpu_cgroup_storage_deprecated are rejected by name, pointing at the plain spelling of the same map type. insn_array is not a user-declared map: libbpf creates it from ELF .jumptables for a program. It has no ordinary-array replacement. Schema and map/storage operations reject it as loader-generated. RejectedMapKinds.def records these reasons and optional replacements.

    **Evidence**: F01, F04, F51, F52, F59, F60. The map, storage, map-in-map and keyless-map fixtures cover these declarations, including three-target map-kind tests.
  }];
  let parameters = (ins StringRefParameter<"map kind">:$kind,
                        "::mlir::Type":$keyType,
                        "::mlir::Type":$valueType);
  let assemblyFormat = "`<` $kind `,` $keyType `,` $valueType `>`";
}

// Semantics, constraints and evidence: docs/reference/ebpf_types.md.
def EBPF_MaybeRefType : EBPF_Type<"MaybeRef", "maybe_ref"> {
  let summary = "an unchecked nullable reference";
  let description = [{
    **Meaning**: `!ebpf.maybe_ref<T>` is an unchecked nullable reference: map_lookup_elem can return NULL. The IR requires a NULL check before obtaining `!ebpf.borrowed<T>`. An unchecked dereference is rejected by the operation verifier with a note, before kernel verification.

    **Where it appears**: the result of map.lookup and the operand of ref.check. It can be a subprogram argument, where the callee may only check it or forward it through ebpf.call. At stage 2 it is an operand of is_present/assume_present. Loop capture is rejected.

    **Evidence**: F01. Removing the NULL check in the kernel operation fixture is rejected by the kernel; staged lowering and subprogram tests check the IR boundary.
  }];
  let parameters = (ins "::mlir::Type":$pointee);
  let assemblyFormat = "`<` $pointee `>`";
}

// Semantics, constraints and evidence: docs/reference/ebpf_types.md.
def EBPF_BorrowedType : EBPF_Type<"Borrowed", "borrowed"> {
  let summary = "a checked borrowed reference without ownership";
  let description = [{
    **Meaning**: `!ebpf.borrowed<T>` borrows a map value, either an integer or a record. It owns nothing. Non-NULL is guaranteed by the ref.check present region at stage 1 or the true is_present edge at stage 2.

    **Where it appears**: the block argument of a ref.check present region, without escape or block-argument transport, and a subprogram parameter whose callee only reads it. At stage 2 it is produced by assume_present. Uses include ref.load/store/atomic_add/field.load/field.store, ref.index, spin.region, timer.init/set_callback/start and ebpf.call arguments.

    **Evidence**: F01, F03. Map reference, subprogram and record-field fixtures cover these uses.
  }];
  let parameters = (ins "::mlir::Type":$pointee);
  let assemblyFormat = "`<` $pointee `>`";
}

// Semantics, constraints and evidence: docs/reference/ebpf_types.md.
def EBPF_PktWindowType : EBPF_Type<"PktWindow", "pkt_window"> {
  let summary = "a bounds-checked packet window of len bytes";
  let description = [{
    **Meaning**: `!ebpf.pkt_window<len>` represents a checked len-byte packet range. It retains the pointer register used for the check, so accesses within the window need no second range check. Only constant indices inside the window are valid.

    **Where it appears**: at stage 1, only the sole block argument of packet.check's in_range region; at stage 2, only the sole argument of pkt.check_br's ^in block. Uses are packet.store (XDP only) and packet.window_load. Yield outside the region and block-argument transport are rejected. Use after xdp.adjust_head/adjust_tail is rejected at the stage-2 exit. At stage 3 the window becomes an !llvm.ptr register.

    **Evidence**: F10, F11. Packet-check/window-load fixtures, read-only sched_cls windows and helper invalidation tests cover the boundary.
  }];
  let parameters = (ins "int64_t":$len);
  let assemblyFormat = "`<` $len `>`";
}

// Semantics, constraints and evidence: docs/reference/ebpf_types.md.
def EBPF_MetaWindowType : EBPF_Type<"MetaWindow", "meta_window"> {
  let summary = "a range-checked XDP metadata window of len bytes";
  let description = [{
    **Meaning**: `!ebpf.meta_window<len>` represents the len bytes starting at `data_meta` that ebpf.xdp.meta_check proved to end at or before `data` (`data_meta + len <= data`). It is a different type from `!ebpf.pkt_window<len>` because the bound is `data`, not `data_end`, and the packet window rules do not apply. The check does not say what the bytes contain: adjust_meta does not zero them.

    **Where it appears**: at stage 1, only the sole block argument of xdp.meta_check's in_range region; at stage 2, only the sole argument of meta.check_br's ^in block. Uses are xdp.meta_store and xdp.meta_load inside that region. Yield, block-argument transport, call arguments, select, record / map storage, and loop / callback forwarding are rejected. Any packet-pointer invalidating operation between the check and a use makes the use a compile error; check again after it.

    **Evidence**: Out of scope — kernel evidence is not yet measured (a separate VM run covers it); static checks cover compile rules and ELF form.
  }];
  let parameters = (ins "int64_t":$len);
  let assemblyFormat = "`<` $len `>`";
}

// Semantics, constraints and evidence: docs/reference/ebpf_types.md.
def EBPF_ArenaBaseType : EBPF_Type<"ArenaBase", "arena_base"> {
  let summary = "the user-space start address of the module's arena";
  let description = [{
    **Meaning**: `!ebpf.arena_base` is the arena's `user_vm_start` — the user address at which the arena memory (schema `map_extra`) is mapped. It is a scalar, not a pointer: it addresses nothing by itself, and only ebpf.arena.check turns it into a window.

    **Where it appears**: only the result of ebpf.arena.base in an ebpf.program body, used as the base operand of ebpf.arena.check (and, at stage 2, arena.check_br). It may be captured by a loop without callback; it is not a subprogram argument, a block argument, a yield value or a callback capture. At stage 3 it becomes the i64 of a CO-RE read of `bpf_arena.user_vm_start`.

    **Evidence**: Out of scope — kernel evidence is not yet measured (a separate VM run covers it); static checks cover compile and ELF form.
  }];
}

// Semantics, constraints and evidence: docs/reference/ebpf_types.md.
def EBPF_ArenaPagesType : EBPF_Type<"ArenaPages", "arena_pages"> {
  let summary = "a lexical proof of one successful arena page allocation";
  let description = [{
    **Meaning**: The success argument of arena.alloc. Identifies that operation's
    map and constant page range, not a raw pointer or a reference-counted object.
    **Where it appears**: Only the success entry argument. May only be consumed
    once by arena.free in the same block; never transported, yielded or stored.
    A success arm without free leaves pages owned by the map. The proof expires
    at the lexical boundary even when the pages persist after program return.
    **Evidence**: Out of scope — the static contract is checked; kernel execution is a separate experiment.
  }];
}

def EBPF_ArenaWindowType : EBPF_Type<"ArenaWindow", "arena_window"> {
  let summary = "a range-checked window of len bytes in the arena";
  let description = [{
    **Meaning**: `!ebpf.arena_window<len>` represents arena bytes [off, off + len) whose range was checked against the arena size by ebpf.arena.check. **The check is only a range check; it does not prove allocation** — a read of a page that is not allocated gives 0 and a write to it is discarded; after a fault on 7.3.1 kernels the read is not guaranteed to be 0. Only constant indices inside the window are valid.

    **Where it appears**: at stage 1, only the sole block argument of arena.check's in_range region; at stage 2, only the sole argument of arena.check_br's ^in block. Uses are arena.load and arena.store inside that region. Yield, block-argument transport, call arguments and capture into a loop or a callback body are rejected. At stage 3 the window becomes `bpfabi.arena_addr` (`!llvm.ptr<1>`), created inside the in-range block only.

    **Evidence**: Out of scope — kernel evidence is not yet measured (a separate VM run covers it); static checks cover compile and ELF form.
  }];
  let parameters = (ins "int64_t":$len);
  let assemblyFormat = "`<` $len `>`";
}

// Semantics, constraints and evidence: docs/reference/ebpf_types.md.
def EBPF_CpumaskMemType : EBPF_Type<"CpumaskMem", "cpumask_mem"> {
  let summary = "the address of an embedded struct bpf_cpumask field of a writable record";
  let description = [{
    **Meaning**: `!ebpf.cpumask_mem<size>` is the address of a schema `{"kind": "cpumask", "size": size}` field — memory the cpumask kfuncs read and write in place (LAVD's `cpdom_cpumask[i]`). The kernel takes it as a fixed-size memory argument of its own `sizeof(struct bpf_cpumask)`, so the ELF carries the requirements row `kstructsize bpf_cpumask <size>` and the load stops on a kernel whose struct is larger (it would write past the field).

    **Where it appears**: only the result of ebpf.ref.field.addr on a writable record borrow (map value, .bss record global, record-array element). Its only uses are `*bpf_cpumask` / `*cpumask` arguments of ebpf.kfunc.call kfuncs that neither acquire nor release; yield, stores, calls, region transport and loop capture are rejected.

    **Evidence**: Out of scope — release evidence: no F id yet. Static: lit, BTF / ELF shape, requirements corpus; 7.1.8 load by the B0 root smoke's opcheck row; values (neighbouring elements unchanged) are measured separately.
  }];
  let parameters = (ins "int64_t":$size);
  let assemblyFormat = "`<` $size `>`";
}

// Semantics, constraints and evidence: docs/reference/ebpf_types.md.
def EBPF_UserBufType : EBPF_Type<"UserBuf", "user_buf"> {
  let summary = "a typed uprobe user-buffer address";
  let description = [{
    **Meaning**: a user-memory buffer address, distinct from a raw integer and a NUL-terminated string. It has no parameters.
    **Where it appears**: only uprobe.arg and uprobe_multi probe.target_arg results. It matches a schema user_buf parameter, while uprobearg/mtargetarg ptr (minimum format 18) is checked against a depth-one, eight-byte DWARF pointer.
    **Constraints**: casts, select, storage, function arguments and returns cannot construct or escape this type. Its only read consumer is ebpf.user.read. Raw identity uses the schema ptr form as i64.
    **Evidence**: F78. The type/declaration checks do not themselves establish memory-read behavior; user-read fixtures provide the memory and three-kernel differential checks separately.
  }];
}

def EBPF_UserAddrType : EBPF_Type<"UserAddr", "user_addr"> {
  let summary = "an explicitly reinterpreted user address, read only by ebpf.user.copy and ebpf.user.copy_task";
  let description = [{
    **Meaning**: `!ebpf.user_addr` is an i64 that the program author asserts to be a user-space address, with no parameters. It is **not** a proof of a valid user pointer: `ebpf.user.addr` reinterprets any i64 (a failing address makes the helper return −EFAULT and zero the destination, which is its defined behavior).

    **Where it appears**: only as the result of `ebpf.user.addr`, in a `fentry` program written `sleepable`. Its only permitted use is the address operand of `ebpf.user.copy` or `ebpf.user.copy_task`.

    **Constraints**: it cannot be stored in a record field, map or global, returned or yielded, passed to `ebpf.func` / `ebpf.call`, carried through a region result or block argument, or used by an integer operation. The verifier rejects every such use.

    **Evidence**: Out of scope — not yet in release_scope (no F id until it is measured): (static verifier and lowering); (real-kernel differential on the sleepable `fentry.s` path).
  }];
}

def EBPF_UserStrArrayType : EBPF_Type<"UserStrArray", "user_str_array"> {
  let summary = "an array of user character pointers from a typed source, read only by fixed-index user.str_at";
  let description = [{
    **Meaning**: user char**, constructed only from a schema user_str_array tp.field/ksyscall.arg. Integers, generic pointers and char* are not substitutes.
    **Where it appears**: tp.field/ksyscall.arg results matching that schema kind; only as a user.str_at operand.
    **Constraints**: only user.str_at in the same program may use it. Cast/select/store/function argument/return/yield escape is rejected. Loops and dynamic indices are unsupported.
    **Evidence**: F74. A depth-two tracefs/BTF strarray type check is required before loading. Three-kernel C differential tests compare values, status and NULL for root tracepoint/ksyscall and non-root ksyscall. Non-root tracepoint loading succeeds, but tracefs ID reading rejects attach, so no runtime values were observed there.
  }];
}

def EBPF_UserStrType : EBPF_Type<"UserStr", "user_str"> {
  let summary = "a user-string pointer from a typed source, read only by ebpf.user.read_str";
  let description = [{
    **Meaning**: `!ebpf.user_str` is a user-string pointer (const char*) with no parameters, separate from integers so arbitrary integers cannot serve as pointers.

    **Where it appears**: uprobe.arg or uprobe_multi probe.target_arg results, used only as user.read_str operands, never integer operands. It pairs with a schema parameter {"kind": "user_str"}. At load time, uprobearg strptr or the per-target mtargetarg strptr is checked against a depth-one pointer to an eight-bit char in the binary's DWARF.

    **Evidence**: F25. Typed string/probe fixtures cover strptr checks and three targets.

    **Tracepoint**: tp.field may also produce this type when fields[].type is {"kind":"user_str"}. It performs one volatile eight-byte pointer read. tpfield strptr (minimum format 16) checks a depth-one char pointer declaration in tracefs; Unknown blocks loading. Arrays, char**, data_loc and arbitrary integers cannot construct it. The initial declaration extension alone did not test user helpers across three kernels.

    **Ksyscall**: ksyscall.arg may produce it when the same-numbered schema parameter is user_str. It obtains 64 bits through the wrapper-to-syscall-pt_regs two-level read. sysarg strptr (minimum format 16) checks the target depth-one char pointer. Casts from ptr/i64 and char** are not allowed.
  }];
}

// Semantics, constraints and evidence: docs/reference/ebpf_types.md.
def EBPF_StackType : EBPF_Type<"Stack", "stack"> {
  let summary = "a stack_trace map value containing depth u64 instruction pointers";
  let description = [{
    **Meaning**: `!ebpf.stack<D>` is a depth-D (D >= 1) sequence of u64 instruction pointers. Userspace looks it up by stack.kernel_id's ID; it is not an in-program value.

    **Where it appears**: only the value type of `!ebpf.map<"stack_trace", i32, !ebpf.stack<D>>`, the map operand of stack.kernel_id. D must match the schema's D-element u64 array. BTF map declarations use key_size/value_size rather than typed definitions.

    **Evidence**: F27. Stack introduction/BTF fixtures and three-target tests cover the representation.
  }];
  let parameters = (ins "int64_t":$depth);
  let assemblyFormat = "`<` $depth `>`";
}

// Semantics, constraints and evidence: docs/reference/ebpf_types.md.
def EBPF_StackBuildIdType : EBPF_Type<"StackBuildId", "stack_build_id"> {
  let summary = "a build-ID stack_trace map value containing depth bpf_stack_build_id entries";
  let description = [{
    **Meaning**: `!ebpf.stack_build_id<D>` is D >= 1 entries of the 32-byte `struct bpf_stack_build_id { s32 status; u8 build_id[20]; u64 offset | ip }`. Userspace looks up stack.user_id's ID and reads each entry's status: 1 is a valid build ID/file offset, 2 is an IP fallback when the build ID cannot be read, and 0 ends the stack. It is not an in-program value.

    **Where it appears**: only the value type of a stack_trace map used by stack.user_id. stack.kernel_id is rejected because kernel stacks would silently fall back to IP status for every entry. The schema needs both value element {"kind":"stack_build_id"} and BPF_F_STACK_BUILD_ID; verification checks D. BTF carries key_size, value_size = 32 * D and map_flags.

    **Evidence**: F27. Source/C-oracle and differential stack-build-ID tests cover the format.
  }];
  let parameters = (ins "int64_t":$depth);
  let assemblyFormat = "`<` $depth `>`";
}

def EBPF_ElemType : EBPF_Type<"Elem", "elem"> {
  let summary = "a bounds-checked array-element reference";
  let description = [{
    **Meaning**: `!ebpf.elem<iN>` is a checked dynamically indexed record-array element with a signless integer element type.

    **Where it appears**: at stage 1 only the in_range block argument of ref.index, without yield or block-argument transport. At stage 2 it is produced by elem.at under true elem.in_range edges for every dimension. Only elem.load/store may use it.

    **Evidence**: F06. Record array indexing and multidimensional bounds fixtures cover this reference.
  }];
  let parameters = (ins "::mlir::Type":$element);
  let assemblyFormat = "`<` $element `>`";
}

// Semantics, constraints and evidence: docs/reference/ebpf_types.md.
def EBPF_RecordType : EBPF_Type<"Record", "record"> {
  let summary = "a schema record identified by symbol and byte size for maps, reservations, perf output and subprogram arguments";
  let description = [{
    **Meaning**: `!ebpf.record<"S", N>` identifies a schema record by name and byte size. Field order/offsets are defined by core.records and the @records BTF declarations. This type stores identity and size only. ebpf-verify-schema checks map keys/values and ring reservations, and ebpf-verify-records checks @records.

    **Where it appears**: as a map key/value type, maybe_ref/borrowed pointee accessed by field name or ref.index, and reservation/maybe_reservation record type. Its only SSA producer is record.make, used for map.update/try_update values, hash/lpm_trie keys, ringbuf.store_record and perf.output. Whole-record ref.load/store is rejected.

    **Evidence**: F02, F03. Map value, record.make, record-key, reservation/schema and whole-record ring-store fixtures cover these contracts.
  }];
  let parameters = (ins StringRefParameter<"record symbol">:$symbol,
                        "int64_t":$size);
  let assemblyFormat = "`<` $symbol `,` $size `>`";
}

// Semantics, constraints and evidence: docs/reference/ebpf_types.md.
def EBPF_ReservationType : EBPF_Type<"Reservation", "reservation"> {
  let summary = "a successful ring-buffer reservation, linearly consumed exactly once";
  let description = [{
    **Meaning**: `!ebpf.reservation<!ebpf.record<"S", N>>` is a successful, non-NULL ring-buffer reservation. It is linear: submit or discard consumes it exactly once. The dialect type and ebpf-verify-ownership express the consumption count, which standard dialect types/traits do not.

    **Where it appears**: only the present-region block argument of ringbuf.if_reserved; no operation produces it as a result. Uses include ringbuf.store_field/store_record/submit/discard and task.comm/user.read_str. Its parameter is the schema ringbuf map's declared record. An integer parameter is syntactically possible but rejected by schema verification because ringbuf must declare a record.

    **Evidence**: F02. Reservation tests reject use after consumption and check event output.
  }];
  let parameters = (ins "::mlir::Type":$recordType);
  let assemblyFormat = "`<` $recordType `>`";
}

def EBPF_MaybeReservationType : EBPF_Type<"MaybeReservation", "maybe_reservation"> {
  let summary = "an unchecked reservation that may have failed";
  let description = [{
    **Meaning**: an unchecked ring-buffer reservation; bpf_ringbuf_reserve can return NULL. As with maybe_ref/ref.check, the IR represents the check explicitly instead of hiding separate NULL branches in every lowered store/submit.

    **Where it appears**: ringbuf.reserve results and ringbuf.if_reserved operands. At stage 2 it is an is_present/assume_present operand.

    **Evidence**: F02. Checked ring reservation and event fixtures cover this form.
  }];
  let parameters = (ins "::mlir::Type":$recordType);
  let assemblyFormat = "`<` $recordType `>`";
}

// Semantics, constraints and evidence: docs/reference/ebpf_types.md.
def EBPF_KPtrType : EBPF_Type<"KPtr", "kptr"> {
  let summary = "a pointer to an internal kernel struct obtained from tracing arguments";
  let description = [{
    **Meaning**: `!ebpf.kptr<"S">` represents a kernel-supplied pointer with a BTF type. S names a @kernel struct, the schema core.kernel_types local type. Only declared fields can be read, using CO-RE relocations.

    **Where it appears**: ctx.arg results, the present block argument of kptr.check after checking kptr_or_null, and task.current_btf (kptr<"task_struct">). No operation constructs it from an integer. Its field-read consumer is kfield.load; loop capture is rejected. ebpf-verify-kptr checks S's declaration and ebpf-verify-schema checks the ctx.arg type name.

    **Evidence**: F23. CO-RE field fixtures check the local @kernel declaration and tracing argument origin.
  }];
  let parameters = (ins StringRefParameter<"kernel struct name">:$structName);
  let assemblyFormat = "`<` $structName `>`";
}

def EBPF_KPtrOrNullType : EBPF_Type<"KPtrOrNull", "kptr_or_null"> {
  let summary = "a nullable pointer to an internal kernel struct";
  let description = [{
    **Meaning**: `!ebpf.kptr_or_null<"S">` cannot be read directly; field reads require the checked !ebpf.kptr<S> present-region argument of kptr.check.

    **Where it appears**: ctx.arg results when a tp_btf args element is {"kind":"struct", "name":"S", "nullable":true}. Only kptr.check may use it. Loop capture is rejected.

    **Evidence**: F23. sched_pi_setprio pi_task tests on 7.1.8/6.12 reject unchecked reads of marked arguments and accept checked reads.

    **Unsupported**: 6.6.157 does not mark nullable tp_btf arguments and removes the check. Writing a check therefore does not establish runtime safety on that kernel; the load-time arg_nullable requirement blocks it.
  }];
  let parameters = (ins StringRefParameter<"kernel struct name">:$structName);
  let assemblyFormat = "`<` $structName `>`";
}

// the verifier's MEM_RCU | PTR_MAYBE_NULL result of a
// KF_RCU_PROTECTED kfunc. Not trusted: a separate pair from kptr.
def EBPF_RcuPtrOrNullType : EBPF_Type<"RcuPtrOrNull", "rcu_ptr_or_null"> {
  let summary = "a nullable RCU-protected kernel struct pointer returned by a KF_RCU_PROTECTED kfunc";
  let description = [{
    **Meaning**: `!ebpf.rcu_ptr_or_null<"S">` is the verifier's MEM_RCU | PTR_MAYBE_NULL pointer (7.1.8 / 7.3.1 verifier.c — the result of a KF_RCU_PROTECTED kfunc). It is valid only inside the RCU read section, which for a non-sleepable program is the whole program (`!in_sleepable(env)` in 6.12.111 / 7.1.8 / 7.3.1). It is not a trusted pointer and cannot be read directly.

    **Where it appears**: The results of ebpf.scx.cpu_curr and ebpf.scx.dsq_peek (S = task_struct) and of ebpf.kptr.load_rcu (S = bpf_cpumask — a map value kptr field read in the RCU section). Only ebpf.kptr.check may use it; its present block argument is `!ebpf.rcu_ptr<"S">`. Loop capture, yield, call arguments and map stores are rejected.

    **Evidence**: Out of scope — kernel evidence: compile only; a separate VM run covers it.

    **Unsupported**: S other than task_struct (scx results) and bpf_cpumask (kptr.load_rcu).
  }];
  let parameters = (ins StringRefParameter<"kernel struct name">:$structName);
  let assemblyFormat = "`<` $structName `>`";
}

def EBPF_RcuPtrType : EBPF_Type<"RcuPtr", "rcu_ptr"> {
  let summary = "a checked RCU-protected kernel struct pointer";
  let description = [{
    **Meaning**: `!ebpf.rcu_ptr<"S">` is the present block argument of ebpf.kptr.check on `!ebpf.rcu_ptr_or_null<"S">` — the verifier's MEM_RCU pointer after the NULL check. It is not trusted: KF_TRUSTED_ARGS kfuncs (scx.dsq_insert*, scx.task_set_slice, scx.task_set_dsq_vtime) do not take it.

    **Where it appears**: Inside the present region of kptr.check. Its consumers are ebpf.scx.task_cpu (KF_RCU), ebpf.kfield.load (always once) and the arguments of a KF_RCU ebpf.kfunc.call (the bpf_cpumask read kfuncs; acquire, release and non-KF_RCU kfuncs reject it). kfield.ptr, other scx ops, map stores, ebpf.call arguments, loop capture and yield out of the region are rejected.

    **Evidence**: Out of scope — kernel evidence: compile only; a separate VM run covers it.

    **Unsupported**: Passing it to a non-KF_RCU kfunc, kptr.xchg or any other op.
  }];
  let parameters = (ins StringRefParameter<"kernel struct name">:$structName);
  let assemblyFormat = "`<` $structName `>`";
}

// Semantics, constraints and evidence: docs/reference/ebpf_types.md.
def EBPF_IterNumSlotType : EBPF_Type<"IterNumSlot", "iter_num_slot"> {
  let summary = "the stack slot of one open-coded number iterator (stage ② internal)";
  let description = [{
    **Meaning**: `!ebpf.iter_num_slot` is one `struct bpf_iter_num` (8 bytes, aligned 8 — UAPI `{ __u64 __opaque[1]; }`) on the program stack. The verifier tracks it as a stack-slot reference from bpf_iter_num_new to bpf_iter_num_destroy and requires new / next / destroy to name the same slot.

    **Where it appears**: Only at stage ②: the result of ebpf.iter_num.begin, used by ebpf.iter_num.next_br and ebpf.iter_num.end, all created by ebpf-expand-regions from ebpf.iter.num. ebpf-compile input cannot write it. At stage ③ it is a dedicated 8-byte entry-block alloca without lifetime markers, so LLVM stack colouring never shares it with another slot.

    **Evidence**: Out of scope — kernel evidence: compile only; a separate VM run covers it.

    **Unsupported**: Any use other than the three stage-② iterator ops.
  }];
}

// Semantics, constraints and evidence: docs/reference/ebpf_types.md.
def EBPF_IterScxDsqSlotType : EBPF_Type<"IterScxDsqSlot", "iter_scx_dsq_slot"> {
  let summary = "the stack slot of one open-coded sched_ext DSQ iterator (stage ② internal)";
  let description = [{
    **Meaning**: `!ebpf.iter_scx_dsq_slot` is one `struct bpf_iter_scx_dsq` (48 bytes, aligned 8 — `{ u64 __opaque[6]; }`, the uapistruct row from vmlinux BTF) on the program stack, tracked by the verifier from bpf_iter_scx_dsq_new to bpf_iter_scx_dsq_destroy.

    **Where it appears**: Only at stage ②: the result of ebpf.iter_scx_dsq.begin, used by ebpf.iter_scx_dsq.next_br and ebpf.iter_scx_dsq.end, all created by ebpf-expand-regions from ebpf.iter.scx_dsq. ebpf-compile input cannot write it. At stage ③ it is a dedicated entry-block alloca without lifetime markers, so LLVM stack colouring never shares it with another slot.

    **Evidence**: Out of scope — kernel evidence: compile only; a separate VM run covers it.

    **Unsupported**: Any use other than the three stage-② iterator ops.
  }];
}

// Semantics, constraints and evidence: docs/reference/ebpf_types.md.
def EBPF_KRefOrNullType : EBPF_Type<"KRefOrNull", "kref_or_null"> {
  let summary = "an owned nullable kernel-struct reference acquired by a kfunc, with linear checking";
  let description = [{
    **Meaning**: `!ebpf.kref_or_null<"S">` is an owned nullable reference returned by a KF_ACQUIRE | KF_RET_NULL kfunc. Direct field reads are disallowed; kref.check's present !ebpf.kref<S> argument is required. Every path must check it exactly once. Failing to check leaks a reference, which the kernel rejects as Unreleased reference.

    **Where it appears**: kfunc.call results whose table flags are acquire/ret_null and return type is *S, and kptr.xchg results transferring a map value's old reference out. It may occur only as the operand of one kref.check, not yield/call/loop capture. ebpf-verify-ownership checks every path. S is a @kernel struct checked by ebpf-verify-kptr. At stage 3 it is a pointer.

    **Evidence**: F56, F69. Root 7.1.8 syscall test runs compare acquired references with C; kptr.xchg tests cover map ownership transfers.
  }];
  let parameters = (ins StringRefParameter<"kernel struct name">:$structName);
  let assemblyFormat = "`<` $structName `>`";
}

// Semantics, constraints and evidence: docs/reference/ebpf_types.md.
def EBPF_KRefType : EBPF_Type<"KRef", "kref"> {
  let summary = "a checked owned kernel-struct reference, consumed exactly once by release or map transfer";
  let description = [{
    **Meaning**: `!ebpf.kref<"S">` owns a checked non-NULL kernel reference, a trusted PTR_TO_BTF_ID. Every CFG path must consume it once through a KF_RELEASE kfunc argument or transfer ownership to a map via kptr.xchg. Use after release or transfer is rejected.

    **Where it appears**: only kref.check's present-region block argument, without escaping the region. Uses are kfunc.call arguments (release consumes, other kfuncs borrow), kfield.load pointers and the consuming new-reference operand of kptr.xchg. Yield/call transport/loop capture is rejected. ebpf-verify-ownership checks every path, as for dynptr. At stage 3 it is a pointer.

    **Evidence**: F56, F69. Kfunc ownership and map-kptr exchange fixtures cover the transfers.
  }];
  let parameters = (ins StringRefParameter<"kernel struct name">:$structName);
  let assemblyFormat = "`<` $structName `>`";
}

// Semantics, constraints and evidence: docs/reference/ebpf_types.md.
def EBPF_DynptrType : EBPF_Type<"Dynptr", "dynptr"> {
  let summary = "a kernel dynptr, an opaque 16-byte stack object describing a runtime-sized memory window";
  let description = [{
    **Meaning**: `!ebpf.dynptr<"K">` represents struct bpf_dynptr, an opaque 16-byte stack object. K = "ringbuf" denotes a runtime-sized reservation initialized by ringbuf.reserve_dynptr. It is linear: submit_dynptr or discard_dynptr consumes it exactly once, even after failed reservation. A failed dynptr is null, reads/writes return -EINVAL and consumption does nothing; the kernel verifier enforces the lifetime.

    **Where it appears**: ringbuf.reserve_dynptr results, used only by dynptr.write/read and ringbuf.submit_dynptr/discard_dynptr. Yield/call/loop capture is rejected. ebpf-verify-ownership checks exactly one consumption on every path. At stage 3 it points to a 16-byte entry-block alloca aligned to 8.

    **Evidence**: F02. Root 7.1.8 XDP test runs match C for reserve success/failure, read/write status and event bytes.

    **Unsupported**: skb/xdp/local dynptr and bpf_dynptr_from_mem, or passing a dynptr to a subprogram.
  }];
  let parameters = (ins StringRefParameter<"dynptr kind">:$kind);
  let assemblyFormat = "`<` $kind `>`";
}

// Distinguish PTR_TO_SOCKET from PTR_TO_BTF_ID kref values.
def EBPF_SockRefOrNullType : EBPF_Type<"SockRefOrNull", "sock_ref_or_null"> {
  let summary = "an owned nullable socket reference acquired from a socket map or a socket lookup helper";
  let description = [{
    **Meaning**: sockmap/sockhash lookup and sock.lookup_tcp / lookup_udp return an owned PTR_TO_SOCKET_OR_NULL, not a userspace map-value fd; sock.skc_lookup_tcp returns an owned PTR_TO_SOCK_COMMON_OR_NULL in the same type (sk_release takes both). Every path must pass it to sock.ref_check exactly once. A future op that reads socket fields must split the type first: a sock_common reference is not a full socket.
    **Where it appears**: sock.map_lookup / lookup_tcp / lookup_udp / skc_lookup_tcp results and sock.ref_check operands; at stage 2 only is_present/assume_present. Call/yield/loop capture is rejected.
    **Evidence**: F61. Ownership tests check single consumption on every path; child-netns tests on 7.1.8 match C for NULL and present results.
  }];
}
def EBPF_SockRefType : EBPF_Type<"SockRef", "sock_ref"> {
  let summary = "a checked non-NULL owned socket reference with linear release";
  let description = [{
    **Meaning**: a checked PTR_TO_SOCKET (or, from sock.skc_lookup_tcp, PTR_TO_SOCK_COMMON), passed exactly once to sock.release on every CFG path; sk.assign (sk_lookup kind, map-origin sockets only) is the one other use. It is not converted to kref/PTR_TO_BTF_ID.
    **Where it appears**: only sock.ref_check's present-region block argument, used only by sock.release without region escape. At stage 2 it is an assume_present result.
    **Evidence**: F61. Tests check one release on all paths and match C in a 7.1.8 child netns. The original ownership tests did not measure runtime on 6.12/6.6.
  }];
}

// A borrowed socket: not reference counted and never released.
def EBPF_SkOrNullType : EBPF_Type<"SkOrNull", "sk_or_null"> {
  let summary = "a nullable borrowed socket (the skb's socket or a socket cast), not reference counted";
  let description = [{
    **Meaning**: `!ebpf.sk_or_null<"K">` is the verifier's PTR_TO_SOCK_COMMON_OR_NULL (K = `sock_common`), PTR_TO_SOCKET_OR_NULL (K = `sock`) or PTR_TO_TCP_SOCK_OR_NULL (K = `tcp_sock`). The program borrows it: it holds no reference and never releases it. K is one of `sock_common`, `sock` and `tcp_sock`; any other K is refused.

    **Where it appears**: ebpf.skb.sk results (`sock_common`) and the results of the casts ebpf.sk.fullsock (`sock`), ebpf.sk.tcp_sock (`tcp_sock`) and ebpf.sk.listener (`sock`). Its only use is exactly one ebpf.sk.check; at stage ② that check is is_present / assume_present. It is never yielded, passed to a call, captured by a loop or callback, or stored. A value derived from an owned !ebpf.sock_ref must be used before that reference's release (ebpf-verify-ownership). At stage ③ it is a pointer.

    **Evidence**: Out of scope — kernel evidence: compile only; a separate VM run covers it.

    **Unsupported**: Socket sources other than `__sk_buff.sk`, and the tracing kinds (they use !ebpf.kptr).
  }];
  let parameters = (ins StringRefParameter<"verifier socket kind">:$kind);
  let assemblyFormat = "`<` $kind `>`";
  let genVerifyDecl = 1;
}
def EBPF_SkType : EBPF_Type<"Sk", "sk"> {
  let summary = "a checked non-NULL borrowed socket";
  let description = [{
    **Meaning**: `!ebpf.sk<"K">` is a checked PTR_TO_SOCK_COMMON / PTR_TO_SOCKET / PTR_TO_TCP_SOCK (K as for !ebpf.sk_or_null). It is borrowed: nothing releases it.

    **Where it appears**: only the present block argument of ebpf.sk.check (at stage ② an assume_present result). Its uses are the casts (ebpf.sk.fullsock / tcp_sock / listener), the ids (ebpf.sk.cgroup_id / ancestor_cgroup_id), the networking ebpf.sk.to_* casts and the field reads (ebpf.sk.field), inside that present region. It is never yielded, passed to a call, captured or stored. At stage ③ it is a pointer.

    **Evidence**: Out of scope — kernel evidence: compile only; a separate VM run covers it.

    **Unsupported**: Release, and writes to the socket object (the verifier refuses them).
  }];
  let parameters = (ins StringRefParameter<"verifier socket kind">:$kind);
  let assemblyFormat = "`<` $kind `>`";
  let genVerifyDecl = 1;
}


// the untrusted kernel address read out of a per-CPU typed ksym slot.
def EBPF_KAddrType : EBPF_Type<"KAddr", "kaddr"> {
  let summary = "an untrusted kernel address read from a per-CPU typed ksym slot";
  let description = [{
    **Meaning**: `!ebpf.kaddr<"S">` is the value of a per-CPU typed ksym slot declared `{"kind": "ptr", "struct": S}` (C's `DEFINE_PER_CPU(struct S *, v)`). bpf_per_cpu_ptr gives the slot as 8-byte PTR_TO_MEM | MEM_RDONLY, and a load from it is a scalar to the verifier (mark_reg_unknown — 7.3.1 verifier.c:6436-6478), so the address is not trusted: it cannot be dereferenced as a BTF pointer, and it is not an integer either. `!ebpf.kaddr<"">` is an untrusted `void *` (a kernel_types field `{"kind": "ptr"}`) — it can only be compared or tested for NULL.

    **Where it appears**: the present block argument of ebpf.ksym.per_cpu_load for a pointer slot, and the pointer results of ebpf.kaddr.read and ebpf.kaddr.container_of. Its consumers are ebpf.kaddr.nonnull, ebpf.kaddr.eq, ebpf.kaddr.read, ebpf.kaddr.strncmp and ebpf.kaddr.container_of (the last three not on `kaddr<"">`). Arithmetic, map stores, call arguments, yield and loop capture are rejected.

    **Evidence**: Out of scope — kernel evidence: compile only, with the verifier type read from the 4 kernel sources; a separate VM run covers it.

    **Unsupported**: Slots that point to pointers or non-structs, and dereferencing it as a trusted BTF pointer.
  }];
  let parameters = (ins StringRefParameter<"kernel struct name">:$structName);
  let assemblyFormat = "`<` $structName `>`";
}

// Semantics, constraints and evidence: docs/reference/ebpf_types.md.
def EBPF_StrBufType : EBPF_Type<"StrBuf", "str_buf"> {
  let summary = "a NUL-terminated N-byte stack string snapshot: a sched_ext dump's %s, or a cgroup_sysctl name or value";
  let description = [{
    **Meaning**: `!ebpf.str_buf<N>` (1 <= N <= 64) is an N-byte program-stack buffer that holds a NUL within its N bytes: a literal (ebpf.str_buf.literal) a snapshot of a kernel string taken by ebpf.kernel.read_str_buf (bpf_probe_read_kernel_str — the bytes at the time of the read, as LAVD's `char cgrp_name[64]` copy), or the accessed sysctl's name, current value or new value (ebpf.sysctl.get_name / get_current_value / get_new_value, whose N bytes are all defined: the copied bytes, then zeros after the copied length; a value may hold source bytes after a NUL inside it).

    **Where it appears**: the result of ebpf.str_buf.literal and ebpf.kernel.read_str_buf (sched_ext dump members only), and of ebpf.sysctl.get_name / get_current_value / get_new_value (cgroup_sysctl only). Its only uses are an ebpf.scx.dump argument at a `%s` conversion, the buffer operand of ebpf.str_buf.eq / strtol / strtoul (only a buffer whose every reaching producer is a sysctl reader, on every arm of a merge; cgroup_sysctl only), and a yield operand of ebpf.if (ebpf.if.yield) / ebpf.kptr.check / ebpf.kref.check / ebpf.ref.check (ebpf.yield) (whose result follows the same rule); the definition and the dump or consumer must have the same nearest enclosing loop / iterator / callback / RCU section / function. Every other use (other dump positions, scx.error / scx.exit, other operands, other yields, break / continue, stores, calls, func signatures, captures) is rejected. This is a compiler rule (a C-equivalent snapshot reaches the dump only) — the kernel itself lets a CAP_PERFMON struct_ops program leak stack addresses (7.3.1 verifier.c:21231, :6982-6984). At stage ③ it is a pointer to a dedicated entry-block alloca without lifetime markers (never shared with another buffer or slot).

    **Evidence**: Out of scope — kernel evidence: compile only; a separate VM run covers it.

    **Unsupported**: Copies to maps / ring buffers, scx.error / scx.exit `%s`, and N > 64.
  }];
  let parameters = (ins "int64_t":$size);
  let assemblyFormat = "`<` $size `>`";
}

// Semantics, constraints and evidence: docs/reference/ebpf_types.md.
def EBPF_OptBufType : EBPF_Type<"OptBuf", "opt_buf"> {
  let summary = "the N-byte buffer a sock_ops TCP header-option search fills";
  let description = [{
    **Meaning**: `!ebpf.opt_buf<N>` (2 <= N <= 40) is an N-byte program-stack buffer returned by ebpf.sock_ops.load_hdr_opt, and every byte of it is defined. It holds zeros, then the search key, then whatever the kernel copied: the found option's first `min(option length, N)` bytes. Bytes the kernel did not copy keep their zero or key value. It is binary, with no NUL rule (unlike `!ebpf.str_buf`). The buffer is a snapshot: a later store or reservation does not change it.

    **Where it appears**: the second result of ebpf.sock_ops.load_hdr_opt only. Its only use is ebpf.opt_buf.load. It cannot be a block or loop argument, a function argument or result, a yielded value, a stored value or a call argument. At stage ③ it is a pointer to a dedicated entry-block alloca.

    **Evidence**: Out of scope — no release F row yet; static checks cover it, and a separate run covers it in VMs on 4 kernels (7.3.1, 7.1.8, 6.12.111, 6.6.157) against an independent C oracle.

    **Unsupported**: N outside 2..40, copies to maps or ring buffers as a whole, and run-time indices.
  }];
  let parameters = (ins "int64_t":$size);
  let assemblyFormat = "`<` $size `>`";
  let genVerifyDecl = 1;
}
#endif // EBPF_TYPES
