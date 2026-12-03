//===- EffectSummary.cpp - per-program effect summary -----------------------===//
//
// The op table below maps each ebpf operation to the effects it has itself,
// the helpers and kfuncs it lowers to, and a rule for the effects that depend
// on its operands or attributes (verdicts, kfunc.call, tail calls, fields,
// signals). Helper, kfunc, field and verdict facts come from the effect table;
// the op table only names them. A function table keyed by operation name,
// rather than an op interface in the ODS file, keeps the classification in one
// place that a test can compare with the registered operations, and leaves
// the operation definitions and their generated reference unchanged.
//
// The helpers listed for an operation are every helper its lowering may emit
// (a union where the choice depends on the context kind or an attribute), so
// the listed effects over-approximate the lowered program, never under.
//===----------------------------------------------------------------------===//
#include "bpf-mlir/Dialect/EBPF/Transforms/EffectSummary.h"

#include "bpf-mlir/Dialect/EBPF/IR/EBPFDialect.h"
#include "bpf-mlir/Support/ProgramKinds.h"
#include "bpf-mlir/Target/EBPF/Schema.h"

#include "mlir/IR/Matchers.h"
#include "mlir/IR/SymbolTable.h"
#include "llvm/ADT/DenseSet.h"
#include "llvm/ADT/StringMap.h"
#include "llvm/ADT/StringSet.h"
#include "llvm/Support/MemoryBuffer.h"

#include <map>

using namespace mlir;
using namespace mlir::ebpf;

namespace {

//===----------------------------------------------------------------------===//
// The effect table
//===----------------------------------------------------------------------===//

struct NamedFacts {
  llvm::SmallVector<llvm::StringRef> effects;
  llvm::SmallVector<llvm::StringRef> access;
};

llvm::SmallVector<llvm::StringRef> splitList(llvm::StringRef s) {
  llvm::SmallVector<llvm::StringRef> out;
  if (!s.empty())
    s.split(out, ',', -1, /*KeepEmpty=*/false);
  return out;
}

struct EffectTable {
  int version = 0;
  llvm::StringRef sha256;
  llvm::StringMap<llvm::SmallVector<llvm::StringRef>> effectTags;
  llvm::StringSet<> accessLabels;
  llvm::StringMap<NamedFacts> helpers;
  llvm::StringMap<NamedFacts> kfuncs;
  llvm::StringMap<llvm::StringRef> fields;
  llvm::StringMap<llvm::SmallVector<llvm::StringRef>> verdicts; // "<family>:<value>"

  EffectTable() {
#define EBPF_EFFECT_TABLE_VERSION(V) version = V;
#define EBPF_EFFECT_TABLE_SHA256(S) sha256 = S;
#define EBPF_EFFECT(NAME, TAGS) effectTags[NAME] = splitList(TAGS);
#define EBPF_EFFECT_ACCESS(LABEL) accessLabels.insert(LABEL);
#define EBPF_EFFECT_HELPER(NAME, EFFECTS, ACCESS) helpers[NAME] = NamedFacts{splitList(EFFECTS), splitList(ACCESS)};
#define EBPF_EFFECT_KFUNC(NAME, EFFECTS, ACCESS) kfuncs[NAME] = NamedFacts{splitList(EFFECTS), splitList(ACCESS)};
#define EBPF_EFFECT_FIELD(NAME, ACCESS) fields[NAME] = ACCESS;
#define EBPF_EFFECT_VERDICT(FAMILY, VALUE, EFFECTS) verdicts[std::string(FAMILY) + ":" + VALUE] = splitList(EFFECTS);
#include "bpf-mlir/Support/EffectTable.inc"
  }
};

const EffectTable &table() {
  static const EffectTable t;
  return t;
}

//===----------------------------------------------------------------------===//
// The op table
//===----------------------------------------------------------------------===//

enum class Rule {
  None,
  Verdict,     // ebpf.verdict: the action in the program's verdict family
  VerdictIf,   // ebpf.verdict.if: both actions
  Return,      // ebpf.return in a program body: the kind's integer-return rows
  RedirectMap, // the fallback action, in the program's verdict family
  KfuncCall,   // the callee's kfunc row
  TailCall,    // the programs of the prog_array's slots (closure)
  Field,       // the access label of the named field
  Signal,      // a literal SIGKILL, or a non-literal signal, also kills
  StorageGet,  // creating a missing value writes the map
  Filename,
  RefWrite,    // a write through a borrowed reference: write.global if the reference is a global
};

struct OpRow {
  const char *op;      // without the "ebpf." prefix
  const char *effects; // the op's own effects
  const char *helpers; // every helper the lowering may emit for it
  const char *kfuncs;  // every kfunc the lowering may emit for it
  Rule rule;
};

// clang-format off
constexpr OpRow kOps[] = {
  // Program structure, terminators and verdicts.
  {"program", "", "", "", Rule::None},
  {"verdict", "", "", "", Rule::Verdict},
  {"verdict.if", "", "", "", Rule::VerdictIf},
  {"return", "", "", "", Rule::Return},
  {"func", "", "", "", Rule::None},
  {"call", "", "", "", Rule::None}, // the callee is folded in by the closure
  {"yield", "", "", "", Rule::None},
  {"if", "", "", "", Rule::None},
  {"if.yield", "", "", "", Rule::None},
  {"break", "", "", "", Rule::None},
  {"continue", "", "", "", Rule::None},
  {"loop", "", "", "", Rule::None}, // a callback loop calls helper loop, which has no effect of its own
  {"loop.yield", "", "", "", Rule::None},
  {"loop.spill", "", "", "", Rule::None},
  {"loop_callback", "", "", "", Rule::None},
  {"callback.return", "", "", "", Rule::None},
  {"bpf_loop", "", "loop", "", Rule::None},
  {"spin.region", "", "spin_lock,spin_unlock", "", Rule::None},
  {"spin.lock", "", "spin_lock", "", Rule::None},
  {"spin.unlock", "", "spin_unlock", "", Rule::None},
  {"rcu.region", "", "", "bpf_rcu_read_lock,bpf_rcu_read_unlock", Rule::None},
  {"rcu.lock", "", "", "bpf_rcu_read_lock", Rule::None},
  {"rcu.unlock", "", "", "bpf_rcu_read_unlock", Rule::None},
  {"is_present", "", "", "", Rule::None},
  {"assume_present", "", "", "", Rule::None},
  {"byteorder.to_be", "", "", "", Rule::None},
  {"byteorder.from_be", "", "", "", Rule::None},
  {"record.make", "", "", "", Rule::None},
  {"record.field", "", "", "", Rule::None},
  // Iterators and callbacks (the callback bodies are folded in by the closure).
  {"map.for_each", "", "for_each_map_elem", "", Rule::None},
  {"map.for_each.yield", "", "", "", Rule::None},
  {"for_each_map_elem", "", "for_each_map_elem", "", Rule::None},
  {"task.find_vma", "", "find_vma", "", Rule::None},
  {"task.find_vma.yield", "", "", "", Rule::None},
  {"find_vma_call", "", "find_vma", "", Rule::None},
  {"iter.num", "", "", "bpf_iter_num_new,bpf_iter_num_next,bpf_iter_num_destroy", Rule::None},
  {"iter.scx_dsq", "", "", "bpf_iter_scx_dsq_new,bpf_iter_scx_dsq_next,bpf_iter_scx_dsq_destroy", Rule::None},
  {"iter.yield", "", "", "", Rule::None},
  {"iter_num.begin", "", "", "bpf_iter_num_new", Rule::None},
  {"iter_num.next_br", "", "", "bpf_iter_num_next", Rule::None},
  {"iter_num.end", "", "", "bpf_iter_num_destroy", Rule::None},
  {"iter_scx_dsq.begin", "", "", "bpf_iter_scx_dsq_new", Rule::None},
  {"iter_scx_dsq.next_br", "", "", "bpf_iter_scx_dsq_next", Rule::None},
  {"iter_scx_dsq.end", "", "", "bpf_iter_scx_dsq_destroy", Rule::None},
  {"timer.init", "", "timer_init", "", Rule::None},
  {"timer.set_callback", "", "timer_set_callback", "", Rule::None},
  {"timer.start", "", "timer_start", "", Rule::None},
  {"timer.cancel", "", "timer_cancel", "", Rule::None},
  {"timer.callback", "", "", "", Rule::None},
  {"timer.done", "", "", "", Rule::None},
  {"user_ringbuf.callback", "", "", "", Rule::None},
  {"user_ringbuf.done", "", "", "", Rule::None},
  {"user_ringbuf.drain", "", "user_ringbuf_drain", "", Rule::None},
  // Packets.
  {"packet.load", "read.packet", "", "", Rule::None},
  {"packet.window_load", "read.packet", "", "", Rule::None},
  {"packet.check", "", "", "", Rule::None},
  {"pkt.check_br", "", "", "", Rule::None},
  {"packet.store", "write.packet", "", "", Rule::None},
  {"xdp.meta_check", "", "", "", Rule::None},
  {"meta.check_br", "", "", "", Rule::None},
  {"xdp.meta_load", "read.packet", "", "", Rule::None},
  {"xdp.meta_store", "write.packet", "", "", Rule::None},
  {"xdp.adjust_head", "", "xdp_adjust_head", "", Rule::None},
  {"xdp.adjust_meta", "", "xdp_adjust_meta", "", Rule::None},
  {"xdp.adjust_tail", "", "xdp_adjust_tail", "", Rule::None},
  {"xdp.buff_len", "", "xdp_get_buff_len", "", Rule::None},
  {"xdp.load_bytes", "", "xdp_load_bytes", "", Rule::None},
  {"xdp.store_bytes", "", "xdp_store_bytes", "", Rule::None},
  {"lwt.seg6_store_bytes", "", "lwt_seg6_store_bytes", "", Rule::None},
  {"lwt.seg6_adjust_srh", "", "lwt_seg6_adjust_srh", "", Rule::None},
  {"lwt.seg6_action", "", "lwt_seg6_action", "", Rule::None},
  {"clone_redirect", "", "clone_redirect", "", Rule::None},
  {"skb.load_bytes", "", "skb_load_bytes", "", Rule::None},
  {"skb.load_bytes_relative", "", "skb_load_bytes_relative", "", Rule::None},
  {"skb.store_bytes", "", "skb_store_bytes,xdp_store_bytes", "", Rule::None},
  {"skb.vlan_push", "", "skb_vlan_push", "", Rule::None},
  {"skb.vlan_pop", "", "skb_vlan_pop", "", Rule::None},
  {"skb.check_mtu", "", "check_mtu", "", Rule::None},
  {"skb.csum_level", "", "csum_level", "", Rule::None},
  {"skb.set_hash", "", "set_hash", "", Rule::None},
  {"skb.set_hash_invalid", "", "set_hash_invalid", "", Rule::None},
  {"skb.ecn_set_ce", "", "skb_ecn_set_ce", "", Rule::None},
  {"skb.get_tunnel_key", "", "skb_get_tunnel_key", "", Rule::None},
  {"skb.set_tunnel_key", "", "skb_set_tunnel_key", "", Rule::None},
  {"skb.adjust_room", "", "skb_adjust_room", "", Rule::None},
  {"l3_csum_replace", "", "l3_csum_replace", "", Rule::None},
  {"l4_csum_replace", "", "l4_csum_replace", "", Rule::None},
  {"skb.pull_data", "", "skb_pull_data", "", Rule::None},
  {"skb.change_tail", "", "skb_change_tail", "", Rule::None},
  {"skb.change_head", "", "skb_change_head", "", Rule::None},
  {"skb.change_proto", "", "skb_change_proto", "", Rule::None},
  {"skb.change_type", "", "skb_change_type", "", Rule::None},
  {"csum.update", "", "csum_update", "", Rule::None},
  {"csum.diff", "", "csum_diff", "", Rule::None},
  {"skb.hash_recalc", "", "get_hash_recalc", "", Rule::None},
  {"skb.cgroup_classid", "", "get_cgroup_classid", "", Rule::None},
  {"skb.socket_uid", "", "get_socket_uid", "", Rule::None},
  {"skb.cgroup_id", "", "skb_cgroup_id", "", Rule::None},
  {"skb.ancestor_cgroup_id", "", "skb_ancestor_cgroup_id", "", Rule::None},
  {"skb.netns_cookie", "", "get_netns_cookie", "", Rule::None},
  {"skb.under_cgroup", "", "skb_under_cgroup", "", Rule::None},
  {"skb.socket_classid", "", "skb_cgroup_classid", "", Rule::None},
  {"skb.sk", "read.ctx", "", "", Rule::None},
  {"fib.lookup", "", "fib_lookup", "", Rule::None},
  {"trace.printk", "", "trace_printk,trace_vprintk", "", Rule::None},
  // Redirects, tail calls and socket steering.
  {"redirect", "", "redirect,redirect_neigh,redirect_peer", "", Rule::None},
  {"redirect_map", "", "redirect_map", "", Rule::RedirectMap},
  {"tail_call", "", "tail_call", "", Rule::TailCall},
  {"tail_call.try", "", "tail_call", "", Rule::TailCall},
  {"sk.select_reuseport", "", "sk_select_reuseport", "", Rule::None},
  {"sk.reuseport_cookie", "", "get_socket_cookie", "", Rule::None},
  {"sk.redirect", "", "sk_redirect_map,sk_redirect_hash", "", Rule::None},
  {"sk.redirect.request", "", "sk_redirect_map,sk_redirect_hash", "", Rule::None},
  {"msg.redirect", "", "msg_redirect_map,msg_redirect_hash", "", Rule::None},
  {"msg.apply_bytes", "", "msg_apply_bytes", "", Rule::None},
  {"msg.cork_bytes", "", "msg_cork_bytes", "", Rule::None},
  {"msg.pull_data", "", "msg_pull_data", "", Rule::None},
  {"msg.pop_data", "", "msg_pop_data", "", Rule::None},
  {"sk.assign", "", "sk_assign", "", Rule::None},
  // Sockets.
  {"sock.map_update", "", "sock_map_update,sock_hash_update", "", Rule::None},
  {"sock.map_lookup", "", "map_lookup_elem", "", Rule::None},
  {"sock.lookup_tcp", "", "sk_lookup_tcp", "", Rule::None},
  {"sock.lookup_udp", "", "sk_lookup_udp", "", Rule::None},
  {"sock.skc_lookup_tcp", "", "skc_lookup_tcp", "", Rule::None},
  {"sock.ref_check", "", "", "", Rule::None},
  {"sock.release", "", "sk_release", "", Rule::None},
  {"sk.check", "", "", "", Rule::None},
  {"sk.fullsock", "", "sk_fullsock", "", Rule::None},
  {"sk.tcp_sock", "", "tcp_sock", "", Rule::None},
  {"sk.listener", "", "get_listener_sock", "", Rule::None},
  {"sk.to_tcp6", "", "skc_to_tcp6_sock", "", Rule::None},
  {"sk.to_tcp", "", "skc_to_tcp_sock", "", Rule::None},
  {"sk.to_tcp_timewait", "", "skc_to_tcp_timewait_sock", "", Rule::None},
  {"sk.to_tcp_request", "", "skc_to_tcp_request_sock", "", Rule::None},
  {"sk.to_udp6", "", "skc_to_udp6_sock", "", Rule::None},
  {"sk.to_unix", "", "skc_to_unix_sock", "", Rule::None},
  {"sk.cgroup_id", "", "sk_cgroup_id", "", Rule::None},
  {"sk.ancestor_cgroup_id", "", "sk_ancestor_cgroup_id", "", Rule::None},
  {"sk.field", "read.kernel", "", "", Rule::Field},
  {"sock_ops.cb_flags_set", "", "sock_ops_cb_flags_set", "", Rule::None},
  {"sock_ops.reserve_hdr_opt", "", "reserve_hdr_opt", "", Rule::None},
  {"sock_ops.store_hdr_opt", "", "store_hdr_opt", "", Rule::None},
  {"sock_ops.load_hdr_opt", "", "load_hdr_opt", "", Rule::None},
  {"opt_buf.load", "", "", "", Rule::None}, // reads the program's own stack buffer
  {"sock_ops.setsockopt", "", "setsockopt", "", Rule::None},
  {"sock_ops.getsockopt", "", "getsockopt", "", Rule::None},
  {"sock_ops.setsockopt_name", "", "setsockopt", "", Rule::None},
  {"sock_addr.setsockopt", "", "setsockopt", "", Rule::None},
  {"sock_addr.getsockopt", "", "getsockopt", "", Rule::None},
  {"sock_addr.bind4", "", "bind", "", Rule::None},
  {"sock_addr.bind6", "", "bind", "", Rule::None},
  {"sock_addr.set_sun_path", "", "", "bpf_cast_to_kern_ctx,bpf_sock_addr_set_sun_path", Rule::None},
  {"devmap.lookup", "", "map_lookup_elem", "", Rule::None},
  {"xsk.lookup", "", "map_lookup_elem", "", Rule::None},
  // Maps and borrowed map values.
  {"map.lookup", "", "map_lookup_elem", "", Rule::None},
  {"map.update", "", "map_update_elem", "", Rule::None},
  {"map.delete", "", "map_delete_elem", "", Rule::None},
  {"map.try_update", "", "map_update_elem", "", Rule::None},
  {"map.try_delete", "", "map_delete_elem", "", Rule::None},
  {"map.atomic_add", "write.map", "map_lookup_elem", "", Rule::None},
  {"map.lookup_percpu", "", "map_lookup_percpu_elem", "", Rule::None},
  {"map.inner", "", "", "", Rule::None},
  {"map.push", "", "map_push_elem", "", Rule::None},
  {"map.pop", "", "map_pop_elem", "", Rule::None},
  {"map.peek", "", "map_peek_elem", "", Rule::None},
  {"bloom.peek", "", "map_peek_elem", "", Rule::None},
  {"storage.get", "", "sk_storage_get,task_storage_get,inode_storage_get,cgrp_storage_get", "", Rule::StorageGet},
  {"storage.delete", "", "sk_storage_delete,task_storage_delete,inode_storage_delete,cgrp_storage_delete", "", Rule::None},
  {"cgroup_storage.get", "", "get_local_storage", "", Rule::None},
  {"ref.check", "", "", "", Rule::None},
  {"ref.index", "", "", "", Rule::None},
  {"elem.in_range", "", "", "", Rule::None},
  {"elem.mask", "", "", "", Rule::None},
  {"elem.at", "", "", "", Rule::None},
  {"ref.load", "read.map", "", "", Rule::None},
  {"ref.field.load", "read.map", "", "", Rule::None},
  {"elem.load", "read.map", "", "", Rule::None},
  {"ref.store", "", "", "", Rule::RefWrite},
  {"ref.field.store", "", "", "", Rule::RefWrite},
  {"ref.field.atomic_add", "", "", "", Rule::RefWrite},
  {"ref.field.cmpxchg", "read.map", "", "", Rule::RefWrite},
  {"ref.field.atomic_or", "", "", "", Rule::RefWrite},
  {"ref.atomic_add", "", "", "", Rule::RefWrite},
  {"elem.store", "", "", "", Rule::RefWrite},
  {"ref.field.addr", "", "", "", Rule::None},
  {"arena.alloc", "", "", "bpf_arena_alloc_pages", Rule::None},
  {"arena.alloc_br", "", "", "bpf_arena_alloc_pages", Rule::None},
  {"arena.free", "", "", "bpf_arena_free_pages", Rule::None},
  {"arena.free_pages", "", "", "bpf_arena_free_pages", Rule::None},
  {"arena.base", "read.map", "", "", Rule::None},
  {"arena.check", "", "", "", Rule::None},
  {"arena.check_br", "", "", "", Rule::None},
  {"arena.load", "read.map", "", "", Rule::None},
  {"arena.store", "write.map", "", "", Rule::None},
  {"kptr.xchg", "", "kptr_xchg", "", Rule::None},
  {"kptr.load_rcu", "read.map", "", "", Rule::None},
  // Globals.
  {"global.load", "read.map", "", "", Rule::None},
  {"global.store", "write.global", "", "", Rule::None},
  {"global.ref", "", "", "", Rule::None},
  {"global.atomic_add", "write.global", "", "", Rule::None},
  {"global.cmpxchg", "read.map,write.global", "", "", Rule::None},
  {"global.atomic_or", "write.global", "", "", Rule::None},
  {"global.kptr_xchg", "write.global", "kptr_xchg", "", Rule::None},
  {"global.kptr_load_rcu", "read.map", "", "", Rule::None},
  // Event output.
  {"ringbuf.reserve", "", "ringbuf_reserve", "", Rule::None},
  {"ringbuf.if_reserved", "", "", "", Rule::None},
  {"ringbuf.store_field", "", "", "", Rule::None},
  {"ringbuf.store_record", "", "", "", Rule::None},
  {"ringbuf.submit", "", "ringbuf_submit", "", Rule::None},
  {"ringbuf.discard", "", "ringbuf_discard", "", Rule::None},
  {"ringbuf.output", "", "ringbuf_output", "", Rule::None},
  {"ringbuf.reserve_dynptr", "", "ringbuf_reserve_dynptr", "", Rule::None},
  {"ringbuf.submit_dynptr", "", "ringbuf_submit_dynptr", "", Rule::None},
  {"ringbuf.discard_dynptr", "", "ringbuf_discard_dynptr", "", Rule::None},
  {"dynptr.write", "", "dynptr_write", "", Rule::None},
  {"dynptr.read", "", "dynptr_read", "", Rule::None},
  {"perf.output", "", "perf_event_output", "", Rule::None},
  {"seq.write", "", "seq_write", "", Rule::None},
  // The context and tracing arguments.
  {"ctx.field", "read.ctx", "", "", Rule::Field},
  {"ctx.field.store", "write.ctx", "", "", Rule::Field},
  {"ctx.load", "read.ctx", "", "", Rule::None},
  {"ctx.arg", "read.kernel", "", "", Rule::None},
  {"ext.arg", "read.kernel", "", "", Rule::None},
  {"kprobe.arg", "read.kernel", "", "", Rule::None},
  {"uprobe.arg", "read.user", "", "", Rule::None},
  {"ctx.retval", "read.kernel", "", "", Rule::None},
  {"probe.retval", "read.kernel,read.user", "", "", Rule::None}, // kretprobe (kernel) or uretprobe (user)
  {"ctx.func_ip", "", "get_func_ip", "", Rule::None},
  {"ctx.func_arg", "", "get_func_arg", "", Rule::None},
  {"ctx.func_arg_cnt", "", "get_func_arg_cnt", "", Rule::None},
  {"ctx.func_ret", "", "get_func_ret", "", Rule::None},
  {"probe.target_index", "", "get_attach_cookie", "", Rule::None},
  {"probe.target_arg", "read.kernel,read.user", "get_attach_cookie", "", Rule::None},
  {"usdt.arg", "", "get_attach_cookie,map_lookup_elem,probe_read_user", "", Rule::None},
  {"ksyscall.arg", "", "probe_read_kernel", "", Rule::None},
  {"session.is_return", "", "", "bpf_session_is_return", Rule::None},
  {"session.cookie.load", "", "", "bpf_session_cookie", Rule::None},
  {"session.cookie.store", "write.ctx", "", "bpf_session_cookie", Rule::None},
  {"tp.buffer.load", "read.kernel", "", "", Rule::None},
  {"tp.buffer.store", "write.kernel", "", "", Rule::None},
  {"tp.field", "read.ctx", "", "", Rule::Field},
  {"tp.field.copy", "read.ctx", "", "", Rule::Field},
  {"flow_keys.load", "read.ctx", "", "", Rule::None},
  {"flow_keys.store", "write.ctx", "", "", Rule::None},
  {"lirc.sample", "read.ctx", "", "", Rule::None},
  {"cgroup.retval", "", "get_retval", "", Rule::None},
  {"cgroup.set_retval", "", "set_retval", "", Rule::None},
  {"sysctl.set_new_value", "", "sysctl_set_new_value", "", Rule::None},
  {"sysctl.get_name", "", "sysctl_get_name", "", Rule::None},
  {"sysctl.get_current_value", "", "sysctl_get_current_value", "", Rule::None},
  {"sysctl.get_new_value", "", "sysctl_get_new_value", "", Rule::None},
  // Kernel memory and kernel pointers.
  {"kfield.load", "read.kernel", "", "", Rule::Field},
  {"kfield.store", "write.kernel", "", "", Rule::Field},
  {"kfield.copy", "read.kernel", "", "", Rule::Field},
  {"kfield.ptr", "read.kernel", "", "", Rule::Field},
  {"kfield.strncmp", "read.kernel", "strncmp", "", Rule::Field},
  {"kptr.addr", "", "", "", Rule::None},
  {"kptr.check", "", "", "", Rule::None},
  {"kref.check", "", "", "", Rule::None},
  {"kfunc.call", "", "", "", Rule::KfuncCall},
  {"kaddr.nonnull", "", "", "", Rule::None},
  {"kaddr.eq", "", "", "", Rule::None},
  {"kaddr.read", "", "probe_read_kernel", "", Rule::Field},
  {"kaddr.strncmp", "", "probe_read_kernel_str,strncmp", "", Rule::Field},
  {"kaddr.container_of", "", "", "", Rule::None},
  {"kernel.read_scalar", "", "probe_read_kernel", "", Rule::None},
  {"kernel.read_str", "", "probe_read_kernel_str", "", Rule::None},
  {"kernel.read_str_buf", "", "probe_read_kernel_str", "", Rule::Field},
  {"kernel.d_path", "", "d_path", "", Rule::None},
  {"kernel.entry_filename_match", "", "probe_read_kernel,probe_read_kernel_str", "", Rule::Filename},
  {"kernel.file_path_match", "", "", "bpf_path_d_path", Rule::None},
  {"lsm.connect_ipv4_deny", "read.kernel", "", "", Rule::None},
  {"lsm.preserve_prior", "read.kernel,deny", "", "", Rule::None},
  {"task.comm_match", "", "get_current_comm", "", Rule::None},
  {"ksym.exists", "", "", "", Rule::None},
  {"ksym.per_cpu_load", "", "per_cpu_ptr,this_cpu_ptr", "", Rule::None},
  {"ksym.per_cpu_br", "", "per_cpu_ptr", "", Rule::None},
  {"core.type_exists", "", "", "", Rule::None},
  {"core.field_exists", "", "", "", Rule::None},
  {"core.enum_value", "", "", "", Rule::None},
  {"kconfig.load", "read.kernel", "", "", Rule::None},
  {"ctx.stack", "", "get_stack", "", Rule::None},
  {"stack.kernel_id", "", "get_stackid", "", Rule::None},
  {"stack.user_id", "read.user", "get_stackid", "", Rule::None},
  // The current task, time and the CPU.
  {"task.pid_tgid", "", "get_current_pid_tgid", "", Rule::None},
  {"task.uid_gid", "", "get_current_uid_gid", "", Rule::None},
  {"task.comm", "", "get_current_comm", "", Rule::None},
  {"task.ns_pid_tgid", "", "get_ns_current_pid_tgid", "", Rule::None},
  {"task.cgroup_id", "", "get_current_cgroup_id", "", Rule::None},
  {"task.ancestor_cgroup_id", "", "get_current_ancestor_cgroup_id", "", Rule::None},
  {"task.under_cgroup", "", "current_task_under_cgroup", "", Rule::None},
  {"task.current_raw", "", "get_current_task", "", Rule::None},
  {"task.current_btf", "", "get_current_task_btf", "", Rule::None},
  {"task.pt_regs", "", "task_pt_regs", "", Rule::None},
  {"task.send_signal", "", "send_signal", "", Rule::Signal},
  {"task.send_signal_thread", "", "send_signal_thread", "", Rule::Signal},
  {"ktime.ns", "", "ktime_get_ns", "", Rule::None},
  {"ktime.boot_ns", "", "ktime_get_boot_ns", "", Rule::None},
  {"ktime.coarse_ns", "", "ktime_get_coarse_ns", "", Rule::None},
  {"ktime.tai_ns", "", "ktime_get_tai_ns", "", Rule::None},
  {"jiffies64", "", "jiffies64", "", Rule::None},
  {"cpu.id", "", "get_smp_processor_id", "", Rule::None},
  {"numa.node_id", "", "get_numa_node_id", "", Rule::None},
  {"random.u32", "", "get_prandom_u32", "", Rule::None},
  // Strings and user memory.
  {"str.snprintf", "", "snprintf", "", Rule::None},
  {"str_buf.literal", "", "", "", Rule::None},
  {"str_buf.eq", "", "", "", Rule::None},
  {"str_buf.strtol", "", "strtol", "", Rule::None},
  {"str_buf.strtoul", "", "strtoul", "", Rule::None},
  {"user.str_at", "", "probe_read_user", "", Rule::None},
  {"user.read", "", "probe_read_user", "", Rule::None},
  {"user.read_str", "", "probe_read_user_str", "", Rule::None},
  {"user.addr", "", "", "", Rule::None},
  {"user.copy", "", "copy_from_user", "", Rule::None},
  {"user.copy_task", "", "copy_from_user_task", "", Rule::None},
  // sched_ext.
  {"scx.dsq_insert", "", "", "scx_bpf_dsq_insert", Rule::None},
  {"scx.dsq_insert_vtime", "", "", "scx_bpf_dsq_insert_vtime", Rule::None},
  {"scx.dsq_move_to_local", "", "", "scx_bpf_dsq_move_to_local", Rule::None},
  {"scx.create_dsq", "", "", "scx_bpf_create_dsq", Rule::None},
  {"scx.select_cpu_dfl", "", "", "scx_bpf_select_cpu_dfl", Rule::None},
  {"scx.task_set_dsq_vtime", "", "", "scx_bpf_task_set_dsq_vtime", Rule::None},
  {"scx.error", "", "", "scx_bpf_error_bstr", Rule::None},
  {"scx.exit", "", "", "scx_bpf_exit_bstr", Rule::None},
  {"scx.dump", "", "", "scx_bpf_dump_bstr", Rule::None},
  {"scx.const", "", "", "", Rule::None},
  {"scx.exit_info", "write.global", "probe_read_kernel_str", "", Rule::None},
  {"scx.task_cpu", "", "", "scx_bpf_task_cpu", Rule::None},
  {"scx.kick_cpu", "", "", "scx_bpf_kick_cpu", Rule::None},
  {"scx.dsq_nr_queued", "", "", "scx_bpf_dsq_nr_queued", Rule::None},
  {"scx.dsq_peek", "", "", "scx_bpf_dsq_peek", Rule::None},
  {"scx.task_set_slice", "", "", "scx_bpf_task_set_slice", Rule::None},
  {"scx.now", "", "", "scx_bpf_now", Rule::None},
  {"scx.pick_idle_cpu", "", "", "scx_bpf_pick_idle_cpu", Rule::None},
  {"scx.cpu_curr", "", "", "scx_bpf_cpu_curr", Rule::None},
  {"scx.cpuperf_cap", "", "", "scx_bpf_cpuperf_cap", Rule::None},
  {"scx.cpuperf_set", "", "", "scx_bpf_cpuperf_set", Rule::None},
  {"scx.dsq_reenq", "", "", "scx_bpf_dsq_reenq", Rule::None},
  // syscall programs.
  {"sys.bpf", "", "sys_bpf", "", Rule::None},
  {"sys.close", "", "sys_close", "", Rule::None},
};
// clang-format on

const llvm::StringMap<const OpRow *> &opRows() {
  static const llvm::StringMap<const OpRow *> m = [] {
    llvm::StringMap<const OpRow *> r;
    for (const OpRow &row : kOps)
      r[(llvm::Twine("ebpf.") + row.op).str()] = &row;
    return r;
  }();
  return m;
}

bool structuralDialect(Operation *op) {
  StringRef ns = op->getName().getDialectNamespace();
  if (ns == "arith" || ns == "scf")
    return true;
  StringRef n = op->getName().getStringRef();
  return n == "cf.br" || n == "cf.cond_br";
}

//===----------------------------------------------------------------------===//
// Classification of one operation
//===----------------------------------------------------------------------===//

struct Classifier {
  ModuleOp module;
  const ::ebpf::Schema *schema;
  llvm::StringRef pass = "ebpf-print-effects"; // the pass named in diagnostics
  bool failed = false;
  // When set, field() appends (label, <struct>.<field>) for each field read.
  std::vector<std::pair<std::string, std::string>> *fieldsOut = nullptr;

  void addEffects(Operation *op, llvm::ArrayRef<llvm::StringRef> names, EffectSummary &out) {
    for (StringRef e : names)
      out.effects.insert(e.str());
    (void)op;
  }

  void helper(Operation *op, StringRef name, EffectSummary &out) {
    out.helpers.insert(name.str());
    auto it = table().helpers.find(name);
    if (it == table().helpers.end()) {
      op->emitError() << pass << ": helper " << name << " has no row in the effect table";
      failed = true;
      return;
    }
    addEffects(op, it->second.effects, out);
    for (StringRef a : it->second.access)
      out.access.insert(a.str());
  }

  void kfunc(Operation *op, StringRef name, EffectSummary &out) {
    out.kfuncs.insert(name.str());
    auto it = table().kfuncs.find(name);
    if (it == table().kfuncs.end()) {
      op->emitError() << pass << ": kfunc " << name << " has no row in the effect table";
      failed = true;
      return;
    }
    addEffects(op, it->second.effects, out);
    for (StringRef a : it->second.access)
      out.access.insert(a.str());
  }

  void verdictRow(Operation *op, StringRef family, StringRef value, EffectSummary &out) {
    std::string key = (family + ":" + value).str();
    auto it = table().verdicts.find(key);
    if (it == table().verdicts.end()) {
      op->emitError() << pass << ": verdict " << key << " has no row in the effect table";
      failed = true;
      return;
    }
    addEffects(op, it->second, out);
  }

  // The named verdict family of the program enclosing op.
  std::optional<StringRef> familyOf(Operation *op) {
    auto prog = op->getParentOfType<ProgramOp>();
    if (!prog) {
      op->emitError() << pass << ": a verdict outside an ebpf.program cannot be classified";
      failed = true;
      return std::nullopt;
    }
    const bpfmlir::ProgramAttachInfo *row =
        bpfmlir::lookupProgramAttach(prog.getKind(), prog.getAttachValue(), prog.getAttachFlags());
    if (!row) {
      op->emitError() << pass << ": program kind \"" << prog.getKind() << "\" has no attachment row for its verdicts";
      failed = true;
      return std::nullopt;
    }
    llvm::SmallVector<StringRef> subset;
    StringRef family = bpfmlir::verdictFamily(*row, subset);
    if (family.empty()) {
      op->emitError() << pass << ": program kind \"" << prog.getKind() << "\" has no named verdict family";
      failed = true;
      return std::nullopt;
    }
    return family;
  }

  void namedVerdict(Operation *op, StringRef action, EffectSummary &out) {
    if (std::optional<StringRef> family = familyOf(op))
      verdictRow(op, *family, action, out);
  }

  // A field's access label, or unclassified:<struct>.<field>.
  void field(Operation *op, EffectSummary &out) {
    auto f = op->getAttrOfType<StringAttr>("field");
    if (!f) {
      op->emitError() << pass << ": the field rule needs a field attribute";
      failed = true;
      return;
    }
    std::string owner;
    for (Value v : op->getOperands()) {
      Type t = v.getType();
      if (auto x = dyn_cast<KPtrType>(t))
        owner = x.getStructName().str();
      else if (auto x = dyn_cast<KRefType>(t))
        owner = x.getStructName().str();
      else if (auto x = dyn_cast<RcuPtrType>(t))
        owner = x.getStructName().str();
      else if (auto x = dyn_cast<KAddrType>(t))
        owner = x.getStructName().str();
      else if (auto x = dyn_cast<SkType>(t))
        owner = x.getKind().str();
      else if (auto x = dyn_cast<ContextType>(t)) {
        const bpfmlir::ProgramKindInfo *k = bpfmlir::lookupProgramKind(x.getKind());
        owner = (k && llvm::StringRef(k->ctxStruct) != "-") ? std::string(k->ctxStruct) : x.getKind().str();
      } else
        continue;
      break;
    }
    if (owner.empty()) {
      op->emitError() << pass << ": cannot find the struct of field \"" << f.getValue() << "\"";
      failed = true;
      return;
    }
    // A nested field path (f_path.dentry) takes the label of its longest
    // labelled prefix (f_path): a member of a path is still path data.
    std::string key = owner + "." + f.getValue().str();
    for (StringRef k = key; k.size() > owner.size() + 1; k = k.rsplit('.').first) {
      auto it = table().fields.find(k);
      if (it != table().fields.end()) {
        out.access.insert(it->second.str());
        if (fieldsOut)
          fieldsOut->emplace_back(it->second.str(), key);
        return;
      }
      if (!k.contains('.'))
        break;
    }
    out.access.insert("unclassified:" + key);
    if (fieldsOut)
      fieldsOut->emplace_back("unclassified:" + key, key);
  }

  // Classify op alone (not its regions, not its callees). Return false when
  // the operation has no classification.
  void classify(Operation *op, EffectSummary &out) {
    if (structuralDialect(op))
      return;
    auto it = opRows().find(op->getName().getStringRef());
    if (it == opRows().end()) {
      op->emitError() << pass << ": operation " << op->getName()
                      << " has no effect classification (an unclassified operation is refused, not treated as pure)";
      failed = true;
      return;
    }
    const OpRow &row = *it->second;
    addEffects(op, splitList(row.effects), out);
    for (StringRef h : splitList(row.helpers))
      helper(op, h, out);
    for (StringRef k : splitList(row.kfuncs))
      kfunc(op, k, out);
    if (auto prior = dyn_cast<PreservePriorOp>(op); prior && prior.getDiagnosticRing()) {
      helper(op, "get_current_pid_tgid", out);
      helper(op, "ktime_get_ns", out);
      helper(op, "ringbuf_output", out);
    }
    // The IPv4-mapped connect rule copies sin6_addr with one bounded read.
    if (auto deny = dyn_cast<ConnectIPv4DenyOp>(op); deny && deny.coversMapped())
      helper(op, "probe_read_kernel", out);
    // Region expansion makes callback loops explicit only after capture.
    if (isa<LoopOp>(op) && op->hasAttr("callback"))
      helper(op, "loop", out);
    // An else verdict (redirect, redirect_map, sk / msg redirect, tail_call `when`).
    if (auto e = op->getAttrOfType<StringAttr>("else_action"))
      namedVerdict(op, e.getValue(), out);
    switch (row.rule) {
    case Rule::Filename:
      out.access.insert("unclassified:filename.name");
      break;
    case Rule::None:
    case Rule::TailCall: // the slot programs are folded in by the closure
      break;
    case Rule::Verdict:
      namedVerdict(op, cast<VerdictOp>(op).getAction(), out);
      break;
    case Rule::VerdictIf: {
      auto v = cast<VerdictIfOp>(op);
      namedVerdict(op, v.getThenAction(), out);
      namedVerdict(op, v.getElseAction(), out);
      break;
    }
    case Rule::RedirectMap:
      namedVerdict(op, cast<RedirectMapOp>(op).getFallback(), out);
      break;
    case Rule::Return: {
      if (op->getParentOfType<SubprogramOp>() || !op->getParentOfType<ProgramOp>())
        break; // a function's return value goes to its caller
      auto prog = op->getParentOfType<ProgramOp>();
      APInt c;
      bool literal = matchPattern(cast<ReturnOp>(op).getValue(), m_ConstantInt(&c));
      // An attach whose integer return is decided by its lowest bit (the cgroup bind hooks: 0..3, bit 0 is
      // allow) has its own int.<kind>.<attach>:lsb0 / :lsb1 rows; zero / nonzero would call 2 an allow.
      std::string lowBit = ("int." + prog.getKind() + "." + prog.getAttachValue()).str();
      if (!prog.getAttachValue().empty() && table().verdicts.count(lowBit + ":lsb0")) {
        if (literal) {
          verdictRow(op, lowBit, c[0] ? "lsb1" : "lsb0", out);
        } else {
          verdictRow(op, lowBit, "lsb0", out);
          verdictRow(op, lowBit, "lsb1", out);
        }
        break;
      }
      std::string family = ("int." + prog.getKind()).str();
      if (literal) {
        verdictRow(op, family, c.isZero() ? "zero" : "nonzero", out);
      } else {
        // Not a literal: over-approximate with both rows, which includes the enforcing effect.
        verdictRow(op, family, "zero", out);
        verdictRow(op, family, "nonzero", out);
      }
      break;
    }
    case Rule::KfuncCall:
      kfunc(op, cast<KfuncCallOp>(op).getCallee(), out);
      break;
    case Rule::Field:
      field(op, out);
      break;
    case Rule::Signal: {
      APInt c;
      if (!matchPattern(op->getOperand(0), m_ConstantInt(&c)) || c == 9)
        out.effects.insert("kill"); // SIGKILL, or a value not known to differ from it
      break;
    }
    case Rule::StorageGet:
      if (cast<StorageGetOp>(op).getCreateIfMissing())
        out.effects.insert("write.map");
      break;
    case Rule::RefWrite: {
      Operation *def = op->getNumOperands() ? op->getOperand(0).getDefiningOp() : nullptr;
      out.effects.insert(isa_and_nonnull<GlobalRefOp>(def) ? "write.global" : "write.map");
      break;
    }
    }
  }
};

// Top-level callables: programs, functions and callbacks.
bool isCallable(Operation *op) {
  return isa<ProgramOp, SubprogramOp, TimerCallbackOp, UserRingbufCallbackOp, LoopCallbackOp>(op);
}

StringRef symbolOf(Operation *op) {
  auto s = op->getAttrOfType<StringAttr>(SymbolTable::getSymbolAttrName());
  return s ? s.getValue() : StringRef();
}

} // namespace

int mlir::ebpf::effectTableVersion() { return table().version; }
llvm::StringRef mlir::ebpf::effectTableSHA256() { return table().sha256; }

bool mlir::ebpf::hasEffectClassification(llvm::StringRef opName) { return opRows().count(opName) != 0; }

std::set<std::string> mlir::ebpf::effectClasses(const std::set<std::string> &effects) {
  std::set<std::string> out;
  for (const std::string &e : effects) {
    auto it = table().effectTags.find(e);
    if (it != table().effectTags.end())
      for (StringRef t : it->second)
        out.insert(t.str());
  }
  return out;
}

std::optional<std::string> mlir::ebpf::checkEffectOpTable() {
  llvm::StringSet<> seen;
  for (const OpRow &row : kOps) {
    if (!seen.insert(row.op).second)
      return ("op table: duplicate row " + llvm::Twine(row.op)).str();
    for (StringRef e : splitList(row.effects))
      if (!table().effectTags.count(e))
        return ("op table: ebpf." + llvm::Twine(row.op) + " names effect " + e + ", which is not in the effect table").str();
    for (StringRef h : splitList(row.helpers))
      if (!table().helpers.count(h))
        return ("op table: ebpf." + llvm::Twine(row.op) + " names helper " + h + ", which is not in the effect table").str();
    for (StringRef k : splitList(row.kfuncs))
      if (!table().kfuncs.count(k))
        return ("op table: ebpf." + llvm::Twine(row.op) + " names kfunc " + k + ", which is not in the effect table").str();
  }
  if (table().version < 1 || table().sha256.size() != 64)
    return std::string("effect table: no version or sha256");
  return std::nullopt;
}

std::vector<std::string> mlir::ebpf::unclassifiedRegisteredOps(MLIRContext &ctx) {
  std::vector<std::string> out;
  for (RegisteredOperationName n : ctx.getRegisteredOperations())
    if (n.getDialectNamespace() == "ebpf" && !hasEffectClassification(n.getStringRef()))
      out.push_back(n.getStringRef().str());
  std::sort(out.begin(), out.end());
  return out;
}

FailureOr<std::vector<ProgramEffects>> mlir::ebpf::summarizeProgramEffects(ModuleOp module, const ::ebpf::Schema *schema,
                                                                        llvm::StringRef passName) {
  Classifier cl{module, schema};
  cl.pass = passName;
  std::vector<Operation *> callables;
  llvm::StringMap<Operation *> bySymbol;
  for (Operation &op : module.getBody()->getOperations())
    if (isCallable(&op)) {
      callables.push_back(&op);
      bySymbol[symbolOf(&op)] = &op;
    }

  // Local facts, their first operations, and closure edges of each callable.
  std::map<Operation *, EffectSummary> local;
  std::map<Operation *, std::map<std::string, Operation *>> localEffectOrigin, localAccessOrigin;
  std::map<Operation *, std::set<Operation *>> edges;
  std::map<Operation *, bool> slotsFromModule;
  for (Operation *c : callables) {
    EffectSummary &facts = local[c];
    std::set<Operation *> &out = edges[c];
    c->walk<WalkOrder::PreOrder>([&](Operation *op) {
      if (op == c)
        return;
      EffectSummary opFacts;
      cl.classify(op, opFacts);
      for (const std::string &e : opFacts.effects)
        localEffectOrigin[c].emplace(e, op); // keeps the first
      for (const std::string &a : opFacts.access)
        localAccessOrigin[c].emplace(a, op);
      facts.merge(opFacts);
      // Any symbol reference to a top-level callable is a closure edge: calls,
      // timer and user ring buffer callbacks, bpf_loop / map / find_vma callbacks.
      for (NamedAttribute a : op->getAttrs())
        if (auto ref = dyn_cast<FlatSymbolRefAttr>(a.getValue()))
          if (Operation *t = bySymbol.lookup(ref.getValue()))
            out.insert(t);
      if (!isa<TailCallOp, TailCallTryOp>(op))
        return;
      auto prog = op->getParentOfType<ProgramOp>();
      Value map = op->getOperand(1);
      std::string mapSym;
      if (auto arg = dyn_cast<BlockArgument>(map); arg && prog && arg.getOwner() == &prog.getBody().front() && arg.getArgNumber() >= 1)
        if (ArrayAttr syms = prog.getMapSymbolsAttr(); syms && arg.getArgNumber() - 1 < syms.size())
          if (auto s = dyn_cast<FlatSymbolRefAttr>(syms[arg.getArgNumber() - 1]))
            mapSym = s.getValue().str();
      const ::ebpf::Map *decl = nullptr;
      if (schema && !mapSym.empty())
        for (const ::ebpf::Map &m : schema->maps())
          if (m.symbol == mapSym)
            decl = &m;
      if (decl) {
        for (const ::ebpf::Map::Slot &s : decl->slots) {
          Operation *t = bySymbol.lookup(s.program);
          if (!t || !isa<ProgramOp>(t)) {
            op->emitError() << cl.pass << ": tail-call slot " << s.index << " of " << mapSym << " names program "
                            << s.program << ", which is not in the module";
            cl.failed = true;
            continue;
          }
          out.insert(t);
        }
        return;
      }
      // No declared slots: every program of the same kind may be in the prog_array.
      slotsFromModule[c] = true;
      for (Operation *t : callables)
        if (auto p = dyn_cast<ProgramOp>(t); p && prog && p.getKind() == prog.getKind())
          out.insert(t);
    });
  }
  if (cl.failed)
    return failure();

  // Closure: the union over every callable reachable by edges (a fixed point, so
  // that a cycle, which the call-graph verifier refuses anyway, still ends).
  std::vector<ProgramEffects> result;
  for (Operation *c : callables) {
    auto prog = dyn_cast<ProgramOp>(c);
    if (!prog)
      continue;
    ProgramEffects pe;
    pe.program = c;
    pe.name = symbolOf(c).str();
    pe.kind = prog.getKind().str();
    pe.attach = prog.getAttachValue().str();
    std::set<Operation *> seen{c};
    std::vector<Operation *> work{c};
    while (!work.empty()) {
      Operation *x = work.back();
      work.pop_back();
      pe.summary.merge(local[x]);
      pe.slotsFromModule = pe.slotsFromModule || slotsFromModule[x];
      for (Operation *y : edges[x])
        if (seen.insert(y).second)
          work.push_back(y);
    }
    for (Operation *x : seen)
      for (Operation *target : edges[x])
        if (isa<ProgramOp>(target))
          pe.tailSlotPrograms.insert(symbolOf(target).str());
    // Origins: the program's own body first, then the rest of the closure in
    // module order, so that the operation named is deterministic.
    std::vector<Operation *> order{c};
    for (Operation *x : callables)
      if (x != c && seen.count(x))
        order.push_back(x);
    for (Operation *x : order) {
      for (const auto &[e, op] : localEffectOrigin[x])
        pe.effectOrigin.emplace(e, op);
      for (const auto &[a, op] : localAccessOrigin[x])
        pe.accessOrigin.emplace(a, op);
    }
    pe.classes = effectClasses(pe.summary.effects);
    result.push_back(std::move(pe));
  }
  return result;
}

std::set<std::string> mlir::ebpf::effectTags(llvm::StringRef effect) { return effectClasses({effect.str()}); }

//===----------------------------------------------------------------------===//
// Decision-dependency slices
//===----------------------------------------------------------------------===//

namespace {

// The dependency strings of one operation alone: its access labels (a field
// read with its <struct>.<field>, a helper or kfunc read bare), or, without an
// access label, each of its effects with the operation name. An operation with
// no effect and no label (arith, a null check, a constant) gives none.
LogicalResult operationDeps(Operation *op, llvm::StringRef passName, std::map<std::string, Operation *> &out) {
  if (structuralDialect(op))
    return success();
  Classifier cl{op->getParentOfType<ModuleOp>(), nullptr};
  cl.pass = passName;
  std::vector<std::pair<std::string, std::string>> fields;
  cl.fieldsOut = &fields;
  EffectSummary s;
  cl.classify(op, s);
  if (cl.failed)
    return failure();
  if (!s.access.empty()) {
    for (const std::string &label : s.access) {
      std::string dep = label;
      for (const auto &[l, key] : fields)
        if (l == label && !StringRef(label).starts_with("unclassified:")) {
          dep = label + ":" + key;
          break;
        }
      out.emplace(dep, op);
    }
    return success();
  }
  StringRef name = op->getName().getStringRef();
  name.consume_front("ebpf.");
  for (const std::string &e : s.effects)
    out.emplace(e + ":" + name.str(), op);
  return success();
}

bool isCallableOwner(Operation *op) { return isa<ProgramOp, SubprogramOp, TimerCallbackOp, UserRingbufCallbackOp, LoopCallbackOp>(op); }

// The slice of one result of a called function: the dependencies inside the
// callee (and its callees) and the formal parameters the result depends on.
struct CalleeSlice {
  std::map<std::string, Operation *> deps;
  std::set<unsigned> formals;
  bool bad = false;
};
using CalleeKey = std::pair<Operation *, unsigned>;

// The backward slice from a set of values to the classified operations they
// depend on. A region operation's result follows only the matching operand of
// its regions' terminators (plus the operation's own operands, which choose
// the region); a call's result follows the callee's matching returned value
// and only the actual arguments of the formal parameters that value reaches.
struct Slicer {
  llvm::StringRef passName;
  std::map<CalleeKey, CalleeSlice> *memo = nullptr;
  std::set<CalleeKey> *inProgress = nullptr;
  // Set while slicing a callee: its entry-block arguments are recorded as the
  // formal parameters reached.
  Operation *callee = nullptr;
  std::set<unsigned> formals;
  std::map<std::string, Operation *> deps;
  llvm::DenseSet<Value> seen;
  llvm::SmallVector<Value> work;
  bool bad = false;

  void push(Value v) {
    if (seen.insert(v).second)
      work.push_back(v);
  }
  void pushOperands(Operation *op) {
    for (Value v : op->getOperands())
      push(v);
  }
  // Operand i of a terminator that hands back one value per result, or every
  // operand when the terminator has another shape (a loop.yield with `stop`).
  void pushIndex(Operation *term, unsigned i, unsigned n) {
    if (term->getNumOperands() == n)
      push(term->getOperand(i));
    else
      pushOperands(term);
  }
  // Value number i of n handed back by op's regions: the block terminators of
  // its regions and, for a loop, the break / continue operations of its body.
  void pushYieldIndex(Operation *op, unsigned i, unsigned n) {
    for (Region &r : op->getRegions())
      for (Block &b : r)
        if (!b.empty() && b.back().hasTrait<OpTrait::IsTerminator>())
          pushIndex(&b.back(), i, n);
    if (auto loop = dyn_cast<LoopOp>(op))
      loop.getBody().walk([&](Operation *x) {
        if (!isa<BreakOp, ContinueOp>(x) || x->getParentOfType<LoopOp>() != loop)
          return;
        pushIndex(x, i, n);
        // The exit is taken only where its enclosing region operations (an
        // ebpf.if, a null check) select it: their operands up to the loop.
        for (Operation *a = x->getParentOp(); a && a != loop.getOperation(); a = a->getParentOp())
          pushOperands(a);
      });
  }
  // Every value handed back by op's regions (a region argument of an
  // operation other than a loop).
  void pushYields(Operation *op) {
    for (Region &r : op->getRegions())
      for (Block &b : r)
        if (!b.empty() && b.back().hasTrait<OpTrait::IsTerminator>())
          pushOperands(&b.back());
  }

  const CalleeSlice &calleeSlice(SubprogramOp fn, unsigned result) {
    CalleeKey key{fn.getOperation(), result};
    auto it = memo->find(key);
    if (it != memo->end())
      return it->second;
    CalleeSlice cs;
    if (!inProgress->insert(key).second) {
      // A cycle (refused by the call-graph check): depend on every formal.
      for (unsigned j = 0; j < fn.getBody().front().getNumArguments(); ++j)
        cs.formals.insert(j);
      return (*memo)[key] = cs;
    }
    Slicer sub;
    sub.passName = passName;
    sub.memo = memo;
    sub.inProgress = inProgress;
    sub.callee = fn.getOperation();
    fn.walk([&](ReturnOp r) {
      if (r->getParentOfType<SubprogramOp>() == fn && result < r->getNumOperands())
        sub.push(r->getOperand(result));
    });
    sub.run();
    inProgress->erase(key);
    cs.deps = std::move(sub.deps);
    cs.formals = std::move(sub.formals);
    cs.bad = sub.bad;
    return (*memo)[key] = cs;
  }

  void result(OpResult res) {
    Operation *op = res.getOwner();
    unsigned i = res.getResultNumber(), n = op->getNumResults();
    if (failed(operationDeps(op, passName, deps)))
      bad = true;
    if (auto call = dyn_cast<CallOp>(op)) {
      auto fn = SymbolTable::lookupNearestSymbolFrom<SubprogramOp>(op, call.getCalleeAttr());
      if (!fn) {
        pushOperands(op); // an unknown callee: every argument
        return;
      }
      const CalleeSlice &cs = calleeSlice(fn, i);
      bad = bad || cs.bad;
      for (const auto &[k, o] : cs.deps)
        deps.emplace(k, o);
      for (unsigned j : cs.formals)
        if (j < call.getArgs().size())
          push(call.getArgs()[j]);
      return;
    }
    if (auto loop = dyn_cast<LoopOp>(op)) {
      if (Value b = loop.getBound())
        push(b);
      if (i < loop.getInits().size())
        push(loop.getInits()[i]);
      pushYieldIndex(op, i, n);
      return;
    }
    // The operation's operands (a condition, a checked value, a window offset)
    // choose the region; only result i's operand of each terminator follows.
    pushOperands(op);
    pushYieldIndex(op, i, n);
  }

  void argument(BlockArgument arg) {
    Operation *parent = arg.getOwner()->getParentOp();
    if (callee && parent == callee && arg.getOwner()->isEntryBlock()) {
      formals.insert(arg.getArgNumber());
      return;
    }
    // A program's context and map handles, and another callable's parameters,
    // are not reads.
    if (!parent || isCallableOwner(parent))
      return;
    if (auto loop = dyn_cast<LoopOp>(parent); loop && arg.getOwner()->isEntryBlock()) {
      // Argument 0 is the induction variable (the bound decides it); argument
      // k is iteration value k - 1 (its initial value and what each iteration
      // hands back).
      if (Value b = loop.getBound())
        push(b);
      unsigned k = arg.getArgNumber();
      if (k >= 1) {
        if (k - 1 < loop.getInits().size())
          push(loop.getInits()[k - 1]);
        pushYieldIndex(parent, k - 1, loop->getNumResults());
      }
      return;
    }
    pushOperands(parent);
    pushYields(parent);
  }

  void run() {
    while (!work.empty()) {
      Value v = work.pop_back_val();
      if (auto res = dyn_cast<OpResult>(v))
        result(res);
      else
        argument(cast<BlockArgument>(v));
    }
  }
};

} // namespace

FailureOr<std::vector<Decision>> mlir::ebpf::programDecisions(Operation *program, llvm::StringRef pass) {
  std::vector<Decision> out;
  bool bad = false;
  std::map<CalleeKey, CalleeSlice> memo; // per callee result, shared by the decisions
  std::set<CalleeKey> inProgress;
  program->walk<WalkOrder::PreOrder>([&](Operation *op) {
    if (op == program || structuralDialect(op))
      return;
    Classifier cl{op->getParentOfType<ModuleOp>(), nullptr};
    cl.pass = pass;
    EffectSummary s;
    cl.classify(op, s);
    if (cl.failed) {
      bad = true;
      return;
    }
    Decision d;
    d.op = op;
    for (const std::string &e : s.effects)
      if (effectTags(e).count("enforce"))
        d.effects.insert(e);
    if (d.effects.empty())
      return;
    Slicer sl;
    sl.passName = pass;
    sl.memo = &memo;
    sl.inProgress = &inProgress;
    sl.pushOperands(op);
    // Control: the region operations around the decision choose whether it
    // runs, through their operands.
    for (Operation *a = op->getParentOp(); a && a != program; a = a->getParentOp()) {
      sl.pushOperands(a);
      if (isa<TailCallOp, TailCallTryOp, RedirectOp>(a))
        d.afterRuntimeOutcome = true;
    }
    sl.run();
    if (sl.bad) {
      bad = true;
      return;
    }
    d.deps = std::move(sl.deps);
    if (auto owner = dyn_cast<ProgramOp>(program);
        owner && isa<PreservePriorOp>(owner.getBody().front().front()))
      d.deps.try_emplace("read.kernel:ctx.arg", &owner.getBody().front().front());
    // An outcome established on every run: only for the forms whose selected
    // action is a literal, directly in the program body.
    if (d.noDeps() && op->getParentOp() == program) {
      APInt c;
      if (isa<VerdictOp>(op)) {
        d.always = d.effects;
      } else if (auto r = dyn_cast<ReturnOp>(op); r && matchPattern(r.getValue(), m_ConstantInt(&c))) {
        d.always = d.effects; // the literal's own row
      } else if (auto v = dyn_cast<VerdictIfOp>(op); v && matchPattern(v.getCond(), m_ConstantInt(&c))) {
        EffectSummary chosen;
        cl.namedVerdict(op, c.isZero() ? v.getElseAction() : v.getThenAction(), chosen);
        for (const std::string &e : chosen.effects)
          if (effectTags(e).count("enforce"))
            d.always.insert(e);
      }
    }
    out.push_back(std::move(d));
  });
  if (bad)
    return failure();
  return out;
}

LogicalResult mlir::ebpf::loadEffectSchema(ModuleOp module, llvm::StringRef path, llvm::StringRef passName,
                                           std::optional<::ebpf::Schema> &out) {
  if (path.empty())
    return success();
  auto buf = llvm::MemoryBuffer::getFile(path);
  if (!buf)
    return module.emitError() << passName << ": cannot read schema " << path << ": " << buf.getError().message();
  auto parsed = ::ebpf::Schema::parseJSON((*buf)->getBuffer());
  if (!parsed)
    return module.emitError() << passName << ": schema " << path << " is invalid: " << llvm::toString(parsed.takeError());
  out = std::move(*parsed);
  return success();
}
