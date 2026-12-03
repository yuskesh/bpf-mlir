// Shared local-storage map/owner classification for schema checks, storage
// get/delete verifiers and ABI helper selection. Schema requires a 32-bit key,
// max_entries zero and no_prealloc. Owners follow kernel helper BTF prototypes:
// task_struct, inode, cgroup and sock. sk_storage's sock_common family is
// conservatively restricted to sock by this compiler: a cgroup_sock context, a
// network context's sk field, or another sock_common-derived struct such as
// tcp_sock is not accepted as an owner. Kernels 6.12 and 6.6 are unverified.

#ifndef BPF_MLIR_SUPPORT_LOCALSTORAGE_H
#define BPF_MLIR_SUPPORT_LOCALSTORAGE_H

#include "llvm/ADT/StringRef.h"

#include <optional>

namespace bpfmlir {

// Return the kernel owner struct for local storage, otherwise nullopt.
inline std::optional<llvm::StringRef> localStorageOwner(llvm::StringRef mapKind) {
  if (mapKind == "sk_storage")
    return llvm::StringRef("sock");
  if (mapKind == "task_storage")
    return llvm::StringRef("task_struct");
  if (mapKind == "inode_storage")
    return llvm::StringRef("inode");
  if (mapKind == "cgrp_storage")
    return llvm::StringRef("cgroup");
  return std::nullopt;
}

// The two attach-time cgroup storage kinds (BPF_MAP_TYPE_CGROUP_STORAGE and its
// per-CPU form). Unlike the local storages above they have no owner pointer:
// the value belongs to the cgroup and attach type the program was attached
// with, and the only program operation is ebpf.cgroup_storage.get.
inline bool isCgroupStorageMapKind(llvm::StringRef mapKind) {
  return mapKind == "cgroup_storage" || mapKind == "percpu_cgroup_storage";
}

} // namespace bpfmlir

#endif // BPF_MLIR_SUPPORT_LOCALSTORAGE_H
