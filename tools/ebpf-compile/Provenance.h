// Compiler-side checks and byte encodings for the opt-in provenance bundle.
#ifndef BPF_MLIR_TOOLS_EBPF_COMPILE_PROVENANCE_H
#define BPF_MLIR_TOOLS_EBPF_COMPILE_PROVENANCE_H

#include "mlir/IR/AsmState.h"
#include "mlir/IR/BuiltinOps.h"
#include "mlir/IR/Visitors.h"
#include "mlir/Pass/Pass.h"
#include "mlir/Pass/PassInstrumentation.h"
#include "llvm/ADT/StringExtras.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/JSON.h"
#include "llvm/Support/Path.h"
#include "llvm/Support/SHA256.h"
#include "llvm/Support/ToolOutputFile.h"

#include <array>
#include <memory>

namespace bpfmlir::provenance {

inline std::string digest(llvm::StringRef bytes) {
  return llvm::toHex(llvm::SHA256::hash(llvm::arrayRefFromStringRef(bytes)), true);
}

inline std::string printedDigest(llvm::StringRef bytes) {
  llvm::SHA256 sha;
  sha.update(bytes.rtrim("\n"));
  sha.update("\n");
  return llvm::toHex(sha.final(), true);
}

constexpr std::array<llvm::StringLiteral, 6> stages{
    "policy", "ebpf", "structured", "bpfabi", "llvm", "elf"};

struct Capture {
  std::array<std::string, stages.size()> hashes;
  llvm::SmallVector<std::string> pipeline;
  bool invalid = false;

  void save(unsigned stage, std::string hash) {
    if (!hashes[stage].empty())
      invalid = true;
    hashes[stage] = std::move(hash);
  }

  void saveMLIR(unsigned stage, mlir::Operation *op) {
    mlir::OwningOpRef<mlir::ModuleOp> clone(
        mlir::cast<mlir::ModuleOp>(op->clone()));
    auto unknown = mlir::UnknownLoc::get(op->getContext());
    clone->walk([&](mlir::Operation *nested) {
      nested->setLoc(unknown);
      for (auto &region : nested->getRegions())
        for (auto &block : region)
          for (auto argument : block.getArguments())
            argument.setLoc(unknown);
    });
    mlir::OpPrintingFlags flags;
    flags.printGenericOpForm().enableDebugInfo(false);
    mlir::AsmState state(*clone, flags);
    std::string text;
    llvm::raw_string_ostream stream(text);
    clone->print(stream, state);
    save(stage, printedDigest(text));
  }

  bool complete() const {
    return !invalid && llvm::all_of(hashes, [](const auto &hash) {
      return !hash.empty();
    });
  }
};

class PassCapture final : public mlir::PassInstrumentation {
public:
  PassCapture(Capture &capture, bool enforcing)
      : capture(capture), enforcing(enforcing) {}

  void runAfterPass(mlir::Pass *pass, mlir::Operation *op) override {
    llvm::StringRef name = pass->getArgument();
    if (name.empty()) {
      // This pipeline has exactly one unregistered pass.
      if (enforcing && !sawPolicyCheck) {
        name = "policy-check-file-open-decisions";
        sawPolicyCheck = true;
      } else {
        capture.invalid = true;
        return;
      }
    }
    capture.pipeline.push_back(name.str());
    if ((!enforcing && name == "ebpf-capture-decisions") ||
        name == "policy-check-file-open-decisions")
      capture.saveMLIR(1, op);
    else if (name == "ebpf-verify-structured")
      capture.saveMLIR(2, op);
    else if (name == "bpfabi-requirements")
      capture.saveMLIR(3, op);
  }

private:
  Capture &capture;
  bool enforcing;
  bool sawPolicyCheck = false;
};

inline std::error_code writeClosed(llvm::ToolOutputFile &file,
                                  llvm::StringRef bytes) {
  file.os() << bytes;
  file.os().close();
  auto error = file.os().error();
  if (error)
    file.os().clear_error();
  return error;
}

// No-replace links publish closed bytes, with provenance installed last.
// On failure, clean up earlier links only if they still identify our files.
inline std::error_code publish(
    llvm::ArrayRef<std::pair<llvm::StringRef, llvm::StringRef>> outputs) {
  namespace fs = llvm::sys::fs;
  llvm::SmallVector<std::unique_ptr<llvm::ToolOutputFile>, 3> temporary;
  llvm::SmallVector<fs::UniqueID, 3> identities;
  for (const auto &[path, bytes] : outputs) {
    llvm::SmallString<256> name;
    int fd;
    if (auto error = fs::createUniqueFile(path + ".%%%%%%", fd, name, fs::OF_None,
                                          fs::owner_read | fs::owner_write))
      return error;
    auto file = std::make_unique<llvm::ToolOutputFile>(name, fd);
    if (auto error = writeClosed(*file, bytes))
      return error;
    fs::UniqueID identity;
    if (auto error = fs::getUniqueID(name, identity))
      return error;
    temporary.push_back(std::move(file));
    identities.push_back(identity);
  }
  for (size_t i = 0; i < outputs.size(); ++i) {
    if (auto error = fs::create_hard_link(temporary[i]->getFilename(),
                                           outputs[i].first)) {
      for (size_t j = 0; j < i; ++j) {
        fs::UniqueID current;
        if (!fs::getUniqueID(outputs[j].first, current) && current == identities[j])
          (void)fs::remove(outputs[j].first);
      }
      return error;
    }
  }
  return {};
}

} // namespace bpfmlir::provenance

#endif
