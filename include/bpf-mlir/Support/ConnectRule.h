// The TCP connect rule of ebpf.lsm.connect_ipv4_deny: its IPv4 prefix, its
// optional native IPv6 prefix, its address coverage and the canonical text of its ordered decision steps. The
// op verifier, the lowering and the decision capture derive the steps from
// the prefix and the coverage; the raw
// decision check rebuilds the same text from the lowered branches and their
// constants alone, so the two agree only when the lowering does.
#ifndef BPF_MLIR_SUPPORT_CONNECTRULE_H
#define BPF_MLIR_SUPPORT_CONNECTRULE_H

#include "llvm/ADT/STLExtras.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringRef.h"
#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <tuple>

namespace bpfmlir::connect {

// Constants of the rule: SOCK_STREAM, IPPROTO_TCP, AF_INET, and the two
// signed addrlen bounds (a family needs 2 bytes, a sockaddr_in 16).
inline constexpr int64_t kSockStream = 1;
inline constexpr int64_t kIpprotoTcp = 6;
inline constexpr int64_t kAfInet = 2;
inline constexpr int64_t kFamilyBytes = 2;
inline constexpr int64_t kSockaddrInBytes = 16;
// sin_addr in sockaddr_in is at byte 4, which is sa_data + 2.
inline constexpr int64_t kAddrInSaData = 2;
// The IPv4-mapped IPv6 path: AF_INET6, the shortest sockaddr_in6 a TCP
// connect accepts (SIN6_LEN_RFC2133), and sin6_addr, read as one bounded
// 16-byte copy from byte 8. Bytes 0..9 of the copy are zero and bytes 10
// and 11 are 0xff for a mapped address; bytes 12..15 are the IPv4 address.
inline constexpr int64_t kAfInet6 = 10;
inline constexpr int64_t kSockaddrIn6Bytes = 24;
inline constexpr int64_t kSin6AddrOffset = 8;
inline constexpr int64_t kSin6AddrBytes = 16;
inline constexpr int64_t kMappedZeroBytes = 10;
inline constexpr int64_t kMappedIPv4At = 12;

// The address representations a rule decides: native AF_INET only (the
// default, also when a record does not name it), AF_INET and IPv4-mapped
// AF_INET6 through one decision, or both of those and native IPv6 against
// its own prefix. A mapped address is always classified before any native
// IPv6 test.
enum class Coverage { IPv4, IPv4Mapped, IPv4MappedIPv6 };
inline constexpr llvm::StringLiteral kCoverageIPv4Mapped = "ipv4+mapped";
inline constexpr llvm::StringLiteral kCoverageIPv4MappedIPv6 = "ipv4+mapped+ipv6";

struct IPv4Prefix {
  std::array<uint8_t, 4> network{};
  unsigned length = 0;
  // The mask of byte i: its bits that the prefix constrains.
  uint8_t mask(unsigned i) const {
    if (length >= 8 * (i + 1))
      return 0xff;
    if (length <= 8 * i)
      return 0;
    return static_cast<uint8_t>(0xff << (8 - (length - 8 * i)));
  }
};

// "a.b.c.d/n": four decimal bytes without leading zeros, 0 <= n <= 32, and no
// bit set outside the prefix.
inline std::optional<IPv4Prefix> parseIPv4Prefix(llvm::StringRef text) {
  auto [address, length] = text.split('/');
  if (length.empty() || length.size() > 2 ||
      (length.size() > 1 && length.front() == '0'))
    return std::nullopt;
  unsigned n = 0;
  if (length.getAsInteger(10, n) || n > 32)
    return std::nullopt;
  IPv4Prefix prefix;
  prefix.length = n;
  auto digits = [](llvm::StringRef s) {
    return llvm::all_of(s, [](char c) { return c >= '0' && c <= '9'; });
  };
  if (!digits(length))
    return std::nullopt;
  for (unsigned i = 0; i < 4; ++i) {
    // The first three octets end at a '.', with something after it; the
    // fourth is the whole remainder, so a trailing '.' is not an octet end.
    llvm::StringRef part = address, rest;
    if (i < 3) {
      std::tie(part, rest) = address.split('.');
      if (rest.empty())
        return std::nullopt;
    }
    unsigned byte = 0;
    if (part.empty() || part.size() > 3 || !digits(part) ||
        (part.size() > 1 && part.front() == '0') ||
        part.getAsInteger(10, byte) || byte > 255)
      return std::nullopt;
    prefix.network[i] = static_cast<uint8_t>(byte);
    address = rest;
  }
  for (unsigned i = 0; i < 4; ++i)
    if (prefix.network[i] & ~prefix.mask(i))
      return std::nullopt;
  return prefix;
}

struct IPv6Prefix {
  std::array<uint8_t, 16> network{};
  unsigned length = 0;
  uint8_t mask(unsigned i) const {
    if (length >= 8 * (i + 1))
      return 0xff;
    if (length <= 8 * i)
      return 0;
    return static_cast<uint8_t>(0xff << (8 - (length - 8 * i)));
  }
};

// The canonical text of 16 address bytes (RFC 5952): lowercase hexadecimal
// groups without leading zeros, the first longest run of two or more zero
// groups written "::", and no dotted IPv4 tail.
inline std::string formatIPv6(const std::array<uint8_t, 16> &bytes) {
  std::array<unsigned, 8> group{};
  for (unsigned i = 0; i < 8; ++i)
    group[i] = (unsigned(bytes[2 * i]) << 8) | bytes[2 * i + 1];
  int bestAt = -1, bestLen = 0;
  for (int i = 0; i < 8;) {
    int j = i;
    while (j < 8 && group[j] == 0)
      ++j;
    if (j - i > bestLen && j - i >= 2) {
      bestAt = i;
      bestLen = j - i;
    }
    i = j == i ? i + 1 : j;
  }
  static const char hex[] = "0123456789abcdef";
  std::string out;
  for (int i = 0; i < 8; ++i) {
    if (i == bestAt) {
      out += "::";
      i += bestLen - 1;
      continue;
    }
    if (!out.empty() && out.back() != ':')
      out += ":";
    std::string g;
    unsigned v = group[i];
    do {
      g.insert(g.begin(), hex[v & 0xf]);
      v >>= 4;
    } while (v);
    out += g;
  }
  return out;
}

// "<address>/n" in the canonical text of formatIPv6, 0 <= n <= 128 without
// leading zeros, and no bit set outside the prefix. Any other spelling of
// the same prefix is refused, so a reviewed text names one prefix only.
inline std::optional<IPv6Prefix> parseIPv6Prefix(llvm::StringRef text) {
  auto [address, length] = text.split('/');
  if (length.empty() || length.size() > 3 ||
      (length.size() > 1 && length.front() == '0') ||
      !llvm::all_of(length, [](char c) { return c >= '0' && c <= '9'; }))
    return std::nullopt;
  unsigned n = 0;
  if (length.getAsInteger(10, n) || n > 128)
    return std::nullopt;
  if (address.empty() || address.size() > 39 ||
      !llvm::all_of(address, [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || c == ':';
      }))
    return std::nullopt;
  // Parse groups on each side of one optional "::".
  auto groups = [](llvm::StringRef side, llvm::SmallVectorImpl<unsigned> &out) {
    if (side.empty())
      return true;
    llvm::SmallVector<llvm::StringRef, 8> parts;
    side.split(parts, ':');
    for (llvm::StringRef part : parts) {
      unsigned v = 0;
      if (part.empty() || part.size() > 4 || part.getAsInteger(16, v))
        return false;
      out.push_back(v);
    }
    return true;
  };
  llvm::SmallVector<unsigned, 8> head, tail;
  size_t gap = address.find("::");
  if (gap == llvm::StringRef::npos) {
    if (!groups(address, head) || head.size() != 8)
      return std::nullopt;
  } else {
    if (address.find("::", gap + 1) != llvm::StringRef::npos ||
        !groups(address.substr(0, gap), head) ||
        !groups(address.substr(gap + 2), tail) || head.size() + tail.size() > 6)
      return std::nullopt;
  }
  IPv6Prefix prefix;
  prefix.length = n;
  for (unsigned i = 0; i < head.size(); ++i) {
    prefix.network[2 * i] = static_cast<uint8_t>(head[i] >> 8);
    prefix.network[2 * i + 1] = static_cast<uint8_t>(head[i]);
  }
  for (unsigned i = 0; i < tail.size(); ++i) {
    unsigned at = 8 - tail.size() + i;
    prefix.network[2 * at] = static_cast<uint8_t>(tail[i] >> 8);
    prefix.network[2 * at + 1] = static_cast<uint8_t>(tail[i]);
  }
  if (formatIPv6(prefix.network) != address)
    return std::nullopt;
  for (unsigned i = 0; i < 16; ++i)
    if (prefix.network[i] & ~prefix.mask(i))
      return std::nullopt;
  return prefix;
}

// One step: "<subject> <predicate> <constant> <exit-when>=<exit-value>".
// The exit edge goes to the join; the other edge continues the chain. The
// last step is "end=<value>".
inline std::string step(llvm::StringRef subject, llvm::StringRef predicate,
                        int64_t constant, bool exitWhen, bool exitValue) {
  return (subject + " " + predicate + " " + std::to_string(constant) + " " +
          (exitWhen ? "T" : "F") + "=" + (exitValue ? "1" : "0"))
      .str();
}
inline std::string address(unsigned i) {
  return "arg1->sockaddr.sa_data+" + std::to_string(kAddrInSaData + i);
}

// The canonical steps for a prefix, in lowering order. With IPv4-mapped
// coverage, the family step forks: "path=T" lists the AF_INET steps and
// "path=F" the AF_INET6 steps, each ending in "bytes=" with the sources of
// the four bytes it passes to one join; "join" then holds the single prefix
// test on the join's arguments b0..b3. The IPv4-only text is unchanged.
inline std::string stackByte(unsigned i) {
  return "stack+" + std::to_string(i);
}
// The bounded copy: probe_read_kernel, whose helper ID the caller takes from
// the UAPI table, into a private 16-byte buffer whose two 8-byte slots are
// each zeroed once before it.
inline std::string mappedRead(int64_t helperId) {
  return "read probe_read_kernel id=" + std::to_string(helperId) +
         " dst=stack[0," + std::to_string(kSin6AddrBytes) + ") zero=0,8 size=" +
         std::to_string(kSin6AddrBytes) + " src=arg1+" + std::to_string(kSin6AddrOffset);
}
// The native IPv6 block: the target of every not-mapped edge of the mapped
// discriminator. Such an edge is written "<exit-when>=v6".
inline constexpr llvm::StringLiteral kNativeIPv6Exit = "v6";
inline std::string stepToNative(llvm::StringRef subject, llvm::StringRef predicate,
                                int64_t constant, bool exitWhen) {
  return (subject + " " + predicate + " " + std::to_string(constant) + " " +
          (exitWhen ? "T" : "F") + "=" + kNativeIPv6Exit)
      .str();
}

// With native IPv6 coverage the text gains, after the AF_INET6 path's
// "bytes=", the segment "v6" and the native prefix test on the copied bytes
// ending in "end=0"; the discriminator's exits read "F=v6" instead of
// "F=0". The other texts are unchanged.
inline std::string steps(const IPv4Prefix &prefix,
                         Coverage coverage = Coverage::IPv4,
                         int64_t readHelperId = 0,
                         const IPv6Prefix *prefix6 = nullptr) {
  std::string out;
  auto add = [&](std::string s) {
    if (!out.empty())
      out += ";";
    out += s;
  };
  add(step("arg0", "eq", 0, true, false));
  add(step("arg0->socket.type", "eq", kSockStream, false, false));
  add(step("arg0->socket.sk", "eq", 0, true, false));
  add(step("arg0->socket.sk->sock.sk_protocol", "eq", kIpprotoTcp, false,
           false));
  add(step("arg1", "eq", 0, true, true));
  add(step("arg2.i32", "slt", kFamilyBytes, true, true));
  bool mapped = coverage != Coverage::IPv4;
  bool native6 = coverage == Coverage::IPv4MappedIPv6 && prefix6;
  auto discriminator = [&](std::string subject, int64_t constant) {
    add(native6 ? stepToNative(subject, "eq", constant, false)
                : step(subject, "eq", constant, false, false));
  };
  if (!mapped) {
    add(step("arg1->sockaddr.sa_family", "eq", kAfInet, false, false));
    add(step("arg2.i32", "slt", kSockaddrInBytes, true, true));
  } else {
    add("arg1->sockaddr.sa_family eq " + std::to_string(kAfInet) + " fork");
    add("path=T");
    add(step("arg2.i32", "slt", kSockaddrInBytes, true, true));
    add("bytes=" + address(0) + "," + address(1) + "," + address(2) + "," +
        address(3));
    add("path=F");
    add(step("arg1->sockaddr.sa_family", "eq", kAfInet6, false, false));
    add(step("arg2.i32", "slt", kSockaddrIn6Bytes, true, true));
    add(mappedRead(readHelperId));
    add(step("read.status", "eq", 0, false, true));
    for (unsigned i = 0; i < kMappedZeroBytes; ++i)
      discriminator(stackByte(i), 0);
    discriminator(stackByte(kMappedZeroBytes), 0xff);
    discriminator(stackByte(kMappedZeroBytes + 1), 0xff);
    add("bytes=" + stackByte(kMappedIPv4At) + "," + stackByte(kMappedIPv4At + 1) +
        "," + stackByte(kMappedIPv4At + 2) + "," + stackByte(kMappedIPv4At + 3));
    if (native6) {
      add(kNativeIPv6Exit.str());
      for (unsigned i = 0; i < 16; ++i) {
        uint8_t mask = prefix6->mask(i);
        if (!mask)
          continue;
        std::string subject = stackByte(i);
        if (mask != 0xff)
          subject += "&" + std::to_string(mask);
        add(step(subject, "eq", prefix6->network[i], false, true));
      }
      add("end=0");
    }
    add("join");
  }
  for (unsigned i = 0; i < 4; ++i) {
    uint8_t mask = prefix.mask(i);
    if (!mask)
      continue;
    std::string subject = mapped ? "b" + std::to_string(i) : address(i);
    if (mask != 0xff)
      subject += "&" + std::to_string(mask);
    add(step(subject, "eq", prefix.network[i], false, true));
  }
  add("end=0");
  return out;
}

} // namespace bpfmlir::connect

#endif
