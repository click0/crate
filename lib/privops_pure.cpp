// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "privops_pure.h"
#include "name_limits.h"

#include <string>

#include "per_user_rctl_pure.h"
#include "retune_pure.h"
#include "mounts_pure.h"   // 1.1.63: mount_tmpfs field validators
#include "devices_pure.h"  // 1.1.86: apply_devfs_rules glob allow-list
#include "ipfw_jail_pure.h"  // 1.1.121: set_jail_fw
#include "auto_fw_pure.h"    // 1.1.122: set_jail_pf
#include "netaddr_pure.h"
#include "run_pure.h"       // 1.1.121: epairUnit
#include "epair_run_pure.h" // 1.1.150: kPidMax

#include <cctype>
#include <cerrno>   // 1.1.101: execFailureText
#include <cstdlib>
#include <sstream>
#include <utility>   // 1.1.140: std::move

namespace PrivOpsPure {

namespace {

// --- Helpers shared by validators ---

bool isAlnum(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
      || (c >= '0' && c <= '9');
}

bool isHexDigit(char c) {
  return (c >= '0' && c <= '9')
      || (c >= 'a' && c <= 'f')
      || (c >= 'A' && c <= 'F');
}

// Closed list of characters we treat as shell metas at the IPC
// boundary. Conservative on purpose — even though privops are
// supposed to flow through execv (no shell), defence in depth
// catches a future regression where someone wires a verb to
// system(3).
bool hasShellMetachar(const std::string &s) {
  for (char c : s) {
    if (c == ';' || c == '`' || c == '$' || c == '|' || c == '&'
        || c == '<' || c == '>' || c == '\\' || c == '\n' || c == '\r'
        || c == '*' || c == '?' || c == '"' || c == '\'')
      return true;
  }
  return false;
}

bool hasDotDotSegment(const std::string &p) {
  size_t i = 0;
  while (i < p.size()) {
    auto slash = p.find('/', i);
    auto end = (slash == std::string::npos) ? p.size() : slash;
    if (p.substr(i, end - i) == "..") return true;
    if (slash == std::string::npos) break;
    i = slash + 1;
  }
  return false;
}

bool parseUnsignedDec(const std::string &s, unsigned long &out) {
  if (s.empty()) return false;
  unsigned long acc = 0;
  for (char c : s) {
    if (c < '0' || c > '9') return false;
    unsigned long n = (unsigned long)(c - '0');
    if (acc > (~0UL - n) / 10) return false; // overflow
    acc = acc * 10 + n;
  }
  out = acc;
  return true;
}

} // anon

// --- Verb name <-> token ---

const char *verbName(Verb v) {
  switch (v) {
    case Verb::CreateJail:      return "create_jail";
    case Verb::DestroyJail:     return "destroy_jail";
    case Verb::MountNullfs:     return "mount_nullfs";
    case Verb::UnmountNullfs:   return "unmount_nullfs";
    case Verb::SetRctl:         return "set_rctl";
    case Verb::ClearRctl:       return "clear_rctl";
    case Verb::AttachZfs:       return "attach_zfs";
    case Verb::DetachZfs:       return "detach_zfs";
    case Verb::ConfigureIface:  return "configure_iface";
    case Verb::TeardownIface:   return "teardown_iface";
    case Verb::AddPfRule:       return "add_pf_rule";
    case Verb::RemovePfRule:    return "remove_pf_rule";
    case Verb::AddIpfwRule:     return "add_ipfw_rule";
    case Verb::RemoveIpfwRule:  return "remove_ipfw_rule";
    case Verb::SetIfaceUp:           return "set_iface_up";
    case Verb::DisableIfaceOffload:  return "disable_iface_offload";
    case Verb::BridgeAddMember:      return "bridge_add_member";
    case Verb::BridgeDelMember:      return "bridge_del_member";
    case Verb::SetIfaceInetAddr:     return "set_iface_inet_addr";
    case Verb::CreateEpair:          return "create_epair";
    case Verb::EnsureUserRoot:       return "ensure_user_root";
    case Verb::SetLoginclassRctl:    return "set_loginclass_rctl";
    case Verb::ClearLoginclassRctl:  return "clear_loginclass_rctl";
    case Verb::ReclaimIfaceFromVnet: return "reclaim_iface_from_vnet";
    case Verb::FlushPfAnchor:        return "flush_pf_anchor";
    case Verb::QueryJailRctl:        return "query_jail_rctl";
    case Verb::ConfigureIpfwNat:     return "configure_ipfw_nat";
    case Verb::SetJailCpuset:        return "set_jail_cpuset";
    case Verb::ApplyDevfsRuleset:    return "apply_devfs_ruleset";
    case Verb::AddDevfsUnhideRule:   return "add_devfs_unhide_rule";
    case Verb::SignalJail:           return "signal_jail";
    case Verb::ExecInJail:           return "exec_in_jail";
    case Verb::SetIfaceMac:          return "set_iface_mac";
    case Verb::DeleteIpfwNat:        return "delete_ipfw_nat";
    case Verb::CreateBridge:         return "create_bridge";
    case Verb::AcquireFwLease:       return "acquire_fw_lease";
    case Verb::ReleaseFwLease:       return "release_fw_lease";
    case Verb::SetJailFw:            return "set_jail_fw";   // 1.1.121
    case Verb::SetJailPf:            return "set_jail_pf";   // 1.1.122
    case Verb::ApplyDevfsRules:      return "apply_devfs_rules";
    case Verb::MountTmpfs:           return "mount_tmpfs";
    case Verb::MountDevfs:           return "mount_devfs";
    case Verb::Unknown:         return "unknown";
  }
  return "unknown";
}

Verb parseVerb(const std::string &name) {
  if (name == "create_jail")       return Verb::CreateJail;
  if (name == "destroy_jail")      return Verb::DestroyJail;
  if (name == "mount_nullfs")      return Verb::MountNullfs;
  if (name == "unmount_nullfs")    return Verb::UnmountNullfs;
  if (name == "set_rctl")          return Verb::SetRctl;
  if (name == "clear_rctl")        return Verb::ClearRctl;
  if (name == "attach_zfs")        return Verb::AttachZfs;
  if (name == "detach_zfs")        return Verb::DetachZfs;
  if (name == "configure_iface")   return Verb::ConfigureIface;
  if (name == "teardown_iface")    return Verb::TeardownIface;
  if (name == "add_pf_rule")       return Verb::AddPfRule;
  if (name == "remove_pf_rule")    return Verb::RemovePfRule;
  if (name == "add_ipfw_rule")     return Verb::AddIpfwRule;
  if (name == "remove_ipfw_rule")  return Verb::RemoveIpfwRule;
  if (name == "set_iface_up")           return Verb::SetIfaceUp;
  if (name == "disable_iface_offload")  return Verb::DisableIfaceOffload;
  if (name == "bridge_add_member")      return Verb::BridgeAddMember;
  if (name == "bridge_del_member")      return Verb::BridgeDelMember;
  if (name == "set_iface_inet_addr")    return Verb::SetIfaceInetAddr;
  if (name == "create_epair")           return Verb::CreateEpair;
  if (name == "ensure_user_root")       return Verb::EnsureUserRoot;
  if (name == "set_loginclass_rctl")    return Verb::SetLoginclassRctl;
  if (name == "clear_loginclass_rctl")  return Verb::ClearLoginclassRctl;
  if (name == "reclaim_iface_from_vnet") return Verb::ReclaimIfaceFromVnet;
  if (name == "flush_pf_anchor")         return Verb::FlushPfAnchor;
  if (name == "query_jail_rctl")         return Verb::QueryJailRctl;
  if (name == "configure_ipfw_nat")      return Verb::ConfigureIpfwNat;
  if (name == "set_jail_cpuset")         return Verb::SetJailCpuset;
  if (name == "apply_devfs_ruleset")     return Verb::ApplyDevfsRuleset;
  if (name == "add_devfs_unhide_rule")   return Verb::AddDevfsUnhideRule;
  if (name == "signal_jail")             return Verb::SignalJail;
  if (name == "exec_in_jail")            return Verb::ExecInJail;
  if (name == "set_iface_mac")           return Verb::SetIfaceMac;
  if (name == "delete_ipfw_nat")         return Verb::DeleteIpfwNat;
  if (name == "create_bridge")           return Verb::CreateBridge;
  if (name == "acquire_fw_lease")        return Verb::AcquireFwLease;
  if (name == "release_fw_lease")        return Verb::ReleaseFwLease;
  if (name == "set_jail_fw")             return Verb::SetJailFw;        // 1.1.121
  if (name == "set_jail_pf")             return Verb::SetJailPf;        // 1.1.122
  if (name == "apply_devfs_rules")       return Verb::ApplyDevfsRules;
  if (name == "mount_tmpfs")             return Verb::MountTmpfs;
  if (name == "mount_devfs")             return Verb::MountDevfs;
  return Verb::Unknown;
}

// --- Field-level validators ---

std::string validateJailName(const std::string &name) {
  if (name.empty()) return "jail name is empty";
  // 1.1.3: limit raised from 64 to 200. lib/run.cpp builds the
  // jail's xname as `<spec-name>_pid<getpid()>`, so a 64-byte
  // ceiling rejected any spec name longer than ~55 chars once
  // the suffix is added. FreeBSD's MAXHOSTNAMELEN is 256; we
  // pick 200 to leave 56 bytes of headroom for the pid suffix
  // and any future composition while staying clear of the
  // kernel limit.
  if (name.size() > NameLimits::kKernelJailName)
    return "jail name longer than " + std::to_string(NameLimits::kKernelJailName) + " chars";
  if (name == "." || name == "..") return "jail name is reserved";
  // 1.1.72: the name is an argument of `jail -r` / `ifconfig -vnet`;
  // a leading '-' would be read as an option.
  if (name[0] == '-') return "jail name must not start with '-'";
  for (char c : name) {
    bool ok = isAlnum(c) || c == '.' || c == '_' || c == '-';
    if (!ok) {
      std::ostringstream os;
      os << "invalid character '" << c << "' in jail name";
      return os.str();
    }
  }
  return "";
}

std::string validateHostname(const std::string &h) {
  if (h.empty()) return ""; // empty = inherit
  if (h.size() > 253) return "hostname longer than 253 chars";
  // labels separated by dots, each label 1..63, alnum or hyphen,
  // not starting or ending with hyphen.
  size_t labelStart = 0;
  for (size_t i = 0; i <= h.size(); i++) {
    bool atDot = (i == h.size()) || h[i] == '.';
    if (!atDot) {
      char c = h[i];
      bool ok = isAlnum(c) || c == '-';
      if (!ok) {
        std::ostringstream os;
        os << "invalid character '" << c << "' in hostname";
        return os.str();
      }
      continue;
    }
    size_t labelLen = i - labelStart;
    if (labelLen == 0) return "empty label in hostname";
    if (labelLen > 63) return "hostname label longer than 63 chars";
    if (h[labelStart] == '-' || h[i - 1] == '-')
      return "hostname label starts or ends with hyphen";
    labelStart = i + 1;
  }
  return "";
}

std::string validateAbsolutePath(const std::string &p) {
  if (p.empty()) return "path is empty";
  if (p.size() > 1024) return "path longer than 1024 chars";
  if (p.front() != '/') return "path must be absolute";
  // 1.1.86: no control characters. A TAB or newline in a create_jail
  // path was not a shell metacharacter, so it passed — and the owner
  // registry is TSV: a tab split the line into extra columns, and the
  // next crated start threw parsing it and refused to come up.
  for (unsigned char c : p)
    if (c < 0x20 || c == 0x7f)
      return "path contains a control character";
  if (hasDotDotSegment(p))
    return "path must not contain '..' segments";
  if (hasShellMetachar(p))
    return "path contains shell metacharacters";
  return "";
}

std::string validateZfsDataset(const std::string &ds) {
  if (ds.empty()) return "dataset is empty";
  if (ds.size() > 255) return "dataset longer than 255 chars";
  if (ds.front() == '/') return "dataset must not start with '/'";
  if (ds.back() == '/') return "dataset must not end with '/'";
  if (ds.find("//") != std::string::npos)
    return "dataset must not contain '//'";
  for (char c : ds) {
    bool ok = isAlnum(c) || c == '.' || c == '_' || c == '-' || c == '/' || c == ':';
    if (!ok) {
      std::ostringstream os;
      os << "invalid character '" << c << "' in dataset";
      return os.str();
    }
  }
  return "";
}

std::string validateIfaceName(const std::string &name) {
  if (name.empty()) return "interface name is empty";
  if (name.size() > 15) return "interface name longer than 15 chars";
  // 1.1.142: the name is the first argument of ifconfig(8) (and of
  // `ifconfig -j`); a leading '-' is read as an option ("-a", "-j").
  if (name[0] == '-') return "interface name must not start with '-'";
  for (char c : name) {
    bool ok = isAlnum(c) || c == '.' || c == '_' || c == '-';
    if (!ok) {
      std::ostringstream os;
      os << "invalid character '" << c << "' in interface name";
      return os.str();
    }
  }
  return "";
}

std::string validateMacAddress(const std::string &mac) {
  if (mac.empty()) return ""; // empty = kernel-assigned
  // Accept aa:bb:cc:dd:ee:ff or aa-bb-cc-dd-ee-ff.
  if (mac.size() != 17) return "MAC must be 17 chars (aa:bb:cc:dd:ee:ff)";
  char sep = mac[2];
  if (sep != ':' && sep != '-') return "MAC separator must be ':' or '-'";
  for (size_t i = 0; i < 17; i++) {
    if (i % 3 == 2) {
      if (mac[i] != sep) return "inconsistent MAC separator";
    } else {
      if (!isHexDigit(mac[i])) return "MAC must be hex digits";
    }
  }
  // Reject multicast bit (low bit of first octet) as a foot-gun.
  // Operators rarely want a multicast MAC on a unicast iface.
  unsigned firstOctet = 0;
  for (int i = 0; i < 2; i++) {
    char c = mac[i];
    unsigned d = (c >= '0' && c <= '9') ? (unsigned)(c - '0')
                : (c >= 'a' && c <= 'f') ? (unsigned)(10 + c - 'a')
                : (unsigned)(10 + c - 'A');
    firstOctet = firstOctet * 16 + d;
  }
  if (firstOctet & 0x01) return "MAC multicast bit set in first octet";
  return "";
}

namespace {

// Tiny IPv4 octet check. Returns -1 on parse error, 0..255 otherwise.
int parseIpv4Octet(const std::string &s) {
  if (s.empty() || s.size() > 3) return -1;
  // Reject leading zeros for >1-digit numbers (octal-look-alikes).
  if (s.size() > 1 && s[0] == '0') return -1;
  unsigned long v = 0;
  if (!parseUnsignedDec(s, v)) return -1;
  if (v > 255) return -1;
  return (int)v;
}

} // anon

std::string validateIpv4Cidr(const std::string &cidr) {
  if (cidr.empty()) return "";
  auto slash = cidr.find('/');
  if (slash == std::string::npos) return "IPv4 CIDR missing '/' prefix length";
  std::string addr = cidr.substr(0, slash);
  std::string plen = cidr.substr(slash + 1);
  unsigned long pv = 0;
  if (!parseUnsignedDec(plen, pv) || pv > 32)
    return "IPv4 prefix length out of range (0..32)";
  // Split addr by '.', expect exactly 4 octets.
  std::vector<std::string> parts;
  std::string cur;
  for (char c : addr) {
    if (c == '.') { parts.push_back(cur); cur.clear(); }
    else cur.push_back(c);
  }
  parts.push_back(cur);
  if (parts.size() != 4) return "IPv4 address must have 4 octets";
  for (const auto &p : parts) {
    if (parseIpv4Octet(p) < 0) return "IPv4 octet out of range or malformed";
  }
  return "";
}

std::string validateIpv6Cidr(const std::string &cidr) {
  if (cidr.empty()) return "";
  auto slash = cidr.find('/');
  if (slash == std::string::npos) return "IPv6 CIDR missing '/' prefix length";
  std::string addr = cidr.substr(0, slash);
  std::string plen = cidr.substr(slash + 1);
  unsigned long pv = 0;
  if (!parseUnsignedDec(plen, pv) || pv > 128)
    return "IPv6 prefix length out of range (0..128)";
  if (addr.empty()) return "IPv6 address is empty";
  if (addr.size() > 45) return "IPv6 address longer than 45 chars";
  // Allow exactly one '::' compression sequence; otherwise require
  // colon-separated hex groups.
  size_t doubleColon = addr.find("::");
  if (doubleColon != std::string::npos
      && addr.find("::", doubleColon + 1) != std::string::npos)
    return "IPv6 address has more than one '::'";
  // Charset check + group-length check.
  std::string cur;
  int groups = 0;
  bool sawDoubleColon = false;
  for (size_t i = 0; i < addr.size(); i++) {
    char c = addr[i];
    if (c == ':') {
      if (i + 1 < addr.size() && addr[i + 1] == ':') {
        if (sawDoubleColon) return "IPv6 address has more than one '::'";
        sawDoubleColon = true;
        if (!cur.empty()) {
          if (cur.size() > 4) return "IPv6 group longer than 4 hex digits";
          groups++;
          cur.clear();
        }
        i++; // skip second ':'
        continue;
      }
      if (cur.empty()) return "empty IPv6 group";
      if (cur.size() > 4) return "IPv6 group longer than 4 hex digits";
      groups++;
      cur.clear();
    } else {
      if (!isHexDigit(c)) {
        std::ostringstream os;
        os << "invalid character '" << c << "' in IPv6 address";
        return os.str();
      }
      cur.push_back(c);
    }
  }
  if (!cur.empty()) {
    if (cur.size() > 4) return "IPv6 group longer than 4 hex digits";
    groups++;
  }
  if (sawDoubleColon) {
    if (groups > 7) return "IPv6 has too many groups around '::'";
  } else {
    if (groups != 8) return "IPv6 must have 8 groups when '::' is absent";
  }
  return "";
}

std::string validateRuleText(const std::string &text) {
  if (text.empty()) return "rule text is empty";
  if (text.size() > 1024) return "rule text longer than 1024 chars";
  // No newlines — rules are exactly one line. Backtick + dollar
  // are rejected even though pf/ipfw don't expand them, because
  // the caller may unfortunate-pipe these into an exec wrapper.
  for (char c : text) {
    if (c == '\n' || c == '\r') return "rule text must be a single line";
    if (c == '`' || c == '$' || c == ';' || c == '\\')
      return "rule text contains shell metacharacters";
  }
  return "";
}

std::string validateAnchorName(const std::string &name) {
  if (name.empty()) return "anchor name is empty";
  // 1.1.4: limit raised from 64 to 256. lib/run.cpp composes the
  // per-jail anchor as `crate/<jailXname>` where jailXname can be
  // up to 200 chars (1.1.3 bumped that ceiling for `<spec>_pid<num>`
  // composition). Total worst case is 6 + 200 = 206 chars; 256
  // leaves headroom for any future nested-anchor patterns. pf has
  // no hard limit on anchor path length (it's an in-kernel hash
  // table key).
  if (name.size() > 256) return "anchor name longer than 256 chars";
  // 1.1.2: '/' allowed for pf's nested anchor convention. crate's
  // per-jail anchors use the canonical "crate/<jail>" form (see
  // lib/run.cpp's auto-fw + composeContainerPolicy paths). pfctl
  // treats '/' as a path separator into the anchor hierarchy; it
  // does NOT touch the host filesystem, so there is no traversal
  // risk. Shell metacharacters (space, ;, &, |, $, `, etc.) remain
  // rejected.
  for (char c : name) {
    bool ok = isAlnum(c) || c == '.' || c == '_' || c == '-' || c == '/';
    if (!ok) {
      std::ostringstream os;
      os << "invalid character '" << c << "' in anchor name";
      return os.str();
    }
  }
  return "";
}

std::string validateIpfwAction(const std::string &action) {
  if (action == "allow") return "";
  if (action == "deny") return "";
  if (action == "skipto") return "";
  if (action == "nat") return "";
  if (action == "fwd") return "";
  if (action == "count") return "";
  if (action == "check-state") return "";
  if (action == "reset") return "";
  return "unknown ipfw action";
}

// 1.1.126
std::string devfsRulesetRefusal(unsigned ruleset, const std::vector<unsigned> &allowed) {
  for (unsigned a : allowed)
    if (a == ruleset) return "";
  std::string list;
  for (unsigned a : allowed) list += (list.empty() ? "" : ", ") + std::to_string(a);
  return "devfs ruleset " + std::to_string(ruleset) + " is not one a per-user caller may use "
         "(crated.conf rootless.devfs_rulesets: " + (list.empty() ? "none" : list) + ")";
}

std::string devfsIncludesRefusal(const std::vector<std::string> &rules,
                                 const std::vector<unsigned> &allowed) {
  for (const auto &rule : rules) {
    std::istringstream is(rule);
    std::string w0, w1, extra;
    is >> w0 >> w1 >> extra;
    if (w0 != "include") continue;
    unsigned long n = 0;
    if (w1.empty() || w1.size() > 5 || w1.find_first_not_of("0123456789") != std::string::npos)
      return "include: ruleset number must be decimal";
    n = std::strtoul(w1.c_str(), nullptr, 10);
    if (auto e = devfsRulesetRefusal((unsigned)n, allowed); !e.empty()) return "include: " + e;
  }
  return "";
}

// 1.1.126
bool allDigitsName(const std::string &s) {
  if (s.empty()) return false;
  for (char c : s) if (c < '0' || c > '9') return false;
  return true;
}

// --- Per-verb validators ---

namespace {

// 1.1.35: the jail(8) parameter whitelist for create_jail. Every token
// of `parameters` must be `key=value` with `key` in this table and
// `value` of the matching shape. jail(8) accepts far more — exec.*
// hooks that run ON THE HOST as root, mount.fstab, allow.mount.*,
// devfs_ruleset, ip4.addr, repeated name=/path= — and the old
// single-line/no-metachar check let all of it through, so any
// privops-group member had host root. The whitelist is exactly what
// lib/run_jail.cpp composes; anything else is a config-file job.
enum class ParamKind { Bool, EnforceStatfs, Securelevel, Unsigned, Uint32, Uuid };

struct ParamSpec { const char *key; ParamKind kind; };

const ParamSpec kJailParamWhitelist[] = {
  {"allow.raw_sockets",  ParamKind::Bool},
  {"allow.socket_af",    ParamKind::Bool},
  {"allow.sysvipc",      ParamKind::Bool},
  {"allow.mount",        ParamKind::Bool},
  {"allow.mount.zfs",    ParamKind::Bool},
  {"allow.quotas",       ParamKind::Bool},
  {"allow.set_hostname", ParamKind::Bool},
  {"allow.chflags",      ParamKind::Bool},
  {"allow.mlock",        ParamKind::Bool},
  {"enforce_statfs",     ParamKind::EnforceStatfs},
  {"securelevel",        ParamKind::Securelevel},
  {"children.max",       ParamKind::Unsigned},
  {"host.hostuuid",      ParamKind::Uuid},     // 1.1.67: privacy/hostid
  {"host.hostid",        ParamKind::Uint32},
};

bool allDigits(const std::string &s) {
  if (s.empty()) return false;
  for (char c : s) if (c < '0' || c > '9') return false;
  return true;
}

std::string validateJailParamValue(ParamKind kind, const std::string &v) {
  switch (kind) {
    case ParamKind::Bool:
      if (v == "0" || v == "1" || v == "true" || v == "false") return "";
      return "expected 0/1/true/false";
    case ParamKind::EnforceStatfs:
      if (v == "0" || v == "1" || v == "2") return "";
      return "expected 0, 1 or 2";
    case ParamKind::Securelevel:
      if (v == "-1" || v == "0" || v == "1" || v == "2" || v == "3") return "";
      return "expected -1..3";
    case ParamKind::Unsigned:
      if (allDigits(v) && v.size() <= 9) return "";
      return "expected an unsigned integer";
    case ParamKind::Uint32:
      if (allDigits(v) && v.size() <= 10 && std::stoull(v) <= 4294967295ull) return "";
      return "expected a 32-bit unsigned integer";
    case ParamKind::Uuid: {
      if (v.size() != 36) return "expected a UUID";
      for (size_t i = 0; i < v.size(); i++) {
        bool dash = i == 8 || i == 13 || i == 18 || i == 23;
        bool hex = (v[i] >= '0' && v[i] <= '9') || (v[i] >= 'a' && v[i] <= 'f') || (v[i] >= 'A' && v[i] <= 'F');
        if (dash ? v[i] != '-' : !hex) return "expected a UUID";
      }
      return "";
    }
  }
  return "unknown parameter kind";
}

} // anon

std::string validateJailParameters(const std::string &parameters, bool perUser) {
  if (parameters.empty()) return "";
  if (parameters.size() > 4096) return "jail parameters longer than 4096 chars";
  if (auto e = validateRuleText(parameters); !e.empty()) return "jail parameters: " + e;
  // Tokenise exactly as the daemon does (whitespace split) so what is
  // checked is what reaches `jail -c` argv.
  std::istringstream iss(parameters);
  std::string tok;
  while (iss >> tok) {
    auto eq = tok.find('=');
    if (eq == std::string::npos || eq == 0 || eq + 1 >= tok.size())
      return "jail parameters: token '" + tok + "' is not key=value";
    const std::string key = tok.substr(0, eq);
    const std::string val = tok.substr(eq + 1);
    const ParamSpec *spec = nullptr;
    for (const auto &s : kJailParamWhitelist)
      if (key == s.key) { spec = &s; break; }
    if (!spec)
      return "jail parameters: '" + key + "' is not an allowed jail parameter "
             "(allowed: allow.raw_sockets allow.socket_af allow.sysvipc allow.mount "
             "allow.mount.zfs allow.quotas allow.set_hostname allow.chflags allow.mlock "
             "enforce_statfs securelevel children.max host.hostuuid host.hostid)";
    if (auto e = validateJailParamValue(spec->kind, val); !e.empty())
      return "jail parameters: '" + key + "=" + val + "': " + e;
    // 1.1.86: enforce_statfs=0 shows a per-user caller the whole host
    // mount table (every other tenant's jail paths). crate itself never
    // sends 0 (it sends 2, or 1 for a ZFS jail), so refuse it under a
    // per-user split. (allow.mount / allow.mount.zfs are NOT refused:
    // crate sends allow.mount=<true-for-a-ZFS-jail> on every create_jail,
    // so blocking them breaks the common path and rootless ZFS jails;
    // the setuid angle they carry is closed by nosuid on every privops
    // mount, and an in-jail ZFS mount is tracked as a residual in TODO.)
    if (perUser && key == "enforce_statfs" && val == "0")
      return "jail parameters: 'enforce_statfs=0' is not allowed for a per-user caller "
             "(it exposes every mount of the host)";
    // 1.1.126 (the privops audit): what a per-user caller's jail root
    // would hold over the host and the other tenants.
    //  - allow.sysvipc is sysvshm/sysvsem/sysvmsg=inherit: every SysV IPC
    //    object of the host (X11 MIT-SHM, databases), read/write/remove;
    //  - allow.quotas sets quotas on file systems the host and other
    //    jails share;
    //  - allow.mlock wires host memory up to vm.max_user_wired;
    //  - children.max lets jail root create persistent jails crated never
    //    sees (kernel memory, the jid space) — a few are kept for nesting.
    const bool truthy = val == "1" || val == "true";
    if (perUser && truthy && (key == "allow.sysvipc" || key == "allow.quotas" || key == "allow.mlock"))
      return "jail parameters: '" + key + "' is not allowed for a per-user caller (" +
             (key == "allow.sysvipc" ? "it shares every SysV IPC object of the host"
              : key == "allow.quotas" ? "it sets quotas on file systems the host shares"
              : "it wires host memory") + ")";
    if (perUser && key == "children.max" && std::stoul(val) > kPerUserMaxChildren)
      return "jail parameters: 'children.max=" + val + "' is more than a per-user caller may have (" +
             std::to_string(kPerUserMaxChildren) + ")";
  }
  return "";
}

unsigned long childrenMaxOf(const std::string &parameters) {
  std::istringstream iss(parameters);
  std::string tok;
  unsigned long most = 0;
  const std::string key = "children.max=";
  while (iss >> tok) {
    if (tok.compare(0, key.size(), key) != 0) continue;
    const std::string val = tok.substr(key.size());
    // a value that is no number of up to 9 digits counts as many
    // (validateJailParameters refuses it before this is asked)
    bool num = !val.empty() && val.size() <= 9;
    for (char c : val) num = num && c >= '0' && c <= '9';
    unsigned long n = num ? std::stoul(val) : ~0ul;
    if (n > most) most = n;
  }
  return most;
}

std::string validateCreateJail(const CreateJailReq &r, bool perUser) {
  if (auto e = validateJailName(r.name); !e.empty()) return e;
  // 1.1.126 (the privops audit): a per-user caller's jail name is a name.
  // All digits, the kernel takes it as the jid to use — a tenant could
  // pick the jids root's jails get next and own them through the
  // registry's grace list; with a dot it names a child of another jail
  // (another tenant's, root's).
  if (perUser && allDigitsName(r.name))
    return "jail name '" + r.name + "' is all digits (a jid); a per-user caller names its jails";
  if (perUser && r.name.find('.') != std::string::npos)
    return "jail name '" + r.name + "' has a dot (a child of another jail)";
  if (auto e = validateAbsolutePath(r.path); !e.empty()) return e;
  if (auto e = validateHostname(r.hostname); !e.empty()) return e;
  // `parameters` is the optional jail(8) parameter list. 1.1.35: it is
  // whitelisted key=value by key=value (validateJailParameters), not
  // just checked for newlines/metachars — see the whitelist comment.
  // 1.1.86: perUser narrows the whitelist further (allow.mount*,
  // enforce_statfs=0).
  if (auto e = validateJailParameters(r.parameters, perUser); !e.empty()) return e;
  return "";
}

std::string validateDestroyJail(const DestroyJailReq &r) {
  if (auto e = validateJailName(r.name); !e.empty()) return e;
  return "";
}

std::string validateMountNullfs(const MountNullfsReq &r) {
  if (auto e = validateAbsolutePath(r.source); !e.empty()) return "source: " + e;
  if (auto e = validateAbsolutePath(r.target); !e.empty()) return "target: " + e;
  return "";
}

std::string validateUnmountNullfs(const UnmountNullfsReq &r) {
  if (auto e = validateAbsolutePath(r.target); !e.empty()) return "target: " + e;
  return "";
}

// 1.1.63
std::string validateMountTmpfs(const MountTmpfsReq &r) {
  if (auto e = validateAbsolutePath(r.target); !e.empty()) return "target: " + e;
  if (auto e = MountsPure::validateTmpfsSize(r.size); !e.empty()) return "size: " + e;
  if (!r.uid.empty())
    if (auto e = MountsPure::validateDecimal(r.uid, "uid"); !e.empty()) return e;
  if (!r.gid.empty())
    if (auto e = MountsPure::validateDecimal(r.gid, "gid"); !e.empty()) return e;
  if (r.uid.empty() != r.gid.empty()) return "uid and gid must be given together";
  if (!r.mode.empty())
    if (auto e = MountsPure::validateOctalMode(r.mode); !e.empty()) return e;
  return "";
}

// 1.1.76: only a jail's /dev — the one place crate mounts a devfs.
std::string validateMountDevfs(const MountDevfsReq &r) {
  if (auto e = validateAbsolutePath(r.target); !e.empty()) return "target: " + e;
  static const std::string kDev = "/dev";
  if (r.target.size() <= kDev.size() ||
      r.target.compare(r.target.size() - kDev.size(), kDev.size(), kDev) != 0)
    return "target: a devfs mounts only at a jail's /dev (<path>/dev)";
  return "";
}

std::string validateSetRctl(const SetRctlReq &r) {
  if (r.jid < 1) return "jid must be >= 1";
  if (auto e = RetunePure::validateRctlKey(r.key); !e.empty()) return e;
  if (auto e = RetunePure::validateRctlValue(r.key, r.rawValue); !e.empty()) return e;
  return "";
}

std::string validateClearRctl(const ClearRctlReq &r) {
  if (r.jid < 1) return "jid must be >= 1";
  if (auto e = RetunePure::validateRctlKey(r.key); !e.empty()) return e;
  return "";
}

std::string validateAttachZfs(const AttachZfsReq &r) {
  if (r.jid < 1) return "jid must be >= 1";
  if (auto e = validateZfsDataset(r.dataset); !e.empty()) return e;
  return "";
}

std::string validateDetachZfs(const DetachZfsReq &r) {
  if (r.jid < 1) return "jid must be >= 1";
  if (auto e = validateZfsDataset(r.dataset); !e.empty()) return e;
  return "";
}

std::string validateConfigureIface(const ConfigureIfaceReq &r, bool perUser) {
  if (r.jid < 1) return "jid must be >= 1";
  if (auto e = validateIfaceName(r.ifname); !e.empty()) return "ifname: " + e;
  // 1.1.135: the jail side only (authz lets a per-user caller name its
  // own epair halves and nothing else)
  unsigned unit = 0;
  if (perUser && RunPure::epairUnit(r.ifname, unit) && r.ifname.back() != 'b')
    return "ifname: a per-user caller moves the b half of its epair into a jail, not " + r.ifname
           + " (the a half stays on the host)";
  if (!r.bridge.empty()) {
    if (auto e = validateIfaceName(r.bridge); !e.empty()) return "bridge: " + e;
  }
  if (auto e = validateIpv4Cidr(r.ipv4Cidr); !e.empty()) return "ipv4: " + e;
  if (auto e = validateIpv6Cidr(r.ipv6Cidr); !e.empty()) return "ipv6: " + e;
  if (auto e = validateMacAddress(r.macAddr); !e.empty()) return "mac: " + e;
  // 1.1.43: "move-only" (ipv4, ipv6 and mac all empty) is a valid
  // request — it is exactly what run_net.cpp's moveToVnetPrivopsOrLocal
  // sends for every epair / passthrough move under rootless, and the
  // handler has supported it since 0.9.20 (the iface is moved and left
  // down for the caller to configure). The old "at least one of ipv4 or
  // ipv6" rule rejected it with 400, so every rootless network setup
  // failed at the move.
  return "";
}

// 1.1.72: a pf ruleset — the whole text of one anchor, one rule per
// line, as PfctlOps / AutoFwPure / composeContainerPolicy produce it.
// validateRuleText refused any '\n', so every ruleset crate sent through
// privops was a 400: NAT with `firewall:` did not start and bridge
// jails ran without SNAT, rdr or policy. Each line is held to the
// single-rule rules; the anchor still has to be loaded in ONE call
// (`pfctl -a X -f -` replaces the anchor).
std::string validatePfRuleset(const std::string &text) {
  if (text.empty()) return "rule text is empty";
  if (text.size() > kPfRulesetMaxBytes)
    return "ruleset longer than " + std::to_string(kPfRulesetMaxBytes) + " bytes";
  size_t start = 0, lineNo = 0, rules = 0;
  while (start <= text.size()) {
    size_t nl = text.find('\n', start);
    const std::string line = text.substr(start, nl == std::string::npos ? std::string::npos : nl - start);
    lineNo++;
    if (!line.empty()) {
      if (auto e = validateRuleText(line); !e.empty())
        return "line " + std::to_string(lineNo) + ": " + e;
      rules++;
    }
    if (nl == std::string::npos) break;
    start = nl + 1;
  }
  if (rules == 0) return "rule text has no rules";
  if (text.find('\0') != std::string::npos) return "rule text contains NUL";
  return "";
}

std::string validateTeardownIface(const TeardownIfaceReq &r) {
  if (auto e = validateIfaceName(r.ifname); !e.empty()) return e;
  return "";
}

std::string validateAddPfRule(const AddPfRuleReq &r) {
  if (auto e = validateAnchorName(r.anchor); !e.empty()) return "anchor: " + e;
  if (auto e = validatePfRuleset(r.ruleText); !e.empty()) return "rule: " + e;   // 1.1.72
  return "";
}

std::string validateRemovePfRule(const RemovePfRuleReq &r) {
  if (auto e = validateAnchorName(r.anchor); !e.empty()) return "anchor: " + e;
  if (auto e = validateRuleText(r.ruleText); !e.empty()) return "rule: " + e;
  return "";
}

std::string validateAddIpfwRule(const AddIpfwRuleReq &r) {
  if (r.set > 31) return "ipfw set out of range (0..31)";
  if (r.number < 1 || r.number > 65534) return "ipfw rule number out of range (1..65534)";
  if (auto e = validateIpfwAction(r.action); !e.empty()) return e;
  if (auto e = validateRuleText(r.body); !e.empty()) return "body: " + e;
  return "";
}

std::string validateRemoveIpfwRule(const RemoveIpfwRuleReq &r) {
  if (r.set > 31) return "ipfw set out of range (0..31)";
  if (r.number < 1 || r.number > 65534) return "ipfw rule number out of range (1..65534)";
  return "";
}

std::string validateSetIfaceUp(const SetIfaceUpReq &r) {
  return validateIfaceName(r.ifname);
}

std::string validateDisableIfaceOffload(const DisableIfaceOffloadReq &r) {
  return validateIfaceName(r.ifname);
}

std::string validateBridgeAddMember(const BridgeAddMemberReq &r) {
  if (auto e = validateIfaceName(r.bridge); !e.empty()) return "bridge: " + e;
  if (auto e = validateIfaceName(r.member); !e.empty()) return "member: " + e;
  return "";
}

std::string validateBridgeDelMember(const BridgeDelMemberReq &r) {
  if (auto e = validateIfaceName(r.bridge); !e.empty()) return "bridge: " + e;
  if (auto e = validateIfaceName(r.member); !e.empty()) return "member: " + e;
  return "";
}

// 1.1.128 (the privops audit): a per-user caller's address goes only on
// an epair half, and only the one crate numbers that half with
// (RunPure::epairIp4 / epairIp6: the a half 0, the b half 1). Any /31 was
// taken: the host's resolver, or another tenant's pool address, became a
// more specific route into the tenant's epair. The units of live epairs
// differ, so no two pairs get the same address.
std::string epairOwnAddressRefusal(const std::string &ifname, const std::string &addr, bool inet6) {
  unsigned unit = 0;
  if (!RunPure::epairUnit(ifname, unit) || (ifname.back() != 'a' && ifname.back() != 'b'))
    return "a per-user caller sets an address on its epair halves only, not on '" + ifname + "'";
  const unsigned idx = ifname.back() == 'a' ? 0 : 1;
  const std::string own = inet6 ? RunPure::epairIp6(unit, idx) : RunPure::epairIp4(unit, idx);
  if (own.empty() || addr != own)
    return "the address of " + ifname + " is " + (own.empty() ? std::string("none (past the NAT address space)") : own)
         + ", not " + addr;
  return "";
}

std::string validateSetIfaceInetAddr(const SetIfaceInetAddrReq &r, bool perUser) {
  if (auto e = validateIfaceName(r.ifname); !e.empty()) return "ifname: " + e;
  if (r.inet6) {   // 1.1.57
    if (r.prefixLen > 128) return "prefix_len out of range (0..128)";
    // 1.1.86: a per-user caller may set only a /126 — exactly the
    // point-to-point prefix crate puts on an epair's host end. A broad
    // prefix (e.g. ::/3) makes a connected route more specific than the
    // host's default and pulls the host's (and other tenants') IPv6
    // traffic into the caller's jail.
    if (perUser && r.prefixLen != 126)
      return "prefix_len must be 126 for a per-user caller";
    std::string cidr6 = r.addr + "/" + std::to_string(r.prefixLen);
    if (auto e = validateIpv6Cidr(cidr6); !e.empty()) return "addr: " + e;
    if (perUser) return epairOwnAddressRefusal(r.ifname, r.addr, true);   // 1.1.128
    return "";
  }
  if (r.prefixLen > 32) return "prefix_len out of range (0..32)";
  // 1.1.86: a per-user caller may set only a /31 (the epair host end);
  // a short prefix (e.g. 0.0.0.0/1) would hijack the host's routing.
  if (perUser && r.prefixLen != 31)
    return "prefix_len must be 31 for a per-user caller";
  // Reuse validateIpv4Cidr by reassembling addr+prefix; cheaper than
  // duplicating the IPv4 octet logic.
  std::string cidr = r.addr + "/" + std::to_string(r.prefixLen);
  if (auto e = validateIpv4Cidr(cidr); !e.empty()) return "addr: " + e;
  if (perUser) return epairOwnAddressRefusal(r.ifname, r.addr, false);   // 1.1.128
  return "";
}

std::string validateCreateEpair(const CreateEpairReq &r) {
  // The kernel picks the unit number. 1.1.150: run_pid, when sent
  if (r.runPid > EpairRunPure::kPidMax)
    return "run_pid: above the highest pid (" + std::to_string(EpairRunPure::kPidMax) + ")";
  return "";
}

std::string validateEnsureUserRoot(const EnsureUserRootReq &) {
  return "";   // 1.1.39: no fields; the uid comes from getpeereid
}

std::string validateSetLoginclassRctl(const SetLoginclassRctlReq &r) {
  if (auto e = PerUserRctlPure::validateLoginclassName(r.loginclass); !e.empty())
    return "loginclass: " + e;
  if (auto e = RetunePure::validateRctlKey(r.key); !e.empty()) return e;
  if (auto e = RetunePure::validateRctlValue(r.key, r.rawValue); !e.empty()) return e;
  return "";
}

std::string validateClearLoginclassRctl(const ClearLoginclassRctlReq &r) {
  if (auto e = PerUserRctlPure::validateLoginclassName(r.loginclass); !e.empty())
    return "loginclass: " + e;
  if (auto e = RetunePure::validateRctlKey(r.key); !e.empty()) return e;
  return "";
}

std::string validateReclaimIfaceFromVnet(const ReclaimIfaceFromVnetReq &r) {
  if (auto e = validateIfaceName(r.ifname);   !e.empty()) return "ifname: " + e;
  if (auto e = validateJailName(r.jailName);  !e.empty()) return "jail_name: " + e;
  return "";
}

const char *execFailureText(int err) {
  switch (err) {
  case ENOENT:  return "No such file or directory";
  case EACCES:  return "Permission denied";
  case ENOEXEC: return "Exec format error";
  case ENOTDIR: return "Not a directory";
  case ELOOP:   return "Too many levels of symbolic links";
  case E2BIG:   return "Argument list too long";
  case ENOMEM:  return "Cannot allocate memory";
  case ETXTBSY: return "Text file busy";
  default:      return "cannot execute";
  }
}

std::string execFailurePrefix(const std::string &argv0) {
  return "crate: " + argv0 + ": ";
}

std::string enterJailFailure(unsigned jid, bool traceCtl) {
  std::string m = "crate: cannot enter jail " + std::to_string(jid);
  if (traceCtl)
    m += ": tracing could not be turned off for the entering process (is crated being traced?)";
  return m + "\n";
}

std::string validateJid(unsigned jid) {
  if (jid == 0 || jid > kMaxJid)
    return "jid: out of range (1.." + std::to_string(kMaxJid) + ")";
  return "";
}

std::string validateFlushPfAnchor(const FlushPfAnchorReq &r) {
  if (auto e = validateAnchorName(r.anchor); !e.empty()) return "anchor: " + e;
  return "";
}

std::string validateQueryJailRctl(const QueryJailRctlReq &r) {
  if (auto e = validateJid(r.jid); !e.empty()) return e;   // 1.1.100: to JAIL_MAX
  // 1.1.175: the usage has no other form
  if (r.exact && !r.limits) return "exact: only with limits";
  return "";
}

std::string validateConfigureIpfwNat(const ConfigureIpfwNatReq &r) {
  if (r.number == 0 || r.number > 65534)
    return "number: out of range (1..65534)";
  if (auto e = validateRuleText(r.config); !e.empty()) return "config: " + e;
  return "";
}

std::string validateApplyDevfsRuleset(const ApplyDevfsRulesetReq &r) {
  if (auto e = validateAbsolutePath(r.mountPath); !e.empty())
    return "mount_path: " + e;
  if (r.ruleset == 0 || r.ruleset > 65535)
    return "ruleset: out of range (1..65535)";
  return "";
}

std::string validateSignalJail(const SignalJailReq &r) {
  if (auto e = validateJid(r.jid); !e.empty()) return e;   // 1.1.100: to JAIL_MAX
  // Whitelist the signals crate's lifecycle path uses. A broader
  // set isn't needed and an open-ended signal field invites
  // mistakes (e.g. STOP wedging a jail).
  if (r.signal != "TERM" && r.signal != "KILL" &&
      r.signal != "HUP"  && r.signal != "INT")
    return "signal: must be one of TERM, KILL, HUP, INT";
  return "";
}

int signalNumber(const std::string &name) {
  if (name == "TERM") return 15;
  if (name == "KILL") return 9;
  if (name == "HUP")  return 1;
  if (name == "INT")  return 2;
  return 0;
}

// devfs(8) `path` glob: alnum + dot + slash + hyphen + underscore +
// asterisk. Leading slash NOT allowed (devfs paths are relative to the
// mount, e.g. "dri/*", not "/dev/dri/*"). Shell metas explicitly
// rejected. Shared by add_devfs_unhide_rule and apply_devfs_rules.
static std::string validateDevfsPathGlob(const std::string &pat, const char *what) {
  if (pat.empty()) return std::string(what) + " is empty";
  if (pat.size() > 256)
    return std::string(what) + " longer than 256 chars";
  for (char c : pat) {
    bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') ||
              c == '.' || c == '_' || c == '-' ||
              c == '/' || c == '*';
    if (!ok) {
      std::ostringstream os;
      os << "invalid character '" << c << "' in " << what;
      return os.str();
    }
  }
  if (pat.front() == '/') return std::string(what) + " must not start with '/'";
  return "";
}

std::string validateAddDevfsUnhideRule(const AddDevfsUnhideRuleReq &r) {
  if (auto e = validateAbsolutePath(r.mountPath); !e.empty())
    return "mount_path: " + e;
  return validateDevfsPathGlob(r.pathPattern, "path_pattern");
}

// 1.1.62; 1.1.86: classVocabularyOnly gates a `path <glob> unhide` rule
// to the globs crate(1) itself emits (DevicesPure::allowedUnhideGlobs) —
// the base nodes, bpf* and the device-class patterns. Without it the
// grammar accepts any well-formed glob, and `path kmem unhide` (or
// `path * unhide`, `path ada0 unhide`) put the host's memory and disks
// into a jail the caller is root in. apply_devfs_rules passes true; the
// shape-only form is kept for callers that are themselves root.
std::string validateDevfsRuleSpec(const std::string &rule, bool classVocabularyOnly) {
  // split on single spaces; no tabs, no empty tokens
  std::vector<std::string> tok;
  std::string cur;
  for (char c : rule) {
    if (c == ' ') { if (cur.empty()) return "empty token in rule"; tok.push_back(cur); cur.clear(); }
    else if (c == '\t' || c == '\n' || c == '\r') return "whitespace other than a space in rule";
    else cur += c;
  }
  if (cur.empty()) return tok.empty() ? "rule is empty" : "trailing space in rule";
  tok.push_back(cur);

  if (tok.size() == 1 && tok[0] == "hide") return "";
  if (tok.size() == 2 && tok[0] == "include") {
    const std::string &n = tok[1];
    if (n.empty() || n.size() > 5) return "include: ruleset number out of range (1..65535)";
    for (char c : n) if (c < '0' || c > '9') return "include: ruleset number must be decimal";
    unsigned v = (unsigned)std::stoul(n);
    if (v == 0 || v > 65535) return "include: ruleset number out of range (1..65535)";
    return "";
  }
  if (tok.size() == 3 && tok[0] == "path" && tok[2] == "unhide") {
    if (auto e = validateDevfsPathGlob(tok[1], "path glob"); !e.empty()) return e;
    if (classVocabularyOnly && !DevicesPure::isAllowedUnhideGlob(tok[1]))
      return "path glob '" + tok[1] + "' is not a device crate unhides "
             "(only the base nodes, bpf* and the device classes are allowed)";
    return "";
  }
  return "rule must be 'hide', 'include <n>' or 'path <glob> unhide'";
}

std::string validateApplyDevfsRules(const ApplyDevfsRulesReq &r) {
  if (auto e = validateAbsolutePath(r.mountPath); !e.empty())
    return "mount_path: " + e;
  if (r.ruleset == 0 || r.ruleset > 65535)
    return "ruleset: out of range (1..65535)";
  if (r.rules.empty()) return "rules: empty";
  if (r.rules.size() > kApplyDevfsRulesMaxRules)
    return "rules: more than " + std::to_string(kApplyDevfsRulesMaxRules) + " entries";
  for (size_t i = 0; i < r.rules.size(); i++)
    if (auto e = validateDevfsRuleSpec(r.rules[i], /*classVocabularyOnly=*/true); !e.empty())
      return "rule" + std::to_string(i) + ": " + e;
  return "";
}

std::string validateSetJailCpuset(const SetJailCpusetReq &r) {
  if (auto e = validateJid(r.jid); !e.empty()) return e;   // 1.1.100: to JAIL_MAX
  if (r.cpuset.empty()) return "cpuset is empty";
  if (r.cpuset.size() > 256) return "cpuset longer than 256 chars";
  // cpuset(1) list syntax: digits, comma, hyphen only. Reject any
  // other char so the daemon's exec doesn't run with operator-
  // controlled junk in argv.
  for (char c : r.cpuset) {
    bool ok = (c >= '0' && c <= '9') || c == ',' || c == '-';
    if (!ok) {
      std::ostringstream os;
      os << "invalid character '" << c << "' in cpuset";
      return os.str();
    }
  }
  return "";
}

std::string parseCpuList(const std::string &list, std::set<unsigned> &out) {
  out.clear();
  if (list.empty()) return "CPU list is empty";
  if (list.size() > 256) return "CPU list longer than 256 chars";
  // one id: 1..4 digits, below kCpuIdLimit
  auto id = [](const std::string &t, unsigned &v) -> bool {
    if (t.empty() || t.size() > 4) return false;
    v = 0;
    for (char c : t) {
      if (c < '0' || c > '9') return false;
      v = v * 10 + (unsigned)(c - '0');
    }
    return v < kCpuIdLimit;
  };
  std::set<unsigned> cpus;   // `out` stays empty unless the whole list is one
  size_t at = 0;
  while (true) {
    size_t comma = list.find(',', at);
    std::string entry = list.substr(at, comma == std::string::npos ? std::string::npos : comma - at);
    if (entry.empty()) return "CPU list '" + list + "' has an empty entry";
    unsigned lo = 0, hi = 0;
    size_t dash = entry.find('-');
    bool ok = dash == std::string::npos
                ? id(entry, lo) && (hi = lo, true)
                : id(entry.substr(0, dash), lo) && id(entry.substr(dash + 1), hi);
    if (!ok)
      return "CPU list entry '" + entry + "' is not a CPU id or a range of them (0.."
             + std::to_string(kCpuIdLimit - 1) + ")";
    if (lo > hi) return "CPU list entry '" + entry + "' runs down";
    for (unsigned c = lo; c <= hi; c++) cpus.insert(c);
    if (comma == std::string::npos) break;
    at = comma + 1;
  }
  out = std::move(cpus);
  return "";
}

std::string formatCpuList(const std::set<unsigned> &cpus) {
  std::string s;
  for (auto it = cpus.begin(); it != cpus.end();) {
    unsigned lo = *it, hi = lo;
    for (++it; it != cpus.end() && *it == hi + 1; ++it) hi = *it;
    if (!s.empty()) s += ',';
    s += std::to_string(lo);
    if (hi > lo) s += '-' + std::to_string(hi);
  }
  return s;
}

std::string cpusetRefusal(const std::set<unsigned> &asked, const std::set<unsigned> &allowed) {
  std::set<unsigned> outside;
  for (unsigned c : asked)
    if (!allowed.count(c)) outside.insert(c);
  if (outside.empty()) return "";
  return std::string(outside.size() == 1 ? "CPU " : "CPUs ") + formatCpuList(outside)
         + (outside.size() == 1 ? " is" : " are")
         + " outside the CPUs a per-user caller's jails run on (crated.conf rootless.cpuset: "
         + formatCpuList(allowed) + ")";
}

// --- 1.1.173: rootless.cpuset on a jail that is already there ---

namespace {

bool cpusWithin(const std::set<unsigned> &cpus, const std::set<unsigned> &of) {
  for (unsigned c : cpus)
    if (!of.count(c)) return false;
  return true;
}

} // namespace

std::set<unsigned> repinTarget(const std::set<unsigned> &current, const std::set<unsigned> &allowed) {
  if (allowed.empty() || current.empty() || cpusWithin(current, allowed)) return {};
  std::set<unsigned> both;
  for (unsigned c : current)
    if (allowed.count(c)) both.insert(c);
  return both.empty() ? allowed : both;
}

CpuRepin repinJail(const std::set<unsigned> &current, const std::set<unsigned> &allowed, const CpuRepinOps &ops) {
  CpuRepin r;
  r.now = current;
  r.target = repinTarget(current, allowed);
  if (r.target.empty()) {
    r.done = true;
    return r;
  }
  r.err = ops.setJail(r.target);
  if (r.err == 0) {
    r.done = true;
    r.now = r.target;
    return r;
  }
  if (r.err != EDEADLK) return r;
  // a process may be bound only within its jail's CPUs: they come first
  if (!cpusWithin(r.target, current)) {
    std::set<unsigned> wide = current;
    wide.insert(r.target.begin(), r.target.end());
    if (int e = ops.setJail(wide); e != 0) {
      r.err = e;
      return r;
    }
    r.now = wide;
  }
  for (unsigned tries = 0; tries < kRepinTries; tries++) {
    for (int pid : ops.pids()) {
      std::set<unsigned> has;
      if (!ops.procCpus(pid, has) || cpusWithin(has, r.target)) continue;
      // one on all of the jail's CPUs follows the root set — or has a
      // thread on each part of it, which the first refusal after this says
      if (tries == 0 && has == r.now) continue;
      if (ops.setProc(pid, r.target) == 0) r.rebound++;
    }
    r.err = ops.setJail(r.target);
    if (r.err == 0) {
      r.done = true;
      r.now = r.target;
      return r;
    }
    if (r.err != EDEADLK) break;
  }
  return r;
}

std::string repinNote(const std::string &jail, unsigned jid, uint32_t uid, const std::set<unsigned> &current,
                      const std::set<unsigned> &allowed, const CpuRepin &r, const std::string &why) {
  if (r.target.empty()) return "";
  const std::string who = "jail " + jail + " (jid " + std::to_string(jid) + ", uid " + std::to_string(uid) + ")";
  const std::string list = formatCpuList(allowed);
  if (r.done) {
    std::string s = who + " was on CPUs " + formatCpuList(current) + " and is on " + formatCpuList(r.target)
                    + " now (rootless.cpuset " + list + ")";
    if (r.rebound > 0)
      s += "; " + std::to_string(r.rebound) + (r.rebound == 1 ? " process" : " processes")
           + " bound to other CPUs went with it";
    return s;
  }
  std::string s = "warning: " + who + " stays on CPUs " + formatCpuList(r.now) + ", outside rootless.cpuset " + list
                  + ": " + why;
  if (r.err == EDEADLK)
    s += " (something in it is bound to other CPUs: a cpuset of its own making, a child jail)";
  return s + "; it is held to the list once it is started again";
}

// --- exec_in_jail (1.1.40) ---

std::string validateJailUserName(const std::string &user) {
  if (user.empty()) return "";                 // = root
  if (user.size() > 32) return "user name longer than 32 chars";
  if (!(isAlnum(user[0]) && !std::isdigit((unsigned char)user[0])) && user[0] != '_')
    return "user name must start with a letter or '_'";
  for (char c : user) {
    bool ok = isAlnum(c) || c == '.' || c == '_' || c == '-';
    if (!ok) {
      std::ostringstream os;
      os << "invalid character '" << c << "' in user name";
      return os.str();
    }
  }
  return "";
}

std::string validateTermName(const std::string &term) {
  if (term.size() > 64) return "term longer than 64 chars";
  for (char c : term) {
    bool ok = isAlnum(c) || c == '.' || c == '_' || c == '-' || c == '+';
    if (!ok) {
      std::ostringstream os;
      os << "invalid character '" << c << "' in term";
      return os.str();
    }
  }
  return "";
}

std::string validateExecInJail(const ExecInJailReq &r) {
  if (auto e = validateJid(r.jid); !e.empty()) return e;   // 1.1.100: to JAIL_MAX
  if (auto e = validateJailUserName(r.user); !e.empty()) return "user: " + e;
  if (auto e = validateTermName(r.term); !e.empty()) return "term: " + e;
  // 1.1.78
  if (!r.lang.empty() && !PasswdPure::validLocaleName(r.lang))
    return "lang: a locale name, up to 64 characters of [A-Za-z0-9_.@-]";
  if (auto e = PasswdPure::validateJailDisplayEnv(r.display); !e.empty()) return e;
  if (r.argv.empty()) return "argv is empty";
  if (r.argv.size() > kExecInJailMaxArgs)
    return "argv: more than " + std::to_string(kExecInJailMaxArgs) + " arguments";
  // argv[0] is execve()d as-is after jail_attach — an absolute path
  // inside the jail, no PATH search, no shell. ".." is fine here (the
  // jail root is the boundary, not the string), but a NUL cannot be
  // part of a C string and an empty argv[0] cannot be exec'd.
  const std::string &a0 = r.argv[0];
  if (a0.empty() || a0[0] != '/') return "argv0: must be an absolute path";
  if (a0.size() > 1024) return "argv0: longer than 1024 chars";
  size_t total = 0;
  for (const auto &a : r.argv) {
    if (a.find('\0') != std::string::npos) return "argv: embedded NUL";
    total += a.size() + 1;
    if (total > kExecInJailMaxArgvBytes)
      return "argv: total size exceeds " + std::to_string(kExecInJailMaxArgvBytes) + " bytes";
  }
  return "";
}

// --- 1.1.41: host-side primitives ---

std::string validateSetIfaceMac(const SetIfaceMacReq &r, bool perUser) {
  if (auto e = validateIfaceName(r.ifname); !e.empty()) return "ifname: " + e;
  if (r.mac.empty()) return "mac: is empty";
  if (auto e = validateMacAddress(r.mac); !e.empty()) return "mac: " + e;
  if (!perUser) return "";
  // 1.1.133: an epair a half (the host side) and crate's static-mac shape
  unsigned unit = 0;
  if (!RunPure::epairUnit(r.ifname, unit) || r.ifname.back() != 'a')
    return "a per-user caller sets the MAC of its epair a halves only, not of '" + r.ifname + "'";
  const std::string m = normalizeMac(r.mac);
  if (m.compare(0, 9, "58:9c:fc:") != 0 || m.back() != 'a')
    return "a per-user caller's MAC for " + r.ifname
         + " is one crate's static-mac makes (58:9c:fc:xx:xx:xa), not " + r.mac;
  return "";
}

std::string normalizeMac(const std::string &mac) {
  if (mac.size() != 17) return "";
  std::string out;
  out.reserve(17);
  for (size_t i = 0; i < 17; i++) {
    const char c = mac[i];
    if (i % 3 == 2) {
      if (c != ':' && c != '-') return "";
      out += ':';
    } else {
      if (!isHexDigit(c)) return "";
      out += (char)std::tolower((unsigned char)c);
    }
  }
  return out;
}

std::vector<LearnedMac> parseBridgeAddrs(const std::string &bridge, const std::string &ifconfigAddrOutput) {
  std::vector<LearnedMac> out;
  std::istringstream lines(ifconfigAddrOutput);
  for (std::string line; std::getline(lines, line);) {
    std::istringstream words(line);
    std::string mac, vlan, member;
    if (!(words >> mac >> vlan >> member)) continue;
    // "Vlan<N>" since FreeBSD 13; without it the member is the 2nd word
    if (vlan.compare(0, 4, "Vlan") != 0) member = vlan;
    const std::string m = normalizeMac(mac);
    if (m.empty() || !validateIfaceName(member).empty()) continue;
    out.push_back({bridge, m, member});
  }
  return out;
}

std::string macInUseRefusal(const std::string &ifname, const std::string &mac,
                            const std::vector<std::pair<std::string, std::string>> &hostMacs,
                            const std::vector<LearnedMac> &learned) {
  const std::string m = normalizeMac(mac);
  if (m.empty()) return "mac: not six hex octets";
  for (const auto &h : hostMacs)
    if (h.first != ifname && normalizeMac(h.second) == m)
      return mac + " is the MAC of " + h.first + " on this host";
  for (const auto &l : learned)
    if (l.member != ifname && l.mac == m)
      return mac + " is a station " + l.bridge + " has learned on " + l.member;
  return "";
}

std::string validateDeleteIpfwNat(const DeleteIpfwNatReq &r) {
  if (r.number == 0 || r.number > 65534)
    return "number: out of range (1..65534)";
  return "";
}

std::string validateCreateBridge(const CreateBridgeReq &r) {
  if (auto e = validateIfaceName(r.name); !e.empty()) return "name: " + e;
  // Cloner name only: `ifconfig <name> create` works for "bridge<N>";
  // anything else would need create + rename, and a tenant must not
  // be able to ask the host for an arbitrary interface name.
  // 1.1.82: or crate<N> — the default bridge of `mode: auto` is crate0
  // (made with `ifconfig bridge create name crate0`); still nothing a
  // tenant chooses beyond the unit number.
  for (const std::string kPrefix : {"bridge", "crate"}) {
    if (r.name.size() <= kPrefix.size() || r.name.compare(0, kPrefix.size(), kPrefix) != 0) continue;
    bool digits = true;
    for (size_t i = kPrefix.size(); i < r.name.size(); i++)
      if (!std::isdigit((unsigned char)r.name[i])) digits = false;
    if (digits) return "";
  }
  return "name: must be bridge<N> or crate<N>";
}

// --- 1.1.57 ---

std::string validateAcquireFwLease(const AcquireFwLeaseReq &r) {
  if (auto e = validateJid(r.jid); !e.empty()) return e;   // 1.1.100: to JAIL_MAX
  if (!r.slot && !r.fwd4 && !r.fwd6 && !r.bridgePfil)
    return "nothing requested (slot, fwd4, fwd6 or bridge_pfil)";
  return "";
}

std::string validateReleaseFwLease(const ReleaseFwLeaseReq &r) {
  if (auto e = validateJid(r.jid); !e.empty()) return e;   // 1.1.100: to JAIL_MAX
  return "";
}

// 1.1.121: the shape of the request; the daemon composes the rules
// (lib/ipfw_jail_pure), which checks every value again.
std::string validateSetJailFw(const SetJailFwReq &r) {
  if (auto e = validateJid(r.jid); !e.empty()) return e;
  if (r.kind == "nat") {
    unsigned unit = 0;
    if (!RunPure::epairUnit(r.epair, unit) || r.epair.back() != 'a')
      return "set_jail_fw: epair must be the host-side half epair<N>a, got '" + r.epair + "'";
    if (!r.jailIp.empty()) return "set_jail_fw: a NAT-mode jail's address is its epair's, not jail_ip";
    std::vector<IpfwJailPure::PortMap> maps;
    if (auto e = IpfwJailPure::parsePortMaps(r.inbound, maps); !e.empty()) return "set_jail_fw: " + e;
    if (maps.empty() && !r.outbound) return "set_jail_fw: nothing to install (no inbound, no outbound)";
    if (!r.outbound && (r.outDns || r.outHost || r.outLan || r.noWan))
      return "set_jail_fw: out_dns / out_host / out_lan / no_wan without outbound";
  } else if (r.kind == "bridge") {
    if (!NetAddrPure::isV4(r.jailIp)) return "set_jail_fw: jail_ip '" + r.jailIp + "' is not IPv4";
    if (!r.epair.empty() || !r.inbound.empty() || r.outDns || r.outHost || r.outLan || r.noWan || r.ipv6)
      return "set_jail_fw: a bridge jail has its outbound rule only (jail_ip)";
  } else {
    return "set_jail_fw: kind must be nat or bridge, got '" + r.kind + "'";
  }
  return "";
}

// 1.1.122: set_jail_pf's lists. At most 64 entries each — a policy, not
// a table.
std::string splitPfList(const std::string &csv, std::vector<std::string> &out) {
  out.clear();
  if (csv.empty()) return "";
  std::string cur;
  for (size_t i = 0; i <= csv.size(); i++) {
    if (i == csv.size() || csv[i] == ',') {
      if (cur.empty()) return "empty entry in '" + csv + "'";
      out.push_back(cur);
      cur.clear();
    } else {
      cur.push_back(csv[i]);
    }
  }
  if (out.size() > 64) return "more than 64 entries";
  return "";
}

std::string parsePfPorts(const std::string &csv, std::vector<unsigned> &out) {
  out.clear();
  std::vector<std::string> items;
  if (auto e = splitPfList(csv, items); !e.empty()) return e;
  for (const auto &it : items) {
    unsigned long v = 0;
    if (it.empty() || it.size() > 5 || it.find_first_not_of("0123456789") != std::string::npos
        || (v = std::strtoul(it.c_str(), nullptr, 10)) < 1 || v > 65535)
      return "port '" + it + "' is not 1..65535";
    out.push_back((unsigned)v);
  }
  return "";
}

// 1.1.122: the request's shape; crated composes the anchor from it
// (AutoFwPure::composeJailAnchor checks every value again).
std::string validateSetJailPf(const SetJailPfReq &r) {
  if (auto e = validateJid(r.jid); !e.empty()) return e;
  bool any = false;
  if (!r.snatIp.empty()) {
    if (!NetAddrPure::isV4(r.snatIp)) return "set_jail_pf: snat_ip '" + r.snatIp + "' is not IPv4";
    any = true;
  }
  if (!r.nat66Epair.empty()) {
    unsigned unit = 0;
    if (!RunPure::epairUnit(r.nat66Epair, unit) || r.nat66Epair.back() != 'a')
      return "set_jail_pf: nat66_epair must be the host-side half epair<N>a, got '" + r.nat66Epair + "'";
    std::vector<IpfwJailPure::PortMap> maps;
    if (auto e = IpfwJailPure::parsePortMaps(r.rdr6, maps); !e.empty()) return "set_jail_pf: rdr6: " + e;
    if (!r.nat66Out && maps.empty()) return "set_jail_pf: nat66_epair without nat66_out or rdr6";
    // 1.1.177
    if (!r.nat66To.empty() && r.nat66To != "lan" && r.nat66To != "wan")
      return "set_jail_pf: nat66_to must be lan or wan, got '" + r.nat66To + "'";
    if (!r.nat66To.empty() && !r.nat66Out) return "set_jail_pf: nat66_to without nat66_out";
    any = true;
  } else if (r.nat66Out || !r.rdr6.empty() || !r.nat66To.empty()) {
    return "set_jail_pf: nat66_out / nat66_to / rdr6 without nat66_epair";
  }
  std::vector<std::string> ifaces, cidrs;
  std::vector<unsigned> ports;
  if (auto e = splitPfList(r.ifaces, ifaces); !e.empty()) return "set_jail_pf: ifaces: " + e;
  if (r.policyDefault.empty()) {
    if (!ifaces.empty() || !r.blockIp.empty() || !r.allowTcp.empty() || !r.allowUdp.empty() || r.dhcp)
      return "set_jail_pf: policy fields without default (block or allow)";
  } else {
    if (r.policyDefault != "block" && r.policyDefault != "allow")
      return "set_jail_pf: default must be block or allow, got '" + r.policyDefault + "'";
    if (ifaces.empty()) return "set_jail_pf: a policy needs the jail's host-side interfaces (ifaces)";
    for (const auto &ifn : ifaces) {
      unsigned unit = 0;
      if (!RunPure::epairUnit(ifn, unit) || ifn.back() != 'a')
        return "set_jail_pf: ifaces: '" + ifn + "' is not a host-side epair half epair<N>a";
    }
    if (auto e = splitPfList(r.blockIp, cidrs); !e.empty()) return "set_jail_pf: block_ip: " + e;
    for (const auto &c : cidrs)
      if (auto e = AutoFwPure::validatePolicyCidr(c); !e.empty()) return "set_jail_pf: block_ip: " + e;
    if (auto e = parsePfPorts(r.allowTcp, ports); !e.empty()) return "set_jail_pf: allow_tcp: " + e;
    if (auto e = parsePfPorts(r.allowUdp, ports); !e.empty()) return "set_jail_pf: allow_udp: " + e;
    any = true;
  }
  if (!any) return "set_jail_pf: nothing to load (no snat_ip, nat66_epair or policy)";
  return "";
}

} // namespace PrivOpsPure
