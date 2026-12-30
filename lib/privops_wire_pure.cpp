// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "privops_wire_pure.h"
#include "json_pure.h"   // 1.1.51: the one JSON escaper

#include <cctype>
#include <cstdlib>
#include <sstream>

namespace PrivOpsWirePure {

const char *const kPresent = "PRESENT";

namespace {

// (1.1.28: a `skipWs` helper used to live here — it had no callers and
// tripped -Wunused-function once the test build got warning flags.)

// Position `i` at the value following `"fieldName":`. Returns:
//   "absent"        if the field is not in the body
//   "after-colon"   on success — `i` points at first non-ws char of value
//   "malformed"     if `"fieldName"` was found but no `:` follows
//
// Mirrors routes_pure.cpp's quoted-field finder; we keep this
// inline because we need the position both for string and
// non-string values.
enum class LocateResult { Absent, AfterColon, Malformed };

LocateResult locateField(const std::string &body,
                         const std::string &fieldName,
                         size_t &i) {
  std::string needle = "\"" + fieldName + "\"";
  auto k = body.find(needle);
  if (k == std::string::npos) return LocateResult::Absent;
  k += needle.size();
  while (k < body.size()
         && (body[k] == ' ' || body[k] == '\t' || body[k] == '\n' || body[k] == '\r'))
    k++;
  if (k >= body.size() || body[k] != ':') return LocateResult::Malformed;
  k++;
  while (k < body.size()
         && (body[k] == ' ' || body[k] == '\t' || body[k] == '\n' || body[k] == '\r'))
    k++;
  i = k;
  return LocateResult::AfterColon;
}

// Decode a JSON string starting at the opening quote. Sets `i` past
// the closing quote on success. Returns true on success.
bool decodeJsonString(const std::string &body, size_t &i, std::string &out) {
  if (i >= body.size() || body[i] != '"') return false;
  i++;
  out.clear();
  while (i < body.size() && body[i] != '"') {
    if (body[i] == '\\' && i + 1 < body.size()) {
      char esc = body[i + 1];
      switch (esc) {
        case '"':  out += '"';  break;
        case '\\': out += '\\'; break;
        case '/':  out += '/';  break;
        case 'n':  out += '\n'; break;
        case 'r':  out += '\r'; break;
        case 't':  out += '\t'; break;
        case 'b':  out += '\b'; break;
        case 'f':  out += '\f'; break;
        case 'u': {
          // 1.1.51: \uXXXX (what JsonPure::escape emits for control
          // bytes). BMP code point → UTF-8; a surrogate pair is passed
          // through as two \u escapes decoded independently (crate never
          // emits them). Malformed hex → keep the text verbatim.
          if (i + 6 > body.size()) { out += esc; break; }
          unsigned cp = 0; bool okHex = true;
          for (size_t k = i + 2; k < i + 6; k++) {
            char h = body[k]; unsigned v;
            if (h >= '0' && h <= '9') v = (unsigned)(h - '0');
            else if (h >= 'a' && h <= 'f') v = (unsigned)(h - 'a' + 10);
            else if (h >= 'A' && h <= 'F') v = (unsigned)(h - 'A' + 10);
            else { okHex = false; break; }
            cp = cp * 16 + v;
          }
          if (!okHex) { out += esc; break; }
          if (cp < 0x80) out += (char)cp;
          else if (cp < 0x800) { out += (char)(0xC0 | (cp >> 6)); out += (char)(0x80 | (cp & 0x3F)); }
          else { out += (char)(0xE0 | (cp >> 12)); out += (char)(0x80 | ((cp >> 6) & 0x3F)); out += (char)(0x80 | (cp & 0x3F)); }
          i += 6;
          continue;
        }
        default:   out += esc;  break;
      }
      i += 2;
    } else {
      out += body[i];
      i++;
    }
  }
  if (i >= body.size()) return false;
  i++; // past closing quote
  return true;
}

// Decode a JSON number (signed integer). Sets `i` past the last
// digit on success. Returns true on success.
bool decodeJsonInteger(const std::string &body, size_t &i, long &out) {
  if (i >= body.size()) return false;
  size_t start = i;
  if (body[i] == '-') i++;
  if (i >= body.size() || !std::isdigit((unsigned char)body[i])) return false;
  while (i < body.size() && std::isdigit((unsigned char)body[i])) i++;
  // No fractional part allowed for integers; let the caller decide
  // whether to error or accept-and-truncate. We reject to be strict.
  if (i < body.size() && body[i] == '.') return false;
  // Token must be terminated by whitespace, comma, or close brace.
  if (i < body.size()) {
    char c = body[i];
    if (c != ' ' && c != '\t' && c != '\n' && c != '\r'
        && c != ',' && c != '}' && c != ']') return false;
  }
  std::string token = body.substr(start, i - start);
  out = std::strtol(token.c_str(), nullptr, 10);
  return true;
}

// Decode a JSON boolean (`true` or `false`). Sets `i` past the
// last character on success.
bool decodeJsonBool(const std::string &body, size_t &i, bool &out) {
  if (body.compare(i, 4, "true") == 0) {
    i += 4;
    out = true;
    return true;
  }
  if (body.compare(i, 5, "false") == 0) {
    i += 5;
    out = false;
    return true;
  }
  return false;
}

} // anon

// --- Generic extractors ---

std::string extractStringField(const std::string &body,
                               const std::string &fieldName,
                               std::string &out) {
  size_t i = 0;
  auto r = locateField(body, fieldName, i);
  if (r == LocateResult::Absent) return "";
  if (r == LocateResult::Malformed) return "field '" + fieldName + "' malformed";
  if (i >= body.size() || body[i] != '"')
    return "field '" + fieldName + "' is not a string";
  if (!decodeJsonString(body, i, out))
    return "field '" + fieldName + "' has unterminated string";
  return kPresent;
}

std::string extractLongField(const std::string &body,
                             const std::string &fieldName,
                             long &out) {
  size_t i = 0;
  auto r = locateField(body, fieldName, i);
  if (r == LocateResult::Absent) return "";
  if (r == LocateResult::Malformed) return "field '" + fieldName + "' malformed";
  if (!decodeJsonInteger(body, i, out))
    return "field '" + fieldName + "' is not an integer";
  return kPresent;
}

std::string extractUnsignedField(const std::string &body,
                                 const std::string &fieldName,
                                 unsigned &out) {
  long v = 0;
  std::string r = extractLongField(body, fieldName, v);
  if (r != kPresent) return r;
  if (v < 0) return "field '" + fieldName + "' must be non-negative";
  if (v > 0xFFFFFFFFL) return "field '" + fieldName + "' overflows 32-bit unsigned";
  out = (unsigned)v;
  return kPresent;
}

std::string extractBoolField(const std::string &body,
                             const std::string &fieldName,
                             bool &out) {
  size_t i = 0;
  auto r = locateField(body, fieldName, i);
  if (r == LocateResult::Absent) return "";
  if (r == LocateResult::Malformed) return "field '" + fieldName + "' malformed";
  if (!decodeJsonBool(body, i, out))
    return "field '" + fieldName + "' is not a boolean";
  return kPresent;
}

// --- Required wrappers ---

std::string requireStringField(const std::string &body,
                               const std::string &fieldName,
                               std::string &out) {
  std::string r = extractStringField(body, fieldName, out);
  if (r.empty()) return "missing field '" + fieldName + "'";
  if (r != kPresent) return r;
  return "";
}

std::string requireLongField(const std::string &body,
                             const std::string &fieldName,
                             long &out) {
  std::string r = extractLongField(body, fieldName, out);
  if (r.empty()) return "missing field '" + fieldName + "'";
  if (r != kPresent) return r;
  return "";
}

std::string requireUnsignedField(const std::string &body,
                                 const std::string &fieldName,
                                 unsigned &out) {
  std::string r = extractUnsignedField(body, fieldName, out);
  if (r.empty()) return "missing field '" + fieldName + "'";
  if (r != kPresent) return r;
  return "";
}

// --- Per-verb parsers ---

std::string parseCreateJail(const std::string &body,
                            PrivOpsPure::CreateJailReq &out) {
  if (auto e = requireStringField(body, "name", out.name); !e.empty()) return e;
  if (auto e = requireStringField(body, "path", out.path); !e.empty()) return e;
  // hostname optional (empty = inherit)
  std::string r = extractStringField(body, "hostname", out.hostname);
  if (!r.empty() && r != kPresent) return r;
  // vnet optional, default false
  bool b = false;
  std::string br = extractBoolField(body, "vnet", b);
  if (!br.empty() && br != kPresent) return br;
  if (br == kPresent) out.vnet = b;
  // parameters optional
  std::string pr = extractStringField(body, "parameters", out.parameters);
  if (!pr.empty() && pr != kPresent) return pr;
  return "";
}

std::string parseDestroyJail(const std::string &body,
                             PrivOpsPure::DestroyJailReq &out) {
  if (auto e = requireStringField(body, "name", out.name); !e.empty()) return e;
  bool b = false;
  std::string br = extractBoolField(body, "force", b);
  if (!br.empty() && br != kPresent) return br;
  if (br == kPresent) out.force = b;
  return "";
}

std::string parseMountNullfs(const std::string &body,
                             PrivOpsPure::MountNullfsReq &out) {
  if (auto e = requireStringField(body, "source", out.source); !e.empty()) return e;
  if (auto e = requireStringField(body, "target", out.target); !e.empty()) return e;
  bool b = true;
  std::string br = extractBoolField(body, "read_only", b);
  if (!br.empty() && br != kPresent) return br;
  if (br == kPresent) out.readOnly = b;
  return "";
}

std::string parseUnmountNullfs(const std::string &body,
                               PrivOpsPure::UnmountNullfsReq &out) {
  if (auto e = requireStringField(body, "target", out.target); !e.empty()) return e;
  bool b = false;
  std::string br = extractBoolField(body, "force", b);
  if (!br.empty() && br != kPresent) return br;
  if (br == kPresent) out.force = b;
  return "";
}

std::string parseSetRctl(const std::string &body,
                         PrivOpsPure::SetRctlReq &out) {
  if (auto e = requireLongField(body, "jid", out.jid); !e.empty()) return e;
  if (auto e = requireStringField(body, "key", out.key); !e.empty()) return e;
  if (auto e = requireStringField(body, "value", out.rawValue); !e.empty()) return e;
  return "";
}

std::string parseClearRctl(const std::string &body,
                           PrivOpsPure::ClearRctlReq &out) {
  if (auto e = requireLongField(body, "jid", out.jid); !e.empty()) return e;
  if (auto e = requireStringField(body, "key", out.key); !e.empty()) return e;
  return "";
}

std::string parseAttachZfs(const std::string &body,
                           PrivOpsPure::AttachZfsReq &out) {
  if (auto e = requireLongField(body, "jid", out.jid); !e.empty()) return e;
  if (auto e = requireStringField(body, "dataset", out.dataset); !e.empty()) return e;
  return "";
}

std::string parseDetachZfs(const std::string &body,
                           PrivOpsPure::DetachZfsReq &out) {
  if (auto e = requireLongField(body, "jid", out.jid); !e.empty()) return e;
  if (auto e = requireStringField(body, "dataset", out.dataset); !e.empty()) return e;
  return "";
}

std::string parseConfigureIface(const std::string &body,
                                PrivOpsPure::ConfigureIfaceReq &out) {
  if (auto e = requireLongField(body, "jid", out.jid); !e.empty()) return e;
  if (auto e = requireStringField(body, "ifname", out.ifname); !e.empty()) return e;
  // bridge / ipv4_cidr / ipv6_cidr / mac_addr all optional
  std::string r;
  r = extractStringField(body, "bridge", out.bridge);
  if (!r.empty() && r != kPresent) return r;
  r = extractStringField(body, "ipv4_cidr", out.ipv4Cidr);
  if (!r.empty() && r != kPresent) return r;
  r = extractStringField(body, "ipv6_cidr", out.ipv6Cidr);
  if (!r.empty() && r != kPresent) return r;
  r = extractStringField(body, "mac_addr", out.macAddr);
  if (!r.empty() && r != kPresent) return r;
  return "";
}

std::string parseTeardownIface(const std::string &body,
                               PrivOpsPure::TeardownIfaceReq &out) {
  if (auto e = requireStringField(body, "ifname", out.ifname); !e.empty()) return e;
  return "";
}

std::string parseAddPfRule(const std::string &body,
                           PrivOpsPure::AddPfRuleReq &out) {
  if (auto e = requireStringField(body, "anchor", out.anchor); !e.empty()) return e;
  if (auto e = requireStringField(body, "rule", out.ruleText); !e.empty()) return e;
  return "";
}

std::string parseRemovePfRule(const std::string &body,
                              PrivOpsPure::RemovePfRuleReq &out) {
  if (auto e = requireStringField(body, "anchor", out.anchor); !e.empty()) return e;
  if (auto e = requireStringField(body, "rule", out.ruleText); !e.empty()) return e;
  return "";
}

std::string parseAddIpfwRule(const std::string &body,
                             PrivOpsPure::AddIpfwRuleReq &out) {
  if (auto e = requireUnsignedField(body, "set", out.set); !e.empty()) return e;
  if (auto e = requireUnsignedField(body, "number", out.number); !e.empty()) return e;
  if (auto e = requireStringField(body, "action", out.action); !e.empty()) return e;
  if (auto e = requireStringField(body, "body", out.body); !e.empty()) return e;
  return "";
}

std::string parseRemoveIpfwRule(const std::string &body,
                                PrivOpsPure::RemoveIpfwRuleReq &out) {
  if (auto e = requireUnsignedField(body, "set", out.set); !e.empty()) return e;
  if (auto e = requireUnsignedField(body, "number", out.number); !e.empty()) return e;
  return "";
}

std::string parseSetIfaceUp(const std::string &body,
                            PrivOpsPure::SetIfaceUpReq &out) {
  if (auto e = requireStringField(body, "ifname", out.ifname); !e.empty()) return e;
  return "";
}

std::string parseDisableIfaceOffload(const std::string &body,
                                     PrivOpsPure::DisableIfaceOffloadReq &out) {
  if (auto e = requireStringField(body, "ifname", out.ifname); !e.empty()) return e;
  return "";
}

std::string parseBridgeAddMember(const std::string &body,
                                 PrivOpsPure::BridgeAddMemberReq &out) {
  if (auto e = requireStringField(body, "bridge", out.bridge); !e.empty()) return e;
  if (auto e = requireStringField(body, "member", out.member); !e.empty()) return e;
  return "";
}

std::string parseBridgeDelMember(const std::string &body,
                                 PrivOpsPure::BridgeDelMemberReq &out) {
  if (auto e = requireStringField(body, "bridge", out.bridge); !e.empty()) return e;
  if (auto e = requireStringField(body, "member", out.member); !e.empty()) return e;
  return "";
}

std::string parseSetIfaceInetAddr(const std::string &body,
                                  PrivOpsPure::SetIfaceInetAddrReq &out) {
  extractBoolField(body, "inet6", out.inet6);   // 1.1.57, optional
  if (auto e = requireStringField(body, "ifname", out.ifname); !e.empty()) return e;
  if (auto e = requireStringField(body, "addr", out.addr); !e.empty()) return e;
  if (auto e = requireUnsignedField(body, "prefix_len", out.prefixLen); !e.empty()) return e;
  return "";
}

std::string parseCreateEpair(const std::string &body,
                             PrivOpsPure::CreateEpairReq &out) {
  // No required fields. 1.1.150: run_pid, when sent
  std::string r = extractUnsignedField(body, "run_pid", out.runPid);
  return r == kPresent ? "" : r;
}

std::string parseEnsureUserRoot(const std::string &/*body*/,
                                PrivOpsPure::EnsureUserRootReq &/*out*/) {
  return "";
}

std::string parseSetLoginclassRctl(const std::string &body,
                                   PrivOpsPure::SetLoginclassRctlReq &out) {
  if (auto e = requireStringField(body, "loginclass", out.loginclass); !e.empty()) return e;
  if (auto e = requireStringField(body, "key", out.key); !e.empty()) return e;
  if (auto e = requireStringField(body, "value", out.rawValue); !e.empty()) return e;
  return "";
}

std::string parseClearLoginclassRctl(const std::string &body,
                                     PrivOpsPure::ClearLoginclassRctlReq &out) {
  if (auto e = requireStringField(body, "loginclass", out.loginclass); !e.empty()) return e;
  if (auto e = requireStringField(body, "key", out.key); !e.empty()) return e;
  return "";
}

std::string parseReclaimIfaceFromVnet(const std::string &body,
                                      PrivOpsPure::ReclaimIfaceFromVnetReq &out) {
  if (auto e = requireStringField(body, "ifname",    out.ifname);   !e.empty()) return e;
  if (auto e = requireStringField(body, "jail_name", out.jailName); !e.empty()) return e;
  return "";
}

std::string parseFlushPfAnchor(const std::string &body,
                               PrivOpsPure::FlushPfAnchorReq &out) {
  if (auto e = requireStringField(body, "anchor", out.anchor); !e.empty()) return e;
  return "";
}

std::string parseQueryJailRctl(const std::string &body,
                               PrivOpsPure::QueryJailRctlReq &out) {
  if (auto e = requireUnsignedField(body, "jid", out.jid); !e.empty()) return e;
  extractBoolField(body, "limits", out.limits);   // 1.1.41, optional
  extractBoolField(body, "exact", out.exact);     // 1.1.175, optional
  return "";
}

// --- 1.1.41 ---

std::string parseSetIfaceMac(const std::string &body,
                             PrivOpsPure::SetIfaceMacReq &out) {
  if (auto e = requireStringField(body, "ifname", out.ifname); !e.empty()) return e;
  if (auto e = requireStringField(body, "mac", out.mac); !e.empty()) return e;
  return "";
}

std::string parseDeleteIpfwNat(const std::string &body,
                               PrivOpsPure::DeleteIpfwNatReq &out) {
  if (auto e = requireUnsignedField(body, "number", out.number); !e.empty()) return e;
  return "";
}

std::string parseCreateBridge(const std::string &body,
                              PrivOpsPure::CreateBridgeReq &out) {
  if (auto e = requireStringField(body, "name", out.name); !e.empty()) return e;
  extractBoolField(body, "pool_gateway", out.poolGateway);   // 1.1.82
  return "";
}

// --- 1.1.57 ---

std::string parseAcquireFwLease(const std::string &body,
                                PrivOpsPure::AcquireFwLeaseReq &out) {
  if (auto e = requireUnsignedField(body, "jid", out.jid); !e.empty()) return e;
  extractBoolField(body, "slot", out.slot);
  extractBoolField(body, "fwd4", out.fwd4);
  extractBoolField(body, "fwd6", out.fwd6);
  extractBoolField(body, "bridge_pfil", out.bridgePfil);   // 1.1.85
  return "";
}

std::string parseReleaseFwLease(const std::string &body,
                                PrivOpsPure::ReleaseFwLeaseReq &out) {
  if (auto e = requireUnsignedField(body, "jid", out.jid); !e.empty()) return e;
  return "";
}

// --- 1.1.121 ---

std::string parseSetJailFw(const std::string &body, PrivOpsPure::SetJailFwReq &out) {
  if (auto e = requireUnsignedField(body, "jid", out.jid); !e.empty()) return e;
  if (auto e = requireStringField(body, "kind", out.kind); !e.empty()) return e;
  // A plain array, not an initializer_list of make_pair temporaries:
  // gcc 13 flags the latter with -Wdangling-reference.
  const std::pair<const char *, std::string *> fields[] = {
    {"epair", &out.epair}, {"jail_ip", &out.jailIp}, {"inbound", &out.inbound}};
  for (const auto &f : fields) {
    std::string r = extractStringField(body, f.first, *f.second);
    if (!r.empty() && r != kPresent) return r;
  }
  extractBoolField(body, "outbound", out.outbound);
  extractBoolField(body, "out_dns", out.outDns);
  extractBoolField(body, "out_host", out.outHost);
  extractBoolField(body, "out_lan", out.outLan);
  extractBoolField(body, "no_wan", out.noWan);   // 1.1.149
  extractBoolField(body, "ipv6", out.ipv6);
  return "";
}

// 1.1.122
std::string parseSetJailPf(const std::string &body, PrivOpsPure::SetJailPfReq &out) {
  if (auto e = requireUnsignedField(body, "jid", out.jid); !e.empty()) return e;
  const std::pair<const char *, std::string *> fields[] = {
    {"snat_ip", &out.snatIp}, {"nat66_epair", &out.nat66Epair}, {"rdr6", &out.rdr6},
    {"nat66_to", &out.nat66To},   // 1.1.177
    {"ifaces", &out.ifaces}, {"block_ip", &out.blockIp}, {"allow_tcp", &out.allowTcp},
    {"allow_udp", &out.allowUdp}, {"default", &out.policyDefault}};
  for (const auto &f : fields) {
    std::string r = extractStringField(body, f.first, *f.second);
    if (!r.empty() && r != kPresent) return r;
  }
  extractBoolField(body, "nat66_out", out.nat66Out);
  extractBoolField(body, "dhcp", out.dhcp);
  return "";
}

std::string parseConfigureIpfwNat(const std::string &body,
                                  PrivOpsPure::ConfigureIpfwNatReq &out) {
  if (auto e = requireUnsignedField(body, "number", out.number); !e.empty()) return e;
  if (auto e = requireStringField(body, "config", out.config); !e.empty()) return e;
  return "";
}

std::string parseSetJailCpuset(const std::string &body,
                               PrivOpsPure::SetJailCpusetReq &out) {
  if (auto e = requireUnsignedField(body, "jid", out.jid); !e.empty()) return e;
  if (auto e = requireStringField(body, "cpuset", out.cpuset); !e.empty()) return e;
  return "";
}

std::string parseApplyDevfsRuleset(const std::string &body,
                                   PrivOpsPure::ApplyDevfsRulesetReq &out) {
  if (auto e = requireStringField(body, "mount_path", out.mountPath); !e.empty()) return e;
  if (auto e = requireUnsignedField(body, "ruleset", out.ruleset); !e.empty()) return e;
  return "";
}

std::string parseAddDevfsUnhideRule(const std::string &body,
                                    PrivOpsPure::AddDevfsUnhideRuleReq &out) {
  if (auto e = requireStringField(body, "mount_path",   out.mountPath);   !e.empty()) return e;
  if (auto e = requireStringField(body, "path_pattern", out.pathPattern); !e.empty()) return e;
  return "";
}

std::string parseExecInJail(const std::string &body,
                            PrivOpsPure::ExecInJailReq &out) {
  if (auto e = requireUnsignedField(body, "jid", out.jid); !e.empty()) return e;
  extractStringField(body, "user", out.user);
  extractStringField(body, "term", out.term);
  // 1.1.78
  extractStringField(body, "lang", out.lang);
  extractStringField(body, "display", out.display.display);
  extractStringField(body, "xauthority", out.display.xauthority);
  extractStringField(body, "wayland_display", out.display.waylandDisplay);
  extractStringField(body, "xdg_runtime_dir", out.display.xdgRuntimeDir);
  unsigned argc = 0;
  if (auto e = requireUnsignedField(body, "argc", argc); !e.empty()) return e;
  if (argc == 0) return "field 'argc' must be >= 1";
  if (argc > PrivOpsPure::kExecInJailMaxArgs)
    return "field 'argc' exceeds " + std::to_string(PrivOpsPure::kExecInJailMaxArgs);
  out.argv.clear();
  for (unsigned i = 0; i < argc; i++) {
    std::string a;
    if (auto e = requireStringField(body, "argv" + std::to_string(i), a); !e.empty()) return e;
    out.argv.push_back(std::move(a));
  }
  return "";
}

std::string parseSignalJail(const std::string &body,
                            PrivOpsPure::SignalJailReq &out) {
  if (auto e = requireUnsignedField(body, "jid", out.jid); !e.empty()) return e;
  if (auto e = requireStringField(body, "signal", out.signal); !e.empty()) return e;
  return "";
}

// 1.1.63
std::string parseMountTmpfs(const std::string &body,
                            PrivOpsPure::MountTmpfsReq &out) {
  if (auto e = requireStringField(body, "target", out.target); !e.empty()) return e;
  extractStringField(body, "size", out.size);
  extractStringField(body, "uid",  out.uid);
  extractStringField(body, "gid",  out.gid);
  extractStringField(body, "mode", out.mode);
  return "";
}

// 1.1.76
std::string parseMountDevfs(const std::string &body,
                            PrivOpsPure::MountDevfsReq &out) {
  return requireStringField(body, "target", out.target);
}

std::string formatMountDevfsSuccess(const std::string &target) {
  std::ostringstream o;
  o << "{\"mounted\":true,\"target\":\"" << JsonPure::escape(target) << "\"}";
  return o.str();
}

std::string formatMountTmpfsSuccess(const std::string &target) {
  std::ostringstream o;
  o << "{\"mounted\":true,\"target\":\"" << JsonPure::escape(target) << "\"}";
  return o.str();
}

// 1.1.62
std::string parseApplyDevfsRules(const std::string &body,
                                 PrivOpsPure::ApplyDevfsRulesReq &out) {
  if (auto e = requireStringField(body, "mount_path", out.mountPath); !e.empty()) return e;
  if (auto e = requireUnsignedField(body, "ruleset", out.ruleset); !e.empty()) return e;
  unsigned argc = 0;
  if (auto e = requireUnsignedField(body, "argc", argc); !e.empty()) return e;
  if (argc == 0) return "field 'argc' must be >= 1";
  if (argc > PrivOpsPure::kApplyDevfsRulesMaxRules)
    return "field 'argc' exceeds " + std::to_string(PrivOpsPure::kApplyDevfsRulesMaxRules);
  out.rules.clear();
  for (unsigned i = 0; i < argc; i++) {
    std::string r;
    if (auto e = requireStringField(body, "rule" + std::to_string(i), r); !e.empty()) return e;
    out.rules.push_back(std::move(r));
  }
  return "";
}

// --- Verb routing helper ---

PrivOpsPure::Verb parseVerbFromPath(const std::string &path) {
  // Match "/api/v1/privops/<verb>" exactly (no trailing slash, no
  // query string). Reject anything else.
  static const std::string prefix = "/api/v1/privops/";
  if (path.compare(0, prefix.size(), prefix) != 0)
    return PrivOpsPure::Verb::Unknown;
  std::string verb = path.substr(prefix.size());
  if (verb.empty() || verb.find('/') != std::string::npos)
    return PrivOpsPure::Verb::Unknown;
  return PrivOpsPure::parseVerb(verb);
}

// --- Response body builders ---
//
// We keep these tiny so the daemon route handler in 0.9.1 doesn't
// need to know about JSON escaping rules. The error string is
// passed through as-is — callers must have already stripped any
// double quotes from validator output (they don't produce any
// today, but a future validator that did would need to escape).

namespace {

// Conservative escape: backslash + double-quote. Tab/newline are
// rejected outright since validators never produce them. Same
// shape as the audit_pure escape but inlined to avoid pulling in
// audit_pure.h here.
// 1.1.51: delegate to the one JSON escaper (JsonPure) — this copy passed
// control bytes other than \n \r \t through raw, producing invalid JSON.
std::string escape(const std::string &s) {
  return JsonPure::escape(s);
}

} // anon

std::string formatNotImplemented(PrivOpsPure::Verb v) {
  std::ostringstream o;
  o << "{\"error\":\"verb '" << PrivOpsPure::verbName(v)
    << "' not yet implemented (handler lands in a 0.9.x release)\"}";
  return o.str();
}

std::string formatParseError(const std::string &reason) {
  return std::string("{\"error\":\"parse: ") + escape(reason) + "\"}";
}

std::string formatValidateError(const std::string &reason) {
  return std::string("{\"error\":\"validate: ") + escape(reason) + "\"}";
}

// --- Combined parse + validate helper ---

namespace {

// Each block: parse(body, req) -> validate(req) -> dispatch(501).
//
// The repetition reflects the per-verb request-struct types — a
// std::variant or template approach would compress the source but
// drag in machinery the rest of the codebase doesn't use. The
// dispatcher disappears as handlers land verb-by-verb in 0.9.2..0.9.7.

template <typename Req,
          typename Parser,
          typename Validator>
DispatchResult runVerb(const std::string &body,
                       PrivOpsPure::Verb v,
                       Parser parse,
                       Validator validate) {
  Req r;
  std::string e = parse(body, r);
  if (!e.empty()) return {400, formatParseError(e)};
  e = validate(r);
  if (!e.empty()) return {400, formatValidateError(e)};
  return {501, formatNotImplemented(v)};
}

} // anon

// --- Per-verb success/error builders ---

std::string redactForeignPaths(const std::string &text,
                               const std::vector<std::string> &keepPrefixes) {
  static const char *const kSystemDirs[] = {
    "/sbin", "/bin", "/usr/sbin", "/usr/bin", "/usr/local/sbin", "/usr/local/bin",
  };
  auto under = [](const std::string &p, const std::string &prefix) {
    if (prefix.empty() || prefix[0] != '/') return false;
    std::string pre = prefix;
    while (pre.size() > 1 && pre.back() == '/') pre.pop_back();
    if (pre == "/") return true;
    return p == pre || (p.size() > pre.size() && p.compare(0, pre.size(), pre) == 0
                        && p[pre.size()] == '/');
  };
  auto startsPath = [](char prev) {
    return prev == ' ' || prev == '\t' || prev == '\'' || prev == '"' || prev == '('
        || prev == '=' || prev == ',' || prev == '[';
  };
  auto endsPath = [](char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\'' || c == '"'
        || c == ')' || c == ',' || c == ';' || c == ':' || c == ']' || c == '\\';
  };
  std::string out;
  out.reserve(text.size());
  size_t i = 0;
  while (i < text.size()) {
    if (text[i] == '/' && (i == 0 || startsPath(text[i - 1]))) {
      size_t j = i;
      while (j < text.size() && !endsPath(text[j])) j++;
      std::string p = text.substr(i, j - i);
      bool keep = false;
      for (const auto &k : keepPrefixes) if (under(p, k)) { keep = true; break; }
      if (!keep)
        for (const char *d : kSystemDirs) if (under(p, d)) { keep = true; break; }
      out += keep ? p : std::string("<path>");
      i = j;
      continue;
    }
    out += text[i++];
  }
  return out;
}

// 1.1.143
std::map<std::string, std::string> fieldsAroundVerb(const std::string &body) {
  std::map<std::string, std::string> out;
  for (const char *key : {"name", "path", "ifname", "mount_path"}) {
    std::string v;
    if (extractStringField(body, key, v) == kPresent) out[key] = v;
  }
  unsigned ruleset = 0;
  if (extractUnsignedField(body, "ruleset", ruleset) == kPresent)
    out["ruleset"] = std::to_string(ruleset);
  return out;
}

std::string formatHandlerError(const std::string &kind,
                               const std::string &reason) {
  std::ostringstream o;
  o << "{\"error\":\"" << escape(kind) << ": " << escape(reason) << "\"}";
  return o.str();
}

std::string formatSetRctlSuccess(long jid,
                                 const std::string &key,
                                 const std::string &rawValue) {
  std::ostringstream o;
  o << "{\"set\":true"
    << ",\"jid\":" << jid
    << ",\"key\":\"" << escape(key) << "\""
    << ",\"value\":\"" << escape(rawValue) << "\""
    << "}";
  return o.str();
}

std::string formatClearRctlSuccess(long jid, const std::string &key) {
  std::ostringstream o;
  o << "{\"cleared\":true"
    << ",\"jid\":" << jid
    << ",\"key\":\"" << escape(key) << "\""
    << "}";
  return o.str();
}

std::string formatAttachZfsSuccess(long jid, const std::string &dataset) {
  std::ostringstream o;
  o << "{\"attached\":true"
    << ",\"jid\":" << jid
    << ",\"dataset\":\"" << escape(dataset) << "\""
    << "}";
  return o.str();
}

std::string formatDetachZfsSuccess(long jid, const std::string &dataset) {
  std::ostringstream o;
  o << "{\"detached\":true"
    << ",\"jid\":" << jid
    << ",\"dataset\":\"" << escape(dataset) << "\""
    << "}";
  return o.str();
}

std::string formatMountNullfsSuccess(const std::string &source,
                                     const std::string &target,
                                     bool readOnly) {
  std::ostringstream o;
  o << "{\"mounted\":true"
    << ",\"source\":\"" << escape(source) << "\""
    << ",\"target\":\"" << escape(target) << "\""
    << ",\"read_only\":" << (readOnly ? "true" : "false")
    << "}";
  return o.str();
}

std::string formatUnmountNullfsSuccess(const std::string &target) {
  std::ostringstream o;
  o << "{\"unmounted\":true"
    << ",\"target\":\"" << escape(target) << "\""
    << "}";
  return o.str();
}

std::string formatConfigureIfaceSuccess(long jid,
                                        const std::string &ifname,
                                        const std::string &bridge,
                                        const std::string &ipv4Cidr,
                                        const std::string &ipv6Cidr,
                                        const std::string &macAddr) {
  std::ostringstream o;
  o << "{\"configured\":true"
    << ",\"jid\":" << jid
    << ",\"ifname\":\"" << escape(ifname) << "\""
    << ",\"bridge\":\"" << escape(bridge) << "\""
    << ",\"ipv4_cidr\":\"" << escape(ipv4Cidr) << "\""
    << ",\"ipv6_cidr\":\"" << escape(ipv6Cidr) << "\""
    << ",\"mac_addr\":\"" << escape(macAddr) << "\""
    << "}";
  return o.str();
}

std::string formatTeardownIfaceSuccess(const std::string &ifname) {
  std::ostringstream o;
  o << "{\"destroyed\":true"
    << ",\"ifname\":\"" << escape(ifname) << "\""
    << "}";
  return o.str();
}

std::string formatAddPfRuleSuccess(const std::string &anchor,
                                   const std::string &ruleText) {
  std::ostringstream o;
  o << "{\"loaded\":true"
    << ",\"anchor\":\"" << escape(anchor) << "\""
    << ",\"rule\":\"" << escape(ruleText) << "\""
    << "}";
  return o.str();
}

std::string formatRemovePfRuleSuccess(const std::string &anchor) {
  std::ostringstream o;
  o << "{\"flushed_anchor\":true"
    << ",\"anchor\":\"" << escape(anchor) << "\""
    << "}";
  return o.str();
}

std::string formatAddIpfwRuleSuccess(unsigned set, unsigned number,
                                     const std::string &action,
                                     const std::string &body) {
  std::ostringstream o;
  o << "{\"added\":true"
    << ",\"set\":" << set
    << ",\"number\":" << number
    << ",\"action\":\"" << escape(action) << "\""
    << ",\"body\":\"" << escape(body) << "\""
    << "}";
  return o.str();
}

std::string formatRemoveIpfwRuleSuccess(unsigned set, unsigned number) {
  std::ostringstream o;
  o << "{\"removed\":true"
    << ",\"set\":" << set
    << ",\"number\":" << number
    << "}";
  return o.str();
}

std::string formatCreateJailSuccess(const std::string &name,
                                    const std::string &path) {
  std::ostringstream o;
  o << "{\"created\":true"
    << ",\"name\":\"" << escape(name) << "\""
    << ",\"path\":\"" << escape(path) << "\""
    << "}";
  return o.str();
}

std::string formatDestroyJailSuccess(const std::string &name) {
  std::ostringstream o;
  o << "{\"destroyed\":true"
    << ",\"name\":\"" << escape(name) << "\""
    << "}";
  return o.str();
}

std::string formatSetIfaceUpSuccess(const std::string &ifname) {
  std::ostringstream o;
  o << "{\"up\":true"
    << ",\"ifname\":\"" << escape(ifname) << "\""
    << "}";
  return o.str();
}

std::string formatDisableIfaceOffloadSuccess(const std::string &ifname) {
  std::ostringstream o;
  o << "{\"offload_disabled\":true"
    << ",\"ifname\":\"" << escape(ifname) << "\""
    << "}";
  return o.str();
}

std::string formatBridgeAddMemberSuccess(const std::string &bridge,
                                         const std::string &member) {
  std::ostringstream o;
  o << "{\"added\":true"
    << ",\"bridge\":\"" << escape(bridge) << "\""
    << ",\"member\":\"" << escape(member) << "\""
    << "}";
  return o.str();
}

std::string formatBridgeDelMemberSuccess(const std::string &bridge,
                                         const std::string &member) {
  std::ostringstream o;
  o << "{\"removed\":true"
    << ",\"bridge\":\"" << escape(bridge) << "\""
    << ",\"member\":\"" << escape(member) << "\""
    << "}";
  return o.str();
}

std::string formatSetIfaceInetAddrSuccess(const std::string &ifname,
                                          const std::string &addr,
                                          unsigned prefixLen) {
  std::ostringstream o;
  o << "{\"set\":true"
    << ",\"ifname\":\"" << escape(ifname) << "\""
    << ",\"addr\":\"" << escape(addr) << "\""
    << ",\"prefix_len\":" << prefixLen
    << "}";
  return o.str();
}

std::string formatEnsureUserRootSuccess(uint32_t uid, const std::string &path) {
  std::ostringstream o;
  o << "{\"ensured\":true,\"uid\":" << uid
    << ",\"path\":\"" << escape(path) << "\"}";
  return o.str();
}

std::string formatCreateEpairSuccess(const std::string &ifaceA,
                                     const std::string &ifaceB) {
  std::ostringstream o;
  o << "{\"created\":true"
    << ",\"a\":\"" << escape(ifaceA) << "\""
    << ",\"b\":\"" << escape(ifaceB) << "\""
    << "}";
  return o.str();
}

std::string formatSetLoginclassRctlSuccess(const std::string &loginclass,
                                           const std::string &key,
                                           const std::string &rawValue) {
  std::ostringstream o;
  o << "{\"set\":true"
    << ",\"loginclass\":\"" << escape(loginclass) << "\""
    << ",\"key\":\"" << escape(key) << "\""
    << ",\"value\":\"" << escape(rawValue) << "\""
    << "}";
  return o.str();
}

std::string formatClearLoginclassRctlSuccess(const std::string &loginclass,
                                             const std::string &key) {
  std::ostringstream o;
  o << "{\"cleared\":true"
    << ",\"loginclass\":\"" << escape(loginclass) << "\""
    << ",\"key\":\"" << escape(key) << "\""
    << "}";
  return o.str();
}

std::string formatReclaimIfaceFromVnetSuccess(const std::string &ifname,
                                              const std::string &jailName) {
  std::ostringstream o;
  o << "{\"reclaimed\":true"
    << ",\"ifname\":\"" << escape(ifname) << "\""
    << ",\"jail_name\":\"" << escape(jailName) << "\""
    << "}";
  return o.str();
}

std::string formatFlushPfAnchorSuccess(const std::string &anchor) {
  std::ostringstream o;
  o << "{\"flushed\":true"
    << ",\"anchor\":\"" << escape(anchor) << "\""
    << "}";
  return o.str();
}

std::string formatQueryJailRctlSuccess(unsigned jid,
                                       const std::string &output) {
  std::ostringstream o;
  o << "{\"jid\":" << jid
    << ",\"output\":\"" << escape(output) << "\""
    << "}";
  return o.str();
}

std::string formatConfigureIpfwNatSuccess(unsigned number) {
  std::ostringstream o;
  o << "{\"configured\":true"
    << ",\"number\":" << number
    << "}";
  return o.str();
}

std::string formatSetJailCpusetSuccess(unsigned jid,
                                       const std::string &cpuset) {
  std::ostringstream o;
  o << "{\"bound\":true"
    << ",\"jid\":" << jid
    << ",\"cpuset\":\"" << escape(cpuset) << "\""
    << "}";
  return o.str();
}

std::string formatApplyDevfsRulesetSuccess(const std::string &mountPath,
                                           unsigned ruleset) {
  std::ostringstream o;
  o << "{\"applied\":true"
    << ",\"mount_path\":\"" << escape(mountPath) << "\""
    << ",\"ruleset\":" << ruleset
    << "}";
  return o.str();
}

std::string formatAddDevfsUnhideRuleSuccess(const std::string &mountPath,
                                            const std::string &pathPattern) {
  std::ostringstream o;
  o << "{\"added\":true"
    << ",\"mount_path\":\"" << escape(mountPath) << "\""
    << ",\"path_pattern\":\"" << escape(pathPattern) << "\""
    << "}";
  return o.str();
}

std::string formatApplyDevfsRulesSuccess(const std::string &mountPath,
                                         unsigned ruleset, unsigned rules) {
  std::ostringstream o;
  o << "{\"applied\":true"
    << ",\"mount_path\":\"" << escape(mountPath) << "\""
    << ",\"ruleset\":" << ruleset
    << ",\"rules\":" << rules
    << "}";
  return o.str();
}

std::string formatSetIfaceMacSuccess(const std::string &ifname, const std::string &mac) {
  std::ostringstream o;
  o << "{\"set\":true,\"ifname\":\"" << escape(ifname)
    << "\",\"mac\":\"" << escape(mac) << "\"}";
  return o.str();
}

std::string formatDeleteIpfwNatSuccess(unsigned number) {
  std::ostringstream o;
  o << "{\"deleted\":true,\"number\":" << number << "}";
  return o.str();
}

std::string formatCreateBridgeSuccess(const std::string &name) {
  std::ostringstream o;
  o << "{\"created\":true,\"name\":\"" << escape(name) << "\"}";
  return o.str();
}

std::string formatAcquireFwLeaseSuccess(unsigned jid, int slot,
                                        unsigned fwd4Users, unsigned fwd6Users,
                                        unsigned natUsers) {
  std::ostringstream o;
  o << "{\"jid\":" << jid << ",\"slot\":" << slot
    << ",\"fwd4_users\":" << fwd4Users << ",\"fwd6_users\":" << fwd6Users
    << ",\"nat_users\":" << natUsers << "}";
  return o.str();
}

std::string formatReleaseFwLeaseSuccess(unsigned jid, bool released,
                                        unsigned fwd4Users, unsigned fwd6Users,
                                        unsigned natUsers) {
  std::ostringstream o;
  o << "{\"jid\":" << jid << ",\"released\":" << (released ? "true" : "false")
    << ",\"fwd4_users\":" << fwd4Users << ",\"fwd6_users\":" << fwd6Users
    << ",\"nat_users\":" << natUsers << "}";
  return o.str();
}

std::string formatSetJailFwSuccess(unsigned jid, int slot, const std::vector<unsigned> &rules) {
  std::ostringstream o;
  o << "{\"jid\":" << jid << ",\"slot\":" << slot << ",\"rules\":[";
  for (size_t i = 0; i < rules.size(); i++) o << (i ? "," : "") << rules[i];
  o << "]}";
  return o.str();
}

// 1.1.122
std::string formatSetJailPfSuccess(unsigned jid, const std::string &anchor, unsigned lines) {
  std::ostringstream o;
  o << "{\"jid\":" << jid << ",\"anchor\":\"" << anchor << "\",\"lines\":" << lines << "}";
  return o.str();
}

std::string formatExecInJailSuccess(unsigned jid, long pid) {
  std::ostringstream o;
  o << "{\"started\":true,\"jid\":" << jid << ",\"pid\":" << pid << "}";
  return o.str();
}

std::string formatSignalJailSuccess(unsigned jid, const std::string &signal) {
  std::ostringstream o;
  o << "{\"signalled\":true"
    << ",\"jid\":" << jid
    << ",\"signal\":\"" << escape(signal) << "\""
    << "}";
  return o.str();
}

DispatchResult parseValidateAndDispatch(PrivOpsPure::Verb v,
                                        const std::string &body) {
  using namespace PrivOpsPure;
  switch (v) {
    case Verb::CreateJail:
      // 1.1.86: validateCreateJail took a second (perUser) parameter;
      // the HTTP/admin wire transport is never per-user, so bind it off.
      return runVerb<CreateJailReq>(body, v, parseCreateJail,
                                    [](const CreateJailReq &r) { return validateCreateJail(r); });
    case Verb::DestroyJail:
      return runVerb<DestroyJailReq>(body, v, parseDestroyJail, validateDestroyJail);
    case Verb::MountNullfs:
      return runVerb<MountNullfsReq>(body, v, parseMountNullfs, validateMountNullfs);
    case Verb::UnmountNullfs:
      return runVerb<UnmountNullfsReq>(body, v, parseUnmountNullfs, validateUnmountNullfs);
    case Verb::SetRctl:
      return runVerb<SetRctlReq>(body, v, parseSetRctl, validateSetRctl);
    case Verb::ClearRctl:
      return runVerb<ClearRctlReq>(body, v, parseClearRctl, validateClearRctl);
    case Verb::AttachZfs:
      return runVerb<AttachZfsReq>(body, v, parseAttachZfs, validateAttachZfs);
    case Verb::DetachZfs:
      return runVerb<DetachZfsReq>(body, v, parseDetachZfs, validateDetachZfs);
    case Verb::ConfigureIface:
      // 1.1.135: validateConfigureIface took a second (perUser) param;
      // the HTTP/admin wire transport is never per-user.
      return runVerb<ConfigureIfaceReq>(body, v, parseConfigureIface,
                                        [](const ConfigureIfaceReq &r) { return validateConfigureIface(r); });
    case Verb::TeardownIface:
      return runVerb<TeardownIfaceReq>(body, v, parseTeardownIface, validateTeardownIface);
    case Verb::AddPfRule:
      return runVerb<AddPfRuleReq>(body, v, parseAddPfRule, validateAddPfRule);
    case Verb::RemovePfRule:
      return runVerb<RemovePfRuleReq>(body, v, parseRemovePfRule, validateRemovePfRule);
    case Verb::AddIpfwRule:
      return runVerb<AddIpfwRuleReq>(body, v, parseAddIpfwRule, validateAddIpfwRule);
    case Verb::RemoveIpfwRule:
      return runVerb<RemoveIpfwRuleReq>(body, v, parseRemoveIpfwRule, validateRemoveIpfwRule);
    case Verb::SetIfaceUp:
      return runVerb<SetIfaceUpReq>(body, v, parseSetIfaceUp, validateSetIfaceUp);
    case Verb::DisableIfaceOffload:
      return runVerb<DisableIfaceOffloadReq>(body, v, parseDisableIfaceOffload, validateDisableIfaceOffload);
    case Verb::BridgeAddMember:
      return runVerb<BridgeAddMemberReq>(body, v, parseBridgeAddMember, validateBridgeAddMember);
    case Verb::BridgeDelMember:
      return runVerb<BridgeDelMemberReq>(body, v, parseBridgeDelMember, validateBridgeDelMember);
    case Verb::SetIfaceInetAddr:
      // 1.1.86: validateSetIfaceInetAddr took a second (perUser) param;
      // the HTTP/admin wire transport is never per-user.
      return runVerb<SetIfaceInetAddrReq>(body, v, parseSetIfaceInetAddr,
                                          [](const SetIfaceInetAddrReq &r) { return validateSetIfaceInetAddr(r); });
    case Verb::CreateEpair:
      return runVerb<CreateEpairReq>(body, v, parseCreateEpair, validateCreateEpair);
    case Verb::EnsureUserRoot:
      // 1.1.39: the HTTP transport has no peer uid, so there is no
      // per-user root to ensure. parseValidateAndDispatch is the
      // 501 fallback table; the daemon's dispatchers handle the real
      // thing on the libnv path.
      return runVerb<EnsureUserRootReq>(body, v, parseEnsureUserRoot, validateEnsureUserRoot);
    case Verb::SetLoginclassRctl:
      return runVerb<SetLoginclassRctlReq>(body, v, parseSetLoginclassRctl, validateSetLoginclassRctl);
    case Verb::ClearLoginclassRctl:
      return runVerb<ClearLoginclassRctlReq>(body, v, parseClearLoginclassRctl, validateClearLoginclassRctl);
    case Verb::ReclaimIfaceFromVnet:
      return runVerb<ReclaimIfaceFromVnetReq>(body, v, parseReclaimIfaceFromVnet, validateReclaimIfaceFromVnet);
    case Verb::FlushPfAnchor:
      return runVerb<FlushPfAnchorReq>(body, v, parseFlushPfAnchor, validateFlushPfAnchor);
    case Verb::QueryJailRctl:
      return runVerb<QueryJailRctlReq>(body, v, parseQueryJailRctl, validateQueryJailRctl);
    case Verb::ConfigureIpfwNat:
      return runVerb<ConfigureIpfwNatReq>(body, v, parseConfigureIpfwNat, validateConfigureIpfwNat);
    case Verb::SetJailCpuset:
      return runVerb<SetJailCpusetReq>(body, v, parseSetJailCpuset, validateSetJailCpuset);
    case Verb::ApplyDevfsRuleset:
      return runVerb<ApplyDevfsRulesetReq>(body, v, parseApplyDevfsRuleset, validateApplyDevfsRuleset);
    case Verb::AddDevfsUnhideRule:
      return runVerb<AddDevfsUnhideRuleReq>(body, v, parseAddDevfsUnhideRule, validateAddDevfsUnhideRule);
    case Verb::SignalJail:
      return runVerb<SignalJailReq>(body, v, parseSignalJail, validateSignalJail);
    case Verb::ExecInJail:
      // 1.1.40: libnv-only (descriptor passing). The JSON parser exists
      // so the 501 table stays total; the daemon's HTTP dispatcher
      // refuses the verb with 400 before it gets here.
      return runVerb<ExecInJailReq>(body, v, parseExecInJail, validateExecInJail);
    case Verb::SetIfaceMac:
      // 1.1.133: validateSetIfaceMac took a second (perUser) param; the
      // HTTP/admin wire transport is never per-user.
      return runVerb<SetIfaceMacReq>(body, v, parseSetIfaceMac,
                                     [](const SetIfaceMacReq &r) { return validateSetIfaceMac(r); });
    case Verb::DeleteIpfwNat:
      return runVerb<DeleteIpfwNatReq>(body, v, parseDeleteIpfwNat, validateDeleteIpfwNat);
    case Verb::CreateBridge:
      return runVerb<CreateBridgeReq>(body, v, parseCreateBridge, validateCreateBridge);
    case Verb::AcquireFwLease:
      return runVerb<AcquireFwLeaseReq>(body, v, parseAcquireFwLease, validateAcquireFwLease);
    case Verb::SetJailFw:   // 1.1.121
      return runVerb<SetJailFwReq>(body, v, parseSetJailFw, validateSetJailFw);
    case Verb::SetJailPf:   // 1.1.122
      return runVerb<SetJailPfReq>(body, v, parseSetJailPf, validateSetJailPf);
    case Verb::ReleaseFwLease:
      return runVerb<ReleaseFwLeaseReq>(body, v, parseReleaseFwLease, validateReleaseFwLease);
    case Verb::ApplyDevfsRules:   // 1.1.62
      return runVerb<ApplyDevfsRulesReq>(body, v, parseApplyDevfsRules, validateApplyDevfsRules);
    case Verb::MountTmpfs:        // 1.1.63
      return runVerb<MountTmpfsReq>(body, v, parseMountTmpfs, validateMountTmpfs);
    case Verb::MountDevfs:        // 1.1.76
      return runVerb<MountDevfsReq>(body, v, parseMountDevfs, validateMountDevfs);
    case Verb::Unknown:
      break;
  }
  return {404, std::string("{\"error\":\"unknown privops verb\"}")};
}

} // namespace PrivOpsWirePure
