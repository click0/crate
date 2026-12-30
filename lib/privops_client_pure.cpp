// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "privops_client.h"

#include <cstdlib>
#include <string>

#include <sys/stat.h>
#include <unistd.h>   // 1.1.72: geteuid

//
// Pure half of privops_client (0.9.16, hotfix split from 0.9.15).
//
// Why split:
//   - 0.9.15 put builders + detection + sendRequest in one file
//     and added the file to TEST_LINK_SRCS so tests could see the
//     builders. On FreeBSD that pulled `<sys/nv.h>` symbols
//     (nvlist_send/recv etc.) into every test binary's link line.
//     The lite CI's `gmake build-unit-tests` step failed because
//     the test link didn't pull -lnv (nor explicit libc nvlist
//     deps depending on FreeBSD version). Linux unit tests passed
//     because the #else branch has no libnv refs.
//   - This file owns ONLY the pure pieces (no syscalls beyond
//     stat(2), no libnv): 14 verb builders + detectSocketPath +
//     stringification helpers. Goes into BOTH LIB_SRCS and
//     TEST_LINK_SRCS — tests see the builders, no libnv leak.
//   - Wire send (`sendRequest`) lives in lib/privops_client.cpp,
//     LIB_SRCS only. Tests can't call sendRequest directly any
//     more; the two send_returns_transport_error_* tests from
//     0.9.15 were dropped (the early-return path is uninteresting
//     and the post-connect path needs a real daemon to exercise).
//

namespace PrivOpsClient {

namespace {

// Hand-rolled itoa to keep the builders std::ostringstream-free
// (lighter test-binary build).
std::string toString(long n) {
  if (n == 0) return "0";
  bool neg = n < 0;
  unsigned long m = neg ? (unsigned long)(-n) : (unsigned long)n;
  std::string out;
  while (m > 0) {
    out.insert(out.begin(), char('0' + (m % 10)));
    m /= 10;
  }
  if (neg) out.insert(out.begin(), '-');
  return out;
}

std::string toString(unsigned u) {
  if (u == 0) return "0";
  std::string out;
  while (u > 0) {
    out.insert(out.begin(), char('0' + (u % 10)));
    u /= 10;
  }
  return out;
}

} // anon

// --- Detection ---

std::string chooseSocketPath(const char *env, bool defaultIsSocket, unsigned euid) {
  if (env && env[0] != '\0') return env;
  // 1.1.72: root does not pick the default socket up. It has the direct
  // (legacy) path for everything, and going through privops gave it the
  // per-user layout of uid 0 instead: ensure_user_root answers 400 to
  // peer uid 0, so every root `crate run` — crated's own HTTP and
  // control-socket starts included — died as soon as crated listened on
  // the default path.
  if (euid == 0) return "";
  return defaultIsSocket ? kDefaultSocketPath : "";
}

std::string detectSocketPath() {
  const char *env = ::getenv("CRATE_PRIVOPS_SOCKET");
  struct stat st;
  const bool isSock = ::stat(kDefaultSocketPath, &st) == 0 && S_ISSOCK(st.st_mode);
  return chooseSocketPath(env, isSock, (unsigned)::geteuid());
}

// --- Pure builders ---

PrivOpsNvPure::FieldMap buildSetRctl(long jid,
                                     const std::string &key,
                                     const std::string &rawValue) {
  return {
    {"verb", "set_rctl"},
    {"jid", toString(jid)},
    {"key", key},
    {"value", rawValue},
  };
}

PrivOpsNvPure::FieldMap buildClearRctl(long jid, const std::string &key) {
  return {
    {"verb", "clear_rctl"},
    {"jid", toString(jid)},
    {"key", key},
  };
}

PrivOpsNvPure::FieldMap buildAttachZfs(long jid,
                                       const std::string &dataset) {
  return {
    {"verb", "attach_zfs"},
    {"jid", toString(jid)},
    {"dataset", dataset},
  };
}

PrivOpsNvPure::FieldMap buildDetachZfs(long jid,
                                       const std::string &dataset) {
  return {
    {"verb", "detach_zfs"},
    {"jid", toString(jid)},
    {"dataset", dataset},
  };
}

PrivOpsNvPure::FieldMap buildMountNullfs(const std::string &source,
                                         const std::string &target,
                                         bool readOnly) {
  return {
    {"verb", "mount_nullfs"},
    {"source", source},
    {"target", target},
    {"read_only", readOnly ? "true" : "false"},
  };
}

PrivOpsNvPure::FieldMap buildUnmountNullfs(const std::string &target,
                                           bool force) {
  return {
    {"verb", "unmount_nullfs"},
    {"target", target},
    {"force", force ? "true" : "false"},
  };
}

PrivOpsNvPure::FieldMap buildMountTmpfs(const std::string &target,
                                        const std::vector<std::pair<std::string, std::string>> &params) {
  PrivOpsNvPure::FieldMap m = {
    {"verb", "mount_tmpfs"},
    {"target", target},
  };
  for (const auto &kv : params)
    if (kv.first == "size" || kv.first == "uid" || kv.first == "gid" || kv.first == "mode")
      m[kv.first] = kv.second;
  return m;
}

// 1.1.76
PrivOpsNvPure::FieldMap buildMountDevfs(const std::string &target) {
  return {
    {"verb", "mount_devfs"},
    {"target", target},
  };
}

PrivOpsNvPure::FieldMap buildConfigureIface(long jid,
                                            const std::string &ifname,
                                            const std::string &bridge,
                                            const std::string &ipv4Cidr,
                                            const std::string &ipv6Cidr,
                                            const std::string &macAddr) {
  return {
    {"verb", "configure_iface"},
    {"jid", toString(jid)},
    {"ifname", ifname},
    {"bridge", bridge},
    {"ipv4_cidr", ipv4Cidr},
    {"ipv6_cidr", ipv6Cidr},
    {"mac_addr", macAddr},
  };
}

PrivOpsNvPure::FieldMap buildTeardownIface(const std::string &ifname) {
  return {
    {"verb", "teardown_iface"},
    {"ifname", ifname},
  };
}

PrivOpsNvPure::FieldMap buildAddPfRule(const std::string &anchor,
                                       const std::string &ruleText) {
  return {
    {"verb", "add_pf_rule"},
    {"anchor", anchor},
    {"rule", ruleText},
  };
}

PrivOpsNvPure::FieldMap buildRemovePfRule(const std::string &anchor,
                                          const std::string &ruleText) {
  return {
    {"verb", "remove_pf_rule"},
    {"anchor", anchor},
    {"rule", ruleText},
  };
}

PrivOpsNvPure::FieldMap buildAddIpfwRule(unsigned set, unsigned number,
                                         const std::string &action,
                                         const std::string &body) {
  return {
    {"verb", "add_ipfw_rule"},
    {"set", toString(set)},
    {"number", toString(number)},
    {"action", action},
    {"body", body},
  };
}

PrivOpsNvPure::FieldMap buildRemoveIpfwRule(unsigned set, unsigned number) {
  return {
    {"verb", "remove_ipfw_rule"},
    {"set", toString(set)},
    {"number", toString(number)},
  };
}

PrivOpsNvPure::FieldMap buildCreateJail(const std::string &name,
                                        const std::string &path,
                                        const std::string &hostname,
                                        bool vnet,
                                        const std::string &parameters) {
  return {
    {"verb", "create_jail"},
    {"name", name},
    {"path", path},
    {"hostname", hostname},
    {"vnet", vnet ? "true" : "false"},
    {"parameters", parameters},
  };
}

PrivOpsNvPure::FieldMap buildDestroyJail(const std::string &name, bool force) {
  return {
    {"verb", "destroy_jail"},
    {"name", name},
    {"force", force ? "true" : "false"},
  };
}

PrivOpsNvPure::FieldMap buildSetIfaceUp(const std::string &ifname) {
  return {
    {"verb", "set_iface_up"},
    {"ifname", ifname},
  };
}

PrivOpsNvPure::FieldMap buildDisableIfaceOffload(const std::string &ifname) {
  return {
    {"verb", "disable_iface_offload"},
    {"ifname", ifname},
  };
}

PrivOpsNvPure::FieldMap buildBridgeAddMember(const std::string &bridge,
                                              const std::string &member) {
  return {
    {"verb", "bridge_add_member"},
    {"bridge", bridge},
    {"member", member},
  };
}

PrivOpsNvPure::FieldMap buildBridgeDelMember(const std::string &bridge,
                                              const std::string &member) {
  return {
    {"verb", "bridge_del_member"},
    {"bridge", bridge},
    {"member", member},
  };
}

PrivOpsNvPure::FieldMap buildSetIfaceInetAddr(const std::string &ifname,
                                              const std::string &addr,
                                              unsigned prefixLen,
                                              bool inet6) {
  PrivOpsNvPure::FieldMap m = {
    {"verb", "set_iface_inet_addr"},
    {"ifname", ifname},
    {"addr", addr},
    {"prefix_len", toString(prefixLen)},
  };
  if (inet6) m["inet6"] = "true";   // 1.1.57
  return m;
}

PrivOpsNvPure::FieldMap buildCreateEpair(unsigned runPid) {
  return {
    {"verb", "create_epair"},
    {"run_pid", std::to_string(runPid)},   // 1.1.150
  };
}

PrivOpsNvPure::FieldMap buildEnsureUserRoot() {
  return {
    {"verb", "ensure_user_root"},
  };
}

PrivOpsNvPure::FieldMap buildSetLoginclassRctl(const std::string &loginclass,
                                                const std::string &key,
                                                const std::string &rawValue) {
  return {
    {"verb", "set_loginclass_rctl"},
    {"loginclass", loginclass},
    {"key", key},
    {"value", rawValue},
  };
}

PrivOpsNvPure::FieldMap buildClearLoginclassRctl(const std::string &loginclass,
                                                  const std::string &key) {
  return {
    {"verb", "clear_loginclass_rctl"},
    {"loginclass", loginclass},
    {"key", key},
  };
}

PrivOpsNvPure::FieldMap buildReclaimIfaceFromVnet(const std::string &ifname,
                                                   const std::string &jailName) {
  return {
    {"verb", "reclaim_iface_from_vnet"},
    {"ifname", ifname},
    {"jail_name", jailName},
  };
}

PrivOpsNvPure::FieldMap buildFlushPfAnchor(const std::string &anchor) {
  return {
    {"verb", "flush_pf_anchor"},
    {"anchor", anchor},
  };
}

PrivOpsNvPure::FieldMap buildQueryJailRctl(unsigned jid, bool limits, bool exact) {
  PrivOpsNvPure::FieldMap m = {
    {"verb", "query_jail_rctl"},
    {"jid", std::to_string(jid)},
  };
  if (limits) m["limits"] = "true";   // 1.1.41
  if (limits && exact) m["exact"] = "true";   // 1.1.175
  return m;
}

PrivOpsNvPure::FieldMap buildSetIfaceMac(const std::string &ifname,
                                         const std::string &mac) {
  return {
    {"verb", "set_iface_mac"},
    {"ifname", ifname},
    {"mac", mac},
  };
}

PrivOpsNvPure::FieldMap buildDeleteIpfwNat(unsigned number) {
  return {
    {"verb", "delete_ipfw_nat"},
    {"number", std::to_string(number)},
  };
}

PrivOpsNvPure::FieldMap buildCreateBridge(const std::string &name, bool poolGateway) {
  PrivOpsNvPure::FieldMap m = {
    {"verb", "create_bridge"},
    {"name", name},
  };
  if (poolGateway) m["pool_gateway"] = "true";   // 1.1.82
  return m;
}

// --- 1.1.57 ---

PrivOpsNvPure::FieldMap buildAcquireFwLease(unsigned jid, bool slot, bool fwd4, bool fwd6,
                                            bool bridgePfil) {
  PrivOpsNvPure::FieldMap m = {
    {"verb", "acquire_fw_lease"},
    {"jid", toString(jid)},
  };
  if (slot) m["slot"] = "true";
  if (fwd4) m["fwd4"] = "true";
  if (fwd6) m["fwd6"] = "true";
  if (bridgePfil) m["bridge_pfil"] = "true";   // 1.1.85
  return m;
}

PrivOpsNvPure::FieldMap buildReleaseFwLease(unsigned jid) {
  return {
    {"verb", "release_fw_lease"},
    {"jid", toString(jid)},
  };
}

// --- 1.1.121 ---

PrivOpsNvPure::FieldMap buildSetJailFw(const PrivOpsPure::SetJailFwReq &r) {
  PrivOpsNvPure::FieldMap m = {
    {"verb", "set_jail_fw"},
    {"jid", toString(r.jid)},
    {"kind", r.kind},
  };
  if (!r.epair.empty()) m["epair"] = r.epair;
  if (!r.jailIp.empty()) m["jail_ip"] = r.jailIp;
  if (!r.inbound.empty()) m["inbound"] = r.inbound;
  if (r.outbound) m["outbound"] = "true";
  if (r.outDns) m["out_dns"] = "true";
  if (r.outHost) m["out_host"] = "true";
  if (r.outLan) m["out_lan"] = "true";
  if (r.noWan) m["no_wan"] = "true";   // 1.1.149
  if (r.ipv6) m["ipv6"] = "true";
  return m;
}

// 1.1.122
PrivOpsNvPure::FieldMap buildSetJailPf(const PrivOpsPure::SetJailPfReq &r) {
  PrivOpsNvPure::FieldMap m = {
    {"verb", "set_jail_pf"},
    {"jid", toString(r.jid)},
  };
  if (!r.snatIp.empty()) m["snat_ip"] = r.snatIp;
  if (!r.nat66Epair.empty()) m["nat66_epair"] = r.nat66Epair;
  if (r.nat66Out) m["nat66_out"] = "true";
  if (!r.nat66To.empty()) m["nat66_to"] = r.nat66To;   // 1.1.177
  if (!r.rdr6.empty()) m["rdr6"] = r.rdr6;
  if (!r.ifaces.empty()) m["ifaces"] = r.ifaces;
  if (!r.blockIp.empty()) m["block_ip"] = r.blockIp;
  if (!r.allowTcp.empty()) m["allow_tcp"] = r.allowTcp;
  if (!r.allowUdp.empty()) m["allow_udp"] = r.allowUdp;
  if (!r.policyDefault.empty()) m["default"] = r.policyDefault;
  if (r.dhcp) m["dhcp"] = "true";
  return m;
}

PrivOpsNvPure::FieldMap buildConfigureIpfwNat(unsigned number,
                                               const std::string &config) {
  return {
    {"verb", "configure_ipfw_nat"},
    {"number", std::to_string(number)},
    {"config", config},
  };
}

PrivOpsNvPure::FieldMap buildSetJailCpuset(unsigned jid,
                                            const std::string &cpuset) {
  return {
    {"verb", "set_jail_cpuset"},
    {"jid", std::to_string(jid)},
    {"cpuset", cpuset},
  };
}

PrivOpsNvPure::FieldMap buildApplyDevfsRuleset(const std::string &mountPath,
                                                unsigned ruleset) {
  return {
    {"verb", "apply_devfs_ruleset"},
    {"mount_path", mountPath},
    {"ruleset", std::to_string(ruleset)},
  };
}

PrivOpsNvPure::FieldMap buildAddDevfsUnhideRule(const std::string &mountPath,
                                                 const std::string &pathPattern) {
  return {
    {"verb", "add_devfs_unhide_rule"},
    {"mount_path", mountPath},
    {"path_pattern", pathPattern},
  };
}

PrivOpsNvPure::FieldMap buildApplyDevfsRules(const std::string &mountPath,
                                              unsigned ruleset,
                                              const std::vector<std::string> &rules) {
  PrivOpsNvPure::FieldMap m = {
    {"verb", "apply_devfs_rules"},
    {"mount_path", mountPath},
    {"ruleset", std::to_string(ruleset)},
    {"argc", std::to_string(rules.size())},
  };
  for (size_t i = 0; i < rules.size(); i++)
    m["rule" + std::to_string(i)] = rules[i];
  return m;
}

PrivOpsNvPure::FieldMap buildSignalJail(unsigned jid,
                                         const std::string &signal) {
  return {
    {"verb", "signal_jail"},
    {"jid", std::to_string(jid)},
    {"signal", signal},
  };
}

PrivOpsNvPure::FieldMap buildExecInJail(unsigned jid,
                                         const std::string &user,
                                         const std::vector<std::string> &argv,
                                         const std::string &term,
                                         const std::string &lang,
                                         const PasswdPure::JailDisplayEnv &display) {
  PrivOpsNvPure::FieldMap m = {
    {"verb", "exec_in_jail"},
    {"jid", std::to_string(jid)},
    {"argc", std::to_string(argv.size())},
  };
  if (!user.empty()) m["user"] = user;
  if (!term.empty()) m["term"] = term;
  // 1.1.78: a LANG the daemon would refuse is left out rather than sent
  // (it comes from the operator's environment, not from a spec)
  if (PasswdPure::validLocaleName(lang)) m["lang"] = lang;
  if (!display.display.empty())        m["display"] = display.display;
  if (!display.xauthority.empty())     m["xauthority"] = display.xauthority;
  if (!display.waylandDisplay.empty()) m["wayland_display"] = display.waylandDisplay;
  if (!display.xdgRuntimeDir.empty())  m["xdg_runtime_dir"] = display.xdgRuntimeDir;
  for (size_t i = 0; i < argv.size(); i++)
    m["argv" + std::to_string(i)] = argv[i];
  return m;
}

} // namespace PrivOpsClient
