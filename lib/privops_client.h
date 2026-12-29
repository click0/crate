// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#pragma once

//
// Client-side helpers for the libnv privops transport
// (0.9.15, rootless track).
//
// 0.9.14 added the daemon-side listener that accepts nvlist
// privops requests over /var/run/crate/crated-privops.sock and
// dispatches via getpeereid-extracted operator uid. This module
// is the *client* counterpart that crate(1) uses to actually
// send those requests.
//
// Architecture:
//
//   crate retune --rctl pcpu=20 myjail
//     │
//     ├─ legacy path (default): exec rctl(8) directly (needs root,
//     │  uses setuid bit) — UNCHANGED in 0.9.15
//     │
//     └─ privops path (opt-in, NEW): if a usable privops socket
//        is detected, build a FieldMap, connect, send nvlist,
//        parse response. Operator's uid is captured server-side
//        via getpeereid. crate(1) doesn't need root for this
//        path.
//
// Detection: env var CRATE_PRIVOPS_SOCKET takes priority; else
// the well-known path /var/run/crate/crated-privops.sock if it
// exists; else "" (no socket — fall back to legacy exec).
//
// Pure split: this module owns both the testable request-builder
// surface (FieldMap construction) and the impure send/recv
// (FreeBSD-only). Linux dev/CI builds compile the request
// builders + tests; the wire send/recv is #ifdef'd out.
//

#include "privops_nv_pure.h"

#include <string>
#include <vector>

namespace PrivOpsClient {

// --- Detection ---

// Resolve the socket path crate(1) should use:
//   1. $CRATE_PRIVOPS_SOCKET if non-empty
//   2. /var/run/crate/crated-privops.sock if it exists (S_IFSOCK) and
//      the caller is not root (1.1.72: root keeps the direct path)
//   3. "" otherwise
//
// Empty return signals "fall back to legacy exec path".
// The detection is side-effect-free except for one stat(2);
// callers cache the result.
std::string detectSocketPath();

constexpr const char *kDefaultSocketPath = "/var/run/crate/crated-privops.sock";

// 1.1.72: the decision behind detectSocketPath, without the stat and
// the getenv — `env` is $CRATE_PRIVOPS_SOCKET (may be null).
std::string chooseSocketPath(const char *env, bool defaultIsSocket, unsigned euid);

// --- Pure request builders ---
//
// Construct the FieldMap that the daemon-side listener walks. One
// builder per privops verb; tests pin down the field set so a
// future verb signature change can't drift between the two
// transports.
//
// Caller fills `out` by overwriting; never partial-fill on error
// because pure builders don't fail (validation lives in
// PrivOpsPure::validate*, called daemon-side after parse).

PrivOpsNvPure::FieldMap buildSetRctl(long jid,
                                     const std::string &key,
                                     const std::string &rawValue);

PrivOpsNvPure::FieldMap buildClearRctl(long jid,
                                       const std::string &key);

PrivOpsNvPure::FieldMap buildAttachZfs(long jid,
                                       const std::string &dataset);
PrivOpsNvPure::FieldMap buildDetachZfs(long jid,
                                       const std::string &dataset);

PrivOpsNvPure::FieldMap buildMountNullfs(const std::string &source,
                                         const std::string &target,
                                         bool readOnly);
PrivOpsNvPure::FieldMap buildUnmountNullfs(const std::string &target,
                                           bool force);
// 1.1.63: mount a tmpfs at `target`; `params` are the nmount(2) string
// options Mount collected (size, uid, gid, mode) — anything else is
// dropped here so the wire carries only what the daemon validates.
PrivOpsNvPure::FieldMap buildMountTmpfs(const std::string &target,
                                        const std::vector<std::pair<std::string, std::string>> &params);
// 1.1.76: mount a devfs at `target` (a jail's /dev).
PrivOpsNvPure::FieldMap buildMountDevfs(const std::string &target);

PrivOpsNvPure::FieldMap buildConfigureIface(long jid,
                                            const std::string &ifname,
                                            const std::string &bridge,
                                            const std::string &ipv4Cidr,
                                            const std::string &ipv6Cidr,
                                            const std::string &macAddr);
PrivOpsNvPure::FieldMap buildTeardownIface(const std::string &ifname);

PrivOpsNvPure::FieldMap buildAddPfRule(const std::string &anchor,
                                       const std::string &ruleText);
PrivOpsNvPure::FieldMap buildRemovePfRule(const std::string &anchor,
                                          const std::string &ruleText);

PrivOpsNvPure::FieldMap buildAddIpfwRule(unsigned set, unsigned number,
                                         const std::string &action,
                                         const std::string &body);
PrivOpsNvPure::FieldMap buildRemoveIpfwRule(unsigned set, unsigned number);

PrivOpsNvPure::FieldMap buildCreateJail(const std::string &name,
                                        const std::string &path,
                                        const std::string &hostname,
                                        bool vnet,
                                        const std::string &parameters);
PrivOpsNvPure::FieldMap buildDestroyJail(const std::string &name,
                                         bool force);

// 0.9.23: atomic single-iface ops.
PrivOpsNvPure::FieldMap buildSetIfaceUp(const std::string &ifname);
PrivOpsNvPure::FieldMap buildDisableIfaceOffload(const std::string &ifname);

// 0.9.24: bridge membership ops.
PrivOpsNvPure::FieldMap buildBridgeAddMember(const std::string &bridge,
                                              const std::string &member);
PrivOpsNvPure::FieldMap buildBridgeDelMember(const std::string &bridge,
                                              const std::string &member);

// 0.9.25: set host-side IPv4 address. 1.1.57: `inet6` for an IPv6
// address (omitted from the map when false — wire stays identical).
PrivOpsNvPure::FieldMap buildSetIfaceInetAddr(const std::string &ifname,
                                              const std::string &addr,
                                              unsigned prefixLen,
                                              bool inet6 = false);

// 0.9.26: create epair pair. No request fields. Response body
// (in Response.body) is a JSON object with `a` and `b` fields
// holding the kernel-assigned A/B iface names; clients parse
// them via PrivOpsWirePure::extractStringField.
PrivOpsNvPure::FieldMap buildCreateEpair(unsigned runPid);   // 1.1.150: this `crate run`

// 1.1.39: ensure_user_root. No fields; the daemon creates and chowns
// /var/run/crate/<peer uid> and returns it in "path".
PrivOpsNvPure::FieldMap buildEnsureUserRoot();

// 0.9.28: per-loginclass RCTL umbrella ops.
PrivOpsNvPure::FieldMap buildSetLoginclassRctl(const std::string &loginclass,
                                                const std::string &key,
                                                const std::string &rawValue);
PrivOpsNvPure::FieldMap buildClearLoginclassRctl(const std::string &loginclass,
                                                  const std::string &key);

// 1.0.5: reclaim a host iface from a jail's vnet. Inverse of
// the ConfigureIface-move path.
PrivOpsNvPure::FieldMap buildReclaimIfaceFromVnet(const std::string &ifname,
                                                   const std::string &jailName);

// 1.1.0: flush a pf anchor. Symmetric companion to buildAddPfRule.
PrivOpsNvPure::FieldMap buildFlushPfAnchor(const std::string &anchor);

// 1.1.1: query `rctl -u jail:<name>` output (1.1.139: by name). Response carries the
// raw rctl text in the `output` field for client-side parsing.
// 1.1.41: `limits` = true asks for the rules (`rctl -h`) instead of
// the usage counters (`rctl -u`); omitted from the map when false.
// 1.1.175: `exact` — with `limits`, the amounts in full, not as `rctl -h`
// rounds them
PrivOpsNvPure::FieldMap buildQueryJailRctl(unsigned jid, bool limits = false, bool exact = false);

// 1.1.41: host-side primitives.
PrivOpsNvPure::FieldMap buildSetIfaceMac(const std::string &ifname,
                                         const std::string &mac);
PrivOpsNvPure::FieldMap buildDeleteIpfwNat(unsigned number);
PrivOpsNvPure::FieldMap buildCreateBridge(const std::string &name, bool poolGateway = false);

// 1.1.57: shared firewall state (NAT / bridge mode under rootless).
// Booleans are omitted from the map when false.
PrivOpsNvPure::FieldMap buildAcquireFwLease(unsigned jid, bool slot, bool fwd4, bool fwd6,
                                            bool bridgePfil = false);   // 1.1.85
PrivOpsNvPure::FieldMap buildReleaseFwLease(unsigned jid);
// 1.1.121: the jail's ipfw rules, composed by crated (Verb::SetJailFw)
PrivOpsNvPure::FieldMap buildSetJailFw(const PrivOpsPure::SetJailFwReq &r);
// 1.1.122: the jail's pf anchor, composed by crated (Verb::SetJailPf)
PrivOpsNvPure::FieldMap buildSetJailPf(const PrivOpsPure::SetJailPfReq &r);

// 1.1.8: configure an ipfw NAT instance. `config` is the body
// following `ipfw nat <number> config` (one line, no shell metas).
PrivOpsNvPure::FieldMap buildConfigureIpfwNat(unsigned number,
                                               const std::string &config);

// 1.1.9: bind a jail's processes to a cpuset list (e.g., "0-3").
PrivOpsNvPure::FieldMap buildSetJailCpuset(unsigned jid,
                                            const std::string &cpuset);

// 1.1.10: apply a devfs ruleset to a jail's /dev mount (set
// ruleset + applyset). `mountPath` is the absolute path to
// the jail's /dev mount; `ruleset` is the ruleset number.
PrivOpsNvPure::FieldMap buildApplyDevfsRuleset(const std::string &mountPath,
                                                unsigned ruleset);

// 1.1.10: add a `path <pattern> unhide` rule to a jail's
// devfs mount, then `rule applyset`. Used by the GUI auto-
// unhide path for /dev/dri/*.
PrivOpsNvPure::FieldMap buildAddDevfsUnhideRule(const std::string &mountPath,
                                                 const std::string &pathPattern);

// 1.1.62: fill private devfs ruleset `ruleset` with `rules` (devfs
// rulespecs without "add") and apply it to the jail's /dev mount.
PrivOpsNvPure::FieldMap buildApplyDevfsRules(const std::string &mountPath,
                                              unsigned ruleset,
                                              const std::vector<std::string> &rules);

// 1.1.11: send a signal to all processes in a jail.
PrivOpsNvPure::FieldMap buildSignalJail(unsigned jid,
                                         const std::string &signal);

// 1.1.40: exec_in_jail request fields. argv travels as "argc" +
// "argv0".."argvN-1"; user/term are omitted when empty. The caller's
// stdio descriptors are NOT in the FieldMap — sendExecRequest attaches
// them to the nvlist.
// 1.1.78: lang and the jail's display variables, each omitted when
// empty (lang also when it is not a plain locale name).
PrivOpsNvPure::FieldMap buildExecInJail(unsigned jid,
                                         const std::string &user,
                                         const std::vector<std::string> &argv,
                                         const std::string &term,
                                         const std::string &lang = std::string(),
                                         const PasswdPure::JailDisplayEnv &display = PasswdPure::JailDisplayEnv());

// --- Wire transport (FreeBSD-only) ---

struct Response {
  // HTTP-style status code echoed by the daemon's dispatcher
  // (200 = ok; 400/404/500 = various failures).
  int status = 0;
  // JSON body the daemon's handler produced (same shape as the
  // HTTP transport's response). Caller parses for detail.
  std::string body;
  // Non-empty if the wire-level operation failed (connect /
  // socket / nvlist_send / nvlist_recv). Distinct from `status`
  // — wire errors are not HTTP status codes.
  std::string transportError;
};

// Connect, send the FieldMap as an nvlist, receive the response,
// close. One round-trip per call. On Linux dev builds (no libnv)
// returns Response{0, "", "libnv unavailable"} — caller must
// fall back to the legacy exec path.
Response sendRequest(const std::string &socketPath,
                     const PrivOpsNvPure::FieldMap &fields);

// 1.1.40: exec_in_jail round-trip. Like sendRequest, but the three
// stdio descriptors are attached to the request nvlist ("stdin",
// "stdout", "stderr"; libnv dup()s them, the caller keeps its copies)
// and, on a 200 reply, the daemon's process descriptor for the
// started command is taken out of the response into `procDescOut`
// (-1 otherwise). The caller waits on it with kqueue
// EVFILT_PROCDESC/NOTE_EXIT (see JailExec) and closes it; closing the
// last reference kills the command, which is the intended "dies with
// crate run" semantics. Linux stub: transportError, procDescOut = -1.
Response sendExecRequest(const std::string &socketPath,
                         const PrivOpsNvPure::FieldMap &fields,
                         int stdinFd, int stdoutFd, int stderrFd,
                         int &procDescOut);

} // namespace PrivOpsClient
