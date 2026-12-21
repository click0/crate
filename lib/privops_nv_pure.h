// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#pragma once

//
// nvlist-transport parsers for the privileged-operations IPC
// (0.9.14, rootless track).
//
// 0.9.1 added the HTTP/JSON transport for privops via
// PrivOpsWirePure (lib/privops_wire_pure.cpp). 0.9.14 adds a
// **second transport** — libnv over Unix socket — without
// touching the JSON path. Both transports drive the same
// validators (PrivOpsPure) and the same handlers
// (Crated::handle{SetRctl, ...}); only the wire format and the
// auth model differ:
//
//   HTTP transport (kept):       libnv transport (NEW):
//   - bearer token                - SO_PEERCRED / getpeereid
//   - cpp-httplib parsing         - kernel-blessed nvlist
//   - JSON in body                - typed nv fields
//   - remote-friendly             - local-only (Unix socket)
//   - used by hub, CI, tooling    - used by crate(1) → crated
//
// The pure module here owns the field-map → typed-request-struct
// conversion. The Unix-socket listener
// (daemon/privops_listener.cpp) walks an nvlist on the wire and
// flattens it into a `FieldMap` (string-keyed string-valued map);
// this module then turns the map into a typed request, exactly
// the same shape PrivOpsWirePure has for JSON.
//
// Why std::map instead of nvlist directly:
//   - Linux dev/CI builds (no <sys/nv.h>) compile + test the pure
//     parser end-to-end — same approach as lib/nv_protocol.cpp.
//   - Tests express fixtures inline as std::initializer_list maps
//     instead of building nvlists in fixtures.
//   - Conversion overhead in the listener is one tree walk; the
//     wire is already small (privops requests are tiny).
//
// Fields use the same names as the JSON transport (snake_case)
// so operators reading both sides see the same vocabulary.
//

#include "privops_pure.h"

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>

namespace PrivOpsNvPure {

// Flattened field map. nvlist values are stringified by the
// listener into this representation:
//   nv string  -> as-is
//   nv number  -> std::to_string(value)
//   nv bool    -> "true" / "false"
// The parsers below decode types back from string. Same approach
// the JSON parsers use (where everything starts as text).
using FieldMap = std::map<std::string, std::string>;

// --- Generic accessors (exposed for tests + future verbs) ---

// Required-field readers. Return "" on success, otherwise a
// one-line error: either "missing field 'foo'" or a per-type
// parse error.
std::string requireString(const FieldMap &m,
                          const std::string &key,
                          std::string &out);

std::string requireLong(const FieldMap &m,
                        const std::string &key,
                        long &out);

std::string requireUnsigned(const FieldMap &m,
                            const std::string &key,
                            unsigned &out);

// Optional-field readers. Return "" if absent (out unchanged) or
// successfully parsed; otherwise the parse error. Distinguished
// from required readers: absence is silent success.
std::string optionalString(const FieldMap &m,
                           const std::string &key,
                           std::string &out);

std::string optionalBool(const FieldMap &m,
                         const std::string &key,
                         bool &out);

// --- Per-verb parsers ---
//
// One-to-one with PrivOpsWirePure::parseXxx in field set + types
// + optional/required split. Differences are only in source
// container (FieldMap vs JSON string). Returns "" on parse
// success, otherwise a one-line wire-format error.

std::string parseCreateJail(const FieldMap &m,
                            PrivOpsPure::CreateJailReq &out);
std::string parseDestroyJail(const FieldMap &m,
                             PrivOpsPure::DestroyJailReq &out);
std::string parseMountNullfs(const FieldMap &m,
                             PrivOpsPure::MountNullfsReq &out);
std::string parseUnmountNullfs(const FieldMap &m,
                               PrivOpsPure::UnmountNullfsReq &out);
std::string parseSetRctl(const FieldMap &m,
                         PrivOpsPure::SetRctlReq &out);
std::string parseClearRctl(const FieldMap &m,
                           PrivOpsPure::ClearRctlReq &out);
std::string parseAttachZfs(const FieldMap &m,
                           PrivOpsPure::AttachZfsReq &out);
std::string parseDetachZfs(const FieldMap &m,
                           PrivOpsPure::DetachZfsReq &out);
std::string parseConfigureIface(const FieldMap &m,
                                PrivOpsPure::ConfigureIfaceReq &out);
std::string parseTeardownIface(const FieldMap &m,
                               PrivOpsPure::TeardownIfaceReq &out);
std::string parseAddPfRule(const FieldMap &m,
                           PrivOpsPure::AddPfRuleReq &out);
std::string parseRemovePfRule(const FieldMap &m,
                              PrivOpsPure::RemovePfRuleReq &out);
std::string parseAddIpfwRule(const FieldMap &m,
                             PrivOpsPure::AddIpfwRuleReq &out);
std::string parseRemoveIpfwRule(const FieldMap &m,
                                PrivOpsPure::RemoveIpfwRuleReq &out);
std::string parseSetIfaceUp(const FieldMap &m,
                            PrivOpsPure::SetIfaceUpReq &out);
std::string parseDisableIfaceOffload(const FieldMap &m,
                                     PrivOpsPure::DisableIfaceOffloadReq &out);
std::string parseBridgeAddMember(const FieldMap &m,
                                 PrivOpsPure::BridgeAddMemberReq &out);
std::string parseBridgeDelMember(const FieldMap &m,
                                 PrivOpsPure::BridgeDelMemberReq &out);
std::string parseSetIfaceInetAddr(const FieldMap &m,
                                  PrivOpsPure::SetIfaceInetAddrReq &out);
std::string parseCreateEpair(const FieldMap &m,
                             PrivOpsPure::CreateEpairReq &out);
std::string parseEnsureUserRoot(const FieldMap &m,
                                PrivOpsPure::EnsureUserRootReq &out);
std::string parseSetLoginclassRctl(const FieldMap &m,
                                   PrivOpsPure::SetLoginclassRctlReq &out);
std::string parseClearLoginclassRctl(const FieldMap &m,
                                     PrivOpsPure::ClearLoginclassRctlReq &out);
std::string parseReclaimIfaceFromVnet(const FieldMap &m,
                                      PrivOpsPure::ReclaimIfaceFromVnetReq &out);
std::string parseFlushPfAnchor(const FieldMap &m,
                               PrivOpsPure::FlushPfAnchorReq &out);
std::string parseQueryJailRctl(const FieldMap &m,
                               PrivOpsPure::QueryJailRctlReq &out);
std::string parseConfigureIpfwNat(const FieldMap &m,
                                  PrivOpsPure::ConfigureIpfwNatReq &out);
std::string parseSetJailCpuset(const FieldMap &m,
                               PrivOpsPure::SetJailCpusetReq &out);
std::string parseApplyDevfsRuleset(const FieldMap &m,
                                   PrivOpsPure::ApplyDevfsRulesetReq &out);
std::string parseAddDevfsUnhideRule(const FieldMap &m,
                                    PrivOpsPure::AddDevfsUnhideRuleReq &out);
std::string parseSignalJail(const FieldMap &m,
                            PrivOpsPure::SignalJailReq &out);
// 1.1.40: "jid", optional "user", "argc" + "argv0".."argv<argc-1>",
// optional "term". argc is bounded by kExecInJailMaxArgs before the
// loop so a hostile count cannot make the parser spin.
std::string parseExecInJail(const FieldMap &m,
                            PrivOpsPure::ExecInJailReq &out);
// 1.1.41
std::string parseSetIfaceMac(const FieldMap &m,
                             PrivOpsPure::SetIfaceMacReq &out);
std::string parseDeleteIpfwNat(const FieldMap &m,
                               PrivOpsPure::DeleteIpfwNatReq &out);
std::string parseAcquireFwLease(const FieldMap &m,
                                PrivOpsPure::AcquireFwLeaseReq &out);   // 1.1.57
std::string parseSetJailFw(const FieldMap &m,
                           PrivOpsPure::SetJailFwReq &out);   // 1.1.121
std::string parseSetJailPf(const FieldMap &m,
                           PrivOpsPure::SetJailPfReq &out);   // 1.1.122
std::string parseReleaseFwLease(const FieldMap &m,
                                PrivOpsPure::ReleaseFwLeaseReq &out);   // 1.1.57
std::string parseCreateBridge(const FieldMap &m,
                              PrivOpsPure::CreateBridgeReq &out);
// 1.1.62: "mount_path", "ruleset", "argc" + "rule0".."rule<argc-1>".
std::string parseApplyDevfsRules(const FieldMap &m,
                                 PrivOpsPure::ApplyDevfsRulesReq &out);
// 1.1.63: "target", optional "size", "uid", "gid", "mode".
std::string parseMountTmpfs(const FieldMap &m,
                            PrivOpsPure::MountTmpfsReq &out);
// 1.1.76: "target".
std::string parseMountDevfs(const FieldMap &m,
                            PrivOpsPure::MountDevfsReq &out);

// --- 1.1.43: request size cap (nvlist header pre-check) ---
//
// A request starts with a fixed 19-byte header that announces its size;
// the listener refuses one over the limits before it allocates. Layout
// (sys/contrib/libnv/nvlist_impl.h, __packed):
//
//     uint8_t  magic   = 0x6c ('l')
//     uint8_t  version = 0
//     uint8_t  flags   (bit 0x80: payload is big-endian)
//     uint64_t descriptors
//     uint64_t size    (bytes following the header)
//
// parseNvlistHeader() decodes those 19 bytes; the caller compares
// against kMaxNvlistRequestBytes / kMaxNvlistRequestDescriptors. The
// biggest legitimate request is exec_in_jail (argv <= 64 KiB plus three
// descriptors), so 1 MiB / 3 leaves an order of magnitude of headroom.
constexpr size_t   kNvlistHeaderSize            = 19;
constexpr uint64_t kMaxNvlistRequestBytes       = 1u << 20;   // 1 MiB
constexpr uint64_t kMaxNvlistRequestDescriptors = 3;

struct NvlistHeader {
  bool     bigEndian   = false;
  uint64_t descriptors = 0;
  uint64_t size        = 0;
};

// Returns "" and fills `out` on a well-formed header (magic + version
// recognised, and since 1.1.145 no flag but the byte order's);
// otherwise a one-line reason. `len` must be at least
// kNvlistHeaderSize (shorter -> "short header").
std::string parseNvlistHeader(const unsigned char *buf, size_t len, NvlistHeader &out);

// Policy on top of the parsed header: "" when the request may proceed
// to be read, otherwise the refusal reason (used in the 413 body).
std::string checkNvlistHeaderLimits(const NvlistHeader &h);

// --- 1.1.145: the request itself ---
//
// Up to 1.1.144 nvlist_recv(3) read and unpacked the request. It takes
// more than a privops request is, and is not safe on a hostile one:
//   - nvlists in one another, 26000 deep in 1 MiB, which nvlist_destroy
//     frees by recursion on the stack of the connection's thread (2 MiB;
//     enough on 14.4/amd64, by the size of the frames only);
//   - two fields that refer to one descriptor, which is then closed
//     twice — as is every descriptor of a request that fails to unpack —
//     and by the second time its number may be another connection's;
//   - descriptors no field refers to, which nobody closes.
// A request is flat, so crated reads it here. Fields (bsd_nvpair.c):
//
//     uint8_t  type
//     uint16_t namesize   (with the NUL)
//     uint64_t datasize
//     uint64_t nitems     (arrays only)
//     name, data
//
// Integers are in the sender's byte order (NvlistHeader::bigEndian).
struct NvlistRequest {
  FieldMap fields;                              // strings, numbers, bools
  std::map<std::string, unsigned> descriptors;  // field -> index of the descriptor
};

// `buf` is the `h.size` bytes after the header. Returns "" and fills
// `out` when they are fields of type string, number, bool or descriptor,
// each name once, and each of the h.descriptors announced ones is
// referred to by exactly one field; otherwise the reason (it holds
// nothing of the peer's text).
std::string parseNvlistRequest(const unsigned char *buf, size_t len,
                               const NvlistHeader &h, NvlistRequest &out);

// --- Verb routing ---

// The `verb` field on the wire is required for every privops
// request. Returns Verb::Unknown if missing or not in the closed
// set (parseVerb tokens are snake_case lowercase).
PrivOpsPure::Verb extractVerb(const FieldMap &m);

} // namespace PrivOpsNvPure
