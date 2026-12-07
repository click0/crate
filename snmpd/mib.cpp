// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// SNMP MIB implementation — AgentX subagent for CRATE-MIB.
//
// OID base: enterprises.59999 (placeholder private enterprise number)
// NOTE: PEN 59999 is a placeholder. A real PEN must be registered with IANA
// at https://www.iana.org/assignments/enterprise-numbers/ before production use.
//
// Implements the AgentX wire protocol (RFC 2741) for communicating
// with a master SNMP agent (net-snmp's snmpd with `master agentx`;
// FreeBSD's bsnmpd has no AgentX master).
//
// 1.1.113: the tree is MibView's (snmpd/mib_view_pure.h) — the scalars,
// crateContainerTable and the notifications; CRATE-MIB.txt has the same
// numbers.

#include "mib.h"
#include "mib_pure.h"
#include "mib_view_pure.h"   // 1.1.113: what is served
#include "collector.h"
#include "version.h"

#include "util.h"

#include <sys/socket.h>
#include <sys/un.h>
#include <poll.h>     // 1.1.113: a bounded wait for the master
#include <unistd.h>
#include <string.h>
#include <arpa/inet.h>

#include <cerrno>   // 1.1.50
#include <cstdint>
#include <mutex>
#include <algorithm>   // 1.1.72: std::min (GetBulk)
#include <iostream>
#include <vector>

namespace CrateSnmp {

// --- AgentX protocol constants (RFC 2741) ---

static constexpr uint8_t AGENTX_VERSION = 1;

// PDU types
static constexpr uint8_t AGENTX_OPEN_PDU      = 1;
static constexpr uint8_t AGENTX_CLOSE_PDU     = 2;
static constexpr uint8_t AGENTX_REGISTER_PDU  = 3;
static constexpr uint8_t AGENTX_RESPONSE_PDU  = 18;

// Error status
static constexpr uint16_t AGENTX_NO_ERROR = 0;

// OID: .1.3.6.1.4.1.59999 (enterprises.59999 — placeholder PEN)
// NOTE: Replace 59999 with the actual IANA-assigned PEN before production deployment.
static const std::vector<uint32_t> &CRATE_BASE_OID = MibView::baseOid();

// --- AgentX connection state ---

static int g_agentxFd = -1;
static uint32_t g_sessionId = 0;
static uint32_t g_transactionId = 0;

// Cached MIB data (updated by collector, read by AgentX handler).
// 1.1.113: the whole served view, sorted (MibView::build).
static std::mutex g_mibMutex;
static std::vector<MibView::Entry> g_view;
// 1.1.52: from the generated lib/version.h (one VERSION file for crate,
// crated, crate-snmpd, crate-hub and the port).
static std::string g_version = CRATE_VERSION;
static std::string g_hostname;
static time_t g_startTime = ::time(nullptr);   // 1.1.113: sysUpTime of the notifications

// --- AgentX PDU helpers ---

// Encode AgentX header (20 bytes) — thin wrapper over MibPure.
static void encodeHeader(std::vector<uint8_t> &buf, uint8_t type,
                          uint32_t sessionId, uint32_t transId,
                          uint32_t payloadLen) {
  MibPure::Header h;
  h.version  = AGENTX_VERSION;
  h.type     = type;
  h.sessionId = sessionId;
  h.transactionId = transId;
  h.packetId = transId;       // reuse: simple subagent does no batching
  h.payloadLen = payloadLen;
  MibPure::encodeHeader(buf, h);
}

// Encode an OID in AgentX format (forward to MibPure)
static inline void encodeOid(std::vector<uint8_t> &buf, const std::vector<uint32_t> &oid,
                              bool include = false) {
  MibPure::encodeOid(buf, oid, include);
}

// Encode an Octet String (forward to MibPure)
static inline void encodeOctetString(std::vector<uint8_t> &buf, const std::string &s) {
  MibPure::encodeOctetString(buf, s);
}

// 1.1.50: full-length read/write helpers (short read()s on the stream
// socket used to be taken as whole PDUs; write() return was ignored).
static ssize_t readFull(int fd, void *buf, size_t n) {
  size_t off = 0;
  while (off < n) {
    ssize_t r = ::read(fd, (char*)buf + off, n - off);
    if (r < 0) { if (errno == EINTR) continue; return -1; }
    if (r == 0) return (ssize_t)off;          // EOF
    off += (size_t)r;
  }
  return (ssize_t)n;
}

static bool writeFull(int fd, const uint8_t *p, size_t n) {
  size_t off = 0;
  while (off < n) {
    ssize_t w = ::write(fd, p + off, n - off);
    if (w < 0) { if (errno == EINTR) continue; return false; }
    off += (size_t)w;
  }
  return true;
}

static void dropConnection(const char *why) {
  if (g_agentxFd >= 0) {
    std::cerr << "crate-snmpd: AgentX connection lost (" << why << ")" << std::endl;
    ::close(g_agentxFd);
    g_agentxFd = -1;
  }
}

// Send a PDU over the AgentX connection
static bool sendPdu(const std::vector<uint8_t> &pdu) {
  if (g_agentxFd < 0)
    return false;
  return writeFull(g_agentxFd, pdu.data(), pdu.size());
}

// Read a Response PDU, check its error status, and optionally hand back
// the decoded header (1.1.50: the Open response carries the session id
// the master assigned — it used to be ignored).
static bool readResponse(MibPure::Header *hdrOut = nullptr) {
  if (g_agentxFd < 0)
    return false;
  // 1.1.113: a master that does not answer (a PDU it could not parse)
  // held crate-snmpd here forever, before its main loop
  struct pollfd pfd{g_agentxFd, POLLIN, 0};
  if (::poll(&pfd, 1, 5000) <= 0)
    return false;

  uint8_t hdr[20];
  if (readFull(g_agentxFd, hdr, sizeof(hdr)) != 20)
    return false;

  std::vector<uint8_t> hdrVec(hdr, hdr + 20);
  MibPure::Header h;
  if (MibPure::decodeHeader(hdrVec, 0, h) != 20)
    return false;

  // Check it's a Response PDU
  if (h.type != AGENTX_RESPONSE_PDU)
    return false;
  if (h.payloadLen > MibPure::kMaxPayloadLen)   // 1.1.50: bound the allocation
    return false;

  if (h.payloadLen > 0) {
    std::vector<uint8_t> payload(h.payloadLen);
    if (readFull(g_agentxFd, payload.data(), h.payloadLen) != (ssize_t)h.payloadLen)
      return false;
    // Response payload starts with: sysUpTime(4), error(2), index(2)
    if (h.payloadLen >= 8) {
      const bool be = (h.flags & 0x10) != 0;
      uint16_t errorStatus = be ? (uint16_t)(((uint16_t)payload[4] << 8) | payload[5])
                                : (uint16_t)(((uint16_t)payload[5] << 8) | payload[4]);
      if (errorStatus != AGENTX_NO_ERROR)
        return false;
    }
  }
  if (hdrOut) *hdrOut = h;

  return true;
}

// --- Public API ---

bool initAgentX(const std::string &socketPath) {
  try {
    g_hostname = Util::getSysctlString("kern.hostname");
  } catch (...) {
    g_hostname = "unknown";
  }

  // Connect to master agent via Unix socket
  g_agentxFd = ::socket(AF_UNIX, SOCK_STREAM, 0);
  if (g_agentxFd < 0) {
    std::cerr << "crate-snmpd: failed to create AgentX socket" << std::endl;
    return false;
  }

  struct sockaddr_un addr;
  memset(&addr, 0, sizeof(addr));
  addr.sun_family = AF_UNIX;
  strncpy(addr.sun_path, socketPath.c_str(), sizeof(addr.sun_path) - 1);

  if (::connect(g_agentxFd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
    std::cerr << "crate-snmpd: failed to connect to AgentX master at "
              << socketPath << ": " << strerror(errno) << std::endl;
    ::close(g_agentxFd);
    g_agentxFd = -1;
    return false;
  }

  // Send Open PDU
  std::vector<uint8_t> payload;
  payload.push_back(5);  // timeout (5 seconds)
  payload.push_back(0); payload.push_back(0); payload.push_back(0); // reserved

  // Subagent OID (our base OID)
  encodeOid(payload, CRATE_BASE_OID);
  // Description
  encodeOctetString(payload, "crate container manager SNMP subagent");

  std::vector<uint8_t> pdu;
  encodeHeader(pdu, AGENTX_OPEN_PDU, 0, ++g_transactionId, (uint32_t)payload.size());
  pdu.insert(pdu.end(), payload.begin(), payload.end());

  if (!sendPdu(pdu)) {
    std::cerr << "crate-snmpd: failed to send Open PDU" << std::endl;
    ::close(g_agentxFd);
    g_agentxFd = -1;
    return false;
  }

  MibPure::Header openResp;
  if (!readResponse(&openResp)) {
    std::cerr << "crate-snmpd: Open PDU rejected by master agent" << std::endl;
    ::close(g_agentxFd);
    g_agentxFd = -1;
    return false;
  }

  // 1.1.50: the session id is the one the master put in the Response
  // header (RFC 2741 §7.1.1). Using our own transaction id meant every
  // later Register/Close carried a session the master never assigned
  // (notOpen) on any master that does not hand out 1.
  g_sessionId = openResp.sessionId;

  std::cerr << "crate-snmpd: AgentX connection established (session "
            << g_sessionId << "), PEN .1.3.6.1.4.1.59999" << std::endl;
  return true;
}

// Helper: register a single OID subtree via AgentX Register PDU
static bool registerSubtree(const std::vector<uint32_t> &oid, const std::string &desc) {
  if (g_agentxFd < 0)
    return false;

  // 1.1.113: RFC 2741 §6.2.3 — no context field in the default context
  // (MibView::registerPayload)
  std::vector<uint8_t> payload = MibView::registerPayload(oid, 5, 127);

  std::vector<uint8_t> pdu;
  encodeHeader(pdu, AGENTX_REGISTER_PDU, g_sessionId,
               ++g_transactionId, (uint32_t)payload.size());
  pdu.insert(pdu.end(), payload.begin(), payload.end());

  if (!sendPdu(pdu) || !readResponse()) {
    std::cerr << "crate-snmpd: failed to register " << desc << std::endl;
    dropConnection("registration failed");   // 1.1.113: reconnect and try again
    return false;
  }

  std::cerr << "crate-snmpd: registered " << desc << std::endl;
  return true;
}

void registerMib() {
  if (g_agentxFd < 0)
    return;

  // Register the entire CRATE-MIB subtree under enterprises.59999
  // This covers:
  //   .1.3.6.1.4.1.59999.1     — crateSystem (scalars)
  //   .1.3.6.1.4.1.59999.1.1.0 — crateContainerTotal   (Integer32)
  //   .1.3.6.1.4.1.59999.1.2.0 — crateContainerRunning (Integer32)
  //   .1.3.6.1.4.1.59999.1.3.0 — crateVersion          (OctetString)
  //   .1.3.6.1.4.1.59999.1.4.0 — crateHostname         (OctetString)
  //   .1.3.6.1.4.1.59999.2.1   — crateContainerTable   (SEQUENCE OF CrateContainerEntry)
  //   .1.3.6.1.4.1.59999.2.1.1.{1-9}.X — per-container columns

  // Register the root subtree (covers all children). 1.1.50: the two
  // child registrations (crateSystem, crateContainerTable) that followed
  // overlapped it at the same priority and were answered
  // duplicateRegistration by every RFC-conforming master.
  registerSubtree(CRATE_BASE_OID, "CRATE-MIB root at .1.3.6.1.4.1.59999");

  std::cerr << "crate-snmpd: MIB registration complete — PEN 59999 (placeholder)" << std::endl;
  std::cerr << "crate-snmpd: NOTE: register a real PEN with IANA before production use"
            << std::endl;
}

void updateMibData(const Collector &collector) {
  // 1.1.113: the table too — one sorted view
  MibView::Scalars sc;
  sc.count = (int32_t)collector.totalCount();
  sc.running = (int32_t)collector.runningCount();
  sc.version = g_version;
  sc.hostname = g_hostname;
  std::vector<MibView::Row> rows;
  for (const auto &c : collector.containers()) {
    MibView::Row r;
    r.index = c.jid;
    r.name = c.name;
    r.jid = c.jid;
    r.state = c.state;
    r.cpuPct100 = c.cpuPct;
    r.memKB = (uint32_t)std::min<uint64_t>(c.memKB, 0xffffffffu);
    r.netRx = c.netRx;
    r.netTx = c.netTx;
    r.uptimeTicks = (uint32_t)std::min<uint64_t>(c.uptimeTicks, 0xffffffffu);
    r.vncPort = c.vncPort;
    r.wsPort = c.wsPort;
    r.guiMode = c.guiMode;
    rows.push_back(r);
  }
  auto view = MibView::build(sc, rows);
  std::lock_guard<std::mutex> lock(g_mibMutex);
  g_view.swap(view);
}

void sendTrap(TrapType type, const std::string &containerName, int jid) {
  const char *typeName = "unknown";
  switch (type) {
  case TrapType::ContainerStarted: typeName = "started"; break;
  case TrapType::ContainerStopped: typeName = "stopped"; break;
  case TrapType::ContainerOOM:     typeName = "oom";     break;
  }

  // Log the event regardless of AgentX connection status
  std::cerr << "crate-snmpd: trap " << typeName
            << " container=" << containerName << " jid=" << jid << std::endl;

  if (g_agentxFd < 0 || type == TrapType::ContainerOOM)
    return;

  // 1.1.113: an AgentX Notify PDU (RFC 2741 §6.2.10) — sysUpTime.0,
  // snmpTrapOID.0 and the notification's objects; the master turns it
  // into a trap / inform to its trap sinks. Its Response is read (and
  // dropped) by dispatchOnce. It was only logged.
  auto n = type == TrapType::ContainerStarted ? MibView::Notification::Started
                                              : MibView::Notification::Stopped;
  const uint32_t up = (uint32_t)((::time(nullptr) - g_startTime) * 100);
  std::vector<uint8_t> payload;
  for (const auto &vb : MibView::notificationVarBinds(n, up, jid, containerName, jid))
    MibView::encode(payload, vb);
  std::vector<uint8_t> pdu;
  encodeHeader(pdu, MibPure::PDU_NOTIFY, g_sessionId, ++g_transactionId, (uint32_t)payload.size());
  pdu.insert(pdu.end(), payload.begin(), payload.end());
  if (!sendPdu(pdu))
    dropConnection("write error (Notify)");
}

// --- AgentX resolver: look up an OID in our MIB and append the
//     appropriate VarBind (or exception) to `out`. ---

namespace {

// --- Get-resolver: exact-match lookup (1.1.113: the scalars and the
// table cells of MibView). An OID under crate's subtree that names no
// value is noSuchInstance, anything else noSuchObject.
void resolveGet(const std::vector<uint32_t> &oid, std::vector<uint8_t> &out) {
  std::lock_guard<std::mutex> lock(g_mibMutex);
  int i = MibView::find(g_view, oid);
  if (i >= 0) {
    MibView::encode(out, g_view[(size_t)i]);
    return;
  }
  if (MibPure::oidIsChildOf(oid, CRATE_BASE_OID))
    MibPure::encodeVarBindNoSuchInstance(out, oid);
  else
    MibPure::encodeVarBindNoSuchObject(out, oid);
}

// --- GetNext-resolver: lexicographic next OID. ---
// 1.1.72: honours the SearchRange — the include bit (the start itself
// qualifies) and the end bound. Returns the OID it answered with (empty
// for endOfMibView), so GetBulk can chain repetitions.
std::vector<uint32_t> resolveGetNext(const MibPure::SearchRange &r, std::vector<uint8_t> &out) {
  std::lock_guard<std::mutex> lock(g_mibMutex);
  std::vector<std::vector<uint32_t>> oids;
  oids.reserve(g_view.size());
  for (auto &e : g_view) oids.push_back(e.oid);
  int i = MibPure::pickNext(oids, r);
  if (i < 0) {
    // Walked off the end of our subtree (or of the requested range).
    MibPure::encodeVarBindEndOfMibView(out, r.start);
    return {};
  }
  MibView::encode(out, g_view[(size_t)i]);
  return g_view[(size_t)i].oid;
}

} // anon

bool agentxConnected() { return g_agentxFd >= 0; }

bool dispatchOnce(int timeoutMs) {
  if (g_agentxFd < 0) return false;

  fd_set rfds;
  FD_ZERO(&rfds);
  FD_SET(g_agentxFd, &rfds);
  timeval tv{timeoutMs / 1000, (timeoutMs % 1000) * 1000};
  int sel = ::select(g_agentxFd + 1, &rfds, nullptr, nullptr, &tv);
  if (sel < 0) { if (errno == EINTR) return false; dropConnection(strerror(errno)); return false; }
  if (sel == 0) return false;                      // idle

  // 1.1.50: EOF / error closes the connection so main() reconnects.
  // Before this, select() was readable forever after the master closed
  // the socket, read() returned 0, and the loop spun at 100 % CPU with
  // no reconnect — a bsnmpd/snmpd restart killed monitoring for good.
  uint8_t hdrBytes[20];
  ssize_t got = readFull(g_agentxFd, hdrBytes, 20);
  if (got != 20) { dropConnection(got == 0 ? "master closed the socket" : "read error"); return false; }

  std::vector<uint8_t> hdrVec(hdrBytes, hdrBytes + 20);
  MibPure::Header h;
  if (MibPure::decodeHeader(hdrVec, 0, h) != 20) { dropConnection("bad header"); return false; }
  if (h.payloadLen > MibPure::kMaxPayloadLen) { dropConnection("payload too large"); return false; }

  std::vector<uint8_t> payload(h.payloadLen);
  if (h.payloadLen > 0 && readFull(g_agentxFd, payload.data(), h.payloadLen) != (ssize_t)h.payloadLen) {
    dropConnection("short payload");
    return false;
  }

  // A Response from the master (to our Register/Notify) is not answered
  // with another Response (1.1.50).
  if (h.type == MibPure::PDU_RESPONSE) return true;

  // Get, GetNext and GetBulk are answered; TestSet is refused
  // (notWritable — every object here is read-only); everything else
  // (Commit/Undo/CleanupSet, Ping, ...) gets an empty noError Response
  // so the master agent doesn't stall.
  std::vector<uint8_t> respPayload;
  MibPure::encodeResponseHeader(respPayload, /*sysUpTime*/0,
                                h.type == MibPure::PDU_TESTSET ? MibPure::ERR_NOT_WRITABLE
                                                               : MibPure::ERR_NO_ERROR,
                                h.type == MibPure::PDU_TESTSET ? 1 : 0);

  if (h.type == MibPure::PDU_GET || h.type == MibPure::PDU_GETNEXT) {
    std::vector<MibPure::SearchRange> ranges;
    MibPure::decodeSearchRanges(payload, 0, h.flags, ranges);
    for (auto &r : ranges) {
      if (h.type == MibPure::PDU_GET) resolveGet(r.start, respPayload);
      else                            resolveGetNext(r, respPayload);
    }
  } else if (h.type == MibPure::PDU_GETBULK) {
    // 1.1.72: GetBulk (RFC 2741 §7.2.3.3): the first non_repeaters
    // ranges once, the rest repeated up to max_repetitions times, each
    // repetition continuing from what the previous one returned.
    uint16_t nonRep = 0, maxRep = 0;
    std::vector<MibPure::SearchRange> ranges;
    if (MibPure::decodeGetBulkRequest(payload, 0, h.flags, nonRep, maxRep, ranges) > 0) {
      size_t n = std::min<size_t>(nonRep, ranges.size());
      for (size_t i = 0; i < n; i++) resolveGetNext(ranges[i], respPayload);
      std::vector<MibPure::SearchRange> rep(ranges.begin() + (long)n, ranges.end());
      const unsigned reps = std::min<unsigned>(maxRep, 256);   // 1.1.113: a table now (was 64 for four scalars)
      for (unsigned k = 0; k < reps && !rep.empty(); k++) {
        bool any = false;
        for (auto &r : rep) {
          auto got = resolveGetNext(r, respPayload);
          if (!got.empty()) { r.start = got; r.include = false; any = true; }
          else r.start = r.end.empty() ? std::vector<uint32_t>{~0u} : r.end;   // stays at the end
        }
        if (!any) break;
      }
    }
  }

  std::vector<uint8_t> respPdu;
  MibPure::Header rh;
  rh.version = AGENTX_VERSION;
  rh.type = MibPure::PDU_RESPONSE;
  rh.sessionId = h.sessionId;
  rh.transactionId = h.transactionId;
  rh.packetId = h.packetId;
  rh.payloadLen = (uint32_t)respPayload.size();
  MibPure::encodeHeader(respPdu, rh);
  respPdu.insert(respPdu.end(), respPayload.begin(), respPayload.end());
  if (!writeFull(g_agentxFd, respPdu.data(), respPdu.size()))   // 1.1.50: was unchecked
    dropConnection("write error");
  return true;
}

void shutdownAgentX() {
  if (g_agentxFd < 0)
    return;

  // Send Close PDU
  std::vector<uint8_t> payload;
  payload.push_back(1); // reason: shutdown
  payload.push_back(0); payload.push_back(0); payload.push_back(0);

  std::vector<uint8_t> pdu;
  encodeHeader(pdu, AGENTX_CLOSE_PDU, g_sessionId,
               ++g_transactionId, (uint32_t)payload.size());
  pdu.insert(pdu.end(), payload.begin(), payload.end());

  sendPdu(pdu);
  // Don't wait for response on shutdown

  ::close(g_agentxFd);
  g_agentxFd = -1;
  g_sessionId = 0;

  std::cerr << "crate-snmpd: AgentX session closed" << std::endl;
}

}
