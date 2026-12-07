// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// 1.1.113: what crate-snmpd serves, as one sorted list of (OID, value) —
// the four scalars and the crateContainerTable — so Get is an exact
// lookup and GetNext / GetBulk a lexicographic step through it; and the
// varbinds of the crateContainerStarted / Stopped notifications. Pure.
//
// The tree (CRATE-MIB.txt, enterprises 59999 — a placeholder number):
//   crate                       .1.3.6.1.4.1.59999
//   crateSystem                 .1
//     crateContainerCount       .1.1.0   Integer32
//     crateContainerRunning     .1.2.0   Integer32
//     crateVersion              .1.3.0   DisplayString
//     crateHostname             .1.4.0   DisplayString
//   crateContainers             .2
//     crateContainerTable       .2.1
//       crateContainerEntry     .2.1.1   INDEX crateContainerIndex (the jid)
//         .1 Index (not-accessible)  .2 Name  .3 JID  .4 State  .5 CpuPct
//         .6 MemKB (Gauge32)  .7 NetRx  .8 NetTx (Counter64)
//         .9 Uptime (TimeTicks)  .10 VncPort  .11 WsPort  .12 GuiMode
//   crateNotifications          .3
//     crateContainerStarted     .3.0.1   OBJECTS { Name, JID }
//     crateContainerStopped     .3.0.2   OBJECTS { Name, JID }

#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace MibView {

const std::vector<uint32_t> &baseOid();   // .1.3.6.1.4.1.59999

struct Scalars {
  int32_t count = 0;
  int32_t running = 0;
  std::string version;
  std::string hostname;
};

struct Row {
  int32_t index = 0;        // the jid
  std::string name;         // the container name
  int32_t jid = 0;
  int32_t state = 1;        // 0 stopped, 1 running, 2 starting, 3 dying
  int32_t cpuPct100 = 0;    // CPU % x 100
  uint32_t memKB = 0;
  uint64_t netRx = 0, netTx = 0;
  uint32_t uptimeTicks = 0; // hundredths of a second
  int32_t vncPort = 0, wsPort = 0;
  std::string guiMode;
};

struct Value {
  uint16_t type = 0;        // MibPure::VB_*
  int64_t num = 0;          // INTEGER / Gauge32 / Counter64 / TimeTicks
  std::string str;          // OCTET STRING
  std::vector<uint32_t> oid;   // OBJECT IDENTIFIER
};

struct Entry {
  std::vector<uint32_t> oid;
  Value value;
};

// Every served object, sorted by OID: the scalars, then the table column
// by column, each column's rows by index. Rows with an index <= 0 are
// left out; of two rows with one index, the first.
std::vector<Entry> build(const Scalars &s, const std::vector<Row> &rows);

// The index of the entry with exactly this OID; -1 when none.
int find(const std::vector<Entry> &view, const std::vector<uint32_t> &oid);

// The VarBind of an entry.
void encode(std::vector<uint8_t> &buf, const Entry &e);

// The column OID of a table cell: .2.1.1.<column>.<index>
std::vector<uint32_t> cellOid(uint32_t column, int32_t index);

enum class Notification { Started = 1, Stopped = 2 };
std::vector<uint32_t> notificationOid(Notification n);

// The VarBindList of an AgentX Notify (RFC 2741 §6.2.10):
// sysUpTime.0 (TimeTicks), snmpTrapOID.0 (the notification), then its
// OBJECTS — crateContainerName and crateContainerJID of that row.
std::vector<Entry> notificationVarBinds(Notification n, uint32_t sysUpTimeTicks,
                                        int32_t index, const std::string &name, int32_t jid);

// The payload of a Register PDU (RFC 2741 §6.2.3) for `subtree`, default
// context: timeout, priority, range_subid 0, reserved, the OID. Before
// 1.1.113 a 4-byte "context" came first that the default context does not
// have: net-snmp read the OID out of the wrong bytes ("Incomplete Object
// ID"), never answered, and crate-snmpd waited for it forever — nothing
// was ever registered.
std::vector<uint8_t> registerPayload(const std::vector<uint32_t> &subtree, uint8_t timeoutSec,
                                     uint8_t priority);

}
