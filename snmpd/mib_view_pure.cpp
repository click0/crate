// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "mib_view_pure.h"
#include "mib_pure.h"

#include <algorithm>
#include <set>

namespace MibView {

namespace {

std::vector<uint32_t> under(std::initializer_list<uint32_t> tail) {
  auto o = baseOid();
  o.insert(o.end(), tail);
  return o;
}

Value integer(int64_t v)   { Value x; x.type = MibPure::VB_INTEGER;   x.num = v; return x; }
Value gauge(int64_t v)     { Value x; x.type = MibPure::VB_GAUGE32;   x.num = v; return x; }
Value counter64(int64_t v) { Value x; x.type = MibPure::VB_COUNTER64; x.num = v; return x; }
Value ticks(int64_t v)     { Value x; x.type = MibPure::VB_TIMETICKS; x.num = v; return x; }
Value text(const std::string &s) { Value x; x.type = MibPure::VB_OCTETSTRING; x.str = s; return x; }
Value oidValue(const std::vector<uint32_t> &o) { Value x; x.type = MibPure::VB_OID; x.oid = o; return x; }

}

const std::vector<uint32_t> &baseOid() {
  static const std::vector<uint32_t> base = {1, 3, 6, 1, 4, 1, 59999};
  return base;
}

std::vector<uint32_t> cellOid(uint32_t column, int32_t index) {
  return under({2, 1, 1, column, (uint32_t)index});
}

std::vector<Entry> build(const Scalars &s, const std::vector<Row> &rowsIn) {
  std::vector<Entry> v;
  v.push_back({under({1, 1, 0}), integer(s.count)});
  v.push_back({under({1, 2, 0}), integer(s.running)});
  v.push_back({under({1, 3, 0}), text(s.version)});
  v.push_back({under({1, 4, 0}), text(s.hostname)});

  std::vector<Row> rows;
  std::set<int32_t> seen;
  for (const auto &r : rowsIn)
    if (r.index > 0 && seen.insert(r.index).second)
      rows.push_back(r);
  std::sort(rows.begin(), rows.end(), [](const Row &a, const Row &b) { return a.index < b.index; });
  // column-major, as a walk returns a table; column 1 (the index) is
  // not-accessible and not served
  for (uint32_t col = 2; col <= 12; col++)
    for (const auto &r : rows) {
      Value val;
      switch (col) {
      case 2:  val = text(r.name); break;
      case 3:  val = integer(r.jid); break;
      case 4:  val = integer(r.state); break;
      case 5:  val = integer(r.cpuPct100); break;
      case 6:  val = gauge(r.memKB); break;
      case 7:  val = counter64((int64_t)r.netRx); break;
      case 8:  val = counter64((int64_t)r.netTx); break;
      case 9:  val = ticks(r.uptimeTicks); break;
      case 10: val = integer(r.vncPort); break;
      case 11: val = integer(r.wsPort); break;
      case 12: val = text(r.guiMode); break;
      }
      v.push_back({cellOid(col, r.index), val});
    }
  return v;
}

int find(const std::vector<Entry> &view, const std::vector<uint32_t> &oid) {
  for (size_t i = 0; i < view.size(); i++)
    if (MibPure::oidEquals(view[i].oid, oid))
      return (int)i;
  return -1;
}

void encode(std::vector<uint8_t> &buf, const Entry &e) {
  switch (e.value.type) {
  case MibPure::VB_INTEGER:     MibPure::encodeVarBindInteger(buf, e.oid, (int32_t)e.value.num); break;
  case MibPure::VB_GAUGE32:     MibPure::encodeVarBindGauge32(buf, e.oid, (uint32_t)e.value.num); break;
  case MibPure::VB_COUNTER64:   MibPure::encodeVarBindCounter64(buf, e.oid, (uint64_t)e.value.num); break;
  case MibPure::VB_TIMETICKS:   MibPure::encodeVarBindTimeTicks(buf, e.oid, (uint32_t)e.value.num); break;
  case MibPure::VB_OCTETSTRING: MibPure::encodeVarBindOctetString(buf, e.oid, e.value.str); break;
  case MibPure::VB_OID:         MibPure::encodeVarBindOid(buf, e.oid, e.value.oid); break;
  default:                      MibPure::encodeVarBindNoSuchObject(buf, e.oid); break;
  }
}

std::vector<uint32_t> notificationOid(Notification n) {
  return under({3, 0, (uint32_t)n});
}

std::vector<Entry> notificationVarBinds(Notification n, uint32_t sysUpTimeTicks,
                                        int32_t index, const std::string &name, int32_t jid) {
  static const std::vector<uint32_t> sysUpTime = {1, 3, 6, 1, 2, 1, 1, 3, 0};
  static const std::vector<uint32_t> snmpTrapOID = {1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0};
  return {
    {sysUpTime, ticks(sysUpTimeTicks)},
    {snmpTrapOID, oidValue(notificationOid(n))},
    {cellOid(2, index), text(name)},
    {cellOid(3, index), integer(jid)},
  };
}

std::vector<uint8_t> registerPayload(const std::vector<uint32_t> &subtree, uint8_t timeoutSec,
                                     uint8_t priority) {
  std::vector<uint8_t> p;
  p.push_back(timeoutSec);
  p.push_back(priority);
  p.push_back(0);   // range_subid: no range
  p.push_back(0);   // reserved
  MibPure::encodeOid(p, subtree);
  return p;
}

}
