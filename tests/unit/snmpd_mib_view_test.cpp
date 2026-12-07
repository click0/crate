// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// 1.1.113: what crate-snmpd serves (MibView) — sorted, walkable, the
// table, the notifications and an RFC 2741 Register payload.

#include "mib_view_pure.h"
#include "mib_pure.h"

#include <atf-c++.hpp>

#include <string>
#include <vector>

using namespace MibView;
using O = std::vector<uint32_t>;

static O at(std::initializer_list<uint32_t> tail) {
  O o = {1, 3, 6, 1, 4, 1, 59999};
  o.insert(o.end(), tail);
  return o;
}

static std::vector<Row> twoRows() {
  Row web;
  web.index = web.jid = 12;
  web.name = "web";
  web.cpuPct100 = 1200;
  web.memKB = 2048;
  web.netRx = 5000000000ULL;
  web.netTx = 77;
  web.uptimeTicks = 6000;
  Row db;
  db.index = db.jid = 3;
  db.name = "db";
  db.state = 3;
  return {web, db};
}

ATF_TEST_CASE_WITHOUT_HEAD(view_is_sorted_and_complete);
ATF_TEST_CASE_BODY(view_is_sorted_and_complete)
{
  Scalars s;
  s.count = 2;
  s.running = 1;
  s.version = "1.1.113";
  s.hostname = "h";
  auto v = build(s, twoRows());
  // 4 scalars + 11 columns x 2 rows (column 1, the index, is not served)
  ATF_REQUIRE_EQ(v.size(), (size_t)(4 + 11 * 2));
  for (size_t i = 1; i < v.size(); i++)
    ATF_REQUIRE(MibPure::compareOid(v[i - 1].oid, v[i].oid) < 0);
  // the scalars where CRATE-MIB.txt has them
  ATF_REQUIRE(v[0].oid == at({1, 1, 0}) && v[0].value.num == 2);
  ATF_REQUIRE(v[1].oid == at({1, 2, 0}) && v[1].value.num == 1);
  ATF_REQUIRE(v[2].oid == at({1, 3, 0}) && v[2].value.str == "1.1.113");
  ATF_REQUIRE(v[3].oid == at({1, 4, 0}) && v[3].value.str == "h");
  // column-major, rows by index (the jid): db (3) before web (12)
  ATF_REQUIRE(v[4].oid == at({2, 1, 1, 2, 3}) && v[4].value.str == "db");
  ATF_REQUIRE(v[5].oid == at({2, 1, 1, 2, 12}) && v[5].value.str == "web");
  ATF_REQUIRE(v[find(v, at({2, 1, 1, 4, 3}))].value.num == 3);              // dying
  ATF_REQUIRE(v[find(v, at({2, 1, 1, 5, 12}))].value.num == 1200);          // CPU % x 100
  ATF_REQUIRE_EQ(v[find(v, at({2, 1, 1, 6, 12}))].value.type, (uint16_t)MibPure::VB_GAUGE32);
  ATF_REQUIRE_EQ((uint64_t)v[find(v, at({2, 1, 1, 7, 12}))].value.num, 5000000000ULL);
  ATF_REQUIRE_EQ(v[find(v, at({2, 1, 1, 7, 12}))].value.type, (uint16_t)MibPure::VB_COUNTER64);
  ATF_REQUIRE_EQ(v[find(v, at({2, 1, 1, 9, 12}))].value.type, (uint16_t)MibPure::VB_TIMETICKS);
  ATF_REQUIRE_EQ(find(v, at({2, 1, 1, 1, 12})), -1);   // not-accessible
  ATF_REQUIRE_EQ(find(v, at({2, 1, 1, 2, 7})), -1);    // no such row
  ATF_REQUIRE(v.back().oid == at({2, 1, 1, 12, 12}));
}

ATF_TEST_CASE_WITHOUT_HEAD(walk_through_the_table);
ATF_TEST_CASE_BODY(walk_through_the_table)
{
  auto v = build(Scalars{}, twoRows());
  std::vector<O> oids;
  for (auto &e : v) oids.push_back(e.oid);
  // from the subtree root a walk starts at the first scalar ...
  MibPure::SearchRange r;
  r.start = at({});
  ATF_REQUIRE_EQ(MibPure::pickNext(oids, r), 0);
  // ... from the last scalar it goes into the table ...
  r.start = at({1, 4, 0});
  ATF_REQUIRE(oids[(size_t)MibPure::pickNext(oids, r)] == at({2, 1, 1, 2, 3}));
  // ... from a column's last row to the next column's first ...
  r.start = at({2, 1, 1, 2, 12});
  ATF_REQUIRE(oids[(size_t)MibPure::pickNext(oids, r)] == at({2, 1, 1, 3, 3}));
  // ... and off its end
  r.start = at({2, 1, 1, 12, 12});
  ATF_REQUIRE_EQ(MibPure::pickNext(oids, r), -1);
  // a row index of 0 or less is no row; a duplicate index counts once
  std::vector<Row> rows = twoRows();
  Row bad;
  bad.index = 0;
  bad.name = "x";
  rows.push_back(bad);
  rows.push_back(twoRows()[0]);
  ATF_REQUIRE_EQ(build(Scalars{}, rows).size(), (size_t)(4 + 11 * 2));
  // an empty table: the scalars only
  ATF_REQUIRE_EQ(build(Scalars{}, {}).size(), (size_t)4);
}

ATF_TEST_CASE_WITHOUT_HEAD(encode_each_type);
ATF_TEST_CASE_BODY(encode_each_type)
{
  auto v = build(Scalars{}, twoRows());
  for (auto &e : v) {
    std::vector<uint8_t> buf;
    encode(buf, e);
    // network byte order: the type tag in the first two bytes
    ATF_REQUIRE(buf.size() >= 8);
    ATF_REQUIRE_EQ((uint16_t)((buf[0] << 8) | buf[1]), e.value.type);
  }
}

ATF_TEST_CASE_WITHOUT_HEAD(notifications);
ATF_TEST_CASE_BODY(notifications)
{
  ATF_REQUIRE(notificationOid(Notification::Started) == at({3, 0, 1}));
  ATF_REQUIRE(notificationOid(Notification::Stopped) == at({3, 0, 2}));
  auto vb = notificationVarBinds(Notification::Stopped, 4200, 12, "web", 12);
  ATF_REQUIRE_EQ(vb.size(), (size_t)4);
  // RFC 2741 §6.2.10: sysUpTime.0 first, then snmpTrapOID.0
  ATF_REQUIRE(vb[0].oid == O({1, 3, 6, 1, 2, 1, 1, 3, 0}));
  ATF_REQUIRE_EQ(vb[0].value.type, (uint16_t)MibPure::VB_TIMETICKS);
  ATF_REQUIRE(vb[1].oid == O({1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0}));
  ATF_REQUIRE_EQ(vb[1].value.type, (uint16_t)MibPure::VB_OID);
  ATF_REQUIRE(vb[1].value.oid == at({3, 0, 2}));
  // the OBJECTS of the notification, at that row
  ATF_REQUIRE(vb[2].oid == at({2, 1, 1, 2, 12}) && vb[2].value.str == "web");
  ATF_REQUIRE(vb[3].oid == at({2, 1, 1, 3, 12}) && vb[3].value.num == 12);
}

ATF_TEST_CASE_WITHOUT_HEAD(register_payload_has_no_context);
ATF_TEST_CASE_BODY(register_payload_has_no_context)
{
  auto p = registerPayload(baseOid(), 5, 127);
  // timeout, priority, range_subid, reserved — then the OID at once
  ATF_REQUIRE_EQ(p[0], 5);
  ATF_REQUIRE_EQ(p[1], 127);
  ATF_REQUIRE_EQ(p[2], 0);
  ATF_REQUIRE_EQ(p[3], 0);
  std::vector<uint8_t> oid;
  MibPure::encodeOid(oid, baseOid());
  ATF_REQUIRE_EQ(p.size(), 4 + oid.size());
  ATF_REQUIRE(std::vector<uint8_t>(p.begin() + 4, p.end()) == oid);
  // the OID decodes back from where the master reads it
  std::vector<uint32_t> back;
  bool include = false;
  ATF_REQUIRE(MibPure::decodeOid(p, 4, back, &include) > 0);
  ATF_REQUIRE(back == baseOid());
}

ATF_INIT_TEST_CASES(tcs)
{
  ATF_ADD_TEST_CASE(tcs, view_is_sorted_and_complete);
  ATF_ADD_TEST_CASE(tcs, walk_through_the_table);
  ATF_ADD_TEST_CASE(tcs, encode_each_type);
  ATF_ADD_TEST_CASE(tcs, notifications);
  ATF_ADD_TEST_CASE(tcs, register_payload_has_no_context);
}
