// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "jid_owner_registry_pure.h"
#include "jid_owner_registry.h"   // 1.1.87: the wrapper, for the grace test

#include <atf-c++.hpp>
#include <cstdio>
#include <set>

using JidOwnerRegistryPure::Entry;
using JidOwnerRegistryPure::EntryMap;
using JidOwnerRegistryPure::findOwnerByPath;
using JidOwnerRegistryPure::lookupByName;
using JidOwnerRegistryPure::parse;
using JidOwnerRegistryPure::serialize;

namespace {

EntryMap twoEntries() {
  EntryMap m;
  m[12] = Entry{1000, "web",       "/jails/web"};
  m[37] = Entry{1001, "build-vm",  "/zpool/jails/build_vm"};
  return m;
}

} // namespace

// --- serialize ---

ATF_TEST_CASE_WITHOUT_HEAD(serialize_empty_is_empty_string);
ATF_TEST_CASE_BODY(serialize_empty_is_empty_string) {
  ATF_REQUIRE_EQ(std::string(), serialize(EntryMap{}));
}

ATF_TEST_CASE_WITHOUT_HEAD(serialize_sorts_by_jid_and_terminates);
ATF_TEST_CASE_BODY(serialize_sorts_by_jid_and_terminates) {
  // std::map is keyed by jid, so insertion order is irrelevant — we
  // pin the expected output exactly to lock in the stable form.
  std::string s = serialize(twoEntries());
  ATF_REQUIRE_EQ(std::string("12\t1000\tweb\t/jails/web\n"
                             "37\t1001\tbuild-vm\t/zpool/jails/build_vm\n"),
                 s);
}

// --- parse: happy paths ---

ATF_TEST_CASE_WITHOUT_HEAD(parse_round_trips_serialize);
ATF_TEST_CASE_BODY(parse_round_trips_serialize) {
  auto in = twoEntries();
  EntryMap out; std::string err;
  ATF_REQUIRE(parse(serialize(in), out, err));
  ATF_REQUIRE(err.empty());
  ATF_REQUIRE_EQ(in.size(), out.size());
  ATF_REQUIRE_EQ(in[12].uid,  out[12].uid);
  ATF_REQUIRE_EQ(in[12].name, out[12].name);
  ATF_REQUIRE_EQ(in[12].path, out[12].path);
  ATF_REQUIRE_EQ(in[37].uid,  out[37].uid);
}

ATF_TEST_CASE_WITHOUT_HEAD(parse_skips_blank_and_comment_lines);
ATF_TEST_CASE_BODY(parse_skips_blank_and_comment_lines) {
  std::string input =
      "# crate jid->owner registry v1\n"
      "\n"
      "12\t1000\tweb\t/jails/web\n"
      "# inline comment\n"
      "37\t1001\tbuild\t/jails/build\n";
  EntryMap out; std::string err;
  ATF_REQUIRE(parse(input, out, err));
  ATF_REQUIRE_EQ(2u, out.size());
  ATF_REQUIRE_EQ(1000u, out[12].uid);
  ATF_REQUIRE_EQ(1001u, out[37].uid);
}

ATF_TEST_CASE_WITHOUT_HEAD(parse_accepts_empty_input);
ATF_TEST_CASE_BODY(parse_accepts_empty_input) {
  EntryMap out; std::string err;
  ATF_REQUIRE(parse("", out, err));
  ATF_REQUIRE(out.empty());
  ATF_REQUIRE(err.empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(parse_missing_trailing_newline_still_works);
ATF_TEST_CASE_BODY(parse_missing_trailing_newline_still_works) {
  EntryMap out; std::string err;
  ATF_REQUIRE(parse("9\t100\tapp\t/jails/app", out, err));
  ATF_REQUIRE_EQ(1u, out.size());
  ATF_REQUIRE_EQ("app", out[9].name);
}

// --- parse: fail-closed on malformed input ---

ATF_TEST_CASE_WITHOUT_HEAD(parse_rejects_wrong_column_count);
ATF_TEST_CASE_BODY(parse_rejects_wrong_column_count) {
  EntryMap out = {{99, Entry{1, "pre", "/x"}}};  // sentinel: must be cleared
  std::string err;
  ATF_REQUIRE(!parse("12\t1000\tonly3cols\n", out, err));
  ATF_REQUIRE(out.empty());
  ATF_REQUIRE(!err.empty());

  out = {{99, Entry{1, "pre", "/x"}}}; err.clear();
  ATF_REQUIRE(!parse("12\t1000\ttoo\tmany\tcols\n", out, err));
  ATF_REQUIRE(out.empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(parse_rejects_empty_column);
ATF_TEST_CASE_BODY(parse_rejects_empty_column) {
  EntryMap out; std::string err;
  // Empty name column ("") would otherwise produce a useless entry.
  ATF_REQUIRE(!parse("12\t1000\t\t/jails/web\n", out, err));
  ATF_REQUIRE(out.empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(parse_rejects_jid_out_of_range);
ATF_TEST_CASE_BODY(parse_rejects_jid_out_of_range) {
  EntryMap out; std::string err;
  ATF_REQUIRE(!parse("0\t1000\tweb\t/jails/web\n", out, err));        // jid=0
  out.clear(); err.clear();
  ATF_REQUIRE(!parse("1000000\t1000\tweb\t/jails/web\n", out, err));  // > JAIL_MAX
  out.clear(); err.clear();
  ATF_REQUIRE(!parse("abc\t1000\tweb\t/jails/web\n", out, err));      // non-numeric
  out.clear(); err.clear();
  ATF_REQUIRE(!parse("-3\t1000\tweb\t/jails/web\n", out, err));       // negative
}

ATF_TEST_CASE_WITHOUT_HEAD(parse_rejects_duplicate_jid);
ATF_TEST_CASE_BODY(parse_rejects_duplicate_jid) {
  EntryMap out; std::string err;
  // Two entries with the same jid: deduce that the file is corrupt and
  // refuse to load anything rather than silently picking the last one.
  ATF_REQUIRE(!parse("12\t1000\tweb\t/jails/web\n"
                     "12\t1001\tbuild\t/jails/build\n",
                     out, err));
  ATF_REQUIRE(out.empty());
  ATF_REQUIRE(err.find("duplicate") != std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(parse_error_message_carries_line_number);
ATF_TEST_CASE_BODY(parse_error_message_carries_line_number) {
  EntryMap out; std::string err;
  ATF_REQUIRE(!parse("# header\n"
                     "12\t1000\tweb\t/jails/web\n"
                     "garbage\n",
                     out, err));
  // Line 3 is the offender; the message must say so to give the
  // operator something to grep for in /var/db/crate/jid_owners.tsv.
  ATF_REQUIRE(err.find("line 3") != std::string::npos);
}

// --- lookupByName ---

ATF_TEST_CASE_WITHOUT_HEAD(lookup_by_name_hits);
ATF_TEST_CASE_BODY(lookup_by_name_hits) {
  auto m = twoEntries();
  unsigned jid = 0; Entry e;
  ATF_REQUIRE(lookupByName(m, "web", jid, e));
  ATF_REQUIRE_EQ(12u, jid);
  ATF_REQUIRE_EQ(1000u, e.uid);
  ATF_REQUIRE_EQ("/jails/web", e.path);
}

ATF_TEST_CASE_WITHOUT_HEAD(lookup_by_name_miss);
ATF_TEST_CASE_BODY(lookup_by_name_miss) {
  auto m = twoEntries();
  unsigned jid = 999; Entry e;
  ATF_REQUIRE(!lookupByName(m, "nonexistent", jid, e));
}

ATF_TEST_CASE_WITHOUT_HEAD(lookup_by_name_empty_map);
ATF_TEST_CASE_BODY(lookup_by_name_empty_map) {
  EntryMap m;
  unsigned jid; Entry e;
  ATF_REQUIRE(!lookupByName(m, "web", jid, e));
}

// --- findOwnerByPath ---

ATF_TEST_CASE_WITHOUT_HEAD(path_lookup_exact_match);
ATF_TEST_CASE_BODY(path_lookup_exact_match) {
  auto m = twoEntries();
  unsigned jid; Entry e;
  ATF_REQUIRE(findOwnerByPath(m, "/jails/web", jid, e));
  ATF_REQUIRE_EQ(12u, jid);
  ATF_REQUIRE_EQ(1000u, e.uid);
}

ATF_TEST_CASE_WITHOUT_HEAD(path_lookup_descendant_match);
ATF_TEST_CASE_BODY(path_lookup_descendant_match) {
  auto m = twoEntries();
  unsigned jid; Entry e;
  ATF_REQUIRE(findOwnerByPath(m, "/jails/web/dev", jid, e));
  ATF_REQUIRE_EQ(12u, jid);
  ATF_REQUIRE(findOwnerByPath(m, "/jails/web/etc/rc.conf", jid, e));
  ATF_REQUIRE_EQ(12u, jid);
}

ATF_TEST_CASE_WITHOUT_HEAD(path_lookup_slash_anchored_rejects_substring_neighbor);
ATF_TEST_CASE_BODY(path_lookup_slash_anchored_rejects_substring_neighbor) {
  // /jails/web should NOT match /jails/web2/anything. Slash-anchored
  // boundary is the whole point — names sharing a prefix are common
  // (web / web2 / webhook), and a substring match would let one
  // operator's mount target wander into another's tree.
  EntryMap m;
  m[12] = Entry{1000, "web",  "/jails/web"};
  unsigned jid; Entry e;
  ATF_REQUIRE(!findOwnerByPath(m, "/jails/web2", jid, e));
  ATF_REQUIRE(!findOwnerByPath(m, "/jails/web2/dev", jid, e));
  ATF_REQUIRE(!findOwnerByPath(m, "/jails/webhook/etc", jid, e));
  ATF_REQUIRE(!findOwnerByPath(m, "/jails/webextra", jid, e));
}

ATF_TEST_CASE_WITHOUT_HEAD(path_lookup_picks_longest_prefix);
ATF_TEST_CASE_BODY(path_lookup_picks_longest_prefix) {
  // Nested jails: /jails/outer registered AND /jails/outer/inner
  // registered. A query for /jails/outer/inner/dev must resolve to
  // the inner jail, not the outer one (most-specific wins).
  EntryMap m;
  m[5]  = Entry{1000, "outer", "/jails/outer"};
  m[6]  = Entry{1001, "inner", "/jails/outer/inner"};
  unsigned jid; Entry e;
  ATF_REQUIRE(findOwnerByPath(m, "/jails/outer/inner/dev", jid, e));
  ATF_REQUIRE_EQ(6u, jid);
  ATF_REQUIRE_EQ(1001u, e.uid);
  // A query that lives in outer but not in inner still resolves to outer.
  ATF_REQUIRE(findOwnerByPath(m, "/jails/outer/etc", jid, e));
  ATF_REQUIRE_EQ(5u, jid);
}

ATF_TEST_CASE_WITHOUT_HEAD(path_lookup_unknown_path_misses);
ATF_TEST_CASE_BODY(path_lookup_unknown_path_misses) {
  auto m = twoEntries();
  unsigned jid; Entry e;
  ATF_REQUIRE(!findOwnerByPath(m, "/zpool/elsewhere/foo", jid, e));
  ATF_REQUIRE(!findOwnerByPath(m, "/", jid, e));
  ATF_REQUIRE(!findOwnerByPath(m, "", jid, e));
}

ATF_TEST_CASE_WITHOUT_HEAD(path_lookup_skips_entries_with_empty_path);
ATF_TEST_CASE_BODY(path_lookup_skips_entries_with_empty_path) {
  // Defensive: an entry whose path is empty should never match
  // anything — otherwise every query would falsely resolve to it.
  EntryMap m;
  m[7] = Entry{1000, "broken", ""};
  unsigned jid; Entry e;
  ATF_REQUIRE(!findOwnerByPath(m, "/jails/anything", jid, e));
  ATF_REQUIRE(!findOwnerByPath(m, "",                jid, e));
}

// --- 1.1.36: reconcile against a live probe ---

namespace {
Entry mk(uint32_t uid, const char *name, const char *path) {
  Entry e; e.uid = uid; e.name = name; e.path = path; return e;
}
} // namespace

ATF_TEST_CASE_WITHOUT_HEAD(reconcile_drops_dead_and_renamed_keeps_live);
ATF_TEST_CASE_BODY(reconcile_drops_dead_and_renamed_keeps_live) {
  EntryMap m;
  m[1] = mk(1000, "web_pid10",  "/jails-tenants/1000/web");    // alive, same name
  m[2] = mk(1001, "db_pid11",   "/jails-tenants/1001/db");     // jid reused by another jail
  m[3] = mk(1000, "old_pid12",  "/jails-tenants/1000/old");    // gone
  m[4] = mk(1002, "mail_pid13", "/jails-tenants/1002/mail");   // alive
  // The daemon's probe: "a jail with this jid exists AND carries this name".
  auto live = [](unsigned jid, const Entry &e) {
    switch (jid) {
      case 1: return e.name == "web_pid10";
      case 2: return e.name == "other_pid99";   // kernel now has a different jail at jid 2
      case 4: return e.name == "mail_pid13";
      default: return false;                    // jid 3: no such jail
    }
  };
  size_t dropped = JidOwnerRegistryPure::reconcile(m, live);
  ATF_REQUIRE_EQ(dropped, (size_t)2);
  ATF_REQUIRE_EQ(m.size(), (size_t)2);
  ATF_REQUIRE(m.count(1) == 1);
  ATF_REQUIRE(m.count(4) == 1);
  ATF_REQUIRE(m.count(2) == 0);   // the reused jid no longer grants 1001 anything
  ATF_REQUIRE(m.count(3) == 0);
  // Idempotent: a second pass drops nothing.
  ATF_REQUIRE_EQ(JidOwnerRegistryPure::reconcile(m, live), (size_t)0);
  // The on-disk form reflects the pruned map.
  ATF_REQUIRE(JidOwnerRegistryPure::serialize(m).find("db_pid11") == std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(reconcile_without_probe_is_noop);
ATF_TEST_CASE_BODY(reconcile_without_probe_is_noop) {
  EntryMap m;
  m[1] = mk(1000, "web_pid10", "/jails-tenants/1000/web");
  ATF_REQUIRE_EQ(JidOwnerRegistryPure::reconcile(m, JidOwnerRegistryPure::LiveProbe{}),
                 (size_t)0);
  ATF_REQUIRE_EQ(m.size(), (size_t)1);
  // An empty map is fine too.
  EntryMap empty;
  ATF_REQUIRE_EQ(JidOwnerRegistryPure::reconcile(empty, [](unsigned, const Entry &) { return false; }),
                 (size_t)0);
}

// 1.1.87: after destroy_jail forgets a jail, its owner's trailing
// teardown (release_fw_lease by jid, flush_pf_anchor by name) must still
// authorize — but only the owner, and only until a reused jid/name is
// recorded live.
ATF_TEST_CASE_WITHOUT_HEAD(grace_lets_owner_clean_up_just_destroyed_jail);
ATF_TEST_CASE_BODY(grace_lets_owner_clean_up_just_destroyed_jail) {
  const char *path = "jid_owners_grace.tsv";
  std::remove(path);
  JidOwnerRegistry reg(path);
  // 1.1.126: the grace list answers only with the in-use probes set, and
  // only for a jid / name nothing holds now
  std::set<unsigned> liveJids;
  std::set<std::string> liveNames;
  reg.setInUseProbes([&liveJids](unsigned j) { return liveJids.count(j) > 0; },
                     [&liveNames](const std::string &n) { return liveNames.count(n) > 0; });
  reg.recordCreate(7, 1000, "web_pid7", "/var/run/crate/1000/jail-web");
  ATF_REQUIRE(reg.lookupByJid(7).known);
  // 1.1.173: what is recorded, by jid
  {
    const auto all = reg.entries();
    ATF_REQUIRE_EQ(all.size(), 1u);
    ATF_REQUIRE_EQ(all.begin()->first, 7u);
    ATF_REQUIRE_EQ(all.begin()->second.uid, 1000u);
    ATF_REQUIRE_EQ(all.begin()->second.name, std::string("web_pid7"));
  }
  ATF_REQUIRE(reg.forgetByJid(7));
  // live map no longer has it, but the grace keeps the owner reachable
  ATF_REQUIRE_EQ(reg.size(), 0u);
  ATF_REQUIRE(reg.entries().empty());
  auto bj = reg.lookupByJid(7);
  ATF_REQUIRE(bj.known); ATF_REQUIRE_EQ(bj.uid, 1000u);
  auto bn = reg.lookupByName("web_pid7");
  ATF_REQUIRE(bn.known); ATF_REQUIRE_EQ(bn.uid, 1000u);
  // an unrelated jid/name is still unknown
  ATF_REQUIRE(!reg.lookupByJid(8).known);
  ATF_REQUIRE(!reg.lookupByName("other").known);
  // a reused jid recorded live wins and drops the tombstone
  reg.recordCreate(7, 1001, "web_pid7b", "/var/run/crate/1001/jail-web");
  auto re = reg.lookupByJid(7);
  ATF_REQUIRE(re.known); ATF_REQUIRE_EQ(re.uid, 1001u);
  // the old name's tombstone is gone (same jid was reused)
  ATF_REQUIRE(!reg.lookupByName("web_pid7").known);
  std::remove(path);

  // The real teardown path: the entry is evicted by the live-probe on
  // lookup (crate(1)'s destroy_jail by jid-as-name misses forget), not
  // by forget*. That eviction must also feed the grace so the SAME
  // lookup, and the caller's trailing release/flush, still authorize.
  const char *p2 = "jid_owners_grace2.tsv";
  std::remove(p2);
  JidOwnerRegistry reg2(p2);
  reg2.setInUseProbes([](unsigned) { return false; }, [](const std::string &) { return false; });
  reg2.recordCreate(5, 1000, "web_pid5", "/var/run/crate/1000/jail-w5");
  bool alive = true;
  reg2.setLiveProbe([&alive](unsigned, const JidOwnerRegistryPure::Entry &) { return alive; });
  alive = false;   // the jail is gone
  auto g1 = reg2.lookupByJid(5);       // evicts from entries_ AND remembers
  ATF_REQUIRE(g1.known); ATF_REQUIRE_EQ(g1.uid, 1000u);
  ATF_REQUIRE_EQ(reg2.size(), 0u);     // live map emptied
  auto g2 = reg2.lookupByName("web_pid5");   // still owned via grace
  ATF_REQUIRE(g2.known); ATF_REQUIRE_EQ(g2.uid, 1000u);
  std::remove(p2);
}

// 1.1.126 (the privops audit): a tenant created and destroyed a jail on
// the jid (or with the name) root's next jail took; the tombstone handed
// root's jail to the tenant. Not while anything holds that jid / name.
ATF_TEST_CASE_WITHOUT_HEAD(grace_not_for_a_jid_another_jail_holds);
ATF_TEST_CASE_BODY(grace_not_for_a_jid_another_jail_holds) {
  const char *path = "jid_owners_grace3.tsv";
  std::remove(path);
  JidOwnerRegistry reg(path);
  std::set<unsigned> liveJids;
  std::set<std::string> liveNames;
  reg.setInUseProbes([&liveJids](unsigned j) { return liveJids.count(j) > 0; },
                     [&liveNames](const std::string &n) { return liveNames.count(n) > 0; });
  reg.recordCreate(4, 1002, "x_pid4", "/var/run/crate/1002/jx");
  ATF_REQUIRE(reg.forgetByJid(4));
  ATF_REQUIRE(reg.lookupByJid(4).known);          // its own teardown, nothing on jid 4
  liveJids.insert(4);                             // root's jail took jid 4 (not recorded)
  ATF_REQUIRE(!reg.lookupByJid(4).known);
  liveNames.insert("x_pid4");
  ATF_REQUIRE(!reg.lookupByName("x_pid4").known);
  // without the probes the grace list answers nothing
  JidOwnerRegistry bare("jid_owners_grace4.tsv");
  bare.recordCreate(6, 1002, "y", "/var/run/crate/1002/jy");
  ATF_REQUIRE(bare.forgetByJid(6));
  ATF_REQUIRE(!bare.lookupByJid(6).known);
  ATF_REQUIRE(!bare.lookupByName("y").known);
  std::remove(path);
  std::remove("jid_owners_grace4.tsv");
}

// 1.1.96: byName / byPath skip rows of jails that are gone instead of
// answering from them (byPath) or giving up at the first (byName).
ATF_TEST_CASE_WITHOUT_HEAD(lookups_skip_stale_rows);
ATF_TEST_CASE_BODY(lookups_skip_stale_rows) {
  const char *path = "jid_owners_stale.tsv";
  std::remove(path);
  JidOwnerRegistry reg(path);
  // jid 3: a dead jail of uid 1000; jid 9: a live jail of uid 1001 with
  // the same name (jids are reused, names are not unique in the map).
  reg.recordCreate(3, 1000, "web", "/var/run/crate/1000/jail-web-aaaaaaaa");
  reg.recordCreate(9, 1001, "web", "/var/run/crate/1001/jail-web-bbbbbbbb");
  std::set<unsigned> live = {9};
  reg.setLiveProbe([&live](unsigned jid, const JidOwnerRegistryPure::Entry &) {
    return live.count(jid) > 0;
  });
  auto n = reg.lookupByName("web");          // first row (jid 3) is stale
  ATF_REQUIRE(n.known);
  ATF_REQUIRE_EQ(n.uid, 1001u);              // the live row, not "unknown"

  // byPath: a dead jail's path no longer has an owner.
  auto p1 = reg.lookupByPath("/var/run/crate/1000/jail-web-aaaaaaaa/dev");
  ATF_REQUIRE(!p1.known);
  auto p2 = reg.lookupByPath("/var/run/crate/1001/jail-web-bbbbbbbb/dev");
  ATF_REQUIRE(p2.known);
  ATF_REQUIRE_EQ(p2.uid, 1001u);

  // A stale nested jail falls back to its live parent.
  reg.recordCreate(11, 1002, "inner", "/var/run/crate/1001/jail-web-bbbbbbbb/inner");
  auto p3 = reg.lookupByPath("/var/run/crate/1001/jail-web-bbbbbbbb/inner/dev");
  ATF_REQUIRE(p3.known);
  ATF_REQUIRE_EQ(p3.uid, 1001u);
  std::remove(path);
}

// 1.1.100: a jid past 65535 (jids grow until a reboot) is written by
// recordCreate and must load again — the old bound made crated refuse to
// start on its own file.
ATF_TEST_CASE_WITHOUT_HEAD(parse_accepts_jids_up_to_jail_max);
ATF_TEST_CASE_BODY(parse_accepts_jids_up_to_jail_max) {
  EntryMap in;
  JidOwnerRegistryPure::Entry e;
  e.uid = 1001; e.name = "web"; e.path = "/home/alice/.crate/jails/web";
  in[65536] = e;
  e.name = "db";  e.path = "/home/alice/.crate/jails/db";
  in[999999] = e;
  EntryMap out; std::string err;
  ATF_REQUIRE(parse(serialize(in), out, err));
  ATF_REQUIRE_EQ(out.size(), 2u);
  ATF_REQUIRE_EQ(out[65536].name, "web");
  ATF_REQUIRE_EQ(out[999999].uid, 1001u);
}

ATF_INIT_TEST_CASES(tcs) {
  ATF_ADD_TEST_CASE(tcs, parse_accepts_jids_up_to_jail_max);
  ATF_ADD_TEST_CASE(tcs, serialize_empty_is_empty_string);
  ATF_ADD_TEST_CASE(tcs, serialize_sorts_by_jid_and_terminates);
  ATF_ADD_TEST_CASE(tcs, parse_round_trips_serialize);
  ATF_ADD_TEST_CASE(tcs, parse_skips_blank_and_comment_lines);
  ATF_ADD_TEST_CASE(tcs, parse_accepts_empty_input);
  ATF_ADD_TEST_CASE(tcs, parse_missing_trailing_newline_still_works);
  ATF_ADD_TEST_CASE(tcs, parse_rejects_wrong_column_count);
  ATF_ADD_TEST_CASE(tcs, parse_rejects_empty_column);
  ATF_ADD_TEST_CASE(tcs, parse_rejects_jid_out_of_range);
  ATF_ADD_TEST_CASE(tcs, parse_rejects_duplicate_jid);
  ATF_ADD_TEST_CASE(tcs, parse_error_message_carries_line_number);
  ATF_ADD_TEST_CASE(tcs, lookup_by_name_hits);
  ATF_ADD_TEST_CASE(tcs, lookup_by_name_miss);
  ATF_ADD_TEST_CASE(tcs, lookup_by_name_empty_map);
  ATF_ADD_TEST_CASE(tcs, path_lookup_exact_match);
  ATF_ADD_TEST_CASE(tcs, path_lookup_descendant_match);
  ATF_ADD_TEST_CASE(tcs, path_lookup_slash_anchored_rejects_substring_neighbor);
  ATF_ADD_TEST_CASE(tcs, path_lookup_picks_longest_prefix);
  ATF_ADD_TEST_CASE(tcs, path_lookup_unknown_path_misses);
  ATF_ADD_TEST_CASE(tcs, path_lookup_skips_entries_with_empty_path);
  ATF_ADD_TEST_CASE(tcs, reconcile_drops_dead_and_renamed_keeps_live);
  ATF_ADD_TEST_CASE(tcs, reconcile_without_probe_is_noop);
  ATF_ADD_TEST_CASE(tcs, grace_lets_owner_clean_up_just_destroyed_jail);
  ATF_ADD_TEST_CASE(tcs, grace_not_for_a_jid_another_jail_holds);   // 1.1.126
  ATF_ADD_TEST_CASE(tcs, lookups_skip_stale_rows);
}
