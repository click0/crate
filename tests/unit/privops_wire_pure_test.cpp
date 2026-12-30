// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "privops_wire_pure.h"

#include <atf-c++.hpp>

#include <map>
#include <string>
#include <vector>

using namespace PrivOpsWirePure;
using PrivOpsPure::Verb;

// --- Generic extractors ---

ATF_TEST_CASE_WITHOUT_HEAD(extract_string_present_absent_wrong_type);
ATF_TEST_CASE_BODY(extract_string_present_absent_wrong_type) {
  std::string out;
  // Present
  ATF_REQUIRE_EQ(extractStringField(R"({"name":"foo"})", "name", out),
                 std::string(kPresent));
  ATF_REQUIRE_EQ(out, std::string("foo"));
  // Absent -> empty
  ATF_REQUIRE_EQ(extractStringField(R"({"x":"y"})", "name", out),
                 std::string(""));
  // Wrong type (number)
  std::string err = extractStringField(R"({"name":42})", "name", out);
  ATF_REQUIRE(!err.empty());
  ATF_REQUIRE(err != kPresent);
}

ATF_TEST_CASE_WITHOUT_HEAD(extract_string_decodes_escapes);
ATF_TEST_CASE_BODY(extract_string_decodes_escapes) {
  std::string out;
  ATF_REQUIRE_EQ(extractStringField(R"({"name":"a\"b\\c"})", "name", out),
                 std::string(kPresent));
  ATF_REQUIRE_EQ(out, std::string("a\"b\\c"));
}

ATF_TEST_CASE_WITHOUT_HEAD(extract_string_unterminated);
ATF_TEST_CASE_BODY(extract_string_unterminated) {
  std::string out;
  std::string err = extractStringField(R"({"name":"foo)", "name", out);
  ATF_REQUIRE(!err.empty());
  ATF_REQUIRE(err != kPresent);
}

ATF_TEST_CASE_WITHOUT_HEAD(extract_long_present_absent_wrong);
ATF_TEST_CASE_BODY(extract_long_present_absent_wrong) {
  long v = 0;
  ATF_REQUIRE_EQ(extractLongField(R"({"jid":42})", "jid", v),
                 std::string(kPresent));
  ATF_REQUIRE_EQ(v, 42);

  ATF_REQUIRE_EQ(extractLongField(R"({"x":1})", "jid", v),
                 std::string(""));

  std::string err = extractLongField(R"({"jid":"foo"})", "jid", v);
  ATF_REQUIRE(!err.empty());
  ATF_REQUIRE(err != kPresent);

  // Negative integers ok
  ATF_REQUIRE_EQ(extractLongField(R"({"jid":-1})", "jid", v),
                 std::string(kPresent));
  ATF_REQUIRE_EQ(v, -1);

  // Floats rejected
  err = extractLongField(R"({"jid":1.5})", "jid", v);
  ATF_REQUIRE(!err.empty());
  ATF_REQUIRE(err != kPresent);
}

ATF_TEST_CASE_WITHOUT_HEAD(extract_unsigned_rejects_negative);
ATF_TEST_CASE_BODY(extract_unsigned_rejects_negative) {
  unsigned v = 0;
  ATF_REQUIRE_EQ(extractUnsignedField(R"({"set":5})", "set", v),
                 std::string(kPresent));
  ATF_REQUIRE_EQ(v, 5u);

  std::string err = extractUnsignedField(R"({"set":-1})", "set", v);
  ATF_REQUIRE(!err.empty());
  ATF_REQUIRE(err != kPresent);
}

ATF_TEST_CASE_WITHOUT_HEAD(extract_bool);
ATF_TEST_CASE_BODY(extract_bool) {
  bool v = false;
  ATF_REQUIRE_EQ(extractBoolField(R"({"vnet":true})", "vnet", v),
                 std::string(kPresent));
  ATF_REQUIRE(v);

  v = true;
  ATF_REQUIRE_EQ(extractBoolField(R"({"vnet":false})", "vnet", v),
                 std::string(kPresent));
  ATF_REQUIRE(!v);

  std::string err = extractBoolField(R"({"vnet":"yes"})", "vnet", v);
  ATF_REQUIRE(!err.empty());
  ATF_REQUIRE(err != kPresent);
}

ATF_TEST_CASE_WITHOUT_HEAD(require_field_reports_missing);
ATF_TEST_CASE_BODY(require_field_reports_missing) {
  std::string s;
  std::string err = requireStringField(R"({})", "name", s);
  ATF_REQUIRE(!err.empty());
  ATF_REQUIRE(err.find("missing") != std::string::npos);
  ATF_REQUIRE(err.find("name") != std::string::npos);

  long v = 0;
  err = requireLongField(R"({})", "jid", v);
  ATF_REQUIRE(err.find("missing") != std::string::npos);
}

// --- parseVerbFromPath ---

ATF_TEST_CASE_WITHOUT_HEAD(verb_path_known);
ATF_TEST_CASE_BODY(verb_path_known) {
  ATF_REQUIRE(parseVerbFromPath("/api/v1/privops/create_jail") == Verb::CreateJail);
  ATF_REQUIRE(parseVerbFromPath("/api/v1/privops/set_rctl") == Verb::SetRctl);
  ATF_REQUIRE(parseVerbFromPath("/api/v1/privops/add_pf_rule") == Verb::AddPfRule);
}

ATF_TEST_CASE_WITHOUT_HEAD(verb_path_rejects_garbage);
ATF_TEST_CASE_BODY(verb_path_rejects_garbage) {
  ATF_REQUIRE(parseVerbFromPath("") == Verb::Unknown);
  ATF_REQUIRE(parseVerbFromPath("/api/v1/privops/") == Verb::Unknown);
  ATF_REQUIRE(parseVerbFromPath("/api/v1/privops/create_jail/") == Verb::Unknown);
  ATF_REQUIRE(parseVerbFromPath("/api/v1/privops/create_jail/extra") == Verb::Unknown);
  ATF_REQUIRE(parseVerbFromPath("/api/v1/privops/unknown_verb") == Verb::Unknown);
  ATF_REQUIRE(parseVerbFromPath("/api/v1/containers/foo") == Verb::Unknown);
}

// --- Per-verb parsers ---

ATF_TEST_CASE_WITHOUT_HEAD(parse_create_jail_minimal);
ATF_TEST_CASE_BODY(parse_create_jail_minimal) {
  PrivOpsPure::CreateJailReq r;
  ATF_REQUIRE_EQ(parseCreateJail(
      R"({"name":"alpine","path":"/zroot/jails/alpine"})", r),
      std::string());
  ATF_REQUIRE_EQ(r.name, std::string("alpine"));
  ATF_REQUIRE_EQ(r.path, std::string("/zroot/jails/alpine"));
  ATF_REQUIRE_EQ(r.hostname, std::string());
  ATF_REQUIRE(!r.vnet);
}

ATF_TEST_CASE_WITHOUT_HEAD(parse_create_jail_full);
ATF_TEST_CASE_BODY(parse_create_jail_full) {
  PrivOpsPure::CreateJailReq r;
  ATF_REQUIRE_EQ(parseCreateJail(
      R"({"name":"a","path":"/p","hostname":"h.local","vnet":true,"parameters":"allow.raw_sockets=1"})",
      r),
      std::string());
  ATF_REQUIRE_EQ(r.hostname, std::string("h.local"));
  ATF_REQUIRE(r.vnet);
  ATF_REQUIRE_EQ(r.parameters, std::string("allow.raw_sockets=1"));
}

ATF_TEST_CASE_WITHOUT_HEAD(parse_create_jail_missing_required);
ATF_TEST_CASE_BODY(parse_create_jail_missing_required) {
  PrivOpsPure::CreateJailReq r;
  std::string err = parseCreateJail(R"({"path":"/p"})", r);
  ATF_REQUIRE(!err.empty());
  ATF_REQUIRE(err.find("name") != std::string::npos);

  err = parseCreateJail(R"({"name":"a"})", r);
  ATF_REQUIRE(!err.empty());
  ATF_REQUIRE(err.find("path") != std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(parse_destroy_jail);
ATF_TEST_CASE_BODY(parse_destroy_jail) {
  PrivOpsPure::DestroyJailReq r;
  ATF_REQUIRE_EQ(parseDestroyJail(R"({"name":"foo","force":true})", r), std::string());
  ATF_REQUIRE_EQ(r.name, std::string("foo"));
  ATF_REQUIRE(r.force);
  // force defaults to false
  PrivOpsPure::DestroyJailReq r2;
  ATF_REQUIRE_EQ(parseDestroyJail(R"({"name":"foo"})", r2), std::string());
  ATF_REQUIRE(!r2.force);
}

ATF_TEST_CASE_WITHOUT_HEAD(parse_mount_nullfs);
ATF_TEST_CASE_BODY(parse_mount_nullfs) {
  PrivOpsPure::MountNullfsReq r;
  ATF_REQUIRE_EQ(parseMountNullfs(
      R"({"source":"/host","target":"/jail/host","read_only":false})", r),
      std::string());
  ATF_REQUIRE_EQ(r.source, std::string("/host"));
  ATF_REQUIRE_EQ(r.target, std::string("/jail/host"));
  ATF_REQUIRE(!r.readOnly);

  // read_only defaults to true
  PrivOpsPure::MountNullfsReq r2;
  ATF_REQUIRE_EQ(parseMountNullfs(
      R"({"source":"/h","target":"/j"})", r2),
      std::string());
  ATF_REQUIRE(r2.readOnly);
}

ATF_TEST_CASE_WITHOUT_HEAD(parse_set_rctl);
ATF_TEST_CASE_BODY(parse_set_rctl) {
  PrivOpsPure::SetRctlReq r;
  ATF_REQUIRE_EQ(parseSetRctl(
      R"({"jid":7,"key":"pcpu","value":"20"})", r),
      std::string());
  ATF_REQUIRE_EQ(r.jid, 7);
  ATF_REQUIRE_EQ(r.key, std::string("pcpu"));
  ATF_REQUIRE_EQ(r.rawValue, std::string("20"));

  // Missing jid -> error
  std::string err = parseSetRctl(R"({"key":"pcpu","value":"20"})", r);
  ATF_REQUIRE(err.find("jid") != std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(parse_attach_zfs);
ATF_TEST_CASE_BODY(parse_attach_zfs) {
  PrivOpsPure::AttachZfsReq r;
  ATF_REQUIRE_EQ(parseAttachZfs(
      R"({"jid":3,"dataset":"zroot/jails/alpine"})", r),
      std::string());
  ATF_REQUIRE_EQ(r.jid, 3);
  ATF_REQUIRE_EQ(r.dataset, std::string("zroot/jails/alpine"));
}

ATF_TEST_CASE_WITHOUT_HEAD(parse_configure_iface_optional_fields);
ATF_TEST_CASE_BODY(parse_configure_iface_optional_fields) {
  PrivOpsPure::ConfigureIfaceReq r;
  ATF_REQUIRE_EQ(parseConfigureIface(
      R"({"jid":5,"ifname":"epair0b","bridge":"bridge0","ipv4_cidr":"10.0.0.5/24"})",
      r),
      std::string());
  ATF_REQUIRE_EQ(r.jid, 5);
  ATF_REQUIRE_EQ(r.ifname, std::string("epair0b"));
  ATF_REQUIRE_EQ(r.bridge, std::string("bridge0"));
  ATF_REQUIRE_EQ(r.ipv4Cidr, std::string("10.0.0.5/24"));
  ATF_REQUIRE_EQ(r.ipv6Cidr, std::string());
  ATF_REQUIRE_EQ(r.macAddr, std::string());

  // Both v4 + v6 + mac populated
  PrivOpsPure::ConfigureIfaceReq r2;
  ATF_REQUIRE_EQ(parseConfigureIface(
      R"({"jid":5,"ifname":"e","ipv6_cidr":"fd00::5/64","mac_addr":"02:00:11:22:33:44"})",
      r2),
      std::string());
  ATF_REQUIRE_EQ(r2.ipv6Cidr, std::string("fd00::5/64"));
  ATF_REQUIRE_EQ(r2.macAddr, std::string("02:00:11:22:33:44"));
}

ATF_TEST_CASE_WITHOUT_HEAD(parse_add_pf_rule);
ATF_TEST_CASE_BODY(parse_add_pf_rule) {
  PrivOpsPure::AddPfRuleReq r;
  ATF_REQUIRE_EQ(parseAddPfRule(
      R"({"anchor":"crate","rule":"pass on em0 from 10.0.0.0/24"})", r),
      std::string());
  ATF_REQUIRE_EQ(r.anchor, std::string("crate"));
  ATF_REQUIRE_EQ(r.ruleText, std::string("pass on em0 from 10.0.0.0/24"));
}

ATF_TEST_CASE_WITHOUT_HEAD(parse_add_ipfw_rule);
ATF_TEST_CASE_BODY(parse_add_ipfw_rule) {
  PrivOpsPure::AddIpfwRuleReq r;
  ATF_REQUIRE_EQ(parseAddIpfwRule(
      R"({"set":0,"number":100,"action":"allow","body":"ip from any to any"})", r),
      std::string());
  ATF_REQUIRE_EQ(r.set, 0u);
  ATF_REQUIRE_EQ(r.number, 100u);
  ATF_REQUIRE_EQ(r.action, std::string("allow"));
  ATF_REQUIRE_EQ(r.body, std::string("ip from any to any"));
}

ATF_TEST_CASE_WITHOUT_HEAD(parse_remove_ipfw_rule_minimal);
ATF_TEST_CASE_BODY(parse_remove_ipfw_rule_minimal) {
  PrivOpsPure::RemoveIpfwRuleReq r;
  ATF_REQUIRE_EQ(parseRemoveIpfwRule(R"({"set":0,"number":100})", r),
                 std::string());
  ATF_REQUIRE_EQ(r.set, 0u);
  ATF_REQUIRE_EQ(r.number, 100u);
}

ATF_TEST_CASE_WITHOUT_HEAD(parse_clear_rctl);
ATF_TEST_CASE_BODY(parse_clear_rctl) {
  PrivOpsPure::ClearRctlReq r;
  ATF_REQUIRE_EQ(parseClearRctl(R"({"jid":7,"key":"pcpu"})", r), std::string());
  ATF_REQUIRE_EQ(r.jid, 7);
  ATF_REQUIRE_EQ(r.key, std::string("pcpu"));
}

ATF_TEST_CASE_WITHOUT_HEAD(parse_detach_zfs);
ATF_TEST_CASE_BODY(parse_detach_zfs) {
  PrivOpsPure::DetachZfsReq r;
  ATF_REQUIRE_EQ(parseDetachZfs(
      R"({"jid":3,"dataset":"zroot/jails/foo"})", r),
      std::string());
}

ATF_TEST_CASE_WITHOUT_HEAD(parse_unmount_nullfs);
ATF_TEST_CASE_BODY(parse_unmount_nullfs) {
  PrivOpsPure::UnmountNullfsReq r;
  ATF_REQUIRE_EQ(parseUnmountNullfs(R"({"target":"/jail/host","force":true})", r),
                 std::string());
  ATF_REQUIRE(r.force);
  ATF_REQUIRE_EQ(r.target, std::string("/jail/host"));
}

ATF_TEST_CASE_WITHOUT_HEAD(parse_teardown_iface);
ATF_TEST_CASE_BODY(parse_teardown_iface) {
  PrivOpsPure::TeardownIfaceReq r;
  ATF_REQUIRE_EQ(parseTeardownIface(R"({"ifname":"epair0a"})", r),
                 std::string());
  ATF_REQUIRE_EQ(r.ifname, std::string("epair0a"));
}

ATF_TEST_CASE_WITHOUT_HEAD(parse_remove_pf_rule);
ATF_TEST_CASE_BODY(parse_remove_pf_rule) {
  PrivOpsPure::RemovePfRuleReq r;
  ATF_REQUIRE_EQ(parseRemovePfRule(
      R"({"anchor":"crate","rule":"pass quick"})", r),
      std::string());
}

// --- Response body builders ---

ATF_TEST_CASE_WITHOUT_HEAD(format_not_implemented_includes_verb);
ATF_TEST_CASE_BODY(format_not_implemented_includes_verb) {
  std::string body = formatNotImplemented(Verb::CreateJail);
  ATF_REQUIRE(body.find("create_jail") != std::string::npos);
  ATF_REQUIRE(body.find("\"error\"") != std::string::npos);
  ATF_REQUIRE(body.find("not yet implemented") != std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(format_parse_error_escapes_quotes);
ATF_TEST_CASE_BODY(format_parse_error_escapes_quotes) {
  std::string body = formatParseError("missing field 'name'");
  ATF_REQUIRE(body.find("\"error\"") != std::string::npos);
  ATF_REQUIRE(body.find("parse:") != std::string::npos);
  // No double-quote leak inside the body
  ATF_REQUIRE(body.find("name'") != std::string::npos);

  // Quote in the reason gets escaped
  std::string b2 = formatParseError(R"(say "hi")");
  ATF_REQUIRE(b2.find(R"(\")") != std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(format_validate_error_distinct_prefix);
ATF_TEST_CASE_BODY(format_validate_error_distinct_prefix) {
  std::string body = formatValidateError("path must be absolute");
  ATF_REQUIRE(body.find("validate:") != std::string::npos);
  ATF_REQUIRE(body.find("parse:") == std::string::npos);
}

// --- Per-verb success/error builders (0.9.2) ---

ATF_TEST_CASE_WITHOUT_HEAD(format_handler_error_includes_kind);
ATF_TEST_CASE_BODY(format_handler_error_includes_kind) {
  std::string body = formatHandlerError("exec_failed", "rctl(8) exited 1");
  ATF_REQUIRE(body.find("exec_failed") != std::string::npos);
  ATF_REQUIRE(body.find("rctl(8) exited 1") != std::string::npos);
  ATF_REQUIRE(body.find("\"error\"") != std::string::npos);

  // Newlines / tabs in the reason get escaped, not raw-emitted.
  std::string b2 = formatHandlerError("k", "line1\nline2");
  ATF_REQUIRE(b2.find("\\n") != std::string::npos);
  ATF_REQUIRE(b2.find("\nline2") == std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(format_set_rctl_success);
ATF_TEST_CASE_BODY(format_set_rctl_success) {
  std::string body = formatSetRctlSuccess(7, "pcpu", "20");
  ATF_REQUIRE(body.find("\"set\":true") != std::string::npos);
  ATF_REQUIRE(body.find("\"jid\":7") != std::string::npos);
  ATF_REQUIRE(body.find("\"key\":\"pcpu\"") != std::string::npos);
  ATF_REQUIRE(body.find("\"value\":\"20\"") != std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(format_set_rctl_escapes_value);
ATF_TEST_CASE_BODY(format_set_rctl_escapes_value) {
  // Value won't realistically contain a backslash post-validate,
  // but defence in depth catches a future regression.
  std::string body = formatSetRctlSuccess(1, "pcpu", "20\\bad");
  // Escaped: 20\\bad
  ATF_REQUIRE(body.find("20\\\\bad") != std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(format_clear_rctl_success);
ATF_TEST_CASE_BODY(format_clear_rctl_success) {
  std::string body = formatClearRctlSuccess(7, "pcpu");
  ATF_REQUIRE(body.find("\"cleared\":true") != std::string::npos);
  ATF_REQUIRE(body.find("\"jid\":7") != std::string::npos);
  ATF_REQUIRE(body.find("\"key\":\"pcpu\"") != std::string::npos);
  // Distinct from set: no "value" / "set" fields.
  ATF_REQUIRE(body.find("\"set\":") == std::string::npos);
  ATF_REQUIRE(body.find("\"value\":") == std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(format_attach_zfs_success);
ATF_TEST_CASE_BODY(format_attach_zfs_success) {
  std::string body = formatAttachZfsSuccess(3, "zroot/jails/alpine/data");
  ATF_REQUIRE(body.find("\"attached\":true") != std::string::npos);
  ATF_REQUIRE(body.find("\"jid\":3") != std::string::npos);
  ATF_REQUIRE(body.find("\"dataset\":\"zroot/jails/alpine/data\"") != std::string::npos);
  ATF_REQUIRE(body.find("\"detached\":") == std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(format_detach_zfs_success);
ATF_TEST_CASE_BODY(format_detach_zfs_success) {
  std::string body = formatDetachZfsSuccess(3, "zroot/jails/alpine/data");
  ATF_REQUIRE(body.find("\"detached\":true") != std::string::npos);
  ATF_REQUIRE(body.find("\"jid\":3") != std::string::npos);
  ATF_REQUIRE(body.find("\"dataset\":\"zroot/jails/alpine/data\"") != std::string::npos);
  ATF_REQUIRE(body.find("\"attached\":") == std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(format_mount_nullfs_success_ro);
ATF_TEST_CASE_BODY(format_mount_nullfs_success_ro) {
  std::string body = formatMountNullfsSuccess("/host/data", "/jail/data", true);
  ATF_REQUIRE(body.find("\"mounted\":true") != std::string::npos);
  ATF_REQUIRE(body.find("\"source\":\"/host/data\"") != std::string::npos);
  ATF_REQUIRE(body.find("\"target\":\"/jail/data\"") != std::string::npos);
  ATF_REQUIRE(body.find("\"read_only\":true") != std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(format_mount_nullfs_success_rw);
ATF_TEST_CASE_BODY(format_mount_nullfs_success_rw) {
  std::string body = formatMountNullfsSuccess("/host", "/jail", false);
  ATF_REQUIRE(body.find("\"read_only\":false") != std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(format_unmount_nullfs_success);
ATF_TEST_CASE_BODY(format_unmount_nullfs_success) {
  std::string body = formatUnmountNullfsSuccess("/jail/data");
  ATF_REQUIRE(body.find("\"unmounted\":true") != std::string::npos);
  ATF_REQUIRE(body.find("\"target\":\"/jail/data\"") != std::string::npos);
  ATF_REQUIRE(body.find("\"mounted\":") == std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(format_configure_iface_success);
ATF_TEST_CASE_BODY(format_configure_iface_success) {
  std::string body = formatConfigureIfaceSuccess(
      5, "epair0b", "bridge0", "10.0.0.5/24", "fd00::5/64",
      "02:00:11:22:33:44");
  ATF_REQUIRE(body.find("\"configured\":true") != std::string::npos);
  ATF_REQUIRE(body.find("\"jid\":5") != std::string::npos);
  ATF_REQUIRE(body.find("\"ifname\":\"epair0b\"") != std::string::npos);
  ATF_REQUIRE(body.find("\"bridge\":\"bridge0\"") != std::string::npos);
  ATF_REQUIRE(body.find("\"ipv4_cidr\":\"10.0.0.5/24\"") != std::string::npos);
  ATF_REQUIRE(body.find("\"ipv6_cidr\":\"fd00::5/64\"") != std::string::npos);
  ATF_REQUIRE(body.find("\"mac_addr\":\"02:00:11:22:33:44\"") != std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(format_configure_iface_empty_optional);
ATF_TEST_CASE_BODY(format_configure_iface_empty_optional) {
  // Empty optional fields are echoed as empty strings (not omitted)
  // so operator scripts can grep for them deterministically.
  std::string body = formatConfigureIfaceSuccess(
      5, "epair0b", "", "10.0.0.5/24", "", "");
  ATF_REQUIRE(body.find("\"bridge\":\"\"") != std::string::npos);
  ATF_REQUIRE(body.find("\"ipv6_cidr\":\"\"") != std::string::npos);
  ATF_REQUIRE(body.find("\"mac_addr\":\"\"") != std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(format_teardown_iface_success);
ATF_TEST_CASE_BODY(format_teardown_iface_success) {
  std::string body = formatTeardownIfaceSuccess("epair0a");
  ATF_REQUIRE(body.find("\"destroyed\":true") != std::string::npos);
  ATF_REQUIRE(body.find("\"ifname\":\"epair0a\"") != std::string::npos);
  ATF_REQUIRE(body.find("\"configured\":") == std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(format_add_pf_rule_success);
ATF_TEST_CASE_BODY(format_add_pf_rule_success) {
  std::string body = formatAddPfRuleSuccess("crate", "pass on em0");
  ATF_REQUIRE(body.find("\"loaded\":true") != std::string::npos);
  ATF_REQUIRE(body.find("\"anchor\":\"crate\"") != std::string::npos);
  ATF_REQUIRE(body.find("\"rule\":\"pass on em0\"") != std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(format_remove_pf_rule_success);
ATF_TEST_CASE_BODY(format_remove_pf_rule_success) {
  std::string body = formatRemovePfRuleSuccess("crate");
  ATF_REQUIRE(body.find("\"flushed_anchor\":true") != std::string::npos);
  ATF_REQUIRE(body.find("\"anchor\":\"crate\"") != std::string::npos);
  ATF_REQUIRE(body.find("\"loaded\":") == std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(format_add_ipfw_rule_success);
ATF_TEST_CASE_BODY(format_add_ipfw_rule_success) {
  std::string body = formatAddIpfwRuleSuccess(0, 100, "allow",
                                              "ip from any to any");
  ATF_REQUIRE(body.find("\"added\":true") != std::string::npos);
  ATF_REQUIRE(body.find("\"set\":0") != std::string::npos);
  ATF_REQUIRE(body.find("\"number\":100") != std::string::npos);
  ATF_REQUIRE(body.find("\"action\":\"allow\"") != std::string::npos);
  ATF_REQUIRE(body.find("\"body\":\"ip from any to any\"") != std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(format_remove_ipfw_rule_success);
ATF_TEST_CASE_BODY(format_remove_ipfw_rule_success) {
  std::string body = formatRemoveIpfwRuleSuccess(0, 100);
  ATF_REQUIRE(body.find("\"removed\":true") != std::string::npos);
  ATF_REQUIRE(body.find("\"number\":100") != std::string::npos);
  ATF_REQUIRE(body.find("\"added\":") == std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(format_create_jail_success);
ATF_TEST_CASE_BODY(format_create_jail_success) {
  std::string body = formatCreateJailSuccess("alpine", "/zroot/jails/alpine");
  ATF_REQUIRE(body.find("\"created\":true") != std::string::npos);
  ATF_REQUIRE(body.find("\"name\":\"alpine\"") != std::string::npos);
  ATF_REQUIRE(body.find("\"path\":\"/zroot/jails/alpine\"") != std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(format_destroy_jail_success);
ATF_TEST_CASE_BODY(format_destroy_jail_success) {
  std::string body = formatDestroyJailSuccess("alpine");
  ATF_REQUIRE(body.find("\"destroyed\":true") != std::string::npos);
  ATF_REQUIRE(body.find("\"name\":\"alpine\"") != std::string::npos);
  ATF_REQUIRE(body.find("\"created\":") == std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(format_create_epair_response_extracts);
ATF_TEST_CASE_BODY(format_create_epair_response_extracts) {
  // 0.9.26: first response-data verb. Lock down that the body
  // shape `{"created":true,"a":"epair0a","b":"epair0b"}` is
  // re-extractable via extractStringField (the path the client
  // in run_net.cpp uses).
  std::string body = formatCreateEpairSuccess("epair17a", "epair17b");
  ATF_REQUIRE(body.find("\"created\":true") != std::string::npos);
  std::string a, b;
  ATF_REQUIRE_EQ(extractStringField(body, "a", a), std::string(kPresent));
  ATF_REQUIRE_EQ(a, std::string("epair17a"));
  ATF_REQUIRE_EQ(extractStringField(body, "b", b), std::string(kPresent));
  ATF_REQUIRE_EQ(b, std::string("epair17b"));
}

// 1.1.150: create_epair's run_pid, absent from an older crate(1)
ATF_TEST_CASE_WITHOUT_HEAD(parse_create_epair_run_pid);
ATF_TEST_CASE_BODY(parse_create_epair_run_pid) {
  PrivOpsPure::CreateEpairReq r;
  ATF_REQUIRE_EQ(parseCreateEpair("{}", r), std::string());
  ATF_REQUIRE_EQ(r.runPid, 0u);
  ATF_REQUIRE_EQ(parseCreateEpair("", r), std::string());
  ATF_REQUIRE_EQ(parseCreateEpair(R"({"run_pid":4242})", r), std::string());
  ATF_REQUIRE_EQ(r.runPid, 4242u);
  ATF_REQUIRE(!parseCreateEpair(R"({"run_pid":-1})", r).empty());
  ATF_REQUIRE(!parseCreateEpair(R"({"run_pid":"x"})", r).empty());
}

// --- parseValidateAndDispatch ---

ATF_TEST_CASE_WITHOUT_HEAD(dispatch_unknown_returns_404);
ATF_TEST_CASE_BODY(dispatch_unknown_returns_404) {
  auto r = parseValidateAndDispatch(Verb::Unknown, "{}");
  ATF_REQUIRE_EQ(r.status, 404);
  ATF_REQUIRE(r.body.find("unknown") != std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(dispatch_parse_error_returns_400);
ATF_TEST_CASE_BODY(dispatch_parse_error_returns_400) {
  // Missing required `name` field
  auto r = parseValidateAndDispatch(Verb::CreateJail, R"({"path":"/p"})");
  ATF_REQUIRE_EQ(r.status, 400);
  ATF_REQUIRE(r.body.find("parse:") != std::string::npos);
  ATF_REQUIRE(r.body.find("name") != std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(dispatch_validate_error_returns_400);
ATF_TEST_CASE_BODY(dispatch_validate_error_returns_400) {
  // Parses fine but path has `..` segment -> validate rejects
  auto r = parseValidateAndDispatch(Verb::CreateJail,
      R"({"name":"alpine","path":"/zroot/../etc"})");
  ATF_REQUIRE_EQ(r.status, 400);
  ATF_REQUIRE(r.body.find("validate:") != std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(dispatch_happy_returns_501);
ATF_TEST_CASE_BODY(dispatch_happy_returns_501) {
  auto r = parseValidateAndDispatch(Verb::CreateJail,
      R"({"name":"alpine","path":"/zroot/jails/alpine"})");
  ATF_REQUIRE_EQ(r.status, 501);
  ATF_REQUIRE(r.body.find("create_jail") != std::string::npos);
  ATF_REQUIRE(r.body.find("not yet implemented") != std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(dispatch_covers_every_verb);
ATF_TEST_CASE_BODY(dispatch_covers_every_verb) {
  // For every verb, the dispatcher must reach a parse step (not
  // 404). We use empty body so most verbs hit "missing field"
  // (HTTP 400 parse:), confirming the switch handles every case.
  PrivOpsPure::Verb verbs[] = {
    Verb::CreateJail, Verb::DestroyJail,
    Verb::MountNullfs, Verb::UnmountNullfs,
    Verb::SetRctl, Verb::ClearRctl,
    Verb::AttachZfs, Verb::DetachZfs,
    Verb::ConfigureIface, Verb::TeardownIface,
    Verb::AddPfRule, Verb::RemovePfRule,
    Verb::AddIpfwRule, Verb::RemoveIpfwRule,
    // 0.9.23–1.1.1: post-rootless verb additions.
    Verb::SetIfaceUp, Verb::DisableIfaceOffload,
    Verb::BridgeAddMember, Verb::BridgeDelMember,
    Verb::SetIfaceInetAddr, Verb::CreateEpair,
    Verb::SetLoginclassRctl, Verb::ClearLoginclassRctl,
    Verb::ReclaimIfaceFromVnet, Verb::FlushPfAnchor,
    Verb::QueryJailRctl, Verb::ConfigureIpfwNat,
    Verb::SetJailCpuset, Verb::ApplyDevfsRuleset,
    Verb::AddDevfsUnhideRule, Verb::SignalJail,
    Verb::EnsureUserRoot,   // 1.1.39
    Verb::ExecInJail,       // 1.1.40
    Verb::SetIfaceMac, Verb::DeleteIpfwNat, Verb::CreateBridge,   // 1.1.41
    Verb::AcquireFwLease, Verb::ReleaseFwLease,                   // 1.1.57
    Verb::ApplyDevfsRules,                                        // 1.1.62
    Verb::MountTmpfs,                                             // 1.1.63
    Verb::MountDevfs,                                             // 1.1.76
    Verb::SetJailFw,                                              // 1.1.121
    Verb::SetJailPf,                                              // 1.1.122
  };
  for (auto v : verbs) {
    auto r = parseValidateAndDispatch(v, "{}");
    // 400 for any required-field-bearing verb. None of them
    // should slip through to 404.
    ATF_REQUIRE(r.status == 400 || r.status == 501);
  }
}

ATF_TEST_CASE_WITHOUT_HEAD(parse_reclaim_iface_from_vnet);
ATF_TEST_CASE_BODY(parse_reclaim_iface_from_vnet) {
  PrivOpsPure::ReclaimIfaceFromVnetReq r;
  ATF_REQUIRE_EQ(
    parseReclaimIfaceFromVnet(R"({"ifname":"em0","jail_name":"web"})", r),
    std::string());
  ATF_REQUIRE_EQ(r.ifname, std::string("em0"));
  ATF_REQUIRE_EQ(r.jailName, std::string("web"));

  // Missing jail_name
  PrivOpsPure::ReclaimIfaceFromVnetReq r2;
  ATF_REQUIRE(!parseReclaimIfaceFromVnet(R"({"ifname":"em0"})", r2).empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(parse_flush_pf_anchor);
ATF_TEST_CASE_BODY(parse_flush_pf_anchor) {
  PrivOpsPure::FlushPfAnchorReq r;
  ATF_REQUIRE_EQ(parseFlushPfAnchor(R"({"anchor":"crate/web"})", r),
                 std::string());
  ATF_REQUIRE_EQ(r.anchor, std::string("crate/web"));

  // Missing anchor
  PrivOpsPure::FlushPfAnchorReq r2;
  ATF_REQUIRE(!parseFlushPfAnchor(R"({})", r2).empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(parse_query_jail_rctl);
ATF_TEST_CASE_BODY(parse_query_jail_rctl) {
  PrivOpsPure::QueryJailRctlReq r;
  ATF_REQUIRE_EQ(parseQueryJailRctl(R"({"jid":42})", r), std::string());
  ATF_REQUIRE_EQ(r.jid, 42u);

  // Missing jid
  PrivOpsPure::QueryJailRctlReq r2;
  ATF_REQUIRE(!parseQueryJailRctl(R"({})", r2).empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(format_query_jail_rctl_escapes_newlines);
ATF_TEST_CASE_BODY(format_query_jail_rctl_escapes_newlines) {
  // The rctl output is multi-line; the formatter must JSON-escape
  // newlines so the response body stays valid JSON.
  auto body = formatQueryJailRctlSuccess(42,
      "memoryuse=512M\nmaxproc=64\n");
  // The body should contain escaped newlines, not raw ones inside
  // the quoted string region.
  auto outPos = body.find("\"output\":\"");
  ATF_REQUIRE(outPos != std::string::npos);
  // Should contain literal "\\n" (backslash-n), not raw newline
  ATF_REQUIRE(body.find("\\n") != std::string::npos);
  // The body itself should be a single line (no raw newlines).
  ATF_REQUIRE(body.find('\n') == std::string::npos);

  // Round-trip through extractStringField recovers the original.
  std::string recovered;
  ATF_REQUIRE_EQ(extractStringField(body, "output", recovered),
                 std::string(kPresent));
  ATF_REQUIRE_EQ(recovered, std::string("memoryuse=512M\nmaxproc=64\n"));
}

// --- mount_tmpfs (1.1.63) ---

ATF_TEST_CASE_WITHOUT_HEAD(parse_mount_tmpfs_fields);
ATF_TEST_CASE_BODY(parse_mount_tmpfs_fields) {
  PrivOpsPure::MountTmpfsReq r;
  ATF_REQUIRE_EQ(parseMountTmpfs(R"({"target":"/jails/web/tmp","size":"512m","uid":"1001","gid":"1001","mode":"0700"})", r),
                 std::string());
  ATF_REQUIRE_EQ(r.size, std::string("512m"));
  ATF_REQUIRE_EQ(r.gid, std::string("1001"));
  PrivOpsPure::MountTmpfsReq r2;
  ATF_REQUIRE_EQ(parseMountTmpfs(R"({"target":"/jails/web/tmp"})", r2), std::string());
  ATF_REQUIRE(r2.size.empty());
  ATF_REQUIRE(!parseMountTmpfs(R"({"size":"1m"})", r2).empty());
  ATF_REQUIRE_EQ(parseValidateAndDispatch(Verb::MountTmpfs, R"({"target":"/jails/web/tmp","mode":"01777"})").status, 501);
  ATF_REQUIRE_EQ(parseValidateAndDispatch(Verb::MountTmpfs, R"({"target":"/jails/web/tmp","size":"big"})").status, 400);
  ATF_REQUIRE_EQ(parseValidateAndDispatch(Verb::MountTmpfs, R"({"target":"relative"})").status, 400);
  ATF_REQUIRE(formatMountTmpfsSuccess("/jails/web/tmp").find("\"mounted\":true") != std::string::npos);
}

// --- mount_devfs (1.1.76) ---

ATF_TEST_CASE_WITHOUT_HEAD(parse_mount_devfs_fields);
ATF_TEST_CASE_BODY(parse_mount_devfs_fields) {
  PrivOpsPure::MountDevfsReq r;
  ATF_REQUIRE_EQ(parseMountDevfs(R"({"target":"/jails/web/dev"})", r), std::string());
  ATF_REQUIRE_EQ(r.target, std::string("/jails/web/dev"));
  ATF_REQUIRE(!parseMountDevfs(R"({})", r).empty());
  ATF_REQUIRE_EQ(parseValidateAndDispatch(Verb::MountDevfs, R"({"target":"/jails/web/dev"})").status, 501);
  ATF_REQUIRE_EQ(parseValidateAndDispatch(Verb::MountDevfs, R"({"target":"/dev"})").status, 400);
  ATF_REQUIRE_EQ(parseValidateAndDispatch(Verb::MountDevfs, R"({"target":"/jails/web/etc"})").status, 400);
  ATF_REQUIRE(formatMountDevfsSuccess("/jails/web/dev").find("\"mounted\":true") != std::string::npos);
}

// --- apply_devfs_rules (1.1.62) ---

ATF_TEST_CASE_WITHOUT_HEAD(parse_apply_devfs_rules_fields);
ATF_TEST_CASE_BODY(parse_apply_devfs_rules_fields) {
  PrivOpsPure::ApplyDevfsRulesReq r;
  ATF_REQUIRE_EQ(parseApplyDevfsRules(
    R"({"mount_path":"/jails/web/dev","ruleset":10042,"argc":2,"rule0":"hide","rule1":"path dri/* unhide"})", r),
    std::string());
  ATF_REQUIRE_EQ(r.ruleset, 10042u);
  ATF_REQUIRE_EQ(r.rules.size(), 2u);
  ATF_REQUIRE_EQ(r.rules[1], std::string("path dri/* unhide"));
  ATF_REQUIRE(!parseApplyDevfsRules(R"({"mount_path":"/j/dev","ruleset":5,"argc":0})", r).empty());
  ATF_REQUIRE(parseApplyDevfsRules(R"({"mount_path":"/j/dev","ruleset":5,"argc":2,"rule0":"hide"})", r)
              .find("rule1") != std::string::npos);
  ATF_REQUIRE(!parseApplyDevfsRules(R"({"ruleset":5,"argc":1,"rule0":"hide"})", r).empty());
  // dispatch: a valid request reaches the (unimplemented here) handler, a bad rule is 400
  ATF_REQUIRE_EQ(parseValidateAndDispatch(Verb::ApplyDevfsRules,
    R"({"mount_path":"/jails/web/dev","ruleset":10042,"argc":1,"rule0":"hide"})").status, 501);
  ATF_REQUIRE_EQ(parseValidateAndDispatch(Verb::ApplyDevfsRules,
    R"({"mount_path":"/jails/web/dev","ruleset":10042,"argc":1,"rule0":"path mem mode 0666"})").status, 400);
  ATF_REQUIRE_EQ(parseValidateAndDispatch(Verb::ApplyDevfsRules,
    R"({"mount_path":"/jails/web/dev","ruleset":0,"argc":1,"rule0":"hide"})").status, 400);
  auto ok = formatApplyDevfsRulesSuccess("/jails/web/dev", 10042, 17);
  ATF_REQUIRE(ok.find("\"applied\":true") != std::string::npos);
  ATF_REQUIRE(ok.find("\"ruleset\":10042") != std::string::npos);
  ATF_REQUIRE(ok.find("\"rules\":17") != std::string::npos);
}

// --- exec_in_jail (1.1.40) ---

ATF_TEST_CASE_WITHOUT_HEAD(parse_exec_in_jail_argv_fields);
ATF_TEST_CASE_BODY(parse_exec_in_jail_argv_fields) {
  PrivOpsPure::ExecInJailReq r;
  ATF_REQUIRE_EQ(parseExecInJail(
      R"({"jid":42,"user":"alice","term":"xterm","argc":3,"argv0":"/bin/sh","argv1":"-c","argv2":"echo hi"})", r),
      std::string());
  ATF_REQUIRE_EQ(r.jid, 42u);
  ATF_REQUIRE_EQ(r.user, std::string("alice"));
  ATF_REQUIRE_EQ(r.term, std::string("xterm"));
  ATF_REQUIRE_EQ(r.argv.size(), 3u);
  ATF_REQUIRE_EQ(r.argv[0], std::string("/bin/sh"));
  ATF_REQUIRE_EQ(r.argv[2], std::string("echo hi"));

  // user/term optional.
  PrivOpsPure::ExecInJailReq r2;
  ATF_REQUIRE_EQ(parseExecInJail(R"({"jid":1,"argc":1,"argv0":"/bin/true"})", r2), std::string());
  ATF_REQUIRE(r2.user.empty());
  ATF_REQUIRE(r2.term.empty());
  ATF_REQUIRE(r2.lang.empty());
  ATF_REQUIRE(r2.display.empty());

  // 1.1.78: lang and the jail's display variables, all optional.
  PrivOpsPure::ExecInJailReq rEnv;
  ATF_REQUIRE_EQ(parseExecInJail(
      R"({"jid":1,"argc":1,"argv0":"/bin/true","lang":"uk_UA.UTF-8","display":":10",)"
      R"("xauthority":"/var/run/crate-Xauthority","wayland_display":"wayland-1","xdg_runtime_dir":"/tmp/wayland"})", rEnv),
      std::string());
  ATF_REQUIRE_EQ(rEnv.lang, std::string("uk_UA.UTF-8"));
  ATF_REQUIRE_EQ(rEnv.display.display, std::string(":10"));
  ATF_REQUIRE_EQ(rEnv.display.xauthority, std::string("/var/run/crate-Xauthority"));
  ATF_REQUIRE_EQ(rEnv.display.waylandDisplay, std::string("wayland-1"));
  ATF_REQUIRE_EQ(rEnv.display.xdgRuntimeDir, std::string("/tmp/wayland"));
  ATF_REQUIRE_EQ(PrivOpsPure::validateExecInJail(rEnv), std::string());

  // argc without the matching argvN -> parse error naming the field.
  PrivOpsPure::ExecInJailReq r3;
  auto e = parseExecInJail(R"({"jid":1,"argc":2,"argv0":"/bin/true"})", r3);
  ATF_REQUIRE(e.find("argv1") != std::string::npos);

  // argc 0 and a hostile argc are refused before any loop.
  PrivOpsPure::ExecInJailReq r4;
  ATF_REQUIRE(!parseExecInJail(R"({"jid":1,"argc":0})", r4).empty());
  ATF_REQUIRE(parseExecInJail(R"({"jid":1,"argc":4000000000})", r4).find("exceeds")
              != std::string::npos);

  // Missing jid / argc.
  PrivOpsPure::ExecInJailReq r5;
  ATF_REQUIRE(!parseExecInJail(R"({"argc":1,"argv0":"/bin/true"})", r5).empty());
  ATF_REQUIRE(!parseExecInJail(R"({"jid":1,"argv0":"/bin/true"})", r5).empty());

  // Through the 501 table: parses + validates, then not-implemented.
  auto d = parseValidateAndDispatch(Verb::ExecInJail,
      R"({"jid":7,"argc":1,"argv0":"/bin/true"})");
  ATF_REQUIRE_EQ(d.status, 501);
  ATF_REQUIRE(formatExecInJailSuccess(7, 1234).find("\"pid\":1234") != std::string::npos);
}

// --- 1.1.41 ---

ATF_TEST_CASE_WITHOUT_HEAD(parse_1141_verbs_and_rctl_limits);
ATF_TEST_CASE_BODY(parse_1141_verbs_and_rctl_limits) {
  PrivOpsPure::SetIfaceMacReq m;
  ATF_REQUIRE_EQ(parseSetIfaceMac(R"({"ifname":"epair0a","mac":"02:00:11:22:33:44"})", m), std::string());
  ATF_REQUIRE_EQ(m.ifname, std::string("epair0a"));
  ATF_REQUIRE_EQ(m.mac, std::string("02:00:11:22:33:44"));
  ATF_REQUIRE(!parseSetIfaceMac(R"({"ifname":"epair0a"})", m).empty());

  PrivOpsPure::DeleteIpfwNatReq n;
  ATF_REQUIRE_EQ(parseDeleteIpfwNat(R"({"number":7})", n), std::string());
  ATF_REQUIRE_EQ(n.number, 7u);
  ATF_REQUIRE(!parseDeleteIpfwNat(R"({})", n).empty());

  PrivOpsPure::CreateBridgeReq b;
  ATF_REQUIRE_EQ(parseCreateBridge(R"({"name":"bridge0"})", b), std::string());
  ATF_REQUIRE(!b.poolGateway);   // 1.1.82
  PrivOpsPure::CreateBridgeReq bg;
  ATF_REQUIRE_EQ(parseCreateBridge(R"({"name":"crate0","pool_gateway":true})", bg), std::string());
  ATF_REQUIRE(bg.poolGateway);
  ATF_REQUIRE_EQ(b.name, std::string("bridge0"));
  ATF_REQUIRE(!parseCreateBridge(R"({})", b).empty());

  // query_jail_rctl: `limits` optional, default false.
  PrivOpsPure::QueryJailRctlReq q;
  ATF_REQUIRE_EQ(parseQueryJailRctl(R"({"jid":42})", q), std::string());
  ATF_REQUIRE(!q.limits);
  ATF_REQUIRE_EQ(parseQueryJailRctl(R"({"jid":42,"limits":true})", q), std::string());
  ATF_REQUIRE(!q.exact);
  {
    // 1.1.175
    PrivOpsPure::QueryJailRctlReq qe;
    ATF_REQUIRE_EQ(parseQueryJailRctl(R"({"jid":42,"limits":true,"exact":true})", qe), std::string());
    ATF_REQUIRE(qe.limits && qe.exact);
  }
  ATF_REQUIRE(q.limits);

  ATF_REQUIRE(formatSetIfaceMacSuccess("epair0a", "02:00:11:22:33:44").find("\"set\":true") != std::string::npos);
  ATF_REQUIRE(formatDeleteIpfwNatSuccess(7).find("\"number\":7") != std::string::npos);
  ATF_REQUIRE(formatCreateBridgeSuccess("bridge0").find("\"name\":\"bridge0\"") != std::string::npos);
  // 501 table covers them (parse + validate, then not implemented)
  ATF_REQUIRE_EQ(parseValidateAndDispatch(Verb::CreateBridge, R"({"name":"bridge0"})").status, 501);
  ATF_REQUIRE_EQ(parseValidateAndDispatch(Verb::CreateBridge, R"({"name":"br0"})").status, 400);

  // 1.1.57: fw lease verbs — optional booleans, jid required; responses
  PrivOpsPure::AcquireFwLeaseReq a;
  ATF_REQUIRE_EQ(parseAcquireFwLease(R"({"jid":9,"slot":true,"fwd4":true})", a), std::string());
  ATF_REQUIRE_EQ(a.jid, 9u); ATF_REQUIRE(a.slot); ATF_REQUIRE(a.fwd4); ATF_REQUIRE(!a.fwd6);
  ATF_REQUIRE(!parseAcquireFwLease(R"({"slot":true})", a).empty());
  ATF_REQUIRE(!a.bridgePfil);   // 1.1.85
  PrivOpsPure::AcquireFwLeaseReq ap;
  ATF_REQUIRE_EQ(parseAcquireFwLease(R"({"jid":9,"bridge_pfil":true})", ap), std::string());
  ATF_REQUIRE(ap.bridgePfil); ATF_REQUIRE(!ap.slot); ATF_REQUIRE(!ap.fwd4);
  ATF_REQUIRE_EQ(parseValidateAndDispatch(Verb::AcquireFwLease, R"({"jid":9,"bridge_pfil":true})").status, 501);
  ATF_REQUIRE_EQ(parseValidateAndDispatch(Verb::AcquireFwLease, R"({"jid":9,"fwd4":true})").status, 501);
  ATF_REQUIRE_EQ(parseValidateAndDispatch(Verb::AcquireFwLease, R"({"jid":9})").status, 400);   // nothing asked
  PrivOpsPure::ReleaseFwLeaseReq rl;
  ATF_REQUIRE_EQ(parseReleaseFwLease(R"({"jid":9})", rl), std::string());
  ATF_REQUIRE(!parseReleaseFwLease(R"({})", rl).empty());
  ATF_REQUIRE_EQ(formatAcquireFwLeaseSuccess(9, 3, 2, 0, 1),   // 1.1.83: nat_users
                 std::string(R"({"jid":9,"slot":3,"fwd4_users":2,"fwd6_users":0,"nat_users":1})"));
  ATF_REQUIRE_EQ(formatReleaseFwLeaseSuccess(9, true, 1, 0, 0),
                 std::string(R"({"jid":9,"released":true,"fwd4_users":1,"fwd6_users":0,"nat_users":0})"));

  // 1.1.121: set_jail_fw
  PrivOpsPure::SetJailFwReq fw;
  ATF_REQUIRE_EQ(parseSetJailFw(R"({"jid":9,"kind":"nat","epair":"epair2a","inbound":"tcp/8080/80","outbound":true,"out_dns":true})", fw),
                 std::string());
  ATF_REQUIRE_EQ(fw.jid, 9u); ATF_REQUIRE_EQ(fw.epair, std::string("epair2a"));
  ATF_REQUIRE_EQ(fw.inbound, std::string("tcp/8080/80"));
  ATF_REQUIRE(fw.outbound); ATF_REQUIRE(fw.outDns); ATF_REQUIRE(!fw.outHost); ATF_REQUIRE(!fw.ipv6);
  ATF_REQUIRE(!fw.noWan);   // 1.1.149: an older crate(1) does not send it
  ATF_REQUIRE_EQ(parseSetJailFw(R"({"jid":9,"kind":"nat","epair":"epair2a","outbound":true,"no_wan":true})", fw),
                 std::string());
  ATF_REQUIRE(fw.noWan);
  ATF_REQUIRE(!parseSetJailFw(R"({"jid":9})", fw).empty());   // kind
  ATF_REQUIRE_EQ(parseValidateAndDispatch(Verb::SetJailFw, R"({"jid":9,"kind":"bridge","jail_ip":"10.66.0.3"})").status, 501);
  ATF_REQUIRE_EQ(parseValidateAndDispatch(Verb::SetJailFw, R"({"jid":9,"kind":"bridge","jail_ip":"me"})").status, 400);
  ATF_REQUIRE_EQ(formatSetJailFwSuccess(9, 3, {10031, 50031}),
                 std::string(R"({"jid":9,"slot":3,"rules":[10031,50031]})"));
  // 1.1.122: set_jail_pf
  PrivOpsPure::SetJailPfReq pf;
  ATF_REQUIRE_EQ(parseSetJailPf(R"({"jid":9,"nat66_epair":"epair2a","nat66_out":true,"rdr6":"tcp/8080/80","ifaces":"epair2a","block_ip":"10.0.0.0/8","allow_tcp":"80,443","allow_udp":"53","default":"block","dhcp":true})", pf),
                 std::string());
  ATF_REQUIRE_EQ(pf.jid, 9u); ATF_REQUIRE_EQ(pf.nat66Epair, std::string("epair2a"));
  ATF_REQUIRE(pf.nat66Out); ATF_REQUIRE(pf.dhcp);
  ATF_REQUIRE(pf.nat66To.empty());
  {
    // 1.1.177
    PrivOpsPure::SetJailPfReq pt;
    ATF_REQUIRE_EQ(parseSetJailPf(R"({"jid":9,"nat66_epair":"epair2a","nat66_out":true,"nat66_to":"wan"})", pt), std::string());
    ATF_REQUIRE_EQ(pt.nat66To, std::string("wan"));
  }
  ATF_REQUIRE_EQ(pf.rdr6, std::string("tcp/8080/80")); ATF_REQUIRE_EQ(pf.allowTcp, std::string("80,443"));
  ATF_REQUIRE_EQ(pf.policyDefault, std::string("block")); ATF_REQUIRE(pf.snatIp.empty());
  ATF_REQUIRE(!parseSetJailPf(R"({"snat_ip":"10.66.0.3"})", pf).empty());   // jid
  ATF_REQUIRE_EQ(parseValidateAndDispatch(Verb::SetJailPf, R"({"jid":9,"snat_ip":"10.66.0.3"})").status, 501);
  ATF_REQUIRE_EQ(parseValidateAndDispatch(Verb::SetJailPf, R"({"jid":9,"snat_ip":"any"})").status, 400);
  ATF_REQUIRE_EQ(parseValidateAndDispatch(Verb::SetJailPf, R"({"jid":9})").status, 400);
  ATF_REQUIRE_EQ(formatSetJailPfSuccess(9, "crate/web_pid4", 3),
                 std::string(R"({"jid":9,"anchor":"crate/web_pid4","lines":3})"));
  long v = -5;
  ATF_REQUIRE_EQ(extractLongField(formatAcquireFwLeaseSuccess(9, -1, 2, 2, 0), "slot", v), std::string(kPresent));
  ATF_REQUIRE_EQ(v, -1L);
  // set_iface_inet_addr: optional inet6 flag
  PrivOpsPure::SetIfaceInetAddrReq i;
  ATF_REQUIRE_EQ(parseSetIfaceInetAddr(R"({"ifname":"epair0a","addr":"fd00::1","prefix_len":126,"inet6":true})", i), std::string());
  ATF_REQUIRE(i.inet6);
  ATF_REQUIRE_EQ(parseValidateAndDispatch(Verb::SetIfaceInetAddr,
                 R"({"ifname":"epair0a","addr":"fd00::1","prefix_len":126,"inet6":true})").status, 501);
  ATF_REQUIRE_EQ(parseValidateAndDispatch(Verb::SetIfaceInetAddr,
                 R"({"ifname":"epair0a","addr":"fd00::1","prefix_len":126})").status, 400);
}

// --- 1.1.51: escaper on JsonPure, decoder understands \uXXXX ---

ATF_TEST_CASE_WITHOUT_HEAD(escape_round_trips_control_bytes);
ATF_TEST_CASE_BODY(escape_round_trips_control_bytes) {
  // a message with a bell, an escape and a quote used to produce invalid
  // JSON (raw control bytes) — now \u0007 / \u001b and round-trips
  // 1.1.54: no explicit length — the literal has no embedded NUL and the
  // hand-counted 28 read past the 25-byte constant (ASan CI caught it).
  std::string raw = "err: \x07 \x1b[31m \"q\" tab\t nl\n";
  ATF_REQUIRE_EQ(raw.size(), 25u);
  auto body = formatHandlerError("kind", raw);
  for (unsigned char c : body) ATF_REQUIRE(c >= 0x20);   // nothing raw below 0x20
  std::string back;
  ATF_REQUIRE_EQ(extractStringField(body, "error", back), std::string(kPresent));
  ATF_REQUIRE_EQ(back, std::string("kind: ") + raw);
  // \u for a non-ASCII BMP code point decodes to UTF-8
  std::string out;
  ATF_REQUIRE_EQ(extractStringField(R"({"x":"café €"})", "x", out), std::string(kPresent));
  ATF_REQUIRE_EQ(out, std::string("caf\xc3\xa9 \xe2\x82\xac"));
  // malformed \u keeps the text instead of failing
  ATF_REQUIRE_EQ(extractStringField(R"({"x":"a\uZZ"})", "x", out), std::string(kPresent));
  ATF_REQUIRE(out.find('u') != std::string::npos);
}

// 1.1.96: a tenant's 5xx text keeps its own paths and command paths;
// every other absolute path becomes <path>.
ATF_TEST_CASE_WITHOUT_HEAD(redact_foreign_paths);
ATF_TEST_CASE_BODY(redact_foreign_paths) {
  using PrivOpsWirePure::redactForeignPaths;
  const std::vector<std::string> keep = {"/var/run/crate/1002", "/home/alice"};

  // Own slice and home stay; a foreign path goes.
  ATF_REQUIRE_EQ(redactForeignPaths(
      "nmount /var/run/crate/1002/jail-a/dev: No such file", keep),
      std::string("nmount /var/run/crate/1002/jail-a/dev: No such file"));
  ATF_REQUIRE_EQ(redactForeignPaths(
      "nmount /var/run/crate/1003/jail-b/dev: Device busy", keep),
      std::string("nmount <path>: Device busy"));
  ATF_REQUIRE_EQ(redactForeignPaths("source '/etc/master.passwd' denied", keep),
      std::string("source '<path>' denied"));
  ATF_REQUIRE_EQ(redactForeignPaths("cp /home/alice/x /root/.ssh/id", keep),
      std::string("cp /home/alice/x <path>"));

  // Slash-anchored: a sibling with the same leading characters is foreign.
  ATF_REQUIRE_EQ(redactForeignPaths("at /home/alice2/f", keep),
      std::string("at <path>"));

  // Command paths are not secrets.
  ATF_REQUIRE_EQ(redactForeignPaths(
      "'/sbin/ifconfig' 'epair0a' 'up' failed: exit 1", keep),
      std::string("'/sbin/ifconfig' 'epair0a' 'up' failed: exit 1"));
  ATF_REQUIRE_EQ(redactForeignPaths("/usr/local/bin/socat: not found", keep),
      std::string("/usr/local/bin/socat: not found"));

  // Not a path: a slash inside a word, a ratio, a CIDR.
  ATF_REQUIRE_EQ(redactForeignPaths("10.66.0.2/24 and 3/4 and a/b", keep),
      std::string("10.66.0.2/24 and 3/4 and a/b"));

  // Inside the JSON error body the handlers build.
  ATF_REQUIRE_EQ(redactForeignPaths(
      "{\"error\":\"exec_failed: mount /mnt/secret: busy\"}", keep),
      std::string("{\"error\":\"exec_failed: mount <path>: busy\"}"));

  // Nothing to keep: every non-command path goes.
  ATF_REQUIRE_EQ(redactForeignPaths("/var/run/crate/1002/x", {}),
      std::string("<path>"));
}

// 1.1.143: the admin's HTTP request, in the form the libnv transport
// gives the steps around a verb (registries, devfs claims, leases).
ATF_TEST_CASE_WITHOUT_HEAD(fields_around_verb);
ATF_TEST_CASE_BODY(fields_around_verb) {
  using Fields = std::map<std::string, std::string>;

  // apply_devfs_rules: the ruleset in decimal, the mount as it is; the
  // rest of the request is the verb's own
  ATF_REQUIRE(fieldsAroundVerb("{\"ruleset\":59321,\"mount_path\":\"/var/run/x/dev\","
                               "\"argc\":1,\"rule0\":\"hide\"}")
              == (Fields{{"mount_path", "/var/run/x/dev"}, {"ruleset", "59321"}}));
  // destroy_jail, create_jail, teardown_iface
  ATF_REQUIRE(fieldsAroundVerb("{\"name\":\"smokeadm\",\"force\":true}")
              == (Fields{{"name", "smokeadm"}}));
  ATF_REQUIRE(fieldsAroundVerb("{\"name\":\"a_pid7\",\"path\":\"/j/a\"}")
              == (Fields{{"name", "a_pid7"}, {"path", "/j/a"}}));
  ATF_REQUIRE(fieldsAroundVerb("{\"ifname\":\"epair5a\"}") == (Fields{{"ifname", "epair5a"}}));
  // escapes decoded, as the verb's parser reads them
  ATF_REQUIRE(fieldsAroundVerb("{\"name\":\"a\\\"b\"}") == (Fields{{"name", "a\"b"}}));

  // absent, or not of its type: left out
  ATF_REQUIRE(fieldsAroundVerb("{}").empty());
  ATF_REQUIRE(fieldsAroundVerb("").empty());
  ATF_REQUIRE(fieldsAroundVerb("{\"name\":7,\"ifname\":true}").empty());
  ATF_REQUIRE(fieldsAroundVerb("{\"ruleset\":\"59321\"}").empty());
  ATF_REQUIRE(fieldsAroundVerb("{\"ruleset\":-1}").empty());
  ATF_REQUIRE(fieldsAroundVerb("{\"ruleset\":4294967296}").empty());
  ATF_REQUIRE(fieldsAroundVerb("{\"ruleset\":1.5}").empty());
}

ATF_INIT_TEST_CASES(tcs) {
  ATF_ADD_TEST_CASE(tcs, redact_foreign_paths);
  ATF_ADD_TEST_CASE(tcs, fields_around_verb);
  ATF_ADD_TEST_CASE(tcs, extract_string_present_absent_wrong_type);
  ATF_ADD_TEST_CASE(tcs, extract_string_decodes_escapes);
  ATF_ADD_TEST_CASE(tcs, extract_string_unterminated);
  ATF_ADD_TEST_CASE(tcs, extract_long_present_absent_wrong);
  ATF_ADD_TEST_CASE(tcs, extract_unsigned_rejects_negative);
  ATF_ADD_TEST_CASE(tcs, extract_bool);
  ATF_ADD_TEST_CASE(tcs, require_field_reports_missing);

  ATF_ADD_TEST_CASE(tcs, verb_path_known);
  ATF_ADD_TEST_CASE(tcs, verb_path_rejects_garbage);

  ATF_ADD_TEST_CASE(tcs, parse_create_jail_minimal);
  ATF_ADD_TEST_CASE(tcs, parse_create_jail_full);
  ATF_ADD_TEST_CASE(tcs, parse_create_jail_missing_required);
  ATF_ADD_TEST_CASE(tcs, parse_destroy_jail);
  ATF_ADD_TEST_CASE(tcs, parse_mount_nullfs);
  ATF_ADD_TEST_CASE(tcs, parse_unmount_nullfs);
  ATF_ADD_TEST_CASE(tcs, parse_set_rctl);
  ATF_ADD_TEST_CASE(tcs, parse_clear_rctl);
  ATF_ADD_TEST_CASE(tcs, parse_attach_zfs);
  ATF_ADD_TEST_CASE(tcs, parse_detach_zfs);
  ATF_ADD_TEST_CASE(tcs, parse_configure_iface_optional_fields);
  ATF_ADD_TEST_CASE(tcs, parse_teardown_iface);
  ATF_ADD_TEST_CASE(tcs, parse_add_pf_rule);
  ATF_ADD_TEST_CASE(tcs, parse_remove_pf_rule);
  ATF_ADD_TEST_CASE(tcs, parse_add_ipfw_rule);
  ATF_ADD_TEST_CASE(tcs, parse_remove_ipfw_rule_minimal);

  ATF_ADD_TEST_CASE(tcs, format_not_implemented_includes_verb);
  ATF_ADD_TEST_CASE(tcs, format_parse_error_escapes_quotes);
  ATF_ADD_TEST_CASE(tcs, format_validate_error_distinct_prefix);
  ATF_ADD_TEST_CASE(tcs, format_handler_error_includes_kind);
  ATF_ADD_TEST_CASE(tcs, format_set_rctl_success);
  ATF_ADD_TEST_CASE(tcs, format_set_rctl_escapes_value);
  ATF_ADD_TEST_CASE(tcs, format_clear_rctl_success);
  ATF_ADD_TEST_CASE(tcs, format_attach_zfs_success);
  ATF_ADD_TEST_CASE(tcs, format_detach_zfs_success);
  ATF_ADD_TEST_CASE(tcs, format_mount_nullfs_success_ro);
  ATF_ADD_TEST_CASE(tcs, format_mount_nullfs_success_rw);
  ATF_ADD_TEST_CASE(tcs, format_unmount_nullfs_success);
  ATF_ADD_TEST_CASE(tcs, format_configure_iface_success);
  ATF_ADD_TEST_CASE(tcs, format_configure_iface_empty_optional);
  ATF_ADD_TEST_CASE(tcs, format_teardown_iface_success);
  ATF_ADD_TEST_CASE(tcs, format_add_pf_rule_success);
  ATF_ADD_TEST_CASE(tcs, format_remove_pf_rule_success);
  ATF_ADD_TEST_CASE(tcs, format_add_ipfw_rule_success);
  ATF_ADD_TEST_CASE(tcs, format_remove_ipfw_rule_success);
  ATF_ADD_TEST_CASE(tcs, format_create_jail_success);
  ATF_ADD_TEST_CASE(tcs, format_destroy_jail_success);
  ATF_ADD_TEST_CASE(tcs, format_create_epair_response_extracts);
  ATF_ADD_TEST_CASE(tcs, parse_create_epair_run_pid);

  ATF_ADD_TEST_CASE(tcs, dispatch_unknown_returns_404);
  ATF_ADD_TEST_CASE(tcs, dispatch_parse_error_returns_400);
  ATF_ADD_TEST_CASE(tcs, dispatch_validate_error_returns_400);
  ATF_ADD_TEST_CASE(tcs, dispatch_happy_returns_501);
  ATF_ADD_TEST_CASE(tcs, dispatch_covers_every_verb);

  ATF_ADD_TEST_CASE(tcs, parse_reclaim_iface_from_vnet);
  ATF_ADD_TEST_CASE(tcs, parse_flush_pf_anchor);
  ATF_ADD_TEST_CASE(tcs, parse_query_jail_rctl);
  ATF_ADD_TEST_CASE(tcs, format_query_jail_rctl_escapes_newlines);
  ATF_ADD_TEST_CASE(tcs, parse_exec_in_jail_argv_fields);
  ATF_ADD_TEST_CASE(tcs, parse_apply_devfs_rules_fields);
  ATF_ADD_TEST_CASE(tcs, parse_mount_tmpfs_fields);
  ATF_ADD_TEST_CASE(tcs, parse_mount_devfs_fields);
  ATF_ADD_TEST_CASE(tcs, parse_1141_verbs_and_rctl_limits);
  ATF_ADD_TEST_CASE(tcs, escape_round_trips_control_bytes);
}
