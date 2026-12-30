// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "privops_client.h"
#include "privops_nv_pure.h"

#include <atf-c++.hpp>

#include <cstdlib>
#include <string>

using PrivOpsClient::buildSetRctl;
using PrivOpsClient::buildClearRctl;
using PrivOpsClient::buildAttachZfs;
using PrivOpsClient::buildDetachZfs;
using PrivOpsClient::buildMountNullfs;
using PrivOpsClient::buildUnmountNullfs;
using PrivOpsClient::buildConfigureIface;
using PrivOpsClient::buildTeardownIface;
using PrivOpsClient::buildAddPfRule;
using PrivOpsClient::buildRemovePfRule;
using PrivOpsClient::buildAddIpfwRule;
using PrivOpsClient::buildRemoveIpfwRule;
using PrivOpsClient::buildCreateJail;
using PrivOpsClient::buildDestroyJail;
using PrivOpsClient::detectSocketPath;

// --- Builder shape ---

ATF_TEST_CASE_WITHOUT_HEAD(set_rctl_shape);
ATF_TEST_CASE_BODY(set_rctl_shape) {
  auto m = buildSetRctl(7, "pcpu", "20");
  ATF_REQUIRE_EQ(m["verb"],  std::string("set_rctl"));
  ATF_REQUIRE_EQ(m["jid"],   std::string("7"));
  ATF_REQUIRE_EQ(m["key"],   std::string("pcpu"));
  ATF_REQUIRE_EQ(m["value"], std::string("20"));
}

ATF_TEST_CASE_WITHOUT_HEAD(clear_rctl_shape);
ATF_TEST_CASE_BODY(clear_rctl_shape) {
  auto m = buildClearRctl(7, "pcpu");
  ATF_REQUIRE_EQ(m["verb"], std::string("clear_rctl"));
  ATF_REQUIRE_EQ(m["jid"],  std::string("7"));
  ATF_REQUIRE_EQ(m["key"],  std::string("pcpu"));
  // No 'value' field for clear
  ATF_REQUIRE(m.find("value") == m.end());
}

ATF_TEST_CASE_WITHOUT_HEAD(zfs_shapes);
ATF_TEST_CASE_BODY(zfs_shapes) {
  auto a = buildAttachZfs(3, "zroot/jails/x");
  ATF_REQUIRE_EQ(a["verb"], std::string("attach_zfs"));
  auto d = buildDetachZfs(3, "zroot/jails/x");
  ATF_REQUIRE_EQ(d["verb"], std::string("detach_zfs"));
}

ATF_TEST_CASE_WITHOUT_HEAD(mount_nullfs_readonly_default_explicit);
ATF_TEST_CASE_BODY(mount_nullfs_readonly_default_explicit) {
  auto ro = buildMountNullfs("/host", "/jail", true);
  ATF_REQUIRE_EQ(ro["read_only"], std::string("true"));
  auto rw = buildMountNullfs("/host", "/jail", false);
  ATF_REQUIRE_EQ(rw["read_only"], std::string("false"));
}

ATF_TEST_CASE_WITHOUT_HEAD(unmount_nullfs_force_field);
ATF_TEST_CASE_BODY(unmount_nullfs_force_field) {
  auto m = buildUnmountNullfs("/jail", true);
  ATF_REQUIRE_EQ(m["force"], std::string("true"));
}

ATF_TEST_CASE_WITHOUT_HEAD(configure_iface_all_fields);
ATF_TEST_CASE_BODY(configure_iface_all_fields) {
  auto m = buildConfigureIface(5, "epair0b", "bridge0",
                                "10.0.0.5/24", "fd00::5/64",
                                "02:00:11:22:33:44");
  ATF_REQUIRE_EQ(m["jid"],       std::string("5"));
  ATF_REQUIRE_EQ(m["ifname"],    std::string("epair0b"));
  ATF_REQUIRE_EQ(m["bridge"],    std::string("bridge0"));
  ATF_REQUIRE_EQ(m["ipv4_cidr"], std::string("10.0.0.5/24"));
  ATF_REQUIRE_EQ(m["ipv6_cidr"], std::string("fd00::5/64"));
  ATF_REQUIRE_EQ(m["mac_addr"],  std::string("02:00:11:22:33:44"));
}

ATF_TEST_CASE_WITHOUT_HEAD(configure_iface_empty_optionals_still_present);
ATF_TEST_CASE_BODY(configure_iface_empty_optionals_still_present) {
  // Empty optional fields are present (as empty strings) so the
  // wire shape is constant. Daemon-side parsers tolerate empty
  // optionals via the same path as JSON transport.
  auto m = buildConfigureIface(5, "epair0b", "", "10.0.0.5/24", "", "");
  ATF_REQUIRE(m.find("bridge")    != m.end());
  ATF_REQUIRE(m.find("ipv6_cidr") != m.end());
  ATF_REQUIRE(m.find("mac_addr")  != m.end());
  ATF_REQUIRE_EQ(m["bridge"],    std::string());
  ATF_REQUIRE_EQ(m["ipv6_cidr"], std::string());
  ATF_REQUIRE_EQ(m["mac_addr"],  std::string());
}

ATF_TEST_CASE_WITHOUT_HEAD(pf_rule_shapes);
ATF_TEST_CASE_BODY(pf_rule_shapes) {
  auto a = buildAddPfRule("crate", "pass on em0");
  ATF_REQUIRE_EQ(a["verb"],   std::string("add_pf_rule"));
  ATF_REQUIRE_EQ(a["anchor"], std::string("crate"));
  ATF_REQUIRE_EQ(a["rule"],   std::string("pass on em0"));
  auto r = buildRemovePfRule("crate", "");
  ATF_REQUIRE_EQ(r["verb"], std::string("remove_pf_rule"));
}

ATF_TEST_CASE_WITHOUT_HEAD(ipfw_rule_shapes);
ATF_TEST_CASE_BODY(ipfw_rule_shapes) {
  auto a = buildAddIpfwRule(0, 100, "allow", "ip from any to any");
  ATF_REQUIRE_EQ(a["verb"],   std::string("add_ipfw_rule"));
  ATF_REQUIRE_EQ(a["set"],    std::string("0"));
  ATF_REQUIRE_EQ(a["number"], std::string("100"));
  ATF_REQUIRE_EQ(a["action"], std::string("allow"));
  ATF_REQUIRE_EQ(a["body"],   std::string("ip from any to any"));
  auto r = buildRemoveIpfwRule(0, 100);
  ATF_REQUIRE_EQ(r["verb"], std::string("remove_ipfw_rule"));
  // No action/body on remove
  ATF_REQUIRE(r.find("action") == r.end());
}

ATF_TEST_CASE_WITHOUT_HEAD(create_jail_shape);
ATF_TEST_CASE_BODY(create_jail_shape) {
  auto m = buildCreateJail("alpine", "/zroot/jails/alpine",
                           "alpine.local", true, "allow.raw_sockets=1");
  ATF_REQUIRE_EQ(m["name"],       std::string("alpine"));
  ATF_REQUIRE_EQ(m["path"],       std::string("/zroot/jails/alpine"));
  ATF_REQUIRE_EQ(m["hostname"],   std::string("alpine.local"));
  ATF_REQUIRE_EQ(m["vnet"],       std::string("true"));
  ATF_REQUIRE_EQ(m["parameters"], std::string("allow.raw_sockets=1"));
}

ATF_TEST_CASE_WITHOUT_HEAD(destroy_jail_force_default_off);
ATF_TEST_CASE_BODY(destroy_jail_force_default_off) {
  auto m = buildDestroyJail("alpine", false);
  ATF_REQUIRE_EQ(m["force"], std::string("false"));
}

// --- Round-trip with daemon-side parser ---

ATF_TEST_CASE_WITHOUT_HEAD(builder_set_rctl_round_trips_through_nv_parser);
ATF_TEST_CASE_BODY(builder_set_rctl_round_trips_through_nv_parser) {
  // Whatever the client builder emits MUST decode cleanly through
  // PrivOpsNvPure on the daemon side. This is the integration
  // contract: change the client field set and the daemon's
  // parser must keep accepting it (or this test fires).
  auto m = buildSetRctl(7, "pcpu", "20");
  PrivOpsPure::SetRctlReq req;
  ATF_REQUIRE_EQ(PrivOpsNvPure::parseSetRctl(m, req), std::string());
  ATF_REQUIRE_EQ(req.jid, 7);
  ATF_REQUIRE_EQ(req.key, std::string("pcpu"));
  ATF_REQUIRE_EQ(req.rawValue, std::string("20"));
}

ATF_TEST_CASE_WITHOUT_HEAD(builder_create_jail_round_trips);
ATF_TEST_CASE_BODY(builder_create_jail_round_trips) {
  auto m = buildCreateJail("alpine", "/zroot/jails/alpine",
                           "alpine.local", true, "");
  PrivOpsPure::CreateJailReq req;
  ATF_REQUIRE_EQ(PrivOpsNvPure::parseCreateJail(m, req), std::string());
  ATF_REQUIRE_EQ(req.name, std::string("alpine"));
  ATF_REQUIRE_EQ(req.path, std::string("/zroot/jails/alpine"));
  ATF_REQUIRE(req.vnet);
}

ATF_TEST_CASE_WITHOUT_HEAD(builder_configure_iface_round_trips);
ATF_TEST_CASE_BODY(builder_configure_iface_round_trips) {
  auto m = buildConfigureIface(5, "epair0b", "bridge0",
                                "10.0.0.5/24", "", "02:00:11:22:33:44");
  PrivOpsPure::ConfigureIfaceReq req;
  ATF_REQUIRE_EQ(PrivOpsNvPure::parseConfigureIface(m, req), std::string());
  ATF_REQUIRE_EQ(req.jid, 5);
  ATF_REQUIRE_EQ(req.ifname, std::string("epair0b"));
  ATF_REQUIRE_EQ(req.bridge, std::string("bridge0"));
  ATF_REQUIRE_EQ(req.ipv4Cidr, std::string("10.0.0.5/24"));
  ATF_REQUIRE_EQ(req.ipv6Cidr, std::string()); // empty → empty
  ATF_REQUIRE_EQ(req.macAddr, std::string("02:00:11:22:33:44"));
}

ATF_TEST_CASE_WITHOUT_HEAD(builder_exec_in_jail_round_trips);
ATF_TEST_CASE_BODY(builder_exec_in_jail_round_trips) {
  // 1.1.40: argv travels as argc + argv<i>; user/term omitted when empty.
  auto m = PrivOpsClient::buildExecInJail(42, "", {"/bin/sh", "-c", "echo hi"}, "");
  ATF_REQUIRE_EQ(m.at("verb"), std::string("exec_in_jail"));
  ATF_REQUIRE_EQ(m.at("jid"), std::string("42"));
  ATF_REQUIRE_EQ(m.at("argc"), std::string("3"));
  ATF_REQUIRE_EQ(m.at("argv2"), std::string("echo hi"));
  ATF_REQUIRE(m.find("user") == m.end());
  ATF_REQUIRE(m.find("term") == m.end());

  PrivOpsPure::ExecInJailReq req;
  ATF_REQUIRE_EQ(PrivOpsNvPure::parseExecInJail(m, req), std::string());
  ATF_REQUIRE_EQ(req.jid, 42u);
  ATF_REQUIRE(req.user.empty());
  ATF_REQUIRE_EQ(req.argv.size(), 3u);
  ATF_REQUIRE_EQ(req.argv[0], std::string("/bin/sh"));
  ATF_REQUIRE_EQ(PrivOpsPure::validateExecInJail(req), std::string());

  auto m2 = PrivOpsClient::buildExecInJail(7, "alice", {"/usr/bin/login", "-f", "alice"}, "xterm-256color");
  PrivOpsPure::ExecInJailReq req2;
  ATF_REQUIRE_EQ(PrivOpsNvPure::parseExecInJail(m2, req2), std::string());
  ATF_REQUIRE_EQ(req2.user, std::string("alice"));
  ATF_REQUIRE_EQ(req2.term, std::string("xterm-256color"));
  ATF_REQUIRE_EQ(req2.argv[2], std::string("alice"));
  // nothing extra unless asked for
  ATF_REQUIRE_EQ(m2.count("lang"), 0u);
  ATF_REQUIRE_EQ(m2.count("display"), 0u);
  ATF_REQUIRE(req2.lang.empty());
  ATF_REQUIRE(req2.display.empty());

  // 1.1.78: the operator's LANG and the jail's display variables
  PasswdPure::JailDisplayEnv d;
  d.display = ":10";
  d.xauthority = "/var/run/crate-Xauthority";
  d.waylandDisplay = "wayland-1";
  d.xdgRuntimeDir = "/tmp/wayland";
  auto m3 = PrivOpsClient::buildExecInJail(7, "alice", {"/bin/sh"}, "xterm", "uk_UA.UTF-8", d);
  ATF_REQUIRE_EQ(m3.at("lang"), std::string("uk_UA.UTF-8"));
  ATF_REQUIRE_EQ(m3.at("display"), std::string(":10"));
  ATF_REQUIRE_EQ(m3.at("xauthority"), std::string("/var/run/crate-Xauthority"));
  ATF_REQUIRE_EQ(m3.at("wayland_display"), std::string("wayland-1"));
  ATF_REQUIRE_EQ(m3.at("xdg_runtime_dir"), std::string("/tmp/wayland"));
  PrivOpsPure::ExecInJailReq req3;
  ATF_REQUIRE_EQ(PrivOpsNvPure::parseExecInJail(m3, req3), std::string());
  ATF_REQUIRE_EQ(req3.lang, std::string("uk_UA.UTF-8"));
  ATF_REQUIRE_EQ(req3.display.display, std::string(":10"));
  ATF_REQUIRE_EQ(req3.display.xauthority, std::string("/var/run/crate-Xauthority"));
  ATF_REQUIRE_EQ(req3.display.waylandDisplay, std::string("wayland-1"));
  ATF_REQUIRE_EQ(req3.display.xdgRuntimeDir, std::string("/tmp/wayland"));
  ATF_REQUIRE_EQ(PrivOpsPure::validateExecInJail(req3), std::string());
  // a LANG from the operator's shell that is no locale name is not sent
  // (the daemon would refuse the whole exec)
  auto m4 = PrivOpsClient::buildExecInJail(7, "", {"/bin/sh"}, "", "en US; rm -rf /");
  ATF_REQUIRE_EQ(m4.count("lang"), 0u);
  // the daemon's validator refuses malformed values, whoever built them
  PrivOpsPure::ExecInJailReq bad = req3;
  bad.lang = "C\nLD_PRELOAD=/tmp/x.so";
  ATF_REQUIRE(PrivOpsPure::validateExecInJail(bad).find("lang") == 0);
  bad = req3;
  bad.display.display = ":0\nLD_PRELOAD=/tmp/x.so";
  ATF_REQUIRE(PrivOpsPure::validateExecInJail(bad).find("display") == 0);
  bad = req3;
  bad.display.xauthority = "../../etc/master.passwd";
  ATF_REQUIRE(PrivOpsPure::validateExecInJail(bad).find("xauthority") == 0);
  bad = req3;
  bad.display.waylandDisplay = "a/b";
  ATF_REQUIRE(PrivOpsPure::validateExecInJail(bad).find("wayland_display") == 0);
  bad = req3;
  bad.display.xdgRuntimeDir = "relative";
  ATF_REQUIRE(PrivOpsPure::validateExecInJail(bad).find("xdg_runtime_dir") == 0);
}

ATF_TEST_CASE_WITHOUT_HEAD(builders_1141_round_trip);
ATF_TEST_CASE_BODY(builders_1141_round_trip) {
  {
    auto m = PrivOpsClient::buildSetIfaceMac("epair0a", "02:00:11:22:33:44");
    PrivOpsPure::SetIfaceMacReq r;
    ATF_REQUIRE_EQ(m.at("verb"), std::string("set_iface_mac"));
    ATF_REQUIRE_EQ(PrivOpsNvPure::parseSetIfaceMac(m, r), std::string());
    ATF_REQUIRE_EQ(PrivOpsPure::validateSetIfaceMac(r), std::string());
  }
  {
    auto m = PrivOpsClient::buildDeleteIpfwNat(7);
    PrivOpsPure::DeleteIpfwNatReq r;
    ATF_REQUIRE_EQ(m.at("verb"), std::string("delete_ipfw_nat"));
    ATF_REQUIRE_EQ(PrivOpsNvPure::parseDeleteIpfwNat(m, r), std::string());
    ATF_REQUIRE_EQ(r.number, 7u);
  }
  {
    // 1.1.57: fw lease builders round-trip; false booleans stay off the wire
    auto fa = PrivOpsClient::buildAcquireFwLease(9, true, true, false);
    ATF_REQUIRE_EQ(fa.at("verb"), std::string("acquire_fw_lease"));
    ATF_REQUIRE(fa.count("fwd6") == 0);
    PrivOpsPure::AcquireFwLeaseReq ar;
    ATF_REQUIRE_EQ(PrivOpsNvPure::parseAcquireFwLease(fa, ar), std::string());
    ATF_REQUIRE_EQ(ar.jid, 9u); ATF_REQUIRE(ar.slot); ATF_REQUIRE(ar.fwd4); ATF_REQUIRE(!ar.fwd6);
    // 1.1.85: bridge_pfil, off the wire unless asked
    ATF_REQUIRE(fa.count("bridge_pfil") == 0); ATF_REQUIRE(!ar.bridgePfil);
    auto fp = PrivOpsClient::buildAcquireFwLease(9, false, false, false, true);
    ATF_REQUIRE_EQ(fp.at("bridge_pfil"), std::string("true"));
    PrivOpsPure::AcquireFwLeaseReq ap;
    ATF_REQUIRE_EQ(PrivOpsNvPure::parseAcquireFwLease(fp, ap), std::string());
    ATF_REQUIRE(ap.bridgePfil); ATF_REQUIRE(!ap.slot);
    ATF_REQUIRE_EQ(PrivOpsPure::validateAcquireFwLease(ap), std::string());
    auto fr = PrivOpsClient::buildReleaseFwLease(9);
    PrivOpsPure::ReleaseFwLeaseReq rr;
    ATF_REQUIRE_EQ(PrivOpsNvPure::parseReleaseFwLease(fr, rr), std::string());
    ATF_REQUIRE_EQ(rr.jid, 9u);
    // 1.1.121: set_jail_fw round-trips; false booleans and empty strings stay off the wire
    PrivOpsPure::SetJailFwReq sj;
    sj.jid = 9; sj.kind = "nat"; sj.epair = "epair4a"; sj.inbound = "udp/5000-5010/5000-5010";
    sj.outbound = sj.outLan = sj.ipv6 = true;
    auto fs = PrivOpsClient::buildSetJailFw(sj);
    ATF_REQUIRE_EQ(fs.at("verb"), std::string("set_jail_fw"));
    ATF_REQUIRE(fs.count("jail_ip") == 0); ATF_REQUIRE(fs.count("out_dns") == 0);
    ATF_REQUIRE(fs.count("no_wan") == 0);
    PrivOpsPure::SetJailFwReq sb;
    ATF_REQUIRE_EQ(PrivOpsNvPure::parseSetJailFw(fs, sb), std::string());
    ATF_REQUIRE_EQ(sb.epair, sj.epair); ATF_REQUIRE_EQ(sb.inbound, sj.inbound);
    ATF_REQUIRE(sb.outbound); ATF_REQUIRE(sb.outLan); ATF_REQUIRE(sb.ipv6); ATF_REQUIRE(!sb.outDns);
    ATF_REQUIRE_EQ(PrivOpsPure::validateSetJailFw(sb), std::string());
    sj.noWan = true;   // 1.1.149
    PrivOpsPure::SetJailFwReq sn;
    ATF_REQUIRE_EQ(PrivOpsNvPure::parseSetJailFw(PrivOpsClient::buildSetJailFw(sj), sn), std::string());
    ATF_REQUIRE(sn.noWan); ATF_REQUIRE(!sb.noWan);
    // 1.1.122: set_jail_pf round-trips the same way
    PrivOpsPure::SetJailPfReq pj;
    pj.jid = 9; pj.snatIp = "10.66.0.7"; pj.ifaces = "epair4a,epair6a"; pj.blockIp = "10.0.0.0/8";
    pj.allowTcp = "443"; pj.policyDefault = "block"; pj.dhcp = true;
    auto fpj = PrivOpsClient::buildSetJailPf(pj);
    ATF_REQUIRE_EQ(fpj.at("verb"), std::string("set_jail_pf"));
    ATF_REQUIRE(fpj.count("nat66_epair") == 0); ATF_REQUIRE(fpj.count("nat66_out") == 0);
    ATF_REQUIRE(fpj.count("allow_udp") == 0);
    PrivOpsPure::SetJailPfReq pb;
    ATF_REQUIRE_EQ(PrivOpsNvPure::parseSetJailPf(fpj, pb), std::string());
    ATF_REQUIRE_EQ(pb.snatIp, pj.snatIp); ATF_REQUIRE_EQ(pb.ifaces, pj.ifaces);
    ATF_REQUIRE_EQ(pb.blockIp, pj.blockIp); ATF_REQUIRE_EQ(pb.allowTcp, pj.allowTcp);
    ATF_REQUIRE_EQ(pb.policyDefault, pj.policyDefault); ATF_REQUIRE(pb.dhcp); ATF_REQUIRE(!pb.nat66Out);
    ATF_REQUIRE_EQ(PrivOpsPure::validateSetJailPf(pb), std::string());
    // 1.1.177: nat66_to travels when set, and not otherwise
    ATF_REQUIRE(fpj.count("nat66_to") == 0);
    PrivOpsPure::SetJailPfReq pn;
    pn.jid = 9; pn.nat66Epair = "epair4a"; pn.nat66Out = true; pn.nat66To = "lan";
    auto fpn = PrivOpsClient::buildSetJailPf(pn);
    ATF_REQUIRE_EQ(fpn.at("nat66_to"), std::string("lan"));
    PrivOpsPure::SetJailPfReq pnb;
    ATF_REQUIRE_EQ(PrivOpsNvPure::parseSetJailPf(fpn, pnb), std::string());
    ATF_REQUIRE_EQ(pnb.nat66To, std::string("lan")); ATF_REQUIRE(pnb.nat66Out);
    ATF_REQUIRE_EQ(PrivOpsPure::validateSetJailPf(pnb), std::string());
    auto i4 = PrivOpsClient::buildSetIfaceInetAddr("epair0a", "10.0.0.1", 24);
    ATF_REQUIRE(i4.count("inet6") == 0);   // wire identical to 0.9.25
    auto i6 = PrivOpsClient::buildSetIfaceInetAddr("epair0a", "fd00::1", 126, true);
    PrivOpsPure::SetIfaceInetAddrReq ir;
    ATF_REQUIRE_EQ(PrivOpsNvPure::parseSetIfaceInetAddr(i6, ir), std::string());
    ATF_REQUIRE(ir.inet6);
    ATF_REQUIRE_EQ(PrivOpsPure::validateSetIfaceInetAddr(ir), std::string());

    // 1.1.62: apply_devfs_rules round trip, rules by index
    auto dv = PrivOpsClient::buildApplyDevfsRules("/jails/web/dev", 10042,
                                                  {"hide", "path null unhide", "path dri/* unhide"});
    ATF_REQUIRE_EQ(dv.at("verb"), std::string("apply_devfs_rules"));
    ATF_REQUIRE_EQ(dv.at("argc"), std::string("3"));
    ATF_REQUIRE_EQ(dv.at("rule2"), std::string("path dri/* unhide"));
    PrivOpsPure::ApplyDevfsRulesReq dr;
    ATF_REQUIRE_EQ(PrivOpsNvPure::parseApplyDevfsRules(dv, dr), std::string());
    ATF_REQUIRE_EQ(dr.ruleset, 10042u);
    ATF_REQUIRE_EQ(dr.rules.size(), 3u);
    ATF_REQUIRE_EQ(PrivOpsPure::validateApplyDevfsRules(dr), std::string());

    // 1.1.63: mount_tmpfs carries only the four known options
    auto tm = PrivOpsClient::buildMountTmpfs("/jails/web/tmp",
                 {{"size", "512m"}, {"uid", "1001"}, {"gid", "1001"}, {"mode", "0700"}, {"errmsg", "x"}});
    ATF_REQUIRE_EQ(tm.at("verb"), std::string("mount_tmpfs"));
    ATF_REQUIRE_EQ(tm.at("size"), std::string("512m"));
    ATF_REQUIRE(tm.count("errmsg") == 0);
    PrivOpsPure::MountTmpfsReq tr;
    ATF_REQUIRE_EQ(PrivOpsNvPure::parseMountTmpfs(tm, tr), std::string());
    ATF_REQUIRE_EQ(PrivOpsPure::validateMountTmpfs(tr), std::string());
    auto tm2 = PrivOpsClient::buildMountTmpfs("/jails/web/tmp", {});
    ATF_REQUIRE_EQ(tm2.size(), 2u);   // verb + target only

    // 1.1.76: mount_devfs
    auto dm = PrivOpsClient::buildMountDevfs("/jails/web/dev");
    ATF_REQUIRE_EQ(dm.at("verb"), std::string("mount_devfs"));
    ATF_REQUIRE_EQ(dm.size(), 2u);
    PrivOpsPure::MountDevfsReq dmr;
    ATF_REQUIRE_EQ(PrivOpsNvPure::parseMountDevfs(dm, dmr), std::string());
    ATF_REQUIRE_EQ(dmr.target, std::string("/jails/web/dev"));
    ATF_REQUIRE_EQ(PrivOpsPure::validateMountDevfs(dmr), std::string());

    auto e = PrivOpsClient::buildCreateEpair(4242);   // 1.1.150
    PrivOpsPure::CreateEpairReq er;
    ATF_REQUIRE_EQ(PrivOpsNvPure::parseCreateEpair(e, er), std::string());
    ATF_REQUIRE_EQ(er.runPid, 4242u);
    auto m = PrivOpsClient::buildCreateBridge("bridge0");
    PrivOpsPure::CreateBridgeReq r;
    ATF_REQUIRE_EQ(m.at("verb"), std::string("create_bridge"));
    ATF_REQUIRE_EQ(PrivOpsNvPure::parseCreateBridge(m, r), std::string());
    ATF_REQUIRE_EQ(PrivOpsPure::validateCreateBridge(r), std::string());
    // 1.1.82: pool_gateway — absent unless asked for (the wire stays as it was)
    ATF_REQUIRE(m.find("pool_gateway") == m.end());
    ATF_REQUIRE(!r.poolGateway);
    auto mg = PrivOpsClient::buildCreateBridge("crate0", true);
    PrivOpsPure::CreateBridgeReq rg;
    ATF_REQUIRE_EQ(PrivOpsNvPure::parseCreateBridge(mg, rg), std::string());
    ATF_REQUIRE(rg.poolGateway);
    ATF_REQUIRE_EQ(rg.name, std::string("crate0"));
    ATF_REQUIRE_EQ(PrivOpsPure::validateCreateBridge(rg), std::string());
    // no address travels in the request
    for (const auto &kv : mg) ATF_REQUIRE(kv.second.find("10.") == std::string::npos);
  }
  {
    // query_jail_rctl: limits omitted when false (wire stays 1.1.1-identical)
    auto m = PrivOpsClient::buildQueryJailRctl(42);
    ATF_REQUIRE(m.find("limits") == m.end());
    auto m2 = PrivOpsClient::buildQueryJailRctl(42, true);
    PrivOpsPure::QueryJailRctlReq r;
    ATF_REQUIRE_EQ(PrivOpsNvPure::parseQueryJailRctl(m2, r), std::string());
    ATF_REQUIRE(r.limits);
    // 1.1.175: exact goes with limits only; without it the request is as before
    ATF_REQUIRE(!r.exact);
    ATF_REQUIRE(m2.find("exact") == m2.end());
    auto m3 = PrivOpsClient::buildQueryJailRctl(42, true, true);
    PrivOpsPure::QueryJailRctlReq r3;
    ATF_REQUIRE_EQ(PrivOpsNvPure::parseQueryJailRctl(m3, r3), std::string());
    ATF_REQUIRE(r3.limits && r3.exact);
    ATF_REQUIRE_EQ(PrivOpsPure::validateQueryJailRctl(r3), std::string());
    auto m4 = PrivOpsClient::buildQueryJailRctl(42, false, true);
    ATF_REQUIRE(m4.find("exact") == m4.end() && m4.find("limits") == m4.end());
  }
}

// --- detectSocketPath ---

ATF_TEST_CASE_WITHOUT_HEAD(detect_uses_env_var_when_set);
ATF_TEST_CASE_BODY(detect_uses_env_var_when_set) {
  ::setenv("CRATE_PRIVOPS_SOCKET", "/tmp/crate-test-priv.sock", 1);
  ATF_REQUIRE_EQ(detectSocketPath(),
                 std::string("/tmp/crate-test-priv.sock"));
  ::unsetenv("CRATE_PRIVOPS_SOCKET");
}

ATF_TEST_CASE_WITHOUT_HEAD(detect_empty_when_no_env_no_default);
ATF_TEST_CASE_BODY(detect_empty_when_no_env_no_default) {
  ::unsetenv("CRATE_PRIVOPS_SOCKET");
  // Default path /var/run/crate/crated-privops.sock won't exist
  // in the test env. detectSocketPath returns empty.
  // (If the test host happens to have crated running, the well-
  // known socket *would* exist and this test would fail; we
  // accept that fragility because it's the documented detection
  // logic.)
  std::string p = detectSocketPath();
  if (!p.empty()) {
    // Allow the well-known default to be present; only require
    // it's the documented one.
    ATF_REQUIRE_EQ(p, std::string("/var/run/crate/crated-privops.sock"));
  }
}

// 1.1.72: root never picks the default socket up (it has the direct path;
// through privops it got uid 0's per-user layout and ensure_user_root
// answered 400). An explicit $CRATE_PRIVOPS_SOCKET still wins.
ATF_TEST_CASE_WITHOUT_HEAD(choose_socket_root_keeps_direct_path);
ATF_TEST_CASE_BODY(choose_socket_root_keeps_direct_path) {
  using PrivOpsClient::chooseSocketPath;
  const std::string def = PrivOpsClient::kDefaultSocketPath;
  ATF_REQUIRE_EQ(chooseSocketPath(nullptr, true, 1001), def);
  ATF_REQUIRE_EQ(chooseSocketPath(nullptr, false, 1001), std::string());
  ATF_REQUIRE_EQ(chooseSocketPath(nullptr, true, 0), std::string());
  ATF_REQUIRE_EQ(chooseSocketPath("", true, 0), std::string());
  ATF_REQUIRE_EQ(chooseSocketPath("", true, 1001), def);
  ATF_REQUIRE_EQ(chooseSocketPath("/tmp/x.sock", false, 0), std::string("/tmp/x.sock"));
  ATF_REQUIRE_EQ(chooseSocketPath("/tmp/x.sock", true, 1001), std::string("/tmp/x.sock"));
}

ATF_TEST_CASE_WITHOUT_HEAD(detect_empty_env_treated_as_unset);
ATF_TEST_CASE_BODY(detect_empty_env_treated_as_unset) {
  // Explicit empty env var should NOT count as "use empty path".
  ::setenv("CRATE_PRIVOPS_SOCKET", "", 1);
  std::string p = detectSocketPath();
  // Either empty (default not present) or the default — but never
  // the empty string from the env var.
  ATF_REQUIRE(p.empty()
              || p == std::string("/var/run/crate/crated-privops.sock"));
  ::unsetenv("CRATE_PRIVOPS_SOCKET");
}

// --- sendRequest is intentionally NOT tested here ---
//
// 0.9.16 split moved sendRequest to lib/privops_client.cpp which is
// LIB_SRCS-only (not in TEST_LINK_SRCS) so libnv symbols don't leak
// into test-binary link lines on FreeBSD CI. The 0.9.15 transport-
// error tests (`send_returns_transport_error_when_no_socket`,
// `send_returns_transport_error_when_unreachable`) were dropped
// alongside the split — the early-return branch was uninteresting
// and the wire branch needs an actual daemon to exercise.
// Functional coverage of the wire path lands in a future
// integration test that boots a real crated.

ATF_INIT_TEST_CASES(tcs) {
  ATF_ADD_TEST_CASE(tcs, set_rctl_shape);
  ATF_ADD_TEST_CASE(tcs, clear_rctl_shape);
  ATF_ADD_TEST_CASE(tcs, zfs_shapes);
  ATF_ADD_TEST_CASE(tcs, mount_nullfs_readonly_default_explicit);
  ATF_ADD_TEST_CASE(tcs, unmount_nullfs_force_field);
  ATF_ADD_TEST_CASE(tcs, configure_iface_all_fields);
  ATF_ADD_TEST_CASE(tcs, configure_iface_empty_optionals_still_present);
  ATF_ADD_TEST_CASE(tcs, pf_rule_shapes);
  ATF_ADD_TEST_CASE(tcs, ipfw_rule_shapes);
  ATF_ADD_TEST_CASE(tcs, create_jail_shape);
  ATF_ADD_TEST_CASE(tcs, destroy_jail_force_default_off);
  ATF_ADD_TEST_CASE(tcs, builder_set_rctl_round_trips_through_nv_parser);
  ATF_ADD_TEST_CASE(tcs, builder_create_jail_round_trips);
  ATF_ADD_TEST_CASE(tcs, builder_configure_iface_round_trips);
  ATF_ADD_TEST_CASE(tcs, builder_exec_in_jail_round_trips);
  ATF_ADD_TEST_CASE(tcs, builders_1141_round_trip);
  ATF_ADD_TEST_CASE(tcs, detect_uses_env_var_when_set);
  ATF_ADD_TEST_CASE(tcs, detect_empty_when_no_env_no_default);
  ATF_ADD_TEST_CASE(tcs, detect_empty_env_treated_as_unset);
  ATF_ADD_TEST_CASE(tcs, choose_socket_root_keeps_direct_path);
}
