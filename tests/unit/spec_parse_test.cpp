// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// 1.1.118: the spec parser itself — lib/spec.cpp with yaml-cpp — where the
// other tests reach only SpecPure (TODO §13). Each case writes a spec to a
// temporary file and goes through parseSpec() as `crate create` and
// `crate validate` do. Util::execCommandGetOutput is the stand-in of
// _test_exec_stub.cpp (options/gl runs pciconf); Config::get the empty
// one of _test_config_stub.cpp.

#include "spec.h"
#include "spec_pure.h"
#include "err.h"
#include "_test_exec_stub.h"

#include <atf-c++.hpp>

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <string>
#include <unistd.h>
#include <vector>

namespace {

// parseSpec() of `yaml`, from a file like the real callers
Spec parse(const std::string &yaml) {
  char path[] = "/tmp/spec_parse_test.XXXXXX";
  int fd = ::mkstemp(path);
  if (fd < 0)
    throw std::runtime_error("mkstemp");
  ::close(fd);
  {
    std::ofstream f(path);
    f << yaml;
  }
  try {
    auto spec = parseSpec(path);
    ::unlink(path);
    return spec;
  } catch (...) {
    ::unlink(path);
    throw;
  }
}

// the message parseSpec() refuses `yaml` with; "" when it accepts it
std::string refusal(const std::string &yaml) {
  try {
    (void)parse(yaml);
  } catch (const std::exception &e) {
    return e.what();
  }
  return "";
}

bool has(const std::string &s, const std::string &part) {
  return s.find(part) != std::string::npos;
}

}

ATF_TEST_CASE_WITHOUT_HEAD(security_children_max_and_cpuset);
ATF_TEST_CASE_BODY(security_children_max_and_cpuset)
{
  auto s = parse("security:\n    children_max: 2\n    cpuset: 0-3\n");
  ATF_REQUIRE_EQ(s.childrenMax, 2);
  ATF_REQUIRE_EQ(s.cpuset, std::string("0-3"));
  ATF_REQUIRE_EQ(parse("security:\n    children-max: 0\n    cpu-set: \"0,2\"\n").childrenMax, 0);
  ATF_REQUIRE_EQ(parse("run:\n    command: /bin/sh\n").childrenMax, -1);   // not set: no children.max

  ATF_REQUIRE(has(refusal("security:\n    children_max: -1\n"), "children_max must be >= 0"));
  ATF_REQUIRE(has(refusal("security:\n    children_max: many\n"), "children_max must be a non-negative integer"));
  ATF_REQUIRE(has(refusal("security:\n    cpusets: 0-3\n"), "unknown element security/cpusets"));
}

ATF_TEST_CASE_WITHOUT_HEAD(limits_and_disk_quota);
ATF_TEST_CASE_BODY(limits_and_disk_quota)
{
  auto s = parse("limits:\n    disk_quota: 10G\n    memoryuse: 2g\n    maxproc: 100\n");
  ATF_REQUIRE_EQ(s.diskQuota, std::string("10G"));
  ATF_REQUIRE(s.limits.count("disk_quota") == 0);       // a ZFS refquota, not an rctl limit
  ATF_REQUIRE_EQ(s.limits.at("memoryuse"), std::string("2g"));
  ATF_REQUIRE_EQ(s.limits.at("maxproc"), std::string("100"));
  for (auto q : {"500M", "1T", "64K"})
    ATF_REQUIRE_EQ(parse(std::string("limits:\n    disk_quota: ") + q + "\n").diskQuota, std::string(q));

  ATF_REQUIRE(has(refusal("limits:\n    disk_quota: 10\n"), "must end with K, M, G, or T"));
  ATF_REQUIRE(has(refusal("limits:\n    disk_quota: G\n"), "must be an integer followed by"));
  ATF_REQUIRE(has(refusal("limits:\n    disk_quota: 0G\n"), "non-zero integer"));
  ATF_REQUIRE(has(refusal("limits:\n    disk_quota: 1.5G\n"), "prefix must be an integer"));
  ATF_REQUIRE(has(refusal("limits:\n    disk_quota: 10g\n"), "must end with K, M, G, or T"));
  ATF_REQUIRE(has(refusal("limits: 10G\n"), "limits must be a map"));
}

// x11: is a map; the scalar form has been refused since 1.1.46
// (`x11: maybe` used to be ignored)
ATF_TEST_CASE_WITHOUT_HEAD(x11_map_not_scalar);
ATF_TEST_CASE_BODY(x11_map_not_scalar)
{
  auto s = parse("x11:\n    mode: nested\n    resolution: 1280x720\n    clipboard: true\n");
  ATF_REQUIRE(s.x11Options);
  ATF_REQUIRE_EQ(s.x11Options->mode, std::string("nested"));
  ATF_REQUIRE_EQ(s.x11Options->resolution, std::string("1280x720"));
  ATF_REQUIRE(s.x11Options->clipboardEnabled);
  ATF_REQUIRE(s.optionExists("x11"));                    // the map also turns the option on
  ATF_REQUIRE_EQ(parse("x11:\n    mode: shared\n").x11Options->mode, std::string("shared"));

  ATF_REQUIRE(has(refusal("x11: true\n"), "x11 must be a map"));
  ATF_REQUIRE(has(refusal("x11: maybe\n"), "x11 must be a map"));
  ATF_REQUIRE(has(refusal("x11:\n    mode: fullscreen\n"), "x11/mode must be"));
  ATF_REQUIRE(has(refusal("x11:\n    clipboard: sometimes\n"), "x11/clipboard must be a boolean"));
  ATF_REQUIRE(has(refusal("x11:\n    dpi: 96\n"), "unknown element x11/dpi"));
}

// the extended (map) form of options: names an unknown option instead of
// dropping it (1.1.46: `nett:` never reached spec.options)
ATF_TEST_CASE_WITHOUT_HEAD(options_extended_form);
ATF_TEST_CASE_BODY(options_extended_form)
{
  auto s = parse("options:\n    ssl-certs:\n    dbg-ktrace:\n");
  ATF_REQUIRE(s.optionExists("ssl-certs"));
  ATF_REQUIRE(s.optionExists("dbg-ktrace"));
  ATF_REQUIRE(!s.optionExists("net"));

  auto r = refusal("options:\n    nett:\n");
  ATF_REQUIRE(has(r, "unknown option 'nett'"));
  ATF_REQUIRE(has(r, "known: x11, net"));
  ATF_REQUIRE(has(refusal("options:\n    net: yes\n"), "value must be a map or empty"));

  // the list form keeps the names; Spec::validate() judges them
  auto l = parse("options: [net, ssl-certs]\n");
  ATF_REQUIRE(l.optionExists("net"));
  ATF_REQUIRE(l.optionExists("ssl-certs"));
}

ATF_TEST_CASE_WITHOUT_HEAD(healthcheck_forms);
ATF_TEST_CASE_BODY(healthcheck_forms)
{
  auto s = parse("healthcheck: /usr/bin/true\n");
  ATF_REQUIRE(s.healthcheck);
  ATF_REQUIRE_EQ(s.healthcheck->test, std::string("/usr/bin/true"));
  ATF_REQUIRE_EQ(s.healthcheck->intervalSec, 30u);       // the defaults
  ATF_REQUIRE_EQ(s.healthcheck->timeoutSec, 5u);
  ATF_REQUIRE_EQ(s.healthcheck->retries, 3u);
  ATF_REQUIRE_EQ(s.healthcheck->startPeriodSec, 0u);

  auto m = parse("healthcheck:\n    test: /bin/sh -c 'exit 0'\n    interval: 10\n    timeout: 2\n"
                 "    retries: 5\n    start_period: 20\n");
  ATF_REQUIRE_EQ(m.healthcheck->test, std::string("/bin/sh -c 'exit 0'"));
  ATF_REQUIRE_EQ(m.healthcheck->intervalSec, 10u);
  ATF_REQUIRE_EQ(m.healthcheck->timeoutSec, 2u);
  ATF_REQUIRE_EQ(m.healthcheck->retries, 5u);
  ATF_REQUIRE_EQ(m.healthcheck->startPeriodSec, 20u);
  ATF_REQUIRE_EQ(parse("healthcheck:\n    test: x\n    start-period: 7\n").healthcheck->startPeriodSec, 7u);
  ATF_REQUIRE(!parse("run:\n    command: /bin/sh\n").healthcheck);

  ATF_REQUIRE(has(refusal("healthcheck:\n    test: x\n    interval: 0\n"), "at least 1 second"));
  ATF_REQUIRE(has(refusal("healthcheck:\n    interval: 10\n"), "requires a 'test' command"));
  ATF_REQUIRE(has(refusal("healthcheck:\n    test: x\n    every: 10\n"), "unknown element healthcheck/every"));
  ATF_REQUIRE(has(refusal("healthcheck: [a, b]\n"), "must be a scalar (test command) or a map"));
}

ATF_TEST_CASE_WITHOUT_HEAD(restart_forms);
ATF_TEST_CASE_BODY(restart_forms)
{
  auto s = parse("restart: on-failure\n");
  ATF_REQUIRE(s.restartPolicy);
  ATF_REQUIRE_EQ(s.restartPolicy->policy, std::string("on-failure"));
  ATF_REQUIRE_EQ(s.restartPolicy->maxRetries, 3u);
  ATF_REQUIRE_EQ(s.restartPolicy->delaySec, 5u);

  auto m = parse("restart_policy:\n    policy: always\n    max_retries: 7\n    delay: 30\n");
  ATF_REQUIRE_EQ(m.restartPolicy->policy, std::string("always"));
  ATF_REQUIRE_EQ(m.restartPolicy->maxRetries, 7u);
  ATF_REQUIRE_EQ(m.restartPolicy->delaySec, 30u);
  for (auto p : {"no", "unless-stopped"})
    ATF_REQUIRE_EQ(parse(std::string("restart: ") + p + "\n").restartPolicy->policy, std::string(p));

  ATF_REQUIRE(has(refusal("restart: sometimes\n"), "restart/policy must be one of"));
  ATF_REQUIRE(has(refusal("restart:\n    policy: always\n    delay: 0\n"), "restart/delay must be at least 1 second"));
  ATF_REQUIRE(has(refusal("restart:\n    policy: always\n    backoff: 2\n"), "unknown element restart/backoff"));
  ATF_REQUIRE(has(refusal("restart: [always]\n"), "restart must be a scalar or a map"));
}

ATF_TEST_CASE_WITHOUT_HEAD(unknown_top_level_key);
ATF_TEST_CASE_BODY(unknown_top_level_key)
{
  ATF_REQUIRE(has(refusal("runn:\n    command: /bin/sh\n"), "unknown top-level element 'runn'"));
  ATF_REQUIRE_EQ(refusal("run:\n    command: /bin/sh\n"), std::string(""));
}

// a profile / --template overlay on a base: scalars of the overlay win
// when it sets them, the base's stay otherwise; maps merge per key
ATF_TEST_CASE_WITHOUT_HEAD(merge_specs);
ATF_TEST_CASE_BODY(merge_specs)
{
  auto base = parse("security:\n    children_max: 2\n    cpuset: 0-3\n"
                    "limits:\n    disk_quota: 10G\n    memoryuse: 1g\n    maxproc: 50\n"
                    "healthcheck: /usr/bin/true\n"
                    "restart: on-failure\n"
                    "pkg:\n    install: [curl]\n");
  auto empty = parse("run:\n    command: /bin/sh\n");
  auto m0 = mergeSpecs(base, empty);
  ATF_REQUIRE_EQ(m0.childrenMax, 2);
  ATF_REQUIRE_EQ(m0.cpuset, std::string("0-3"));
  ATF_REQUIRE_EQ(m0.diskQuota, std::string("10G"));
  ATF_REQUIRE_EQ(m0.limits.at("memoryuse"), std::string("1g"));
  ATF_REQUIRE(m0.healthcheck && m0.healthcheck->test == "/usr/bin/true");
  ATF_REQUIRE(m0.restartPolicy && m0.restartPolicy->policy == "on-failure");

  auto overlay = parse("security:\n    children_max: 0\n    cpuset: \"4\"\n"
                       "limits:\n    disk_quota: 2G\n    memoryuse: 4g\n"
                       "healthcheck:\n    test: /bin/test -f /ok\n    interval: 5\n"
                       "restart:\n    policy: always\n    delay: 9\n"
                       "pkg:\n    install: [git]\n");
  auto m = mergeSpecs(base, overlay);
  ATF_REQUIRE_EQ(m.childrenMax, 0);                      // an explicit 0 wins over the base's 2
  ATF_REQUIRE_EQ(m.cpuset, std::string("4"));
  ATF_REQUIRE_EQ(m.diskQuota, std::string("2G"));
  ATF_REQUIRE_EQ(m.limits.at("memoryuse"), std::string("4g"));
  ATF_REQUIRE_EQ(m.limits.at("maxproc"), std::string("50"));   // only in the base: kept
  ATF_REQUIRE_EQ(m.healthcheck->test, std::string("/bin/test -f /ok"));
  ATF_REQUIRE_EQ(m.healthcheck->intervalSec, 5u);
  ATF_REQUIRE_EQ(m.restartPolicy->policy, std::string("always"));
  ATF_REQUIRE_EQ(m.restartPolicy->delaySec, 9u);
  ATF_REQUIRE(m.pkgInstall == std::vector<std::string>({"curl", "git"}));   // lists append

  // the merge copies: changing the result leaves base and overlay alone
  m.healthcheck->test = "changed";
  ATF_REQUIRE_EQ(overlay.healthcheck->test, std::string("/bin/test -f /ok"));
  ATF_REQUIRE_EQ(base.healthcheck->test, std::string("/usr/bin/true"));
}

// options/gl: pciconf by its path, the drivers of the display controllers
ATF_TEST_CASE_WITHOUT_HEAD(gl_option_detects_the_gpu);
ATF_TEST_CASE_BODY(gl_option_detects_the_gpu)
{
  const std::string intelIgpu =
    "hostb0@pci0:0:0:0:\tclass=0x060000 rev=0x07 hdr=0x00 vendor=0x8086 device=0x3e34\n"
    "vgapci0@pci0:0:2:0:\tclass=0x030000 rev=0x02 hdr=0x00 vendor=0x8086 device=0x3ea0\n";
  const std::string serverAspeedIntelNic =
    "em0@pci0:0:31:6:\tclass=0x020000 rev=0x11 hdr=0x00 vendor=0x8086 device=0x15bc\n"
    "vgapci0@pci0:3:0:0:\tclass=0x030000 rev=0x41 hdr=0x00 vendor=0x1a03 device=0x2000\n";

  auto pkgsFor = [](const std::string &pciconf, bool fail) {
    TestExecStub::output = pciconf;
    TestExecStub::fail = fail;
    TestExecStub::calls.clear();
    return parse("options: [gl]\n").preprocess().pkgInstall;
  };

  auto p = pkgsFor(intelIgpu, false);
  ATF_REQUIRE(p == std::vector<std::string>({"mesa-dri", "drm-kmod"}));
  ATF_REQUIRE_EQ(TestExecStub::calls.size(), 1u);
  ATF_REQUIRE(TestExecStub::calls[0] == std::vector<std::string>({"/usr/sbin/pciconf", "-l"}));

  // 1.1.118: an Intel NIC is not an Intel GPU
  ATF_REQUIRE(pkgsFor(serverAspeedIntelNic, false) == std::vector<std::string>({"mesa-dri"}));
  // pciconf failing keeps the old default
  ATF_REQUIRE(pkgsFor("", true) == std::vector<std::string>({"mesa-dri", "nvidia-driver"}));
  TestExecStub::fail = false;
  // no gl: no pciconf
  TestExecStub::calls.clear();
  (void)parse("options: [ssl-certs]\n").preprocess();
  ATF_REQUIRE(TestExecStub::calls.empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(gpu_driver_packages);
ATF_TEST_CASE_BODY(gpu_driver_packages)
{
  using SpecPure::gpuDriverPackages;
  using V = std::vector<std::string>;
  ATF_REQUIRE(gpuDriverPackages("") == V());
  ATF_REQUIRE(gpuDriverPackages(
    "vgapci0@pci0:1:0:0:\tclass=0x030000 rev=0xa1 hdr=0x00 vendor=0x10de device=0x2484\n") == V({"nvidia-driver"}));
  ATF_REQUIRE(gpuDriverPackages(
    "vgapci0@pci0:6:0:0:\tclass=0x030000 rev=0xc1 hdr=0x00 vendor=0x1002 device=0x73bf\n") == V({"drm-kmod"}));
  // a 3D controller (0x0302) counts too; hybrid laptop: both, NVIDIA first
  ATF_REQUIRE(gpuDriverPackages(
    "vgapci0@pci0:0:2:0:\tclass=0x030000 rev=0x04 hdr=0x00 vendor=0x8086 device=0x9a49\n"
    "vgapci1@pci0:1:0:0:\tclass=0x030200 rev=0xa1 hdr=0x00 vendor=0x10de device=0x25a2\n") ==
    V({"nvidia-driver", "drm-kmod"}));
  // NVIDIA's audio function (class 0x0403) and an AMD chipset (0x1022) are not GPUs
  ATF_REQUIRE(gpuDriverPackages(
    "hdac0@pci0:1:0:1:\tclass=0x040300 rev=0xa1 hdr=0x00 vendor=0x10de device=0x228b\n"
    "hostb0@pci0:0:0:0:\tclass=0x060000 rev=0x00 hdr=0x00 vendor=0x1022 device=0x1480\n") == V());
  // subvendor= is not vendor=
  ATF_REQUIRE(gpuDriverPackages(
    "vgapci0@pci0:3:0:0:\tclass=0x030000 rev=0x41 hdr=0x00 vendor=0x1a03 device=0x2000 subvendor=0x10de\n") == V());
}

// 1.1.176: a mac_bsdextended rule is one crate can hold to the jail
ATF_TEST_CASE_WITHOUT_HEAD(mac_bsdextended_rules);
ATF_TEST_CASE_BODY(mac_bsdextended_rules)
{
	const std::string head = "base:\n    keep:\n        - /bin/sh\nrun:\n    command: /bin/sh\n"
	                         "security_advanced:\n    mac_bsdextended:\n";
	auto spec = parse(head + "        - \"subject uid 65534 object uid 0 mode rsx\"\n"
	                         "        - \"subject object filesys /data mode n\"\n");
	ATF_REQUIRE(spec.securityAdvanced);
	ATF_REQUIRE_EQ(spec.securityAdvanced->macRules.size(), (size_t)2);
	ATF_REQUIRE_EQ(spec.securityAdvanced->macRules[0], std::string("subject uid 65534 object uid 0 mode rsx"));

	auto r = refusal(head + "        - \"subject uid 65534 jailid 3 object uid 0 mode n\"\n");
	ATF_REQUIRE(has(r, "security_advanced/mac_bsdextended"));
	ATF_REQUIRE(has(r, "'jailid' is crate's to set"));
	r = refusal(head + "        - \"subject not uid 0 object uid 0 mode n\"\n");
	ATF_REQUIRE(has(r, "'subject not'"));
	r = refusal(head + "        - \"uid 5 object uid 0 mode n\"\n");
	ATF_REQUIRE(has(r, "starts with 'subject'"));
	// the second rule of two is checked too
	r = refusal(head + "        - \"subject uid 5 object uid 0 mode n\"\n"
	                   "        - \"subject uid 5 mode n\"\n");
	ATF_REQUIRE(has(r, "no 'object'"));
}

ATF_INIT_TEST_CASES(tcs)
{
  ATF_ADD_TEST_CASE(tcs, security_children_max_and_cpuset);
  ATF_ADD_TEST_CASE(tcs, limits_and_disk_quota);
  ATF_ADD_TEST_CASE(tcs, x11_map_not_scalar);
  ATF_ADD_TEST_CASE(tcs, options_extended_form);
  ATF_ADD_TEST_CASE(tcs, healthcheck_forms);
  ATF_ADD_TEST_CASE(tcs, restart_forms);
  ATF_ADD_TEST_CASE(tcs, unknown_top_level_key);
  ATF_ADD_TEST_CASE(tcs, merge_specs);
  ATF_ADD_TEST_CASE(tcs, gl_option_detects_the_gpu);
  ATF_ADD_TEST_CASE(tcs, gpu_driver_packages);
  ATF_ADD_TEST_CASE(tcs, mac_bsdextended_rules);
}
