// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// 1.1.115: where `crate create` downloads base.txz from. It was one URL,
// download.freebsd.org/{releases|snapshots}/<hw.machine>/<kern.osrelease>/
// base.txz, which is wrong three ways:
//   - a kernel with a security patch reports 14.4-RELEASE-p3, and nothing
//     is published under that name (base.txz exists per release only);
//   - an RC or a BETA is under releases/, not snapshots/;
//   - a release past its end of life leaves download.freebsd.org
//     (14.2 and 14.3 did) and stays only on archive.freebsd.org.
// Pure.

#pragma once

#include <string>
#include <vector>

namespace BaseArchivePure {

// "14.4-RELEASE-p3" -> "14.4-RELEASE": the patch level of the kernel goes.
std::string releaseOf(const std::string &osrelease);

// Whether `release` (no patch level) is published under releases/
// (RELEASE, RCn, BETAn) rather than snapshots/ (STABLE, CURRENT, ALPHAn,
// PRERELEASE).
bool isReleaseBuild(const std::string &release);

// The URLs to try, in order, for base.txz of `osrelease` on `machine`
// (hw.machine): download.freebsd.org, then — for a release build —
// archive.freebsd.org's old-releases.
std::vector<std::string> urls(const std::string &osrelease, const std::string &machine);

}
