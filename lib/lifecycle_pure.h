// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// Pure helpers extracted from lib/lifecycle.cpp for unit testing.

#pragma once

#include <cstdint>
#include <map>
#include <string>

namespace LifecyclePure {

std::string humanBytes(uint64_t bytes);

// 1.1.44: `netstat -I <iface> -b -n --libxo json` →
// {"statistics":{"interface":[{"name":"epair0a",...,"received-bytes":N,
// ...,"sent-bytes":N,...}, ...]}}. Finds the object whose "name" is
// `iface` and returns its received/sent byte counters. False when the
// text is not that shape or the interface is absent. Deliberately a
// scanner, not a JSON parser: the two fields are flat numbers in a
// well-known document.
bool parseNetstatIfaceBytesJson(const std::string &json, const std::string &iface,
                                uint64_t &ibytes, uint64_t &obytes);

// 1.1.172: the same two counters out of the table `netstat -I <iface> -b
// -n` prints where libxo is not there: the columns the header calls
// Ibytes and Obytes, in the first line after it. The reader in stats
// counted the columns itself and had no Idrop among them: with it there
// (every FreeBSD of this decade) Ibytes was read from Idrop's place.
bool parseNetstatIfaceBytesTable(const std::string &table, uint64_t &ibytes, uint64_t &obytes);

// --- 1.1.171: what rctl(8) printed, for `crate stats` ---
//
// stats read these inline, from rctl(8) it ran itself. A rootless caller
// gets them from crated (query_jail_rctl), whose rules come as `rctl -h`
// prints them ("512M"): the same readers take both.

// `rctl -u <subject>`: "resource=amount" lines
std::map<std::string, std::string> rctlUsageOf(const std::string &text);
// `rctl <subject>` or `rctl -h <subject>`:
// "subject:id:resource:action=amount[/per]" lines, resource -> amount as
// printed. A deny rule is the limit when a resource has several rules.
std::map<std::string, std::string> rctlLimitsOf(const std::string &text);
// An amount as rctl(8) prints it: digits, or with -h a number that may
// have one fraction and a K M G T P E after it (powers of 1024). False
// for anything else, or what does not fit.
bool rctlAmount(const std::string &s, uint64_t &out);
// usage as a percentage of the limit; -1 when either is not an amount or
// the limit is 0
int rctlPercent(const std::string &usage, const std::string &limit);
// 1.1.175: a limit in bytes for a column, as humanBytes writes the use
// beside it ("512.0M" for 536870912 and for "512M"); as given when it is
// not an amount
std::string limitBytes(const std::string &limit);

}
