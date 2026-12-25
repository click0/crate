// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#pragma once

//
// Pure helpers for `crate retune` — live RCTL adjustment for a
// running jail without a restart. Operators throttle a runaway
// container (a torrent client suddenly sucking all the disk
// throughput) without losing its in-memory state.
//
// Usage on the runtime side (one line; shown wrapped for width — no
// trailing backslashes, which in a `//` comment splice the next line
// into the comment and trip -Wcomment):
//
//   crate retune myjail --rctl pcpu=20 --rctl writebps=1M
//                       --rctl readiops=500
//
// Each --rctl flag becomes one `rctl -a jail:<jid>:<key>:deny=<val>`
// invocation. The pure module owns:
//   - the whitelist of allowed RCTL keys (we don't pass arbitrary
//     keys to rctl(8) — typos would give the user a misleading
//     "rule already exists" instead of a clean "unknown key")
//   - human-friendly value parsing (`10M` → 10485760)
//   - argv builders for `rctl -a` (set) and `rctl -r` (remove)
//

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace RetunePure {

// One key=value pair from the CLI.
struct RctlPair {
  std::string key;       // "pcpu", "writebps", ...
  std::string rawValue;  // operator-supplied text, possibly with K/M/G/T suffix
};

// --- Validators ---

// Whitelist of RCTL resource keys we accept: rctl(8)'s 25 resources.
// 1.1.102: the one list — the spec's `limits` (SpecPure::validate),
// set_rctl / clear_rctl, `crate retune`, the control socket's PATCH and
// crated.conf's rctl_umbrella all check against it (the spec had its
// own list of 25, this one had 15). Returns "" on success.
std::string validateRctlKey(const std::string &key);
// The accepted keys, sorted (for messages and docs).
const std::vector<std::string> &rctlResources();

// Validate the operator-supplied value against the key's expected
// kind (numeric vs. byte rate vs. percentage).
//   - pcpu:   integer, percent of one core (100 per core, 1.1.102:
//             up to kMaxPcpu — 0..100 refused two cores' worth),
//             no suffix
//   - *bps:   integer with optional K/M/G/T suffix (1024-based,
//             matches rctl(8)'s humanize_number convention)
//   - *iops:  integer, no suffix (operations per second)
//   - memoryuse / vmemoryuse: integer with K/M/G/T suffix
//   - maxproc / openfiles / nthr / pseudoterminals / the SysV IPC
//     counts (msgqqueued, nmsgq, nsem, nsemop, nshm): integer, no suffix
//   - cputime / wallclock: seconds, integer, no suffix
//   - swapuse / stacksize / datasize / memorylocked / shmsize /
//     coredumpsize / msgqsize: like memoryuse
// Returns "" on success.
std::string validateRctlValue(const std::string &key,
                              const std::string &rawValue);
constexpr long kMaxPcpu = 100L * 1024;   // 1024 cores

// Walk a list of pairs and return the first failure, or "" if all
// pass.  Errors include the offending pair index for multi-flag
// invocations.
std::string validatePairs(const std::vector<RctlPair> &pairs);

// --- Rules ---

// 1.1.102: the rctl(8) action a limit on `key` takes. Every rule crate
// wrote was `deny`, which FreeBSD refuses ("Operation not supported",
// checked on 14.5) for the I/O rates — they only `throttle` — and for
// cputime / wallclock — signals only. So `limits: {writebps: …}`, the
// `crate retune --rctl writebps=2M` of the usage text and the control
// socket's PATCH readbps / writebps never set a limit. Now:
//   readbps, writebps, readiops, writeiops -> "throttle"
//   cputime, wallclock                     -> "sigkill" (the jail's
//                                             processes are killed)
//   everything else                        -> "deny"
const char *rctlAction(const std::string &key);
// 1.1.160: the amount as rctl(8) takes it. crate takes a fraction
// ("1.5G"), rctl(8) does not ("invalid numeric value"): a limit that
// `crate validate` passed was refused when the container started. An
// amount with a fraction is given in digits (rctlAmount); any other value
// as it is.
std::string rctlValue(const std::string &key, const std::string &rawValue);
// "<subject>:<key>:<action>=<value>", the rule for `rctl -a` (the value
// through rctlValue).
std::string rctlRule(const std::string &subject, const std::string &key,
                     const std::string &value);
// "<subject>:<key>:<action>", the filter for `rctl -r`.
std::string rctlRuleFilter(const std::string &subject, const std::string &key);

// --- Argv builders ---

// `rctl -a jail:<jid>:<key>:<action>=<value>` — the runtime feeds
// the operator-supplied raw value through unchanged (rctl(8)
// itself accepts the K/M/G/T suffixes, so we don't need to
// numericise on this side).
std::vector<std::string> buildSetArgv(int jid, const RctlPair &p);

// `rctl -r jail:<jid>:<key>:<action>` — used by `--clear KEY` to
// drop a rule entirely instead of setting a new value.
std::vector<std::string> buildClearArgv(int jid, const std::string &key);

// `rctl -u jail:<jid>` — used by `crate retune --show <jail>`
// to dump current usage before/after the change so the operator
// sees the effect.
std::vector<std::string> buildShowArgv(int jid);
// 1.1.141: `rctl -u <subject>` (jailSubjectOf's). The jid forms above
// reach a jail only when the kernel named it by its jid.
std::vector<std::string> buildShowArgv(const std::string &subject);

// --- 1.1.139: jails by name, and caps ---

// The kernel keys a jail's rules and its usage on the jail's NAME
// (kern_rctl.c hands the subject id to prison_racct_find, a lookup by
// name), so `jail:<jid>` reaches a jail only when its name is its jid —
// what crate(1)'s own jail_setv leaves it. A jail made through privops
// has a name (<spec>_pid<N>, or a tenant's own), and a rule on
// `jail:<jid>` held none of it. "jail:<name>", or "" for a name no rule
// can carry: empty, longer than the kernel's (MAXHOSTNAMELEN - 1), or
// with a character the rule grammar splits on (':' '/' '=' ',') or a
// space / control character.
std::string jailSubject(const std::string &kernelName);
// 1.1.141: the subject of the running jail `kernelName` with jid `jid`
// for reading its rules and usage: jailSubject's, or `jail:<jid>` when
// its name can carry no rule (or is not known) — that reads the jail
// only if the kernel named it by its jid, and no other jail.
std::string jailSubjectOf(const std::string &kernelName, int jid);

// The argv builders above, for a subject (jailSubject's).
std::vector<std::string> buildSetArgv(const std::string &subject, const RctlPair &p);
std::vector<std::string> buildClearArgv(const std::string &subject, const std::string &key);
// `rctl -n <subject>:<key>:<action>`: the rules on that resource, their
// amounts in digits.
std::vector<std::string> buildListArgv(const std::string &subject, const std::string &key);

// An amount the way rctl(8) reads one, checked for overflow: digits, a
// fraction of up to 9 digits, a K/M/G/T suffix (1024-based). false for
// anything else and for more than the kernel's int64 holds.
bool rctlAmount(const std::string &raw, unsigned long long &out);

// crated.conf rctl_umbrella: since 1.1.139 the cap on each jail of a
// per-user caller (it was a loginclass rule, and no process of a
// tenant's was in that class).
struct Cap {
  std::string key;
  std::string raw;               // as crated.conf has it
  unsigned long long amount = 0; // rctlAmount(raw)
};
// The caps from crated.conf's (key, value) pairs; "" or what is wrong
// with one (a key validateRctlKey refuses, a value validateRctlValue or
// rctlAmount does).
std::string composeCaps(const std::vector<std::pair<std::string, std::string>> &pairs,
                        std::vector<Cap> &out);
const Cap *findCap(const std::vector<Cap> &caps, const std::string &key);
// "" when `rawValue` for `key` is at most the cap on it (or there is
// none), otherwise why not. A value rctlAmount refuses is over it.
std::string capRefusal(const std::vector<Cap> &caps, const std::string &key,
                       const std::string &rawValue);
// The rule of a cap on `subject`, its amount in digits — what the kernel
// prints back for it.
std::string capRule(const std::string &subject, const Cap &c);
// From what `buildListArgv(subject, c.key)` printed: the rules on that
// resource with an amount other than the cap's, each as the filter
// `rctl -r` removes that one rule by. A deny rule replaces one of
// another amount (kern_rctl.c rctl_rule_add), a throttle or sigkill rule
// stands beside it. Rules with a "/<per>" are left (crate sets none).
std::vector<std::string> rulesBesideCap(const std::string &listing,
                                        const std::string &subject, const Cap &c);

} // namespace RetunePure
