// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// mac_portacl rule-list arithmetic (1.1.44) — pure.
//
// security.mac.portacl.rules is ONE host-wide sysctl holding a
// comma-separated list ("uid:0:tcp:80,uid:0:udp:80,..."). crate used
// to overwrite it with the current container's allow-list, clobbering
// every other container's (and the operator's) rules, and never put
// anything back. These helpers merge a container's rules into the
// existing list on start and take exactly those rules out again on
// stop, leaving everything else untouched.

#pragma once

#include <string>
#include <vector>

namespace MacPure {

// "uid:<uid>:<proto>:<port>" — the portacl rule token crate emits.
std::string formatPortaclRule(int uid, const std::string &proto, int port);

// Split a sysctl value into rule tokens: comma-separated, empty tokens
// and surrounding whitespace dropped, order kept, duplicates kept.
std::vector<std::string> splitPortaclRules(const std::string &value);

// `current` with every rule in `ours` appended once (rules already
// present are not duplicated). Returns the new sysctl value.
std::string mergePortaclRules(const std::string &current,
                              const std::vector<std::string> &ours);

// `current` with every occurrence of each rule in `ours` removed.
// Rules that other containers or the operator added stay.
std::string removePortaclRules(const std::string &current,
                               const std::vector<std::string> &ours);

// --- 1.1.176: mac_bsdextended (ugidfw) rules of a spec ---
//
// A rule of security_advanced/mac_bsdextended is the words ugidfw(8)
// takes after `add`: "subject [uid U] [gid G] object ... mode M". crate
// holds it to the container: `jailid <jid>` ends its subject clause, so
// the rule is of that jail's processes and is found again when the jail
// goes. Up to 1.1.175 the rule went to ugidfw(8) as written, before the
// jail existed: it had no jail in it, applied to the whole host and was
// never removed (the removal looked for "jailid <jid>").

// What is wrong with a rule of the spec; "" when crate can hold it to a
// jail. Not ugidfw(8)'s whole grammar: the words that are crate's to
// place. `jailid` is crate's to write, and a leading `not` would negate
// the jail too (write `!` before the condition it is for).
std::string checkUgidfwRule(const std::string &rule);

// The words of `ugidfw add` for the rule held to jail `jid`. The rule is
// one checkUgidfwRule passed.
std::vector<std::string> ugidfwRuleForJail(const std::string &rule, int jid);

// The rules of `ugidfw list` whose subject is jail `jid`: their slots,
// the numbers `ugidfw remove` takes. The list is "N slots, M rules" and
// then "<slot> <rule>" a line; slots have gaps and stay with their rules.
// Up to 1.1.175 the line's place in the output was taken for the slot:
// one off for the first line alone, and further off past every gap —
// `ugidfw remove` then took a rule of somebody else's. The jail is
// matched as a word ("jailid 1" is not of jail 12), and not where the
// rule negates it.
std::vector<int> ugidfwSlotsOfJail(const std::string &listOutput, int jid);

} // namespace MacPure
