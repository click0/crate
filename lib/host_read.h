// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// What the host has to say of a jail, read by whoever runs crate(1):
// rctl(8)'s rules and usage, the kernel's message buffer (1.1.174: out of
// lib/lifecycle.cpp, for `crate stats` and for crate run's exit reason).

#pragma once

#include <string>

namespace HostRead {

// 1.1.171: what rctl(8) says of the jail — its usage, or (limits) its
// rules. Root asks rctl(8), by the jail's name (the key of its rules and
// usage, 1.1.141); anyone else asks crated, which answers for the caller's
// own jails (query_jail_rctl, as crate top / inspect do): the kernel lets
// only root read them (PRIV_RCTL_GET_RACCT, PRIV_RCTL_GET_RULES).
// 1.1.175: crated is asked for the rules with their amounts in full, as
// root reads them; a crated before 1.1.175 gives them as `rctl -h` prints
// them ("512M", rounded), which the readers take too. False with the
// reason in `why`.
bool rctlTextOf(const std::string &jailName, int jid, bool limits, std::string &out, std::string &why);

// 1.1.174: the kernel's message buffer (sysctl kern.msgbuf, what dmesg(8)
// prints), "" when it cannot be read — security.bsd.unprivileged_read_msgbuf
// 0 and a caller that is not root.
std::string kernelMessages();

} // namespace HostRead
