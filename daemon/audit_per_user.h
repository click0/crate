// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#pragma once

//
// Per-user audit-log writer (0.9.13, rootless track).
//
// Best-effort append-only writer for /var/run/crate/<uid>/audit.log.
// Used by daemon/privops_handlers.cpp's dispatcher when the
// operator's uid is known (uid > 0) AND the daemon config has
// `rootless_per_user: true`.
//
// "Best-effort" semantics:
//   - The verb call must NOT fail just because we can't open the
//     audit log. The canonical record continues to go through the
//     existing audit subsystem (lib/audit.cpp; cap_syslog dual-
//     write).
//   - mkdir of /var/run/crate/<uid> is attempted lazily on first
//     write; missing parent directory or read-only filesystem
//     turns into a logged-to-stderr warning, not an error.
//   - Concurrent writes are atomic at the line level (POSIX append
//     mode on small writes is atomic up to PIPE_BUF — we stay well
//     under that for one JSON line).
//

#include <cstdint>
#include <string>

namespace Crated {

// 1.1.126 (the privops audit): the per-user root /var/run/crate/<uid> is
// a nosuid mount of its own (nullfs over itself). The operator reaches
// its jail trees from the host, and its jails' root wrote a setuid-root
// binary there that the operator then ran on the host: root. A mount of
// its own also makes a hard link of a host file into the tree EXDEV.
// Mounted if it is not one yet; refused while something is mounted
// under it (jails started by an older crated — their teardown unmounts
// by path, which the new mount would hide). "" or the reason.
std::string ensurePerUserRootNosuid(uint32_t uid);

// 1.1.129 (the privops audit): the root-only view of that root, where the
// user's jails run and their /dev, tmpfs and shares are mounted
// (RuntimePathsPure::perUserView): /var/run/crate/.view (0700, root's)
// and a nosuid nullfs mount of /var/run/crate/<uid> at .view/<uid>.
// Mounted if it is not there yet. "" or the reason.
std::string ensurePerUserView(uint32_t uid);

// Append a per-user audit line for a privops verb invocation.
// Best-effort — never throws, returns true on successful write.
//
// Caller composes the line via AuditPerUserPure::formatLine.
// This function:
//   - mkdir -p /var/run/crate/<uid> (mode 0700)
//   - opens /var/run/crate/<uid>/audit.log with O_WRONLY|O_APPEND|
//     O_CREAT, mode 0600
//   - writes the line + '\n'
//   - closes
//
// On any failure logs a single line to stderr and returns false.
bool appendPerUserAuditLine(uint32_t uid, const std::string &jsonLine);

// 1.1.39: create /var/run/crate/<uid> (mode 0700) if missing and make
// sure it is OWNED by uid (group = the uid's primary group when
// resolvable). Until now the directory was created root:wheel 0700 by
// the audit writer, so the operator it was meant for could not write
// the lease file / spec registry / jail directories the rootless
// paths put there. Idempotent. Returns "" on success, else a reason.
// Called on every privops connection and by the ensure_user_root verb.
std::string ensurePerUserRoot(uint32_t uid);

} // namespace Crated
