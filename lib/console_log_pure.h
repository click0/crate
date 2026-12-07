// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// 1.1.111: console logs (TODO §7). `crate logs` and crated's GET /logs
// looked for /var/log/crate/<name>/console.log, which nothing wrote: a
// detached run (crated, `crate stack`, autostart) sent its command's
// output to /dev/null, and crated's own log was /var/log/crated.log.
// Now `crate run` copies the command's output into
// <logs>/<container>/console.log, crated logs to <logs>/console.log, and
// both writers follow a rotation by newsyslog(8) or logrotate on their
// own: before each write the path is compared with the open file
// (another inode, or none — renamed away) and reopened. Pure: no I/O.

#pragma once

#include <cstdint>
#include <ctime>
#include <string>

namespace ConsoleLogPure {

// "" when `container` can be a directory name under the logs directory:
// the jail-name alphabet ([A-Za-z0-9._-], 1..128), not "." or "..".
std::string validateContainer(const std::string &container);

// <logsDir>/<container>/console.log — root's runs.
std::string containerLogPath(const std::string &logsDir, const std::string &container);
// /var/run/crate/<uid>/logs/<container>/console.log — a rootless run's
// (it cannot write the root-owned logs directory; next to its jails and
// its audit log, in the per-user root crated made for it).
std::string rootlessLogPath(uint32_t uid, const std::string &container);
// crated's default log.file.
constexpr const char *kDaemonLog = "/var/log/crate/console.log";

// The lines `crate run` writes around the command's output.
std::string startMarker(time_t when, const std::string &container, const std::string &source,
                        int jid, long pid);
std::string endMarker(time_t when, const std::string &container, int returnCode,
                      const std::string &reason);

// Whether the open log was rotated away: the path names another file
// (dev/ino differ) or none (statOk false: renamed, removed). A file
// truncated in place (logrotate copytruncate) is the same file: an
// O_APPEND descriptor goes on at its new end.
bool rotated(bool statOk, uint64_t pathDev, uint64_t pathIno, uint64_t fdDev, uint64_t fdIno);

}
