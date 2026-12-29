// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "host_read.h"
#include "pathnames.h"
#include "privops_client.h"
#include "privops_wire_pure.h"   // query_jail_rctl's output
#include "retune_pure.h"         // jailSubjectOf
#include "util.h"

#include <sys/types.h>
#ifdef __FreeBSD__
#include <sys/sysctl.h>
#endif
#include <unistd.h>

#include <exception>
#include <string>

namespace HostRead {

bool rctlTextOf(const std::string &jailName, int jid, bool limits, std::string &out, std::string &why) {
  const bool root = ::geteuid() == 0;
  const std::string sock = root ? std::string() : PrivOpsClient::detectSocketPath();
  try {
    if (!sock.empty()) {
      auto resp = PrivOpsClient::sendRequest(sock,
          PrivOpsClient::buildQueryJailRctl((unsigned)jid, limits, /*exact=*/limits));   // 1.1.175
      if (!resp.transportError.empty()) {
        why = "crated: " + resp.transportError;
        return false;
      }
      if (resp.status >= 400) {
        why = "crated refused (status " + std::to_string(resp.status) + "): " + resp.body;
        return false;
      }
      if (PrivOpsWirePure::extractStringField(resp.body, "output", out) != PrivOpsWirePure::kPresent)
        out.clear();
      return true;
    }
    const std::string subject = RetunePure::jailSubjectOf(jailName, jid);
    out = limits
      ? Util::execCommandGetOutput({CRATE_PATH_RCTL, /* 1.1.102: no -l (process subjects only) */ subject},
                                   "query RCTL limits")
      : Util::execCommandGetOutput({CRATE_PATH_RCTL, "-u", subject}, "query RCTL usage");
    return true;
  } catch (const std::exception &) {
    why = root ? "rctl(8) failed (kern.racct.enable=1?)"
               : "only root reads a jail's rctl usage, and crated's privops socket is not there";
    return false;
  }
}

std::string kernelMessages() {
#ifdef __FreeBSD__
  // the buffer is of a fixed size (kern.msgbufsize): what is asked for
  // first is room enough for it
  size_t len = 0;
  if (::sysctlbyname("kern.msgbuf", nullptr, &len, nullptr, 0) != 0 || len == 0) return "";
  std::string buf(len + 4096, '\0');
  len = buf.size();
  if (::sysctlbyname("kern.msgbuf", &buf[0], &len, nullptr, 0) != 0) return "";
  buf.resize(len);
  while (!buf.empty() && buf.back() == '\0') buf.pop_back();
  return buf;
#else
  return "";
#endif
}

} // namespace HostRead
