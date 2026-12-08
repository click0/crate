// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "net_env.h"
#include "net_env_pure.h"
#include "fs_beneath.h"
#include "pathnames.h"
#include "util.h"
#include "err.h"

#include <rang.hpp>

#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>

#include <iostream>
#include <stdexcept>

namespace NetEnv {

namespace {
std::vector<std::string> captured;
}

void capture(char **envp) {
  std::vector<std::string> env;
  for (char **e = envp; e && *e; e++)
    env.emplace_back(*e);
  captured = NetEnvPure::pick(env);
}

const std::vector<std::string> &forHost() {
  return captured;
}

ChrootCopies::ChrootCopies(const std::string &jailPath) {
  if (captured.empty())
    return;
  const std::string name = ".crate-net-" + Util::randomHex(4);
  const std::string dirInChroot = "/tmp/" + name;
  auto plan = NetEnvPure::forChroot(captured, dirInChroot);
  if (!plan.copies.empty()) {
    // the directory: in the tree's /tmp, walked without following a
    // symlink (create:start scripts ran in the tree before), 0700
    int tmp = FsBeneath::openDirectory(jailPath, "/tmp");
    int rc = ::mkdirat(tmp, name.c_str(), 0700);
    int err = errno;
    ::close(tmp);
    if (rc != 0)
      ERR2("network environment", "cannot create " << jailPath << dirInChroot << ": " << strerror(err))
    hostDir_ = jailPath + dirInChroot;
  }
  std::vector<std::string> dropped;
  for (const auto &copy : plan.copies) {
    const std::string &host = copy.first, &inside = copy.second;   // not a structured binding: STR's lambda captures them
    const std::string var = inside.substr(inside.rfind('/') + 1);
    try {
      struct stat st;
      if (::stat(host.c_str(), &st) != 0)
        throw std::runtime_error(STR(host << ": " << strerror(errno)));
      if (S_ISDIR(st.st_mode)) {
        // SSL_CA_CERT_PATH: the hashed links of a certificate directory
        // point anywhere on the host (certctl: /usr/share/certs/...),
        // so the copy follows them
        Util::execCommand({CRATE_PATH_CP, "-RL", host, jailPath + inside},
                          STR("copy " << var << " into the chroot"));
      } else {
        FsBeneath::copyIn(host, jailPath, inside, 0600);
      }
    } catch (const std::exception &e) {
      std::cerr << rang::fg::yellow << "network environment: " << var << " is not passed to pkg(8) in the chroot: "
                << e.what() << rang::style::reset << std::endl;
      dropped.push_back(var);
    }
  }
  for (const auto &e : plan.env) {
    bool drop = false;
    for (const auto &d : dropped)
      if (e.compare(0, d.size() + 1, d + "=") == 0)
        drop = true;
    if (!drop)
      env_.push_back(e);
  }
}

void ChrootCopies::remove() {
  if (hostDir_.empty())
    return;
  Util::Fs::rmdirHier(hostDir_);
  struct stat st;
  if (::lstat(hostDir_.c_str(), &st) == 0)
    ERR2("network environment", "could not remove " << hostDir_ << " (the copies of the TLS files) from the image")
  hostDir_.clear();
}

ChrootCopies::~ChrootCopies() {
  try {
    remove();
  } catch (const std::exception &e) {
    std::cerr << rang::fg::red << e.what() << rang::style::reset << std::endl;
  }
}

}
