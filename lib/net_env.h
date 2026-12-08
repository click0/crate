// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// 1.1.116: the proxy and TLS variables of the operator's environment
// (NetEnvPure), kept for the commands that download. cli/main.cpp
// captures them before it rebuilds crate's environment; `crate create`
// passes them to fetch(1) (base.txz, a spec URL) and pkg(8) — and to
// nothing else: a jail never sees them.

#pragma once

#include <string>
#include <vector>

namespace NetEnv {

// From `envp` (environ before cli/main.cpp clears it).
void capture(char **envp);

// The captured "NAME=value" entries, for a command run on the host.
const std::vector<std::string> &forHost();

// For commands run by chroot(8) in a jail tree: the files and
// directories the variables name (a CA bundle, a client certificate) are
// host paths the chroot cannot reach, so they are copied into a private
// directory of the tree's /tmp and the variables point there. remove()
// deletes that directory and throws when it could not — `crate create`
// calls it right after its pkg(8) commands, so the copies (a client key
// among them) never reach the image; the destructor does it on the error
// path. A path that cannot be copied is left out with a warning.
class ChrootCopies {
public:
  explicit ChrootCopies(const std::string &jailPath);
  ~ChrootCopies();
  ChrootCopies(const ChrootCopies &) = delete;
  ChrootCopies &operator=(const ChrootCopies &) = delete;
  const std::vector<std::string> &env() const { return env_; }
  void remove();
private:
  std::string hostDir_;            // the directory on the host's side; "" when none was made
  std::vector<std::string> env_;
};

}
