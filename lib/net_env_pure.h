// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// 1.1.116: the proxy and TLS variables that `crate create` hands to the
// commands that download — fetch(1) for base.txz and a spec URL, pkg(8)
// for packages. crate(1) rebuilds its environment from a short list at
// startup (cli/main.cpp), so on a host behind a proxy or with a private
// CA those commands could reach nothing that fetch(1) by hand could.
// The variables go to those commands only (execve's envp, not argv,
// where `ps` would show a proxy password), never into a jail.
//
// The list is what fetch(3) reads — pkg(8) downloads through fetch(3)
// too. fetch(3) takes the proxy of an https:// URL from HTTP_PROXY:
// HTTPS_PROXY is read by neither.
// Pure.

#pragma once

#include <string>
#include <utility>
#include <vector>

namespace NetEnvPure {

// How a variable's value is used: as is, or as the path of a file or a
// directory on the host (which a command in a chroot cannot see).
enum class Kind { Value, File, Dir };

// The names, in the order they are passed on.
const std::vector<std::string> &names();

// Kind of a name that names() lists (Value for any other).
Kind kindOf(const std::string &name);

// From `env` ("NAME=value" entries, as environ holds them): the entries
// whose name names() lists, in env's order, the first of a repeated name
// only (getenv(3) returns the first). An empty value is kept:
// SSL_NO_VERIFY_PEER and the like are flags that count when set.
std::vector<std::string> pick(const std::vector<std::string> &env);

// The environment for the same commands run in a chroot. A File or Dir
// value is a host path: it becomes `dirInChroot + "/" + NAME`, and the
// copy to make goes to `copies` (host path, path in the chroot). A
// relative host path is relative to crate's working directory.
struct ChrootPlan {
  std::vector<std::string> env;
  std::vector<std::pair<std::string, std::string>> copies;
};
ChrootPlan forChroot(const std::vector<std::string> &picked, const std::string &dirInChroot);

// The names of `entries` ("NAME=value"), for a log line that must not
// show the values (a proxy URL can carry a password).
std::string namesOf(const std::vector<std::string> &entries);

}
