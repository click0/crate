// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "restart_pure.h"
#include "run_pure.h"
#include "runtime_paths_pure.h"

namespace RestartPure {

static const std::string kSuffix = ".restart";

bool restarts(const std::string &policy) {
  return policy == "always" || policy == "unless-stopped" || policy == "on-failure";
}

Next next(const std::string &policy, unsigned maxRetries, unsigned attempt, const Ended &ended) {
  if (!restarts(policy)) return Next::Done;
  if (ended.signalled || ended.stopped) return Next::Stopped;
  if (policy == "on-failure" && ended.code == 0) return Next::Done;
  return attempt > maxRetries ? Next::GiveUp : Next::Again;
}

std::string markPath(const std::string &jailPath) {
  const auto tree = RuntimePathsPure::treePathOf(jailPath);
  return RuntimePathsPure::isCrateJailPath(tree) ? tree + kSuffix : "";
}

std::string containerOfMark(const std::string &fileName) {
  if (fileName.size() <= kSuffix.size()
      || fileName.compare(fileName.size() - kSuffix.size(), kSuffix.size(), kSuffix) != 0
      || fileName.find('/') != std::string::npos)
    return "";
  return RunPure::containerNameOfJail(
    "", RuntimePathsPure::rootJailsRoot() + "/" + fileName.substr(0, fileName.size() - kSuffix.size()));
}

} // namespace RestartPure
