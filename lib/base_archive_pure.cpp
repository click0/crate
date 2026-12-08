// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "base_archive_pure.h"

namespace BaseArchivePure {

namespace {

bool allDigits(const std::string &s, size_t from) {
  if (from >= s.size())
    return false;
  for (size_t i = from; i < s.size(); i++)
    if (s[i] < '0' || s[i] > '9')
      return false;
  return true;
}

// "RC", "RC2", "BETA3": the word, then digits or nothing
bool tagIs(const std::string &tag, const std::string &word) {
  return tag.compare(0, word.size(), word) == 0
    && (tag.size() == word.size() || allDigits(tag, word.size()));
}

}

std::string releaseOf(const std::string &osrelease) {
  auto dash = osrelease.rfind('-');
  if (dash != std::string::npos && dash + 1 < osrelease.size() && osrelease[dash + 1] == 'p'
      && allDigits(osrelease, dash + 2))
    return osrelease.substr(0, dash);
  return osrelease;
}

bool isReleaseBuild(const std::string &release) {
  auto dash = release.rfind('-');
  if (dash == std::string::npos)
    return false;
  const auto tag = release.substr(dash + 1);
  return tag == "RELEASE" || tagIs(tag, "RC") || tagIs(tag, "BETA");
}

std::vector<std::string> urls(const std::string &osrelease, const std::string &machine) {
  const auto rel = releaseOf(osrelease);
  const auto tail = "/" + machine + "/" + rel + "/base.txz";
  if (!isReleaseBuild(rel))
    return {"https://download.freebsd.org/snapshots" + tail};
  return {"https://download.freebsd.org/releases" + tail,
          "https://archive.freebsd.org/old-releases" + tail};
}

}
