// Copyright (C) 2019 by Yuri Victorovich <github.com/yurivict>. All rights reserved.
// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// Pure (platform-independent) helpers from lib/util.cpp, extracted so
// they can be linked into unit tests on Linux without dragging in
// FreeBSD-specific dependencies (sysctl, sha256, fetch, capsicum, etc.).
//
// The remaining lib/util.cpp keeps everything that needs FreeBSD or
// rang.hpp.

#include "util.h"
#include "err.h"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <limits>
#include <map>
#include <sstream>

#include <fcntl.h>
#include <pwd.h>
#include <sys/stat.h>
#include <unistd.h>

#include <errno.h>
#include <string.h>

namespace Util {

static uid_t pure_myuid = ::getuid();

static const char sepFilePath = '/';
static const char sepFileExt  = '.';

std::string filePathToBareName(const std::string &path) {
  auto i = path.rfind(sepFilePath);
  std::string p = (i != std::string::npos ? path.substr(i + 1) : path);
  i = p.find(sepFileExt);
  return i != std::string::npos ? p.substr(0, i) : p;
}

std::string filePathToFileName(const std::string &path) {
  auto i = path.rfind(sepFilePath);
  return i != std::string::npos ? path.substr(i + 1) : path;
}

std::vector<std::string> splitString(const std::string &str, const std::string &delimiter) {
  std::vector<std::string> res;
  std::string s = str;

  size_t pos = 0;
  while ((pos = s.find(delimiter)) != std::string::npos) {
    if (pos > 0)
      res.push_back(s.substr(0, pos));
    s.erase(0, pos + delimiter.length());
  }
  if (!s.empty())
    res.push_back(s);

  return res;
}

std::string stripTrailingSpace(const std::string &str) {
  unsigned sz = str.size();
  while (sz > 0 && ::isspace(str[sz-1]))
    sz--;
  return str.substr(0, sz);
}

unsigned toUInt(const std::string &str) {
  // Reject leading '-' explicitly: std::stoul will silently wrap it
  // around to ULONG_MAX, which would otherwise pass through as a
  // huge "valid" unsigned. Whitespace is also rejected for
  // consistency with the previous behaviour (stoul skipped it,
  // which made " 80" parse as 80 — surprising for a port-number
  // parser).
  if (!str.empty() && (str.front() == '-' || std::isspace(str.front())))
    ERR2("convert string to unsigned", "invalid numeric string '" << str << "'")
  std::size_t pos = 0;
  unsigned long u = 0;
  try {
    u = std::stoul(str, &pos);
  } catch (const std::invalid_argument &) {
    ERR2("convert string to unsigned", "invalid numeric string '" << str << "'")
  } catch (const std::out_of_range &) {
    ERR2("convert string to unsigned", "number out of range '" << str << "'")
  }
  if (pos != str.size())
    ERR2("convert string to unsigned", "trailing characters in string '" << str << "'")
  // On 64-bit platforms unsigned long is 64-bit; reject values that
  // would silently truncate when cast to unsigned (32-bit).
  if (u > std::numeric_limits<unsigned>::max())
    ERR2("convert string to unsigned", "number out of range '" << str << "'")
  return static_cast<unsigned>(u);
}

std::vector<std::string> reverseVector(const std::vector<std::string> &v) {
  auto vc = v;
  std::reverse(vc.begin(), vc.end());
  return vc;
}

std::string shellQuote(const std::string &arg) {
  std::ostringstream ss;
  ss << '\'';
  for (auto chr : arg)
    if (chr == '\'')
      ss << "'\\''";
    else
      ss << chr;
  ss << '\'';
  return ss.str();
}

std::string safePath(const std::string &path, const std::string &requiredPrefix, const std::string &what) {
  namespace fs = std::filesystem;
  auto canonical = fs::weakly_canonical(path).string();
  // Require both: prefix match AND a path-separator immediately after.
  // Without the separator check, prefix "/foo" would wrongly accept the
  // unrelated path "/foobar/x".
  //
  // 1.1.25: when the prefix ALREADY ends in '/' (the root prefix "/" is
  // the degenerate case), the separator has been consumed by the prefix
  // itself, so canonical[prefix.size()] is the first char of a filename,
  // not a separator. The old unconditional check therefore rejected
  // every real path under "/" except "/" itself — which silently broke
  // socketProxy.share (run_services.cpp calls safePath(sock, "/", …)).
  // Only demand the separator when the prefix doesn't supply it.
  bool prefixEndsWithSep = !requiredPrefix.empty() && requiredPrefix.back() == '/';
  if (canonical.size() < requiredPrefix.size() ||
      canonical.compare(0, requiredPrefix.size(), requiredPrefix) != 0 ||
      (!prefixEndsWithSep &&
       canonical.size() > requiredPrefix.size() &&
       canonical[requiredPrefix.size()] != '/'))
    ERR2("path validation", "'" << what << "' path '" << path << "' resolves to '"
         << canonical << "' which is outside required prefix '" << requiredPrefix << "'")
  return canonical;
}

bool isUrl(const std::string &str) {
  return str.size() > 8 && (str.substr(0, 7) == "http://" || str.substr(0, 8) == "https://");
}

std::string pathSubstituteVarsInPath(const std::string &path) {
  // 1.1.46: "$HOME" alone (size 5) and "$HOME/x" substitute; "$HOMER/x"
  // does not (the next char must end the variable name).
  if (path.size() >= 5 && path.compare(0, 5, "$HOME") == 0 &&
      (path.size() == 5 || path[5] == '/')) {
    auto *pw = ::getpwuid(pure_myuid);
    if (pw == nullptr)
      ERR2("path substitution", "getpwuid failed for uid " << pure_myuid << ": " << strerror(errno))
    return STR(pw->pw_dir << path.substr(5));
  }

  return path;
}

std::string pathSubstituteVarsInString(const std::string &str) {
  auto substOne = [](const std::string &s_in, const std::string &key, const std::string &val) {
    // Walk the string with an explicit cursor so that finding `key`
    // followed by an alphanumeric (e.g. "$HOME" inside "$HOMER")
    // advances past that match instead of looping forever.
    std::string s = s_in;
    size_t pos = 0;
    while (pos < s.size()) {
      auto off = s.find(key, pos);
      if (off == std::string::npos)
        break;
      bool wordBoundary = (off + key.size() == s.size() ||
                           !std::isalnum(s[off + key.size()]));
      if (wordBoundary) {
        s = STR(s.substr(0, off) << val << s.substr(off + key.size()));
        pos = off + val.size();
      } else {
        pos = off + key.size();
      }
    }
    return s;
  };

  auto *uidInfo = ::getpwuid(pure_myuid);
  if (uidInfo == nullptr)
    ERR2("string substitution", "getpwuid failed for uid " << pure_myuid << ": " << strerror(errno))
  std::string s = str;
  for (auto kv : std::map<std::string, std::string>({{"$HOME", uidInfo->pw_dir}, {"$USER", uidInfo->pw_name}}))
    s = substOne(s, kv.first, kv.second);

  return s;
}

std::string ipfwModuleLoadAdvice(const std::string &module, bool ipfwPresent) {
  if (ipfwPresent)
    return "kernel module " + module + " is not loaded; load it on the host as root: kldload " + module;
  // ipfw_nat.ko brings ipfw.ko with it; dummynet.ko does not
  if (module == "ipfw_nat")
    return "kernel module ipfw_nat is not loaded, and neither is ipfw, whose default rule is "
           "deny-all: a bare `kldload ipfw_nat` cuts the host off the network. As root, either "
           "configure ipfw first (rc.conf firewall_enable / firewall_type), or load it accepting "
           "by default: kenv net.inet.ip.fw.default_to_accept=1 && kldload ipfw_nat";
  return "ipfw is not loaded (it is used with " + module + " here), and its default rule is "
         "deny-all: a bare `kldload ipfw` cuts the host off the network. As root, either "
         "configure ipfw first (rc.conf firewall_enable / firewall_type), or load it accepting "
         "by default: kenv net.inet.ip.fw.default_to_accept=1 && kldload ipfw " + module;
}

std::string ipfwNatLoadAdvice(bool ipfwPresent) {
  return ipfwModuleLoadAdvice("ipfw_nat", ipfwPresent);
}

namespace Fs {

char elfLinkage(const std::string &h) {
  if (h.size() < 0x34 || (unsigned char)h[0] != 0x7f || h[1] != 'E' || h[2] != 'L' || h[3] != 'F')
    return '?';
  const int cls = h[4], data = h[5];
  if ((cls != 1 && cls != 2) || (data != 1 && data != 2))
    return '?';
  auto rd = [&h, data](size_t off, size_t n) -> uint64_t {
    uint64_t v = 0;
    for (size_t i = 0; i < n; i++) {
      const uint64_t b = (unsigned char)h[off + (data == 1 ? n - 1 - i : i)];
      v = (v << 8) | b;
    }
    return v;
  };
  uint64_t phoff;
  size_t phentsize, phnum;
  if (cls == 2) {
    if (h.size() < 0x40) return '?';
    phoff = rd(0x20, 8); phentsize = rd(0x36, 2); phnum = rd(0x38, 2);
  } else {
    phoff = rd(0x1C, 4); phentsize = rd(0x2A, 2); phnum = rd(0x2C, 2);
  }
  if (phnum == 0xffff || (phnum > 0 && phentsize < 4))
    return '?';                                   // PN_XNUM or a broken table
  for (size_t i = 0; i < phnum; i++) {
    const uint64_t off = phoff + (uint64_t)i * phentsize;
    if (off + 4 > h.size())
      return '?';                                 // the table is past what was read
    if (rd((size_t)off, 4) == 2)                  // PT_DYNAMIC
      return 'D';
  }
  return 'S';
}

char elfLinkageOfFile(const std::string &path) {
  int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd == -1)
    return '?';
  std::string head(65536, '\0');
  ssize_t got = 0;
  while ((size_t)got < head.size()) {
    auto n = ::read(fd, &head[got], head.size() - got);
    if (n <= 0) break;
    got += n;
  }
  ::close(fd);
  head.resize(got < 0 ? 0 : (size_t)got);
  return elfLinkage(head);
}

std::string linkTargetInTree(const std::string &linkPath, const std::string &target) {
  std::string joined;
  if (!target.empty() && target[0] == '/') {
    joined = target;
  } else {
    auto slash = linkPath.rfind('/');
    joined = (slash == std::string::npos ? std::string() : linkPath.substr(0, slash)) + "/" + target;
  }
  std::vector<std::string> parts;
  size_t i = 0;
  while (i <= joined.size()) {
    auto j = joined.find('/', i);
    if (j == std::string::npos) j = joined.size();
    auto seg = joined.substr(i, j - i);
    if (seg == "..") {
      if (!parts.empty()) parts.pop_back();
    } else if (!seg.empty() && seg != ".") {
      parts.push_back(seg);
    }
    i = j + 1;
  }
  std::string out;
  for (const auto &p : parts) out += "/" + p;
  return out.empty() ? "/" : out;
}

bool hasExtension(const char *file, const char *extension) {
  auto ext = ::strrchr(file, '.');
  return ext != nullptr && ::strcmp(ext, extension) == 0;
}

bool fileExists(const std::string &path) {
  struct stat sb;
  // 1.1.46: S_ISREG, not a bitmask test — a UNIX socket (0140000) has
  // both the S_IFREG and S_IFDIR bits set and passed both checks.
  return ::stat(path.c_str(), &sb) == 0 && S_ISREG(sb.st_mode);
}

bool socketExists(const std::string &path) {
  struct stat sb;
  return ::stat(path.c_str(), &sb) == 0 && S_ISSOCK(sb.st_mode);
}

bool dirExists(const std::string &path) {
  struct stat sb;
  return ::stat(path.c_str(), &sb) == 0 && S_ISDIR(sb.st_mode);
}

std::string getUserHomeDir() {
  struct passwd *pw = ::getpwuid(::getuid());
  if (pw && pw->pw_dir)
    return pw->pw_dir;
  return "";
}

}

}
