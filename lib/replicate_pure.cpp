// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "replicate_pure.h"
#include "netaddr_pure.h"
#include "backup_pure.h"
#include "zfs_dataset_pure.h"   // 1.1.157: the remote's listing

#include <sstream>

namespace ReplicatePure {

namespace {

// 1.1.30: shared, verified-identical predicates (lib/netaddr_pure.h).
using NetAddrPure::isV4;
using NetAddrPure::isHostname;
using NetAddrPure::looksLikeV4Shape;

bool isAlnum(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
      || (c >= '0' && c <= '9');
}

bool isValidUser(const std::string &u) {
  if (u.empty() || u.size() > 32) return false;
  for (char c : u)
    if (!isAlnum(c) && c != '.' && c != '_' && c != '-')
      return false;
  return true;
}

bool hasShellMetachar(const std::string &s) {
  for (char c : s) {
    if (c == '\'' || c == '"' || c == ';' || c == '`' || c == '$'
        || c == '|' || c == '&' || c == '<' || c == '>' || c == '\\'
        || c == '\n' || c == '\r' || c == '\t')
      return true;
  }
  return false;
}

bool hasDotDotSegment(const std::string &p) {
  size_t i = 0;
  while (i < p.size()) {
    auto slash = p.find('/', i);
    auto end = (slash == std::string::npos) ? p.size() : slash;
    if (p.substr(i, end - i) == "..") return true;
    if (slash == std::string::npos) break;
    i = slash + 1;
  }
  return false;
}

} // anon

std::string parseSshRemote(const std::string &remote, SshSpec &out) {
  if (remote.empty()) return "ssh remote is empty";
  if (remote.size() > 256) return "ssh remote longer than 256 chars";
  if (hasShellMetachar(remote))
    return "ssh remote contains shell metacharacters";

  auto at = remote.find('@');
  std::string host;
  if (at != std::string::npos) {
    out.user = remote.substr(0, at);
    host = remote.substr(at + 1);
    if (!isValidUser(out.user))
      return "ssh remote user contains invalid characters";
  } else {
    out.user.clear();
    host = remote;
  }
  if (host.empty()) return "ssh remote host is empty";
  // Dotted-numeric must validate as IPv4 (not silently fall through
  // to hostname check) — same fix as in MigratePure.
  if (looksLikeV4Shape(host)) {
    if (!isV4(host))
      return "ssh remote host looks like IPv4 but has invalid octets";
  } else if (!isHostname(host)) {
    return "ssh remote host is neither IPv4 nor a valid hostname";
  }
  out.host = host;
  return "";
}

std::string validateSshRemote(const std::string &remote) {
  SshSpec tmp;
  return parseSshRemote(remote, tmp);
}

std::string validateSshOpt(const std::string &kv) {
  if (kv.empty()) return "ssh-opt is empty";
  if (kv.size() > 256) return "ssh-opt longer than 256 chars";
  auto eq = kv.find('=');
  if (eq == std::string::npos)
    return "ssh-opt must be KEY=VALUE";
  if (eq == 0)
    return "ssh-opt KEY is empty";
  auto key = kv.substr(0, eq);
  auto val = kv.substr(eq + 1);
  if (key.size() > 64) return "ssh-opt KEY longer than 64 chars";
  for (char c : key)
    if (!isAlnum(c))
      return "ssh-opt KEY must be alphanumeric";
  // Disallow control / whitespace / shell metas in VALUE; ssh -o
  // values are passed unquoted on the local side and remote, so
  // any of these would be a footgun.
  for (char c : val) {
    if (c < 0x20 || c == 0x7f)
      return "ssh-opt VALUE contains a control character";
    if (c == ' ' || c == '\t')
      return "ssh-opt VALUE contains whitespace";
  }
  if (hasShellMetachar(val))
    return "ssh-opt VALUE contains shell metacharacters";
  return "";
}

std::string validateSshKey(const std::string &path) {
  if (path.empty()) return "ssh-key path is empty";
  if (path.size() > 1024) return "ssh-key path longer than 1024 chars";
  if (path.front() != '/') return "ssh-key path must be absolute";
  if (hasDotDotSegment(path))
    return "ssh-key path must not contain '..' segments";
  if (hasShellMetachar(path))
    return "ssh-key path contains shell metacharacters";
  return "";
}

std::string validateDestDataset(const std::string &ds) {
  if (ds.empty()) return "destination dataset is empty";
  if (ds.size() > 256) return "destination dataset longer than 256 chars";
  if (ds.front() == '/' || ds.back() == '/')
    return "destination dataset must not start or end with '/'";
  if (ds.find("//") != std::string::npos)
    return "destination dataset must not contain empty path segments";
  for (char c : ds) {
    bool ok = isAlnum(c) || c == '.' || c == '_' || c == '-' || c == '/';
    if (!ok) {
      std::ostringstream os;
      os << "invalid character '" << c << "' in destination dataset";
      return os.str();
    }
  }
  // Reject any segment that's `.` or `..`
  size_t i = 0;
  while (i < ds.size()) {
    auto slash = ds.find('/', i);
    auto end = (slash == std::string::npos) ? ds.size() : slash;
    auto seg = ds.substr(i, end - i);
    if (seg == "." || seg == "..")
      return "destination dataset must not contain '.' or '..' segments";
    if (slash == std::string::npos) break;
    i = slash + 1;
  }
  return "";
}

std::vector<std::string> buildSshArgv(const SshSpec &ssh,
                                      const std::string &remoteCommand) {
  std::vector<std::string> a = {"/usr/bin/ssh"};
  // Sensible defaults: BatchMode prevents password prompts in
  // automated runs; ServerAliveInterval keeps the long send
  // pipeline alive across firewalls. Operators can override
  // either via --ssh-opt.
  a.push_back("-o"); a.push_back("BatchMode=yes");
  a.push_back("-o"); a.push_back("ServerAliveInterval=30");
  if (ssh.port != 0) {
    a.push_back("-p"); a.push_back(std::to_string(ssh.port));
  }
  if (!ssh.identityFile.empty()) {
    a.push_back("-i"); a.push_back(ssh.identityFile);
  }
  if (!ssh.configFile.empty()) {
    a.push_back("-F"); a.push_back(ssh.configFile);
  }
  for (auto &o : ssh.extraOpts) {
    a.push_back("-o"); a.push_back(o);
  }
  // user@host or host
  if (!ssh.user.empty())
    a.push_back(ssh.user + "@" + ssh.host);
  else
    a.push_back(ssh.host);
  a.push_back(remoteCommand);
  return a;
}

std::string buildRemoteRecvCommand(const std::string &destDataset) {
  // Plain command; validateDestDataset has already locked the
  // alphabet down so no quoting is needed.
  return std::string("zfs recv ") + destDataset;
}

std::string buildRemoteListSnapshotsCommand(const std::string &destDataset) {
  return std::string("zfs list -H -t snapshot -o name -d 1 ") + destDataset;
}

Remote classifyListing(int status, const std::string &err) {
  if (status == 0) return Remote::Listed;
  if (status == 255) return Remote::Unreachable;
  if (err.find("dataset does not exist") != std::string::npos) return Remote::NoDataset;
  return Remote::Unknown;
}

bool holdsSnapshot(const std::string &listing, const std::string &dest, const std::string &suffix) {
  if (suffix.empty()) return false;
  for (const auto &s : ZfsDatasetPure::snapshotSuffixes(listing, dest, ""))
    if (s == suffix) return true;
  return false;
}

std::string refusedByRemote(Remote state, const std::string &listing, const std::string &dest,
                            const std::string &base, bool autoIncremental) {
  if (state != Remote::Listed) return "";
  if (base.empty()) {
    if (autoIncremental)
      return "the remote has " + dest + ", but no repl-* or backup-* snapshot that is here too, and a full "
             "stream needs a dataset that does not exist there: destroy or rename it there, use another "
             "--dest-dataset, or name a common snapshot with --since";
    return "the remote has " + dest + " already, and a full stream needs a dataset that does not exist "
           "there: use --auto-incremental, or another --dest-dataset";
  }
  // the text after the prefix is the UTC time, for both families
  auto timeOf = [](const std::string &s) -> std::string {
    for (const char *prefix : {BackupPure::kReplPrefix, BackupPure::kBackupPrefix}) {
      const std::string p(prefix);
      if (s.compare(0, p.size(), p) == 0) return s.substr(p.size());
    }
    return "";
  };
  const std::string baseTime = timeOf(base);
  if (baseTime.empty()) return "";   // --since with a name of its own: no time to compare
  std::string newest, newestTime = baseTime;
  for (const char *prefix : {BackupPure::kReplPrefix, BackupPure::kBackupPrefix})
    for (const auto &s : ZfsDatasetPure::snapshotSuffixes(listing, dest, prefix))
      if (timeOf(s) > newestTime) { newest = s; newestTime = timeOf(s); }
  if (newest.empty()) return "";
  return "the remote has " + dest + "@" + newest + ", newer than the base of this stream (@" + base +
         "), and refuses an increment from an older one. To drop what is newer there, run on the remote: "
         "zfs rollback -r " + dest + "@" + base;
}

AfterFailure afterFailure(int sshStatus, Remote state, bool remoteHolds) {
  if (state == Remote::Listed && remoteHolds) return AfterFailure::Arrived;
  if (sshStatus == 255) return AfterFailure::Keep;
  if (state == Remote::Listed || state == Remote::NoDataset) return AfterFailure::Drop;
  return AfterFailure::Keep;
}

std::vector<std::vector<std::string>>
buildReplicationPipeline(const ReplicateRequest &r) {
  std::vector<std::vector<std::string>> stages;
  stages.push_back(BackupPure::buildSendArgv(
    r.sourceDataset, r.currSnapshotSuffix, r.prevSnapshotSuffix));
  stages.push_back(buildSshArgv(r.ssh, buildRemoteRecvCommand(r.destDataset)));
  return stages;
}

} // namespace ReplicatePure
