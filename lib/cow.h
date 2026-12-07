// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// 1.1.110: the I/O of `cow:` (CowPure has the names and the argv).

#pragma once

#include <functional>
#include <string>
#include <vector>

namespace Cow {

// flock(2) on a lock file (created 0600, never followed through a
// symlink), held for the object's lifetime. `wait`: block until it is
// free; otherwise throw when another process holds it.
class FileLock {
public:
  FileLock(const std::string &path, bool wait);
  ~FileLock();
  FileLock(const FileLock &) = delete;
  FileLock &operator=(const FileLock &) = delete;
  void release();
  // false when !wait and another process holds it (nothing is held then)
  bool held() const { return fd_ >= 0; }
private:
  int fd_ = -1;
};

bool exists(const std::string &datasetOrSnapshot);

// sha256(1) of a file, 64 lower-case hex digits; throws.
std::string sha256File(const std::string &path);

// <pool>/crate (canmount=off) and <pool>/crate/cow (mountpoint=none),
// and <root>/<name>, when missing. An operator's existing <pool>/crate is
// kept as it is (an encrypted one makes the images and states encrypted).
void ensureContainer(const std::string &root, const std::string &name);

// The image snapshot of the archive with this sha256: made when missing
// (and an incomplete image of a killed run replaced), under the per-name
// image lock. `extract(dir)` fills the image, mounted at `scratchMount`
// for it (unmounted again before the snapshot). Older images of the name
// that nothing is cloned from any more are destroyed.
std::string ensureImage(const std::string &root, const std::string &name, const std::string &sha256,
                        const std::string &lockDir, const std::string &scratchMount,
                        const std::vector<std::string> &zfsOptions,
                        const std::function<void(const std::string &)> &extract,
                        const std::function<void(const std::string &)> &log);

// Unmount a cow state dataset at the end of a run (the dying-jail rule of
// WarmRun::destroyClone: forced only when a removed jail that is still
// dying holds it). Never throws; true when it is unmounted.
bool unmountState(const std::string &dataset, const std::string &mountpoint,
                  const std::function<void(const std::string &)> &log);

}
