// Copyright (C) 2019 by Yuri Victorovich <github.com/yurivict>. All rights reserved.
// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "locs.h"
#include "util.h"

#include <string>

namespace Locations {

const char *jailDirectoryPath = "/var/run/crate";
const char *jailSubDirectoryIfaces = "/ifaces";
const char *cacheDirectoryPath = "/var/cache/crate";
const std::string ctxFwUsersFilePath = std::string(jailDirectoryPath) + "/ctx-firewall-users";
const std::string ctxForwardingFilePath = std::string(jailDirectoryPath) + "/ctx-forwarding";   // 1.1.83
const std::string cratedFwLeasesFilePath = "/var/db/crate/fw_leases.tsv";   // 1.1.127
const std::string ctxGuiRegistryFilePath = std::string(jailDirectoryPath) + "/ctx-gui-registry";
const std::string baseArchive = std::string(Locations::cacheDirectoryPath) + "/base.txz";
// 1.1.115: baseArchiveUrl is gone — BaseArchivePure::urls (several URLs,
// the kernel's patch level dropped)

}
