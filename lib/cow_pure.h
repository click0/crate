// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// 1.1.110: `cow:` and `base_container:` (TODO §7). Both were parsed,
// documented and did nothing: the ZFS clone run.cpp made was never the
// jail's root, `persistent` kept nothing, the unionfs overlay was a
// directory beside the jail that `crate clean` could sweep while it ran.
//
//   cow/backend: zfs   — the .crate is extracted once per archive into an
//     image, <pool>/crate/cow/<name>/img-<sha256:16>, snapshotted @img;
//     an ephemeral run is a clone of it (no extraction), a persistent
//     run uses <pool>/crate/cow/<name>/state, a clone made on its first
//     run and kept: the container's changes survive its runs.
//   cow/backend: unionfs — the extracted tree is the lower layer and a
//     unionfs upper layer takes the writes: a directory of the run
//     (ephemeral) or /var/db/crate/cow/<name> (persistent, kept).
//   base_container — the jail's root is a ZFS clone of a running jail's
//     own dataset; the archive gives the spec only.
//
// Pure: names, argv and decisions; the I/O is in cow.cpp and run.cpp.

#pragma once

#include <string>
#include <vector>

namespace CowPure {

// The pool of a dataset ("zroot/ROOT/default" -> "zroot").
std::string poolOf(const std::string &dataset);

// <pool>/crate/cow — every cow image and state lives under it. Not in
// the boot environment (a new BE would lose the state) and never mounted
// at boot: the images and states are canmount=noauto.
std::string cowRoot(const std::string &pool);
std::string nameDataset(const std::string &root, const std::string &name);
std::string imageDataset(const std::string &root, const std::string &name, const std::string &sha256);
std::string imageSnapshot(const std::string &root, const std::string &name, const std::string &sha256);
std::string stateDataset(const std::string &root, const std::string &name);

// A lower-case 64-digit sha256(1) -q output, trimmed; "" when it is not one.
std::string parseSha256(const std::string &output);

// The <sha256:16> of an image snapshot `origin` of this name's images
// ("<root>/<name>/img-<16 hex>@img"); "" for any other origin.
std::string imageShaOfOrigin(const std::string &origin, const std::string &root, const std::string &name);

// The images of `name` in `listing` (`zfs list -H -o name -d 1
// <root>/<name>`) other than the one of `keepSha256`: pruned when a new
// image is made (one a clone still uses stays — zfs refuses).
std::vector<std::string> staleImages(const std::string &listing, const std::string &root,
                                     const std::string &name, const std::string &keepSha256);

// For `crate clean`: whether `dataset` is the persistent state of a cow
// container ("<pool>/crate/cow/<name>/state") — unmounted, never destroyed.
bool isStateDataset(const std::string &dataset);

// Why this run cannot use cow/backend: zfs or base_container (`what`);
// "" when it can. Root, zfs_enable and a jails directory on ZFS, as for
// the dataset of a plain run (1.1.109); not with --warm-base, which is a
// clone already.
std::string whyNoZfsRootfs(const std::string &what, bool warmBase, bool zfsEnable, bool root,
                           const std::string &jailsDataset);

// zfs(8) argv.
std::vector<std::string> createArgv(const std::string &dataset, const std::vector<std::string> &props);
std::vector<std::string> mountArgv(const std::string &dataset);
std::vector<std::string> unmountArgv(const std::string &dataset, bool force);
std::vector<std::string> setArgv(const std::string &dataset, const std::string &prop);
std::vector<std::string> snapshotArgv(const std::string &snapshot);
std::vector<std::string> cloneArgv(const std::string &snapshot, const std::string &target,
                                   const std::vector<std::string> &props);
std::vector<std::string> existsArgv(const std::string &datasetOrSnapshot);
std::vector<std::string> childrenArgv(const std::string &dataset);
std::vector<std::string> originArgv(const std::string &dataset);

// `tar -xqf <archive> -C <dir> <member>`: one member of the archive, read
// up to it and no further (bsdtar --fast-read; bsdtar reads the xz itself,
// so no pipe whose writer the early exit would kill).
std::vector<std::string> peekArgv(const std::string &archive, const std::string &dir, const std::string &member);

// unionfs upper layers.
std::string unionUpperPersistent(const std::string &name);   // /var/db/crate/cow/<name>
std::string unionUpperEphemeral(const std::string &jailPath);   // <jailPath>.cow

// base_container: the snapshot of the source jail's dataset a run clones.
std::string baseSnapshot(const std::string &sourceDataset, const std::string &hex);

// "" when `name` can name a running jail for base_container: a container
// name, kernel jail name or jid ([A-Za-z0-9._-], 1..128, not "." / "..").
std::string validateBaseContainerName(const std::string &name);

}
