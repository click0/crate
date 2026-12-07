// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#pragma once

//
// Pure helpers for `crate template warm` — capture the on-disk
// state of a running jail as a ZFS clone the operator can later
// pass to `crate run --warm-base <dataset>` to skip cold-create
// work (pkg install, profile init, asset cache priming).
//
// What this gives us — and what it doesn't:
//
//   YES  — pkg install, /var/db caches, fontconfig, db migrations,
//          npm install output, anything written to disk before the
//          warm point is captured. Subsequent `crate run` clones
//          the dataset (instant, ZFS) and starts in 1-2 sec
//          instead of 30+ sec.
//   NO   — process memory, open file descriptors, unflushed page
//          cache, browser tabs, X11 sessions. That's the
//          Firecracker-style snapshot we documented as
//          out-of-scope for jail-based architectures (no CRIU on
//          FreeBSD; bhyve VMs are a separate product).
//
// The runtime side (lib/warm.cpp) is a thin shell around `zfs
// snapshot` + `zfs clone`. Everything in this module is
// validation + argv building, no I/O.
//

#include <map>
#include <string>
#include <utility>
#include <vector>

namespace WarmPure {

// --- Validators ---

// Validate the destination ZFS dataset for the warm template
// (`tank/templates/firefox-warm`). Same alphabet rules as
// ReplicatePure::validateDestDataset (alnum + `._-/`, no `//`,
// no `.`/`..`, no leading/trailing slash) — a warm template
// lives in the local pool, not on a remote host, but the
// shell-injection surface is identical.
std::string validateTemplateDataset(const std::string &ds);

// Validate the snapshot-suffix component of a warm name. Allowed:
// alnum + `._-:T+` (ISO-8601-friendly). 1..64 chars.
std::string validateSnapshotSuffix(const std::string &suffix);

// --- Naming ---

// Build the snapshot suffix used as the warm-point marker:
//   warm-2026-05-04T12:00:00Z
// Lex-sortable so retention pruning is `ls -1 | sort | head -n -N`,
// the same convention as `crate backup` (0.7.0).
std::string warmSnapshotSuffix(long unixEpoch);

// Build the full snapshot identifier "<dataset>@<suffix>".
std::string fullSnapshotName(const std::string &dataset,
                             const std::string &suffix);

// --- Argv builders ---

// `zfs snapshot <sourceDataset>@<suffix>`
std::vector<std::string> buildSnapshotArgv(const std::string &sourceDataset,
                                           const std::string &suffix);

// `zfs clone <sourceDataset>@<suffix> <templateDataset>`
//
// The clone is a copy-on-write child of the source snapshot. It
// occupies near-zero space until the operator (or `crate run`)
// writes new data into it. This is the property that makes
// "instant warm-up" cheap.
std::vector<std::string> buildCloneArgv(const std::string &sourceDataset,
                                        const std::string &suffix,
                                        const std::string &templateDataset);

// `zfs promote <templateDataset>` — optional follow-up that
// flips the parent/child relationship so the template is no
// longer a clone of a specific snapshot. Operators run this
// when they want to be free to delete old snapshots without
// breaking the template. We expose the helper but don't run it
// by default — promotion changes accounting and some operators
// prefer the clone graph as-is.
std::vector<std::string> buildPromoteArgv(const std::string &templateDataset);

// --- Warm-base consumer side (0.7.9) ---
//
// `crate run --warm-base <dataset> --name <name>` boots a fresh jail
// from a warm template's ZFS clone instead of extracting a .crate
// archive. The runtime side:
//   1. zfs snapshot <warmDataset>@warmrun-<utc>      (fresh marker)
//   2. zfs clone <warmDataset>@warmrun-<utc> <parent>/jail-<name>-<hex>
//   3. ZFS auto-mounts the clone at jailPath via mountpoint inheritance
//   4. RunAtEnd: zfs destroy <clone> + zfs destroy <snap>
//
// This module owns the naming + validators; the snapshot/clone/destroy
// argv builders above (and ZfsOps) handle the actual ZFS calls.

// Validate a jail name supplied via `crate run --name <name>`. Same
// rules as ReplicatePure::validateContainerName / BackupPure::
// validateJailName (alnum + ._- 1..64 chars). Used only with
// --warm-base where there's no .crate file to derive the name from.
std::string validateJailName(const std::string &name);

// Suffix for the run-time snapshot we take of the warm template
// before cloning it. Distinct prefix ("warmrun-") from the warm
// template's own snapshot ("warm-") so `zfs list` operators can
// tell them apart and prune them with different retention rules.
//   warmrun-2026-05-04T12:00:00Z
std::string warmRunSnapshotSuffix(long unixEpoch);

// Build the destination clone's full dataset name. The clone lives
// alongside other jails so its mountpoint inherits to jailPath
// without an explicit `zfs set mountpoint=...`.
//   parent="tank/jails", name="firefox", hex="abcd"
//   -> "tank/jails/jail-firefox-abcd"
//
// `parentDataset` is the ZFS dataset that owns the jail directory
// (e.g. Util::Fs::getZfsDataset(Locations::jailDirectoryPath)).
// `hex` is whatever the runtime feeds in (typically Util::randomHex(4)).
std::string warmRunCloneName(const std::string &parentDataset,
                             const std::string &jailName,
                             const std::string &hex);

// --- 1.1.106: the run clone's teardown ---
//
// The clone used to go with a plain `zfs destroy <clone>`, which ZFS
// refuses while the clone has snapshots — and a `crate backup`,
// `replicate`, `snapshot create` or `template warm` of the running jail
// leaves one. The clone then stayed mounted on the jail directory with
// its @warmrun-* snapshot pinned, and `crate clean` could only report
// the mount point. Now a dataset cloned from one of the clone's
// snapshots (a `template warm` without --promote) is promoted first, so
// it outlives the run, and the clone goes with `zfs destroy -r`.
// 1.1.109: a plain run's own dataset goes the same way (it is no clone:
// there is no @warmrun-* snapshot to drop after it).

// `zfs list -H -o name,clones -t snapshot -s createtxg -d 1 <clone>`
std::vector<std::string> buildRunCloneSnapshotsArgv(const std::string &clone);

// The dataset to promote so that nothing depends on `clone` any more: the
// first clone of the newest snapshot that has one. Promoting it moves that
// snapshot and every older one to it, so the clones of older snapshots
// follow. "" when no snapshot of `clone` has a clone. `listing` is the
// output of buildRunCloneSnapshotsArgv; lines of other datasets and names
// that are not plain dataset names are skipped, and so (1.1.109) are
// clones under `clone` itself, which `zfs destroy -r` takes along.
std::string runCloneHeir(const std::string &listing, const std::string &clone);

// The snapshots of `clone` in `listing` ("<clone>@<name>"), oldest first.
std::vector<std::string> runCloneSnapshots(const std::string &listing, const std::string &clone);

// `zfs destroy -r <clone>` — the clone and the snapshots it still has.
// 1.1.109: with `forceUnmount`, `zfs destroy -r -f` (see
// heldOnlyByDyingJail).
std::vector<std::string> buildDestroyRunCloneArgv(const std::string &clone, bool forceUnmount = false);

// 1.1.109: whether the jail rooted at `mountpoint` is gone but still
// dying — removed, its TCP connections lingering in TIME_WAIT (2*MSL, a
// minute by default) — and no live jail is rooted there. The dying jail
// keeps its root vnode, so the unmount of `zfs destroy` was EBUSY and
// every networked run left its dataset (a --warm-base clone since
// 1.1.73) mounted. Then, and only then, the unmount is forced. `jails`
// is {path, dying} of every jail, dying ones included.
bool heldOnlyByDyingJail(const std::vector<std::pair<std::string, bool>> &jails,
                         const std::string &mountpoint);

// 1.1.109: `zfs list -H -o name,origin,mountpoint -t filesystem -d 1
// <parent>` — the run datasets a jails directory's dataset can hold, for
// `crate clean`; and its parser: name -> {origin ("-" when not a clone),
// mountpoint}, other lines skipped.
struct ChildDataset {
  std::string origin;
  std::string mountpoint;
};
std::vector<std::string> buildChildDatasetsArgv(const std::string &parent);
std::map<std::string, ChildDataset> parseChildDatasets(const std::string &listing);

// For `crate clean`: whether `dataset` is the one a killed `crate run`
// left on the jail directory `dirPath` (named `dirName`): its name is
// "<parent>/<dirName>" with dirName "jail-<name>-<hex>"
// (warmRunCloneName), and its mountpoint is `dirPath` — set by the run
// (`zfs create` of a plain run since 1.1.109, `zfs clone` of a
// --warm-base run since 1.1.73). 1.1.106 asked for a @warmrun-* origin
// instead, which a plain run's dataset does not have.
bool isRunDataset(const std::string &dataset, const std::string &dirName,
                  const std::string &mountpoint, const std::string &dirPath);

// `origin` when it is a --warm-base run's "<template>@warmrun-…" snapshot
// (destroyed with the clone); "" otherwise — a plain run's dataset ("-"),
// or one whose origin a `template warm --promote` moved.
std::string runOriginSnapshot(const std::string &origin);

// --- 1.1.75: the trusted spec of a warm template ---
//
// `crate run --warm-base` read +CRATE.SPEC and +CRATE.THIN from the
// clone — files the source jail's root could rewrite before `template
// warm`, so a template could grant itself shares, scripts, allow.* and
// host-ro mounts. The spec a template runs with now lives outside every
// tree, in a root-only store keyed by the template dataset's ZFS guid
// (a rename keeps it; a destroyed and recreated dataset gets a new one):
// `template warm` fills it from the .crate the source jail was started
// from (the spec registry), from the base template's entry when the
// source was itself a --warm-base run, or from --spec <file.crate>;
// `template trust <dataset> --spec <file.crate>` fills it for a template
// made before 1.1.75. A template with no entry is refused.
std::string trustedStoreDir();                    // /var/db/crate/warm
// "" when `guid` is not a ZFS guid (decimal, 1..20 digits).
std::string trustedSpecPath(const std::string &guid);
std::string trustedThinPath(const std::string &guid);
// `zfs get -H -o value guid <dataset>`
std::vector<std::string> buildGuidArgv(const std::string &dataset);

} // namespace WarmPure
