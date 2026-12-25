// Copyright (C) 2019 by Yuri Victorovich <github.com/yurivict>. All rights reserved.
// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#pragma once

class Args;
class Spec;

bool createCrate(const Args &args, const Spec &spec);
namespace Restart { struct Run; }
// 1.1.159: `run` is given by a loop that may start the container again
// (Restart::runWithPolicy); then `crate stop` can tell it not to
bool runCrate(const Args &args, int argc, char** argv, int &outReturnCode, Restart::Run *run = nullptr);
bool validateCrateSpec(const Args &args);
bool snapshotCrate(const Args &args);
bool listCrates(const Args &args);
bool infoCrate(const Args &args);
bool cleanCrates(const Args &args);
bool consoleCrate(const Args &args, int argc, char** argv);
bool exportCrate(const Args &args);
bool importCrate(const Args &args);
bool guiCommand(const Args &args);
bool stackCommand(const Args &args);
bool statsCrate(const Args &args);
bool logsCrate(const Args &args);
bool stopCrate(const Args &args);
bool restartCrate(const Args &args, int &outReturnCode);
bool topCrate(const Args &args);
bool interDnsCommand(const Args &args);
bool vpnCommand(const Args &args);
bool inspectCrate(const Args &args);
bool migrateCommand(const Args &args);
bool backupCrate(const Args &args);
bool restoreCrate(const Args &args);
bool backupPruneCrate(const Args &args);
bool replicateCrate(const Args &args);
bool templateWarmCommand(const Args &args);
bool retuneCommand(const Args &args);
bool throttleCommand(const Args &args);
bool doctorCommand(const Args &args);
bool vmWrapCommand(const Args &args);
bool updateCommand(const Args &args);
bool profileFromTraceCommand(const Args &args, int argc, char** argv);   // 1.1.60: argv = the command after `--`
bool jailAuditCommand(const Args &args);                                 // 1.1.61: `crate audit <target>`
bool wrapCommand(const Args &args);                                      // 1.1.66: `crate wrap install|remove|list`
