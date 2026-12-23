// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "args.h"
#include "gui_registry.h"
#include "json_pure.h"
#include "pathnames.h"
#include "run_pure.h"   // 1.1.107: containerNameOfJail
#include "run_gui_pure.h"   // 1.1.107: xephyrWindowNamePattern
#include "util.h"
#include "x11_ops.h"
#include "err.h"

#include <rang.hpp>

#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#define ERR(msg...) \
  ERR2("gui", msg)

// --- 1.1.107: the session a target names ---

// One lookup for every subcommand (RunGuiPure::findGuiTarget): the jail
// name, the container name, a jid, ":N" for a display, a display number,
// the owning `crate run`'s pid. A container name two sessions share is
// refused with both, instead of the first one the registry held.
static Ctx::GuiEntry findSession(const std::string &target) {
  auto reg = Ctx::GuiRegistry::lock();
  auto entries = reg->getEntries();   // (drops the sessions of exited runs)
  unsigned matches = 0;
  auto *entry = reg->findByTarget(target, &matches);
  if (!entry) {
    reg->unlock();
    if (matches > 1) {
      std::string names;
      for (const auto &x : entries)
        if (RunPure::containerNameOfJail(x.jailName, x.jailPath) == target)
          names += (names.empty() ? "" : ", ") + x.jailName;
      ERR("'" << target << "' names " << matches << " GUI sessions (" << names
          << "); give the jail's name or its jid")
    }
    ERR("GUI session not found for target '" << target << "' (`crate gui list` shows them)")
  }
  auto e = *entry;   // copy before unlock
  reg->unlock();
  return e;
}

// --- gui list ---

// Escape a string for JSON output. 1.1.29: delegates to the shared
// escaper (the private copy lacked the \b / \f short forms).
static std::string jsonEscape(const std::string &s) { return JsonPure::escape(s); }

static void guiListJson(const std::vector<Ctx::GuiEntry> &entries) {
  std::cout << "[" << std::endl;
  for (size_t i = 0; i < entries.size(); i++) {
    auto &e = entries[i];
    std::cout << "  {";
    std::cout << "\"display\":" << e.displayNum;
    std::cout << ",\"pid\":" << e.ownerPid;
    std::cout << ",\"xpid\":" << e.xServerPid;
    std::cout << ",\"vnc_port\":" << e.vncPort;
    std::cout << ",\"ws_port\":" << e.wsPort;
    std::cout << ",\"mode\":\"" << jsonEscape(e.mode) << "\"";
    std::cout << ",\"jail\":\"" << jsonEscape(e.jailName) << "\"";
    std::cout << "}";
    if (i + 1 < entries.size()) std::cout << ",";
    std::cout << std::endl;
  }
  std::cout << "]" << std::endl;
}

static void guiListTable(const std::vector<Ctx::GuiEntry> &entries) {
  if (entries.empty()) {
    std::cout << "No active GUI sessions." << std::endl;
    return;
  }

  // Calculate column widths
  size_t wDisp = 7, wPid = 3, wXpid = 4, wVnc = 3, wMode = 4, wJail = 4;
  for (auto &e : entries) {
    wDisp = std::max(wDisp, STR(":" << e.displayNum).size());
    wPid  = std::max(wPid, std::to_string(e.ownerPid).size());
    wXpid = std::max(wXpid, std::to_string(e.xServerPid).size());
    wVnc  = std::max(wVnc, (e.vncPort ? std::to_string(e.vncPort) : std::string("-")).size());
    wMode = std::max(wMode, e.mode.size());
    wJail = std::max(wJail, e.jailName.size());
  }

  // Header
  std::cout << rang::style::bold << std::left
            << std::setw(wDisp + 2) << "Display"
            << std::setw(wPid + 2) << "PID"
            << std::setw(wXpid + 2) << "Xpid"
            << std::setw(wVnc + 2) << "VNC"
            << std::setw(wMode + 2) << "Mode"
            << "Jail"
            << rang::style::reset << std::endl;

  // Rows
  for (auto &e : entries) {
    std::cout << std::left
              << std::setw(wDisp + 2) << STR(":" << e.displayNum)
              << std::setw(wPid + 2) << e.ownerPid
              << std::setw(wXpid + 2) << e.xServerPid
              << std::setw(wVnc + 2) << (e.vncPort ? std::to_string(e.vncPort) : std::string("-"))
              << std::setw(wMode + 2) << e.mode
              << e.jailName
              << std::endl;
  }

  std::cout << std::endl
            << entries.size() << " GUI session" << (entries.size() != 1 ? "s" : "")
            << "." << std::endl;
}

static bool guiList(const Args &args) {
  auto reg = Ctx::GuiRegistry::lock();
  auto entries = reg->getEntries();
  reg->unlock();

  if (args.guiJson)
    guiListJson(entries);
  else
    guiListTable(entries);
  return true;
}

// --- gui focus ---

// 1.1.107: the window of a nested session's Xephyr on the host display.
// Xephyr sets no _NET_WM_PID, so `xdotool search --pid` never found it and
// `gui focus`, `tile` and `resize` failed on every nested session; the
// window is found by its name, "Xephyr on :<display>.0 …"
// (RunGuiPure::xephyrWindowNamePattern), when the pid finds nothing.
// "" when neither does.
static std::string xephyrWindow(const Ctx::GuiEntry &e) {
  auto firstWindow = [](const std::vector<std::string> &argv) -> std::string {
    try {
      std::istringstream is(Util::execCommandGetOutput(argv, "find the Xephyr window"));
      std::string wid;
      std::getline(is, wid);
      return Util::stripTrailingSpace(wid);
    } catch (const std::exception &) {
      return "";   // xdotool search exits 1 when nothing matches
    }
  };
  auto wid = firstWindow({CRATE_PATH_XDOTOOL, "search", "--pid", std::to_string(e.xServerPid)});
  if (wid.empty())
    wid = firstWindow({CRATE_PATH_XDOTOOL, "search", "--name", RunGuiPure::xephyrWindowNamePattern(e.displayNum)});
  return wid;
}

static bool guiFocus(const Args &args) {
  const auto e = findSession(args.guiTarget);   // 1.1.107

  if (e.mode != "nested") {
    ERR("'gui focus' is only supported for nested (Xephyr) sessions, but '" << e.jailName << "' uses mode '" << e.mode << "'")
  }

  const auto wid = xephyrWindow(e);   // 1.1.107
  if (wid.empty())
    ERR("could not find the window of Xephyr :" << e.displayNum << " (pid " << e.xServerPid << ") on DISPLAY="
        << (::getenv("DISPLAY") ? ::getenv("DISPLAY") : "(unset)"))
  // 1.1.107: windowactivate needs a window manager with _NET_ACTIVE_WINDOW;
  // without one, raise the window and give it the input focus
  try {
    Util::execCommand({CRATE_PATH_XDOTOOL, "windowactivate", "--sync", wid}, "activate window");
  } catch (const std::exception &) {
    try {
      Util::execCommand({CRATE_PATH_XDOTOOL, "windowraise", wid}, "raise window");
      Util::execCommand({CRATE_PATH_XDOTOOL, "windowfocus", "--sync", wid}, "focus window");
    } catch (const std::exception &ex) {
      ERR("failed to focus window " << wid << ": " << ex.what())
    }
  }
  std::cout << "Focused: " << e.jailName << " (display :" << e.displayNum << ")" << std::endl;

  return true;
}

// --- gui attach ---

static bool guiAttach(const Args &args) {
  const auto e = findSession(args.guiTarget);   // 1.1.107

  if (e.vncPort == 0) {
    ERR("no VNC server running for '" << e.jailName << "' (mode=" << e.mode << ")")
  }

  std::cout << "Connecting VNC viewer to :" << e.displayNum
            << " (port " << e.vncPort << ")..." << std::endl;

  // Try known absolute paths for VNC viewers (CWE-426: no PATH search).
  // 1.1.53: the rule predates the 1.0.0 setuid removal (it ran with root's
  // EUID then); it is kept because the viewer still gets a VNC password
  // from the registry and must not be whatever `vncviewer` is on PATH.
  auto host = STR("localhost:" << e.vncPort);
  struct stat st;
  const char *viewers[] = {
    "/usr/local/bin/vncviewer",    // tigervnc-viewer or tightvnc
    "/usr/local/bin/xvncviewer",   // xvncviewer
    nullptr
  };
  for (auto *v = viewers; *v; v++) {
    if (::stat(*v, &st) == 0) {
      ::execl(*v, *v, host.c_str(), nullptr);
      // execl only returns on error
    }
  }
  ERR("no VNC viewer found (install: pkg install tigervnc-viewer)")
  return false;
}

// --- gui url ---

static bool guiUrl(const Args &args) {
  const auto e = findSession(args.guiTarget);   // 1.1.107

  if (e.vncPort == 0)
    ERR("no VNC server running for '" << e.jailName << "'")

  std::cout << "VNC:   vnc://localhost:" << e.vncPort << std::endl;
  if (e.wsPort != 0)
    std::cout << "noVNC: http://localhost:" << e.wsPort << "/vnc.html?autoconnect=true&port=" << e.wsPort << std::endl;
  else
    std::cout << "noVNC: not running (enable with gui/novnc: true)" << std::endl;

  return true;
}

// --- gui tile ---

static bool guiTile(const Args &) {
  auto reg = Ctx::GuiRegistry::lock();
  auto entries = reg->getEntries();
  reg->unlock();

  // Filter only nested (Xephyr) sessions
  std::vector<Ctx::GuiEntry> nested;
  for (auto &e : entries)
    if (e.mode == "nested")
      nested.push_back(e);

  if (nested.empty()) {
    std::cout << "No nested (Xephyr) GUI sessions to tile." << std::endl;
    return true;
  }

  // Get screen dimensions
  std::string screenGeom;
  try {
    screenGeom = Util::execCommandGetOutput(
      {CRATE_PATH_XDOTOOL, "getdisplaygeometry"},
      "get display geometry");
  } catch (...) {
    ERR("failed to get display geometry via xdotool")
  }

  unsigned screenW = 1920, screenH = 1080;
  std::istringstream gs(screenGeom);
  gs >> screenW >> screenH;

  // Calculate grid layout
  unsigned n = nested.size();
  unsigned cols = 1;
  while (cols * cols < n)
    cols++;
  unsigned rows = (n + cols - 1) / cols;
  unsigned tileW = screenW / cols;
  unsigned tileH = screenH / rows;

  unsigned idx = 0;
  for (auto &e : nested) {
    unsigned col = idx % cols;
    unsigned row = idx / cols;
    unsigned x = col * tileW;
    unsigned y = row * tileH;

    try {
      const auto wid = xephyrWindow(e);   // 1.1.107
      if (!wid.empty()) {
        Util::execCommand(
          {CRATE_PATH_XDOTOOL, "windowsize", wid,
           std::to_string(tileW), std::to_string(tileH)},
          "resize window");
        Util::execCommand(
          {CRATE_PATH_XDOTOOL, "windowmove", wid,
           std::to_string(x), std::to_string(y)},
          "move window");
      }
    } catch (...) {
      WARN("failed to tile window for " << e.jailName)
    }
    idx++;
  }

  std::cout << "Tiled " << nested.size() << " window"
            << (nested.size() != 1 ? "s" : "")
            << " in " << cols << "x" << rows << " grid." << std::endl;

  return true;
}

// --- gui screenshot ---

static bool guiScreenshot(const Args &args) {
  const auto e = findSession(args.guiTarget);   // 1.1.107

  auto dispStr = STR(":" << e.displayNum);
  // 1.1.78: the X servers crate starts want their cookie; this process
  // talks to no other display, so the environment is the simple way
  // (it also reaches the xwd fallback below).
  if (!e.xauthFile.empty())
    ::setenv("XAUTHORITY", e.xauthFile.c_str(), 1);
  auto outFile = args.guiOutput.empty()
    ? STR(e.jailName << "-screenshot.png")
    : args.guiOutput;

  // 0.8.36: prefer the in-process X11Ops::screenshot path when
  // libX11 is linked. Drops xwd + xwdtopnm fork+exec; X11Ops
  // writes PPM (P6) directly via XGetImage. We still need
  // pnmtopng for the .png case (or skip it for .ppm/.pnm output).
  // Falls back to the xwd pipeline when WITH_X11 wasn't built in.
  bool isPnmOutput = false;
  {
    auto lower = outFile;
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c){ return std::tolower(c); });
    if (lower.size() >= 4 &&
        (lower.substr(lower.size() - 4) == ".ppm"
         || lower.substr(lower.size() - 4) == ".pnm"))
      isPnmOutput = true;
  }

  // 1.1.25: scratch files go into a private mkdtemp(3) directory — mode
  // 0700, random name — instead of the old predictable
  // /tmp/crate-screenshot-<displayNum>.{ppm,xwd}. displayNum is small
  // and guessable (allocation starts at 10); before the 1.0.0 setuid
  // removal this ran with root's EUID, so a local user could pre-plant a
  // symlink at that name and have root truncate/overwrite an arbitrary
  // file via fopen/`xwd -out` (CWE-59). Still worth it as the operator:
  // the symlink would now clobber the operator's own files. Nobody else can write
  // into our 0700 dir, so no link can be planted inside it. The dir and
  // whatever is left in it are removed on every exit path.
  char tmpDirTemplate[] = "/tmp/crate-screenshot-XXXXXX";
  if (::mkdtemp(tmpDirTemplate) == nullptr)
    ERR("screenshot: cannot create scratch directory: " << std::strerror(errno))
  const std::string tmpDir = tmpDirTemplate;
  RunAtEnd removeTmpDir([tmpDir]() {
    std::error_code ec;
    std::filesystem::remove_all(tmpDir, ec);
  });

  if (X11Ops::available()) {
    auto pnmTmp = isPnmOutput ? outFile : (tmpDir + "/screenshot.ppm");
    if (!X11Ops::screenshot(dispStr, pnmTmp)) {
      // Fall through to the xwd pipeline below; libX11 is linked
      // but the display may not be reachable from this process
      // (XAuth, perms, etc.). Operator sees a one-line warning.
      std::cerr << rang::fg::yellow
                << "screenshot: X11Ops::screenshot failed for " << dispStr
                << " — falling back to xwd pipeline"
                << rang::style::reset << std::endl;
    } else {
      if (isPnmOutput) {
        std::cout << "Screenshot saved (native libX11, PPM): " << outFile << std::endl;
        return true;
      }
      // Convert PPM -> PNG via pnmtopng (one fork+exec instead of three).
      try {
        Util::execPipeline({{CRATE_PATH_PNMTOPNG, pnmTmp}},
                           "convert screenshot PPM -> PNG", "", outFile);
        Util::Fs::unlink(pnmTmp);
      } catch (const Exception &ex) {
        if (Util::Fs::fileExists(pnmTmp))
          Util::Fs::unlink(pnmTmp);
        ERR("screenshot conversion failed: " << ex.what())
      }
      std::cout << "Screenshot saved (native libX11): " << outFile << std::endl;
      return true;
    }
  }

  // Fallback: xwd + xwdtopnm + pnmtopng pipeline (pre-0.8.36 path).
  auto xwdFile = tmpDir + "/screenshot.xwd";
  try {
    Util::execCommand(
      {CRATE_PATH_XWD, "-root", "-display", dispStr, "-out", xwdFile},
      "capture screenshot");
    if (isPnmOutput) {
      Util::execPipeline(
        {{CRATE_PATH_XWDTOPNM, xwdFile}},
        "convert screenshot xwd -> PNM", "", outFile);
    } else {
      Util::execPipeline(
        {{CRATE_PATH_XWDTOPNM, xwdFile}, {CRATE_PATH_PNMTOPNG}},
        "convert screenshot", "", outFile);
    }
    Util::Fs::unlink(xwdFile);
  } catch (const Exception &ex) {
    if (Util::Fs::fileExists(xwdFile))
      Util::Fs::unlink(xwdFile);
    ERR("screenshot failed: " << ex.what())
  }

  std::cout << "Screenshot saved (xwd pipeline): " << outFile << std::endl;
  return true;
}

// --- gui resize ---

static bool guiResize(const Args &args) {
  const auto e = findSession(args.guiTarget);   // 1.1.107

  if (e.mode != "nested") {
    ERR("'gui resize' is only supported for nested (Xephyr) sessions")
  }

  // Parse resolution "WxH"
  auto xpos = args.guiResolution.find('x');
  if (xpos == std::string::npos)
    ERR("invalid resolution format '" << args.guiResolution << "' (expected WxH, e.g. 1920x1080)")

  auto wStr = args.guiResolution.substr(0, xpos);
  auto hStr = args.guiResolution.substr(xpos + 1);

  try {
    const auto wid = xephyrWindow(e);   // 1.1.107
    if (!wid.empty()) {
      Util::execCommand(
        {CRATE_PATH_XDOTOOL, "windowsize", wid, wStr, hStr},
        "resize Xephyr window");
      std::cout << "Resized " << e.jailName << " (display :" << e.displayNum
                << ") to " << args.guiResolution << std::endl;
    } else {
      ERR("could not find the window of Xephyr :" << e.displayNum << " (pid " << e.xServerPid << ")")
    }
  } catch (const Exception &ex) {
    ERR("resize failed: " << ex.what())
  }

  return true;
}

// --- dispatch ---

bool guiCommand(const Args &args) {
  if (args.guiSubcmd == "list")
    return guiList(args);
  if (args.guiSubcmd == "focus")
    return guiFocus(args);
  if (args.guiSubcmd == "attach")
    return guiAttach(args);
  if (args.guiSubcmd == "url")
    return guiUrl(args);
  if (args.guiSubcmd == "tile")
    return guiTile(args);
  if (args.guiSubcmd == "screenshot")
    return guiScreenshot(args);
  if (args.guiSubcmd == "resize")
    return guiResize(args);

  ERR("unknown gui subcommand: " << args.guiSubcmd)
  return false;
}
