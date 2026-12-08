// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// 1.1.118: test-only stand-in for Util::execCommandGetOutput, the one
// symbol lib/spec.cpp needs from lib/util.cpp (options/gl runs
// `pciconf -l`). Linked into spec_parse_test only. The test sets what the
// "command" prints, or makes it fail, and reads back the argv it got.

#include "_test_exec_stub.h"
#include "util.h"

#include <stdexcept>

namespace TestExecStub {
std::string output;
bool fail = false;
std::vector<std::vector<std::string>> calls;
}

namespace Util {

std::string execCommandGetOutput(const std::vector<std::string> &argv, const std::string &what) {
  TestExecStub::calls.push_back(argv);
  if (TestExecStub::fail)
    throw std::runtime_error("exec command: '" + what + "' failed with exit status 127");
  return TestExecStub::output;
}

}
