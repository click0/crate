// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// 1.1.118: the knobs of the Util::execCommandGetOutput stand-in
// (_test_exec_stub.cpp) for spec_parse_test.

#pragma once

#include <string>
#include <vector>

namespace TestExecStub {
extern std::string output;                          // what the command "prints"
extern bool fail;                                   // throw like a non-zero exit
extern std::vector<std::vector<std::string>> calls; // every argv, in order
}
