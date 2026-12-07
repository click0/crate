// Copyright (C) 2019 by Yuri Victorovich <github.com/yurivict>. All rights reserved.
// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#pragma once

#include "util.h"
#include "spec.h"

#include <string>
#include <vector>
#include <functional>

namespace RunServices {

// Set up DNS filtering via unbound (§4). 1.1.108: starts unbound in the
// jail (execInJail), forwarding to the jail's resolver.
void setupDnsFilter(const Spec &spec, const std::string &jailPath,
                    const std::function<void(const std::vector<std::string>&, const std::string&)> &execInJail,
                    bool logProgress);

// Set up socket proxy via socat (§15), returns cleanup callback
RunAtEnd setupSocketProxy(const Spec &spec, const std::string &jailPath, bool logProgress);

// Generate rc.conf entries for managed services (§14)
void setupManagedServices(const Spec &spec, const std::string &jailPath,
                          const std::function<void(const std::vector<std::string>&, const std::string&)> &execInJail,
                          bool logProgress);

// Start services listed in spec.runServices
void startServices(const Spec &spec,
                   const std::function<void(const std::vector<std::string>&, const std::string&)> &execInJail,
                   const std::function<void(const char*)> &runScript);

// Stop services in reverse order
void stopServices(const Spec &spec,
                  const std::function<void(const std::vector<std::string>&, const std::string&)> &execInJail);

// Stop managed services in reverse order (§14)
void stopManagedServices(const Spec &spec,
                         const std::function<void(const std::vector<std::string>&, const std::string&)> &execInJail,
                         bool logProgress);

}
