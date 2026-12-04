// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// Prometheus metrics exporter for crated.
// Collects container stats and exposes in Prometheus exposition format.

#pragma once

#include <string>

namespace Crated {

// Collect all metrics and return as Prometheus text format.
std::string collectPrometheusMetrics();

// 1.1.91: as above, but serves the last collection for `ttlSeconds`
// (0 = always collect). Collection runs under a mutex, so concurrent
// scrapes during a refresh wait for that one pass instead of each
// spawning jls / rctl.
std::string collectPrometheusMetricsCached(unsigned ttlSeconds);

}
