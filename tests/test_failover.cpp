// Copyright (C) 2026 James Hickman
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

// Unit test for the failover CircuitBreaker (REPLICATION_FAILOVER.md).
// Build: g++ -std=c++17 -I include tests/test_failover.cpp -o failover_tests
//
// SHORT-CIRCUIT FIX (2026-12-30): this used <cassert>. The build directory is
// configured Release (-O3 -DNDEBUG) for packaging, which compiles every assert()
// out — so the test printed "OK" and exited 0 whatever the breaker did. CHECK
// is unconditional and makes the process exit non-zero on the first failure.
#include "circuit_breaker.h"
#include <cstdio>
#include <cstdlib>

using webdav::CircuitBreaker;

static int g_failures = 0;
#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, \
                         #cond);                                                 \
            ++g_failures;                                                        \
        }                                                                        \
    } while (0)

int main() {
    double t = 0.0;
    CircuitBreaker b(10.0);
    b.setClock([&] { return t; });

    // healthy
    CHECK(b.shouldTryPrimary() && !b.isDegraded());

    b.trip();                                   // primary down for the cooldown
    CHECK(b.isDegraded() && !b.shouldTryPrimary());

    t = 9.9;                                    // still within cooldown
    CHECK(b.isDegraded());
    t = 10.0;                                   // cooldown elapsed -> re-probe
    CHECK(b.shouldTryPrimary() && !b.isDegraded());

    b.trip();
    b.reset();                                  // explicit recovery
    CHECK(b.shouldTryPrimary() && !b.isDegraded());

    // Boundary pinned explicitly (off-by-one in the cooldown comparison).
    {
        double t2 = 0.0;
        CircuitBreaker c(5.0);
        c.setClock([&] { return t2; });
        c.trip();
        t2 = 4.999;
        CHECK(c.isDegraded() && !c.shouldTryPrimary());
        t2 = 5.0;
        CHECK(!c.isDegraded() && c.shouldTryPrimary());
    }

    if (g_failures) {
        std::fprintf(stderr, "circuit_breaker: %d check(s) FAILED\n", g_failures);
        return 1;
    }
    std::puts("circuit_breaker: OK");
    return 0;
}
