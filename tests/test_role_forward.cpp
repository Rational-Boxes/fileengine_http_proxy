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

#include <gtest/gtest.h>

#include "role_forward.h"

using namespace fileengine::role_forward;

TEST(RoleForward, DecodesASegmentOnce) {
    EXPECT_EQ(decodeSegment("a%20b"), "a b");
    EXPECT_EQ(decodeSegment("ann%40x.com"), "ann@x.com");
    EXPECT_EQ(decodeSegment("ann@x.com"), "ann@x.com");   // already plain
    EXPECT_EQ(decodeSegment("100%"), "100%");             // a malformed escape stays literal
}

TEST(RoleForward, EncodedNameRoundTrips) {
    for (const std::string name : {"a b", "ann@x.com", "r&d", "100%", "x/../y"})
        EXPECT_EQ(decodeSegment(encodeSegment(name)), name) << name;
}

TEST(RoleForward, PathCharactersCannotEscapeTheSegment) {
    // A role or uid must never add a path segment or a query on ldap_manager.
    EXPECT_EQ(encodeSegment("x/../members"), "x%2F..%2Fmembers");
    EXPECT_EQ(encodeSegment("r?uid=a#f"), "r%3Fuid%3Da%23f");
    EXPECT_EQ(encodeSegment("ann@x.com"), "ann%40x.com");
    EXPECT_EQ(encodeSegment("100%"), "100%25");
}

TEST(RoleForward, RefusalDetail) {
    EXPECT_EQ(refusalDetail(R"({"detail":"the administrators group cannot be deleted"})", 400),
              "the administrators group cannot be deleted");
    EXPECT_NE(refusalDetail(R"({"detail":[{"loc":["body","uid"],"msg":"field required"}]})", 422)
                  .find("field required"), std::string::npos);
    EXPECT_EQ(refusalDetail("<html>bad gateway</html>", 502), "role administration refused (502)");
    EXPECT_EQ(refusalDetail("", 500), "role administration refused (500)");
}
