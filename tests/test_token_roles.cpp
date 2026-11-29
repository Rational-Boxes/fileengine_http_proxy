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


// Roles an ALREADY-ISSUED bearer token confers (S1, PLAN_security_and_function_gaps.md).
//
// A token minted before the fix may carry `system_admin` (or a forged
// `tenant_admin`) in its {tenant:[roles]} map, because getRolesByTenant used to
// copy every group cn verbatim. Stripping at mint alone would leave those
// tokens break-glass until they expire — and a refresh re-reads LDAP, but a
// token that is never refreshed lives its full TTL. So the request path strips
// too: the moment this deploys, such a token confers nothing reserved.

#include <gtest/gtest.h>

#include <string>
#include <vector>

#include <Poco/JSON/Array.h>
#include <Poco/JSON/Object.h>

#include "jwt.h"
#include "token_roles.h"

using fileengine::tenant_roles::tokenRolesForTenant;

namespace {
const std::string kSecret = "unit-test-shared-secret-value-32b!";

Poco::JSON::Object::Ptr handSigned(const std::string& tenant,
                                   const std::vector<std::string>& roles) {
    Poco::JSON::Object::Ptr c = new Poco::JSON::Object();
    c->set("sub", "testuser");
    c->set("tenant", tenant);
    c->set("exp", static_cast<Poco::Int64>(4000000000LL));
    Poco::JSON::Array::Ptr arr = new Poco::JSON::Array();
    for (const auto& r : roles) arr->add(r);
    Poco::JSON::Object::Ptr m = new Poco::JSON::Object();
    m->set(tenant, arr);
    c->set("roles", m);
    // Round-trip through the real signer/verifier, so the claims under test
    // are the ones the request path would actually see.
    std::string token = httpbridge::jwt::sign(c, kSecret);
    Poco::JSON::Object::Ptr out;
    std::string err;
    EXPECT_TRUE(httpbridge::jwt::verify(token, kSecret, 1000, out, err)) << err;
    return out;
}
}  // namespace

TEST(TokenRoles, AnIssuedTokenCarryingSystemAdminConfersNothingReserved) {
    auto claims = handSigned("default", {"administrators", "system_admin", "users"});
    EXPECT_EQ(tokenRolesForTenant(claims, "default"),
              (std::vector<std::string>{"administrators", "users"}));
}

TEST(TokenRoles, ForgedCoreRoleNamesAreStrippedInAnySpelling) {
    auto claims = handSigned("default", {"Tenant_Admin", " erasure_admin", "accountability_reader",
                                         "SYSTEM_OWNER", "erasure_admins"});
    // erasure_admins is the GROUP; the derived erasure_admin is added later by
    // effectiveRoles from it, not carried in the token.
    EXPECT_EQ(tokenRolesForTenant(claims, "default"),
              (std::vector<std::string>{"erasure_admins"}));
}

TEST(TokenRoles, OnlyTheActiveTenantsRolesApply) {
    auto claims = handSigned("default", {"administrators"});
    EXPECT_TRUE(tokenRolesForTenant(claims, "acme").empty());
    EXPECT_TRUE(tokenRolesForTenant(claims, "").empty());
}

TEST(TokenRoles, ATokenWithNoRolesMapConfersNothing) {
    Poco::JSON::Object::Ptr c = new Poco::JSON::Object();
    c->set("sub", "x");
    EXPECT_TRUE(tokenRolesForTenant(c, "default").empty());
    EXPECT_TRUE(tokenRolesForTenant(nullptr, "default").empty());
}
