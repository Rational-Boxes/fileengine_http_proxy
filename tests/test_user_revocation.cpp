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

/**
 * The glue between a verified JWT's claims and the per-user revocation epoch:
 * which `iat` and `sub` are read, and which tenants a request is checked in.
 * The claims are parsed from JSON text, as jwt::verify produces them, so the
 * numeric type of `iat` is whatever the parser picks — the trap this guards.
 */
#include <gtest/gtest.h>

#include <Poco/JSON/Parser.h>

#include <map>
#include <string>

#include "user_revocation.h"

using httpbridge::Revocation;
using httpbridge::TokenDenylist;
using httpbridge::UserEpoch;
namespace ur = httpbridge::user_revocation;

namespace {

Poco::JSON::Object::Ptr claims(const std::string& json) {
    Poco::JSON::Parser p;
    return p.parse(json).extract<Poco::JSON::Object::Ptr>();
}

struct Env {
    std::map<std::string, std::string> keys;
    TokenDenylist d;
    Env()
        : d([] {
              TokenDenylist::Options o;
              o.cache_ttl = 0;
              return o;
          }(),
            [](const std::string&) { return Revocation::Allowed; },
            [](const std::string&, int) { return true; }, [] { return true; },
            [this](const std::string& k) {
                auto it = keys.find(k);
                return it == keys.end() ? UserEpoch::absent() : UserEpoch::fromValue(it->second);
            }) {}
};

}  // namespace

TEST(UserRevocationClaims, ReadsIatAsParsedFromATokenBody) {
    EXPECT_EQ(ur::tokenIat(claims(R"({"sub":"a","iat":1764400000})")), 1764400000LL);
    EXPECT_EQ(ur::tokenIat(claims(R"({"sub":"a","iat":5})")), 5LL);
    EXPECT_FALSE(ur::tokenIat(claims(R"({"sub":"a"})")).has_value());
    EXPECT_FALSE(ur::tokenIat(claims(R"({"sub":"a","iat":"soon"})")).has_value());
    EXPECT_FALSE(ur::tokenIat(claims(R"({"sub":"a","iat":null})")).has_value());
}

TEST(UserRevocationClaims, RefusesASessionIssuedBeforeTheEpochInTheActingTenant) {
    Env e;
    e.keys["auth:revoked_user:default:throwaway@rationalboxes.com"] = "2000";
    auto c = claims(R"({"sub":"throwaway@rationalboxes.com","tenant":"default","iat":1999})");
    Revocation v = Revocation::Allowed;
    EXPECT_FALSE(ur::claimsPermitted(e.d, c, {"default"}, &v));
    EXPECT_EQ(v, Revocation::Revoked);
    // Acting in another tenant the person still belongs to is not this suspension.
    EXPECT_TRUE(ur::claimsPermitted(e.d, c, {"acme"}));
}

TEST(UserRevocationClaims, ASessionIssuedAfterTheEpochIsPermitted) {
    Env e;
    e.keys["auth:revoked_user:default:throwaway@rationalboxes.com"] = "2000";
    auto c = claims(R"({"sub":"throwaway@rationalboxes.com","tenant":"default","iat":2001})");
    EXPECT_TRUE(ur::claimsPermitted(e.d, c, {"default"}));
}

TEST(UserRevocationClaims, NoIatIsRefusedWhereTheKeyExists) {
    Env e;
    e.keys["auth:revoked_user:default:throwaway@rationalboxes.com"] = "2000";
    auto c = claims(R"({"sub":"throwaway@rationalboxes.com","tenant":"default"})");
    EXPECT_FALSE(ur::claimsPermitted(e.d, c, {"default"}));
    EXPECT_TRUE(ur::claimsPermitted(e.d, c, {"acme"}));
}

TEST(UserRevocationClaims, RefreshChecksEveryTenantItTouches) {
    // Refresh is the one path that MINTS from a bearer: the old token acting in
    // `acme` (via X-Tenant) whose own tenant claim is the suspended `default`
    // must not be renewed, or the new iat would step past the epoch.
    Env e;
    e.keys["auth:revoked_user:default:throwaway@rationalboxes.com"] = "2000";
    auto c = claims(R"({"sub":"throwaway@rationalboxes.com","tenant":"default","iat":1500})");
    EXPECT_FALSE(ur::claimsPermitted(e.d, c, {"acme", "default", "acme"}));
    EXPECT_TRUE(ur::claimsPermitted(e.d, c, {"acme", "", "acme"}));
}

TEST(UserRevocationClaims, OtherPeopleAreUnaffected) {
    Env e;
    e.keys["auth:revoked_user:default:throwaway@rationalboxes.com"] = "2000";
    auto c = claims(R"({"sub":"testuser","tenant":"default","iat":1500})");
    EXPECT_TRUE(ur::claimsPermitted(e.d, c, {"default"}));
}

TEST(UserRevocationClaims, AsksWithTheTokenSubjectNormalised) {
    Env e;
    e.keys["auth:revoked_user:default:throwaway@rationalboxes.com"] = "2000";
    auto c = claims(R"({"sub":"Throwaway@RationalBoxes.com","tenant":"default","iat":1500})");
    EXPECT_FALSE(ur::claimsPermitted(e.d, c, {"Default"}));
}
