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

// The remembered-device cookie and the amr rules around it
// (ldap_manager/design_documents/SPEC_remember_device.md §4, §7.3).

#include <gtest/gtest.h>

#include "device_cookie.h"
#include "service_key_policy.h"

namespace dc = fileengine::device_cookie;
namespace amr = fileengine::session_amr;

static const std::string kName = "__Secure-dv";
static const std::string kTok = "Q2xhdWRlLXJlbWVtYmVyLWRldmljZS10ZXN0LTMyYg";   // 43 chars

TEST(DeviceCookie, FindsTheValueAmongOtherCookies) {
    auto v = dc::values({"theme=dark; " + kName + "=" + kTok + "; other=1"}, kName);
    ASSERT_EQ(v.size(), 1u);
    EXPECT_EQ(v[0], kTok);
}

TEST(DeviceCookie, NameMustMatchExactly) {
    EXPECT_TRUE(dc::values({"x" + kName + "=" + kTok, kName + "x=" + kTok}, kName).empty());
    EXPECT_TRUE(dc::values({"__secure-dv=" + kTok}, kName).empty());   // names are case-sensitive
}

TEST(DeviceCookie, SeveralValuesAcrossHeadersAreDistinctAndCapped) {
    std::vector<std::string> headers;
    for (int i = 0; i < 6; ++i) headers.push_back(kName + "=tok" + std::to_string(i) + "; " +
                                                  kName + "=tok" + std::to_string(i));
    auto v = dc::values(headers, kName);
    EXPECT_EQ(v.size(), dc::kMaxValues);
    EXPECT_EQ(v[0], "tok0");
    EXPECT_EQ(v[1], "tok1");
}

TEST(DeviceCookie, QuotedAndSpacedValuesAreRead) {
    auto v = dc::values({"  " + kName + " = \"" + kTok + "\" "}, kName);
    ASSERT_EQ(v.size(), 1u);
    EXPECT_EQ(v[0], kTok);
}

TEST(DeviceCookie, ImplausibleValuesAreNeverForwarded) {
    for (const std::string bad : {"", "a b", "a=b", "a;b", "a/b", "a+b", "\xc3\xa9", "a\"b"})
        EXPECT_FALSE(dc::plausibleValue(bad)) << bad;
    EXPECT_FALSE(dc::plausibleValue(std::string(dc::kMaxValueLength + 1, 'a')));
    EXPECT_TRUE(dc::plausibleValue(kTok));
    EXPECT_TRUE(dc::values({kName + "=a/b; " + kName + "="}, kName).empty());
}

TEST(DeviceCookie, SetCarriesEveryProtectiveAttribute) {
    const auto c = dc::set(kName, kTok, "/api/v1/auth/", 1209600);
    EXPECT_EQ(c.rfind(kName + "=" + kTok + "; ", 0), 0u);
    for (const std::string attr : {"; Path=/api/v1/auth/", "; Max-Age=1209600", "; Secure",
                                   "; HttpOnly", "; SameSite=Strict"})
        EXPECT_NE(c.find(attr), std::string::npos) << attr;
    EXPECT_EQ(c.find("Domain"), std::string::npos);    // host-only
    EXPECT_EQ(c.find("Expires"), std::string::npos);
}

TEST(DeviceCookie, ClearExpiresItAtTheSamePath) {
    const auto c = dc::clear(kName, "/api/v1/auth/");
    EXPECT_EQ(c.rfind(kName + "=; ", 0), 0u);
    EXPECT_NE(c.find("; Max-Age=0"), std::string::npos);
    EXPECT_NE(c.find("; Path=/api/v1/auth/"), std::string::npos);
    EXPECT_NE(dc::set(kName, kTok, "/", -5).find("Max-Age=0"), std::string::npos);
}

TEST(RememberedAmr, IsNotASecondFactorOnItsOwn) {
    EXPECT_FALSE(amr::satisfiesSecondFactor({"pwd", amr::kRemembered}));
}

TEST(RememberedAmr, CountsOnlyInTheSessionsOwnTenant) {
    const std::vector<std::string> r{"pwd", amr::kRemembered};
    EXPECT_TRUE(amr::satisfiesSecondFactorIn(r, "acme", "acme"));
    EXPECT_FALSE(amr::satisfiesSecondFactorIn(r, "acme", "globex"));
    EXPECT_FALSE(amr::satisfiesSecondFactorIn(r, "", ""));
    EXPECT_FALSE(amr::satisfiesSecondFactorIn({"pwd"}, "acme", "acme"));
    EXPECT_TRUE(amr::satisfiesSecondFactorIn({"pwd", "totp"}, "acme", "globex"));
}

TEST(RememberedAmr, DoesNotTravelToAnotherTenant) {
    const std::vector<std::string> r{"pwd", amr::kRemembered};
    EXPECT_EQ(amr::carryOver(r, "acme", "acme"), r);
    EXPECT_EQ(amr::carryOver(r, "acme", "globex"), (std::vector<std::string>{"pwd"}));
    EXPECT_EQ(amr::carryOver({amr::kRemembered}, "acme", "globex"),
              (std::vector<std::string>{"pwd"}));
    const std::vector<std::string> t{"pwd", "totp"};
    EXPECT_EQ(amr::carryOver(t, "acme", "globex"), t);
}
