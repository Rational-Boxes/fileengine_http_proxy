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

// Where a tenant door may look for roles, and which names it must refuse.
//
// These exist because the defect they cover was not subtle and still survived:
// extractRolesFromGroups searched a LIST of bases that included the directory
// root, ou=groups, ou=Roles and ou=users, and it did not stop at the first one
// that answered — it unioned them. Every groupOfNames anywhere in the directory
// naming the user became a role of theirs in tenant context.
//
// Nothing asserted on it because the policy lived inside a function that needs
// a live LDAP connection to call. So the policy now lives in a header, and this
// suite runs offline like test_security.cpp does for the JWT rules.
//
// DEPLOYMENT_MANAGEMENT_INTERFACE.md §6.2. This must agree with
// admin_master_control/src/admin_master_control/roles.py.

#include <gtest/gtest.h>

#include <map>
#include <string>
#include <vector>

#include "tenant_role_policy.h"

using namespace fileengine::tenant_roles;

namespace {
const std::string kDomain = "dc=rationalboxes,dc=com";
const std::string kTenants = "ou=tenants,dc=rationalboxes,dc=com";
}  // namespace

// ── the namespace ──────────────────────────────────────────────────────────

TEST(TenantRolePolicy, RecognisesTheDeploymentNamespace) {
    EXPECT_TRUE(isDeploymentRole("system_owner"));
    EXPECT_TRUE(isDeploymentRole("system_security"));
    EXPECT_TRUE(isDeploymentRole("system_billing"));
}

TEST(TenantRolePolicy, RefusesARoleAddedBeforeAnyCodeKnowsIt) {
    // The point of matching a prefix rather than a list: the directory can gain
    // a role today and this code learn about it next release. It must be
    // refused for the whole of that gap.
    EXPECT_TRUE(isDeploymentRole("system_something_nobody_has_written_yet"));
}

TEST(TenantRolePolicy, LeavesOrdinaryTenantRolesAlone) {
    EXPECT_FALSE(isDeploymentRole("administrators"));
    EXPECT_FALSE(isDeploymentRole("contributors"));
    EXPECT_FALSE(isDeploymentRole("erasure_admins"));
    EXPECT_FALSE(isDeploymentRole("file_services"));
    EXPECT_FALSE(isDeploymentRole(""));
}

TEST(TenantRolePolicy, DoesNotMatchOnASubstring) {
    // "subsystem_owner" is not in the namespace; only a PREFIX is.
    EXPECT_FALSE(isDeploymentRole("subsystem_owner"));
    EXPECT_FALSE(isDeploymentRole("my_system_owner"));
}

TEST(TenantRolePolicy, StripsOnlyTheDeploymentRolesAndKeepsOrder) {
    const std::vector<std::string> in = {
        "users", "system_security", "contributors", "system_owner", "erasure_admins"};
    EXPECT_EQ(stripDeploymentRoles(in),
              (std::vector<std::string>{"users", "contributors", "erasure_admins"}));
}

TEST(TenantRolePolicy, StrippingAnAllDeploymentSetLeavesNothing) {
    // Fails CLOSED: a user whose only groups are deployment roles gets no
    // tenant roles, rather than being handed them.
    const std::vector<std::string> in = {"system_owner", "system_billing"};
    EXPECT_TRUE(stripDeploymentRoles(in).empty());
}

// ── the search base ────────────────────────────────────────────────────────

TEST(TenantRolePolicy, TheOnlySearchBaseIsTheTenantSubtree) {
    EXPECT_EQ(roleSearchBase(kTenants, kDomain), kTenants);
}

TEST(TenantRolePolicy, RefusesTheDirectoryRootAsABase) {
    // THE REGRESSION. A tenant base equal to the root turns every tenant-scoped
    // search into a whole-directory one, which is exactly what the old fallback
    // list did explicitly. Empty means refuse, not "search the root".
    EXPECT_EQ(roleSearchBase(kDomain, kDomain), std::string());
}

TEST(TenantRolePolicy, RefusesAnUnsetBaseRatherThanWidening) {
    EXPECT_EQ(roleSearchBase("", kDomain), std::string());
}

TEST(TenantRolePolicy, TheDefaultBaseIsNeverTheRoot) {
    // The old constructor defaulted tenant_base_ to ldap_domain when unset, so
    // a deployment that simply did not set it searched the whole directory and
    // nobody chose that.
    const std::string d = defaultTenantBase(kDomain);
    EXPECT_EQ(d, kTenants);
    EXPECT_NE(d, kDomain);
    EXPECT_NE(roleSearchBase(d, kDomain), std::string());
}

// ── scope ──────────────────────────────────────────────────────────────────

TEST(TenantRolePolicy, TenantOusAreWithinScope) {
    EXPECT_TRUE(isWithinTenantScope(kTenants, kTenants));
    EXPECT_TRUE(isWithinTenantScope("ou=acme,ou=tenants,dc=rationalboxes,dc=com", kTenants));
    EXPECT_TRUE(isWithinTenantScope(
        "cn=administrators,ou=acme,ou=tenants,dc=rationalboxes,dc=com", kTenants));
}

TEST(TenantRolePolicy, TheBasesTheOldCodeSearchedAreOutOfScope) {
    // Each of these was in the old fallback list, and a group under any of them
    // became a tenant role.
    for (const char* base : {"dc=rationalboxes,dc=com",
                             "ou=groups,dc=rationalboxes,dc=com",
                             "ou=Group,dc=rationalboxes,dc=com",
                             "ou=Roles,dc=rationalboxes,dc=com",
                             "ou=role,dc=rationalboxes,dc=com",
                             "ou=users,dc=rationalboxes,dc=com",
                             "ou=services,dc=rationalboxes,dc=com"}) {
        EXPECT_FALSE(isWithinTenantScope(base, kTenants)) << base << " must not be searchable";
    }
}

TEST(TenantRolePolicy, ScopeIsCaseInsensitiveLikeTheDirectory) {
    EXPECT_TRUE(isWithinTenantScope("OU=Acme,OU=Tenants,DC=rationalboxes,DC=com", kTenants));
}

// ── the two layers together ────────────────────────────────────────────────

TEST(TenantRolePolicy, ADeploymentGroupMisplacedInsideATenantIsStillRefused) {
    // The layered defence §6.2 asks for. Scoping the SEARCH depends on
    // directory layout, and layout is configuration: a system_* group moved
    // into a tenant OU by mistake sits inside a base this code is entitled to
    // search. The name filter is what catches it then.
    const std::string misplaced = "cn=system_security,ou=acme,ou=tenants,dc=rationalboxes,dc=com";
    EXPECT_TRUE(isWithinTenantScope(misplaced, kTenants)) << "the search would reach it";
    EXPECT_TRUE(isDeploymentRole("system_security")) << "and the filter must refuse it";
    EXPECT_TRUE(stripDeploymentRoles({"system_security"}).empty());
}

// ── the reserved-name rule shared with the Python doors ────────────────────
//
// PLAN_security_and_function_gaps.md S1. Mirrors ldap_manager's
// tests/test_reserved_role_policy.py case for case: a group under a TENANT's ou
// with one of these names confers nothing, however it is spelled.

TEST(ReservedDirectoryRole, RefusesTheSameNamesAsThePythonTwin) {
    for (const char* name : {"system_admin", "System_Admin", "SYSTEM_ADMIN", " system_admin ",
                             "system_admin\t", "system_owner", "system_observer", "system_",
                             "tenant_admin", "Tenant_Admin", "erasure_admin",
                             "accountability_reader"}) {
        EXPECT_TRUE(isReservedDirectoryRole(name)) << "'" << name << "' must be reserved";
    }
}

TEST(ReservedDirectoryRole, LeavesTheSameOrdinaryNamesAsThePythonTwin) {
    for (const char* name : {"administrators", "erasure_admins", "engineering", "file_services",
                             "extraction_editors", "share_external", "systematic",
                             "system admin", "my_system_admin", ""}) {
        EXPECT_FALSE(isReservedDirectoryRole(name)) << "'" << name << "' must stay ordinary";
    }
}

TEST(ReservedDirectoryRole, NormalisesAsLdapComparesACn) {
    EXPECT_EQ(normaliseRoleName("  System__Admin "), "system__admin");
    EXPECT_EQ(normaliseRoleName("Erasure   Admin"), "erasure admin");
    EXPECT_EQ(normaliseRoleName("\tTenant_Admin\n"), "tenant_admin");
    EXPECT_EQ(normaliseRoleName(""), "");
    EXPECT_EQ(normaliseRoleName("   "), "");
}

TEST(ReservedDirectoryRole, StripKeepsOrderAndDropsOnlyReserved) {
    EXPECT_EQ(stripReservedDirectoryRoles(
                  {"engineering", "system_admin", "administrators", "Tenant_Admin", "users"}),
              (std::vector<std::string>{"engineering", "administrators", "users"}));
}

TEST(ReservedDirectoryRole, DeploymentPrefixIsNowCaseAndSpaceInsensitive) {
    // The old check was a byte prefix, so `System_Admin` — which LDAP treats as
    // the same cn — slipped past it on the Basic path.
    EXPECT_TRUE(isDeploymentRole("System_Admin"));
    EXPECT_TRUE(isDeploymentRole(" system_owner"));
    EXPECT_TRUE(stripDeploymentRoles({"SYSTEM_ADMIN", "users"}) ==
                (std::vector<std::string>{"users"}));
    // Deployment-only stripping does not touch the core-only names.
    EXPECT_FALSE(isDeploymentRole("tenant_admin"));
}

// ── where the rule is applied ──────────────────────────────────────────────

TEST(ReservedDirectoryRole, MintedRolesNeverCarryAReservedName) {
    // getRolesByTenant's output: a planted cn=system_admin under ou=default.
    const std::map<std::string, std::vector<std::string>> raw = {
        {"default", {"administrators", "system_admin", "users"}},
        {"acme", {"erasure_admin", "engineering"}},
    };
    const auto out = stripReservedByTenant(raw);
    EXPECT_EQ(out.at("default"), (std::vector<std::string>{"administrators", "users"}));
    EXPECT_EQ(out.at("acme"), (std::vector<std::string>{"engineering"}));
}

TEST(ReservedDirectoryRole, ATenantHeldOnlyThroughAReservedGroupIsNotMinted) {
    // Mirrors roles_in_tenant: empty after stripping means not a member. A
    // reserved group is not a way into a tenant either.
    const auto out = stripReservedByTenant({{"default", {"users"}}, {"evil", {"system_admin"}}});
    EXPECT_EQ(out.count("evil"), 0u);
    EXPECT_EQ(out.count("default"), 1u);
}

TEST(ReservedDirectoryRole, BasicRolesAreTheRequestedTenantsOnly) {
    // S11: Basic used to carry the union of every tenant's groups. A member of
    // `default` (contributors) and `filenginetest` (users) asking for
    // filenginetest gets filenginetest's roles and nothing else.
    const std::map<std::string, std::vector<std::string>> byTenant = {
        {"default", {"contributors", "share_external", "administrators"}},
        {"filenginetest", {"users"}},
    };
    EXPECT_EQ(rolesInTenant(byTenant, "filenginetest"), (std::vector<std::string>{"users"}));
    EXPECT_EQ(rolesInTenant(byTenant, "default"),
              (std::vector<std::string>{"contributors", "share_external", "administrators"}));
}

TEST(ReservedDirectoryRole, BasicRolesForANonMemberAreEmpty) {
    const std::map<std::string, std::vector<std::string>> byTenant = {{"default", {"users"}}};
    EXPECT_TRUE(rolesInTenant(byTenant, "acme").empty());
    EXPECT_TRUE(rolesInTenant(byTenant, "").empty());
}

TEST(ReservedDirectoryRole, BasicRolesAreStrippedEvenIfTheMapWasNot) {
    // Defence in depth: the map may come from somewhere that forgot to strip.
    EXPECT_EQ(rolesInTenant({{"default", {"System_Admin", "users"}}}, "default"),
              (std::vector<std::string>{"users"}));
    EXPECT_TRUE(rolesInTenant({{"default", {"tenant_admin"}}}, "default").empty());
}

TEST(ReservedDirectoryRole, TheRoleApiRefusesReservedNamesPlusTheAliasedGroups) {
    // refuseReservedRole: the directory names plus the two groups the bridge
    // aliases INTO core-only roles.
    for (const char* name : {"system_admin", "System_Owner", "tenant_admin", "erasure_admin",
                             "accountability_reader", "administrators", "Erasure_Admins",
                             " administrators "}) {
        EXPECT_TRUE(isRoleApiReservedName(name)) << name;
    }
    for (const char* name : {"engineering", "users", "file_services", "systematic"}) {
        EXPECT_FALSE(isRoleApiReservedName(name)) << name;
    }
}

// ── listing a role's members (GET /v1/roles/{role}/users) ────────────────────

TEST(TenantRolePolicy, ARoleNameNamesItsOwnGroup) {
    using fileengine::tenant_roles::directoryGroupForRole;
    EXPECT_EQ(directoryGroupForRole("engineering"), "engineering");
    EXPECT_EQ(directoryGroupForRole("  Engineering  "), "engineering");
}

TEST(TenantRolePolicy, DerivedNamesListTheGroupsTheyComeFrom) {
    using fileengine::tenant_roles::directoryGroupForRole;
    EXPECT_EQ(directoryGroupForRole("tenant_admin"), "administrators");
    EXPECT_EQ(directoryGroupForRole("erasure_admin"), "erasure_admins");
}

TEST(TenantRolePolicy, OtherReservedNamesHaveNoMembers) {
    using fileengine::tenant_roles::directoryGroupForRole;
    EXPECT_EQ(directoryGroupForRole("system_admin"), "");
    EXPECT_EQ(directoryGroupForRole("System_Owner"), "");
    EXPECT_EQ(directoryGroupForRole("accountability_reader"), "");
    EXPECT_EQ(directoryGroupForRole(""), "");
}

TEST(TenantRolePolicy, OnlyPeopleUnderTheUserBaseAreListed) {
    using fileengine::tenant_roles::isPersonMemberDN;
    const std::string base = "ou=users,dc=x", bind = "cn=admin,dc=x";
    EXPECT_TRUE(isPersonMemberDN("uid=ann,ou=users,dc=x", base, bind));
    EXPECT_TRUE(isPersonMemberDN("UID=Ann,OU=Users,DC=X", base, bind));   // DNs compare case-insensitively
    EXPECT_FALSE(isPersonMemberDN("cn=admin,dc=x", base, bind));          // the groupOfNames placeholder
    EXPECT_FALSE(isPersonMemberDN("uid=svc-csai,ou=services,dc=x", base, bind));  // a machine account
    EXPECT_FALSE(isPersonMemberDN("uid=eve,ou=users,dc=xx", base, bind));  // a look-alike suffix
    EXPECT_FALSE(isPersonMemberDN("uid=eve,xou=users,dc=x", base, bind));  // not at an RDN boundary
    EXPECT_FALSE(isPersonMemberDN("ou=users,dc=x", base, bind));           // the base itself
    EXPECT_FALSE(isPersonMemberDN("", base, bind));
}
