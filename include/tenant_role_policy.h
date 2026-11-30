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

#pragma once

// Where a tenant door may look for roles, and which names it must refuse.
//
// Header-only and free of LDAP so the policy can be tested offline, like the
// JWT rules in test_security.cpp. The bug this exists to prevent was not a
// subtle one — it was a list of search bases that included the directory root —
// and it survived because nothing could assert on it without a live directory.
//
// DEPLOYMENT_MANAGEMENT_INTERFACE.md §6.2. Mirrors
// admin_master_control/src/admin_master_control/roles.py; the two must agree,
// and the prefix is the thing they agree on.

#include <algorithm>
#include <cctype>
#include <map>
#include <string>
#include <vector>

namespace fileengine {
namespace tenant_roles {

//: Deployment-tier roles live in this namespace and are resolved by the system
//: administration tier. A tenant door must never hand one to the core.
constexpr const char* kDeploymentRolePrefix = "system_";

//: A role name as LDAP compares a cn (caseIgnoreMatch): surrounding whitespace
//: dropped, inner runs of whitespace collapsed to one space, case-folded.
//
// Mirrors ldap_manager's tenant_access.normalise_role_name. Python casefolds
// Unicode; ASCII lowercase is enough here because every reserved name is ASCII
// and a non-ASCII letter cannot fold INTO one of them.
inline std::string normaliseRoleName(const std::string& name) {
    std::string out;
    out.reserve(name.size());
    bool pendingSpace = false;
    for (unsigned char c : name) {
        if (std::isspace(c)) {
            pendingSpace = !out.empty();
            continue;
        }
        if (pendingSpace) { out.push_back(' '); pendingSpace = false; }
        out.push_back(static_cast<char>(std::tolower(c)));
    }
    return out;
}

//: Prefix match, deliberately — not membership of a known-role list.
//
// A role added to the directory before it is added to any code must still be
// refused. Matching a list would welcome it for exactly as long as the list
// lagged, and the lag is measured in releases.
//
// Compared on the NORMALISED name: the directory treats `System_Admin` as the
// same cn as `system_admin`, so a byte prefix let the capitalised spelling past.
inline bool isDeploymentRole(const std::string& role) {
    return normaliseRoleName(role).rfind(kDeploymentRolePrefix, 0) == 0;
}

//: Everything that is not a deployment role, order preserved. Deployment
//: prefix only — see stripReservedDirectoryRoles for the full tenant rule.
inline std::vector<std::string> stripDeploymentRoles(const std::vector<std::string>& roles) {
    std::vector<std::string> kept;
    kept.reserve(roles.size());
    for (const std::string& r : roles) {
        if (!isDeploymentRole(r)) kept.push_back(r);
    }
    return kept;
}

// ── the reserved-name rule (PLAN_security_and_function_gaps.md S1) ─────────
//
// Names only the deployment (`ou=system`) or the core itself may confer. A
// group with one of these names under a TENANT's ou confers NOTHING: a tenant
// administrator can create and join groups in their own tenant, so honouring
// such a name let them make themselves break-glass (`system_admin` bypasses
// every ACL and the erasure gate in the core) — verified on dev 2026-11-29.
//
// `tenant_admin` and `erasure_admin` are DERIVED by the doors from the
// `administrators` / `erasure_admins` groups (effectiveRoles, AFTER this strip);
// a group literally carrying the derived name is a forgery.
// `accountability_reader` is asserted only by the audit service on its own
// service identity.
//
// Mirrors ldap_manager/src/ldap_manager/tenant_access.py (RESERVED_ROLE_PREFIX,
// CORE_ONLY_ROLES, is_reserved_role_name). The two MUST agree.

//: The names that are reserved outright (beyond the `system_` prefix).
inline const std::vector<std::string>& coreOnlyRoles() {
    static const std::vector<std::string> k = {
        "tenant_admin", "erasure_admin", "accountability_reader"};
    return k;
}

//: Whether `name` is one a tenant's directory may never confer.
inline bool isReservedDirectoryRole(const std::string& name) {
    const std::string n = normaliseRoleName(name);
    if (n.empty()) return false;
    if (n.rfind(kDeploymentRolePrefix, 0) == 0) return true;
    const auto& core = coreOnlyRoles();
    return std::find(core.begin(), core.end(), n) != core.end();
}

//: `roles` without the reserved names, order kept.
inline std::vector<std::string> stripReservedDirectoryRoles(const std::vector<std::string>& roles) {
    std::vector<std::string> kept;
    kept.reserve(roles.size());
    for (const std::string& r : roles) {
        if (!isReservedDirectoryRole(r)) kept.push_back(r);
    }
    return kept;
}

//: The directory group a role NAME refers to when listing its members, or ""
//: when it has none. The derived names stand for the groups they come from
//: (tenant_admin -> administrators, erasure_admin -> erasure_admins); any other
//: reserved name confers nothing in a tenant, so it has no members. Normalised
//: the way LDAP compares a cn.
inline std::string directoryGroupForRole(const std::string& role) {
    const std::string n = normaliseRoleName(role);
    if (n == "tenant_admin") return "administrators";
    if (n == "erasure_admin") return "erasure_admins";
    if (n.empty() || isReservedDirectoryRole(n)) return "";
    return n;
}

//: Whether a group's `member` DN is a PERSON to list: under the user base, and
//: not the bind-DN placeholder a groupOfNames needs to exist. Machine accounts
//: live outside the user base (ou=services), so they fail the first test.
//: Compared case-insensitively, as DNs are.
inline bool isPersonMemberDN(const std::string& dn, const std::string& user_base,
                             const std::string& bind_dn) {
    auto lower = [](std::string v) {
        for (char& c : v) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        return v;
    };
    const std::string d = lower(dn), base = lower(user_base);
    if (d.empty() || base.empty() || d == lower(bind_dn)) return false;
    if (d.size() <= base.size() + 1) return false;
    return d.compare(d.size() - base.size(), base.size(), base) == 0 &&
           d[d.size() - base.size() - 1] == ',';
}

//: A {tenant:[roles]} map with every reserved name removed. A tenant whose
//: roles are ALL reserved is dropped: empty means not a member (as
//: roles_in_tenant), so a reserved group is not a way into a tenant either.
inline std::map<std::string, std::vector<std::string>>
stripReservedByTenant(const std::map<std::string, std::vector<std::string>>& byTenant) {
    std::map<std::string, std::vector<std::string>> out;
    for (const auto& kv : byTenant) {
        auto kept = stripReservedDirectoryRoles(kv.second);
        if (!kept.empty()) out.emplace(kv.first, std::move(kept));
    }
    return out;
}

//: The caller's roles IN `tenant`, stripped. Empty means NOT A MEMBER.
//
// S11: the Basic path used to take the union of every tenant's groups, so a
// user who was `administrators` in tenant A and an ordinary member of B was
// tenant_admin in B. Roles are per tenant; never a union.
inline std::vector<std::string>
rolesInTenant(const std::map<std::string, std::vector<std::string>>& byTenant,
              const std::string& tenant) {
    if (tenant.empty()) return {};
    auto it = byTenant.find(tenant);
    if (it == byTenant.end()) return {};
    return stripReservedDirectoryRoles(it->second);
}

//: Names the bridge's role API (which writes the core's user_roles) refuses to
//: touch: the reserved directory names plus the two directory groups the doors
//: alias INTO core-only roles. Writing any of these into user_roles is a grant
//: the directory never made.
inline bool isRoleApiReservedName(const std::string& name) {
    if (isReservedDirectoryRole(name)) return true;
    const std::string n = normaliseRoleName(name);
    return n == "administrators" || n == "erasure_admins";
}

//: The ONE base a tenant door may search for roles, or empty to refuse.
//
// Returns empty when the configured tenant base is missing or equal to the
// directory root. Both are refusals rather than fallbacks: a root search is the
// defect this policy exists to stop, and "just this once" is how it came back.
//
// SUBTREE scope from ou=tenants already covers every ou=<tenant> beneath it,
// which is what the old widening list of bases was reaching for by accident —
// while also reaching ou=groups, ou=Roles, ou=users and the root itself.
inline std::string roleSearchBase(const std::string& tenant_base,
                                  const std::string& ldap_domain) {
    if (tenant_base.empty()) return std::string();
    if (!ldap_domain.empty() && tenant_base == ldap_domain) return std::string();
    return tenant_base;
}

//: The base a deployment with no explicit tenant_base should use.
//
// Never the directory root. The old default WAS the root, which turned every
// tenant-scoped search into a whole-directory one without anyone choosing it.
inline std::string defaultTenantBase(const std::string& ldap_domain) {
    if (ldap_domain.empty()) return std::string();
    return "ou=tenants," + ldap_domain;
}

//: True when `base` sits inside the tenant subtree — the property every role
//: search must satisfy. Case-insensitive on the attribute names, because
//: directories are.
inline bool isWithinTenantScope(const std::string& base, const std::string& tenant_base) {
    if (base.empty() || tenant_base.empty()) return false;
    auto lower = [](std::string s) {
        std::transform(s.begin(), s.end(), s.begin(),
                       [](unsigned char c) { return static_cast<char>(::tolower(c)); });
        return s;
    };
    const std::string b = lower(base);
    const std::string t = lower(tenant_base);
    if (b.size() < t.size()) return false;
    // Either the tenant base itself, or something beneath it.
    return b == t || b.compare(b.size() - t.size(), t.size(), t) == 0;
}

}  // namespace tenant_roles
}  // namespace fileengine
