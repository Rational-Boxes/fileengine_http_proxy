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

#define LDAP_DEPRECATED 1

#include "ldap_authenticator.h"
#include "tenant_role_policy.h"
#include "utils.h"  // For logging functions
#include <iostream>
#include <algorithm>
#include <stdexcept>
#include <cctype>
#include <ldap.h>

namespace webdav {

LDAPAuthenticator::LDAPAuthenticator(
    const std::string& ldap_endpoint,
    const std::string& ldap_domain,
    const std::string& bind_dn,
    const std::string& bind_password,
    const std::string& tenant_base,
    const std::string& user_base,
    const std::string& replica_endpoint,
    double failover_cooldown_s)
    : ldap_endpoint_(ldap_endpoint),
      ldap_domain_(ldap_domain),
      bind_dn_(bind_dn),
      bind_password_(bind_password),
      // NEVER the directory root. An empty tenant_base used to fall back to
      // ldap_domain, which turned every tenant-scoped search into a
      // whole-directory one — including the role search below. Deriving
      // ou=tenants here keeps an unconfigured deployment inside tenant scope
      // instead of quietly outside it.
      tenant_base_(tenant_base.empty()
                       ? fileengine::tenant_roles::defaultTenantBase(ldap_domain)
                       : tenant_base),
      user_base_(user_base.empty() ? ldap_domain : user_base),
      replica_endpoint_(replica_endpoint),
      breaker_(failover_cooldown_s) {
}

LDAPAuthenticator::~LDAPAuthenticator() {
}

namespace {

// RFC 4515 filter-value escaping. Login names (uid or email) are user-supplied,
// so they must never be concatenated raw into a search filter (LDAP injection).
std::string escapeLdapFilterValue(const std::string& in) {
    std::string out;
    out.reserve(in.size());
    for (char c : in) {
        switch (c) {
            case '*':  out += "\\2a"; break;
            case '(':  out += "\\28"; break;
            case ')':  out += "\\29"; break;
            case '\\': out += "\\5c"; break;
            case '\0': out += "\\00"; break;
            default:   out += c;
        }
    }
    return out;
}

// Pull the uid out of a DN like "uid=alice,ou=users,...". Empty if absent.
std::string uidFromDN(const std::string& dn) {
    size_t pos = dn.find("uid=");
    if (pos == std::string::npos) return "";
    pos += 4;
    size_t end = dn.find(',', pos);
    return dn.substr(pos, end == std::string::npos ? std::string::npos : end - pos);
}

// Given a group DN that sits under the tenant base, return the tenant it belongs
// to: the ou= component immediately above the tenant base. For example, with a
// tenant_base of "ou=tenants,dc=example,dc=com" and a group DN of
// "cn=administrators,ou=acme,ou=tenants,dc=example,dc=com" this returns "acme".
// Empty if the DN is not under the tenant base.
std::string tenantFromGroupDN(const std::string& dn, const std::string& tenant_base) {
    if (tenant_base.empty()) return "";
    std::string suffix = "," + tenant_base;
    size_t pos = dn.find(suffix);
    if (pos == std::string::npos) return "";
    std::string head = dn.substr(0, pos);  // e.g. "cn=administrators,ou=acme"
    size_t oupos = head.rfind("ou=");
    if (oupos == std::string::npos) return "";
    return head.substr(oupos + 3);
}

}  // namespace

UserInfo LDAPAuthenticator::authenticateUser(const std::string& username, const std::string& password) {
    std::lock_guard<std::mutex> lock(ldap_mutex_);
    webdav::debugLog("LDAPAuthenticator::authenticateUser: Starting authentication for user: " + username);

    LDAP* ld = connectToLDAP();
    if (!ld) {
        webdav::errorLog("LDAPAuthenticator::authenticateUser: Failed to connect to LDAP server");
        return { "", "", {}, "", false };
    }

    // First, try to bind with the user's credentials
    std::string user_dn;
    LDAPMessage* result = nullptr;

    // Search for the user's DN by EITHER their uid or their email address, so
    // the login form accepts either form of identifier.
    std::string esc = escapeLdapFilterValue(username);
    std::string search_filter = "(|(uid=" + esc + ")(mail=" + esc + "))";
    webdav::debugLog("LDAPAuthenticator::authenticateUser: Searching for user with base: " + user_base_ + " and filter: " + search_filter);

    int ldap_result = ldap_search_s(
        ld,
        user_base_.c_str(),  // Use the configured user base
        LDAP_SCOPE_SUBTREE,
        search_filter.c_str(),
        nullptr,
        false,
        &result
    );

    if (ldap_result != LDAP_SUCCESS) {
        webdav::errorLog("LDAPAuthenticator::authenticateUser: LDAP search failed: " + std::string(ldap_err2string(ldap_result)));
        webdav::errorLog("LDAPAuthenticator::authenticateUser: Search base: " + user_base_ + ", Filter: " + search_filter);
        ldap_unbind_ext_s(ld, nullptr, nullptr);
        return { "", "", {}, "", false };
    }

    int count = ldap_count_entries(ld, result);
    if (count != 1) {
        webdav::errorLog("LDAPAuthenticator::authenticateUser: User not found or multiple entries found (count: " + std::to_string(count) + ")");
        ldap_msgfree(result);
        ldap_unbind_ext_s(ld, nullptr, nullptr);
        return { "", "", {}, "", false };
    }

    LDAPMessage* entry = ldap_first_entry(ld, result);
    if (!entry) {
        webdav::errorLog("LDAPAuthenticator::authenticateUser: Failed to get LDAP entry");
        ldap_msgfree(result);
        ldap_unbind_ext_s(ld, nullptr, nullptr);
        return { "", "", {}, "", false };
    }

    char* dn = ldap_get_dn(ld, entry);
    if (!dn) {
        webdav::errorLog("LDAPAuthenticator::authenticateUser: Failed to get DN");
        ldap_msgfree(result);
        ldap_unbind_ext_s(ld, nullptr, nullptr);
        return { "", "", {}, "", false };
    }

    user_dn = std::string(dn);
    ldap_memfree(dn);
    webdav::debugLog("LDAPAuthenticator::authenticateUser: Found user DN: " + user_dn);

    // Reject empty passwords BEFORE binding: an LDAP simple bind with a valid DN
    // and a zero-length password is an *unauthenticated bind* that most servers
    // answer with LDAP_SUCCESS — an auth bypass. (Security review C2.)
    if (password.empty()) {
        webdav::errorLog("LDAPAuthenticator::authenticateUser: rejecting empty password (unauthenticated-bind guard)");
        ldap_msgfree(result);
        ldap_unbind_ext_s(ld, nullptr, nullptr);
        return { "", "", {}, "", false };
    }

    // Now try to bind with the user's DN and provided password
    struct berval cred;
    cred.bv_val = const_cast<char*>(password.c_str());
    cred.bv_len = password.length();

    ldap_result = ldap_sasl_bind_s(
        ld,
        user_dn.c_str(),
        LDAP_SASL_SIMPLE,
        &cred,
        nullptr,
        nullptr,
        nullptr
    );

    if (ldap_result != LDAP_SUCCESS) {
        webdav::errorLog("LDAPAuthenticator::authenticateUser: User authentication failed: " + std::string(ldap_err2string(ldap_result)));
        ldap_msgfree(result);
        ldap_unbind_ext_s(ld, nullptr, nullptr);
        return { "", "", {}, "", false };
    }
    webdav::debugLog("LDAPAuthenticator::authenticateUser: User password authentication successful");

    // Authentication successful, now get user info
    // We need to search for the user again to get their roles
    UserInfo user_info;
    user_info.dn = user_dn;
    // The login name may have been an email; resolve the canonical uid from the
    // matched entry so the gRPC identity is the uid regardless of login form.
    std::string resolved_uid;
    berval** uid_vals = ldap_get_values_len(ld, entry, "uid");
    if (uid_vals) {
        if (uid_vals[0]) resolved_uid.assign(uid_vals[0]->bv_val, uid_vals[0]->bv_len);
        ldap_value_free_len(uid_vals);
    }
    if (resolved_uid.empty()) resolved_uid = uidFromDN(user_dn);
    if (resolved_uid.empty()) resolved_uid = username;
    user_info.user_id = resolved_uid;
    user_info.tenant = extractTenantFromUserDN(user_dn);
    webdav::debugLog("LDAPAuthenticator::authenticateUser: Extracting roles for user from groups...");

    // Perform group search with admin credentials to ensure proper permissions
    // The user connection may not have permission to search for group memberships
    LDAP* admin_ld = connectToLDAP();  // Connect with admin credentials
    if (admin_ld) {
        user_info.roles = extractRolesFromGroups(admin_ld, user_dn);  // Extract roles from groups
        ldap_unbind_ext_s(admin_ld, nullptr, nullptr);  // Clean up admin connection
    } else {
        webdav::errorLog("LDAPAuthenticator::authenticateUser: Failed to create admin connection for role extraction, assigning default 'users' role");
        user_info.roles.push_back("users");  // Fallback to default role
    }

    user_info.authenticated = true;

    webdav::debugLog("LDAPAuthenticator::authenticateUser: User authenticated: " + username + " with " + std::to_string(user_info.roles.size()) + " roles");
    for (size_t i = 0; i < user_info.roles.size(); ++i) {
        webdav::debugLog("LDAPAuthenticator::authenticateUser:   Role " + std::to_string(i+1) + ": " + user_info.roles[i]);
    }

    ldap_msgfree(result);
    ldap_unbind_ext_s(ld, nullptr, nullptr);
    webdav::debugLog("LDAPAuthenticator::authenticateUser: Completed authentication for user: " + username);
    return user_info;
}

LDAP* LDAPAuthenticator::connectToLDAP() {
    // No replica configured -> master only (unchanged behavior).
    if (replica_endpoint_.empty()) {
        return connectToEndpoint(ldap_endpoint_);
    }
    // Master-preferred with read-only replica fallback (REPLICATION_FAILOVER.md).
    // Access to breaker_ is serialized by ldap_mutex_ (held by the public callers).
    if (breaker_.shouldTryPrimary()) {
        LDAP* ld = connectToEndpoint(ldap_endpoint_);
        if (ld) {
            breaker_.reset();
            return ld;
        }
        breaker_.trip();
        std::cerr << "LDAP master unreachable; failing over to read-only replica: "
                  << replica_endpoint_ << std::endl;
    }
    return connectToEndpoint(replica_endpoint_);
}

LDAP* LDAPAuthenticator::connectToEndpoint(const std::string& endpoint) {
    LDAP* ld = nullptr;
    int version = LDAP_VERSION3;

    int rc = ldap_initialize(&ld, endpoint.c_str());
    if (rc != LDAP_SUCCESS) {
        std::cerr << "Failed to initialize LDAP connection: " << ldap_err2string(rc) << std::endl;
        return nullptr;
    }

    ldap_set_option(ld, LDAP_OPT_PROTOCOL_VERSION, &version);

    // Bind with service account
    struct berval cred;
    cred.bv_val = const_cast<char*>(bind_password_.c_str());
    cred.bv_len = bind_password_.length();

    rc = ldap_sasl_bind_s(
        ld,
        bind_dn_.c_str(),
        LDAP_SASL_SIMPLE,
        &cred,
        nullptr,
        nullptr,
        nullptr
    );

    if (rc != LDAP_SUCCESS) {
        std::cerr << "Failed to bind to LDAP server: " << ldap_err2string(rc) << std::endl;
        ldap_unbind_ext_s(ld, nullptr, nullptr);
        return nullptr;
    }

    return ld;
}

UserInfo LDAPAuthenticator::searchUser(LDAP* ld, const std::string& username) {
    return searchUserByFilter(ld, "(uid=" + escapeLdapFilterValue(username) + ")", username);
}

UserInfo LDAPAuthenticator::searchUserByFilter(LDAP* ld, const std::string& search_filter,
                                               const std::string& display_id) {
    LDAPMessage* result = nullptr;

    webdav::debugLog("LDAPAuthenticator::searchUserByFilter: base: " + user_base_ + " filter: " + search_filter);

    int ldap_result = ldap_search_s(
        ld,
        user_base_.c_str(),  // Use the configured user base
        LDAP_SCOPE_SUBTREE,
        search_filter.c_str(),
        nullptr,
        false,
        &result
    );

    if (ldap_result != LDAP_SUCCESS) {
        webdav::errorLog("LDAPAuthenticator::searchUserByFilter: search failed: " + std::string(ldap_err2string(ldap_result)));
        return { "", "", {}, "", false };
    }

    int count = ldap_count_entries(ld, result);
    if (count != 1) {
        webdav::errorLog("LDAPAuthenticator::searchUserByFilter: user '" + display_id +
                         "' not found or ambiguous (count: " + std::to_string(count) + ")");
        ldap_msgfree(result);
        return { "", "", {}, "", false };
    }

    LDAPMessage* entry = ldap_first_entry(ld, result);
    if (!entry) {
        webdav::errorLog("LDAPAuthenticator::searchUserByFilter: failed to get LDAP entry");
        ldap_msgfree(result);
        return { "", "", {}, "", false };
    }

    char* dn = ldap_get_dn(ld, entry);
    if (!dn) {
        webdav::errorLog("LDAPAuthenticator::searchUserByFilter: failed to get DN");
        ldap_msgfree(result);
        return { "", "", {}, "", false };
    }

    UserInfo user_info;
    user_info.dn = std::string(dn);

    // The real uid must be the gRPC identity, not the lookup key (which may be an
    // email). Prefer the uid attribute, fall back to the DN, then display_id.
    std::string uid;
    berval** uid_vals = ldap_get_values_len(ld, entry, "uid");
    if (uid_vals != nullptr) {
        if (uid_vals[0] != nullptr) uid.assign(uid_vals[0]->bv_val, uid_vals[0]->bv_len);
        ldap_value_free_len(uid_vals);
    }
    if (uid.empty()) uid = uidFromDN(user_info.dn);
    if (uid.empty()) uid = display_id;
    user_info.user_id = uid;
    user_info.tenant = extractTenantFromUserDN(user_info.dn);

    webdav::debugLog("LDAPAuthenticator::searchUserByFilter: found uid '" + user_info.user_id +
                     "' DN '" + user_info.dn + "'");

    // Extract roles from groups the user belongs to
    user_info.roles = extractRolesFromGroups(ld, user_info.dn);
    user_info.authenticated = false; // Will be set by caller

    ldap_memfree(dn);
    ldap_msgfree(result);

    return user_info;
}

UserInfo LDAPAuthenticator::getUserInfoByEmail(const std::string& email) {
    std::lock_guard<std::mutex> lock(ldap_mutex_);

    LDAP* ld = connectToLDAP();
    if (!ld) {
        webdav::errorLog("LDAPAuthenticator::getUserInfoByEmail: failed to connect to LDAP");
        return { "", "", {}, "", false };
    }

    UserInfo user_info = searchUserByFilter(ld, "(mail=" + escapeLdapFilterValue(email) + ")", email);
    user_info.authenticated = !user_info.user_id.empty();

    ldap_unbind_ext_s(ld, nullptr, nullptr);
    return user_info;
}

std::vector<std::string> LDAPAuthenticator::getTenantsForUser(const std::string& username) {
    std::lock_guard<std::mutex> lock(ldap_mutex_);
    webdav::debugLog("LDAPAuthenticator::getTenantsForUser: resolving tenants for user: " + username);

    std::vector<std::string> tenants;

    LDAP* ld = connectToLDAP();
    if (!ld) {
        webdav::errorLog("LDAPAuthenticator::getTenantsForUser: failed to connect to LDAP");
        return tenants;
    }

    // 1. Resolve the user's DN (accept either uid or email as the login name).
    std::string esc = escapeLdapFilterValue(username);
    std::string user_filter = "(|(uid=" + esc + ")(mail=" + esc + "))";
    LDAPMessage* result = nullptr;
    int rc = ldap_search_s(ld, user_base_.c_str(), LDAP_SCOPE_SUBTREE,
                           user_filter.c_str(), nullptr, false, &result);
    if (rc != LDAP_SUCCESS || ldap_count_entries(ld, result) != 1) {
        webdav::errorLog("LDAPAuthenticator::getTenantsForUser: user not found or ambiguous: " + username);
        if (result) ldap_msgfree(result);
        ldap_unbind_ext_s(ld, nullptr, nullptr);
        return tenants;
    }

    LDAPMessage* entry = ldap_first_entry(ld, result);
    char* dn = entry ? ldap_get_dn(ld, entry) : nullptr;
    std::string user_dn = dn ? std::string(dn) : "";
    std::string uid = uidFromDN(user_dn);
    if (dn) ldap_memfree(dn);
    ldap_msgfree(result);
    result = nullptr;

    if (user_dn.empty()) {
        webdav::errorLog("LDAPAuthenticator::getTenantsForUser: could not resolve DN for user: " + username);
        ldap_unbind_ext_s(ld, nullptr, nullptr);
        return tenants;
    }

    // 2. Find every group under the tenant base the user is a member of, and map
    // each matched group DN back to its owning tenant. The DN comes from the
    // directory, but it is still a filter VALUE: a DN carrying an escaped
    // comma (a backslash) or a '*' would otherwise be misread.
    const std::string edn = escapeLdapFilterValue(user_dn);
    std::string member_filter = "(|(member=" + edn + ")(uniqueMember=" + edn + ")"
                                "(memberUid=" + escapeLdapFilterValue(uid.empty() ? username : uid) + "))";
    rc = ldap_search_s(ld, tenant_base_.c_str(), LDAP_SCOPE_SUBTREE,
                       member_filter.c_str(), nullptr, false, &result);
    if (rc == LDAP_SUCCESS) {
        for (LDAPMessage* e = ldap_first_entry(ld, result); e != nullptr; e = ldap_next_entry(ld, e)) {
            char* gdn = ldap_get_dn(ld, e);
            if (!gdn) continue;
            std::string tenant = tenantFromGroupDN(std::string(gdn), tenant_base_);
            ldap_memfree(gdn);
            if (tenant.empty()) continue;
            if (std::find(tenants.begin(), tenants.end(), tenant) == tenants.end()) {
                tenants.push_back(tenant);
            }
        }
        ldap_msgfree(result);
    } else {
        webdav::debugLog("LDAPAuthenticator::getTenantsForUser: tenant group search failed: " +
                         std::string(ldap_err2string(rc)));
        if (result) ldap_msgfree(result);
    }

    ldap_unbind_ext_s(ld, nullptr, nullptr);

    std::sort(tenants.begin(), tenants.end());
    webdav::debugLog("LDAPAuthenticator::getTenantsForUser: found " + std::to_string(tenants.size()) +
                     " tenant(s) for user: " + username);
    return tenants;
}

std::vector<std::string> LDAPAuthenticator::searchUsers(const std::string& prefix, int limit) {
    std::lock_guard<std::mutex> lock(ldap_mutex_);

    // Cap the result set so an empty/short prefix can't drag the whole directory
    // across the wire. The caller's limit narrows it further.
    const int kMaxResults = 50;
    int cap = (limit > 0 && limit < kMaxResults) ? limit : kMaxResults;

    std::vector<std::string> uids;

    LDAP* ld = connectToLDAP();
    if (!ld) {
        webdav::errorLog("LDAPAuthenticator::searchUsers: failed to connect to LDAP");
        return uids;
    }

    // Prefix (substring-initial) match across uid, cn, and mail. The prefix is
    // escaped, then a single trailing '*' is appended so it stays a prefix match
    // and the user can't inject their own wildcards.
    std::string esc = escapeLdapFilterValue(prefix);
    std::string filter = "(&(objectClass=person)(|(uid=" + esc + "*)(cn=" + esc +
                         "*)(mail=" + esc + "*)))";
    webdav::debugLog("LDAPAuthenticator::searchUsers: base: " + user_base_ + " filter: " + filter);

    const char* attrs[] = {"uid", nullptr};
    LDAPMessage* result = nullptr;
    int rc = ldap_search_s(ld, user_base_.c_str(), LDAP_SCOPE_SUBTREE,
                           filter.c_str(), const_cast<char**>(attrs), false, &result);
    if (rc != LDAP_SUCCESS) {
        webdav::errorLog("LDAPAuthenticator::searchUsers: search failed: " +
                         std::string(ldap_err2string(rc)));
        if (result) ldap_msgfree(result);
        ldap_unbind_ext_s(ld, nullptr, nullptr);
        return uids;
    }

    for (LDAPMessage* e = ldap_first_entry(ld, result);
         e != nullptr && static_cast<int>(uids.size()) < cap;
         e = ldap_next_entry(ld, e)) {
        std::string uid;
        berval** vals = ldap_get_values_len(ld, e, "uid");
        if (vals != nullptr) {
            if (vals[0] != nullptr) uid.assign(vals[0]->bv_val, vals[0]->bv_len);
            ldap_value_free_len(vals);
        }
        if (uid.empty()) {
            char* dn = ldap_get_dn(ld, e);
            if (dn) { uid = uidFromDN(std::string(dn)); ldap_memfree(dn); }
        }
        if (uid.empty()) continue;
        if (std::find(uids.begin(), uids.end(), uid) == uids.end()) uids.push_back(uid);
    }
    ldap_msgfree(result);
    ldap_unbind_ext_s(ld, nullptr, nullptr);

    std::sort(uids.begin(), uids.end());
    webdav::debugLog("LDAPAuthenticator::searchUsers: found " + std::to_string(uids.size()) +
                     " user(s) for prefix: '" + prefix + "'");
    return uids;
}

std::vector<std::string> LDAPAuthenticator::searchRoles(const std::string& tenant,
                                                        const std::string& prefix, int limit) {
    std::lock_guard<std::mutex> lock(ldap_mutex_);

    const int kMaxResults = 100;
    int cap = (limit > 0 && limit < kMaxResults) ? limit : kMaxResults;

    std::vector<std::string> roles;

    // Roles are groupOfNames under the tenant's own subtree
    // (ou=<tenant>,<tenant_base_>). Scope strictly to that subtree so one tenant's
    // ACL editor never sees another tenant's role names.
    if (tenant.empty() || tenant_base_.empty()) {
        webdav::errorLog("LDAPAuthenticator::searchRoles: no tenant/tenant_base configured");
        return roles;
    }
    std::string base = "ou=" + tenant + "," + tenant_base_;

    LDAP* ld = connectToLDAP();
    if (!ld) {
        webdav::errorLog("LDAPAuthenticator::searchRoles: failed to connect to LDAP");
        return roles;
    }

    // Prefix (substring-initial) match on cn; prefix escaped + a single trailing
    // '*' so the user can't inject wildcards.
    std::string esc = escapeLdapFilterValue(prefix);
    std::string filter = "(&(objectClass=groupOfNames)(cn=" + esc + "*))";
    webdav::debugLog("LDAPAuthenticator::searchRoles: base: " + base + " filter: " + filter);

    const char* attrs[] = {"cn", nullptr};
    LDAPMessage* result = nullptr;
    int rc = ldap_search_s(ld, base.c_str(), LDAP_SCOPE_SUBTREE,
                           filter.c_str(), const_cast<char**>(attrs), false, &result);
    if (rc != LDAP_SUCCESS) {
        // NO_SUCH_OBJECT just means the tenant has no roles subtree yet — not fatal.
        if (rc != LDAP_NO_SUCH_OBJECT) {
            webdav::errorLog("LDAPAuthenticator::searchRoles: search failed: " +
                             std::string(ldap_err2string(rc)));
        }
        if (result) ldap_msgfree(result);
        ldap_unbind_ext_s(ld, nullptr, nullptr);
        return roles;
    }

    for (LDAPMessage* e = ldap_first_entry(ld, result);
         e != nullptr && static_cast<int>(roles.size()) < cap;
         e = ldap_next_entry(ld, e)) {
        berval** vals = ldap_get_values_len(ld, e, "cn");
        if (vals != nullptr) {
            if (vals[0] != nullptr) {
                std::string cn(vals[0]->bv_val, vals[0]->bv_len);
                if (!cn.empty() && std::find(roles.begin(), roles.end(), cn) == roles.end()) {
                    roles.push_back(cn);
                }
            }
            ldap_value_free_len(vals);
        }
    }
    ldap_msgfree(result);
    ldap_unbind_ext_s(ld, nullptr, nullptr);

    std::sort(roles.begin(), roles.end());
    webdav::debugLog("LDAPAuthenticator::searchRoles: found " + std::to_string(roles.size()) +
                     " role(s) for prefix: '" + prefix + "' in tenant: '" + tenant + "'");
    return roles;
}

std::map<std::string, std::vector<std::string>>
LDAPAuthenticator::getRolesByTenant(const std::string& username) {
    std::lock_guard<std::mutex> lock(ldap_mutex_);
    std::map<std::string, std::vector<std::string>> byTenant;

    LDAP* ld = connectToLDAP();
    if (!ld) {
        webdav::errorLog("LDAPAuthenticator::getRolesByTenant: failed to connect to LDAP");
        return byTenant;
    }

    // Resolve the user's DN (accept uid or mail).
    std::string esc = escapeLdapFilterValue(username);
    std::string filter = "(|(uid=" + esc + ")(mail=" + esc + "))";
    LDAPMessage* result = nullptr;
    int rc = ldap_search_s(ld, user_base_.c_str(), LDAP_SCOPE_SUBTREE,
                           filter.c_str(), nullptr, false, &result);
    if (rc != LDAP_SUCCESS || ldap_count_entries(ld, result) != 1) {
        if (result) ldap_msgfree(result);
        ldap_unbind_ext_s(ld, nullptr, nullptr);
        return byTenant;
    }
    LDAPMessage* entry = ldap_first_entry(ld, result);
    char* dnc = entry ? ldap_get_dn(ld, entry) : nullptr;
    std::string user_dn = dnc ? std::string(dnc) : "";
    if (dnc) ldap_memfree(dnc);
    ldap_msgfree(result);
    if (user_dn.empty()) {
        ldap_unbind_ext_s(ld, nullptr, nullptr);
        return byTenant;
    }

    // Every groupOfNames the user is a member of, under the tenant base. Bucket
    // the role (cn) by the tenant parsed from each group's DN.
    std::string gfilter = "(&(objectClass=groupOfNames)(member=" + escapeLdapFilterValue(user_dn) + "))";
    LDAPMessage* groups = nullptr;
    const char* attrs[] = {"cn", nullptr};
    rc = ldap_search_s(ld, tenant_base_.c_str(), LDAP_SCOPE_SUBTREE,
                       gfilter.c_str(), const_cast<char**>(attrs), false, &groups);
    if (rc == LDAP_SUCCESS) {
        for (LDAPMessage* g = ldap_first_entry(ld, groups); g != nullptr;
             g = ldap_next_entry(ld, g)) {
            char* gdnc = ldap_get_dn(ld, g);
            std::string gdn = gdnc ? std::string(gdnc) : "";
            if (gdnc) ldap_memfree(gdnc);
            std::string tenant = tenantFromGroupDN(gdn, tenant_base_);
            if (tenant.empty()) continue;

            std::string role;
            berval** cnv = ldap_get_values_len(ld, g, "cn");
            if (cnv) {
                if (cnv[0]) role.assign(cnv[0]->bv_val, cnv[0]->bv_len);
                ldap_value_free_len(cnv);
            }
            if (role.empty()) continue;
            if (fileengine::tenant_roles::isReservedDirectoryRole(role)) {
                webdav::warnLog("LDAPAuthenticator::getRolesByTenant: REFUSED reserved role '" +
                                role + "' held by '" + username + "' in tenant '" + tenant +
                                "' (" + gdn + ") — a tenant's directory cannot confer it");
            }
            auto& v = byTenant[tenant];
            if (std::find(v.begin(), v.end(), role) == v.end()) v.push_back(role);
        }
    }
    if (groups) ldap_msgfree(groups);
    ldap_unbind_ext_s(ld, nullptr, nullptr);

    // S1 (PLAN_security_and_function_gaps.md): this map is what mintJwt signs,
    // and it used to copy every group cn verbatim — so a tenant admin who made a
    // `system_admin` group in their own tenant and joined it was minted
    // break-glass. Reserved names are dropped here, and a tenant held ONLY
    // through reserved groups is not a membership. The derived tenant_admin /
    // erasure_admin are added later from administrators / erasure_admins
    // (effectiveRoles), never carried in the token.
    byTenant = fileengine::tenant_roles::stripReservedByTenant(byTenant);
    for (auto& kv : byTenant) std::sort(kv.second.begin(), kv.second.end());
    webdav::debugLog("LDAPAuthenticator::getRolesByTenant: '" + username + "' has roles in " +
                     std::to_string(byTenant.size()) + " tenant(s)");
    return byTenant;
}

std::string LDAPAuthenticator::extractTenantFromUserDN(const std::string& user_dn) {
    // Example: if user DN is "uid=john,ou=users,ou=tenant1,dc=example,dc=com"
    // we want to extract "tenant1" from the ou=tenant1 part
    
    size_t pos = user_dn.find(",ou=");
    if (pos != std::string::npos) {
        pos += 4; // Skip ",ou="
        size_t end_pos = user_dn.find(",", pos);
        if (end_pos != std::string::npos) {
            std::string org_unit = user_dn.substr(pos, end_pos - pos);
            
            // If the org unit contains a hyphen, only take the part before it
            size_t hyphen_pos = org_unit.find("-");
            if (hyphen_pos != std::string::npos) {
                return org_unit.substr(0, hyphen_pos);
            }
            
            return org_unit;
        }
    }
    
    // Default to empty tenant if not found
    return "";
}

// Tenant-context roles, filtered. THE ONLY ENTRY POINT.
std::vector<std::string> LDAPAuthenticator::extractRolesFromGroups(LDAP* ld, const std::string& user_dn) {
    std::vector<std::string> roles = collectTenantGroupRoles(ld, user_dn);

    // DEPLOYMENT_MANAGEMENT_INTERFACE.md §6.2 asks for two independent things:
    // the search must not reach outside tenant scope (done in the collector, at
    // the base list), and a name in the deployment namespace must be refused
    // "regardless of which base returned them". Both, because the first depends
    // on directory LAYOUT and layout is configuration — a system_* group moved
    // into a tenant OU by mistake, or a tenant OU created above one, puts it
    // back inside a base this code is entitled to search.
    //
    // Matching the PREFIX rather than a list of known names mirrors
    // admin_master_control/src/admin_master_control/roles.py: a role that
    // reaches the directory before it reaches any code must still be refused,
    // not welcomed for as long as the list lags.
    std::vector<std::string> kept;
    kept.reserve(roles.size());
    for (const std::string& r : roles) {
        if (fileengine::tenant_roles::isDeploymentRole(r)) {
            webdav::warnLog("LDAPAuthenticator::extractRolesFromGroups: REFUSED deployment "
                            "role '" + r + "' found in tenant scope for " + user_dn +
                            " — deployment roles are resolved by the system administration "
                            "tier, never by a tenant door");
            continue;
        }
        kept.push_back(r);
    }
    return kept;
}

std::vector<std::string> LDAPAuthenticator::collectTenantGroupRoles(LDAP* ld, const std::string& user_dn) {
    std::vector<std::string> roles;

    // Search for groupOfNames entities the user belongs to
    // Using member attribute to find groups that contain this user
    std::string search_filter = "(&(objectClass=groupOfNames)(member=" + escapeLdapFilterValue(user_dn) + "))";
    webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Starting group search for user: " + std::string(user_dn));
    webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Tenant base: '" + tenant_base_ + "'");
    webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: LDAP domain: '" + ldap_domain_ + "'");

    // TENANT CONTEXT SEARCHES TENANT OUs AND NOTHING ELSE.
    //
    // This used to be a widening list: the tenant base, then the DIRECTORY ROOT,
    // then ou=groups, ou=Group, ou=Roles, ou=role, ou=tenants and ou=users
    // beneath it — and the loop did not stop at the first base that answered, it
    // UNIONED them. So every groupOfNames anywhere in the directory naming this
    // user became a role of theirs in tenant context.
    //
    // (DEPLOYMENT_MANAGEMENT_INTERFACE.md §6.2 describes this as breaking at the
    // first successful base, which would make the outcome depend on search
    // ordering. Reading the loop, it does not break — so the root was not
    // sometimes reached, it was always reached. The document is being corrected
    // alongside this change.)
    //
    // That is the same shape as the defect fixed in 1.9.17, and it is what makes
    // a group OUTSIDE tenant scope dangerous: the deployment-tier roles
    // (system_*) are defined outside ou=tenants precisely so they are not a
    // tenant's business, and this search walked straight over them.
    //
    // So: one base, the tenant subtree. SUBTREE scope already covers every
    // ou=<tenant> beneath it, which is what the widening list was reaching for
    // by accident. Global groups outside ou=tenants belong to the deployment
    // tier and are resolved by admin_master_control, never here.
    std::vector<std::string> possible_bases;
    const std::string scoped = fileengine::tenant_roles::roleSearchBase(tenant_base_, ldap_domain_);
    if (!scoped.empty()) {
        possible_bases.push_back(scoped);
    } else {
        // Refusing is right. A tenant_base equal to the directory root is the
        // misconfiguration this whole change exists to stop, and searching it
        // "just this once" would reintroduce the union above.
        webdav::warnLog("LDAPAuthenticator::extractRolesFromGroups: REFUSING to resolve "
                        "roles — tenant base is unset or equals the directory root ('" +
                        tenant_base_ + "'). Set FILEENGINE_LDAP_TENANT_BASE to "
                        "ou=tenants," + ldap_domain_);
        return roles;
    }

    LDAPMessage* result = nullptr;
    int ldap_result = LDAP_NO_SUCH_OBJECT; // Initialize to error state

    // Try each possible base until we find groups or exhaust options
    for (const std::string& search_base : possible_bases) {
        webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Trying search base: '" + search_base + "'");
        webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Using search filter: '" + search_filter + "'");
        webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: About to call ldap_search_s with base: " + search_base + ", filter: " + search_filter);

        ldap_result = ldap_search_s(
            ld,
            search_base.c_str(),
            LDAP_SCOPE_SUBTREE,
            search_filter.c_str(),
            nullptr,
            false,
            &result
        );

        webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: ldap_search_s returned: " + std::to_string(ldap_result) + ", result pointer: " + (result ? "valid" : "NULL"));

        if (ldap_result == LDAP_SUCCESS) {
            webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Group search successful with base: " + search_base);

            // Count entries first to see how many were found
            int total_entries = ldap_count_entries(ld, result);
            webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Total entries found in this base: " + std::to_string(total_entries));

            // Process all entries in this base
            int group_count = 0;
            LDAPMessage* entry = ldap_first_entry(ld, result);
            webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: ldap_first_entry returned: " + std::string(entry ? "valid entry" : "NULL"));

            while (entry != nullptr) {
                group_count++;
                webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Processing entry " + std::to_string(group_count) + " in base " + search_base);

                // Get the DN of this entry for debugging
                char* entry_dn = ldap_get_dn(ld, entry);
                if (entry_dn) {
                    webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Entry DN: " + std::string(entry_dn));
                    ldap_memfree(entry_dn);
                }

                BerElement* ber = nullptr;
                char* attr = ldap_first_attribute(ld, entry, &ber);
                webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: First attribute: " + std::string(attr ? attr : "NULL"));

                // Look for various attributes that might contain the role name
                while (attr != nullptr) {
                    webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Processing attribute: " + std::string(attr));

                    // Check for common role/group name attributes
                    if (strcmp(attr, "cn") == 0 || strcmp(attr, "ou") == 0 || strcmp(attr, "name") == 0 || strcmp(attr, "gid") == 0) {
                        berval** vals = ldap_get_values_len(ld, entry, attr);
                        webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: ldap_get_values_len returned: " + std::string(vals ? "valid values" : "NULL"));

                        if (vals != nullptr) {
                            int val_count = 0;
                            for (int i = 0; vals[i] != nullptr; i++) {
                                val_count++;
                                std::string role_name(vals[i]->bv_val);
                                webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Value " + std::to_string(i) + " for attribute " + std::string(attr) + ": " + role_name);

                                webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Found group with role name: " + role_name);

                                // Convert to lowercase for consistency and add to roles
                                std::transform(role_name.begin(), role_name.end(), role_name.begin(), ::tolower);
                                webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Transformed role name to lowercase: " + role_name);

                                // Only add if not already in the list to avoid duplicates
                                bool found = false;
                                for (const std::string& existing_role : roles) {
                                    if (existing_role == role_name) {
                                        found = true;
                                        webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Role " + role_name + " already exists in roles list");
                                        break;
                                    }
                                }
                                if (!found) {
                                    roles.push_back(role_name);
                                    webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Assigned role: " + role_name + " to user, total roles now: " + std::to_string(roles.size()));
                                } else {
                                    webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Skipped duplicate role: " + role_name);
                                }
                            }
                            webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Processed " + std::to_string(val_count) + " values for attribute " + std::string(attr));
                            ldap_value_free_len(vals);
                        } else {
                            webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: No values found for attribute: " + std::string(attr));
                        }
                    } else {
                        webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Skipping attribute (not in target list): " + std::string(attr));
                    }

                    char* next_attr = ldap_next_attribute(ld, entry, ber);
                    webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Next attribute: " + std::string(next_attr ? next_attr : "NULL"));
                    ldap_memfree(attr);
                    attr = next_attr;
                }

                if (ber != nullptr) {
                    ber_free(ber, 0);
                }

                LDAPMessage* next_entry = ldap_next_entry(ld, entry);
                webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Next entry: " + std::string(next_entry ? "valid" : "NULL"));
                entry = next_entry;
            }

            webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Processed " + std::to_string(group_count) + " group(s) in base " + search_base);

            // Continue to other bases to collect all possible roles
            ldap_msgfree(result);
            result = nullptr; // Reset for next iteration
        } else {
            webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Group search failed with base " + search_base + ": " + std::string(ldap_err2string(ldap_result)));
            if (result) {
                ldap_msgfree(result);
                result = nullptr;
            }
        }
    }

    // If we didn't find any roles from any base, try a broader search
    if (roles.empty()) {
        // Try searching with a more generic filter that might catch different group types
        std::string alt_search_filter = "(member=" + escapeLdapFilterValue(user_dn) + ")";
        webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Trying alternative search with filter: '" + alt_search_filter + "'");

        // Specifically try the known location again with the broader filter
        // The tenant subtree, not a hard-coded "default". This line named
        // ou=default regardless of who was logging in, so a user in another
        // tenant with no roles of their own fell back into default's groups.
        // Same base as the search above, only with the broader filter.
        std::string known_location = tenant_base_;
        webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Trying known location: " + known_location);

        ldap_result = ldap_search_s(
            ld,
            known_location.c_str(),
            LDAP_SCOPE_SUBTREE,
            alt_search_filter.c_str(),
            nullptr,
            false,
            &result
        );

        if (ldap_result == LDAP_SUCCESS) {
            webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Alternative search successful in known location: " + known_location);

            int total_entries = ldap_count_entries(ld, result);
            webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Total entries found in alternative search: " + std::to_string(total_entries));

            int group_count = 0;
            LDAPMessage* entry = ldap_first_entry(ld, result);
            while (entry != nullptr) {
                group_count++;

                // Get the group DN to extract potential role name
                char* group_dn = ldap_get_dn(ld, entry);
                if (group_dn) {
                    std::string group_dn_str(group_dn);
                    webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Processing group DN: " + group_dn_str);

                    // Try to extract role name from DN
                    size_t pos = group_dn_str.find("cn=");
                    if (pos != std::string::npos) {
                        pos += 3; // Skip "cn="
                        size_t end_pos = group_dn_str.find(",", pos);
                        if (end_pos == std::string::npos) {
                            end_pos = group_dn_str.length();
                        }
                        std::string role_name = group_dn_str.substr(pos, end_pos - pos);

                        std::transform(role_name.begin(), role_name.end(), role_name.begin(), ::tolower);

                        // Only add if not already in the list
                        bool found = false;
                        for (const std::string& existing_role : roles) {
                            if (existing_role == role_name) {
                                found = true;
                                break;
                            }
                        }
                        if (!found) {
                            roles.push_back(role_name);
                            webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Assigned role from DN: " + role_name + " to user");
                        }
                    }

                    ldap_memfree(group_dn);
                }

                // Also check attributes as before
                BerElement* ber = nullptr;
                char* attr = ldap_first_attribute(ld, entry, &ber);
                while (attr != nullptr) {
                    if (strcmp(attr, "cn") == 0 || strcmp(attr, "ou") == 0 || strcmp(attr, "name") == 0 || strcmp(attr, "gid") == 0) {
                        berval** vals = ldap_get_values_len(ld, entry, attr);
                        if (vals != nullptr) {
                            for (int i = 0; vals[i] != nullptr; i++) {
                                std::string role_name(vals[i]->bv_val);

                                webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Found group with role name: " + role_name);

                                std::transform(role_name.begin(), role_name.end(), role_name.begin(), ::tolower);

                                bool found = false;
                                for (const std::string& existing_role : roles) {
                                    if (existing_role == role_name) {
                                        found = true;
                                        break;
                                    }
                                }
                                if (!found) {
                                    roles.push_back(role_name);
                                    webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Assigned role: " + role_name + " to user");
                                }
                            }
                            ldap_value_free_len(vals);
                        }
                    }

                    char* next_attr = ldap_next_attribute(ld, entry, ber);
                    ldap_memfree(attr);
                    attr = next_attr;
                }

                if (ber != nullptr) {
                    ber_free(ber, 0);
                }

                entry = ldap_next_entry(ld, entry);
            }

            ldap_msgfree(result);
        } else {
            webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Alternative search failed in known location: " + known_location + ", error: " + std::string(ldap_err2string(ldap_result)));
        }
    }

    // If still no roles found, try a different approach - maybe the groups have different objectClass
    if (roles.empty()) {
        webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: No roles found with groupOfNames, trying groupMembership/uniqueMember approach");

        // Extract username from user_dn (assuming format like "uid=username,ou=...")
        std::string extracted_username = user_dn;
        size_t uid_start = user_dn.find("uid=");
        if (uid_start != std::string::npos) {
            uid_start += 4; // Skip "uid="
            size_t uid_end = user_dn.find(",", uid_start);
            if (uid_end != std::string::npos) {
                extracted_username = user_dn.substr(uid_start, uid_end - uid_start);
            } else {
                extracted_username = user_dn.substr(uid_start);
            }
        }

        // Try searching for groups using member/uniqueMember attribute instead of member
        const std::string edn2 = escapeLdapFilterValue(user_dn);
        std::string alt_search_filter2 = "(|(member=" + edn2 + ")(uniqueMember=" + edn2 + ")(memberUid=" + escapeLdapFilterValue(extracted_username) + "))";
        std::string search_base2 = "ou=default,ou=tenants," + ldap_domain_;

        webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Trying alternative filter: " + alt_search_filter2 + " in base: " + search_base2);

        ldap_result = ldap_search_s(
            ld,
            search_base2.c_str(),
            LDAP_SCOPE_SUBTREE,
            alt_search_filter2.c_str(),
            nullptr,
            false,
            &result
        );

        if (ldap_result == LDAP_SUCCESS) {
            webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Alternative search 2 successful");

            int total_entries = ldap_count_entries(ld, result);
            webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Total entries found in alternative search 2: " + std::to_string(total_entries));

            int group_count = 0;
            LDAPMessage* entry = ldap_first_entry(ld, result);
            while (entry != nullptr) {
                group_count++;

                // Get the group DN to extract potential role name
                char* group_dn = ldap_get_dn(ld, entry);
                if (group_dn) {
                    std::string group_dn_str(group_dn);
                    webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Processing group DN (alt2): " + group_dn_str);

                    // Try to extract role name from DN
                    size_t pos = group_dn_str.find("cn=");
                    if (pos != std::string::npos) {
                        pos += 3; // Skip "cn="
                        size_t end_pos = group_dn_str.find(",", pos);
                        if (end_pos == std::string::npos) {
                            end_pos = group_dn_str.length();
                        }
                        std::string role_name = group_dn_str.substr(pos, end_pos - pos);

                        std::transform(role_name.begin(), role_name.end(), role_name.begin(), ::tolower);

                        // Only add if not already in the list
                        bool found = false;
                        for (const std::string& existing_role : roles) {
                            if (existing_role == role_name) {
                                found = true;
                                break;
                            }
                        }
                        if (!found) {
                            roles.push_back(role_name);
                            webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Assigned role from DN (alt2): " + role_name + " to user");
                        }
                    }

                    ldap_memfree(group_dn);
                }

                // Also check attributes
                BerElement* ber = nullptr;
                char* attr = ldap_first_attribute(ld, entry, &ber);
                while (attr != nullptr) {
                    if (strcmp(attr, "cn") == 0 || strcmp(attr, "ou") == 0 || strcmp(attr, "name") == 0 || strcmp(attr, "gid") == 0) {
                        berval** vals = ldap_get_values_len(ld, entry, attr);
                        if (vals != nullptr) {
                            for (int i = 0; vals[i] != nullptr; i++) {
                                std::string role_name(vals[i]->bv_val);

                                webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Found group with role name (alt2): " + role_name);

                                std::transform(role_name.begin(), role_name.end(), role_name.begin(), ::tolower);

                                bool found = false;
                                for (const std::string& existing_role : roles) {
                                    if (existing_role == role_name) {
                                        found = true;
                                        break;
                                    }
                                }
                                if (!found) {
                                    roles.push_back(role_name);
                                    webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Assigned role (alt2): " + role_name + " to user");
                                }
                            }
                            ldap_value_free_len(vals);
                        }
                    }

                    char* next_attr = ldap_next_attribute(ld, entry, ber);
                    ldap_memfree(attr);
                    attr = next_attr;
                }

                if (ber != nullptr) {
                    ber_free(ber, 0);
                }

                entry = ldap_next_entry(ld, entry);
            }

            ldap_msgfree(result);
        } else {
            webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Alternative search 2 also failed: " + std::string(ldap_err2string(ldap_result)));
        }
    }

    webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Total processed groups for user " + user_dn + ", found " + std::to_string(roles.size()) + " roles");
    for (size_t i = 0; i < roles.size(); ++i) {
        webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups:   Role " + std::to_string(i+1) + ": " + roles[i]);
    }

    // S1: reserved names (system_*, tenant_admin, erasure_admin,
    // accountability_reader) confer nothing from a tenant's directory. Stripped
    // BEFORE the alias mapping below, so the derived tenant_admin/erasure_admin
    // still come from administrators/erasure_admins. (extractRolesFromGroups
    // keeps its own deployment-prefix refusal as a second layer.)
    roles = fileengine::tenant_roles::stripReservedDirectoryRoles(roles);

    // If no specific roles found, assign default 'users' role
    if (roles.empty()) {
        roles.push_back("users");
    }

    // Map the tenant "administrators" group to the tenant-scoped admin role.
    // The core grants admin of THE CALLER'S OWN tenant (root-level create,
    // ACL/role admin, permission bypass) to `tenant_admin`, whose bypass cannot
    // cross tenants (security review H2). The global `system_admin` is NOT
    // granted here, and since S1 a group literally named `system_admin` under a
    // tenant's ou confers nothing either (stripped above). No tenant door
    // confers it.
    if (std::find(roles.begin(), roles.end(), "administrators") != roles.end() &&
        std::find(roles.begin(), roles.end(), "tenant_admin") == roles.end()) {
        roles.push_back("tenant_admin");
        webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: mapped 'administrators' group -> 'tenant_admin' role");
    }

    // Map the tenant "erasure_admins" group to the erasure_admin role — a
    // tenant_admin who may additionally ERASE.
    //
    // Its own group, deliberately NOT implied by "administrators". Erasure is
    // irreversible and exists to discharge a legal obligation, so the population
    // holding it should be small and moving someone into it should be a visible
    // act in the directory. An administrator GRANTS this by managing that
    // group's membership; being an administrator does not confer it.
    //
    // The group name is plural to match "administrators", and distinct from the
    // ROLE name (singular) it maps to, exactly as administrators -> tenant_admin.
    if (std::find(roles.begin(), roles.end(), "erasure_admins") != roles.end() &&
        std::find(roles.begin(), roles.end(), "erasure_admin") == roles.end()) {
        roles.push_back("erasure_admin");
        webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: mapped 'erasure_admins' group -> 'erasure_admin' role");
    }

    return roles;
}

} // namespace webdav
namespace webdav {

namespace {
// One string-valued attribute of an entry ("" when absent).
std::string firstValue(LDAP* ld, LDAPMessage* e, const char* attr) {
    std::string out;
    berval** v = ldap_get_values_len(ld, e, attr);
    if (v) {
        if (v[0]) out.assign(v[0]->bv_val, v[0]->bv_len);
        ldap_value_free_len(v);
    }
    return out;
}
}  // namespace

std::vector<std::string> LDAPAuthenticator::getRoleMembers(const std::string& tenant,
                                                           const std::string& role,
                                                           int limit, bool* truncated) {
    std::lock_guard<std::mutex> lock(ldap_mutex_);
    if (truncated) *truncated = false;
    std::vector<std::string> users;
    const int cap = (limit > 0 && limit <= 1000) ? limit : 1000;
    const std::string group = fileengine::tenant_roles::directoryGroupForRole(role);
    if (tenant.empty() || tenant_base_.empty() || group.empty()) return users;

    LDAP* ld = connectToLDAP();
    if (!ld) {
        webdav::errorLog("LDAPAuthenticator::getRoleMembers: failed to connect to LDAP");
        return users;
    }
    const std::string base = "ou=" + tenant + "," + tenant_base_;
    const std::string filter = "(&(objectClass=groupOfNames)(cn=" + escapeLdapFilterValue(group) + "))";
    const char* gattrs[] = {"member", nullptr};
    LDAPMessage* res = nullptr;
    int rc = ldap_search_s(ld, base.c_str(), LDAP_SCOPE_SUBTREE, filter.c_str(),
                           const_cast<char**>(gattrs), false, &res);
    std::vector<std::string> dns;
    if (rc == LDAP_SUCCESS) {
        for (LDAPMessage* g = ldap_first_entry(ld, res); g; g = ldap_next_entry(ld, g)) {
            berval** v = ldap_get_values_len(ld, g, "member");
            if (!v) continue;
            for (int i = 0; v[i]; ++i) {
                std::string dn(v[i]->bv_val, v[i]->bv_len);
                if (std::find(dns.begin(), dns.end(), dn) == dns.end()) dns.push_back(dn);
            }
            ldap_value_free_len(v);
        }
    } else if (rc != LDAP_NO_SUCH_OBJECT) {
        webdav::errorLog("LDAPAuthenticator::getRoleMembers: search failed: " +
                         std::string(ldap_err2string(rc)));
    }
    if (res) ldap_msgfree(res);

    const char* uattrs[] = {"uid", nullptr};
    for (const std::string& dn : dns) {
        if (!fileengine::tenant_roles::isPersonMemberDN(dn, user_base_, bind_dn_)) continue;
        if (static_cast<int>(users.size()) >= cap) {
            if (truncated) *truncated = true;
            break;
        }
        LDAPMessage* u = nullptr;
        if (ldap_search_s(ld, dn.c_str(), LDAP_SCOPE_BASE, "(objectClass=*)",
                          const_cast<char**>(uattrs), false, &u) == LDAP_SUCCESS) {
            LDAPMessage* e = ldap_first_entry(ld, u);
            const std::string uid = e ? firstValue(ld, e, "uid") : "";
            if (!uid.empty() && std::find(users.begin(), users.end(), uid) == users.end())
                users.push_back(uid);
        }
        if (u) ldap_msgfree(u);
    }
    ldap_unbind_ext_s(ld, nullptr, nullptr);
    std::sort(users.begin(), users.end());
    return users;
}

std::vector<std::string> LDAPAuthenticator::listRoles(const std::string& tenant) {
    std::lock_guard<std::mutex> lock(ldap_mutex_);
    std::vector<std::string> roles;
    if (tenant.empty() || tenant_base_.empty()) return roles;
    LDAP* ld = connectToLDAP();
    if (!ld) {
        webdav::errorLog("LDAPAuthenticator::listRoles: failed to connect to LDAP");
        return roles;
    }
    const std::string base = "ou=" + tenant + "," + tenant_base_;
    const char* attrs[] = {"cn", nullptr};
    LDAPMessage* res = nullptr;
    int rc = ldap_search_s(ld, base.c_str(), LDAP_SCOPE_SUBTREE, "(objectClass=groupOfNames)",
                           const_cast<char**>(attrs), false, &res);
    if (rc == LDAP_SUCCESS) {
        for (LDAPMessage* e = ldap_first_entry(ld, res); e && roles.size() < 1000;
             e = ldap_next_entry(ld, e)) {
            const std::string cn = firstValue(ld, e, "cn");
            if (cn.empty() || fileengine::tenant_roles::isReservedDirectoryRole(cn)) continue;
            if (std::find(roles.begin(), roles.end(), cn) == roles.end()) roles.push_back(cn);
        }
    } else if (rc != LDAP_NO_SUCH_OBJECT) {
        webdav::errorLog("LDAPAuthenticator::listRoles: search failed: " +
                         std::string(ldap_err2string(rc)));
    }
    if (res) ldap_msgfree(res);
    ldap_unbind_ext_s(ld, nullptr, nullptr);
    std::sort(roles.begin(), roles.end());
    return roles;
}

}  // namespace webdav
