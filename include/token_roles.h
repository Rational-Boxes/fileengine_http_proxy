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

// The roles a verified bearer token confers in one tenant.
//
// Header-only (Poco::JSON) so it can be tested offline. The request path
// (HttpBridge::identityFromClaims) uses this, and it strips reserved names
// (tenant_role_policy.h) so that a token minted BEFORE the S1 fix — whose map
// may carry `system_admin` or a forged `tenant_admin` — stops conferring them
// the moment the fix deploys, rather than at its expiry.
//
// Membership is NOT decided here: that is key presence in the map
// (tokenTenantMember), and stripping never turns a member into a non-member —
// it only removes rights (mirrors tenant_access.scope_claims_to_tenant).

#include <string>
#include <vector>

#include <Poco/JSON/Array.h>
#include <Poco/JSON/Object.h>

#include "tenant_role_policy.h"

namespace fileengine {
namespace tenant_roles {

inline std::vector<std::string> tokenRolesForTenant(const Poco::JSON::Object::Ptr& claims,
                                                    const std::string& tenant) {
    std::vector<std::string> roles;
    if (!claims || tenant.empty()) return roles;
    Poco::JSON::Object::Ptr rolesObj = claims->getObject("roles");
    if (!rolesObj || !rolesObj->has(tenant)) return roles;
    Poco::JSON::Array::Ptr arr = rolesObj->getArray(tenant);
    if (!arr) return roles;
    for (size_t i = 0; i < arr->size(); ++i) {
        try {
            roles.push_back(arr->getElement<std::string>(i));
        } catch (...) {
            // A non-string element confers nothing.
        }
    }
    return stripReservedDirectoryRoles(roles);
}

}  // namespace tenant_roles
}  // namespace fileengine
