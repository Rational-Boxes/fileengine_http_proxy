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

#ifndef HTTP_BRIDGE_USER_REVOCATION_H
#define HTTP_BRIDGE_USER_REVOCATION_H

// Verified JWT claims -> the per-user revocation epoch (token_denylist.h).
// Kept apart from http_server.cpp so the claim reading is unit-testable.

#include <Poco/JSON/Object.h>

#include <optional>
#include <string>
#include <vector>

#include "token_denylist.h"

namespace httpbridge {
namespace user_revocation {

/** The token's `iat` as integer seconds, or nothing if absent / not a number. */
inline std::optional<long long> tokenIat(const Poco::JSON::Object::Ptr& claims) {
    if (!claims || !claims->has("iat")) return std::nullopt;
    try {
        const Poco::Dynamic::Var v = claims->get("iat");
        if (v.isEmpty() || !v.isNumeric()) return std::nullopt;
        return static_cast<long long>(v.convert<Poco::Int64>());
    } catch (...) {
        return std::nullopt;
    }
}

/**
 * May the session these claims describe act in EVERY tenant of `tenants`?
 * Empty entries are skipped; the first refusal wins and its verdict is
 * reported (Revoked = `session revoked`, Unknown = the store could not answer).
 */
inline bool claimsPermitted(TokenDenylist& denylist, const Poco::JSON::Object::Ptr& claims,
                            const std::vector<std::string>& tenants,
                            Revocation* verdict = nullptr) {
    const std::string sub = claims ? claims->optValue<std::string>("sub", std::string()) : "";
    const std::optional<long long> iat = tokenIat(claims);
    if (verdict) *verdict = Revocation::Allowed;
    for (const auto& t : tenants) {
        if (t.empty()) continue;
        Revocation v = Revocation::Allowed;
        if (!denylist.permitsUser(t, sub, iat, &v)) {
            if (verdict) *verdict = v;
            return false;
        }
    }
    return true;
}

}  // namespace user_revocation
}  // namespace httpbridge

#endif  // HTTP_BRIDGE_USER_REVOCATION_H
