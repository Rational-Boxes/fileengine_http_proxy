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

// The remembered-device cookie (ldap_manager/design_documents/
// SPEC_remember_device.md §4). The bridge only carries it: the value is an
// opaque 32-byte random code minted by ldap_manager, which alone knows what it
// stands for. Nothing here gives it meaning, so nothing here can leak any.

#include <string>
#include <vector>

namespace fileengine::device_cookie {

//: Cookie values considered per request; more than one arrives only when a
//: browser holds the name under two scopes.
inline constexpr std::size_t kMaxValues = 4;
inline constexpr std::size_t kMaxValueLength = 128;

//: Base64url only, bounded. Anything else cannot be a value ldap_manager minted,
//: so it is never forwarded.
inline bool plausibleValue(const std::string& v) {
    if (v.empty() || v.size() > kMaxValueLength) return false;
    for (char c : v) {
        const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                        (c >= '0' && c <= '9') || c == '-' || c == '_';
        if (!ok) return false;
    }
    return true;
}

inline std::string trim(const std::string& s) {
    const auto b = s.find_first_not_of(" \t");
    if (b == std::string::npos) return "";
    const auto e = s.find_last_not_of(" \t");
    return s.substr(b, e - b + 1);
}

//: Every plausible value of cookie `name` across the request's Cookie headers,
//: distinct, at most kMaxValues.
inline std::vector<std::string> values(const std::vector<std::string>& cookieHeaders,
                                       const std::string& name) {
    std::vector<std::string> out;
    for (const auto& header : cookieHeaders) {
        std::size_t pos = 0;
        while (pos <= header.size() && out.size() < kMaxValues) {
            const auto semi = header.find(';', pos);
            const std::string pair = trim(header.substr(pos, semi == std::string::npos
                                                                 ? std::string::npos
                                                                 : semi - pos));
            const auto eq = pair.find('=');
            if (eq != std::string::npos && trim(pair.substr(0, eq)) == name) {
                std::string v = trim(pair.substr(eq + 1));
                if (v.size() >= 2 && v.front() == '"' && v.back() == '"') v = v.substr(1, v.size() - 2);
                bool seen = false;
                for (const auto& x : out) seen = seen || x == v;
                if (plausibleValue(v) && !seen) out.push_back(v);
            }
            if (semi == std::string::npos) break;
            pos = semi + 1;
        }
    }
    return out;
}

//: The Set-Cookie value that stores `value`: host-only (no Domain), sent only to
//: the sign-in endpoints under `path`, never to script, never cross-site.
inline std::string set(const std::string& name, const std::string& value,
                       const std::string& path, long maxAgeSeconds) {
    return name + "=" + value + "; Path=" + path + "; Max-Age=" +
           std::to_string(maxAgeSeconds < 0 ? 0 : maxAgeSeconds) +
           "; Secure; HttpOnly; SameSite=Strict";
}

//: The Set-Cookie value that removes it.
inline std::string clear(const std::string& name, const std::string& path) {
    return set(name, "", path, 0);
}

}  // namespace fileengine::device_cookie
