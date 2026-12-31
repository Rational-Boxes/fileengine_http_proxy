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

// Pure helpers for the bridge's role-write routes, which forward to
// ldap_manager's /v1/admin/roles API (the directory is the authority for roles).
// Kept out of http_server.cpp so they are unit-tested on their own.
#pragma once

#include <string>
#include <sstream>

#include <Poco/JSON/Object.h>
#include <Poco/JSON/Parser.h>
#include <Poco/JSON/Stringifier.h>
#include <Poco/URI.h>

namespace fileengine::role_forward {

//: A path segment as the client sent it, decoded once. Malformed escapes are
//: kept verbatim rather than guessed at.
inline std::string decodeSegment(const std::string& raw) {
    std::string out;
    try { Poco::URI::decode(raw, out); } catch (...) { out = raw; }
    return out;
}

//: An already-decoded name encoded as ONE path segment of ldap_manager's
//: URL: a `/`, `?` or `#` in it can never add a segment or a query there.
inline std::string encodeSegment(const std::string& name) {
    std::string out;
    Poco::URI::encode(name, "/?#[]@!$&'()*+,;=%", out);
    return out;
}

//: ldap_manager's refusal reason: FastAPI's {"detail": "..."}, a validation
//: error list stringified, else a generic line naming the status.
inline std::string refusalDetail(const std::string& body, int status) {
    try {
        Poco::JSON::Parser p;
        auto o = p.parse(body).extract<Poco::JSON::Object::Ptr>();
        if (o && o->has("detail")) {
            auto d = o->get("detail");
            if (d.isString()) return d.toString();
            std::ostringstream os;
            Poco::JSON::Stringifier::stringify(d, os);
            return os.str();
        }
    } catch (...) {}
    return "role administration refused (" + std::to_string(status) + ")";
}

}  // namespace fileengine::role_forward
