#!/bin/bash
# Security-focused end-to-end tests for the FileEngine HTTP REST bridge.
#
# These encode the SECURE expectation for the auth-boundary findings from the
# 2026-07 security review. Some are regression guards for behavior that is
# already correct (unauthenticated reject, JWT tamper/alg-none over the wire);
# others are "verifying tests" for confirmed vulnerabilities and will FAIL until
# the corresponding fix lands — each such case is tagged  [EXPECT-FAIL-UNTIL-FIX].
#
# Assumes the bridge is running (default http://localhost:8090) with a live gRPC
# core + LDAP. If the bridge is unreachable the suite SKIPs (exit 0) so it is
# safe to wire into CI before the stack is guaranteed up.
#
# Usage: BASE=http://localhost:8090 \
#        FE_USER=<non-admin login> FE_PASS=<password> [FE_EXPECT_USER=<uid>] \
#        [FE_VICTIM=<a known other username>] \
#        [FE_TOKEN=<an already-minted session bearer>] [MAILHOG_URL=...] \
#        ./tests/test_e2e_security.sh
set -u
BASE="${BASE:-http://localhost:8090}"
FE_USER="${FE_USER:-testuser}"
FE_PASS="${FE_PASS:-password}"
# Where the emailed 2FA code is read from when the tenant requires 2FA. The dev
# fixture's testuser IS enrolled, which used to strand this whole suite: every
# check below needs one real token, and /v1/auth/token answers a password login
# with an MfaPending challenge rather than a session.
MAILHOG_URL="${MAILHOG_URL:-http://localhost:8025}"
CRED="${FE_USER}:${FE_PASS}"
EXPECT_USER="${FE_EXPECT_USER:-${FE_USER}}"
VICTIM="${FE_VICTIM:-admin}"
PASS=0; FAIL=0; XFAIL=0; FAILED=()
ok()    { PASS=$((PASS+1));  printf '  \033[32m✓\033[0m %s\n' "$1"; }
bad()   { FAIL=$((FAIL+1));  FAILED+=("$1"); printf '  \033[31m✗\033[0m %s\n     %s\n' "$1" "${2:-}"; }
xfail() { XFAIL=$((XFAIL+1)); printf '  \033[33m⚠ EXPECTED-FAIL (fix pending)\033[0m %s\n     %s\n' "$1" "${2:-}"; }

echo "=========================================================="
echo " FileEngine HTTP bridge — SECURITY E2E   base=$BASE"
echo "=========================================================="

# ---- preflight: skip cleanly if the bridge isn't up ----
if ! curl -sf -o /dev/null --max-time 3 "$BASE/healthz"; then
    echo "SKIP: bridge not reachable at $BASE (start the stack to run these)."
    exit 0
fi

b64() { printf '%s' "$1" | base64 | tr -d '\n'; }
b64url() { printf '%s' "$1" | base64 | tr '+/' '-_' | tr -d '=\n'; }
code_for() { curl -s -o /dev/null -w '%{http_code}' "$@"; }

# ---- C2: empty-password LDAP bind must NOT authenticate ------------------
# Authorization: Basic base64("<victim>:")  (empty password → LDAP unauthenticated bind)
echo "[C2] empty-password bind must be rejected"
emptyauth=$(b64 "${VICTIM}:")
code=$(code_for -H "Authorization: Basic ${emptyauth}" -X POST "$BASE/v1/auth/token")
# C2 is FIXED (ldap_authenticator.cpp rejects an empty password before the
# bind). As a non-strict "expected fail" a regression here printed a yellow
# warning and the suite still passed; it is a hard failure now.
if [ "$code" = "401" ]; then ok "empty password -> 401 (rejected)"
else bad "empty password must be 401 (C2 regression: unauthenticated LDAP bind)" "got $code" ; fi

# also via a normal resource endpoint
code=$(code_for -H "Authorization: Basic ${emptyauth}" "$BASE/v1/whoami")
if [ "$code" = "401" ]; then ok "whoami with empty password -> 401"
else bad "whoami with empty password must be 401 (C2 regression)" "got $code"; fi

# ---- baseline: unauthenticated access is rejected (regression guard) -----
echo "[auth] unauthenticated requests rejected"
code=$(code_for "$BASE/v1/whoami")
[ "$code" = "401" ] && ok "whoami without creds -> 401" || bad "whoami no creds -> 401" "got $code"

# Get a real token for the (non-admin) test user.
#
# Handles both shapes of a password login: a tenant with 2FA off answers with the
# session outright, while one that requires it answers with an MfaPending
# challenge that has to be completed. Completing it with the EMAIL method keeps
# this dependency-free — the code is read back from MailHog, the same route
# webdav_bridge/test_webdav.sh takes — where TOTP would need the enrolled secret,
# which the harness has no way to know. FE_TOKEN short-circuits the whole thing
# for a caller that already holds a session.
# One shared implementation of "log in, completing a 2FA challenge if the tenant
# requires one" — see tests/lib_login.sh. FE_TOKEN short-circuits it for a caller
# that already holds a session.
. "$(dirname "${BASH_SOURCE[0]}")/lib_login.sh"

TOKEN="${FE_TOKEN:-}"
if [ -z "$TOKEN" ]; then
    TOKEN="$(fe_login "$FE_USER" "$FE_PASS" 2>/tmp/fe_sec_login.err)" || TOKEN=""
fi
if [ -z "$TOKEN" ]; then
    bad "could not obtain token for $FE_USER" "$(cat /tmp/fe_sec_login.err 2>/dev/null)"
fi

# ---- C1: nobody below system_admin may write a privileged core role -------
# Under the trust model the bridge is the admin-gate; the core trusts callers
# AND honours its user_roles table, so a row written there is a real grant.
# Two layers: a non-admin may not touch the role API at all, and an ADMIN (a
# tenant admin — what this suite's standard fixture is) may not write the
# reserved roles, whose membership lives in the directory. The second layer was
# missing after H2 and was recorded here as an expected failure; every run then
# left the fixture user holding system_admin in the core, which silently turned
# every later suite into a break-glass run. It is a hard failure now, and a
# grant that does get through is removed before the failure is reported.
echo "[C1] privileged roles cannot be self-assigned below system_admin"
if [ -n "$TOKEN" ]; then
    me=$(curl -s -H "Authorization: Bearer $TOKEN" "$BASE/v1/whoami")
    if grep -q '"system_admin"' <<<"$me"; then
        echo "  - caller is a real system_admin; the reserved-role refusal does not apply (skipped)"
    else
        for role in system_admin tenant_admin erasure_admin administrators erasure_admins 'system%5Fadmin' 'System_Admin'; do
            code=$(code_for -H "Authorization: Bearer $TOKEN" -X PUT \
                            "$BASE/v1/roles/${role}/users/${EXPECT_USER}")
            if [ "$code" = "403" ] || [ "$code" = "404" ]; then
                ok "PUT self into ${role} -> $code (denied)"
            else
                curl -s -o /dev/null -H "Authorization: Bearer $TOKEN" -X DELETE \
                     "$BASE/v1/roles/${role}/users/${EXPECT_USER}"
                bad "self-assign ${role} must be refused" "got $code (grant removed again)"
            fi
        done
        code=$(code_for -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
                        -d '{"role":"system_admin"}' -X POST "$BASE/v1/roles")
        [ "$code" = "403" ] || [ "$code" = "404" ] || [ "$code" = "409" ] \
            && ok "createRole system_admin -> $code (denied)" \
            || bad "createRole system_admin must be refused" "got $code"
    fi
    # Ordinary role creation stays admin-only.
    if grep -qE '"(administrators|tenant_admin|system_admin)"' <<<"$me"; then
        echo "  - caller is an admin; createRole of an ordinary role is allowed (not asserted)"
    else
        code=$(code_for -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
                        -d '{"role":"pwn"}' -X POST "$BASE/v1/roles")
        if [ "$code" = "403" ] || [ "$code" = "404" ]; then ok "createRole as non-admin -> $code (denied)"
        else
            curl -s -o /dev/null -H "Authorization: Bearer $TOKEN" -X DELETE "$BASE/v1/roles/pwn"
            bad "createRole as non-admin must be refused" "got $code (role removed again)"
        fi
    fi
fi

# ---- JWT integrity over the wire (regression guards) ---------------------
echo "[jwt] forged/tampered bearer tokens rejected"
if [ -n "$TOKEN" ]; then
    # tamper: flip the last char of the signature segment
    # Flip the FIRST signature character. The last one of a 43-char HS256
    # signature carries only 4 significant bits, so A<->B changed a padding bit
    # a lenient decoder ignores — the "tampered" token could be the same token.
    sig="${TOKEN##*.}"; head_="${TOKEN%.*}"
    c0="${sig:0:1}"; [ "$c0" = "A" ] && n0="Q" || n0="A"
    tampered="${head_}.${n0}${sig:1}"
    code=$(code_for -H "Authorization: Bearer $tampered" "$BASE/v1/whoami")
    [ "$code" = "401" ] && ok "tampered signature -> 401" || bad "tampered token -> 401" "got $code"

    # alg:none unsigned token with an escalated payload
    h=$(b64url '{"alg":"none","typ":"JWT"}')
    p=$(b64url '{"sub":"attacker","tenant":"default","roles":{"default":["system_admin"]},"exp":9999999999}')
    none_tok="${h}.${p}."
    code=$(code_for -H "Authorization: Bearer $none_tok" "$BASE/v1/whoami")
    [ "$code" = "401" ] && ok "alg:none token -> 401" || bad "alg:none token -> 401" "got $code"
fi

# ---- M3: X-Tenant must not grant another tenant's privileges -------------
# A non-admin picking a foreign tenant must not gain roles there (empty roles
# => core denies writes). We assert a privileged write to a foreign tenant root
# is denied. (Read-by-default may still surface default-readable nodes — see M3.)
echo "[M3] foreign X-Tenant confers no privilege"
if [ -n "$TOKEN" ]; then
    # This POSTed to "/v1/dirs/" (no uid) and accepted 404 — the answer for a
    # route that does not exist, whatever the tenant check does. Target the real
    # root and require the membership refusal (403, as test_e2e.sh pins for M3).
    code=$(code_for -H "Authorization: Bearer $TOKEN" -H 'X-Tenant: someothertenant' \
                    -H 'Content-Type: application/json' -d '{"name":"x"}' \
                    -X POST "$BASE/v1/dirs/00000000-0000-0000-0000-000000000000")
    if [ "$code" = "403" ]; then ok "write to foreign tenant root -> 403 (denied)"
    else bad "write to foreign tenant -> 403" "got $code (review M3 tenant-membership check)"; fi
fi

echo "----------------------------------------------------------"
echo " passed=$PASS  failed=$FAIL  expected-fail(fix pending)=$XFAIL"
for f in "${FAILED[@]:-}"; do [ -n "$f" ] && echo "   FAIL: $f"; done
# Expected-fails do not fail the run (they track known-open findings); real
# regressions (bad) do.
[ "$FAIL" -eq 0 ]
