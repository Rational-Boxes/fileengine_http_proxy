#!/bin/bash
# Reserved role names confer nothing from a tenant's directory (S1), Basic roles
# are the requested tenant's only (S11), and storage/sync are admin-only (S3).
# PLAN_security_and_function_gaps.md (ldap_manager/design_documents).
#
# What it does, as the dev tenant admin (testuser, tenant `default`):
#   1. asks ldap_manager to create role `system_admin` (and spellings of it):
#      must be 400. A 201 means ldap_manager is not fixed yet — the group it
#      made is deleted again straight away.
#   2. PLANTS `cn=system_admin,ou=default,ou=tenants,...` directly with
#      ldapadd (root bind), testuser a member — the state ldap_manager can no
#      longer produce but a directory could still hold — then signs in fresh
#      and asserts the bridge confers nothing from it:
#        * the minted token's roles map carries no system_admin,
#        * whoami (bearer, and after a refresh) lacks system_admin,
#        * ERASE and CULL_VERSIONS on root are reported false,
#        * the role API refuses PUT erasure_admin for self (C1 residue),
#        * Basic whoami lacks system_admin.
#   3. S11: Basic whoami with X-Tenant: filenginetest does not show
#      `contributors` (a role testuser holds only in `default`).
#   4. S3: GET /v1/storage and POST /v1/sync as the non-admin throwaway user
#      are 403; as the tenant admin /v1/storage is not 403.
#
# ALWAYS cleans up (trap): deletes the planted group, removes any grant that
# got through, signs every session out.
#
# Usage (stack running; restart http_bridge + ldap_manager on the fixed builds first):
#   ./tests/test_e2e_reserved_roles.sh
# Env (defaults are the dev fixture, see the e2e topology notes):
#   BASE (http://localhost:8090)  IDM_URL (http://localhost:8093)
#   MAILHOG_URL (http://localhost:8025)
#   FE_USER / FE_PASS             tenant admin of default + filenginetest
#   FE_NONADMIN / FE_NONADMIN_PASS plain member of default
#   LDAP_URI (ldap://localhost:1389)  LDAP_BIND_DN / LDAP_BIND_PW
#   LDAP_BASE (dc=rationalboxes,dc=com)  FE_TENANT (default)  FE_TENANT2 (filenginetest)
set -u
BASE="${BASE:-http://localhost:8090}"
IDM_URL="${IDM_URL:-http://localhost:8093}"
FE_USER="${FE_USER:-testuser@rationalboxes.com}"
FE_PASS="${FE_PASS:-P@ssword1234567890*}"
FE_NONADMIN="${FE_NONADMIN:-throwaway@rationalboxes.com}"
FE_NONADMIN_PASS="${FE_NONADMIN_PASS:-Thr0waway!23456789}"
FE_TENANT="${FE_TENANT:-default}"
FE_TENANT2="${FE_TENANT2:-filenginetest}"
LDAP_URI="${LDAP_URI:-ldap://localhost:1389}"
LDAP_BASE="${LDAP_BASE:-dc=rationalboxes,dc=com}"
LDAP_BIND_DN="${LDAP_BIND_DN:-cn=admin,$LDAP_BASE}"
LDAP_BIND_PW="${LDAP_BIND_PW:-admin}"
AUDIT_URL="${AUDIT_URL:-http://localhost:8097}"
FOREIGN_TENANT="${FOREIGN_TENANT:-someco}"   # a tenant FE_USER is not a member of
PLANT_DN="cn=system_admin,ou=$FE_TENANT,ou=tenants,$LDAP_BASE"

PASS=0; FAIL=0; FAILED=()
ok()  { PASS=$((PASS+1)); printf '  \033[32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); FAILED+=("$1"); printf '  \033[31m✗\033[0m %s\n     %s\n' "$1" "${2:-}"; }
code_for() { curl -s -o /dev/null -w '%{http_code}' --max-time 20 "$@"; }
jget() { python3 -c "import sys,json;print(json.load(sys.stdin).get('$1',''))" 2>/dev/null; }
roles_of() {  # roles array from a whoami body, one per line
    python3 -c "import sys,json;[print(r) for r in json.load(sys.stdin).get('roles',[])]" 2>/dev/null
}
urlenc() { python3 -c "import sys,urllib.parse;print(urllib.parse.quote(sys.argv[1],safe=''))" "$1"; }
# Roles claim of a bridge JWT for one tenant (payload decoded, NOT verified —
# we are asserting what was minted, not trusting it).
token_roles() {
    python3 - "$1" "$2" <<'EOF' 2>/dev/null
import sys, json, base64
p = sys.argv[1].split('.')[1]
p += '=' * (-len(p) % 4)
c = json.loads(base64.urlsafe_b64decode(p))
for r in (c.get('roles') or {}).get(sys.argv[2], []): print(r)
EOF
}

echo "=========================================================="
echo " Reserved roles / Basic per-tenant roles / admin storage"
echo "   bridge=$BASE  idm=$IDM_URL  ldap=$LDAP_URI"
echo "=========================================================="

if ! curl -sf -o /dev/null --max-time 3 "$BASE/healthz"; then
    echo "SKIP: bridge not reachable at $BASE"; exit 0
fi
for t in ldapadd ldapdelete ldapsearch python3; do
    command -v "$t" >/dev/null || { echo "FATAL: $t not installed"; exit 2; }
done

. "$(dirname "${BASH_SOURCE[0]}")/lib_login.sh"

SESSIONS=()          # every bearer we hold, signed out by the trap
GRANT_LEAKED=""      # set if the role API let a reserved grant through
ME_UID=""

cleanup() {
    echo "[cleanup]"
    if [ -n "$GRANT_LEAKED" ] && [ "${#SESSIONS[@]}" -gt 0 ]; then
        curl -s -o /dev/null -H "Authorization: Bearer ${SESSIONS[0]}" -X DELETE \
             "$BASE/v1/roles/erasure_admin/users/$(urlenc "$ME_UID")"
        echo "  - removed the leaked erasure_admin grant (VERIFY: the directory group)"
    fi
    if ldapsearch -x -H "$LDAP_URI" -D "$LDAP_BIND_DN" -w "$LDAP_BIND_PW" \
           -b "$PLANT_DN" -s base dn >/dev/null 2>&1; then
        if ldapdelete -x -H "$LDAP_URI" -D "$LDAP_BIND_DN" -w "$LDAP_BIND_PW" "$PLANT_DN" >/dev/null 2>&1; then
            echo "  - deleted $PLANT_DN"
        else
            echo "  !! COULD NOT DELETE $PLANT_DN — remove it by hand"
        fi
    fi
    # Spellings ldap_manager might have created if it is still unfixed.
    for cn in System_Admin tenant_admin erasure_admin; do
        dn="cn=$cn,ou=$FE_TENANT,ou=tenants,$LDAP_BASE"
        ldapdelete -x -H "$LDAP_URI" -D "$LDAP_BIND_DN" -w "$LDAP_BIND_PW" "$dn" >/dev/null 2>&1 \
            && echo "  - deleted $dn"
    done
    for t in "${SESSIONS[@]}"; do
        curl -s -o /dev/null -H "Authorization: Bearer $t" -X DELETE "$BASE/v1/auth/token"
    done
    [ "${#SESSIONS[@]}" -gt 0 ] && echo "  - signed out ${#SESSIONS[@]} session(s)"
}
trap cleanup EXIT INT TERM

# ---- a session, before anything is planted ---------------------------------
TOKEN="$(fe_login "$FE_USER" "$FE_PASS" "$FE_TENANT")" || TOKEN=""
if [ -z "$TOKEN" ]; then echo "FATAL: could not sign in as $FE_USER"; exit 2; fi
SESSIONS+=("$TOKEN")
ME_UID=$(curl -s -H "Authorization: Bearer $TOKEN" -H "X-Tenant: $FE_TENANT" "$BASE/v1/whoami" | jget user)
[ -z "$ME_UID" ] && ME_UID="$FE_USER"
if curl -s -H "Authorization: Bearer $TOKEN" "$BASE/v1/whoami" | roles_of | grep -qx system_admin; then
    echo "FATAL: $FE_USER already presents system_admin BEFORE anything is planted —"
    echo "       either the fix is not deployed or a reserved group already exists:"
    ldapsearch -x -LLL -H "$LDAP_URI" -D "$LDAP_BIND_DN" -w "$LDAP_BIND_PW" \
        -b "ou=tenants,$LDAP_BASE" '(cn=system_*)' dn 2>/dev/null
    exit 1
fi

# ---- 1. ldap_manager refuses to create a reserved role ---------------------
echo "[S1] ldap_manager refuses reserved role names on create"
for name in system_admin System_Admin ' system_admin ' tenant_admin erasure_admin; do
    body=$(python3 -c "import json,sys;print(json.dumps({'name':sys.argv[1]}))" "$name")
    code=$(code_for -H "Authorization: Bearer $TOKEN" -H "X-Tenant: $FE_TENANT" \
                    -H 'Content-Type: application/json' -d "$body" -X POST "$IDM_URL/v1/admin/roles")
    if [ "$code" = "400" ]; then
        ok "create role '$name' -> 400"
    else
        bad "create role '$name' must be 400 (ldap_manager S1 fix)" "got $code"
        # A 201 made a group; the trap deletes it, but delete now so step 2's
        # plant starts from a known state.
        cn=$(printf '%s' "$name" | sed 's/^ *//;s/ *$//')
        ldapdelete -x -H "$LDAP_URI" -D "$LDAP_BIND_DN" -w "$LDAP_BIND_PW" \
            "cn=$cn,ou=$FE_TENANT,ou=tenants,$LDAP_BASE" >/dev/null 2>&1
    fi
done

# ---- 2. a planted reserved group confers nothing ---------------------------
echo "[S1] a cn=system_admin group planted under ou=$FE_TENANT confers nothing"
USER_DN=$(ldapsearch -x -LLL -H "$LDAP_URI" -D "$LDAP_BIND_DN" -w "$LDAP_BIND_PW" \
              -b "ou=users,$LDAP_BASE" "(|(mail=$FE_USER)(uid=$FE_USER))" dn 2>/dev/null \
          | sed -n 's/^dn: //p' | head -1)
if [ -z "$USER_DN" ]; then
    bad "resolve $FE_USER's DN for the plant" "ldapsearch found nothing"
else
    if ldapadd -x -H "$LDAP_URI" -D "$LDAP_BIND_DN" -w "$LDAP_BIND_PW" >/dev/null 2>&1 <<EOF
dn: $PLANT_DN
objectClass: groupOfNames
cn: system_admin
description: e2e test_e2e_reserved_roles.sh plant — safe to delete
member: $USER_DN
EOF
    then
        ok "planted $PLANT_DN (member $USER_DN)"
    else
        bad "plant $PLANT_DN" "ldapadd failed (already present? left from an earlier run?)"
    fi

    # A FRESH sign-in, so getRolesByTenant reads the planted group.
    T2="$(fe_login "$FE_USER" "$FE_PASS" "$FE_TENANT")" || T2=""
    if [ -z "$T2" ]; then
        bad "sign in after the plant" "no session"
    else
        SESSIONS+=("$T2")
        if token_roles "$T2" "$FE_TENANT" | grep -qix 'system_admin'; then
            bad "the minted token must not carry system_admin" "$(token_roles "$T2" "$FE_TENANT" | tr '\n' ' ')"
        else
            ok "minted token's $FE_TENANT roles carry no system_admin"
        fi
        if token_roles "$T2" "$FE_TENANT" | grep -qx 'administrators'; then
            ok "minted token still carries administrators (ordinary groups kept)"
        else
            bad "minted token keeps administrators" "$(token_roles "$T2" "$FE_TENANT" | tr '\n' ' ')"
        fi
        who=$(curl -s -H "Authorization: Bearer $T2" -H "X-Tenant: $FE_TENANT" "$BASE/v1/whoami")
        if roles_of <<<"$who" | grep -qx system_admin; then
            bad "bearer whoami must lack system_admin" "$who"
        else
            ok "bearer whoami lacks system_admin"
        fi
        roles_of <<<"$who" | grep -qx tenant_admin \
            && ok "bearer whoami still derives tenant_admin from administrators" \
            || bad "tenant_admin still derived" "$who"

        for perm in ERASE CULL_VERSIONS; do
            p=$(curl -s -H "Authorization: Bearer $T2" -H "X-Tenant: $FE_TENANT" \
                     "$BASE/v1/nodes/root/permissions?permission=$perm")
            grep -q '"has_permission":false' <<<"$p" \
                && ok "$perm on root reported false" \
                || bad "$perm on root must be false (not break-glass)" "$p"
        done
        # The ?roles what-if is held to the same rule.
        p=$(curl -s -H "Authorization: Bearer $T2" -H "X-Tenant: $FE_TENANT" \
                 "$BASE/v1/nodes/root/permissions?permission=ERASE&roles=system_admin")
        grep -q '"has_permission":false' <<<"$p" \
            && ok "a ?roles=system_admin what-if confers no ERASE" \
            || bad "?roles=system_admin what-if must not confer ERASE" "$p"

        code=$(code_for -H "Authorization: Bearer $T2" -H "X-Tenant: $FE_TENANT" -X PUT \
                        "$BASE/v1/roles/erasure_admin/users/$(urlenc "$ME_UID")")
        if [ "$code" = "403" ]; then
            ok "role API refuses PUT erasure_admin for self -> 403"
        else
            GRANT_LEAKED=1
            bad "role API must refuse a reserved grant" "got $code (removed in cleanup)"
        fi

        # Refresh re-reads LDAP; it must not pick the plant up either.
        rt=$(curl -s -H "Authorization: Bearer $T2" -X POST "$BASE/v1/auth/refresh" | jget token)
        if [ -n "$rt" ]; then
            SESSIONS+=("$rt")
            who=$(curl -s -H "Authorization: Bearer $rt" -H "X-Tenant: $FE_TENANT" "$BASE/v1/whoami")
            # The absence check alone passed for an empty/failed whoami.
            if [ -z "$(jget user <<<"$who")" ]; then
                bad "whoami with the refreshed token" "$who"
            elif roles_of <<<"$who" | grep -qx system_admin; then
                bad "whoami after refresh must lack system_admin" "$who"
            else
                ok "whoami after refresh lacks system_admin"
            fi
        else
            bad "refresh the post-plant session" "no token"
        fi

        # audit_service: a self-made system_admin must not open OTHER tenants'
        # logs, the global log, or the deployment queue (verified exploitable
        # on dev before the fix: all 200).
        a_own=$(code_for -H "Authorization: Bearer $T2" "$AUDIT_URL/v1/audit/query?tenant=$FE_TENANT&limit=1")
        [ "$a_own" = "200" ] && ok "audit query for own tenant -> 200" \
            || bad "audit query for own tenant must still work" "got $a_own"
        for q in "v1/audit/query?tenant=$FOREIGN_TENANT&limit=1" "v1/audit/query?limit=1" \
                 "v1/audit/export?tenant=$FOREIGN_TENANT" "v1/security/queue" \
                 "v1/security/rules?tenant=$FOREIGN_TENANT"; do
            c=$(code_for -H "Authorization: Bearer $T2" "$AUDIT_URL/$q")
            [ "$c" = "403" ] && ok "audit $q -> 403" || bad "audit $q must be refused" "got $c"
        done
    fi

    who=$(curl -s -u "$FE_USER:$FE_PASS" -H "X-Tenant: $FE_TENANT" "$BASE/v1/whoami")
    if [ -z "$(jget user <<<"$who")" ]; then
        bad "Basic whoami as $FE_USER" "$who"
    elif roles_of <<<"$who" | grep -qx system_admin; then
        bad "Basic whoami must lack system_admin" "$who"
    else
        ok "Basic whoami lacks system_admin"
    fi
fi

# ---- 3. S11: Basic roles are the requested tenant's only -------------------
echo "[S11] Basic roles are not merged across tenants"
who=$(curl -s -u "$FE_USER:$FE_PASS" -H "X-Tenant: $FE_TENANT2" "$BASE/v1/whoami")
if [ -z "$(jget user <<<"$who")" ]; then
    bad "Basic whoami with X-Tenant: $FE_TENANT2" "$who"
else
    if roles_of <<<"$who" | grep -qx contributors; then
        bad "Basic whoami in $FE_TENANT2 must not show contributors (held only in $FE_TENANT)" "$who"
    else
        ok "Basic whoami in $FE_TENANT2 has no contributors"
    fi
    roles_of <<<"$who" | grep -qx users \
        && ok "Basic whoami in $FE_TENANT2 still has its own roles (users)" \
        || bad "Basic whoami keeps $FE_TENANT2's own roles" "$who"
fi
who=$(curl -s -u "$FE_USER:$FE_PASS" -H "X-Tenant: $FE_TENANT" "$BASE/v1/whoami")
roles_of <<<"$who" | grep -qx contributors \
    && ok "Basic whoami in $FE_TENANT shows contributors (held there)" \
    || bad "Basic whoami in $FE_TENANT shows contributors" "$who"
code=$(code_for -u "$FE_NONADMIN:$FE_NONADMIN_PASS" -H "X-Tenant: $FE_TENANT2" "$BASE/v1/whoami")
[ "$code" = "403" ] \
    && ok "Basic as a non-member of $FE_TENANT2 -> 403" \
    || bad "Basic as a non-member of $FE_TENANT2 must be 403" "got $code"

# ---- 4. S3: storage and sync are admin-only --------------------------------
echo "[S3] /v1/storage and /v1/sync require a tenant admin"
code=$(code_for -u "$FE_NONADMIN:$FE_NONADMIN_PASS" -H "X-Tenant: $FE_TENANT" "$BASE/v1/storage")
[ "$code" = "403" ] && ok "GET /v1/storage as non-admin -> 403" \
                    || bad "GET /v1/storage as non-admin must be 403" "got $code"
code=$(code_for -u "$FE_NONADMIN:$FE_NONADMIN_PASS" -H "X-Tenant: $FE_TENANT" -X POST "$BASE/v1/sync")
[ "$code" = "403" ] && ok "POST /v1/sync as non-admin -> 403" \
                    || bad "POST /v1/sync as non-admin must be 403" "got $code"
code=$(code_for -H "Authorization: Bearer $TOKEN" -H "X-Tenant: $FE_TENANT" "$BASE/v1/storage")
# "!= 403" passed for 000 and 5xx; a tenant admin is served (200).
[ "$code" = "200" ] && ok "GET /v1/storage as tenant admin -> 200 (not refused)" \
                    || bad "GET /v1/storage as tenant admin must be 200" "got $code"

# ---- 5. F4: storage is the workspace's own content; F3: sync is retired -----
echo "[F3/F4] /v1/storage reports this workspace by class; /v1/sync is gone"
st=$(curl -s -H "Authorization: Bearer $TOKEN" -H "X-Tenant: $FE_TENANT" "$BASE/v1/storage")
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert all({"bytes","files","versions"}<=d[k].keys() for k in ("active","deleted","renditions")); assert "total_space" not in d and "available_space" not in d; assert d["measured_at"]>0' "$st" \
    && ok "GET /v1/storage -> active/deleted/renditions, no host-disk figures" \
    || bad "GET /v1/storage shape" "$st"
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["active"]["files"]>0 and d["active"]["bytes"]>0' "$st" \
    && ok "the workspace has measured active content" \
    || bad "active content should be non-zero on the dev fixture" "$st"
code=$(code_for -H "Authorization: Bearer $TOKEN" -H "X-Tenant: $FE_TENANT" -X POST "$BASE/v1/sync")
[ "$code" = "410" ] && ok "POST /v1/sync as tenant admin -> 410 (retired)" \
                    || bad "POST /v1/sync must be 410" "got $code"

echo "----------------------------------------------------------"
echo " passed: $PASS   failed: $FAIL"
for f in "${FAILED[@]}"; do echo "   - $f"; done
[ "$FAIL" -eq 0 ]
