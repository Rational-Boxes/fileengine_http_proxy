#!/bin/bash
# End-to-end: the per-user revocation epoch (suspend contract, Phase 2 §2 of
# ldap_manager/design_documents/PLAN_security_and_function_gaps.md).
#
# A suspension writes auth:revoked_user:{tenant}:{subject} = <unix seconds> in the
# shared Redis, and every bridge JWT for that subject acting in that tenant with
# iat <= the value is refused with 401 "session revoked". This script plays the
# suspension's LAST step only — it writes the key by hand — so it tests the
# epoch and nothing else: the person's roles are untouched, which is why a token
# minted after the epoch works again here (after a real suspension it would not,
# because the membership is gone).
#
# Asserts:
#   1. the fresh session works;                         (200)
#   2. after the epoch is written, bearer whoami is refused, naming "session revoked";
#   3. refresh of that token is refused;
#   4. the same token acting in the tenant via X-Tenant, and refresh, stay refused;
#   5. a token issued AFTER the epoch works (membership remains);
#   6. testuser, in the same tenant, is unaffected throughout.
# Cleanup (trap): the epoch key is deleted and the sessions signed out.
#
# Usage (defaults are the dev fixtures; see e2e-test-topology):
#   BASE=http://localhost:8090 ./tests/test_e2e_user_revocation.sh
# Env: FE_USER/FE_PASS (the subject), FE_USER2/FE_PASS2 (the bystander),
#      FE_TENANT (default), REDIS_CLI, CACHE_WAIT (> AUTH_REVOCATION_CACHE_TTL_SECONDS).
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib_login.sh
. "$HERE/lib_login.sh"

BASE="${BASE:-http://localhost:8090}"
export BASE
FE_USER="${FE_USER:-throwaway@rationalboxes.com}"
FE_PASS="${FE_PASS:-Thr0waway!23456789}"
FE_USER2="${FE_USER2:-testuser@rationalboxes.com}"
FE_PASS2="${FE_PASS2:-P@ssword1234567890*}"
FE_TENANT="${FE_TENANT:-default}"
REDIS_CLI="${REDIS_CLI:-redis-cli -h localhost -p 6379 -a password1 --no-auth-warning}"
# The bridge caches an epoch lookup (absence included) for
# AUTH_REVOCATION_CACHE_TTL_SECONDS (default 5); wait it out after writing the key.
CACHE_WAIT="${CACHE_WAIT:-7}"

PASS=0; FAIL=0
chk(){ if [ "$2" = "$1" ]; then printf '  \033[32m✓\033[0m %s (-> %s)\n' "$3" "$2"; PASS=$((PASS+1));
       else printf '  \033[31m✗\033[0m %s (want %s got %s)\n' "$3" "$1" "$2"; FAIL=$((FAIL+1)); fi; }
has(){ if printf '%s' "$2" | grep -q "$1"; then printf '  \033[32m✓\033[0m %s\n' "$3"; PASS=$((PASS+1));
       else printf '  \033[31m✗\033[0m %s (body: %s)\n' "$3" "$2"; FAIL=$((FAIL+1)); fi; }
code(){ curl -s -o /dev/null -w '%{http_code}' --max-time 10 "$@"; }
whoami_code(){ code "$BASE/v1/whoami" -H "Authorization: Bearer $1" -H "X-Tenant: $FE_TENANT"; }
whoami_body(){ curl -s --max-time 10 "$BASE/v1/whoami" -H "Authorization: Bearer $1" -H "X-Tenant: $FE_TENANT"; }
refresh_code(){ code -X POST "$BASE/v1/auth/refresh" -H "Authorization: Bearer $1" "${@:2}"; }
claim(){ python3 - "$1" "$2" <<'PY'
import sys, base64, json
p = sys.argv[1].split('.')[1]; p += '=' * (-len(p) % 4)
print(json.loads(base64.urlsafe_b64decode(p)).get(sys.argv[2], ''))
PY
}
lc(){ printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//'; }

curl -s -o /dev/null --max-time 3 "$BASE/v1/whoami" 2>/dev/null || { echo "SKIP: bridge not reachable at $BASE"; exit 0; }
$REDIS_CLI PING >/dev/null 2>&1 || { echo "SKIP: Redis not reachable via: $REDIS_CLI"; exit 0; }

KEYS=()
TOKENS=()
cleanup(){
    for k in "${KEYS[@]}"; do $REDIS_CLI DEL "$k" >/dev/null 2>&1; done
    for t in "${TOKENS[@]}"; do
        curl -s -o /dev/null --max-time 5 -X DELETE "$BASE/v1/auth/token" -H "Authorization: Bearer $t"
    done
}
trap cleanup EXIT

echo "=== per-user revocation epoch: auth:revoked_user:{tenant}:{subject} ==="

TOKEN=$(fe_login "$FE_USER" "$FE_PASS" "$FE_TENANT") || { echo "SKIP: could not log in $FE_USER"; exit 0; }
TOKENS+=("$TOKEN")
OTHER=$(fe_login "$FE_USER2" "$FE_PASS2" "$FE_TENANT") || { echo "SKIP: could not log in $FE_USER2"; exit 0; }
TOKENS+=("$OTHER")

SUB=$(claim "$TOKEN" sub)
chk 200 "$(whoami_code "$TOKEN")" "the fresh session for $FE_USER is honoured"
chk 200 "$(whoami_code "$OTHER")" "the bystander $FE_USER2 is honoured"

# The contract key, plus the token's own subject spelling if it differs (the
# suspend endpoint writes both the uid and the mail).
T=$(lc "$FE_TENANT")
KEYS+=("auth:revoked_user:$T:$(lc "$FE_USER")")
[ "$(lc "$SUB")" != "$(lc "$FE_USER")" ] && KEYS+=("auth:revoked_user:$T:$(lc "$SUB")")
EPOCH=$(date +%s)
for k in "${KEYS[@]}"; do
    chk OK "$($REDIS_CLI SET "$k" "$EPOCH" EX 600 2>/dev/null)" "epoch written: $k = $EPOCH"
done
sleep "$CACHE_WAIT"

chk 401 "$(whoami_code "$TOKEN")" "bearer whoami for the suspended session -> 401"
has "session revoked" "$(whoami_body "$TOKEN")" "the 401 names 'session revoked'"
chk 401 "$(code "$BASE/v1/whoami" -H "Authorization: Bearer $TOKEN")" \
    "without X-Tenant (the token's own tenant) -> 401"
chk 401 "$(refresh_code "$TOKEN" -H "X-Tenant: $FE_TENANT")" "refresh of the suspended session is refused"
chk 401 "$(refresh_code "$TOKEN")" "refresh without X-Tenant is refused too"
chk 200 "$(whoami_code "$OTHER")" "$FE_USER2 is unaffected"
chk 200 "$(refresh_code "$OTHER" -H "X-Tenant: $FE_TENANT")" "$FE_USER2 can still refresh"

# A token minted after the epoch. iat <= epoch is refused, so step past the second.
sleep 1
NEW=$(fe_login "$FE_USER" "$FE_PASS" "$FE_TENANT") || NEW=""
[ -n "$NEW" ] && TOKENS+=("$NEW")
chk 1 "$([ -n "$NEW" ] && [ "$(claim "$NEW" iat)" -gt "$EPOCH" ] && echo 1 || echo 0)" \
    "a new login after the epoch yields a token with iat > epoch"
chk 200 "$(whoami_code "${NEW:-x}")" "the post-epoch token works (membership remains)"
chk 401 "$(whoami_code "$TOKEN")" "the pre-epoch token is still refused"

echo
echo "passed: $PASS  failed: $FAIL"
[ "$FAIL" -eq 0 ]
