#!/bin/bash
# Run the HTTP bridge's end-to-end suite as one pass, so tenant data separation
# and the other e2e checks are covered together rather than as scripts someone
# has to remember to run one at a time.
#
# Every child script SKIPs cleanly (exit 0) when the stack is down or its
# credentials are unset, so this is safe to wire into CI before the stack is
# guaranteed up: it fails only on a real assertion failure, never on absence.
#
# The tenant-boundary script is a REQUIRED member of this suite — the cross-tenant
# read/write separation it proves is a security invariant, not an optional extra.
#
# Usage (defaults match the dev fixture in the e2e-test-topology notes):
#   BASE=http://localhost:8090 \
#   FE_USER='testuser@rationalboxes.com'   FE_PASS='***' \
#   FE_USER2='throwaway@rationalboxes.com' FE_PASS2='***' FE_TENANT2='filenginetest' \
#   [FE_2FA_TENANT='filenginetest'] ./tests/run_e2e_suite.sh
#
# Tenant-boundary identities (derived from the above if not set explicitly):
#   TA_USER/TA_PASS/TA_TENANT — a user who is a member of exactly ONE tenant
#   FOREIGN_TENANT            — a tenant TA_USER is NOT a member of
#   BOTH_USER/BOTH_PASS       — a user who is a member of BOTH
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BASE="${BASE:-http://localhost:8090}"

# Reachability probe: /healthz is on the monitoring port, so fall back to an
# unauthenticated 401 on a real route. If neither answers, skip the whole suite.
if ! curl -sf -o /dev/null --max-time 3 "$BASE/healthz" 2>/dev/null \
   && ! curl -s -o /dev/null --max-time 3 "$BASE/v1/whoami" 2>/dev/null; then
    echo "SKIP: bridge not reachable at $BASE (start the stack to run the e2e suite)."
    exit 0
fi

# Map the shared FE_* fixture onto the tenant-boundary script's own variables,
# unless the caller set them explicitly. The boundary script wants a single-tenant
# user (TA_*) and a foreign tenant they lack; the dev fixture's non-admin
# (throwaway, 'default' only) fits, with the multi-tenant testuser as the control.
export BASE
export TA_USER="${TA_USER:-${FE_USER2:-throwaway@rationalboxes.com}}"
export TA_PASS="${TA_PASS:-${FE_PASS2:-}}"
export TA_TENANT="${TA_TENANT:-default}"
export FOREIGN_TENANT="${FOREIGN_TENANT:-${FE_TENANT2:-filenginetest}}"
export BOTH_USER="${BOTH_USER:-${FE_USER:-testuser@rationalboxes.com}}"
export BOTH_PASS="${BOTH_PASS:-${FE_PASS:-}}"

# The suite, in order. Tenant boundary is listed first among the security checks
# so a separation regression surfaces immediately.
SUITE=(
    test_e2e_tenant_boundary.sh
    test_e2e_security.sh
    test_e2e.sh
    test_e2e_playback.sh
    test_e2e_2fa.sh
    test_e2e_api_key.sh
    test_e2e_archive.sh
    test_e2e_archive_acl.sh
    test_e2e_stale_size.sh
    test_e2e_chunked_upload.sh
)

PASSED=0; SKIPPED=0; FAILED=()
for name in "${SUITE[@]}"; do
    script="$HERE/$name"
    [ -f "$script" ] || { echo "-- $name: not present, skipping"; continue; }
    echo
    echo "########################################################################"
    echo "# $name"
    echo "########################################################################"
    # A script that SKIPs prints "SKIP:" and exits 0; distinguish that from a
    # genuine pass so the summary is honest about what actually ran.
    # test_e2e_2fa.sh takes USER/PASS rather than the shared FE_* names, and it
    # needs an UNENROLLED account: it enrols, challenges, then disables again, so
    # pointing it at the (enrolled) primary fixture user only makes it skip. The
    # non-admin second fixture fits, in the tenant it actually belongs to — its
    # FOREIGN tenant is what FE_TENANT2 names, which is not the same thing.
    # Without this mapping the suite has been skipping for "set PASS" in every
    # standard invocation.
    case "$name" in
      test_e2e_2fa.sh)
        out="$(USER="${TA_USER}" PASS="${TA_PASS}" TENANT="${TA_TENANT}" \
               bash "$script" 2>&1)"; rc=$? ;;
      # Generated key:secret -> session bearer. Uses the multi-tenant fixture so
      # it can prove the key stays in its own tenant (FE_TENANT2 is the other);
      # FE_2FA_TENANT, when set, names one of that user's 2FA-requiring tenants.
      test_e2e_api_key.sh)
        out="$(FE_TENANT="${FE_TENANT:-default}" FE_OTHER_TENANT="${FE_TENANT2:-}" \
               FE_2FA_TENANT="${FE_2FA_TENANT:-}" bash "$script" 2>&1)"; rc=$? ;;
      *)
        out="$(bash "$script" 2>&1)"; rc=$? ;;
    esac
    printf '%s\n' "$out"
    if [ $rc -ne 0 ]; then
        FAILED+=("$name")
    elif printf '%s' "$out" | grep -q '^SKIP:'; then
        SKIPPED=$((SKIPPED+1))
    else
        PASSED=$((PASSED+1))
    fi
done

# A failing suite RAN. The old summary counted only the ones that passed, so a
# suite that tried and failed reported as "ran=0 … failed=3" — which reads as
# nothing having executed, and sends you looking for a harness problem instead of
# at the three failures.
RAN=$((PASSED + ${#FAILED[@]}))
echo
echo "========================================================================"
echo " e2e suite: ran=$RAN (passed=$PASSED failed=${#FAILED[@]})  skipped=$SKIPPED"
if [ "${#FAILED[@]}" -gt 0 ]; then
    printf '   failed: %s\n' "${FAILED[*]}"
fi
echo "========================================================================"
[ "${#FAILED[@]}" -eq 0 ]
