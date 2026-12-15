#!/bin/sh

set -u

EXPECTED_ODS_SHA256=8a021ec2470525a7f7fee0667b0457ef3c053386bb62df67391384b639ad7ab7
EXPECTED_MANIFEST_DIGEST=sha256:1dcd0a3f8f5f00f177a9b59c515969d59a8135e0623e5a2df57f7d046495e545
EXPECTED_OPENSHELL_VERSION=0.1.11
FOREIGN_INSTANCE_ID=4071fa3f-2a21-4108-8d50-d122eafac2c8
MANAGED_NAME=ods-tier1-default

LOG=$(mktemp "${TMPDIR:-/tmp}/ods-migration-preflight-gate.log.XXXXXX") || exit 2
WORK=$(mktemp -d "${TMPDIR:-/tmp}/ods-migration-preflight-gate-work.XXXXXX") || exit 2
chmod 0600 "$LOG"

exec 3>&1
exec >>"$LOG" 2>&1

ODS=${ODS:-}
CHECKOUT=${CHECKOUT:-}

finished=0

cleanup() {
    rm -rf "$WORK"
}

finish() {
    result=$1
    status=$2
    finished=1
    cleanup
    printf '%s\n' "$result" >&3
    printf '%s\n' "$result"
    exit "$status"
}

fail() {
    finish "FAIL: $1. Complete log: $LOG" 1
}

handle_exit() {
    status=$1
    if [ "$finished" -eq 0 ]; then
        cleanup
        result="FAIL: gate exited unexpectedly with status $status. Complete log: $LOG"
        printf '%s\n' "$result" >&3
        printf '%s\n' "$result"
    fi
}

trap 'handle_exit $?' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

printf '%s\n' "[gate] binary: $ODS"
printf '%s\n' "[gate] checkout: $CHECKOUT"
printf '%s\n' "[gate] log: $LOG"

if [ -z "$ODS" ] || [ -z "$CHECKOUT" ]; then
    fail 'ODS=<binary-path> and CHECKOUT=<profile-path> are required'
fi

canonical_path() {
    value=$1
    case "$value" in
        /*) ;;
        *) value="$PWD/$value" ;;
    esac
    directory=${value%/*}
    name=${value##*/}
    [ -n "$directory" ] || return 1
    [ -n "$name" ] || return 1
    [ "$name" != / ] || return 1
    (CDPATH= cd "$directory" && printf '%s/%s\n' "$(pwd -P)" "$name") || return 1
}

for command in git shasum awk cmp diff find grep openshell; do
    command -v "$command" >/dev/null 2>&1 || fail "required standard command '$command' is unavailable"
done

[ "$(uname)" = Darwin ] || fail 'this gate must run on macOS'
ODS=$(canonical_path "$ODS") || fail 'the ODS binary path is invalid'
CHECKOUT=$(canonical_path "$CHECKOUT") || fail 'the CHECKOUT path is invalid'
printf '%s\n' "[gate] canonical binary: $ODS"
printf '%s\n' "[gate] canonical checkout: $CHECKOUT"
[ ! -L "$ODS" ] || fail 'the ODS path must not be a symlink'
[ ! -L "$CHECKOUT" ] || fail 'the CHECKOUT path must not be a symlink'
[ -f "$ODS" ] || fail 'the ODS path is not a regular file'
[ -d "$CHECKOUT" ] || fail 'the CHECKOUT path is not a directory'
[ -x "$ODS" ] || fail 'the ODS binary is not executable; transfer must preserve its executable bit'

actual_checksum=$(shasum -a 256 "$ODS" | awk '{print $1}') || fail 'binary checksum could not be read'
printf '%s\n' "[gate] binary SHA-256: $actual_checksum"
[ "$actual_checksum" = "$EXPECTED_ODS_SHA256" ] || fail "binary checksum is $actual_checksum"

git_inside_work_tree=$(git -C "$CHECKOUT" rev-parse --is-inside-work-tree) || fail 'CHECKOUT is not a Git work tree'
printf '%s\n' "[gate] checkout is Git work tree: $git_inside_work_tree"
[ "$git_inside_work_tree" = true ] || fail 'CHECKOUT is not a Git work tree'
git_status=$(git -C "$CHECKOUT" status --porcelain) || fail 'CHECKOUT status could not be read'
printf '%s\n' "[gate] checkout status: ${git_status:-clean}"
[ -z "$git_status" ] || fail 'CHECKOUT contains local changes'
for required_file in ods.lock.yaml policies/tier1.yaml scripts/mac-migration-preflight-gate.sh; do
    [ -f "$CHECKOUT/$required_file" ] || fail "CHECKOUT is missing $required_file"
done

profile_output=$("$ODS" --profile-path "$CHECKOUT" profile validate "$CHECKOUT") || fail 'profile validation failed'
printf '%s\n' "$profile_output"
printf '%s\n' "$profile_output" | grep -F "Manifest digest: $EXPECTED_MANIFEST_DIGEST" >/dev/null || fail 'manifest digest does not match the reviewed profile'

actual_openshell_version=$(openshell --version) || fail 'OpenShell version could not be read'
printf '%s\n' "[gate] OpenShell: $actual_openshell_version"
[ "$actual_openshell_version" = "openshell $EXPECTED_OPENSHELL_VERSION" ] || fail "OpenShell is $actual_openshell_version"

capture() {
    destination=$1
    shift
    printf '%s\n' "[gate] + $*"
    "$@" >"$destination" 2>&1
    status=$?
    cat "$destination"
    return "$status"
}

snapshot_ods_state() {
    state_directory="$HOME/.local/state/ods"
    if [ -d "$state_directory" ]; then
        find "$state_directory" -type f -exec shasum -a 256 {} + | sort
    else
        printf '%s\n' 'no-ods-state'
    fi
}

sandbox_stable_snapshot() {
    awk '
        /"id":/ || /"name":/ || /"phase":/ || /"policy_hash":/ || /"workspace":/ || /"attached_providers":/ { print }
    ' "$1"
}

provider_stable_snapshot() {
    awk '
        /"id":/ || /"name":/ || /"type":/ || /"workspace":/ { print }
    ' "$1"
}

policy_semantic_snapshot() {
    awk '/"hash":/ { print }' "$1"
}

compare_snapshots() {
    label=$1
    before=$2
    after=$3
    printf '%s\n' "[gate] comparing $label before/after snapshots"
    if cmp -s "$before" "$after"; then
        printf '%s\n' "[gate] $label snapshot is unchanged"
    else
        printf '%s\n' "[gate] $label snapshot changed; unified diff follows"
        diff -u "$before" "$after" || true
        fail "the $label snapshot changed"
    fi
}

capture_before_snapshots() {
    capture "$WORK/gateway.before" openshell status -o json --workspace default --color never || return 1
    capture "$WORK/sandboxes.before" openshell sandbox list -o json --page-size 100 --workspace default --color never || return 1
    capture "$WORK/providers.before" openshell provider list -o json --page-size 100 --workspace default --color never || return 1
    capture "$WORK/base-policy.before" openshell policy get "$MANAGED_NAME" --base --workspace default -o json --color never || return 1
    capture "$WORK/effective-policy.before" openshell policy get "$MANAGED_NAME" --full --workspace default -o json --color never || return 1
    capture "$WORK/ods-state.before" snapshot_ods_state || return 1
}

capture_after_snapshots() {
    capture "$WORK/gateway.after" openshell status -o json --workspace default --color never || return 1
    capture "$WORK/sandboxes.after" openshell sandbox list -o json --page-size 100 --workspace default --color never || return 1
    capture "$WORK/providers.after" openshell provider list -o json --page-size 100 --workspace default --color never || return 1
    capture "$WORK/base-policy.after" openshell policy get "$MANAGED_NAME" --base --workspace default -o json --color never || return 1
    capture "$WORK/effective-policy.after" openshell policy get "$MANAGED_NAME" --full --workspace default -o json --color never || return 1
    capture "$WORK/ods-state.after" snapshot_ods_state || return 1
}

printf '%s\n' '[gate] capturing the before state'
capture_before_snapshots || fail 'before-state snapshot failed'

sandbox_stable_snapshot "$WORK/sandboxes.before" >"$WORK/sandboxes-stable.before"
provider_stable_snapshot "$WORK/providers.before" >"$WORK/providers-stable.before"
policy_semantic_snapshot "$WORK/base-policy.before" >"$WORK/base-policy-semantic.before"
policy_semantic_snapshot "$WORK/effective-policy.before" >"$WORK/effective-policy-semantic.before"

foreign_count=$(awk -v id="$FOREIGN_INSTANCE_ID" '$0 ~ id { count++ } END { print count + 0 }' "$WORK/sandboxes-stable.before")
printf '%s\n' "[gate] foreign-instance matches before: $foreign_count"
[ "$foreign_count" -eq 1 ] || fail 'the exact foreign instance was not present exactly once before the gate'
managed_count=$(awk -v name="$MANAGED_NAME" '$0 ~ name { count++ } END { print count + 0 }' "$WORK/sandboxes-stable.before")
printf '%s\n' "[gate] managed-default matches before: $managed_count"
[ "$managed_count" -eq 1 ] || fail 'the managed default was not present exactly once before the gate'

printf '%s\n' '[gate] running the read-only migration preflight'
capture "$WORK/preflight" "$ODS" --profile-path "$CHECKOUT" t1 migration-preflight --instance "$FOREIGN_INSTANCE_ID" || fail 'migration preflight failed'

grep -F "Source instance ID: $FOREIGN_INSTANCE_ID" "$WORK/preflight" >/dev/null || fail 'preflight did not use the exact foreign instance ID'
grep -F "Target physical name: $MANAGED_NAME" "$WORK/preflight" >/dev/null || fail 'preflight did not resolve the managed default target'
grep -F 'Mode: dry run; no mutation commands' "$WORK/preflight" >/dev/null || fail 'preflight did not declare dry-run mode'
grep -F 'Commands: 0' "$WORK/preflight" >/dev/null || fail 'preflight did not emit zero commands'
grep -F 'Preflight plan hash: ' "$WORK/preflight" >/dev/null || fail 'preflight omitted its plan hash'

printf '%s\n' '[gate] capturing the after state'
capture_after_snapshots || fail 'after-state snapshot failed'

sandbox_stable_snapshot "$WORK/sandboxes.after" >"$WORK/sandboxes-stable.after"
provider_stable_snapshot "$WORK/providers.after" >"$WORK/providers-stable.after"
policy_semantic_snapshot "$WORK/base-policy.after" >"$WORK/base-policy-semantic.after"
policy_semantic_snapshot "$WORK/effective-policy.after" >"$WORK/effective-policy-semantic.after"

foreign_count=$(awk -v id="$FOREIGN_INSTANCE_ID" '$0 ~ id { count++ } END { print count + 0 }' "$WORK/sandboxes-stable.after")
printf '%s\n' "[gate] foreign-instance matches after: $foreign_count"
[ "$foreign_count" -eq 1 ] || fail 'the exact foreign instance was not present exactly once after the gate'
managed_count=$(awk -v name="$MANAGED_NAME" '$0 ~ name { count++ } END { print count + 0 }' "$WORK/sandboxes-stable.after")
printf '%s\n' "[gate] managed-default matches after: $managed_count"
[ "$managed_count" -eq 1 ] || fail 'the managed default was not present exactly once after the gate'

compare_snapshots 'gateway' "$WORK/gateway.before" "$WORK/gateway.after"
compare_snapshots 'stable sandbox' "$WORK/sandboxes-stable.before" "$WORK/sandboxes-stable.after"
compare_snapshots 'stable provider' "$WORK/providers-stable.before" "$WORK/providers-stable.after"
compare_snapshots 'base-policy semantic hash' "$WORK/base-policy-semantic.before" "$WORK/base-policy-semantic.after"
compare_snapshots 'effective-policy semantic hash' "$WORK/effective-policy-semantic.before" "$WORK/effective-policy-semantic.after"
compare_snapshots 'ODS state' "$WORK/ods-state.before" "$WORK/ods-state.after"

finish "PASS: Mac M5.2 migration-preflight acceptance gate. Complete log: $LOG" 0
