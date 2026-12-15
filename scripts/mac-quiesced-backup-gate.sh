#!/bin/sh

set -u

EXPECTED_ODS_SHA256=f51a7a8bbed3b52658fbc32b66b5dfe2b08f6a434b22d577084b667c38e3fa6f
EXPECTED_MANIFEST_DIGEST=sha256:1dcd0a3f8f5f00f177a9b59c515969d59a8135e0623e5a2df57f7d046495e545
EXPECTED_OPENSHELL_VERSION=0.1.11
EXPECTED_SOURCE_INSTANCE_ID=4071fa3f-2a21-4108-8d50-d122eafac2c8
MANAGED_NAME=ods-tier1-default

ODS=${ODS:-}
CHECKOUT=${CHECKOUT:-}
SOURCE_INSTANCE_ID=${SOURCE_INSTANCE_ID:-}
LOG=$(mktemp "${TMPDIR:-/tmp}/ods-quiesced-backup-gate.log.XXXXXX") || exit 2
WORK=$(mktemp -d "${TMPDIR:-/tmp}/ods-quiesced-backup-gate-work.XXXXXX") || exit 2
chmod 0600 "$LOG"

exec 3>&1
exec >>"$LOG" 2>&1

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
printf '%s\n' "[gate] source instance ID: $SOURCE_INSTANCE_ID"
printf '%s\n' "[gate] log: $LOG"

if [ -z "$ODS" ] || [ -z "$CHECKOUT" ] || [ -z "$SOURCE_INSTANCE_ID" ]; then
    fail 'ODS=<binary-path>, CHECKOUT=<profile-path>, and SOURCE_INSTANCE_ID=<exact-id> are required'
fi
[ "$SOURCE_INSTANCE_ID" = "$EXPECTED_SOURCE_INSTANCE_ID" ] || fail 'SOURCE_INSTANCE_ID does not match the reviewed foreign source'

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
    (CDPATH= cd "$directory" && printf '%s/%s\n' "$(pwd -P)" "$name") || return 1
}

for command in git shasum awk cmp diff find grep stat tar openshell; do
    command -v "$command" >/dev/null 2>&1 || fail "required standard command '$command' is unavailable"
done

[ "$(uname)" = Darwin ] || fail 'this gate must run on macOS'
ODS=$(canonical_path "$ODS") || fail 'the ODS binary path is invalid'
CHECKOUT=$(canonical_path "$CHECKOUT") || fail 'the CHECKOUT path is invalid'
[ ! -L "$ODS" ] || fail 'the ODS path must not be a symlink'
[ ! -L "$CHECKOUT" ] || fail 'the CHECKOUT path must not be a symlink'
[ -f "$ODS" ] || fail 'the ODS path is not a regular file'
[ -d "$CHECKOUT" ] || fail 'the CHECKOUT path is not a directory'
[ -x "$ODS" ] || fail 'the ODS binary is not executable'

actual_checksum=$(shasum -a 256 "$ODS" | awk '{print $1}') || fail 'binary checksum could not be read'
printf '%s\n' "[gate] binary SHA-256: $actual_checksum"
[ "$actual_checksum" = "$EXPECTED_ODS_SHA256" ] || fail "binary checksum is $actual_checksum"

git_inside_work_tree=$(git -C "$CHECKOUT" rev-parse --is-inside-work-tree) || fail 'CHECKOUT is not a Git work tree'
[ "$git_inside_work_tree" = true ] || fail 'CHECKOUT is not a Git work tree'
git_status=$(git -C "$CHECKOUT" status --porcelain) || fail 'CHECKOUT status could not be read'
printf '%s\n' "[gate] checkout status: ${git_status:-clean}"
[ -z "$git_status" ] || fail 'CHECKOUT contains local changes'
for required_file in ods.lock.yaml policies/tier1.yaml scripts/mac-quiesced-backup-gate.sh; do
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
}

capture_after_snapshots() {
    capture "$WORK/gateway.after" openshell status -o json --workspace default --color never || return 1
    capture "$WORK/sandboxes.after" openshell sandbox list -o json --page-size 100 --workspace default --color never || return 1
    capture "$WORK/providers.after" openshell provider list -o json --page-size 100 --workspace default --color never || return 1
    capture "$WORK/base-policy.after" openshell policy get "$MANAGED_NAME" --base --workspace default -o json --color never || return 1
    capture "$WORK/effective-policy.after" openshell policy get "$MANAGED_NAME" --full --workspace default -o json --color never || return 1
}

printf '%s\n' '[gate] capturing the before state'
capture_before_snapshots || fail 'before-state snapshot failed'
sandbox_stable_snapshot "$WORK/sandboxes.before" >"$WORK/sandboxes-stable.before"
provider_stable_snapshot "$WORK/providers.before" >"$WORK/providers-stable.before"
policy_semantic_snapshot "$WORK/base-policy.before" >"$WORK/base-policy-semantic.before"
policy_semantic_snapshot "$WORK/effective-policy.before" >"$WORK/effective-policy-semantic.before"

printf '%s\n' '[gate] running the read-only migration preflight'
capture "$WORK/preflight.before" "$ODS" --profile-path "$CHECKOUT" t1 migration-preflight --instance "$SOURCE_INSTANCE_ID" || fail 'migration preflight failed'
grep -F "Source instance ID: $SOURCE_INSTANCE_ID" "$WORK/preflight.before" >/dev/null || fail 'preflight did not use the exact source instance ID'
grep -F "Target physical name: $MANAGED_NAME" "$WORK/preflight.before" >/dev/null || fail 'preflight did not resolve the managed default'
grep -F 'Mode: dry run; no mutation commands' "$WORK/preflight.before" >/dev/null || fail 'preflight did not remain read-only'
grep -F 'Commands: 0' "$WORK/preflight.before" >/dev/null || fail 'preflight emitted commands'
grep -F 'Preflight plan hash: ' "$WORK/preflight.before" >"$WORK/preflight-hash.before" || fail 'preflight omitted its plan hash'

printf '%s\n' '[gate] running the quiesced backup'
capture "$WORK/backup" "$ODS" --profile-path "$CHECKOUT" t1 backup --instance "$SOURCE_INSTANCE_ID" || fail 'quiesced backup failed'
grep -F 'Status: verified' "$WORK/backup" >/dev/null || fail 'backup did not report verification'
grep -F 'Mode: read-only source; host backup only' "$WORK/backup" >/dev/null || fail 'backup mode was not reported'
grep -F 'Source root: /sandbox' "$WORK/backup" >/dev/null || fail 'backup source root was not fixed to /sandbox'
grep -F 'Quiescence passes: 3' "$WORK/backup" >/dev/null || fail 'backup did not record three quiescence passes'
grep -F 'Commands: 0' "$WORK/backup" >/dev/null || fail 'backup emitted sandbox mutation commands'

ARCHIVE=$(awk -F': ' '/^Archive: / { print $2 }' "$WORK/backup")
MANIFEST_PATH=${ARCHIVE%/*}/backup.json
BACKUP_ROOT="$HOME/.local/state/ods/backups/tier1/$SOURCE_INSTANCE_ID"
TARGET_INSTANCE_ID=$(awk -F': ' '/^Target instance ID: / { print $2 }' "$WORK/backup")
[ -n "$TARGET_INSTANCE_ID" ] || fail 'backup output omitted the target instance ID'
case "$ARCHIVE" in
    "$BACKUP_ROOT"/*) ;;
    *) fail 'backup archive is outside the fixed destination root' ;;
esac
[ -f "$ARCHIVE" ] || fail 'backup archive is not a regular file'
[ -f "$MANIFEST_PATH" ] || fail 'backup manifest is not a regular file'
[ ! -L "$ARCHIVE" ] || fail 'backup archive is a symlink'
[ ! -L "$MANIFEST_PATH" ] || fail 'backup manifest is a symlink'
archive_mode=$(stat -f %Lp "$ARCHIVE") || fail 'archive mode could not be read'
manifest_mode=$(stat -f %Lp "$MANIFEST_PATH") || fail 'manifest mode could not be read'
backup_directory_mode=$(stat -f %Lp "${ARCHIVE%/*}") || fail 'backup directory mode could not be read'
[ "$archive_mode" = 600 ] || fail "backup archive mode is $archive_mode, not 0600"
[ "$manifest_mode" = 600 ] || fail "backup manifest mode is $manifest_mode, not 0600"
[ "$backup_directory_mode" = 700 ] || fail "backup directory mode is $backup_directory_mode, not 0700"

grep -F "\"source_instance_id\": \"$SOURCE_INSTANCE_ID\"" "$MANIFEST_PATH" >/dev/null || fail 'manifest source instance ID does not match the reviewed source'
grep -F "\"target_instance_id\": \"$TARGET_INSTANCE_ID\"" "$MANIFEST_PATH" >/dev/null || fail 'manifest target instance ID does not match the backup output'
grep -F "\"target_name\": \"$MANAGED_NAME\"" "$MANIFEST_PATH" >/dev/null || fail 'manifest target name is not the managed default'
grep -F '"source_root": "/sandbox"' "$MANIFEST_PATH" >/dev/null || fail 'manifest source root is not /sandbox'
grep -F '"quiescence_passes": 3' "$MANIFEST_PATH" >/dev/null || fail 'manifest does not record three quiescence passes'

actual_archive_checksum=$(shasum -a 256 "$ARCHIVE" | awk '{print $1}') || fail 'archive checksum could not be read'
manifest_archive_checksum=$(grep -F '"archive_sha256":' "$MANIFEST_PATH" | sed 's/.*"sha256:\([^"]*\)".*/\1/')
[ -n "$manifest_archive_checksum" ] || fail 'manifest archive checksum could not be read'
[ "$actual_archive_checksum" = "$manifest_archive_checksum" ] || fail 'archive checksum does not match backup.json'

printf '%s\n' '[gate] verifying the archive without extraction'
/usr/bin/tar -tf "$ARCHIVE" >/dev/null || fail 'archive integrity verification failed'
entry_types=$(/usr/bin/tar -tvf "$ARCHIVE" | awk '{ print substr($1, 1, 1) }' | sort -u)
printf '%s\n' "[gate] archive entry types: $entry_types"
[ "$entry_types" = "$(printf '%s\n' '-' 'd' | sort)" ] || fail 'archive contains a symlink or special entry'

printf '%s\n' '[gate] running the read-only post-backup preflight'
capture "$WORK/preflight.after" "$ODS" --profile-path "$CHECKOUT" t1 migration-preflight --instance "$SOURCE_INSTANCE_ID" || fail 'post-backup preflight failed'
grep -F "Source instance ID: $SOURCE_INSTANCE_ID" "$WORK/preflight.after" >/dev/null || fail 'post-backup preflight did not use the exact source instance ID'
grep -F "Target physical name: $MANAGED_NAME" "$WORK/preflight.after" >/dev/null || fail 'post-backup preflight did not resolve the managed default'
grep -F 'Preflight plan hash: ' "$WORK/preflight.after" >"$WORK/preflight-hash.after" || fail 'post-backup preflight omitted its plan hash'
cmp -s "$WORK/preflight-hash.before" "$WORK/preflight-hash.after" || fail 'source or target inventory changed across the gate'

printf '%s\n' '[gate] capturing the after state'
capture_after_snapshots || fail 'after-state snapshot failed'
sandbox_stable_snapshot "$WORK/sandboxes.after" >"$WORK/sandboxes-stable.after"
provider_stable_snapshot "$WORK/providers.after" >"$WORK/providers-stable.after"
policy_semantic_snapshot "$WORK/base-policy.after" >"$WORK/base-policy-semantic.after"
policy_semantic_snapshot "$WORK/effective-policy.after" >"$WORK/effective-policy-semantic.after"

compare_snapshots gateway "$WORK/gateway.before" "$WORK/gateway.after"
compare_snapshots sandboxes "$WORK/sandboxes-stable.before" "$WORK/sandboxes-stable.after"
compare_snapshots providers "$WORK/providers-stable.before" "$WORK/providers-stable.after"
compare_snapshots base-policy "$WORK/base-policy-semantic.before" "$WORK/base-policy-semantic.after"
compare_snapshots effective-policy "$WORK/effective-policy-semantic.before" "$WORK/effective-policy-semantic.after"

foreign_count=$(awk -v id="$SOURCE_INSTANCE_ID" '$0 ~ id { count++ } END { print count + 0 }' "$WORK/sandboxes-stable.after")
managed_count=$(awk -v name="$MANAGED_NAME" '$0 ~ name { count++ } END { print count + 0 }' "$WORK/sandboxes-stable.after")
[ "$foreign_count" -eq 1 ] || fail 'the exact foreign instance was not preserved exactly once'
[ "$managed_count" -eq 1 ] || fail 'the managed default was not preserved exactly once'

finish "PASS: M5.3 quiesced backup gate. Backup: $ARCHIVE. Complete log: $LOG" 0
