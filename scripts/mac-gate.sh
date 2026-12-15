#!/bin/sh

set -u

EXPECTED_ODS_SHA256=98758be22e134b996df34a43551b774d9cd7ea8a6a13b124b2a7f3f7f7d0bdd6
EXPECTED_MANIFEST_DIGEST=sha256:1dcd0a3f8f5f00f177a9b59c515969d59a8135e0623e5a2df57f7d046495e545
EXPECTED_OPENSHELL_VERSION=0.1.11
FOREIGN_INSTANCE_ID=4071fa3f-2a21-4108-8d50-d122eafac2c8
MANAGED_NAME=ods-tier1-default

LOG=$(mktemp "${TMPDIR:-/tmp}/ods-mac-gate.log.XXXXXX") || exit 2
WORK=$(mktemp -d "${TMPDIR:-/tmp}/ods-mac-gate-work.XXXXXX") || exit 2
chmod 0600 "$LOG"

exec 3>&1
exec >>"$LOG" 2>&1

ODS=${ODS:-}
CHECKOUT=${CHECKOUT:-}

finished=0
restore_needed=0

cleanup() {
    if [ "$restore_needed" -eq 1 ] && [ -n "${ODS:-}" ]; then
        printf '%s\n' '[cleanup] attempting one reconciliation to restore the managed default'
        if "$ODS" --profile-path "$CHECKOUT" t1 reconcile --role default \
            >"$WORK/cleanup-reconcile" 2>&1; then
            printf '%s\n' '[cleanup] reconciliation restored a healthy managed default'
        else
            printf '%s\n' '[cleanup] reconciliation failed; output follows'
        fi
        cat "$WORK/cleanup-reconcile" || true
    fi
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

actual_checksum=$(shasum -a 256 "$ODS" | awk '{print $1}') || fail 'binary checksum could not be read'
printf '%s\n' "[gate] binary SHA-256: $actual_checksum"
[ "$actual_checksum" = "$EXPECTED_ODS_SHA256" ] || fail "binary checksum is $actual_checksum"
chmod 0755 "$ODS" || fail 'the delivered binary could not be made executable'

git_inside_work_tree=$(git -C "$CHECKOUT" rev-parse --is-inside-work-tree)
printf '%s\n' "[gate] checkout is Git work tree: $git_inside_work_tree"
[ "$git_inside_work_tree" = true ] || fail 'CHECKOUT is not a Git work tree'
git_status=$(git -C "$CHECKOUT" status --porcelain)
printf '%s\n' "[gate] checkout status: ${git_status:-clean}"
[ -z "$git_status" ] || fail 'CHECKOUT contains local changes'
for required_file in ods.lock.yaml policies/tier1.yaml scripts/mac-gate.sh; do
    [ -f "$CHECKOUT/$required_file" ] || fail "CHECKOUT is missing $required_file"
done

profile_output=$("$ODS" --profile-path "$CHECKOUT" profile validate "$CHECKOUT") || fail 'profile validation failed'
printf '%s\n' "$profile_output"
printf '%s\n' "$profile_output" | grep -F "Manifest digest: $EXPECTED_MANIFEST_DIGEST" >/dev/null || fail 'manifest digest does not match the reviewed profile'

actual_openshell_version=$(openshell --version) || fail 'OpenShell version could not be read'
printf '%s\n' "[gate] OpenShell: $actual_openshell_version"
[ "$actual_openshell_version" = "openshell $EXPECTED_OPENSHELL_VERSION" ] || fail "OpenShell is $actual_openshell_version"

ods_status() {
    "$ODS" --profile-path "$CHECKOUT" status
}

ods_verify() {
    "$ODS" --profile-path "$CHECKOUT" t1 verify --role default
}

ods_reconcile() {
    "$ODS" --profile-path "$CHECKOUT" t1 reconcile --role default
}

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
        /"id":/ || /"name":/ || /"phase":/ || /"policy_hash":/ || /"workspace":/ { print }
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

printf '%s\n' '[gate] capturing the before state'
capture "$WORK/status.before" ods_status || fail 'before status failed'
capture "$WORK/verify.before" ods_verify || fail 'before verification was not healthy'
capture "$WORK/sandboxes.before" openshell sandbox list -o json --page-size 100 || fail 'sandbox snapshot failed'
capture "$WORK/providers.before" openshell provider list -o json --page-size 100 || fail 'provider snapshot failed'
capture "$WORK/base-policy.before" openshell policy get "$MANAGED_NAME" --base --workspace default -o json --color never || fail 'base-policy snapshot failed'
capture "$WORK/effective-policy.before" openshell policy get "$MANAGED_NAME" --full --workspace default -o json --color never || fail 'effective-policy snapshot failed'
capture "$WORK/ods-state.before" snapshot_ods_state || fail 'ODS state snapshot failed'

sandbox_stable_snapshot "$WORK/sandboxes.before" >"$WORK/sandboxes-stable.before"
provider_stable_snapshot "$WORK/providers.before" >"$WORK/providers-stable.before"
policy_semantic_snapshot "$WORK/base-policy.before" >"$WORK/base-policy-semantic.before"
policy_semantic_snapshot "$WORK/effective-policy.before" >"$WORK/effective-policy-semantic.before"

grep -F 'Status: ok' "$WORK/status.before" >/dev/null || fail 'before status was not ok'
grep -F 'Host state: present' "$WORK/status.before" >/dev/null || fail 'before status had no ODS host state'
grep -F 'Status: healthy' "$WORK/verify.before" >/dev/null || fail 'before verification was not healthy'

foreign_line="- tier1 [$FOREIGN_INSTANCE_ID] foreign "
foreign_count=$(grep -F -- "$foreign_line" "$WORK/status.before" | wc -l | tr -d ' ')
printf '%s\n' "[gate] foreign matches before: $foreign_count"
[ "$foreign_count" -eq 1 ] || fail "the foreign tier1 instance was not found exactly once before the gate"

printf '%s\n' '[gate] creating only reversible managed-default drift'
cp "$CHECKOUT/policies/tier1.yaml" "$WORK/tier1.yaml" || fail 'policy could not be copied'
awk '
    $0 == "filesystem_policy:" { in_filesystem = 1; print; next }
    in_filesystem && $0 == "  read_only:" { in_read_only = 1; print; next }
    in_read_only && $0 ~ /^  read_write:/ { in_read_only = 0 }
    in_read_only && $0 ~ /^    - / {
        if (count == 0) {
            first = substr($0, 7)
            count = 1
            next
        }
        if (count == 1) {
            second = substr($0, 7)
            count = 2
            print "    - " second
            print "    - " first
            next
        }
    }
    { print }
' "$WORK/tier1.yaml" >"$WORK/tier1.drifted.yaml" || fail 'policy drift could not be rendered'

drifted_entries=$(awk '
    /^  read_only:/ { in_read_only = 1; next }
    /^  read_write:/ { in_read_only = 0 }
    in_read_only && /^    - \// {
        print substr($0, 7)
        if (++count == 2) exit
    }
' "$WORK/tier1.drifted.yaml" | tr '\n' ' ')
printf '%s\n' "[gate] drifted read-only entries: $drifted_entries"
[ "$drifted_entries" = '/usr /bin ' ] || fail 'the first two read-only policy entries were not swapped'

openshell policy lint "$WORK/tier1.drifted.yaml" || fail 'drifted policy failed lint'
restore_needed=1
openshell policy set "$MANAGED_NAME" --policy "$WORK/tier1.drifted.yaml" --wait || fail 'drifted policy could not be applied'
openshell sandbox exec -n "$MANAGED_NAME" -- /bin/sh -c 'printf "%s\n" "# ODS Mac gate harmless drift" >> /sandbox/.tmux.conf' || fail 'harmless guest-file drift could not be applied'

printf '%s\n' '[gate] proving verification fails closed on induced drift'
if capture "$WORK/verify.drifted" ods_verify; then
    fail 'verification incorrectly accepted induced drift'
fi
grep -F 'Status: drifted' "$WORK/verify.drifted" >/dev/null || fail 'drifted verification did not report drifted status'
grep -F 'base-policy' "$WORK/verify.drifted" >/dev/null || fail 'drifted verification did not report policy drift'
grep -F '/sandbox/.tmux.conf' "$WORK/verify.drifted" >/dev/null || fail 'drifted verification did not report guest-file drift'
grep -F 'Next action: Run "ods t1 reconcile --role default"' "$WORK/verify.drifted" >/dev/null || fail 'drifted verification lacked a reconcile action'

printf '%s\n' '[gate] reconciling the managed default'
capture "$WORK/reconcile.first" ods_reconcile || fail 'first reconciliation failed'
grep -F 'Status: healthy' "$WORK/reconcile.first" >/dev/null || fail 'first reconciliation did not report healthy'
if grep -F 'Commands: 0' "$WORK/reconcile.first" >/dev/null; then
    fail 'first reconciliation executed no commands despite induced drift'
fi

printf '%s\n' '[gate] proving reconciliation is idempotent'
capture "$WORK/reconcile.second" ods_reconcile || fail 'second reconciliation failed'
grep -F 'Status: healthy' "$WORK/reconcile.second" >/dev/null || fail 'second reconciliation did not report healthy'
grep -F 'Commands: 0' "$WORK/reconcile.second" >/dev/null || fail 'second reconciliation was not idempotent'
restore_needed=0

printf '%s\n' '[gate] capturing and comparing the after state'
capture "$WORK/verify.after" ods_verify || fail 'after verification was not healthy'
capture "$WORK/status.after" ods_status || fail 'after status failed'
capture "$WORK/sandboxes.after" openshell sandbox list -o json --page-size 100 || fail 'after sandbox snapshot failed'
capture "$WORK/providers.after" openshell provider list -o json --page-size 100 || fail 'after provider snapshot failed'
capture "$WORK/base-policy.after" openshell policy get "$MANAGED_NAME" --base --workspace default -o json --color never || fail 'after base-policy snapshot failed'
capture "$WORK/effective-policy.after" openshell policy get "$MANAGED_NAME" --full --workspace default -o json --color never || fail 'after effective-policy snapshot failed'
capture "$WORK/ods-state.after" snapshot_ods_state || fail 'after ODS state snapshot failed'

sandbox_stable_snapshot "$WORK/sandboxes.after" >"$WORK/sandboxes-stable.after"
provider_stable_snapshot "$WORK/providers.after" >"$WORK/providers-stable.after"
policy_semantic_snapshot "$WORK/base-policy.after" >"$WORK/base-policy-semantic.after"
policy_semantic_snapshot "$WORK/effective-policy.after" >"$WORK/effective-policy-semantic.after"

grep -F 'Status: healthy' "$WORK/verify.after" >/dev/null || fail 'after verification was not healthy'
grep -F 'Status: ok' "$WORK/status.after" >/dev/null || fail 'after status was not ok'
foreign_count=$(grep -F -- "$foreign_line" "$WORK/status.after" | wc -l | tr -d ' ')
printf '%s\n' "[gate] foreign matches after: $foreign_count"
[ "$foreign_count" -eq 1 ] || fail "the foreign tier1 instance was not preserved exactly once after the gate"

compare_snapshots 'status' "$WORK/status.before" "$WORK/status.after"
compare_snapshots 'stable sandbox' "$WORK/sandboxes-stable.before" "$WORK/sandboxes-stable.after"
compare_snapshots 'stable provider' "$WORK/providers-stable.before" "$WORK/providers-stable.after"
compare_snapshots 'base-policy semantic hash' "$WORK/base-policy-semantic.before" "$WORK/base-policy-semantic.after"
compare_snapshots 'effective-policy semantic hash' "$WORK/effective-policy-semantic.before" "$WORK/effective-policy-semantic.after"
compare_snapshots 'ODS state' "$WORK/ods-state.before" "$WORK/ods-state.after"

finish "PASS: Mac M4.5 acceptance gate. Complete log: $LOG" 0
