# Thin task runner for openshell-dev-setup
# Requires: just (brew install just)

set shell := ["zsh", "-cu"]

default:
    @just --list

# Create a detached sandbox, wire SSH config, and optionally upload guest/
create name policy="policies/base.yaml" image="":
    @if [ -n "{{image}}" ]; then         ./scripts/create "{{name}}" --policy "{{policy}}" --from "{{image}}";     else         ./scripts/create "{{name}}" --policy "{{policy}}";     fi

# Connect to a sandbox over SSH + tmux -CC (pass --plain for non-iTerm2 terminals)
ssh name *args:
    ./scripts/ssh "{{name}}" {{args}}

# Cleanly flush and stop a sandbox
stop name:
    openshell sandbox exec -n "{{name}}" -- sync || true
    openshell sandbox stop "{{name}}"

# Start a previously stopped sandbox
start name:
    openshell sandbox start "{{name}}"

# Upload guest/ configs and run bootstrap.sh inside a sandbox
bootstrap name:
    openshell sandbox upload "{{name}}" ./guest /home/sandbox/.openshell-guest
    openshell sandbox exec -n "{{name}}" -- /home/sandbox/.openshell-guest/bootstrap.sh

# Migrate /home/sandbox (and optionally /sandbox) from an old sandbox to a freshly built one
refresh old new image="" policy="policies/base.yaml":
    @if [ -n "{{image}}" ]; then         ./scripts/refresh "{{old}}" "{{new}}" --from "{{image}}" --policy "{{policy}}";     else         ./scripts/refresh "{{old}}" "{{new}}" --policy "{{policy}}";     fi

# Harvest git commits from a source sandbox into a target sandbox over SSH
harvest src_sandbox src_repo dst_sandbox dst_repo branch="main":
    ./scripts/harvest "{{src_sandbox}}" "{{src_repo}}" "{{dst_sandbox}}" "{{dst_repo}}" "{{branch}}"

# Validate local macOS gateway.toml before restarting Homebrew service
preflight-macos path="~/.config/openshell/gateway.toml":
    openshell-gateway config preflight --path {{path}}
