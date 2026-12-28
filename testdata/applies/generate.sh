#!/usr/bin/env bash
# Records what really happens when each change is applied.
#
# For every scenario: apply before.tf, optionally run between.py (something
# Terraform does not know about), plan after.tf, save plan.json, then apply that
# exact plan and save what Terraform did as outcome.json. The outcome is recorded,
# never written by hand: the tests compare tfimpact's prediction with it.
#
# Requires terraform, jq, and a Python with moto[server] (PYTHON, default python3).
# Nothing contacts AWS: the provider is pointed at a local moto server.
#
#   ./generate.sh                 # every scenario
#   ./generate.sh s3-not-empty    # some
#   JOBS=4 ./generate.sh          # in parallel, one moto server for each scenario
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
export PYTHON="${PYTHON:-python3}" TF_IN_AUTOMATION=1 here
export AWS_ACCESS_KEY_ID=testing AWS_SECRET_ACCESS_KEY=testing AWS_DEFAULT_REGION=eu-west-2
export work="${TMPDIR:-/tmp}/tfimpact-applies"
mkdir -p "$work/root" "$work/plugins"
export TF_PLUGIN_CACHE_DIR="$work/plugins" # links the provider instead of copying it for every scenario

# One init, shared by every scenario.
cp "$here/provider.tf" "$work/root/"
terraform -chdir="$work/root" init -input=false -no-color >/dev/null

scenario() {
  set -euo pipefail
  local f="$1" port="$2" d="$work/$1"
  rm -rf "$d"; mkdir -p "$d"
  cp -r "$work/root/." "$d/"
  export AWS_ENDPOINT_URL="http://127.0.0.1:$port"
  "$PYTHON" -c 'import sys; from moto.server import main; main(sys.argv[1:])' -p "$port" >"$d/moto.log" 2>&1 &
  moto_pid=$!
  trap 'kill "$moto_pid" 2>/dev/null || true' EXIT
  for _ in $(seq 1 60); do curl -fs -o /dev/null "$AWS_ENDPOINT_URL/moto-api/" && break; sleep 0.5; done
  cp "$here/$f/before.tf" "$d/main.tf"
  (cd "$d" && terraform apply -input=false -auto-approve -no-color >before.log 2>&1) || { echo "$f: setup failed" >&2; tail -20 "$d/before.log" >&2; return 1; }
  if [ -f "$here/$f/between.py" ]; then "$PYTHON" "$here/$f/between.py" >"$d/between.log" 2>&1 || { echo "$f: between failed" >&2; tail -5 "$d/between.log" >&2; return 1; }; fi
  cp "$here/$f/after.tf" "$d/main.tf"
  if [ -d "$here/$f/modules" ]; then cp -r "$here/$f/modules" "$d/" && terraform -chdir="$d" init -input=false -no-color >/dev/null; fi
  (cd "$d" && terraform plan -input=false -no-color -out=tfplan >plan.log 2>&1) || { echo "$f: plan failed" >&2; tail -20 "$d/plan.log" >&2; return 1; }
  (cd "$d" && terraform show -json tfplan) | jq -S . >"$here/$f/plan.json"
  (cd "$d" && timeout "${APPLY_TIMEOUT:-240}" terraform apply -input=false -json tfplan >apply.jsonl 2>/dev/null) || true
  # An old object that could not be deleted after its replacement was made. Terraform prints the error without saying which.
  (cd "$d" && terraform show -json) | jq '[.values.root_module? // {} | recurse(.child_modules[]?) | .resources[]? | select(.deposed_key) | {address, action: "delete"}] | unique' >"$d/deposed.json"
  # What the state still lists and AWS no longer has. Versioning cannot be deleted; it goes back to never enabled.
  (cd "$d" && terraform plan -refresh-only -input=false -no-color -out=after.tfplan >after.log 2>&1) || { echo "$f: second plan failed" >&2; return 1; }
  (cd "$d" && terraform show -json after.tfplan) | jq '[.resource_drift[]? | select(.change.actions == ["delete"] or .change.after.versioning_configuration[0].status? == "Disabled") | .address] | sort' >"$d/vanished.json"
  jq -S -s --slurpfile vanished "$d/vanished.json" --slurpfile deposed "$d/deposed.json" '{
    vanished: $vanished[0],
    failed: ([.[] | select(.type=="apply_errored") | .hook | {address: .resource.addr, action}] + $deposed[0] | unique),
    completed: ([.[] | select(.type=="apply_complete") | .hook | select(.action != "read") | {address: .resource.addr, action}] | unique),
    errors: ([.[] | select(.["@level"]=="error" and .diagnostic) | .diagnostic | (.detail + " " + .summary) | gsub("RequestID: [^,]*, ";"") | gsub("HostID: [^,]*, ";"") | gsub("^ +| +$";"")] | unique)
  }' "$d/apply.jsonl" >"$here/$f/outcome.json"
  echo "$f: $(jq -r '[.failed[]|.action+" "+.address]|if length==0 then "applied" else "FAILED "+join(", ") end' "$here/$f/outcome.json")"
}
export -f scenario

if [ $# -gt 0 ]; then names=("$@"); else names=(); for p in "$here"/*/; do names+=("$(basename "$p")"); done; fi
port=5100
for n in "${names[@]}"; do port=$((port + 1)); printf '%s %s\n' "$n" "$port"; done |
  xargs -P "${JOBS:-1}" -L 1 bash -c 'scenario "$1" "$2"' _
