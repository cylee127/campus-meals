#!/usr/bin/env bash
# Public source copy, local provider mirror, and mock tests only. No live plan.
set -euo pipefail
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1
repo=$(pwd)
output=${1:-.local/infra-check-$(date +%Y%m%d-%H%M%S)-$$}
if [[ -x .venv/Scripts/python.exe ]]; then python="$repo/.venv/Scripts/python.exe"; else python=$(command -v python3); fi
tools="$repo/.local/p3-tools/bin"
[[ -x "$tools/terraform.exe" && -x "$tools/tflint.exe" ]] || {
  echo 'Expected reviewed local Terraform and TFLint tools in .local/p3-tools/bin.' >&2
  exit 2
}
"$python" scripts/prepare-infra-check.py --source terraform --output "$output" --mirror .local/p3-tools/mirror
output=$(cd "$output" && pwd)
output_native=$(cygpath -am "$output")
config=$(cygpath -am "$output/offline.tfrc")
lint_config=$(cygpath -am "$output/tflint.hcl")
mkdir -p "$output/tmp"
temporary=$(cygpath -am "$output/tmp")
steps="$output/step-exits.tsv"
: > "$steps"
# A new process environment excludes API credentials, TF_CLI_ARGS and user overrides.
# HOME is not reassigned; both tools receive explicit, generated configuration paths.
clean() {
  env -i PATH="$PATH" SystemRoot="${SYSTEMROOT:-${SystemRoot:-C:/Windows}}" \
    TEMP="$temporary" TMP="$temporary" APPDATA="$temporary" USERPROFILE="${USERPROFILE:-}" \
    MSYS_NO_PATHCONV=1 CHECKPOINT_DISABLE=1 TF_CLI_CONFIG_FILE="$config" TF_IN_AUTOMATION=1 \
    TF_VAR_api_url=http://127.0.0.1:9/client/api TF_VAR_api_key=mock-api-key TF_VAR_secret_key=mock-secret-key \
    "$@"
}
step() {
  local name=$1 code
  shift
  set +e
  clean "$@" > "$output/$name.log" 2>&1
  code=$?
  set -e
  cat "$output/$name.log"
  printf '%s\t%s\n' "$name" "$code" >> "$steps"
  [[ $code == 0 ]] || return "$code"
}
cd "$output/source"
step terraform-version "$tools/terraform.exe" version -json
step tflint-version "$tools/tflint.exe" --version
step fmt "$tools/terraform.exe" fmt -check -recursive
step init "$tools/terraform.exe" init -backend=false -input=false -lockfile=readonly -no-color
step validate "$tools/terraform.exe" validate -no-color
step tflint "$tools/tflint.exe" --recursive --config="$lint_config" --no-color
step mock-tests "$tools/terraform.exe" test -no-color
step source-nat-tests "$python" -m unittest discover -s scripts -p test_verify_source_nat.py
cd "$repo"
"$python" scripts/prepare-infra-check.py --source terraform --output "$output_native" --verify > "$output/source-verification.json"
cat "$output/source-verification.json"
"$python" scripts/prepare-infra-check.py --source terraform --output "$output_native" --verify-results > "$output/results.json"
cat "$output/results.json"
echo 'local_infrastructure_gate=PASS'
