#!/usr/bin/env bash
# Review crate additions, removals and renames explicitly, including implicit path dependencies.
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C

expected=(
  bench client control control-graphql control-schema db diag dial edge gateway intercept
  limiter-bench limiter-client limiter-core limiter-proto limiter-server mcp ops policy
  pool pool-api pool-common provider proxyx session-common source store verify warmer
)
actual=$(cargo metadata --locked --offline --format-version 1 --no-deps |
  jq -er '.workspace_root as $root | .packages[] | [.name, (.manifest_path | ltrimstr($root + "/"))] | @tsv' | sort)

# A crate excluded from Cargo's graph must not silently lose its CI coverage.
shopt -s nullglob
manifests=(crates/*/Cargo.toml)
diff -u <(printf 'crates/%s/Cargo.toml\n' "${expected[@]}" | sort) <(printf '%s\n' "${manifests[@]}" | sort)
for dir in "${expected[@]}"; do
  package="proxyx-$dir"
  if [[ $dir == proxyx ]]; then package=proxyx; fi
  printf '%s\tcrates/%s/Cargo.toml\n' "$package" "$dir"
done | sort | diff -u - <(printf '%s\n' "$actual")
printf 'workspace: %s packages match the reviewed manifests\n' "${#expected[@]}"
