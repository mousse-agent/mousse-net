#!/usr/bin/env bash
set -euo pipefail

# Checks that every spec/contract/<service>/ directory has a non-empty VERSION
# file, and that any pull-request change to a contract sample file also updates
# that directory's VERSION to the deployed version it matches.

base_ref="${1:-origin/main}"

shopt -s nullglob
dirs=(spec/contract/*/)
if [ "${#dirs[@]}" -eq 0 ]; then
  echo "No contract sample directories found under spec/contract/."
  exit 0
fi

failed=0

for dir in "${dirs[@]}"; do
  dir="${dir%/}"
  version_file="$dir/VERSION"

  if [ ! -f "$version_file" ]; then
    echo "ERROR: $dir is missing $version_file."
    failed=1
    continue
  fi

  version="$(tr -d '[:space:]' < "$version_file")"
  if [ -z "$version" ]; then
    echo "ERROR: $version_file is empty."
    failed=1
    continue
  fi

  changed_samples="$(
    git diff --name-only "$base_ref" HEAD -- "$dir" \
      | awk -v v="$version_file" -v r="$dir/README.md" '$0 != v && $0 != r'
  )"

  if [ -n "$changed_samples" ]; then
    if ! git diff --name-only "$base_ref" HEAD -- "$version_file" | grep -qxF "$version_file"; then
      echo "ERROR: contract sample(s) changed in $dir without updating $version_file:"
      printf '  %s\n' $changed_samples
      failed=1
      continue
    fi

    if git cat-file -e "$base_ref:$version_file" 2>/dev/null; then
      old_version="$(git show "$base_ref:$version_file" | tr -d '[:space:]')"
      if [ "$old_version" = "$version" ]; then
        echo "ERROR: contract sample(s) changed in $dir, but $version_file still says '$version'."
        failed=1
        continue
      fi
    fi
  fi
done

if [ "$failed" -ne 0 ]; then
  exit 1
fi

echo "Contract sample version check passed."
