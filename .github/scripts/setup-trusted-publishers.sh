#!/usr/bin/env bash
# One-time bootstrap for npm Trusted Publishing (OIDC) for every package
# published by .github/workflows/publish.yml.
#
# Run once locally as an npm maintainer (npm >= 11.5.1, `npm login` first):
#
#   .github/scripts/setup-trusted-publishers.sh
#
# This is required before the first CI publish of a new package name:
# without a trusted publisher configured for it, the workflow's OIDC token
# is rejected and `npm publish` fails. Existing packages keep working
# because their trusted publishers were configured when they were created.
# Re-running the script is safe: packages that already have a trusted
# publisher are skipped.
set -euo pipefail

repo="FluffyLabs/typeberry-native"
workflow="publish.yml"

packages=(
  "@typeberry/native"
  "@typeberry/bandersnatch-native-darwin-arm64"
  "@typeberry/bandersnatch-native-linux-arm64-gnu"
  "@typeberry/bandersnatch-native-linux-x64-gnu"
  "@typeberry/ed25519-native-darwin-arm64"
  "@typeberry/ed25519-native-linux-arm64-gnu"
  "@typeberry/ed25519-native-linux-x64-gnu"
  "@typeberry/reed-solomon-native-darwin-arm64"
  "@typeberry/reed-solomon-native-linux-arm64-gnu"
  "@typeberry/reed-solomon-native-linux-x64-gnu"
)

if ! npm whoami >/dev/null 2>&1; then
  echo "Not logged in to npm. Run 'npm login' first." >&2
  exit 1
fi

failed=0
for package in "${packages[@]}"; do
  echo "Configuring trusted publisher for ${package}..."
  if output=$(npm trust github "$package" --file "$workflow" --repo "$repo" --allow-publish --yes 2>&1); then
    echo "$output"
  elif echo "$output" | grep -qiE "already exists|already configured"; then
    echo "Trusted publisher for ${package} already exists, skipping."
  else
    echo "Failed to configure trusted publisher for ${package}:" >&2
    echo "$output" >&2
    failed=1
  fi
done

exit "$failed"
