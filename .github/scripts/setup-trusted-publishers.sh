#!/usr/bin/env bash
# One-time bootstrap for npm Trusted Publishing (OIDC) for every package
# published by .github/workflows/publish.yml.
#
# Run locally as an npm maintainer (npm >= 11.15.0, `npm login` first):
#
#   .github/scripts/setup-trusted-publishers.sh
#
# `npm trust` requires the package to already exist on the registry, so
# brand-new package names must first be published once with a regular
# authenticated `npm publish` (e.g. from the built artifacts). Only then can
# a trusted publisher be configured for them, after which CI publishes with
# OIDC. Packages that do not exist yet are reported and skipped.
#
# The first `npm trust` call requires two-factor authentication. Approve it
# in the browser and enable "skip two-factor authentication for the next
# 5 minutes" so the remaining calls in this run do not each ask for a code.
# Run this script in an interactive terminal: `npm trust` needs the
# terminal for the 2FA challenge.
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
  if ! npm view "$package" version >/dev/null 2>&1; then
    echo "Package ${package} does not exist on npm yet; publish it once with an authenticated 'npm publish' before configuring a trusted publisher. Skipping."
    continue
  fi

  echo "Configuring trusted publisher for ${package}..."
  # Run `npm trust` attached to the terminal (not in command substitution)
  # so the 2FA browser challenge can be completed. Detect an existing
  # configuration afterwards via `npm trust list` instead of scraping
  # the publish output.
  status=0
  npm trust github "$package" --file "$workflow" --repo "$repo" --allow-publish --yes || status=$?

  if [ "$status" -eq 0 ]; then
    :
  elif npm trust list "$package" --json 2>/dev/null | grep -q "\"file\": \"$workflow\""; then
    echo "Trusted publisher for ${package} already exists, skipping."
  else
    echo "Failed to configure trusted publisher for ${package} (exit code ${status}). If a 2FA challenge was shown, approve it in the browser (and enable the 5-minute skip) and re-run the script." >&2
    failed=1
  fi

  # Avoid rate limiting between calls (see `npm help trust` bulk usage).
  sleep 2
done

exit "$failed"
