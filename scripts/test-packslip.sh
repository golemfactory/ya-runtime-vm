#!/usr/bin/env bash
# Validate the same manifest as the tag workflow, without requesting an OIDC
# token, writing to a public transparency log or uploading any test signature.
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$(dirname "$0")/.."
curl --fail --location --silent --show-error --retry 3 \
    https://github.com/jdx/packslip/releases/download/v1.12.1/packslip-v1.12.1-linux-x64 \
    --output "$work/packslip"
echo "e3a61ce3f786228f8b8918fb9ec58785ef4e6212370a57269b67e4788d6dfca5  $work/packslip" | sha256sum --check
chmod +x "$work/packslip"
"$work/packslip" keygen --out "$work/test.key"
"$work/packslip" create --manifest releases/release.toml --key "$work/test.key" --no-log --out "$work"
artifacts=()
for file in releases/*.tar.gz releases/*.zip; do
    artifacts+=(--artifact "$file")
done
"$work/packslip" verify "$work/packslip.sigstore.json" --pubkey "$work/test.pub" \
    --allow-unlogged "${artifacts[@]}"
