#!/usr/bin/env bash
# Build the Kylin tar payload and its single-file installation wrapper.
set -euo pipefail
umask 022

if [ "$#" -gt 3 ]; then
    printf '%s\n' 'Usage: build_kylin_bundle.sh [publishDir] [templatesDir] [outDir]' >&2
    exit 1
fi

repo_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
publish_dir=${1:-$repo_dir/client-dotnet/publish/linux-arm64}
templates_dir=${2:-$repo_dir/templates}
out_dir=${3:-$repo_dir/kylin/bundle}

inputs=(
    "$publish_dir/NetGuardKylinClient"
    "$publish_dir/netguard-kylin-client.service"
    "$templates_dir/netguard-watermark.service"
    "$templates_dir/kylin-install.sh"
    "$templates_dir/kylin-uninstall.sh"
    "$templates_dir/kylin-run-header.sh"
)
for input in "${inputs[@]}"; do
    if [ ! -f "$input" ]; then
        printf 'Missing bundle input: %s\n' "$input" >&2
        exit 1
    fi
done

WORK=$(mktemp -d "${TMPDIR:-/tmp}/kylin-bundle.XXXXXX")
trap 'rm -rf "$WORK"' EXIT HUP INT TERM
payload="$WORK/payload"
output="$WORK/output"
mkdir -p "$payload" "$output"

cp -- "$publish_dir/NetGuardKylinClient" "$payload/NetGuardKylinClient"
tr -d '\r' < "$publish_dir/netguard-kylin-client.service" > "$payload/netguard-kylin-client.service"
tr -d '\r' < "$templates_dir/netguard-watermark.service" > "$payload/netguard-watermark.service"
tr -d '\r' < "$templates_dir/kylin-install.sh" > "$payload/kylin-install.sh"
tr -d '\r' < "$templates_dir/kylin-uninstall.sh" > "$payload/kylin-uninstall.sh"
tr -d '\r' < "$templates_dir/kylin-run-header.sh" > "$WORK/kylin-run-header.sh"

chmod 0755 "$payload/NetGuardKylinClient" \
    "$payload/kylin-install.sh" "$payload/kylin-uninstall.sh"
chmod 0644 "$payload/netguard-kylin-client.service" "$payload/netguard-watermark.service"

(
    cd "$payload"
    sha256sum NetGuardKylinClient netguard-kylin-client.service \
        netguard-watermark.service kylin-install.sh kylin-uninstall.sh > payload.sha256
)
chmod 0644 "$payload/payload.sha256"

tar -czf "$output/kylin-client-payload.tar.gz" -C "$payload" \
    NetGuardKylinClient netguard-kylin-client.service netguard-watermark.service \
    kylin-install.sh kylin-uninstall.sh payload.sha256

header="$WORK/kylin-run-header.sh"
if LC_ALL=C grep -q '[^ -~]' "$header"; then
    printf '%s\n' 'Run header must contain only ASCII text and LF line endings' >&2
    exit 1
fi
if [ "$(tail -n 1 "$header")" != '__NG_PAYLOAD__' ] ||
    [ "$(tail -c 1 "$header" | wc -l)" -ne 1 ]; then
    printf '%s\n' 'Run header must end with the __NG_PAYLOAD__ line and a final LF' >&2
    exit 1
fi
cat "$header" "$output/kylin-client-payload.tar.gz" > "$output/NetGuardKylinClientSetup.run"
cp -- "$payload/payload.sha256" "$output/payload.sha256"
chmod 0755 "$output/NetGuardKylinClientSetup.run"
chmod 0644 "$output/kylin-client-payload.tar.gz" "$output/payload.sha256"

(
    cd "$output"
    sha256sum NetGuardKylinClientSetup.run kylin-client-payload.tar.gz payload.sha256 > SHA256SUMS
)
chmod 0644 "$output/SHA256SUMS"

mkdir -p -- "$out_dir"
cp -- "$output/NetGuardKylinClientSetup.run" \
    "$output/kylin-client-payload.tar.gz" \
    "$output/payload.sha256" \
    "$output/SHA256SUMS" "$out_dir/"
chmod 0755 "$out_dir/NetGuardKylinClientSetup.run"
chmod 0644 "$out_dir/kylin-client-payload.tar.gz" \
    "$out_dir/payload.sha256" "$out_dir/SHA256SUMS"
cat "$out_dir/SHA256SUMS"
