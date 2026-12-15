#!/usr/bin/env bash
# Isolated tests for the Kylin installation engine. No real systemctl, install
# root, credential, or machine data is touched.
set -uo pipefail

repo_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
passed=0
failed=0

fail() {
    printf 'ASSERTION FAILED: %s\n' "$1" >&2
    exit 1
}

make_fixture() {
    TEST_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/kylin-push-test.XXXXXX")
    trap 'rm -rf "$TEST_ROOT"' EXIT HUP INT TERM
    MACHINE_ROOT="$TEST_ROOT/machine"
    PACKAGE_ROOT="$TEST_ROOT/package"
    mkdir -p "$MACHINE_ROOT" "$PACKAGE_ROOT" "$TEST_ROOT/bin"
    cp "$repo_dir/templates/kylin-install.sh" "$PACKAGE_ROOT/kylin-install.sh"
    cp "$repo_dir/templates/kylin-uninstall.sh" "$PACKAGE_ROOT/kylin-uninstall.sh"
    cp "$repo_dir/templates/netguard-watermark.service" "$PACKAGE_ROOT/"
    cp "$repo_dir/templates/netguard-kylin-client.service" "$PACKAGE_ROOT/"

    cat > "$TEST_ROOT/bin/id" <<'EOF'
#!/bin/sh
if [ "${NG_TEST_NONROOT:-0}" = "1" ]; then
    printf '%s\n' 1000
else
    printf '%s\n' 0
fi
EOF
    cat > "$TEST_ROOT/systemctl-stub" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "$TEST_ROOT/systemctl.calls"
EOF
    cat > "$PACKAGE_ROOT/NetGuardKylinClient" <<'EOF'
#!/bin/sh
if [ "${NG_TEST_CLIENT_MODE:-valid}" = "garbage" ]; then
    printf '%s\n' 'this is not a self-check result'
    exit 0
fi
printf '%s\n' '{"OS":"linux","arch":"x64","displayServer":"x11","wdaEffective":false,"supported":true,"degraded":false,"reason":"ok","x11Libraries":{},"evidenceKey":"baked","credential":"missing","daemon":"available"}'
EOF
    chmod +x "$TEST_ROOT/bin/id" "$TEST_ROOT/systemctl-stub" "$PACKAGE_ROOT/NetGuardKylinClient"
    (
        cd "$PACKAGE_ROOT" || exit 1
        sha256sum NetGuardKylinClient netguard-watermark.service netguard-kylin-client.service > payload.sha256
    )
}

run_install() {
    env TEST_ROOT="$TEST_ROOT" \
        NG_KYLIN_TEST_INSTALL_ROOT="$MACHINE_ROOT" \
        NG_KYLIN_SYSTEMCTL_STUB="$TEST_ROOT/systemctl-stub" \
        PATH="$TEST_ROOT/bin:$PATH" \
        sh "$PACKAGE_ROOT/kylin-install.sh" "$@"
}

run_uninstall() {
    env TEST_ROOT="$TEST_ROOT" \
        NG_KYLIN_TEST_INSTALL_ROOT="$MACHINE_ROOT" \
        NG_KYLIN_SYSTEMCTL_STUB="$TEST_ROOT/systemctl-stub" \
        PATH="$TEST_ROOT/bin:$PATH" \
        sh "$PACKAGE_ROOT/kylin-uninstall.sh" "$@"
}

push_root_gate_rejects_non_root() (
    set -eu
    make_fixture
    export NG_TEST_NONROOT=1
    set +e
    run_install --silent > "$TEST_ROOT/output" 2>&1
    rc=$?
    set -e
    [ "$rc" -eq 10 ] || fail "non-root install exited $rc instead of 10"
)

push_verify_fails_exit_11() (
    set -eu
    make_fixture
    printf '%s\n' 'tampered' >> "$PACKAGE_ROOT/NetGuardKylinClient"
    set +e
    run_install --silent > "$TEST_ROOT/output" 2>&1
    rc=$?
    set -e
    [ "$rc" -eq 11 ] || fail "bad payload exited $rc instead of 11"
    [ ! -e "$MACHINE_ROOT/opt/netguard/client" ] || fail "bad payload reached the destination"
)

push_happy_path_enables_and_gates() (
    set -eu
    make_fixture
    run_install --silent > "$TEST_ROOT/output" 2>&1 || fail "valid install failed"
    grep -Fq '[RESULT] SUCCESS rc=0' "$TEST_ROOT/output" || fail "success sentinel missing"
    cat > "$TEST_ROOT/expected.calls" <<'EOF'
daemon-reload
enable --now netguard-watermark.service netguard-kylin-client.service
EOF
    cmp -s "$TEST_ROOT/expected.calls" "$TEST_ROOT/systemctl.calls" || fail "unexpected systemctl calls"
    [ -x "$MACHINE_ROOT/opt/netguard/client/NetGuardKylinClient" ] || fail "client was not installed executable"
    [ -f "$MACHINE_ROOT/etc/systemd/system/netguard-watermark.service" ] || fail "watermark unit missing"
    [ -f "$MACHINE_ROOT/etc/systemd/system/netguard-kylin-client.service" ] || fail "self-check unit missing"
)

push_success_gate_rolls_back_exit_14() (
    set -eu
    make_fixture
    mkdir -p "$MACHINE_ROOT/opt/netguard/client"
    printf '%s\n' 'old-client-payload' > "$MACHINE_ROOT/opt/netguard/client/old.txt"
    export NG_TEST_CLIENT_MODE=garbage
    set +e
    run_install --silent > "$TEST_ROOT/output" 2>&1
    rc=$?
    set -e
    [ "$rc" -eq 14 ] || fail "invalid self-check exited $rc instead of 14"
    [ "$(cat "$MACHINE_ROOT/opt/netguard/client/old.txt")" = 'old-client-payload' ] || fail "old destination was not restored"
    [ ! -e "$MACHINE_ROOT/opt/netguard/client/NetGuardKylinClient" ] || fail "new client survived rollback"
)

push_uninstall_keeps_credential_and_data() (
    set -eu
    make_fixture
    mkdir -p "$MACHINE_ROOT/etc/netguard" "$MACHINE_ROOT/var/lib/netguard" \
        "$MACHINE_ROOT/etc/systemd/system" "$MACHINE_ROOT/opt/netguard/client"
    printf '%s\n' 'credential-sentinel' > "$MACHINE_ROOT/etc/netguard/device.credential"
    printf '%s\n' 'server.example:8889' > "$MACHINE_ROOT/etc/netguard/server.conf"
    printf '%s\n' 'policy-sentinel' > "$MACHINE_ROOT/var/lib/netguard/policy.cache"
    touch "$MACHINE_ROOT/etc/systemd/system/netguard-watermark.service" \
        "$MACHINE_ROOT/etc/systemd/system/netguard-kylin-client.service" \
        "$MACHINE_ROOT/opt/netguard/client/NetGuardKylinClient"
    run_uninstall > "$TEST_ROOT/output" 2>&1 || fail "uninstall failed"
    [ "$(cat "$MACHINE_ROOT/etc/netguard/device.credential")" = 'credential-sentinel' ] || fail "credential changed"
    [ "$(cat "$MACHINE_ROOT/etc/netguard/server.conf")" = 'server.example:8889' ] || fail "server.conf changed"
    [ "$(cat "$MACHINE_ROOT/var/lib/netguard/policy.cache")" = 'policy-sentinel' ] || fail "machine data changed"
    [ ! -e "$MACHINE_ROOT/opt/netguard/client" ] || fail "destination survived uninstall"
    [ ! -e "$MACHINE_ROOT/etc/systemd/system/netguard-watermark.service" ] || fail "watermark unit survived uninstall"
    [ ! -e "$MACHINE_ROOT/etc/systemd/system/netguard-kylin-client.service" ] || fail "self-check unit survived uninstall"
)

push_scripts_are_lf() (
    set -eu
    TEST_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/kylin-push-test.XXXXXX")
    trap 'rm -rf "$TEST_ROOT"' EXIT HUP INT TERM
    for script in kylin-install.sh kylin-uninstall.sh; do
        [ -f "$repo_dir/templates/$script" ] || fail "$script is missing"
        if LC_ALL=C grep -q $'\r' "$repo_dir/templates/$script"; then
            fail "$script contains CR bytes"
        fi
    done
)

push_server_conf_written_0644() (
    set -eu
    make_fixture
    run_install --silent --server server.example:8889 > "$TEST_ROOT/output" 2>&1 || fail "install with --server failed"
    conf="$MACHINE_ROOT/etc/netguard/server.conf"
    [ "$(cat "$conf")" = 'server.example:8889' ] || fail "server.conf has the wrong endpoint"
    [ "$(stat -c '%a' "$conf")" = '644' ] || fail "server.conf is not mode 0644"
)

push_non_default_dest_rejected() (
    set -eu
    make_fixture
    set +e
    run_install --silent --dest /srv/netguard > "$TEST_ROOT/output" 2>&1
    rc=$?
    set -e
    [ "$rc" -eq 1 ] || fail "non-default destination exited $rc instead of 1"
)

make_bundle_fixture() {
    make_fixture
    PUBLISH_DIR="$TEST_ROOT/bundle/publish"
    TEMPLATES_DIR="$TEST_ROOT/bundle/templates"
    OUT_DIR="$TEST_ROOT/bundle/out"
    mkdir -p "$PUBLISH_DIR" "$TEMPLATES_DIR"
    cp "$PACKAGE_ROOT/NetGuardKylinClient" "$PUBLISH_DIR/NetGuardKylinClient"
    cp "$repo_dir/templates/netguard-kylin-client.service" "$PUBLISH_DIR/"
    cp "$repo_dir/templates/netguard-watermark.service" \
        "$repo_dir/templates/kylin-install.sh" \
        "$repo_dir/templates/kylin-uninstall.sh" "$TEMPLATES_DIR/"
    if [ -f "$repo_dir/templates/kylin-run-header.sh" ]; then
        cp "$repo_dir/templates/kylin-run-header.sh" "$TEMPLATES_DIR/"
    fi

    # Exercise the builder's LF normalization without touching repository inputs.
    for source in "$PUBLISH_DIR/netguard-kylin-client.service" \
        "$TEMPLATES_DIR/netguard-watermark.service" \
        "$TEMPLATES_DIR/kylin-install.sh" \
        "$TEMPLATES_DIR/kylin-uninstall.sh"; do
        awk '{printf "%s\r\n", $0}' "$source" > "$source.crlf"
        mv "$source.crlf" "$source"
    done
    if [ -f "$TEMPLATES_DIR/kylin-run-header.sh" ]; then
        awk '{printf "%s\r\n", $0}' "$TEMPLATES_DIR/kylin-run-header.sh" \
            > "$TEMPLATES_DIR/kylin-run-header.sh.crlf"
        mv "$TEMPLATES_DIR/kylin-run-header.sh.crlf" "$TEMPLATES_DIR/kylin-run-header.sh"
    fi
}

build_bundle() {
    bash "$repo_dir/build_kylin_bundle.sh" \
        "$PUBLISH_DIR" "$TEMPLATES_DIR" "$OUT_DIR" > "$TEST_ROOT/build.out" 2>&1
}

run_wrapper() {
    env TEST_ROOT="$TEST_ROOT" \
        NG_KYLIN_TEST_INSTALL_ROOT="$MACHINE_ROOT" \
        NG_KYLIN_SYSTEMCTL_STUB="$TEST_ROOT/systemctl-stub" \
        PATH="$TEST_ROOT/bin:$PATH" \
        sh "$OUT_DIR/NetGuardKylinClientSetup.run" "$@"
}

run_wrapper_single_file_extracts_and_installs() (
    set -eu
    make_bundle_fixture
    build_bundle || fail "bundle build failed"
    run_wrapper --silent --server 1.2.3.4:8888 > "$TEST_ROOT/output" 2>&1 ||
        fail "single-file wrapper install failed"
    grep -Fq '[RESULT] SUCCESS rc=0' "$TEST_ROOT/output" || fail "wrapper success sentinel missing"
    cat > "$TEST_ROOT/expected.calls" <<'EOF'
daemon-reload
enable --now netguard-watermark.service netguard-kylin-client.service
EOF
    cmp -s "$TEST_ROOT/expected.calls" "$TEST_ROOT/systemctl.calls" ||
        fail "wrapper produced unexpected systemctl calls"
    [ "$(cat "$MACHINE_ROOT/etc/netguard/server.conf")" = '1.2.3.4:8888' ] ||
        fail "wrapper did not pass --server to the install engine"
    [ -x "$MACHINE_ROOT/opt/netguard/client/NetGuardKylinClient" ] ||
        fail "wrapper did not install the client"
)

run_wrapper_passthrough_exit_11() (
    set -eu
    make_bundle_fixture
    build_bundle || fail "bundle build failed"
    mkdir -p "$TEST_ROOT/repack"
    tar -xzf "$OUT_DIR/kylin-client-payload.tar.gz" -C "$TEST_ROOT/repack"
    printf '%s\n' 'tampered-after-manifest' >> "$TEST_ROOT/repack/NetGuardKylinClient"
    tar -czf "$OUT_DIR/kylin-client-payload.tar.gz" -C "$TEST_ROOT/repack" \
        NetGuardKylinClient netguard-kylin-client.service netguard-watermark.service \
        kylin-install.sh kylin-uninstall.sh payload.sha256
    awk '{print} $0 == "__NG_PAYLOAD__" {exit}' \
        "$OUT_DIR/NetGuardKylinClientSetup.run" > "$TEST_ROOT/run-header"
    cat "$TEST_ROOT/run-header" "$OUT_DIR/kylin-client-payload.tar.gz" \
        > "$OUT_DIR/NetGuardKylinClientSetup.run"
    set +e
    run_wrapper --silent > "$TEST_ROOT/output" 2>&1
    rc=$?
    set -e
    [ "$rc" -eq 11 ] || fail "tampered wrapper payload exited $rc instead of 11"
    [ ! -e "$MACHINE_ROOT/opt/netguard/client" ] || fail "tampered wrapper reached the destination"
    [ ! -e "$TEST_ROOT/systemctl.calls" ] || fail "tampered wrapper invoked systemctl"
)

run_bundle_outputs_outside_publish() (
    set -eu
    real_publish="$repo_dir/client-dotnet/publish/linux-arm64"
    before=$(cd "$real_publish" &&
        sha256sum NetGuardKylinClient netguard-kylin-client.service &&
        stat -c '%a %n' NetGuardKylinClient netguard-kylin-client.service)
    make_bundle_fixture
    build_bundle || fail "bundle build failed"
    after=$(cd "$real_publish" &&
        sha256sum NetGuardKylinClient netguard-kylin-client.service &&
        stat -c '%a %n' NetGuardKylinClient netguard-kylin-client.service)
    [ "$after" = "$before" ] || fail "the real publish directory changed"

    shopt -s nullglob dotglob
    entries=("$OUT_DIR"/*)
    [ "${#entries[@]}" -eq 4 ] || fail "outDir does not contain exactly four files"
    for entry in "${entries[@]}"; do
        [ -f "$entry" ] || fail "outDir contains a non-file entry"
    done
    for artifact in NetGuardKylinClientSetup.run kylin-client-payload.tar.gz payload.sha256 SHA256SUMS; do
        [ -f "$OUT_DIR/$artifact" ] || fail "bundle artifact $artifact is missing"
    done
    [ "$(wc -l < "$OUT_DIR/SHA256SUMS")" -eq 3 ] || fail "SHA256SUMS must have three entries"
    awk '{name=$2; sub(/^\*/, "", name); print name}' "$OUT_DIR/SHA256SUMS" | sort > "$TEST_ROOT/sums.names"
    cat > "$TEST_ROOT/expected-sums.names" <<'EOF'
NetGuardKylinClientSetup.run
kylin-client-payload.tar.gz
payload.sha256
EOF
    cmp -s "$TEST_ROOT/expected-sums.names" "$TEST_ROOT/sums.names" ||
        fail "SHA256SUMS does not cover exactly the three generated artifacts"
    (cd "$OUT_DIR" && sha256sum -c SHA256SUMS) > "$TEST_ROOT/sums-check.out" 2>&1 ||
        fail "SHA256SUMS does not match the generated artifacts"
    cmp -s "$OUT_DIR/SHA256SUMS" "$TEST_ROOT/build.out" || fail "builder did not print SHA256SUMS"
)

run_bundle_shell_files_lf_and_modes() (
    set -eu
    make_bundle_fixture
    build_bundle || fail "bundle build failed"
    tar -tzf "$OUT_DIR/kylin-client-payload.tar.gz" | sort > "$TEST_ROOT/tar.names"
    cat > "$TEST_ROOT/expected.names" <<'EOF'
NetGuardKylinClient
kylin-install.sh
kylin-uninstall.sh
netguard-kylin-client.service
netguard-watermark.service
payload.sha256
EOF
    cmp -s "$TEST_ROOT/expected.names" "$TEST_ROOT/tar.names" || fail "unexpected tar payload membership"
    tar -tvzf "$OUT_DIR/kylin-client-payload.tar.gz" > "$TEST_ROOT/tar.listing"
    for script in kylin-install.sh kylin-uninstall.sh; do
        mode=$(awk -v name="$script" '$NF == name {print $1}' "$TEST_ROOT/tar.listing")
        [ "$mode" = '-rwxr-xr-x' ] || fail "$script is not mode 0755 in the tar"
    done
    for unit in netguard-kylin-client.service netguard-watermark.service; do
        mode=$(awk -v name="$unit" '$NF == name {print $1}' "$TEST_ROOT/tar.listing")
        [ "$mode" = '-rw-r--r--' ] || fail "$unit is not mode 0644 in the tar"
    done
    mode=$(awk '$NF == "NetGuardKylinClient" {print $1}' "$TEST_ROOT/tar.listing")
    [ "$mode" = '-rwxr-xr-x' ] || fail "client binary is not mode 0755 in the tar"

    mkdir -p "$TEST_ROOT/extracted"
    tar -xzf "$OUT_DIR/kylin-client-payload.tar.gz" -C "$TEST_ROOT/extracted"
    for text_file in kylin-install.sh kylin-uninstall.sh \
        netguard-kylin-client.service netguard-watermark.service; do
        if LC_ALL=C grep -q $'\r' "$TEST_ROOT/extracted/$text_file"; then
            fail "$text_file contains CR bytes"
        fi
    done
    [ "$(wc -l < "$TEST_ROOT/extracted/payload.sha256")" -eq 5 ] ||
        fail "payload.sha256 does not cover exactly five payload files"
    (cd "$TEST_ROOT/extracted" && sha256sum -c payload.sha256) >/dev/null 2>&1 ||
        fail "generated payload.sha256 does not verify"

    header="$repo_dir/templates/kylin-run-header.sh"
    [ -f "$header" ] || fail "run header template is missing"
    if LC_ALL=C grep -q '[^ -~]' "$header"; then
        fail "run header is not ASCII/LF text"
    fi
    [ "$(tail -n 1 "$header")" = '__NG_PAYLOAD__' ] || fail "run marker is not the final header line"
    [ "$(tail -c 1 "$header" | wc -l)" -eq 1 ] || fail "run header has no final LF"
)

run_test() {
    name=$1
    shift
    if "$@"; then
        passed=$((passed + 1))
        printf 'PASS %s\n' "$name"
    else
        failed=$((failed + 1))
        printf 'FAIL %s\n' "$name" >&2
    fi
}

run_test push_root_gate_rejects_non_root push_root_gate_rejects_non_root
run_test push_verify_fails_exit_11 push_verify_fails_exit_11
run_test push_happy_path_enables_and_gates push_happy_path_enables_and_gates
run_test push_success_gate_rolls_back_exit_14 push_success_gate_rolls_back_exit_14
run_test push_uninstall_keeps_credential_and_data push_uninstall_keeps_credential_and_data
run_test push_scripts_are_lf push_scripts_are_lf
run_test push_server_conf_written_0644 push_server_conf_written_0644
run_test push_non_default_dest_rejected push_non_default_dest_rejected
run_test run_wrapper_single_file_extracts_and_installs run_wrapper_single_file_extracts_and_installs
run_test run_wrapper_passthrough_exit_11 run_wrapper_passthrough_exit_11
run_test run_bundle_outputs_outside_publish run_bundle_outputs_outside_publish
run_test run_bundle_shell_files_lf_and_modes run_bundle_shell_files_lf_and_modes

printf 'KYLIN_PUSH_TESTS=%s FAILURES=%s\n' "$passed" "$failed"
[ "$failed" -eq 0 ]
