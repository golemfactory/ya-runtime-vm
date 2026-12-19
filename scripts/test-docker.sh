#!/usr/bin/env bash
# Reuse the static binaries and guest assets from the native vm-test run.
set -euo pipefail
cd "$(dirname "$0")/.."
bundle=$(realpath "${CARGO_TARGET_DIR:-target}/vm-test")
image=ubuntu:24.04

docker version --format 'Docker Engine {{.Server.Version}}'
ls -l /dev/kvm
options=(
    --rm --network none
    --device /dev/kvm
    --mount "type=bind,src=$bundle,dst=/vm,readonly"
)

echo "Running the runtime self-test with Docker's default user and security profile"
docker run "${options[@]}" "$image" /vm/ya-runtime-vm test \
    2> >(tee "$bundle/docker-self-test.stderr.log" >&2)

echo "Running the three VM integration cases as a non-root user with the KVM group"
docker run "${options[@]}" --user 10001:10001 --group-add "$(stat -c %g /dev/kvm)" \
    "$image" /vm/vm_smoke /vm/runtime/vm-test-probe /vm/runtime/self-test.gvmi \
    2> >(tee "$bundle/docker-integration.stderr.log" >&2)
