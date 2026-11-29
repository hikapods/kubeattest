#!/usr/bin/env bash
# Runs kubeattest's v1 demo end-to-end inside the Lima dev VM: builds the
# demo image, applies demo/pod.yaml, finds the pod's container PID, registers
# policy, and waits for the pod's own entrypoint.sh to run approved-reader
# (expect success) and rogue-reader (expect EPERM) against the real
# projected service-account token.
#
# Run this from inside the Lima VM (limactl shell kubeattest), from the repo
# root -- it needs k3s, nerdctl, and buildkitd already running there (see
# docs/DEV_ENVIRONMENT.md), and `kubeattest run` already started separately
# as root (this script does not start or stop the enforcer itself: the
# ordering problem documented in entrypoint.sh's comment only concerns
# registration, not the enforcer's own long-running lifecycle).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONTAINERD_SOCK="/run/k3s/containerd/containerd.sock"
KUBECONFIG_PATH="/etc/rancher/k3s/k3s.yaml"
TOKEN_PATH="/var/run/secrets/kubernetes.io/serviceaccount/token"

cd "$REPO_ROOT"

echo "=== building kubeattest ==="
go build -o bin/kubeattest ./cmd/kubeattest

if ! pgrep -f "bin/kubeattest run" >/dev/null 2>&1; then
	echo "error: kubeattest's enforcer does not appear to be running." >&2
	echo "       start it first: sudo $REPO_ROOT/bin/kubeattest run &" >&2
	exit 1
fi

echo "=== building demo image ==="
sudo nerdctl -a "$CONTAINERD_SOCK" --namespace k8s.io build -t kubeattest-demo:dev -f demo/Dockerfile .

echo "=== (re)creating demo pod ==="
sudo kubectl --kubeconfig="$KUBECONFIG_PATH" delete pod kubeattest-demo --ignore-not-found=true --wait=true >/dev/null
sudo kubectl --kubeconfig="$KUBECONFIG_PATH" apply -f demo/pod.yaml >/dev/null
sleep 2

echo "=== resolving the demo pod's container PID ==="
CID=$(sudo crictl --runtime-endpoint "unix://$CONTAINERD_SOCK" ps -o json |
	python3 -c 'import json,sys; print([c["id"] for c in json.load(sys.stdin)["containers"] if c["metadata"]["name"]=="demo"][0])')
PID=$(sudo crictl --runtime-endpoint "unix://$CONTAINERD_SOCK" inspect "$CID" |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["info"]["pid"])')
echo "container PID: $PID"

echo "=== registering policy (well inside entrypoint.sh's 15s wait) ==="
# --binary is read through /proc/<PID>/root/ so its (dev, inode) is stat'd
# exactly as the container's own mount namespace sees it; --token-path is
# the stable manifest-level path -- kubeattest register resolves its real
# symlink-farm target internally (see pkg/identity/resolve.go) rather than
# needing that done here.
sudo "$REPO_ROOT"/bin/kubeattest register \
	--pid "$PID" \
	--binary "/proc/$PID/root/approved-reader" \
	--token-path "$TOKEN_PATH"

echo "=== waiting for the pod's demo sequence to finish ==="
sleep 18

echo "=== pod logs ==="
sudo kubectl --kubeconfig="$KUBECONFIG_PATH" logs kubeattest-demo | grep -E "exit:|==="
