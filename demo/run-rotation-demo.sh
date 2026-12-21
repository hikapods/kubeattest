#!/usr/bin/env bash
# Runs a real kubelet token rotation against two identical pods
# (demo/rotation-pods.yaml, 600-second tokens):
#
#   kubeattest-rotate-watch    registered with `kubeattest register --watch`
#   kubeattest-rotate-nowatch  registered once, without --watch
#
# then waits until kubelet has rotated both tokens (~8-10 minutes) and
# prints each pod's log: approved/rogue reader exit codes before and after
# the rotation. Finally it deletes the watched pod and shows the watcher
# removing that pod's policy.
#
# Like run-demo.sh, run this inside the Lima VM from the repo root, with
# k3s, nerdctl and buildkitd running and `sudo bin/kubeattest run` already
# started separately.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONTAINERD_SOCK="/run/k3s/containerd/containerd.sock"
KUBECONFIG_PATH="/etc/rancher/k3s/k3s.yaml"
TOKEN_PATH="/var/run/secrets/kubernetes.io/serviceaccount/token"
WATCH_LOG="/tmp/kubeattest-rotate-watch.log"
TIMEOUT_SECONDS=900

kc() { sudo kubectl --kubeconfig="$KUBECONFIG_PATH" "$@"; }
cri() { sudo crictl --runtime-endpoint "unix://$CONTAINERD_SOCK" "$@"; }

container_pid() {
	local pod_id cid
	pod_id=$(cri pods --name "$1" --state ready -q | head -1)
	cid=$(cri ps --pod "$pod_id" -q | head -1)
	cri inspect "$cid" | python3 -c 'import json,sys; print(json.load(sys.stdin)["info"]["pid"])'
}

# ..data targets seen in a pod's log so far, one per line, in order.
data_targets() { kc logs "$1" | sed -n 's/.*\.\.data -> //p' | uniq; }

cd "$REPO_ROOT"

echo "=== building kubeattest ==="
go build -o bin/kubeattest ./cmd/kubeattest

if ! pgrep -x kubeattest >/dev/null 2>&1; then
	echo "error: kubeattest's enforcer does not appear to be running." >&2
	echo "       start it first: sudo $REPO_ROOT/bin/kubeattest run &" >&2
	exit 1
fi

echo "=== building demo image ==="
sudo nerdctl -a "$CONTAINERD_SOCK" --namespace k8s.io build -q -t kubeattest-demo:dev -f demo/Dockerfile . >/dev/null

echo "=== (re)creating rotation pods ==="
kc delete -f demo/rotation-pods.yaml --ignore-not-found=true --wait=true >/dev/null
kc apply -f demo/rotation-pods.yaml >/dev/null
kc wait --for=condition=Ready pod -l app=kubeattest-rotation-demo --timeout=60s >/dev/null

WATCH_PID=$(container_pid kubeattest-rotate-watch)
NOWATCH_PID=$(container_pid kubeattest-rotate-nowatch)

echo "=== registering (inside the pods' 15s startup wait) ==="
sudo "$REPO_ROOT"/bin/kubeattest register \
	--pid "$NOWATCH_PID" --binary "/proc/$NOWATCH_PID/root/approved-reader" --token-path "$TOKEN_PATH"
sudo "$REPO_ROOT"/bin/kubeattest register --watch \
	--pid "$WATCH_PID" --binary "/proc/$WATCH_PID/root/approved-reader" --token-path "$TOKEN_PATH" \
	>"$WATCH_LOG" 2>&1 &
sleep 2
cat "$WATCH_LOG"

echo "=== waiting for kubelet to rotate both tokens (up to ${TIMEOUT_SECONDS}s) ==="
start=$(date +%s)
while :; do
	sleep 15
	w=$(data_targets kubeattest-rotate-watch | wc -l)
	n=$(data_targets kubeattest-rotate-nowatch | wc -l)
	elapsed=$(($(date +%s) - start))
	if [ "$w" -ge 2 ] && [ "$n" -ge 2 ]; then
		echo "both rotated after ~${elapsed}s; collecting two more rounds"
		sleep 45
		break
	fi
	if [ "$elapsed" -ge "$TIMEOUT_SECONDS" ]; then
		echo "error: no rotation seen in both pods after ${elapsed}s" >&2
		break
	fi
done

for pod in kubeattest-rotate-nowatch kubeattest-rotate-watch; do
	echo
	echo "=== $pod log ==="
	kc logs "$pod"
done

echo
echo "=== register --watch output ==="
cat "$WATCH_LOG"

echo
echo "=== deleting the watched pod: the watcher should remove its policy and exit ==="
kc delete pod kubeattest-rotate-watch --wait=true >/dev/null
for _ in $(seq 1 30); do
	if ! pgrep -f "register --watch --pid $WATCH_PID" >/dev/null; then
		break
	fi
	sleep 1
done
cat "$WATCH_LOG" | tail -1
if pgrep -f "register --watch --pid $WATCH_PID" >/dev/null; then
	echo "watcher still running 30s after pod deletion" >&2
fi

# The unwatched pod's one-shot policy still names its pre-rotation token
# inode; delete the pod so nothing keeps running against that stale entry.
kc delete pod kubeattest-rotate-nowatch --wait=false >/dev/null
