#!/bin/sh
# Drives this demo pod's actual sequence: wait for `kubeattest register` to
# run against this container (see run-demo.sh -- v1 has no automated
# informer/watcher yet, so this sleep is the documented, deliberately
# not-production-grade fix for the real exec-ordering race noted in
# docs/ROADMAP.md), then run the approved binary and the rogue one in turn
# against the real projected service-account token.

TOKEN_PATH=/var/run/secrets/kubernetes.io/serviceaccount/token

echo "waiting for kubeattest register..."
sleep 15

echo "=== approved-reader (expect success) ==="
/approved-reader "$TOKEN_PATH"
echo "approved-reader exit: $?"

echo
echo "=== rogue-reader (expect EPERM / permission denied) ==="
/rogue-reader "$TOKEN_PATH"
echo "rogue-reader exit: $?"

echo
echo "=== demo sequence complete; sleeping so the pod stays inspectable ==="
sleep 3600
