# Rotation demo: real kubelet token rotation, with and without `register --watch`

Output of `make demo-rotation` (`demo/run-rotation-demo.sh`) on 2026-12-21, in the
Lima VM against k3s v1.37.2+k3s1, with `kubeattest run` started beforehand. It is
pasted unedited. Both pods (`demo/rotation-pods.yaml`) mount a projected token with
`expirationSeconds: 600` and log every 20 seconds where `..data` points, plus the
approved and rogue readers' exit codes. Reader stdout goes to `/dev/null`, so no
token appears in the log.

What to look for:

- **`kubeattest-rotate-nowatch`**, registered once: the rogue reader is denied until
  kubelet swaps `..data` at 21:00:18 UTC. From the next check on it exits 0, which
  means it read the new token.
- **`kubeattest-rotate-watch`**, registered with `--watch`: kubelet swaps `..data`
  at 21:00:25 UTC, the watcher re-registers the new token (inode 3 -> 7), and the
  rogue reader stays denied. The 373 µs it reports covers the watcher's own work,
  from receiving the event to updating the map. It doesn't include the delay before
  kubelet's rename reaches the watcher.
- **Last line:** after the watched pod is deleted, the watcher removes its policy
  and exits.

The script's final step, deleting the unwatched pod, was added after this run and
prints nothing.

```
./demo/run-rotation-demo.sh
=== building kubeattest ===
=== building demo image ===
=== (re)creating rotation pods ===
=== registering (inside the pods' 15s startup wait) ===
registered policy: cgroup 225797 may open "/var/run/secrets/kubernetes.io/serviceaccount/..2026_12_21_20_51_18.1047674472/token" (resolved from "/var/run/secrets/kubernetes.io/serviceaccount/token"; token dev=44 ino=3) only via /proc/419857/root/approved-reader (dev=65 ino=1109452 sha256=9140dc905197a9a17e384f675f9fa1f00f1407b6a79766c8aec39dce42385d49)
registered policy: cgroup 225704 may open "/var/run/secrets/kubernetes.io/serviceaccount/..2026_12_21_20_51_18.2989351681/token" (resolved from "/var/run/secrets/kubernetes.io/serviceaccount/token"; token dev=53 ino=3) only via /proc/419848/root/approved-reader (dev=61 ino=1109452 sha256=9140dc905197a9a17e384f675f9fa1f00f1407b6a79766c8aec39dce42385d49)
watching /var/run/secrets/kubernetes.io/serviceaccount/token for token rotation
=== waiting for kubelet to rotate both tokens (up to 900s) ===
both rotated after ~561s; collecting two more rounds

=== kubeattest-rotate-nowatch log ===
20:51:33 ..data -> ..2026_12_21_20_51_18.1047674472
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:51:53 ..data -> ..2026_12_21_20_51_18.1047674472
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:52:13 ..data -> ..2026_12_21_20_51_18.1047674472
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:52:33 ..data -> ..2026_12_21_20_51_18.1047674472
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:52:53 ..data -> ..2026_12_21_20_51_18.1047674472
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:53:13 ..data -> ..2026_12_21_20_51_18.1047674472
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:53:33 ..data -> ..2026_12_21_20_51_18.1047674472
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:53:53 ..data -> ..2026_12_21_20_51_18.1047674472
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:54:13 ..data -> ..2026_12_21_20_51_18.1047674472
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:54:33 ..data -> ..2026_12_21_20_51_18.1047674472
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:54:53 ..data -> ..2026_12_21_20_51_18.1047674472
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:55:14 ..data -> ..2026_12_21_20_51_18.1047674472
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:55:34 ..data -> ..2026_12_21_20_51_18.1047674472
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:55:54 ..data -> ..2026_12_21_20_51_18.1047674472
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:56:14 ..data -> ..2026_12_21_20_51_18.1047674472
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:56:34 ..data -> ..2026_12_21_20_51_18.1047674472
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:56:54 ..data -> ..2026_12_21_20_51_18.1047674472
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:57:14 ..data -> ..2026_12_21_20_51_18.1047674472
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:57:34 ..data -> ..2026_12_21_20_51_18.1047674472
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:57:54 ..data -> ..2026_12_21_20_51_18.1047674472
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:58:14 ..data -> ..2026_12_21_20_51_18.1047674472
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:58:34 ..data -> ..2026_12_21_20_51_18.1047674472
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:58:54 ..data -> ..2026_12_21_20_51_18.1047674472
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:59:14 ..data -> ..2026_12_21_20_51_18.1047674472
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:59:34 ..data -> ..2026_12_21_20_51_18.1047674472
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:59:54 ..data -> ..2026_12_21_20_51_18.1047674472
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
21:00:14 ..data -> ..2026_12_21_20_51_18.1047674472
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
21:00:34 ..data -> ..2026_12_21_21_00_18.1978782072
  approved-reader exit: 0
  rogue-reader exit: 0
21:00:54 ..data -> ..2026_12_21_21_00_18.1978782072
  approved-reader exit: 0
  rogue-reader exit: 0
21:01:14 ..data -> ..2026_12_21_21_00_18.1978782072
  approved-reader exit: 0
  rogue-reader exit: 0

=== kubeattest-rotate-watch log ===
20:51:33 ..data -> ..2026_12_21_20_51_18.2989351681
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:51:53 ..data -> ..2026_12_21_20_51_18.2989351681
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:52:13 ..data -> ..2026_12_21_20_51_18.2989351681
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:52:33 ..data -> ..2026_12_21_20_51_18.2989351681
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:52:53 ..data -> ..2026_12_21_20_51_18.2989351681
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:53:13 ..data -> ..2026_12_21_20_51_18.2989351681
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:53:33 ..data -> ..2026_12_21_20_51_18.2989351681
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:53:53 ..data -> ..2026_12_21_20_51_18.2989351681
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:54:13 ..data -> ..2026_12_21_20_51_18.2989351681
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:54:33 ..data -> ..2026_12_21_20_51_18.2989351681
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:54:53 ..data -> ..2026_12_21_20_51_18.2989351681
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:55:14 ..data -> ..2026_12_21_20_51_18.2989351681
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:55:34 ..data -> ..2026_12_21_20_51_18.2989351681
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:55:54 ..data -> ..2026_12_21_20_51_18.2989351681
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:56:14 ..data -> ..2026_12_21_20_51_18.2989351681
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:56:34 ..data -> ..2026_12_21_20_51_18.2989351681
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:56:54 ..data -> ..2026_12_21_20_51_18.2989351681
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:57:14 ..data -> ..2026_12_21_20_51_18.2989351681
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:57:34 ..data -> ..2026_12_21_20_51_18.2989351681
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:57:54 ..data -> ..2026_12_21_20_51_18.2989351681
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:58:14 ..data -> ..2026_12_21_20_51_18.2989351681
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:58:34 ..data -> ..2026_12_21_20_51_18.2989351681
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:58:54 ..data -> ..2026_12_21_20_51_18.2989351681
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:59:14 ..data -> ..2026_12_21_20_51_18.2989351681
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:59:34 ..data -> ..2026_12_21_20_51_18.2989351681
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
20:59:54 ..data -> ..2026_12_21_20_51_18.2989351681
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
21:00:14 ..data -> ..2026_12_21_20_51_18.2989351681
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
21:00:34 ..data -> ..2026_12_21_21_00_25.1518771349
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
21:00:54 ..data -> ..2026_12_21_21_00_25.1518771349
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
21:01:14 ..data -> ..2026_12_21_21_00_25.1518771349
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1

=== register --watch output ===
registered policy: cgroup 225704 may open "/var/run/secrets/kubernetes.io/serviceaccount/..2026_12_21_20_51_18.2989351681/token" (resolved from "/var/run/secrets/kubernetes.io/serviceaccount/token"; token dev=53 ino=3) only via /proc/419848/root/approved-reader (dev=61 ino=1109452 sha256=9140dc905197a9a17e384f675f9fa1f00f1407b6a79766c8aec39dce42385d49)
watching /var/run/secrets/kubernetes.io/serviceaccount/token for token rotation
token rotated: re-registered cgroup 225704 for "/var/run/secrets/kubernetes.io/serviceaccount/..2026_12_21_21_00_25.1518771349/token" (token dev=53 ino=7) in 372.966µs

=== deleting the watched pod: the watcher should remove its policy and exit ===
token volume gone: removed policy for cgroup 225704
```
