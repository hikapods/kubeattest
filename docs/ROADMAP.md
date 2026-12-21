# Roadmap

Items beyond v1's scope (gating `open()` on the service-account-token file via two LSM
hooks, exec identity + file-open gating, single manually-registered pod). Named here as
pointers, not specced -- each is its own design exercise when it's actually started.

- **`security_socket_connect` for cloud IMDS/STS (AF_INET) gating.** Extend enforcement
  to outbound connects to cloud metadata services and STS endpoints, the same class of
  credential-theft vector as the SA-token file, just over the network instead of the
  filesystem.

- **`security_unix_stream_connect` for a SPIRE Workload API socket.** A SPIRE agent's
  Workload API is a Unix domain socket; `AF_UNIX` stream connects do **not** go through
  `security_socket_connect` -- this is a distinct hook, easy to miss, and would need its
  own gating logic to protect a real SPIRE deployment's identity-issuance endpoint.

- **Full Kubernetes pod-informer (client-go) + CRI watcher (containerd gRPC)**,
  replacing the manual `kubeattest register` command. This closes two real staleness
  problems in the v1 demo, not just one:
  - the exec-ordering race: the enforcer and policy must already be in place before a
    workload's first exec, or the exec hook's identity tagging never happens for that
    process (v1's demo papers over this with a scripted delay, see
    `demo/entrypoint.sh`);
  - token rotation: `kubeattest register` resolves the service-account token through
    kubelet's "atomic writer" symlink farm
    (`token -> ..data/token -> ..<timestamp>/token`) once, at register time (see
    [`pkg/identity/resolve.go`](../pkg/identity/resolve.go)), and records that file's
    `(dev, inode)`. If kubelet later rotates the token, it writes a *new* file in a
    new timestamped directory, and the registered inode silently stops matching
    anything. This is a KNOWN GAP in `test/integration/attack_test.go`. Re-running
    `register` is the only v1 fix. An automated watcher can re-resolve and re-register
    on rotation (fsnotify on the volume's `..data` symlink would catch this directly)
    instead of relying on a human to notice and re-run it. Because the old token file
    is deleted on rotation, the watcher should also remove the stale entry promptly.
    See the inode-reuse note in [`THREAT_MODEL.md`](THREAT_MODEL.md).

- **Content-digest drift detection.** v1's binary identity check is a static
  `dev`/`inode` comparison, decided once at `register` time (eBPF cannot hash file
  contents in-kernel). A userspace, fsnotify-triggered rehash on file change -- in the
  style of Tetragon's `binaryDigests` -- would catch a binary being swapped out after
  registration.

- **DaemonSet manifest / Helm chart**, with the minimal capability set the loader
  actually needs (`CAP_BPF` + `CAP_PERFMON`), not a fully privileged pod.

- **Default-deny policy mode + hard exec denial.** v1 ships fail-open (unregistered
  cgroups are unenforced) and monitor-only on the exec hook (it tags identity but never
  blocks exec itself). Both are real, separate policy modes worth adding, not omissions
  to quietly leave as the only behavior.

- **SPIFFE SVID issuance via a userspace Go agent.** kubeattest's LSM layer would gate
  access to the issuance-request path (e.g. a Workload-API-style socket) rather than
  perform any cryptography itself. This is the project's actual differentiator:
  SPIRE-style workload identity issuance with the *request* enforced via LSM-BPF,
  without needing a custom kernel module the way Riptides did when they tried the same
  combination and ran into eBPF's hard limits around cryptography.
