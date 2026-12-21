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
  - token rotation: partly done. `kubeattest register --watch` (see
    [`pkg/rotation`](../pkg/rotation)) re-registers the new token when kubelet swaps
    `..data`, which was confirmed against a real kubelet rotation
    ([`rotation-demo.md`](rotation-demo.md)). An informer-driven version would start
    the watcher automatically for every pod instead of by hand. Separately, the
    window between kubelet writing the new token and swapping `..data` could be
    narrowed (not closed) by registering the new token as soon as its timestamped
    directory appears, instead of waiting for the rename. See
    [`THREAT_MODEL.md`](THREAT_MODEL.md#token-rotation).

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

- **SPIFFE SVID issuance via a userspace Go agent.** In progress: the CA and a
  node-local issuer are done, and the remaining milestones (gating the issuer socket
  in the kernel, renewal, delegation, a k3s demo) are listed in
  [`AGENT_IDENTITY.md`](AGENT_IDENTITY.md#plan). kubeattest's LSM layer gates the
  request path and does no cryptography itself, which avoids the custom kernel module
  Riptides needed when they tried the same combination and ran into eBPF's hard
  limits around cryptography.
