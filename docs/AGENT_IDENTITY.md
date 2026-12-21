# Agent identity: short-lived X.509-SVIDs for processes in a pod

The enforcer decides *which program* in a pod may read its credential. This part
gives a process a credential of its own: a 5-minute X.509 certificate naming a
SPIFFE ID, issued by a node-local service that works out who is asking from the
kernel rather than from the request.

This is milestone 1 of 5: the CA and the issuer. See [Plan](#plan) for the rest.

## How it works

```
process in pod ──connect──► /run/kubeattest/agent/agent.sock ──► kubeattest issuer (node, root)
  sends a CSR                                                    1. who connected?  SO_PEERPIDFD -> pid -> cgroup
                                                                 2. registry: cgroup -> SPIFFE ID
                                                                 3. sign the CSR's public key, 5 minutes
```

1. `kubeattest ca init --trust-domain cluster.local` creates a root CA and one
   intermediate. The issuer loads only the intermediate. The root key can be moved
   off the node.
2. `kubeattest register --pid <container pid> --spiffe-id spiffe://cluster.local/ns/default/agent/summarizer`
   records the identity for that container's cgroup in a root-only directory.
3. `kubeattest issuer` listens on a Unix socket. For each request it asks the kernel
   which process connected, reads that process's cgroup, and looks up the registered
   SPIFFE ID. It signs only the CSR's public key. The subject, SANs and extensions the
   CSR asks for are all ignored.
4. The process gets back its chain and the root to verify peers with, and keeps its
   private key (it never leaves the process). `kubeattest svid fetch --out DIR` does
   this from the command line.

### Design decisions

- **Identity comes from the kernel, not the request.** The socket is
  world-connectable. A cgroup with no registered identity is refused.
- **Pidfd, not PID.** The obvious lookup (SO_PEERCRED's PID, then
  `/proc/<pid>/cgroup`) can be fooled by PID reuse, the same bug class the exec hook
  had before task storage. SO_PEERPIDFD (Linux 6.5+) gives a reference to the
  connecting process itself. The issuer reads the PID through it, reads the cgroup,
  and then checks that the process is still alive. If the connecting process is
  already gone, the kernel won't produce a pidfd and the request is refused. The test
  below shows the attack working against the PID lookup and failing against this one.
- **Short lifetimes instead of revocation.** There is no CRL or OCSP. A certificate
  lasts 5 minutes (plus 30 s backdated for clock skew), and the CA refuses anything
  over 1 hour. A stolen certificate is useful for at most that long. Renewal is
  milestone 3.
- **The intermediate is constrained**, so relying parties enforce the limits even if
  the issuer has a bug or its key leaks:
  - URI names only inside `spiffe://<trust-domain>`.
  - No DNS, email or IP names at all.
  - `pathlen:0`, so it can't create another CA.

  The tests sign certificates directly with the intermediate key, bypassing the
  issuer's checks, and confirm Go's verifier rejects each of these.
- **Standard library only.** `crypto/x509`, `crypto/ecdsa` (P-256), `net/http` over
  the Unix socket. No new dependencies.

## Results

All from `go test -tags integration` in the Lima VM (Ubuntu, kernel 6.8.0, 4 vCPUs)
on 2026-12-21. The issuer runs in-process with the real pidfd lookup. Clients are
separate processes placed in scratch cgroups with `CLONE_INTO_CGROUP`.

| Case | Result | Runs |
|---|---|---|
| Process in the registered cgroup | Issued the registered SPIFFE ID | 5/5 |
| Process in an unregistered cgroup | Refused: `no identity registered for cgroup <id>` | 5/5 |
| Connect from an unregistered cgroup, hand the socket to a child, exit; a registered-cgroup process takes the dead connector's PID; then send the request. **PID lookup (SO_PEERCRED)** | **Issued** the registered identity: the attack works | 5/5 |
| The same attack, **pidfd lookup (SO_PEERPIDFD)** | Refused: the kernel won't make a pidfd for an exited process (`EINVAL`) | 5/5 |
| A different binary in the registered cgroup | **Issued** (known gap, see below) | 5/5 |

The PID-reuse attack hit the target PID on the first attempt in every run, by writing
`ns_last_pid`.

**Issuance latency**, 1000 sequential fetches from one process, 4 runs:

| | p50 | p90 | p99 |
|---|---|---|---|
| Client round trip (P-256 keygen, CSR, request, verify the returned chain) | 728-738 µs | 777-809 µs | 1.14-1.21 ms |
| Issuer handler (pidfd and cgroup lookup, registry read, signing) | 275-279 µs | 294-308 µs | 508-554 µs |

These are single-client sequential numbers in a VM, not a load test.

**CLI end to end** (`ca init`, `issuer`, `register --spiffe-id`, `svid fetch` in the
VM). `openssl` independently confirmed:

- the leaf has exactly one name, `URI:spiffe://cluster.local/ns/default/agent/summarizer`
  (critical, because the subject is empty), with `CA:FALSE` and client and server auth;
- the lifetime is 5 min 30 s, including the backdate;
- the intermediate carries `CA:TRUE, pathlen:0` and critical name constraints
  (permitted `URI:cluster.local`; excluded all DNS, email and IP);
- `openssl verify` against the returned bundle: `OK`.

The fetch before registering was refused with HTTP 403, and both decisions appeared in
the issuer's JSON audit log.

Unit tests (any OS): SPIFFE ID parsing (16 malformed forms rejected), CA signing and
rejection paths, the constraint checks above, the registry, and the HTTP protocol with
a fake peer function.

## Known gaps

- **Any program in a registered pod gets the pod's identity.** The issuer identifies
  the cgroup, not the binary. Shown by the test above. Milestone 2 closes it: a new
  LSM hook that lets only the approved binary connect to the issuer socket.
- **Whoever connected is who gets identified.** A process in a registered pod can
  connect and pass the open socket to a process elsewhere. That gives the outsider
  nothing the insider couldn't already hand over (the certificate itself), but the
  identity really belongs to whoever connected, not whoever sends the request.
- **Registration is manual, and stale entries stay** until removed.
  `register --spiffe-id --watch` removes the entry when the pod's token volume goes
  away. Otherwise it has to be removed by hand. Whether cgroup IDs can be reused has
  not been checked.
- **Key protection is file permissions.** The intermediate key is a 0600 root-owned
  file on the node, not in an HSM or TPM. There is no tooling yet to rotate the
  intermediate (valid for 90 days) or to distribute the trust bundle beyond the issuer's
  own responses.
- **Root on the node is out of scope**, as for the enforcer.

## Plan

1. **CA and issuer.** Done (this page).
2. **Kernel gating of the issuer socket.** Only the approved binary can connect;
   attack cases for a rogue binary, PID tricks and socket passing.
3. **Renewal.** Renew at half the lifetime. Test a long task that crosses expiry.
4. **Delegation.** RFC 8693 token exchange: the agent's certificate plus a user's
   token gives a short-lived token naming the user, the agent and the allowed tools,
   bound to the agent's certificate (RFC 8705). A sample tool server checks both.
5. **k3s demo.** An agent pod calls a tool for a user; a rogue process in the same pod
   gets nothing.
