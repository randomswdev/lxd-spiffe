# LXD vsock node attestor (`lxd_vsock`) — implementation spec

Dec 8, 2026 · @Bernardo Pastorelli

| Field | Value |
|---|---|
| Status | Draft v0.2, approved Dec 8, 2026. Gates V3, V4, V6 and V8 resolved on a container-only host; V1, V2, V5 and the guest side of V4 are open. Gates V1–V6 (*Testing → Validation gates*) MUST be resolved before the code that depends on them (the issuer's identification) |
| Components | Host issuer daemon + Agent NodeAttestor plugin + Server NodeAttestor plugin |
| Plugin name | `lxd_vsock` (both sides) |
| Binaries | `lxd-vsock-issuer` (LXD host, one per host or cluster member), `lxd-vsock-agent-plugin` (SPIRE Agent), `lxd-vsock-server-plugin` (SPIRE Server) |
| Node definition | One LXD **instance** (container or virtual machine) running a SPIRE agent, as for `lxd_iid` |
| Language / SDK | Go, `github.com/spiffe/spire-plugin-sdk`; LXD access through `internal/lxd` only (as `lxd_iid` FR-S17); JWT through `github.com/golang-jwt/jwt/v5` (already a direct dependency); vsock through `github.com/mdlayher/vsock` (new dependency, approved Dec 8, 2026; MIT, pure Go, no CGO) |
| Hard constraints | No CGO; static binaries, linux/amd64 and linux/arm64; the agent MUST NOT need LXD tools, `lxd-agent` or devLXD |
| Companion documents | `lxd-spire-plugins.md` (the `lxd_iid` spec: same ID conventions, threat-model method, selectors, LXD integration, policy); this spec only states what differs |

**Keywords.** MUST, MUST NOT, SHOULD, MAY per RFC 2119. Requirement IDs: `FR-VI*` (issuer), `FR-VA*` (agent plugin), `FR-VS*` (server plugin), `SEC-V*`, `NFR-V*`; threats `TV*`; validation gates `V*`. Tags **[D]** (LXD or kernel documentation), **[V:Vn]** (assumption a gate MUST confirm), **[E:Vn]** (confirmed by lab evidence) as in the `lxd_iid` spec. References `lxd_iid FR-S5` etc. point to `lxd-spire-plugins.md`.

**Revision history.**

| Version | Changes |
|---|---|
| v0.2 (results) | Gates V3, V4, V6, V8 run (*Gate results*); V8 added, the issuer refuses CIDs 0–2. |
| v0.2 | Approved. `github.com/mdlayher/vsock` adopted; shared server code moved to `internal/plugin/server/lxdserver`; open points closed. |
| v0.1 | Initial draft. Decisions taken with the owner on Dec 8, 2026: VMs **and** containers; JWT bound to a server nonce; server re-checks the JWT against the LXD API; static per-issuer public keys; only root in the instance may obtain a JWT; separate binaries. |

## Overview

### Goal

Let a SPIRE agent in an LXD instance prove which instance it runs in **without the SPIRE server needing write or file access to LXD**. A small service on the LXD host, the **issuer**, identifies the caller from facts the guest cannot forge (the vsock peer CID for VMs, the Unix-socket peer credentials for containers), and signs a short-lived JWT stating the instance's identity and the SPIRE server's challenge nonce. The SPIRE server verifies the signature, the nonce and, through the LXD API with view rights only, that the instance described by the JWT is the running instance on that host.

### Why a second attestor

`lxd_iid` proves co-location through LXD's files or config API, which costs SPIRE `can_access_files` or `can_edit` on every attested instance (lxd_iid *Privilege cost of each mode*, T10). `lxd_vsock` moves the guest-identification step to the host, where the kernel already knows who the peer is, and leaves SPIRE with `can_view`. The cost is one more component on every LXD host, holding a signing key (TV7). This is the *Narrow challenge broker* of the `lxd_iid` spec in a different shape: the broker sits on the host and never gives SPIRE a write path into instances.

### Basic flow

1. The agent plugin sends `AttestRequest` (version, plugin version, channel used).
2. The server plugin answers with `Challenge` carrying a fresh 32-byte `server_nonce`.
3. The agent plugin asks the issuer on its host for a token bound to `server_nonce` and to the SPIRE trust domain, over **vsock** (VM, host CID 2) or a **Unix socket** bind-mounted into the instance (container).
4. The issuer identifies the instance from the connection, checks the caller is root in it, reads the instance from LXD, and returns a signed JWT.
5. The agent plugin sends the JWT as `ChallengeResponse`.
6. The server plugin verifies the JWT (key, algorithm, time, audience, nonce), resolves the instance through the LXD API, checks it matches the JWT (uuid, type, location, vsock id), applies the `lxd_iid` policy, and returns the SPIFFE ID and selectors.

### Architecture

```text
  LXD host / cluster member M                    Instance X
  +-----------------------------------+          +-------------------------------+
  | LXD daemon                        |          | SPIRE agent                   |
  |   ^ local API, can_view           |          |  + lxd_vsock agent plugin     |
  |   |                               |          |      |                        |
  | lxd-vsock-issuer (root)           |  vsock   |      | VM: AF_VSOCK, CID 2,    |
  |   - AF_VSOCK listener, port P  <--+----------+------+     source port < 1024  |
  |   - Unix socket                <--+-- disk --+------+ CT: Unix socket, uid 0  |
  |     /run/lxd-vsock-issuer/sock    |  device  |                               |
  |   - Ed25519 key, kid = M          |          +---------------+---------------+
  +-----------------------------------+                          |
                  ^ LXD REST API (TLS, can_view only)            | attestation stream
  +---------------+-----------------------------+                | (SPIRE TLS)
  | SPIRE server + lxd_vsock server plugin      |<---------------+
  |   - issuer public keys (kid -> server_id, M)|
  +---------------------------------------------+
```

Containers do not have their own vsock CID: they share the host kernel, so a host vsock listener cannot tell them apart. They reach the issuer through a Unix socket in a host directory shared into them with a `disk` device. A `proxy` device is not usable: the host side would see `forkproxy`'s credentials, not the caller's.

### Wire protocol (agent plugin ↔ server plugin)

Protobuf in the SPIRE payload/challenge/response fields, file `internal/proto/lxd_vsock.proto` (normative; field numbers frozen after the first release):

```proto
syntax = "proto3";
package spire.plugin.lxd_vsock.v1;
option go_package = "github.com/dihedron/lxd-spiffe/internal/proto/lxdvsockv1;lxdvsockv1";

enum Channel { CHANNEL_UNSPECIFIED = 0; CHANNEL_VSOCK = 1; CHANNEL_UNIX = 2; }

message AttestRequest {      // agent -> server, first message
  uint32  version        = 1; // 1
  string  plugin_version = 2;
  Channel channel        = 3; // diagnostics only, never trusted
}
message Challenge {          // server -> agent
  uint32 version      = 1;
  bytes  server_nonce = 2;   // 32 bytes
}
message ChallengeResponse {  // agent -> server
  uint32 version = 1;
  string token   = 2;        // compact JWS, <= 4 KiB
}
```

### Issuer protocol (agent plugin ↔ issuer)

HTTP/1.1 over the vsock or Unix connection (standard library `net/http`; one request per connection; debuggable with `curl --unix-socket`).

- `POST /v1/token`, body `{"nonce":"<64 lowercase hex>","audience":"<trust domain>"}`, ≤ 1 KiB, unknown fields rejected.
- `200` with `{"token":"<compact JWS>"}`; `400` malformed request; `403` caller not identified or not root, or the instance refused (one uniform body, detail in the issuer log); `429` rate limited; `503` LXD unavailable.

### JWT

Header: `alg` = `EdDSA` (Ed25519), `typ` = `JWT`, `kid` = the issuer's key ID. Claims:

| Claim | Value |
|---|---|
| `iss` | `lxd-vsock-issuer` |
| `aud` | the audience requested (the SPIRE trust domain) |
| `iat`, `nbf`, `exp` | issue time; `exp` = `iat` + `token_ttl` (default 30 s, max 2 min) |
| `jti` | 16 random bytes, hex; logged by both sides for correlation |
| `nonce` | the server nonce, 64 hex |
| `lxd_member` | the cluster member (LXD `server_name`), or `none` on a standalone server |
| `lxd_project`, `lxd_name` | the instance's project and name |
| `lxd_uuid` | `volatile.uuid` |
| `lxd_generation` | `volatile.uuid.generation` |
| `lxd_type` | `container` or `virtual-machine` |
| `lxd_vsock_id` | VMs only: the peer CID (`volatile.vsock_id`) |

The JWT states who asked; the SPIRE server re-reads everything it asserts from LXD (SEC-V6, `lxd_iid` SEC-15).

### Repository layout

| Path | Contents |
|---|---|
| `cmd/lxd-vsock-issuer/` | issuer entrypoint; commands `serve`, `key generate`, `key public`, `version` (`<object> <verb>`, go-flags) |
| `cmd/lxd-vsock-agent-plugin/`, `cmd/lxd-vsock-server-plugin/` | plugin entrypoints, same shape as `cmd/lxd-agent-plugin/` (no arguments: serve; otherwise `version`) |
| `internal/issuer/` | identification (vsock, peer credentials), HTTP handler, signing, rate limits |
| `internal/vsockjwt/` | JWT claims type, signing and verification shared by issuer and server plugin |
| `internal/plugin/agent/lxdvsock/`, `internal/plugin/server/lxdvsock/` | the plugins, same file split as `lxdiid` (`plugin.go`, `config.go`, `attest.go`) |
| `internal/plugin/server/lxdserver/` | **moved** out of `internal/plugin/server/lxdiid`: the LXD server connections (`servers.go`, `breaker.go`, `limiter.go`, the `servers` and `policy` config blocks), so both server plugins share them without duplication |
| `internal/proto/lxdvsockv1/` | the protobuf above |

## Trust model

### Trust boundaries (in addition to `lxd_iid` TB1–TB4)

| ID | Boundary | Notes |
|---|---|---|
| TBV1 | Instance ↔ issuer | vsock (VM) or Unix socket (container). The only untrusted input of the issuer |
| TBV2 | Issuer ↔ LXD daemon | Local; the issuer is on the host, inside LXD's trust boundary |
| TBV3 | Issuer key ↔ SPIRE server | SPIRE trusts a JWT only by the issuer's public key, configured by the operator |

### Trust assumptions

| ID | Assumption |
|---|---|
| AV1 | The source CID of a vsock connection from a VM is set by the host's vhost-vsock driver from the CID LXD assigned to that VM; the guest cannot choose it **[D]** (vhost-vsock) **[V:V1]**. |
| AV2 | LXD records each running VM's CID in `volatile.vsock_id`, unique among running VMs on the member, and API users cannot set it **[V:V2]**. |
| AV3 | `SO_PEERCRED` on a Unix socket gives the host-namespace PID and UID of the connecting process **[D]**; the PID identifies its container through its cgroup, which an unprivileged container cannot leave **[V:V3]**. |
| AV4 | In a VM only root can bind a vsock source port below 1024 (`CAP_NET_BIND_SERVICE`) **[V:V4]**. |
| AV5 | The LXD host, its daemon and the issuer are trusted, as in `lxd_iid` T17. |

### Identification

**VM (vsock).** The issuer accepts on `AF_VSOCK`, any CID, port `vsock_port` (default 9441 **[V:V5]**: no clash with LXD's own vsock ports). The peer is the remote CID. The issuer:

1. refuses a peer CID of 0, 1 or 2 (reserved: a container reaches the listener as CID 1, gate V8) and a source port ≥ 1024 (AV4: caller not root);
2. lists the instances on this member (`GET /1.0/instances?recursion=1&all-projects=true`, filtered by `location` on a cluster) and keeps the running VMs whose `volatile.vsock_id` equals the CID; exactly one, otherwise refuse (fail closed);
3. applies `allowed_projects` if configured.

**Container (Unix socket).** The issuer listens on `unix_socket` (default `/run/lxd-vsock-issuer/sock`, mode 0666, directory 0755, both root-owned). The operator shares the directory into each container with a read-only `disk` device (`source=/run/lxd-vsock-issuer path=/run/lxd-vsock-issuer readonly=true`); connecting to a socket on a read-only mount works **[V:V6]**. On accept the issuer:

1. obtains a pidfd for the peer (`SO_PEERPIDFD`, Linux ≥ 6.5; otherwise `pidfd_open` on `SO_PEERCRED`'s PID, rechecking afterwards that the peer is still that process) so that a recycled PID cannot be mistaken for the caller **[V:V3]**;
2. reads the peer's cgroup and derives the container: LXD names it `lxc.payload.<name>` in the `default` project and `lxc.payload.<project>_<name>` otherwise **[V:V3]**; any other cgroup is refused;
3. reads that instance from LXD: it MUST be a running container on this member;
4. checks the caller is root in it: the peer UID MUST equal the host UID of container UID 0, from `volatile.idmap.current` (reusing `policy.ParseIDMap`/`TranslateUID`), or 0 for a privileged container (which the server policy refuses by default, `lxd_iid` T15).

A process connecting over the Unix socket from the host itself, or from a VM (impossible: the socket is not shared into VMs), has no `lxc.payload` cgroup and is refused.

### Proof of co-location

The proof is the issuer's signature over the server nonce and the instance identity. A party on the attestation stream can obtain it only by making root in the instance ask the issuer on the instance's host for that nonce. Relaying a challenge to root in instance X yields X's identity, which root in X already controls (same residual as `lxd_iid` T13).

### Privilege cost

| Component | LXD entitlement |
|---|---|
| Issuer | `can_view` on the instances of the allowed projects (a restricted TLS identity on the local member; the local Unix socket MAY be used, at full admin rights, with a startup WARN) |
| SPIRE server | `can_view` on the allowed projects and their instances; no `can_access_files`, no `can_edit` |

### Threat model

Assets AS1–AS6 and actors A1–A10 of the `lxd_iid` spec, plus:

| ID | Asset | Why it matters |
|---|---|---|
| ASV1 | Issuer signing key | Forges node identities for any instance on that member |
| ASV2 | Issuer availability | Attestation of every instance on the member depends on it |

| ID | Threat | Actor | STRIDE | Countermeasures | Residual |
|---|---|---|---|---|---|
| TV1 | **CID or credential spoofing**: instance Y obtains a JWT naming X | A2 | S | CID set by the host (AV1); cgroup of the peer from the host (AV3); exactly one running instance with that CID; the issuer reads the identity from LXD, never from the request | Low, subject to V1–V3 |
| TV2 | **Unprivileged user in the instance obtains a JWT** | A3 | S,E | Vsock source port < 1024 (AV4); container peer UID must map to container root; the agent MUST run as root | Low |
| TV3 | **JWT replay** (leaked from logs, memory, a relaying agent) | A1, A6 | S | Bound to one server nonce, single use per stream, compared in constant time; `exp` ≤ 2 min; `aud` = trust domain; neither side logs tokens or nonces | Negligible |
| TV4 | **Algorithm confusion** (`alg=none`, HS256 with the public key) | A1 | S | Verifier accepts only `EdDSA` and only keys from configuration, selected by `kid`; `jwt.WithValidMethods`, `WithAudience`, `WithExpirationRequired`, leeway ≤ 5 s | Negligible |
| TV5 | **Cross-member forgery**: a compromised host A mints JWTs for instances on host B | A7 | S | Each key is bound in the server config to a `server_id` and a member; the server requires `lxd_member` = the key's member **and** the instance's LXD `location` = that member | Low (a host owns only its own instances, as in T17) |
| TV6 | **Stale or reused CID**: X stops, its CID goes to Z between issuing and verifying | A5 | S | Server re-reads the instance by project/name, requires `Running`, same `volatile.uuid`, generation, type, location and, for VMs, `volatile.vsock_id` = `lxd_vsock_id`; re-read again before returning (`lxd_iid` SEC-06) | Low |
| TV7 | **Issuer key theft** | A7, A9 | S,E | Key file root-owned 0600, checked at start; never logged; rotation by listing two keys per member; documented as host-root equivalent | Accepted with T17 |
| TV8 | **Issuer DoS from instances** (flood, slowloris, large bodies) | A2, A4 | D | Per-peer token bucket (CID or container) and a global concurrency cap before any LXD call; read/write timeouts 5 s; body ≤ 1 KiB; one request per connection | Medium: an instance can delay its neighbours, not forge |
| TV9 | **Socket directory tampering**: a container replaces the socket | A2, A4 | T | Directory shared read-only; issuer recreates the socket at start and refuses a non-socket or wrongly owned path | Low |
| TV10 | **PID recycling race** between `SO_PEERCRED` and reading `/proc` | A2 | S | pidfd (identification step 1) | Low, subject to V3 |
| TV11 | Privileged container or nested cgroup tricks | A4, A5 | E,S | Privileged containers can leave their cgroup: server policy `allow_privileged=false` by default (`lxd_iid` T15); issuer refuses them unless `allow_privileged = true` too | Low if configured |
| TV12 | Over-privileged SPIRE credential | A10 | E | `can_view` only (*Privilege cost*); SEC-16's admin warning reused | Low (down from Medium in `lxd_iid` T10) |
| TV13 | Parsing attacks on JWT, issuer request, protobuf | A1, A2 | T,D | Size caps (SEC-V5), strict decoding, fuzz targets | Low |
| TV14 | Selector forgery, duplicate UUID, migration, name collision | A5, A8 | S,T | Unchanged from `lxd_iid` T6–T9, T14, T21 through the shared resolution, uniqueness (FR-S18) and policy code | As in `lxd_iid` |

### Security requirements

| ID | Requirement |
|---|---|
| SEC-V1 | The issuer MUST identify the instance only from the connection (CID, pidfd/cgroup) and LXD, never from request content. |
| SEC-V2 | The issuer MUST refuse callers that are not root in the instance (TV2). |
| SEC-V3 | Server nonce: 32 bytes `crypto/rand`, one per stream, compared in constant time; the stream fails after `proof_timeout` (default 15 s, max 2 min). |
| SEC-V4 | JWT verification accepts only `EdDSA`, a configured `kid`, a present `exp` no later than `iat` + 2 min, `aud` = the trust domain, `nonce` = the stream's nonce; leeway ≤ 5 s. |
| SEC-V5 | Bounds: payload ≤ 4 KiB (`limits.MaxPayload`), token ≤ 4 KiB, issuer request ≤ 1 KiB, issuer response ≤ 8 KiB; fuzz targets for the issuer request, the JWT claims and the protobuf decoder. |
| SEC-V6 | Selectors and the SPIFFE ID come from the server's own LXD read, never from JWT claims (JWT claims are only matched against it). |
| SEC-V7 | Key files root-owned, 0600 (private) / 0644 (public); the issuer refuses to start otherwise. Tokens, nonces and keys are never logged. |
| SEC-V8 | Failures towards the agent are uniform (`lxd_iid` SEC-10); towards the guest, the issuer returns one uniform 403. |
| SEC-V9 | `lxd_iid` SEC-05, SEC-06, SEC-07, SEC-08, SEC-09, SEC-15 and SEC-16 apply unchanged to the server plugin. |

## Issuer

| ID | Requirement |
|---|---|
| FR-VI1 | `lxd-vsock-issuer serve --config <file>` runs as root (checked), listens on vsock and/or the Unix socket (each can be disabled), and stops gracefully on SIGTERM. |
| FR-VI2 | Identification and root check per *Trust model → Identification*. |
| FR-VI3 | LXD access through `internal/lxd` with the `servers` config shape of `lxd_iid` (one server: the local member), TLS 1.3, pinned certificate, restricted identity; or the local Unix socket with a WARN. |
| FR-VI4 | Signs per *JWT* with the Ed25519 private key in `key_file` (PKCS#8 PEM); `kid` from config. |
| FR-VI5 | `key generate --out <file>` writes a new key (0600, refuses to overwrite); `key public --key <file>` prints the public key (PEM) and the server-plugin `issuer` block to paste. |
| FR-VI6 | Limits: global concurrency cap (default 16), per-peer token bucket (default 1/s, burst 5), timeouts 5 s, reusing `internal/plugin/server/lxdserver`'s limiter. |
| FR-VI7 | `log/slog` JSON logs: one INFO per issued token (`jti`, project, name, uuid, channel, peer CID or PID) and one WARN per refusal with the reason; never the token or nonce. |
| FR-VI8 | A systemd unit sample (`packaging/lxd-vsock-issuer.service`) with hardening (`ProtectSystem=strict`, `RuntimeDirectory=lxd-vsock-issuer`, `NoNewPrivileges`), shipped in the release. |

Issuer config (HCL, same decoder as the plugins):

```hcl
kid             = "lxd1-2026-12"
key_file        = "/etc/lxd-vsock-issuer/key.pem"
vsock_port      = 9441            # 0 disables
unix_socket     = "/run/lxd-vsock-issuer/sock"   # "" disables
token_ttl       = "30s"
allowed_projects = ["default", "prod"]           # empty: all
allow_privileged = false
lxd { address = "https://127.0.0.1:8443" ... }   # as lxd_iid's server block
```

## Agent-side plugin

| ID | Requirement |
|---|---|
| FR-VA1 | Implement `NodeAttestor` (`AidAttestation`) and `Configure`; MUST run as root (checked at `Configure`). |
| FR-VA2 | Send `AttestRequest`; on `Challenge`, validate the nonce length, request a token from the issuer with audience = the trust domain from `CoreConfiguration`, and send it in `ChallengeResponse`. |
| FR-VA3 | Channel `auto` (default): the Unix socket when `unix_socket` exists and is a socket, otherwise vsock to CID 2. `vsock` and `unix` force one. |
| FR-VA4 | Vsock: bind a source port below 1024 (try `vsock_source_ports`, default 600–1023, until one is free), connect to CID 2, `vsock_port`. |
| FR-VA5 | Timeouts: each issuer request 5 s; overall `attestation_timeout` (default 30 s) as `lxd_iid` FR-A11. Never log the nonce or token (FR-A10). |

```hcl
NodeAttestor "lxd_vsock" {
  plugin_cmd = "/usr/local/bin/lxd-vsock-agent-plugin"
  plugin_checksum = "<sha256>"
  plugin_data {
    channel     = "auto"                         # auto | vsock | unix
    vsock_port  = 9441
    unix_socket = "/run/lxd-vsock-issuer/sock"
    attestation_timeout = "30s"
  }
}
```

## Server-side plugin

| ID | Requirement |
|---|---|
| FR-VS1 | Implement `NodeAttestor` (`Attest`) and `Configure`; reuse `lxd_iid`'s `servers`, `policy`, `selectors`, `agent_path_template`, `reattest`, limits and breaker through `internal/plugin/server/lxdserver`. |
| FR-VS2 | Receive `AttestRequest` (validate only), send `Challenge`, wait for `ChallengeResponse` up to `proof_timeout`. |
| FR-VS3 | Verify the JWT per SEC-V4 against the `issuer` blocks; the key's `server_id` selects the LXD server, its `member` MUST equal `lxd_member`. |
| FR-VS4 | Read the instance (`lxd_project`, `lxd_name`) from that server; require: `Running`; `volatile.uuid`, generation, type equal to the claims; `location` = `lxd_member` on a cluster; for VMs `volatile.vsock_id` = `lxd_vsock_id`. Mismatch fails with reason `token_mismatch`. |
| FR-VS5 | Apply `policy.Check` with a new mode `Vsock` (no device or devLXD check); the uniqueness check of `lxd_iid` FR-S18; re-read and `unchanged` before returning (SEC-06). |
| FR-VS6 | SPIFFE ID `spiffe://<td>/spire/agent/lxd_vsock/<agent_path_template>` and selectors of type `lxd_vsock` with the same names and defaults as `lxd_iid`'s, built by `internal/selectors` from the server's read. |
| FR-VS7 | Logs and reason codes as `lxd_iid` FR-S15, plus `token_invalid`, `token_mismatch`, `issuer_unknown`; `jti` logged. |

```hcl
NodeAttestor "lxd_vsock" {
  plugin_cmd = "/usr/local/bin/lxd-vsock-server-plugin"
  plugin_data {
    servers { ... }          # as lxd_iid
    issuer "lxd1-2026-12" {  # kid
      server_id       = "prod"
      member          = "lxd1"     # "none" for a standalone server
      public_key_file = "/etc/spire/lxd-vsock/lxd1-2026-12.pub"
    }
    proof_timeout = "15s"
    policy    { ... }        # as lxd_iid
    selectors { ... }        # as lxd_iid
  }
}
```

## Testing

### Tests (written before the implementation, AGENTS.md rule 4)

- Unit: issuer identification with fakes (CID → instance, cgroup parsing for both naming forms, idmap root check, port ≥ 1024 refused, zero/two matching VMs refused, wrong member); JWT verify table (bad signature, `alg=none`, HS256, unknown `kid`, expired, missing `exp`, TTL > 2 min, wrong `aud`, wrong nonce, member mismatch); server re-check table (uuid, generation, type, location, vsock id, not running).
- In-process: agent plugin ↔ server plugin over the SDK test harness, issuer on a Unix socket with a fake identifier, LXD faked by `test/fakelxd` (as `internal/plugin/agent/lxdiid/inprocess_test.go`).
- Fuzz: issuer request decoder, JWT claim decoding, `lxdvsockv1` decoders, cgroup line parser; seeds via `f.Add`.
- Benchmarks: issuer token issuance, server JWT verification.

### Validation gates (lab, before dependent code)

| Gate | Question | Method |
|---|---|---|
| V1 | Can a VM guest choose its vsock source CID? | Guest root tries `bind` with another CID; host listener logs peer CID |
| V2 | Is `volatile.vsock_id` unique among running VMs, stable while running, and refused when set by an API user? | `lxc config set v volatile.vsock_id …`; start/stop cycles; two VMs |
| V3 | Does an unprivileged container's process always show `lxc.payload.<[project_]name>` in its host-side cgroup, even after writing to its own cgroupfs? Is `SO_PEERPIDFD` available on target kernels? | Probe in containers in two projects; nested cgroups; kernel versions |
| V4 | Can a non-root process in a VM bind a vsock port < 1024? | Guest test |
| V5 | Is port 9441 free of LXD's vsock use on host and guest? | `ss --vsock` on host and VM |
| V6 | Does connecting to a socket on a read-only `disk` device work in unprivileged containers on both LXD versions? | Lab |
| V8 | Can a container reach the issuer's vsock listener, and as which CID? | Container connects to the host's listener; the listener logs the peer CID |
| V7 | End-to-end: SPIRE 1.16 server and agent, VM and container, cluster with 3 members, migration during attestation | `test/` lab scripts, as the `lxd_iid` end-to-end runs |

Proposed further lab coverage: a stress run (100 instances attesting at once against one issuer) and a chaos run (issuer restarts, LXD restarts, VM restarts and migrations during attestation) checking that every failure is clean and no wrong identity is ever issued.

#### Gate results

Driver: `test/lab/vsock/gates.sh` (probe: `test/lab/vsock/vprobe`). Run Dec 8, 2026 on Ubuntu 26.04.1, kernel 7.0.0, LXD 6.10.2, arm64, without `/dev/kvm`: the container gates ran; the VM gates did not.

| Gate | Result |
|---|---|
| V3 **[E:V3]** | Passed for an unprivileged container in the `default` project and in another project, and for a privileged one. The peer UID is the host UID of container root (`volatile.idmap.current`; 0 if privileged), and its cgroup is `lxc.payload.<name>[/…]` or `lxc.payload.<project>_<name>[/…]`. A nested cgroup and a fresh cgroup2 mount stay under the payload. A host process has no such cgroup. `SO_PEERPIDFD` names the peer (kernel 7.0; kernels < 6.5 need the `pidfd_open` fallback). A privileged container can leave its cgroup in principle (TV11): not tried |
| V4 **[E:V4]** | Passed on the host kernel: non-root gets `EACCES` binding vsock port 600, root can. Not run inside a VM guest |
| V6 **[E:V6]** | Passed: unprivileged and privileged containers connect to a Unix socket on a read-only `disk` device |
| V8 **[E:V8]** | A container reaches a host vsock listener through the loopback CID, and is seen as **CID 1**, not 2 or a VM's CID; with `CAP_NET_BIND_SERVICE` (privileged) from port 600 too, so the low-port rule does not exclude it. Unprivileged root cannot bind a low port. No VM has CID 1, so the lookup fails closed, but FR-VI2 now refuses CIDs 0–2 explicitly |
| V1, V2, V5 | **Open**: need a KVM host |



Setup Guide: issuer installation, key generation, distributing public keys, the container `disk` device (a profile), agent and server config. Operator's Guide: key rotation, issuer monitoring, new reason codes, troubleshooting identification. Architecture Guide: this design, its threat model, and a comparison with `lxd_iid`.

### Implementation order

1. Move the shared server code into `internal/plugin/server/lxdserver` (no behaviour change; `lxd_iid` tests stay green).
2. `internal/proto/lxdvsockv1`, `internal/vsockjwt` with their tests.
3. `internal/issuer` and `cmd/lxd-vsock-issuer` (after V1–V6).
4. Server plugin, then agent plugin, then the in-process test.
5. Lab gate V7, documentation, release wiring (`.goreleaser.yaml`, Makefile, CI).

### Decisions on the open points (Dec 8, 2026)

1. Vsock through `github.com/mdlayher/vsock`.
2. No JWKS endpoint: keys stay operator-distributed.
3. The shared server code moves to `internal/plugin/server/lxdserver` (implementation order, step 1).
