# ekka-backend

> EKKA governs desk administration from request to execution. Only
> organization admins can request changes. Govern signs the authorization, and
> the customer's adapter verifies it and enforces the approved limits.
> Credentials remain in the customer's Enclave vault.

This repository is "the customer's adapter" in that statement: the EKKA desk
backend adapter. NVIDIA OpenShell is the desk backend this adapter supports
today. The adapter runs beside it, on the customer's machine. The Enclave's API gate calls it over a Unix socket.
For each call it verifies the Govern-signed gate token, enforces the limits on
the organization's grant, and only then makes the change on the desk backend.
Its protocol is `ekka.backend.v1`; the contract files it implements are
vendored under [`vendor/contracts/`](vendor/contracts/).

```bash
$ ekka-backend --version
ekka-backend 0.1.10 (contract ekka.backend.v1)
$ ekka-backend serve --config /etc/ekka-backend/config.json
```

`serve` loads the config (refused unless it is a regular file this user or root
owns, writable by no one else, with no unknown key), logs its digest and the
Govern key ids, and listens on the contract's socket. It answers the contract's
routes, each in the contract's closed shape. Every call's gate token is verified
and the grant's limits are checked before the desk backend is called, and every
operation in the table below runs on the desk backend. Every change is recorded
before anything reaches the desk backend, and a redelivered change is answered
from its record. A change still running, even after a restart, is finished by
the next call for its desk (see "Recovery" below).

## What the adapter never holds

Each line is enforced in this repository's code, named in brackets. The
adapter signs in to the desk backend in ONE of two ways, named by its
configuration (`backend_gateway.signin`, see "Signing in" below):
`client_credentials.v1`, a client secret, or `ekka_desk_pass.v1`, a pass
Govern issues for each operation.

- **No stored credential.** The configuration holds none. Under
  `client_credentials.v1`, the adapter's
  credential (the client secret of the Enclave's `desks` connection) stays in
  the customer's Enclave vault. The Enclave's API gate adds it to each call as
  `Authorization: Bearer`, and the adapter holds it for that call only. It is
  zeroed when the call ends, never printed, and cannot be serialized
  (`token::Credential`; tested in `token_tests.rs`). Under
  `ekka_desk_pass.v1` there is no such credential, and a call's
  `Authorization` header is neither required nor read (`token.rs`).
- **No token on disk.** Under `client_credentials.v1` the adapter signs in to
  NVIDIA OpenShell's gateway with that credential. It keeps ONE desk backend
  token, in memory only, tied to a digest of the credential it came from. A
  rotated credential gets a new token, and a token the desk backend refuses is
  dropped (`signin.rs`). Under `ekka_desk_pass.v1` it keeps each pass in
  memory only, by the id of the Gate Token it was issued for, and uses it again
  only for that Gate Token (`desk_pass.rs`). No token, pass or credential is
  ever logged or put in an error.
- **No key that signs for Govern.** It holds only Govern's PUBLIC keys: one or
  two Ed25519 keys, each matched to a token by exact `key_id` (`config.rs`,
  `token.rs`). It can check Govern's signature. It cannot make one. Under
  `ekka_desk_pass.v1` it also holds ONE private key of its own, read at start
  from the file the configuration names: it signs only the proof that the
  caller is this installation's adapter, which Govern checks against the
  public key registered for the installation (`desk_pass.rs`).
- **No stored provider secret.** Provider reads must carry only `REDACTED`
  credential values. A governed `provider_connect` receives fresh credentials
  in one local request header after signature, grant and body verification.
  It passes them to the approved provider create or update call, never to an
  operation record, response or log. The request body carries one-use reference
  IDs only (`provider_credentials.rs`, `driver/provider_connect.rs`).
- **Only its own sign-in.** It signs in only as its own client,
  `ekka-desk-admin` under `client_credentials.v1`, and the configuration is
  refused if it names any other (`config.rs`); under `ekka_desk_pass.v1`, as
  `adapter/<installation_id>`, and only at Govern's issuer for its own
  organization. That client is NOT powerless: its calls (below) need
  `sandbox:read`, `sandbox:write`, `provider:read`, `provider:write` and
  `config:write`, with the
  administrator role NVIDIA OpenShell's gateway requires for them. It needs
  those scoped permissions, never `openshell:all`. It never holds the
  desk backend's bootstrap administrator or the sign-in service's admin
  password.
- **No way into a desk.** Its desk backend client reads desk and provider
  metadata and performs the approved desk and provider administration calls.
  It has no call that runs a command in a desk, opens a shell, approves a
  proposal, or moves a file in or out (`gateway.rs`).
- **One record per change, and nothing else on disk.** Each change is written
  to `<state_dir>/operations/<request id>.json` (mode 0600, in a folder only the
  adapter's user can open) before it reaches the desk backend. The record holds the
  request, its digest, when it was admitted, its answer, and the Govern-signed
  gate token for that one operation, re-checked before recovery re-issues it.
  Never the credential, and never the desk backend token (`store.rs`). Beside the
  records, `<state_dir>/running/<request id>`, an empty file, names each change
  still running.
- **One file it writes for the Enclave: a discovery permit.**
  `<state_dir>/permits/<desk backend id>.json`
  ([`discovery-permit.v1`](vendor/contracts/backend/discovery-permit.v1.schema.json)),
  mode 0640 in a folder of the adapter's user that is closed to others and not
  writable by its group, so the Enclave's interceptor can read it through the
  group. It holds no secret (`permits.rs`).
- **Two files it reads that the installer writes.** A settle marker,
  `<state_dir>/settle/<request id>.json`, and a settle hold,
  `<state_dir>/settle/<request id>.hold`, each owned by the adapter's user,
  mode 0600. When a marker settles its change the adapter renames both
  `.used` (`recover.rs`). Neither holds a secret.
- **Every call it makes has a time limit.** The desk backend: 10 s to connect,
  30 s per call (`gateway.rs`). The sign-in service, discovery and token: 10 s
  (`signin.rs`). Govern's token endpoint: 10 s (`desk_pass.rs`). The Enclave's claim socket: 10 s (`claims.rs`). None can hang
  a desk call.
- **Logs name, never carry.** A call is logged by its token id, run id,
  operation id, route, outcome and refusal code (`server.rs`).

### Limits

- **A read's token, after a restart.** Each gate token is used once. For a
  CHANGE, the record decides: a change whose record exists is answered from it,
  never run again, even after a restart (`ops.rs`, `store.rs`). For the
  READS (`status`, `policy_get`, `discovery_evidence`), the adapter remembers used tokens in memory
  only, until each one expires (`token.rs`). A restart forgets that list, so
  within its lifetime a read's token could be presented again after a restart. A
  read changes nothing, and only a caller running as the adapter's own user can
  present it: the socket closes any other peer unanswered (`server.rs`).

## Configuration

One JSON file, written by the installer and mounted read-only. It holds no
credential: the backend's credential arrives with each call.

| Key | Meaning |
|---|---|
| `config_version` | `1` |
| `organization_id` | a token's `tenant_id` must equal it |
| `api_gate_instance` | a token's `scope.instance` must equal it |
| `govern_keys` | 1 or 2 `{key_id, public_key_b64}`; a token's `key_id` must match one exactly |
| `backend_gateway` | `{url, client_id, workspace, issuer, ca_pem_path?, signin?}`: the desk backend this adapter administers, the sign-in service it gets its desk backend token from, and how it signs in (below) |
| `deadline_seconds` | default 120; 150 or more is refused |
| `socket_path` | default `/run/ekka-backend/backend.sock`; its directory must be this user's, mode 0700 |
| `state_dir` | default `/var/lib/ekka-backend` |

### Signing in: `backend_gateway.signin`

ONE mode, named by the file and never guessed. The running adapter builds
only that mode, so a failed sign-in never falls back to the other.

| `mode` | Fields | How the adapter signs in |
|---|---|---|
| `client_credentials.v1` (also when `signin` is absent) | none | The Enclave's API gate adds the client secret to each call as `Authorization: Bearer`. The adapter exchanges it at `issuer` for a desk backend token. Every configuration written before this field means the same. |
| `ekka_desk_pass.v1` | `installation_id`, `gateway_id`, `key_path` | No client secret exists. For each ADMITTED operation, the adapter exchanges that operation's own Gate Token at Govern's token endpoint for a short-lived pass, and calls the desk backend with the pass. `issuer` must be Govern's issuer for this organization, `https://<Govern host>/oidc/orgs/<organization_id>`. |

A desk-pass configuration, as a developer Mac's host writes it:

```json
{
  "config_version": 1,
  "organization_id": "7c1e2a3b-4d5e-4f60-8a71-92b3c4d5e6f7",
  "api_gate_instance": "enclave2f8e7d6cApi",
  "govern_keys": [{ "key_id": "govern-gate-token-v1", "public_key_b64": "<from Govern's ekka-configuration>" }],
  "backend_gateway": {
    "url": "https://127.0.0.1:8080",
    "client_id": "ekka-desk-admin",
    "workspace": "desks",
    "issuer": "https://<Govern host>/oidc/orgs/7c1e2a3b-4d5e-4f60-8a71-92b3c4d5e6f7",
    "ca_pem_path": "/private/var/db/ekka-dev/<uid>/tls/ca.crt",
    "signin": {
      "mode": "ekka_desk_pass.v1",
      "installation_id": "<the installation's id, lowercase UUID>",
      "gateway_id": "urn:ekka:desk-gateway:development:<uuid Govern answered at registration>",
      "key_path": "/private/var/db/ekka-dev/<uid>/backend/adapter-key.pem"
    }
  },
  "deadline_seconds": 120,
  "socket_path": "/private/var/db/ekka-dev/<uid>/run/backend/backend.sock",
  "state_dir": "/private/var/db/ekka-dev/<uid>/backend"
}
```

`client_id` stays `ekka-desk-admin` and is sent nowhere under a desk pass.

**The exchange** (`desk_pass.rs`) is RFC 8693 token exchange, one form
`POST` to `issuer` + `/token`:

| Field | Value |
|---|---|
| `grant_type` | `urn:ietf:params:oauth:grant-type:token-exchange` |
| `audience` | `gateway_id` |
| `subject_token` | the `SIGNED_GATE_TOKEN` envelope the `X-EKKA-Gate-Token` header carried, base64-decoded and otherwise byte for byte |
| `subject_token_type` | `urn:ekka:params:oauth:token-type:gate-token` |
| `client_assertion_type` | `urn:ietf:params:oauth:client-assertion-type:jwt-bearer` |
| `client_assertion` | an RFC 7523 JWT, signed ES256 with the key at `key_path` |

The assertion's header is `{"alg": "ES256", "kid": "<RFC 7638 thumbprint of the public key>"}`.
Its claims are `iss` and `sub` `adapter/<installation_id>`, `aud`
`issuer` + `/token` (one string), `iat`, `exp` 150 s after `iat` (Govern
accepts at most 300, so either clock may be 150 s off), a random `jti` for
every assertion, `ekka_gateway_id` (`gateway_id`) and `ekka_gate_token_id`
(the Gate Token's `token_id`).

- **Only after admission.** A pass is asked for only by the driver, for a
  call whose Gate Token was verified and consumed. A call with no Gate Token,
  or one for another organization or API gate, is refused before that, and
  asks for no pass.
- **Refusals.** The HTTP status decides, whatever the body says or however
  it reads. A 400, 401, 403 or 409 is the call's answer at once,
  `BACKEND_REFUSED`, and is never retried. A 503 or no answer is asked twice
  more, each time with a new assertion, then answers `BACKEND_UNAVAILABLE`.
  Nothing reaches the desk backend, and no desk is claimed, without a pass.
- **Deadline.** A pass carries its deadline: 30 s before the earlier of its
  `expires_in`, counted from before its exchange was sent, and the Gate
  Token's `expires_at`. The deadline is checked before EVERY call to the desk
  backend. Past it, a new pass is exchanged for the same Gate Token while that
  has more than 30 s left; otherwise nothing more is sent, and a change
  already sent answers `running`, its desk held for recovery. A pass past its
  deadline is never sent, and a pass whose answer states no `expires_in` is
  never used.
- **Reuse.** A pass is used again only for the same Gate Token id, before its
  deadline, so never for another operation.
- **Recovery.** A read-back or a recovery runs inside the current call, under
  that call's own Gate Token: a change re-issued by recovery is sent with a
  pass exchanged for the call that found it, since its own Gate Token has
  usually expired. Each re-issue is logged (`operationReissued`) with the
  original operation id and its stored Gate Token id beside the current
  call's Gate Token id. This is deliberate: what is re-issued is exactly the
  change its own Gate Token admitted (the same request id and body, which the
  desk backend admits at most once), and every pass Govern issues to the
  adapter carries the same role, so the later call's pass lets nothing more
  than the change already had. Govern records the pass under the later call;
  the adapter's log joins the two.
- **Logs.** A refusal is logged by HTTP status and Govern's `code` and
  `reason`, each only when it is one plain word.

**The key file** (`key_path`, read once at start): an ES256 (P-256) private
key in unencrypted PKCS#8 PEM (`BEGIN PRIVATE KEY`) that carries its public
key, as `openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256` and
rcgen's `KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)` with `serialize_pem()`
write it. A SEC1 key (`BEGIN EC PRIVATE KEY`) or an encrypted one is refused
(`KEY_INVALID`). It is opened from `/` one name at a time, each inside the
folder opened before it, and a symbolic link at ANY step is refused, naming
where it leads: on macOS `/var` and `/tmp` are links, so the key is named
under `/private/var`. What was opened must be a regular file owned by the
user the adapter runs as and closed to group and others: mode 0600 or 0400.
Otherwise the adapter does not start (`KEY_UNSAFE`, naming the fix).

Its public half is what the desk backend's registration with Govern sends as
`adapter_public_jwk`: `{"kty": "EC", "crv": "P-256", "x": "<base64url>", "y": "<base64url>"}`.
`ekka-backend public-key [--config <path>]` prints that JWK and its key id
(`adapter_kid`, the RFC 7638 thumbprint Govern computes), after the same
checks `serve` makes, so a host can confirm the adapter accepts the file it
wrote. `digest provider --from-gateway` signs in with a client secret, so it
is refused under a desk pass.

## Digests for a desk grant's limits

A desk grant's limits hold digests the adapter checks. An installer writes them with
the adapter's own code, from the pinned image, so the two never disagree:

```bash
docker run --rm -i <image> digest policy - < policy.json      # SandboxPolicy, NVIDIA OpenShell proto JSON
docker run --rm -i <image> digest provider - < provider.json  # {"name", "provider", "profile"}
```

One line on stdout (`sha256:<hex>`), exit 0; a refusal is one line on stderr
starting with its code, exit 2.

- **`policy`** (`policy_digests`): the policy decoded as NVIDIA OpenShell's
  `SandboxPolicy`, re-encoded in one fixed form (proto3 JSON names, defaults
  left out, enums by name), then `sha256` over canonical JSON (keys sorted, no
  whitespace). A field the pinned proto does not know is refused.
- **`provider`** (`provider_config_digests`): `sha256` over canonical JSON of
  ONE entry, `{name, type, profile_workspace, config, credential_names,
  profile}`: the name the desk carries the provider under; the record's type,
  profile workspace and non-secret `config` (sorted); the NAMES of its
  credentials (sorted), never a value; and its profile in the same canonical
  form, without `resourceVersion`, `source`, `scope`, `annotations`,
  `displayName`, `description`, `category` and `discovery`. It is exactly one
  entry of the desk-level providers digest the Enclave pins, built the same
  way; a test holds the Enclave's own value for a fixture. The input is `{"name": "...", "provider":
  <Provider proto JSON>, "profile": <ProviderProfile proto JSON>}`, from the
  desk backend's own reads. A credential value other than `REDACTED` is refused
  (`PROVIDER_CREDENTIAL_NOT_REDACTED`), never hashed.

## What a desk grant's limits mean

A desk grant's limits (`governance/grant-constraints/desks.v1` in the
contracts) are checked against every create and policy change before the desk
backend is called. A refusal names the limit. In NVIDIA OpenShell's proto (pin
5a7728c, v0.1.4), the names mean:

| desks.v1 | NVIDIA OpenShell field | Rule |
|---|---|---|
| `image_digests` | `SandboxTemplate.image` | a create's image is `<name>@sha256:<64 hex>` (a registry digest) or `sha256:<64 hex>` alone (a local content ID, Docker's image ID, for an image the machine built), and that digest is listed (`CONSTRAINT_IMAGE_DIGESTS`) |
| `policy_digests` | `SandboxSpec.policy` | a create's policy, in canonical form, has a listed digest (`CONSTRAINT_POLICY_DIGESTS`) |
| `allowed_hosts` | `NetworkEndpoint.host` | every endpoint's host is listed or under a listed `*.` domain, at create and after every change (`CONSTRAINT_ALLOWED_HOSTS`) |
| `policy_baseline.network.allowed_ports` | `NetworkEndpoint.port`, `.ports` | every port is listed; an endpoint with no port reaches every port and is refused (`CONSTRAINT_POLICY_BASELINE`) |
| `policy_baseline.network.allowed_cidrs` | `NetworkEndpoint.allowed_ips` | every address or range is inside a listed IPv4 range; empty means none (`CONSTRAINT_POLICY_BASELINE`) |
| `policy_baseline.network.provider_added` (`listed_only`) | `network_policies` keys `_provider_*` | a caller's policy carries no provider rule; the desk backend adds them, only for attached providers (`FIELD_NOT_ALLOWED`) |
| `policy_baseline.must_equal`: `filesystem` | `SandboxPolicy.filesystem` | byte-equal (canonical JSON) to the baseline: on a change, the desk's creation policy (`CONSTRAINT_POLICY_BASELINE`) |
| `must_equal`: `process` | `SandboxPolicy.process` | as `filesystem` |
| `must_equal`: `enforcement` | `SandboxPolicy.landlock`, `NetworkEndpoint.enforcement` | landlock equal to the baseline, and every endpoint `ENFORCE`: an audited or unset endpoint is refused (`CONSTRAINT_POLICY_BASELINE`) |
| `must_equal`: `user_namespaces`, `driver`, `runtime` | `SandboxTemplate.user_namespaces`, `.driver_config`, `.runtime_class_name` | never set by the adapter, never reachable by a policy change; a resulting desk carrying any of them answers `unknown` |
| programs (every rule's `binaries`) | `NetworkBinary.path` | a change names only programs the baseline named, and leaves no rule without programs (which NVIDIA OpenShell reads as any program) unless the baseline had one (`CONSTRAINT_POLICY_BASELINE`) |
| (no desks.v1 name: a fixed rule) | `NetworkEndpoint.credential_binding`, `allow_uninspected_credentials`, `provider_credentialed`, `credential_signing`, `signing_service`, `signing_region`, `token_grant_owner`, `*_credential_rewrite` | a policy change never adds, changes or moves an endpoint carrying a provider's credentials: each one is kept exactly as the creation policy has it (same rule, same programs), or dropped. Changing where a provider's credentials reach is a provider change, made at install, never a policy change (`CONSTRAINT_CREDENTIAL_ENDPOINT`) |
| `providers` | `SandboxSpec.providers` | a create's providers are listed (`CONSTRAINT_PROVIDERS`) |
| `environment_keys` | `SandboxSpec.environment` | every key is listed (`CONSTRAINT_ENVIRONMENT_KEYS`) |
| `resources` (`max_cpu_millicores`, `max_memory_mib`) | `SandboxTemplate.resources` `limits.cpu`, `limits.memory` | a create's CPU and memory limit is at most each value; a grant without `resources` allows no create (`CONSTRAINT_RESOURCES`, contracts 0.86.0) |
| `repo_hosts` | (none) | unused since contracts 0.65.0: a create carries no `repo` (refused `FIELD_NOT_ALLOWED`); repositories reach a desk through a setup plan |

After the backend answers, the desk it reports is compared with the request
(image, providers, policy digest, CPU and memory limit, no template fields the
adapter never sets); a difference answers `unknown`.

## A desk's CPU and memory limit

Every create carries one (contracts 0.86.0): `cpu_millicores`, thousandths of
one CPU, and `memory_mib`, mebibytes, both whole numbers. A create with none,
or with one outside the contract's bounds, is refused `REQUEST_INVALID`; one
above the grant's `resources`, or under a grant with no `resources`, is refused
`CONSTRAINT_RESOURCES`. Both before the desk backend is called.

The adapter sends the limit as the template's `resources`, limits only:
`{"limits": {"cpu": "<cpu_millicores>m", "memory": "<memory_mib>Mi"}}`.
NVIDIA OpenShell v0.1.9's Docker driver applies those two values as the desk
container's CPU quota and memory limit, and refuses a request, so none is
sent. A create answers `ready` only when the desk backend's own record of the
desk carries exactly that limit and nothing beside it; else `unknown`. Each
ready answer that reads a desk back carries the limit it read, as `resources`.
A `start` under a grant with `resources` (every grant a create needs, and so
every desk server's) reads the desk first: a desk with no limit, or with one
above the grant's, is refused `CONSTRAINT_RESOURCES` before anything is sent,
and the start answers `ready` only when the desk still holds a limit inside the
grant. Only under a grant with no `resources` does a desk made before limits
were required start as it always did; its `status` answers `ready` with no
`resources`, and a create an older adapter recorded without a limit settles as
before. Such a desk gets a limit when it is recreated. A desk that holds a limit
the contract cannot state is never answered `ready`: its `status` and a `start`
answer `unknown`, or `CONSTRAINT_RESOURCES` under a grant with `resources`. The limit is read back with exact arithmetic, in any spelling
NVIDIA OpenShell reads the same way (`2`, `2000m` or `1.5000` CPUs; `4Gi`,
`1.5Gi`, `4096Mi`, `4194304Ki`, the bytes, or a decimal unit that comes to
whole MiB). Both values are JSON integers: `2000.0` is refused, in a create
(`REQUEST_INVALID`) and in a grant (`CONSTRAINTS_INVALID`), never read through
a float.

That record is what the desk backend was asked to apply, not a reading of the
kernel. The adapter has no access to the machine's control groups. The Enclave,
which runs on the same machine, reads the desk's own `memory.max` and
`cpu.max` and starts no work on a desk whose values differ from it. The limit
leaves out swap: the desk backend sets none, so on a machine with swap Docker
lets a desk use as much swap as its memory limit.

## What each operation does on the desk backend

Every change follows the same order:

1. Sign in with the call's credential.
2. Claim the desk at the Enclave.
3. Make the desk backend call, with the operation's request id as NVIDIA OpenShell's `request_id`.
4. Read the desk back until the change shows: a create when the desk exists AND its policy is loaded, a delete when the desk is gone, the others as the table says. Reads go on for `deadline_seconds` less 10 s (at most half of it) from when the call was admitted, and for at least 5 s after the send. A read that answers an error is read again: NVIDIA OpenShell answers one right after a create and while a desk is removed. A refused token ends the reads at once. When the reads end before the change shows, it answers `running` and the desk stays held. A change recovered inside another call is read back for 5 s.
5. Write the answer to the operation's record.
6. Only then, release the claim with the outcome and the read-back.

If the record cannot be written (tried twice), the claim is NOT released. The desk stays held, the change answers `running` as its record says, and recovery settles it later. A read takes no claim.

The release is OWED from the moment the answer is written: the record names it in the same write. A release that fails, or a crash before it, is retried before every call and at startup, and the change is never sent again. A release the Enclave already took answers that the change no longer holds the desk (`DESK_NOT_HELD`, or `DESK_HELD_BY_ANOTHER` once a job took it), which counts as released. A refusal a retry would only repeat (`READ_BACK_MISMATCH`, `READ_BACK_REQUIRED`) is released `unknown` instead: the desk stays held for a person, who releases it with `ekka desk release --operation` after reading the desk.

| Operation | NVIDIA OpenShell calls | Answer |
|---|---|---|
| `create` | CreateSandbox, then GetSandbox, GetSandboxPolicyStatus and each provider again | `backend_id`, `resource_version`, `policy_digest`, `providers`, `resources`; `ready` only when the LOADED policy is the approved one, each provider's configuration is still the one the grant pins, and the desk holds exactly the CPU and memory limit asked, else `unknown` |
| `delete` | GetSandbox, DeleteSandbox, then GetSandbox until NOT_FOUND | released with `{deleted: true, sandbox_id}` |
| `stop`, `start` | StopSandbox or StartSandbox, then reads until the phase shows | the desk's facts |
| `policy_set` | GetSandbox (the creation policy), UpdateConfig at `expected_resource_version`, then reads until the new revision is loaded | the new `policy_digest` and `resource_version` |
| `provider_info` | GetProvider and profile reads | provider type, workspace, version, credential names and descriptors, enforcement and configuration digest; no config or credential values |
| `provider_connect` | CreateProvider or UpdateProvider, then GetProvider | `ready` requires an acknowledged write and matching read-back; a lost acknowledgement is `unknown` |
| `provider_detach` | DetachSandboxProvider at `expected_resource_version`, then reads | the remaining `providers`; released with the new `providers_digest` |
| `status` | GetSandbox, GetSandboxPolicyStatus, and each provider's record and profile | the desk's facts and `providers_digest` |
| `policy_get` | GetSandbox, GetSandboxPolicyStatus | `policy_digest`, `resource_version`, and the loaded `policy` itself in the canonical form its digest is computed from (left out when its JSON is over 64 KiB; contracts 0.75.0) |
| `approval_mode` `auto` | GetSandbox (the discovery checks, under the claim), UpdateConfig with only `proposal_approval_mode=auto`, GetSandboxConfig (the read-back), GetSandbox and GetSandboxPolicyStatus; then the permit is written | the desk's facts, `approval_mode: auto` and `permit_expires_at` (contracts 0.76.0) |
| `approval_mode` `manual` | the permit is removed first; then GetSandbox, UpdateConfig with only `proposal_approval_mode=manual`, GetSandboxConfig | the desk's facts and `approval_mode: manual` |
| `discovery_evidence` | GetSandbox; then GetDraftPolicy and GetSandboxPolicyStatus every 2 s until settled; then GetDraftPolicy, GetDraftHistory, GetSandboxLogs | `evidence`, at most 256 KiB (contracts 0.76.0) |

- **A create** carries the label `ekka.ai/desk=true`, the label `ekka.ai/operation=<request id>`, and the annotation `ekka.ai/desk-providers` naming the providers it is made with. The Enclave's auto-registration reads that annotation as the desk's required providers. A person cannot rewrite it later, because people's own desk sign-ins only read. A create sends no command (the image's own) and no `repo`: a create that carries one is refused `FIELD_NOT_ALLOWED`, since nothing on a desk reads it (contracts 0.65.0).
- **A detach** of a provider the desk's agent requires is refused `DESK_PROVIDER_REQUIRED` before the desk backend is called. The list comes from the Enclave's claim answer, never from a label or the request. An Enclave that names no list refuses every detach.
- **Discovery.** `approval_mode` `auto` is allowed only inside the signed grant's `discovery` window (contracts 0.76.0), checked against the grant alone and the desk as the desk backend holds it: the window is named (else `DESK_NOT_DISCOVERY`) and has not ended (else `DISCOVERY_WINDOW_CLOSED`); the desk's name starts with `discover-`; it is an EKKA desk made from one of the window's images; every provider attached to it is one the window lists (else `DESK_NOT_DISCOVERY`). The permit is written only after GetSandboxConfig reads `auto` back, named by the desk's immutable backend id, and ends at the window's end or 60 minutes after it is written, whichever comes first. A read-back that is not `auto`, or a permit that cannot be written, sends `manual` back and is refused (`APPROVAL_MODE_NOT_APPLIED`). `manual` removes every permit for the desk before it asks the desk backend anything, and a delete removes it before the delete is sent. A change still `running` is recovered toward `manual` only, and recovery never writes a permit. Neither mode re-pins the desk: its claim is released `refused` with no read-back, because a `ready` release on a pinned desk must carry the live read-back and the Enclave re-pins to it. The Enclave frees the desk and keeps its pins from before `auto`, so a desk whose policy automatic approvals widened is refused for work until it is deleted (`discovery.rs`).
- **Discovery evidence** is read only for a desk with a permit (else `DESK_NOT_DISCOVERY`). It waits until the pending proposals and the loaded policy version have not changed for 20 s, reading every 2 s, and gives up with `settled: false` at 300 s or at the end of the call's own reads (`deadline_seconds` less its margin), whichever comes first. The network log is the last 2000 lines carrying `OCSF NET:` or `OCSF HTTP:`, each redacted (`redact.rs`: secret `key=value` values, a URL's user, password and query, the word after `Bearer`, and well-known token shapes) and cut to 400 characters; the oldest lines are left out first when the document would pass 256 KiB.
- **A refusal** before the desk backend call releases the claim `refused`: nothing changed.
- **A change whose reply is lost, or that the desk backend holds as `REQUEST_OUTCOME_UNCERTAIN`,** may still finish. It answers `running` (202, with its request id), and its claim is not released, so the desk stays held and no person can release it by hand.
- **A change that completed but whose desk does not match** the request answers `unknown`.

### Recovery

Provider connections have separate recovery rules: a settled request replays its
record, a live request remains `running`, and an unfinished request found after
restart becomes `unknown`. Credentials are never persisted, so recovery never
reissues a provider write. Stage a fresh credential for a new request.

A provider write is judged against the provider's profile as read just before
it, and read back with its profile right after: if the profile changed in
between, the answer is `unknown`, never `ready`. NVIDIA OpenShell's provider
write takes no precondition on the profile's version, so the credential has by
then been written under the changed profile. Only the desk backend's
administrators can change a profile; a connect answered `unknown` should be
checked before the credential is relied on.

A change still `running` is never finished by the adapter on its own. The next call for its desk, `status` or a change, takes each one first, oldest first (`recover.rs`). A change whose first attempt is still running in the adapter is never taken.

**The host settle procedure** settles one change by hand, on the machine. It is part of the installer, not of this adapter: in the desks server setup it is `up.sh desks settle <desk> --operation <request id>`. Any installer can provide it, because all it does is write two files into the adapter's state directory, and both have a contract schema:

- the settle hold, `settle/<request id>.hold` ([`settle-hold.v1`](vendor/contracts/backend/settle-hold.v1.schema.json)), written BEFORE the procedure restarts the desk backend;
- the settle marker, `settle/<request id>.json` ([`settle-marker.v1`](vendor/contracts/backend/settle-marker.v1.schema.json)), written once the desk's containers have stopped changing.

The adapter takes each running change through these rules, in order:

1. **A change never sent.** Its record names no send: the adapter stopped before the change passed its claim and every check, or the change was refused before sending. It is never re-issued. Nothing reached the desk, so it settles `refused` `NOT_APPLIED`, and its claim, if it holds one, is released. The driver notes each change's first send in its record, durably, after its claim and every check and right before the desk backend call. Not noted means not sent.

2. **A settle marker for it** means the change has stopped. Nothing is sent: the read-back alone decides, `ready` or `unknown`, and the claim is released. A create's read-back checks the desk against what its grant approved: the policy digest and each provider's configuration digest, written to the operation's record at admission while its token was verified. Nothing re-verifies the token, so a Govern key rotated since never strands the desk. The adapter refuses a marker when:
   - it names another operation, desk, backend id or desk backend (`<url>#<workspace>` from the adapter's config, byte for byte);
   - its desk backend restart is not after the change's last send ENDED. The record notes each send's start right before it goes and its end right after it returns, with the adapter process that sent it. A send with no end is still in flight: no marker counts for it while that process runs, and after the adapter restarts, only a desk backend restart after the new adapter started counts. So no send can still be inside the desk backend when a marker releases the desk;
   - its quiet window has not ended, or does not end after the restart;
   - it names a container still `created` (never started), `restarting` or `removing`. A container that stays `created` keeps its change running and its desk held until the container starts or is removed; then the desk is settled again;
   - the file is not the adapter's user's, is not mode 0600, or is a link.

   A marker sends nothing, so it needs no stored token: a Govern key rotated since never holds a settled desk.

3. **A create that never reached the desk.** Its marker names no backend id and no container. It is accepted only for a create, and only if the desk backend, asked after its restart, answers that it has no such desk (`NOT_FOUND`; an OK answer with nothing in it is never taken for absent). Then the answer is `refused` `NOT_APPLIED` and the claim is released. The desk backend would find a create it had kept, and nothing is sent after a marker, so that create cannot land later.

4. **Otherwise, unless a settle hold stands, within 20 hours of admission,** the change is re-issued. It is the same request, under its own request id and the claim it already holds. Its stored token is re-checked at its admission time, and a token that no longer verifies is never sent. NVIDIA OpenShell's gateway replays a recorded success, or answers UNCERTAIN, and never applies it twice. It keeps a success for 24 hours; after that the same id would run again, so the adapter stops at 20. A request id the desk backend holds with another payload stays `running`, never `refused`, because something ran under it.

5. **Otherwise it stays `running`.** Only the host settle procedure settles it.

**The settle hold.** While a hold stands, the adapter never re-issues that change, whatever asks. A `status` during the quiet window then sends nothing, so the marker's restart stays after the last send and the marker counts. A hold that is not a regular 0600 file of the adapter's user, or is not exactly `{operation_id, held_at}` for this change, counts as no hold (logged): a hold can only stop sends. If the procedure stops without a marker, the hold stays and the change stays held. Check the desk, then remove the hold with the installer's unhold step (in the desks server setup: `up.sh desks unhold <desk> --operation <request id>`).

A refusal or an answer whose record cannot be written is tried twice; still unwritten, the call answers `running` (the record still says so), and recovery settles it later.

While one stays unresolved, the desk is held. A `status` answers `running` with that change's request id, and a change for that desk is recorded and refused `DESK_BUSY` before anything is sent, even to the Enclave.

## Build

```bash
cargo test --workspace
docker build -t ekka-backend .
docker run --rm ekka-backend --version
```

The image is a static musl build on `gcr.io/distroless/static-debian12:nonroot`,
both bases pinned by digest in the `Dockerfile`. It has no shell. It builds for
`linux/amd64` and `linux/arm64`, each on a machine of that processor type; the
`Dockerfile` refuses any other.

Every release archive is packed and checked by one script, for the machine it
runs on. On Linux (`x86_64` or `aarch64`) it packs the static `ekka-backend`
from an image built on that machine, so the archive holds the program the image
runs:

```bash
docker build -t ekka-backend .
bash ci/release-archive.sh dist ekka-backend
```

On an Apple silicon Mac (`aarch64-apple-darwin`) the adapter builds and runs
natively, and the same tests pass. The script builds the program there itself:

```bash
cargo test --workspace
bash ci/release-archive.sh dist
```

The script refuses any other machine.

One conformance test runs a client as another user (`nobody`) through
`sudo -n`, to show that the adapter closes that user's connection unanswered.
A plain run skips it; CI runs it on macOS, where `sudo` needs no password:

```bash
cargo test -p ekka-backend --test conformance -- --ignored
```

## Release

A version tag `vX.Y.Z` that equals `Cargo.toml`'s version runs
`.github/workflows/release.yml`. It builds the image for `linux/amd64` and
`linux/arm64`, each on a runner of that processor type, and joins them into one
multi-platform index. It signs the index and each platform image keyless with
Sigstore, attaches an SPDX SBOM attestation to each platform image, and
verifies all of them. Only then does it point
`ghcr.io/ekka-labs/ekka-backend:vX.Y.Z` at that index. If the run stops before
that, there is no version tag: the index exists only by its digest (and a
`release-staging-*` tag no consumer uses), and the checks below refuse it if it
is unsigned.

Pin the index digest. Docker pulls the image for the machine's own processor
type from it. To list the platform images in an index:

```bash
docker buildx imagetools inspect ghcr.io/ekka-labs/ekka-backend@sha256:<index digest>
```

For a machine that runs the adapter without Docker, the same run publishes an
archive for each target:

| Archive | Runs on |
| --- | --- |
| `ekka-backend-x86_64-unknown-linux-musl.tar.gz` | Linux on x86_64 |
| `ekka-backend-aarch64-unknown-linux-musl.tar.gz` | Linux on aarch64 (arm64) |
| `ekka-backend-aarch64-apple-darwin.tar.gz` | Apple silicon Macs |

Each holds the `ekka-backend` binary (mode 0755) with `LICENSE`, `NOTICE` and
`THIRD-PARTY-NOTICES.md`, at the top, and is packed by `ci/release-archive.sh`,
the script CI runs on every pull request. A Linux `ekka-backend` is a static
musl program that needs no library on the server: the run takes it from the
platform image it has just built and checked, so it is byte for byte the
program that image runs. The Mac archive is built natively on an Apple silicon
runner. Once the images are published, the run signs each archive keyless with
the same identity and verifies it. Only then does it attach the archives, their
cosign bundles (`<archive>.cosign.bundle`) and
`ekka-backend-checksums-sha256.txt`, which lists the SHA-256 of every archive,
to the GitHub release for the tag. A version with no GitHub release has no
archive.

The Mac binary carries the linker's ad-hoc code signature only. It is not
signed with an Apple Developer ID and not notarized, so macOS refuses a copy
that a browser downloaded and quarantined. `gh release download` and `curl`
add no quarantine.

## How to verify a release

Use the image by its digest (`@sha256:...`), never by its tag: a tag can be
moved, a digest cannot. Before you run an image, check all three:

1. **It was signed by this repository's release workflow, for a version tag.**

   ```bash
   cosign verify \
     --certificate-identity-regexp '^https://github\.com/ekka-labs/ekka-backend/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$' \
     --certificate-oidc-issuer https://token.actions.githubusercontent.com \
     ghcr.io/ekka-labs/ekka-backend@sha256:<digest>
   ```

   A signature from any other workflow, branch or repository fails this check.

2. **Its SBOM is attested by the same workflow.** The SBOM is attested on each
   platform image, so use a platform image's digest from the index here.

   ```bash
   cosign verify-attestation --type spdxjson \
     --certificate-identity-regexp '^https://github\.com/ekka-labs/ekka-backend/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$' \
     --certificate-oidc-issuer https://token.actions.githubusercontent.com \
     ghcr.io/ekka-labs/ekka-backend@sha256:<digest>
   ```

3. **It is the version you expect.**

   ```bash
   docker run --rm ghcr.io/ekka-labs/ekka-backend@sha256:<digest> --version
   # ekka-backend X.Y.Z (contract ekka.backend.v1)
   ```

These are the same checks the release workflow runs on the image it has just
pushed.

For an archive, check all three before you run it. `<archive>` is the one for
your machine, such as `ekka-backend-x86_64-unknown-linux-musl.tar.gz` on an
x86_64 Linux server:

1. **It is the archive you pinned.** Its SHA-256 equals the one you pinned,
   which the release's `ekka-backend-checksums-sha256.txt` names:

   ```bash
   sha256sum <archive>            # Linux
   shasum -a 256 <archive>        # macOS
   ```

2. **It was signed by this repository's release workflow, for a version tag.**

   ```bash
   cosign verify-blob \
     --bundle <archive>.cosign.bundle \
     --certificate-identity-regexp '^https://github\.com/ekka-labs/ekka-backend/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$' \
     --certificate-oidc-issuer https://token.actions.githubusercontent.com \
     <archive>
   ```

3. **It is the version you expect.**

   ```bash
   tar -xzf <archive> ekka-backend
   ./ekka-backend --version
   # ekka-backend X.Y.Z (contract ekka.backend.v1)
   ```

The release workflow runs the second check on each archive it has just signed.

## License

Apache License 2.0. See [LICENSE](LICENSE), [NOTICE](NOTICE) and
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
