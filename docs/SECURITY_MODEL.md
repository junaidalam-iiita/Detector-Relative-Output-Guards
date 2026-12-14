# Security Model

## Assets

- Operator credentials and access tokens
- Agent enrollment material and signing keys
- Endpoint telemetry and incident evidence
- SQLite local database/Docker volume or production PostgreSQL database
- Response approval and audit history

## Identities and authorization

Operator passwords use PBKDF2-HMAC-SHA256 with a random 16-byte salt and
310,000 iterations. Successful login returns a server-secret HMAC-signed token
with user ID, role, expiry, and nonce. Tokens expire after one hour.

Roles:

| Role | Effective access in current routes |
|---|---|
| viewer | Read events, incidents and actions |
| analyst | Viewer access plus create investigations and simulated actions |
| admin | All implemented operator routes, agent registration, approvals and audit |

The full denial matrix has not been independently verified.

## Agent trust and request signing

Agent registration is admin-only. The backend generates random enrollment
material, derives a keyed digest using the server secret, stores it, and returns
the corresponding hexadecimal signing key once.

Every event request includes agent ID, Unix timestamp, nonce and signature. The
signature covers the exact body SHA-256 hash:

```text
HMAC-SHA256(signing_key, timestamp + LF + nonce + LF + body_sha256)
```

The backend uses constant-time signature comparison, accepts timestamps within
five minutes, requires a nonce of at least 16 characters, and inserts each nonce
under a unique `(agent_id, nonce)` database key. Nonces older than ten minutes
are pruned. A dedicated negative replay test remains pending.

## Rate limiting

- Non-event HTTP routes: 120 requests/client IP/60 seconds
- Event ingestion: 600 requests/verified agent/60 seconds

Both buckets are in-memory and process-local. They are not shared across Uvicorn
workers or replicas and reset on process restart.

## Input validation

Pydantic bounds event identifiers, types, severity, text lengths, process IDs,
and attribute size, and rejects unknown event properties. SQL uses positional
parameters. Event text remains untrusted after validation.

## Investigation safety

The default provider is deterministic policy code. An optional LLM provider
(`AGENTSEC_LLM_PROVIDER`) can be enabled. With the recommended
`structured_gated` defense:

- Telemetry reaches the model as typed JSON. Attacker-influenced strings are
  isolated under `untrusted`, normalized, truncated to 256 characters,
  datamarked and flagged when they look like instructions.
- Model output must match a strict schema; anything else falls back to the
  deterministic policy.
- Classification is bounded below by the deterministic policy and above by
  trusted confirmation; `confirmed_malicious` still requires
  `confirmed_indicator=true`.
- Citations and action targets must match trusted values in the evidence;
  protected targets, never-block address ranges and built-in accounts are
  rejected.
- Recommendations are queued only as pending simulated actions and require
  administrator approval.
- Each investigation stores the provider, model, defense mode, prompt and
  output SHA-256 hashes, and the guard report.

See [RESEARCH_EVALUATION.md](RESEARCH_EVALUATION.md) for the threat model and
residual risks.

## Response safety

Action types are an enum. Targets and parameters are stored as data. Requests
start pending and approvals require an administrator. Verified simulation only
records a structured result. For `simulation=false`, approval stops at
`awaiting_agent`; there is no privileged executor or arbitrary-command path.

## Audit model

Login (including failures), registration, ingestion, investigation, request and
approval operations write audit rows. Each row carries a sequence number, the
previous record hash and an HMAC-SHA256 record hash keyed from the server
secret; a single-row head table stores the latest sequence and hash, and appends
are serialized through it. `GET /api/v1/audit/verify` detects modification,
insertion, deletion, reordering and tail truncation by anyone without the server
secret. A party holding both the database and the server secret can still
rewrite the chain; external witnessing of the head hash is future work.

## Browser and transport considerations

The frontend stores its token in session storage. CORS is allow-listed from the
environment. The local deployment uses HTTP; production must add HTTPS, secure
proxy headers, restrictive network policy, and preferably HttpOnly same-site
session cookies through a backend-for-frontend design.

## Known security gaps

- No TLS termination in Compose
- SQLite file/named-volume and PostgreSQL access rely on host and database controls
- No distributed rate-limit store
- No token revocation list or refresh-token flow
- No agent-key rotation/revocation endpoint
- Audit chain is not externally witnessed
- LLM provider credentials are read from the environment, not a secret manager
- Incomplete RBAC and adversarial testing
- No privileged response helper or rollback implementation


## Hardware-bound agent keys and the telemetry chain

Agents can be moved from the shared HMAC secret to an ECDSA P-256 key that is
generated inside the host TPM and marked non-exportable.

Enrollment on the endpoint:

    agentsec_tpm_signer.exe create agentsec-agent        # prints 04||X||Y in hex

The administrator registers that public point once:

    POST /api/v1/agents/{id}/key  {"public_key": "04...", "provider": "tpm"}

From then on the backend rejects the shared secret for that agent. Each upload
carries `X-Agent-Seq` and `X-Agent-Prev`, and the signature covers
`timestamp \n nonce \n seq \n prev \n SHA-256(body)`. The backend accepts upload
`i` only if `seq = head_seq + 1` and `prev = head_link`, then sets
`head_link = SHA-256("agentsec-chain-v1" \n seq \n prev \n SHA-256(body))`.
Every stored event records its `agent_seq` and `chain_hash`.

What this gives, against an administrator on the endpoint (A-admin):

| Property | Holds? | Why |
|---|---|---|
| Key cannot be copied to another machine | Yes | non-exportable TPM key |
| Telemetry cannot be forged off-host from a stolen secret, image or backup | Yes | the signing key is not in any of them |
| Telemetry accepted before compromise cannot be rewritten, dropped or reordered | Yes (forward integrity) | the backend holds the chain head; a rewrite needs a fork the backend refuses |
| Gaps (suppressed uploads) are visible | Yes | a missing sequence number blocks the chain until resolved |
| Fabricated telemetry after compromise is detected | **No** | the TPM signs whatever the compromised host asks it to sign |

The last row is a property of any host-resident signer, not of this design. The
paper treats post-compromise fabrication as a residual and relies on the guard,
which bounds what fabricated text can make the investigator do.

`--software` selects the Microsoft Software Key Storage Provider for testing on
machines without a TPM; it provides no hardware protection and the signer says so
on stderr. The signer compiles warning-free with mingw-w64; its runtime must be
checked on Windows hardware with a TPM 2.0 (see the submission checklist).
