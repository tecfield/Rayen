# Rayen: A Per-Connection-Leaf Post-Quantum Handshake

> **Status: experimental design draft (v0).** Not audited, not formally verified, not for production use.
> Do not deploy. Feedback and attacks are welcome.

A proposal for a **prime-free, quantum-resistant handshake** that establishes a trusted channel and then
hands off to symmetric encryption, where **every connection authenticates with its own one-time leaf key**
instead of a single long-lived server certificate key.

---

## Table of contents

1. [Motivation](#1-motivation)
2. [Goals and non-goals](#2-goals-and-non-goals)
3. [Threat model and security definitions](#3-threat-model-and-security-definitions)
4. [Design overview](#4-design-overview)
5. [Cryptographic building blocks](#5-cryptographic-building-blocks)
6. [Provisioning (offline)](#6-provisioning-offline)
7. [Handshake protocol](#7-handshake-protocol)
8. [Message formats](#8-message-formats)
9. [Key schedule](#9-key-schedule)
10. [Server leaf management](#10-server-leaf-management)
11. [Record layer and rekeying](#11-record-layer-and-rekeying)
12. [Security properties](#12-security-properties)
13. [Leaf compromise analysis](#13-leaf-compromise-analysis)
14. [Size and cost estimates](#14-size-and-cost-estimates)
15. [Comparison with TLS 1.3](#15-comparison-with-tls-13)
16. [Drawbacks and limitations](#16-drawbacks-and-limitations)
17. [Open questions](#17-open-questions)
18. [Roadmap](#18-roadmap)
19. [References](#19-references)
20. [License and contributing](#20-license-and-contributing)

---

## 1. Motivation

Today's internet trust relies on public-key cryptography whose security rests on **integer factoring** (RSA)
and **discrete logarithms** (DH, ECDH, ECDSA). A sufficiently large quantum computer running Shor's
algorithm breaks all of them. Traffic recorded today can be decrypted later ("harvest now, decrypt later").

A second, structural problem exists independently of quantum computers:

- A server typically has **one or a few long-lived certificate keys** used for all callers.
- If that key is stolen, an attacker can **impersonate the server to everyone** until the certificate is
  revoked, and revocation is slow and unreliable in practice.

Rayen addresses both:

| Problem | Rayen approach |
|---|---|
| Quantum-vulnerable key exchange | Hybrid of two unrelated post-quantum KEM families (lattice + code-based) |
| Quantum-vulnerable signatures | Hash-based signatures only (SLH-DSA root, WOTS+ leaves in a Merkle tree) |
| Single long-lived authentication key | Each connection uses its own one-time leaf key, from short-lived epochs |
| Slow revocation | Short epochs and batch-limited leaf exposure instead of CRLs |

After the handshake, all traffic uses ordinary symmetric AEAD.

## 2. Goals and non-goals

### Goals

- **No factoring, discrete-log, or elliptic-curve assumptions anywhere** (prime-free in the sense of
  relying on neither factoring nor discrete log).
- **Per-connection authentication credential** with a small blast radius.
- **Forward secrecy** for every session.
- **Defense in depth:** the session key stays secret unless *both* KEM families are broken.
- **Offline root:** the root signing key never sits on an online server.
- **Cheap online server cost:** hashing and KEM encapsulation only; no big-number arithmetic.
- **Symmetric after handshake:** AES-256-GCM or ChaCha20-Poly1305 with ratcheted keys.

### Non-goals (v0)

- Replacing the entire PKI ecosystem or browser trust stores.
- Hiding IP-level metadata (use a mixnet or Tor-like layer for that).
- Defending against a fully compromised, running endpoint.
- Client authentication (a mutual-auth variant is sketched in the roadmap).
- Minimizing handshake size at all costs. A compact profile is described, but size is a known trade-off.

## 3. Threat model and security definitions

This section is the normative statement of what Rayen is meant to achieve. Section 12 summarizes the
mechanisms, section 13 the leaf-compromise analysis, and section 12.1 how far each definition has been
checked so far.

### 3.1 Parties and key material

| Symbol | Meaning |
|---|---|
| `C` | Client. Anonymous in v0. Holds the pinned root public key `pk_root` |
| `S` | Server. Holds a bounded batch of one-time leaf secrets for the current epoch |
| `EB` | Epoch builder. Offline or HSM-backed. Holds `epoch_seed`, produces epoch roots and the leaf batches |
| `R` | Root. Offline. Holds `sk_root`, signs epoch roots |
| `A` | Attacker (below) |

A **session** is one execution of the handshake at `C` and one at `S`. Each server session consumes
exactly one leaf. The **session key** is the application traffic secret derived at the end of the handshake.

### 3.2 Attacker model

`A` is a probabilistic polynomial-time adversary, possibly with a quantum computer, who:

1. **Controls the network** completely: reads, drops, delays, reorders, modifies, replays and injects
   every message between any parties.
2. **Starts and drives sessions** with any number of honest clients and servers (concurrent, adaptive).
3. **Records traffic** indefinitely and attacks it later ("harvest now, decrypt later").
4. **Corrupts** parties through the following oracles, subject to the per-property restrictions in 3.4:

| Oracle | Effect |
|---|---|
| `Reveal(session)` | Returns that session's session key |
| `CorruptServer(t)` | At time `t`, returns everything `S` holds: its unused leaf batch, the leaves' state and its long-term state, but **not** `sk_root` or `epoch_seed` |
| `CorruptEpochBuilder(t)` | Returns `epoch_seed` and all leaves of the epochs the builder holds |
| `CorruptRoot(t)` | Returns `sk_root` |
| `BreakKEM(X)` | Gives `A` the decapsulation capability for KEM family `X` in {lattice, code}. Models a cryptanalytic break |
| `Test(session)` | Challenge: returns either the real session key or an independent random key. Used for indistinguishability |

5. **Quantum capability.** `A` breaks factoring and discrete logarithms in polynomial time (Shor), and
   attacks symmetric primitives and hashes with Grover-style quadratic speedups. Parameters assume 128-bit
   post-quantum security as the floor.

### 3.3 Assumptions

| ID | Assumption |
|---|---|
| **A1** | `pk_root` reaches the client authentically (pinned, bundled with software, or via an established trust store) |
| **A2** | `sk_root` is not corrupted before an epoch certificate is validated (see per-property restrictions) |
| **A3** | **Hybrid KEM.** At least one of ML-KEM-768 and HQC-128 is IND-CCA2 secure |
| **A4** | The hash function (SHA-256 / SHAKE) is collision-, second-preimage- and preimage-resistant at the stated post-quantum level, and the HKDF construction is a secure PRF |
| **A5** | The AEAD is IND-CPA and INT-CTXT secure |
| **A6** | The hash-based signature scheme (WOTS+ inside the Merkle tree, SLH-DSA for the root) is EUF-CMA secure **provided every one-time leaf signs at most once** |
| **A7** | **Leaf discipline.** The server marks a leaf as used durably *before* producing its signature (claim-before-sign), including across replicas and crashes |
| **A8** | Clients and servers have a good random number generator |
| **A9** | The provisioning channel between the epoch builder and servers is confidential and authentic (except when `CorruptServer` is invoked) |

### 3.4 Security definitions

Let `Π` denote Rayen v0, `λ` the security parameter, and `Adv` the attacker's advantage.

**D1. Server authentication (injective agreement).**
If an honest client completes a session and accepts a server identity under `pk_root`, then there is a
server session that produced the leaf signature over the *same* transcript (suite, both nonces, both
ephemeral KEM keys, both ciphertexts and the leaf public key), and that server session is matched to at
most one client session.
- *Restriction:* `A` must not have invoked `CorruptServer`, `CorruptEpochBuilder` or `CorruptRoot` in a
  way that yields an unused leaf secret of a currently valid epoch before the session. (This is the
  residual risk of section 13, not a defect in D1.)
- *Bound:* `Adv_auth <= Adv_EUF-CMA(sig) + Adv_CR(H) + (q_sessions)^2 / 2^|nonce|`.

**D2. Session-key indistinguishability (confidentiality).**
For a session that is fresh (not revealed, no revealed partner, D1 holds for it), `A` wins the `Test`
game with advantage `Adv_ind = |Pr[b' = b] - 1/2|`, which must be negligible.
- *Hybrid robustness:* D2 must hold when `BreakKEM(lattice)` **or** `BreakKEM(code)` has been invoked, but
  not both (A3).
- *Bound:* `Adv_ind <= min(Adv_IND-CCA(ML-KEM), Adv_IND-CCA(HQC)) + Adv_PRF(HKDF) + Adv_auth + ...`.

**D3. Forward secrecy.**
D2 holds for a session even if, **after** the session's completion, `A` invokes `CorruptServer`,
`CorruptEpochBuilder` and `CorruptRoot`, and obtains every leaf (used or unused) and the ephemeral state
that survived. This requires erasure of the ephemeral KEM secret keys at the end of the handshake.

**D4. Post-compromise key-schedule independence (rekeying).**
After a successful key update, the new traffic secret is indistinguishable from random to an attacker who
learned the *previous* traffic secret but did not see the fresh handshake material. The update is a hash
ratchet, so it provides forward secrecy only (no healing) in v0.

**D5. Downgrade resistance.**
If client and server both support suite `s` and no attacker has broken both KEM families, then `A` cannot
make them complete a session under a weaker suite `s' != s` without D1 failing. Formally, suite and the
full negotiation are part of the signed transcript and of both `Finished` MACs, so any modification makes
D1's matching condition false.

**D6. Leaf-compromise containment (blast radius).**
Compromise of the server yields at most `B` leaves (the batch size) valid for at most one epoch
`T_epoch`. For every session that did not use one of those `B` leaves, D1 and D2 are unaffected.
`CorruptRoot` and `CorruptEpochBuilder` are not reachable from the server host.
- *Explicit non-goal:* D6 does **not** claim that stolen unused leaves cannot be used to impersonate the
  server. They can, within the batch and epoch window. D6 claims scale and time limitation, and detection
  through equivocation proofs (section 13).

**D7. Identity hiding (passive).**
A passive attacker who records the handshake cannot determine which leaf (or epoch certificate) the
server used, beyond what the ServerHello and the traffic pattern reveal. Encrypted under `K_hs_s`.
- *Limitation:* the active attacker who can run a client session learns the leaf by completing the
  handshake. D7 is passive only.

**D8. Key confirmation.**
If `C` accepts, `S` has computed the same session key; if `S` accepts, `C` has. (`Finished` MACs over the
transcript hash under distinct keys for each direction.)

### 3.5 Explicitly out of scope

- Implementation side channels (timing, cache, fault attacks) and decapsulation-failure oracles.
- Endpoint malware and physical compromise of the client.
- Traffic analysis: IP addresses, packet sizes, timing and volume are visible.
- Denial of service beyond the stateless-cookie mitigation.
- Compromise of `sk_root` *before* an epoch certificate is validated (an attacker with `sk_root` can mint
  epochs, so root compromise requires revocation or re-pinning).
- Client authentication (v0 is server-only).
- Random number generator failure.
- Violation of A7 (leaf reuse breaks WOTS+ and therefore D1).

## 4. Design overview

Rayen has three trust tiers:

```
Tier 0  Root key (offline, HSM, SLH-DSA)           pinned by clients, signs rarely
   |
Tier 1  Epoch commitment (Merkle root)             signed by Tier 0, valid hours to days, logged
   |
Tier 2  Leaf key (one-time WOTS+)                  one per connection, proven via Merkle path to Tier 1
```

A connection proceeds as:

1. The client sends ephemeral KEM public keys (one per KEM family).
2. The server encapsulates to both and derives handshake keys; the rest of the handshake is encrypted.
3. The server proves its identity by signing the transcript with a **fresh one-time leaf key** and
   presenting that leaf's Merkle path to the epoch root, plus the Tier 0-signed epoch certificate.
4. The client verifies the chain: root signature, then epoch root, then leaf signature.
5. Both sides exchange `Finished` MACs, derive application keys, erase handshake and ephemeral secrets, and
   switch to the symmetric record layer.

## 5. Cryptographic building blocks

| Role | Primitive | Family / assumption | Parameters (default profile) |
|---|---|---|---|
| KEM 1 | ML-KEM-768 (FIPS 203) | Module-LWE (lattice) | ek 1184 B, ct 1088 B, ss 32 B |
| KEM 2 | HQC-128 (NIST-selected for standardization) | Code-based | ek 2249 B, ct 4497 B, ss 64 B |
| Root signature | SLH-DSA-SHA2-128s (FIPS 205) | Hash-based | pk 32 B, sig 7856 B |
| Leaf signature | WOTS+ (RFC 8391), n=32, w=16 | Hash-based | 67 chains, sig 2144 B |
| Tree | Merkle tree, SHA-256 | Hash-based | depth 16 / 20 / 24 |
| KDF | HKDF-SHA-256 (RFC 5869) | Hash / PRF | - |
| MAC | HMAC-SHA-256 | Hash / PRF | 32 B tag |
| AEAD | ChaCha20-Poly1305 or AES-256-GCM | Symmetric | 256-bit keys, 16 B tag |

**Alternative profiles**

| Profile | Change | Effect |
|---|---|---|
| Conservative | Replace HQC-128 with FrodoKEM-640 (unstructured LWE, power-of-two modulus) | About +7 KB each direction, most conservative lattice option |
| Compact | WOTS+ with n=16 (about 560 B signatures) | Smaller, but category-1 security only |
| Stateless | Replace WOTS+ leaves with SLH-DSA per connection | No leaf-state management, but about 8 KB signatures |

> Note: ML-KEM uses a modulus (3329) that happens to be prime. This is a field-size choice, not a security
> basis; its security does not rest on factoring or discrete logs. FrodoKEM uses a power-of-two modulus.

## 6. Provisioning (offline)

```mermaid
sequenceDiagram
    autonumber
    participant ROOT as Root HSM (offline, SLH-DSA)
    participant GEN as Epoch Builder
    participant SRV as Server (online)
    participant LOG as Transparency Log

    Note over ROOT: Tier 0 public key is pinned by clients
    GEN->>GEN: Derive 2^D WOTS+ leaves from epoch_seed via PRF(epoch_seed, index)
    GEN->>GEN: Build Merkle tree, compute epoch_root (32 B)
    GEN->>ROOT: Request signature over (epoch_id, epoch_root, not_before, not_after, server_name, depth)
    ROOT-->>GEN: EpochCert (SLH-DSA signature)
    GEN->>LOG: Publish (epoch_id, epoch_root, EpochCert)
    GEN->>SRV: Push EpochCert and a leaf BATCH (leaf secrets with auth paths)
    Note over SRV: Server never holds the root key or the full epoch seed
```

Key points:

- `epoch_seed` and the root key stay in the offline/HSM environment.
- The server receives **only a bounded batch** of leaf secrets (for example 4096) and refreshes it
  periodically, so a server compromise exposes at most that batch.
- Epochs are short (hours to days). Expiry replaces revocation.
- Only `(epoch_id, epoch_root, EpochCert)` is logged, not millions of leaf certificates.

## 7. Handshake protocol

```mermaid
sequenceDiagram
    autonumber
    participant C as Client (pinned Tier-0 pk, optional cached EpochCert)
    participant S as Server (EpochCert + leaf batch)

    Note over C: Generate ephemeral ML-KEM-768 and HQC-128 keypairs
    C->>S: ClientHello: nonce_c, suite_id, epoch_hint, ek_mlkem, ek_hqc

    opt Over UDP or under load
        S-->>C: Retry: stateless cookie = HMAC(k_srv, client_addr + nonce_c)
        C->>S: ClientHello again, plus cookie
    end

    Note over S: (ct1, ss1) = ML-KEM.Encaps(ek_mlkem)<br/>(ct2, ss2) = HQC.Encaps(ek_hqc)
    S->>S: Atomically CLAIM next unused leaf i (durable write BEFORE signing)
    S->>S: Derive hs_secret and K_hs_c, K_hs_s
    S->>C: ServerHello (plaintext): nonce_s, ct1, ct2

    Note over C: Decapsulate, derive the same hs_secret, K_hs_c, K_hs_s

    S->>C: EncryptedAuth under K_hs_s: [EpochCert], leaf_index, leaf_sig, auth_path, Finished_s

    C->>C: 1. Verify EpochCert against pinned Tier-0 pk, check validity window and server_name
    C->>C: 2. Recompute leaf public key from leaf_sig over the transcript hash
    C->>C: 3. Hash leaf up auth_path, must equal epoch_root
    C->>C: 4. Verify Finished_s

    alt Any check fails
        C-->>S: Alert, abort, wipe ephemeral secrets
    else All checks pass
        C->>S: EncryptedFinished under K_hs_c: Finished_c
    end

    S->>S: Verify Finished_c, mark leaf i USED
    Note over C,S: Derive K_app_c, K_app_s and ratchet chains, erase handshake keys and ephemeral secrets
    C->>S: Application data (AEAD)
    S->>C: Application data (AEAD)
```

### Step summary

| # | Step | Purpose |
|---|---|---|
| 1 | ClientHello | Offer ephemeral KEM keys for both families, nonce, suite, cached-epoch hint |
| 2 | Retry (optional) | Stateless cookie to prove the client's address before expensive work |
| 3 | Server encapsulates | Produces two independent shared secrets |
| 4 | Server claims leaf | Reserves a one-time key durably before using it |
| 5 | ServerHello | Sends ciphertexts, so both sides can derive handshake keys |
| 6 | EncryptedAuth | Proves identity under the handshake keys (identity hiding) |
| 7 | Client verification | Verifies Tier 0 to epoch to leaf chain |
| 8 | Finished exchange | Key confirmation and transcript binding |
| 9 | Key switch | Derive application keys and erase everything else |

## 8. Message formats

All integers are big-endian. `||` denotes concatenation. Lengths are in bytes.

### ClientHello

| Field | Size | Description |
|---|---|---|
| `version` | 1 | Protocol version (0x00 for this draft) |
| `suite_id` | 2 | Identifies KEM, signature, KDF, AEAD set |
| `nonce_c` | 32 | Client random |
| `epoch_hint` | 8 | Truncated hash of cached `EpochCert` (zero if none) |
| `cookie_len` / `cookie` | 1 + var | Empty on first flight |
| `ek_mlkem` | 1184 | ML-KEM-768 encapsulation key |
| `ek_hqc` | 2249 | HQC-128 encapsulation key |

### ServerHello (plaintext)

| Field | Size | Description |
|---|---|---|
| `version`, `suite_id` | 1, 2 | Echoed, must match an offered suite |
| `nonce_s` | 32 | Server random |
| `ct_mlkem` | 1088 | ML-KEM ciphertext |
| `ct_hqc` | 4497 | HQC ciphertext |

### EncryptedAuth (AEAD under `K_hs_s`)

| Field | Size | Description |
|---|---|---|
| `epoch_cert_present` | 1 | 0 if the client's `epoch_hint` matched |
| `EpochCert` | var (about 8 KB) | Present only on cache miss |
| `epoch_id` | 8 | Identifies the epoch |
| `leaf_index` | 4 | Index `i` of the leaf used |
| `leaf_sig` | 2144 | WOTS+ signature over the auth message |
| `auth_path` | 32 x depth | Merkle sibling hashes |
| `finished_s` | 32 | HMAC over the transcript |

### EpochCert

| Field | Size | Description |
|---|---|---|
| `epoch_id` | 8 | Unique identifier |
| `epoch_root` | 32 | Merkle root |
| `depth` | 1 | Tree depth |
| `not_before`, `not_after` | 8, 8 | Validity window |
| `server_name` | var | Name(s) the epoch is valid for |
| `root_sig` | 7856 | SLH-DSA signature by Tier 0 |

### EncryptedFinished (AEAD under `K_hs_c`)

| Field | Size | Description |
|---|---|---|
| `finished_c` | 32 | HMAC over the transcript including server auth |

### Authentication message (what the leaf signs)

```
auth_msg = "RAYEN-v0 server auth" || suite_id || epoch_id || leaf_index || H1
H1       = SHA-256(ClientHello || ServerHello)
```

`H1` includes `nonce_c`, `nonce_s`, both ephemeral public keys, both ciphertexts, and the suite, so the
signature is bound to this exact session and negotiation.

## 9. Key schedule

```mermaid
flowchart TD
    A[ss1: ML-KEM secret] --> X[concat ss1 and ss2]
    B[ss2: HQC secret] --> X
    P[optional PSK] -.-> X
    X --> E[HKDF-Extract, salt = suite_id and RAYEN-v0] --> HS[hs_secret]
    HS --> HC[K_hs_c and K_hs_s: handshake encryption, from H1]
    HS --> FC[K_fin_c and K_fin_s: Finished MACs, from H1]
    HS --> AP[app_secret, from H2]
    AP --> KC[K_app_c]
    AP --> KS[K_app_s]
    KC --> R1[ratchet chain]
    KS --> R2[ratchet chain]
```

```
H1 = H(ClientHello || ServerHello)
H2 = H(H1 || EncryptedAuth plaintext || Finished_c)

hs_secret   = HKDF-Extract(salt = suite_id || "RAYEN-v0", ikm = ss1 || ss2 [|| psk])
K_hs_c      = HKDF-Expand(hs_secret, "hs c" || H1, 32)
K_hs_s      = HKDF-Expand(hs_secret, "hs s" || H1, 32)
K_fin_c     = HKDF-Expand(hs_secret, "fin c", 32)
K_fin_s     = HKDF-Expand(hs_secret, "fin s", 32)

finished_s  = HMAC(K_fin_s, H(H1 || EncryptedAuth plaintext without finished_s))
finished_c  = HMAC(K_fin_c, H(H1 || EncryptedAuth plaintext))

app_secret  = HKDF-Expand(hs_secret, "app" || H2, 32)
K_app_c     = HKDF-Expand(app_secret, "key c", 32)    // client to server
K_app_s     = HKDF-Expand(app_secret, "key s", 32)    // server to client
```

- The combiner uses both shared secrets, so an attacker must break **both** KEM families.
- All ciphertexts and public keys are bound through `H1`, defeating KEM re-encapsulation attacks.
- Distinct labels give independent keys for each purpose and direction.
- After deriving `K_app_*`, implementations erase `hs_secret`, handshake keys, and KEM private keys.

## 10. Server leaf management

```mermaid
stateDiagram-v2
    [*] --> UNUSED
    UNUSED --> CLAIMED: durable write before signing
    CLAIMED --> USED: Finished_c verified
    CLAIMED --> BURNED: crash or timeout, never reused
    USED --> [*]
    BURNED --> [*]
    UNUSED --> EXPIRED: epoch ends
    EXPIRED --> [*]
```

Rules:

1. **Claim before sign.** Persist the transition `UNUSED -> CLAIMED` durably before producing a signature.
   A WOTS+ leaf must never sign two different messages.
2. **Crash = burn.** If the server cannot prove a claimed leaf never signed, it is treated as used.
3. **No cloning.** Leaf pools must not be copied between replicas; partition the index space per replica
   (for example by index range) or draw batches from a central allocator.
4. **Batch limits exposure.** Keep the number of unused leaf secrets held online small, and refresh from the
   offline builder.
5. **Expiry.** Unused leaves are discarded at `not_after`.

Using SLH-DSA for leaf authentication (the "Stateless" profile) removes rules 1 to 3 at the cost of larger
signatures.

## 11. Record layer and rekeying

- AEAD: ChaCha20-Poly1305 or AES-256-GCM, 256-bit keys.
- Nonce = 96-bit per-direction counter XOR a static IV derived from the key schedule.
- Associated data includes `suite_id`, direction, and sequence number.
- **Ratchet:** after every N records or T seconds, `K_next = HKDF-Expand(K_cur, "ratchet", 32)`, and the old
  key is erased. This gives forward secrecy within a session.
- Key-update messages are authenticated under the current key.

## 12. Security properties

| Property | How it is achieved |
|---|---|
| **Quantum-resistant confidentiality** | Dual PQ KEM (lattice + code); symmetric 256-bit keys |
| **Quantum-resistant authentication** | Hash-based signatures only |
| **No factoring/DLog dependence** | None used anywhere in the protocol |
| **Forward secrecy** | Ephemeral KEM keys erased after handshake; per-session ratchet |
| **Break-one-family tolerance** | Session key combines both KEM secrets |
| **Identity hiding (passive)** | Leaf, path, and epoch cert are sent encrypted |
| **Downgrade protection** | `suite_id` and the full negotiation are signed (`H1`) and MAC'd |
| **Replay resistance** | Fresh nonces and ephemeral keys in the signed transcript |
| **Server authentication** | Chain: pinned root -> epoch cert -> leaf signature over transcript |
| **Limited blast radius** | Server holds only a leaf batch, not the root or epoch seed |
| **Key confirmation** | Both `Finished` MACs over the transcript |

### 12.1 Formal verification status

A symbolic ProVerif 2.05 model lives in [`formal/`](formal/README.md). It checks the handshake core
against the definitions in section 3.4 (ProVerif 2.05, `formal\run-all.ps1`). Results:

| Scenario | Authentication (D1) | `secC` / `secS` (D2) | Reading |
|---|---|---|---|
| Baseline, all primitives secure | holds | hold | Core handshake sound in the model |
| ML-KEM broken, HQC intact | holds | hold | Hybrid robustness (D2) |
| HQC broken, ML-KEM intact | holds | hold | Hybrid robustness (D2) |
| **Both** KEMs broken (negative control) | holds | **fail** (expected) | Model is sensitive, the dual KEM is what protects secrecy |
| Root and used leaves leaked after the session | holds | hold | Forward secrecy (D3) |
| Unused leaves stolen before the session | **fails** (expected) | client data **fails** | Confirms the residual risk of section 13 |
| Same one-time leaf signs several transcripts | **fails** (expected) | client data **fails** | WOTS+ reuse enables forgery, so A7 is load-bearing |

Leaf-state and identity-hiding checks (scenarios 07-13):

| Check | Result | Reading |
|---|---|---|
| Leaf claim by racy check-then-set | attack found | TOCTOU race lets two replicas sign with one leaf |
| Leaf with no used-flag (rollback, shared leaf) | attack found | Reuse is possible |
| Leaf claim by atomic compare-and-set | **inconclusive** in ProVerif, **verified** in Tamarin | Tamarin's linear facts prove a leaf signs at most once (`formal/tamarin/`) |
| Identity hiding (D7), passive attacker | holds | Epoch cert and leaf are not distinguishable on the wire |
| Identity hiding, passive, ML-KEM broken | holds | HQC alone still hides the identity |
| Identity hiding, passive, **both** KEMs broken | fails (expected) | The epoch id is recovered (confirmed by a reachability check) |
| Identity hiding, active attacker as client | fails (expected) | D7 is passive only, as stated in section 3.4 |

What this does and does not show:

- **It supports** D1, D2, D3 and, through agreement on the suite, D5, *in the symbolic model*. It also
  supports passive D7, including with one KEM family broken.
- **It confirms** the documented limitation of D6: stolen unused leaves allow server impersonation within
  the batch and epoch window. Nonce binding does not prevent it.
- **It shows** that the claim-before-sign rule (A7) is necessary and that a non-atomic claim is not
  enough: racy and flag-less designs are broken in both ProVerif and Tamarin. Tamarin (1.13.0, linear
  facts for the leaf store) also **proves** that with an atomic claim a leaf signs at most one
  message, and that the unused leaf key stays secret. ProVerif alone could not decide this.
- **It does not cover** D4 (rekeying), D8 as a separate query, computational bounds, Merkle-path forgery,
  traffic analysis, or any implementation. The Tamarin model abstracts WOTS+ as an ideal signature
  and assumes the claim operation really is atomic; ensuring that is an implementation obligation.
- **Not yet done in Tamarin:** identity hiding (D7) as an observational-equivalence (`diff`) model.
  D7 is covered by the ProVerif scenarios 09-13 only.

This is evidence, not proof of security. Independent cryptographic review is still required.

## 13. Leaf compromise analysis

This is the most important caveat. It is modeled in `formal/06-stolen-leaves.pv`, which confirms the
impersonation described below.

**What a stolen leaf secret allows.** A verifier accepts *any* valid leaf under a valid epoch root. An
attacker holding an unused leaf secret can therefore impersonate the server to any client that trusts that
epoch, until the epoch expires. Binding the signature to the client's nonce does **not** prevent this,
because the attacker is the signer.

**What bounds the damage**

- The server holds only a bounded batch, so only those leaves are exposed (not the whole epoch).
- Short epochs cap the window.
- Used leaves are single-use for the legitimate server; if an attacker uses a stolen leaf, the legitimate server
  is unaware, but see *equivocation detection* below.
- The root key and `epoch_seed` are never online.

**Equivocation detection (optional extension).** If a leaf signs two different transcripts, that pair is a
cryptographic proof of key compromise or server misbehavior. Clients and monitors can report
`(epoch_id, leaf_index, transcript_hash, signature)` tuples to the transparency log. Two reports for the same
leaf with different hashes are a self-verifying alarm and can trigger early epoch revocation.

**Residual risk.** An attacker who compromises the server and *immediately* impersonates it to targeted
victims within the batch window is not prevented, only limited in scale and time and made detectable.

## 14. Size and cost estimates

Computed from the parameter sets above; timings are order-of-magnitude estimates, not benchmarks.

| Item | Size |
|---|---|
| ClientHello | about 3.5 KB |
| ServerHello (plaintext) | about 5.6 KB |
| Leaf signature (WOTS+, n=32, w=16) | 2144 B (+ 4 B index) |
| Merkle auth path | 2^16: 512 B, **2^20: 640 B**, 2^24: 768 B |
| Finished messages | 32 B + 16 B AEAD tag each |
| EpochCert (SLH-DSA-128s) | about 7.9 KB, only on cache miss |
| **Total warm cache** | **about 3.5 KB up, about 8.5 KB down** |
| **Total cold cache** | about 3.5 KB up, about 16.5 KB down |

| Tree depth | Leaves per epoch | Epoch lifetime at 1 handshake/s |
|---|---|---|
| 16 | 65,536 | about 18 hours |
| 20 | 1,048,576 | about 12 days |
| 24 | 16,777,216 | about 6 months |

**Server cost.** Online work is two KEM encapsulations (microseconds to sub-millisecond), one leaf signing
(roughly 1000 hash operations for a partial chain recompute), and a path lookup. There is no big-number
arithmetic. Offline, building a depth-20 epoch takes on the order of minutes on a few cores, and depth 24
on the order of hours. Epoch building is embarrassingly parallel.

## 15. Comparison with TLS 1.3

| Aspect | TLS 1.3 (typical) | Rayen |
|---|---|---|
| Key exchange | (EC)DH, optionally hybrid with ML-KEM | ML-KEM + HQC, no (EC)DH |
| Authentication | RSA / ECDSA / EdDSA cert, long-lived | Hash-based, per-connection leaf |
| Server auth key lifetime | Weeks to a year | Hours to days (epoch), single-use leaf |
| Stolen server key impact | Impersonation until revocation | Bounded to the online leaf batch and epoch |
| Revocation | CRL / OCSP, unreliable | Short epochs, log-based detection |
| Handshake size | about 5 KB classical, larger hybrid | about 12 KB warm, about 20 KB cold |
| Maturity | Very high | None (this draft) |
| Ecosystem | Universal | None |

> Rayen is not presented as a TLS replacement. It is a design exploration of per-connection credentials with
> hash-based identity.

## 16. Drawbacks and limitations

- **Size.** Handshakes are several KB to tens of KB, a poor fit for many short connections or lossy UDP
  without fragmentation handling.
- **State.** Stateful one-time signatures require careful persistence; mistakes break security.
- **Young assumptions.** HQC and structured lattices have a shorter analysis history than RSA/ECC; the
  dual-KEM hedge reduces but does not remove this risk.
- **Leaf-pool exposure.** See [section 13](#13-leaf-compromise-analysis).
- **Trust bootstrap remains.** Clients still need an authentic Tier 0 key.
- **Compromised endpoints.** A running, compromised server or client defeats all protocol protections.
- **Metadata.** IP addresses, timing, and traffic volume remain visible.
- **No absolute guarantees.** "Unbreakable" is not an achievable claim; this is a hedge against known
  attack classes.

## 17. Open questions

1. Extend formal verification: the ProVerif models in `formal/` cover the handshake core, leaf-reuse
   attacks and passive identity hiding, and the Tamarin model in `formal/tamarin/` proves the atomic
   one-time-leaf claim. Still open are identity hiding as a Tamarin equivalence model, rekeying (D4), and
   a computational proof.
2. Optimal batch size and refresh protocol between the epoch builder and servers.
3. Safe multi-replica leaf allocation without a central bottleneck.
4. Whether an equivocation-proof gossip mechanism is practical at scale.
5. Compact encodings and compression for the Merkle path and epoch certificate.
6. Session resumption design that preserves forward secrecy without reusing leaves.
7. Integration with existing transports (TCP, QUIC) and certificate/trust distribution mechanisms.
8. Per-caller leaf binding that provides real security benefit (for example caller-assigned leaves) rather
   than just replay binding.

## 18. Roadmap

- [x] Formal threat model and security definitions (section 3)
- [x] ProVerif model of the handshake core, leaf reuse and passive identity hiding (`formal/`, section 12.1)
- [x] Tamarin model of the one-time leaf state (atomic claim proven, racy and flag-less designs broken; `formal/tamarin/`)
- [ ] Tamarin equivalence model for identity hiding (D7; currently ProVerif only)
- [ ] Reference implementation (Rust) of key schedule and leaf signing
- [ ] Test vectors
- [ ] Benchmarks (handshake size and latency; server CPU)
- [ ] Mutual-authentication variant (client leaf credentials)
- [ ] Session resumption
- [ ] Transparency log and equivocation-proof format
- [ ] Independent cryptographic review

## 19. References

- NIST FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)
- NIST FIPS 204: Module-Lattice-Based Digital Signature Standard (ML-DSA)
- NIST FIPS 205: Stateless Hash-Based Digital Signature Standard (SLH-DSA)
- NIST PQC: HQC selected for standardization (2025)
- RFC 8391: XMSS: eXtended Merkle Signature Scheme (includes WOTS+)
- RFC 5869: HMAC-based Extract-and-Expand Key Derivation Function (HKDF)
- RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3
- RFC 9345: Delegated Credentials for TLS and DTLS
- FrodoKEM: Learning With Errors Key Encapsulation (unstructured lattice, power-of-two modulus)
- Noise Protocol Framework (noiseprotocol.org)
- Shor, P. W. "Polynomial-Time Algorithms for Prime Factorization and Discrete Logarithms on a Quantum
  Computer" (1997)

## 20. License and contributing

Suggested license: **CC BY 4.0** for this document; **Apache-2.0 or MIT** for any future reference code.

Issues and pull requests are welcome, especially attacks, critiques of the threat model, and formal
analysis. Please do not use this design in production systems.
