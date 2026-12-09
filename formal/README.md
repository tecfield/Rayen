# Rayen: symbolic verification with ProVerif

This directory holds a symbolic (Dolev-Yao) model of the Rayen handshake, checked with
[ProVerif](https://bblanche.gitlabpages.inria.fr/proverif/) 2.05.

> **Status:** a symbolic model of the handshake core. It is **not** a computational proof, it is
> **not** a proof about any implementation, and it has not been independently reviewed.
> A Tamarin model is not provided yet.

## Files

| File | Purpose |
|---|---|
| `rayen-common.pvl` | Shared library: KEM / signature / KDF / AEAD models, Merkle membership, Server and Client processes, epoch-builder variants |
| `01-baseline.pv` | All primitives secure. Expect authentication and secrecy to hold |
| `02-lattice-kem-broken.pv` | ML-KEM-style KEM broken (attacker can decapsulate). HQC-style KEM still secure |
| `03-code-kem-broken.pv` | HQC-style KEM broken. ML-KEM-style KEM still secure |
| `04-both-kems-broken-control.pv` | Negative control: both KEMs broken. Secrecy must fail, proving the model is sensitive |
| `05-forward-secrecy.pv` | Root key and all used leaf secrets leak after the handshake (phase 1) |
| `06-stolen-leaves.pv` | Attacker steals unused leaf secrets before the handshake (documented residual risk) |
| `run-all.ps1` | Runs every scenario and prints the `RESULT` lines |

## Running

```powershell
# Download ProVerif 2.05 from the official page, then:
.\run-all.ps1 -ProVerif C:\tools\proverif2.05\proverif.exe

# or a single scenario:
proverif -lib rayen-common.pvl 01-baseline.pv
```

Read the output as `RESULT <query> is true|false`. For reachability queries (`not event(E)`),
**`false` is the good answer**: it means the event *is* reachable, so the other results are not vacuous.

## What is modelled

- **Handshake:** ClientHello (suite, nonce, two ephemeral KEM public keys) -> ServerHello (two
  ciphertexts) -> encrypted server authentication (leaf signature over the transcript) -> `Finished`
  -> application data under the derived keys.
- **Key schedule:** the handshake secret combines **both** KEM shared secrets via `hkext`/`hkexp`
  (HKDF-extract/expand stand-ins), bound to the transcript hash.
- **Authentication:** Tier 0 root -> Tier 1 epoch -> Tier 2 one-time leaf, with the leaf
  signing the transcript.
- **Suites:** suite A = ML-KEM + HQC (both KEMs), suite B = ML-KEM only (a deliberately weak
  legacy suite) to test downgrade attempts.
- **Attacker:** full network control. "KEM broken" is modelled as a public destructor
  (`breakA(kact(ek, r)) = kass(ek, r)`), "leaked key" as output on the public channel.

## Queries

| Query | Meaning |
|---|---|
| `inj-event(ClientAccept(...)) ==> inj-event(ServerSigned(...))` | Injective agreement: if a client accepts, a server leaf signed the same suite, nonces, ephemeral keys, ciphertexts and leaf key, once per accept |
| `not attacker(secC)` | Secrecy of a payload the client sends under the session key |
| `not attacker(secS)` | Secrecy of a payload the server sends under the session key |
| `not attacker_p1(...)` | Same, with phase-1 leaks (forward secrecy) |
| `not event(ClientAccept(...))`, `not event(ServerDone(x))` | Sanity: the handshake can complete (expect `false`) |

## Results

Verified with ProVerif 2.05, two independent runs, identical output.

| # | Scenario | Authentication | `secC` | `secS` | Meaning |
|---|---|---|---|---|---|
| 01 | Baseline | true | true | true | Core handshake is sound in the model |
| 02 | ML-KEM broken | true | true | true | HQC alone still protects the session key |
| 03 | HQC broken | true | true | true | ML-KEM alone still protects the session key |
| 04 | **Both** KEMs broken (control) | true | **false** | **false** | Expected. Model is sensitive; dual KEM is the only thing providing secrecy |
| 05 | Root + used leaves leaked later | true | true | true | Forward secrecy against long-term auth key compromise |
| 06 | Unused leaves stolen first | **false** | **false** (client data) | true | Expected. Server impersonation is possible, see below |

### Finding: stolen unused leaves (scenario 06)

If an attacker steals *unused* leaf secrets, the model finds the server-impersonation attack:
the attacker signs a valid transcript with a genuine leaf under a genuine epoch root, so the client
cannot distinguish it from the server. This matches the residual risk already documented in the main
README (section "Leaf compromise analysis"):

- Binding the signature to the client nonce does **not** help, because the attacker is the signer.
- The mitigations are protocol-external to this model: small leaf batches, short epochs, and
  equivocation detection through the transparency log.

### Modelling lesson from scenario 02

An early version of the model showed `secS` leaking when ML-KEM was broken. The cause was a modelling
artifact: the guard that releases server data only to *honest* clients checked just one ephemeral key,
so an attacker could replay an honest key inside its own weaker suite-B session. The guard now binds
the complete ClientHello tuple `(suite, nonce, ek1, ek2)`. Because clients are anonymous, server data
sent to an attacker-run client is trivially readable in any protocol, so the guard is a necessary
approximation of "secret toward honest clients".

## Abstractions and limitations

Read these before relying on the results.

1. **Symbolic, not computational.** Primitives are ideal black boxes. No concrete security bounds.
2. **KEM IND-CCA only through equations.** Decapsulation failure, ciphertext malleability and
   implicit rejection are not modelled.
3. **Ideal signatures.** Unforgeability is assumed. **WOTS+ one-time-key reuse is not modelled**:
   each leaf signs at most once by construction (fresh name per leaf). The claim-before-sign
   discipline must be proven in the implementation or in a separate state-machine model.
4. **Merkle path abstracted** as a private membership table. Path-forgery and second-preimage
   attacks on the tree are not covered.
5. **Provisioning is a private channel.** Delivery of leaves from the epoch builder to servers is
   assumed secure except in scenario 06.
6. **Anonymous clients.** Mutual authentication is not part of v0.
7. **Identity hiding is not queried.** Only secrecy and authentication properties are checked.
8. **Downgrade resistance is implied, not separately tested.** Agreement includes the suite, so a
   downgraded session would break the injective-agreement query, and scenario 02/03 pass. There
   is no dedicated negative control.
9. **No record layer, rekeying, session resumption, 0-RTT, or transparency-log behavior.**
10. **Bounded scope.** Unbounded sessions are handled by ProVerif's abstraction. A "true" result is a
    proof in the model. A "false" result may be a real attack or an over-approximation artifact, so
    each one was checked against the attack trace.
11. **No Tamarin model.** Tamarin supports stronger reasoning about state (one-time leaf use) and
    equivalence, and is the natural next step.
