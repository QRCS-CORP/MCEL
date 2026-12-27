# MCEL public assurance

The Merkle-Chained Evidence Ledger passed **59 functional groups in each of two signature profiles**. All 59 groups in each profile ran under AddressSanitizer and UndefinedBehaviorSanitizer with leak detection enabled. The retained logs contain no sanitizer diagnostics. The assessment also verified nine reference commitments, four symbolic model lemmas and four bounded size assertions.

On 26 December 2026 the QRCS campaign owner accepted these results within the scope below under **QRCS-PSAAS-1.1**. Full campaign acceptance remains open. The [decision record](index.json) identifies the assessed build and the [property register](dispositions.json) records each acceptance decision.

[Evidence and reproduction guide](Results/README.md) · [Job register](Results/jobs.json) · [Dependency records](dependencies.json) · [SHA-256 manifest](SHA256SUMS)

## What a verifier can establish

MCEL commits to canonical record bytes, combines the commitments in an ordered Merkle tree and signs a checkpoint linked to its predecessor. An opening lets a verifier check a record at a particular position. The verifier authenticates the leaf count with the root because the tree duplicates the last node at an uneven level. Checkpoint links establish succession between blocks. A full-leaf consistency witness checks a prefix relationship between nested leaf vectors.

The assessment considers an untrusted store or delivery path that can alter, withhold, replay or reorder evidence. The verifier starts with an authenticated signing key and a trusted checkpoint. Retaining that checkpoint independently lets the verifier detect a history inconsistent with the retained state. A valid signature alone cannot establish that a store supplied the latest history.

The application controls key provisioning, signing authority, clock policy and witness trust. It serializes access to shared ledger state. For encrypted records it also controls associated data and nonce uniqueness for each key across restarts. The [technical specification](../docs/pdf/mcel_specification.pdf) defines the encodings. The [formal analysis](../docs/pdf/mcel_formal.pdf) states the cryptographic assumptions.

## Assessed implementation

| Input | Revision or configuration |
|---|---|
| [Public C implementation](https://github.com/QRCS-CORP/MCEL/tree/25d58490e01eea27dbe380d96f9de356f773fb08) | `25d58490e01eea27dbe380d96f9de356f773fb08` |
| [QSC compatibility build](https://github.com/QRCS-CORP/QSC/tree/9f152147ba5cec62b443753dad9df3e1886da880) | `9f152147ba5cec62b443753dad9df3e1886da880` |
| DILITHIUM | Profile 3, `QSC_DILITHIUM_S5P87` |
| SPHINCSPLUS | Profile 4, `QSC_SPHINCSPLUS_S1S128SHAKERS` |
| Native platform evidence | Linux x64 and Windows x64 at the assessed revision. macOS at [27adee8](https://github.com/QRCS-CORP/MCEL/tree/27adee8e37a7cd9f6f045eda0beed4522f26f42f), with matching implementation, native suite and build files. |
| Production coverage and sanitizers | Ubuntu 24.04 x64, Clang and LLVM 18, seven MCEL production translation units |

The [platform records](Results/platforms.json) preserve 33 native groups per profile on each platform. The wider runtime assessment adds 26 groups per profile. Commercial SDK, ABI and language bindings have separate qualification requirements.

## Evidence and results

The assessment reconciled 16 GitHub-hosted jobs. Seven jobs per profile supplied the runtime observations. Two common jobs supplied the symbolic and bounded results. Platform observations, inherited component results and tool controls add no jobs to this count.

| Question | Evidence | Result |
|---|---|---|
| Do the reference commitments agree with the specification? | [Appendix A comparison](Results/Evidence/17872556207.json) | All nine outputs matched in one comparison. |
| Do the encoded artifacts match independent fixtures? | [DILITHIUM](Results/Evidence/17936973400.json) and [SPHINCSPLUS](Results/Evidence/17936662222.json) | Record, block, checkpoint and anchor encodings matched in both profiles. |
| How does the ledger respond to storage refusal and boundary conditions? | [DILITHIUM](Results/Evidence/17943135149.json) and [SPHINCSPLUS](Results/Evidence/17942284408.json) | Four storage outcomes, three pagination cases and one proof-buffer case passed per profile. |
| How does the implementation handle resource and policy limits? | [DILITHIUM](Results/Evidence/17952983315.json) and [SPHINCSPLUS](Results/Evidence/17953625582.json) | Six allocation cases, the sequence limit and key-buffer cleanup on provider refusal passed per profile. |
| What did instrumentation cover? | [Runtime logs and counting method](Results/README.md) | 59 distinct groups per profile, including all 33 native groups. |

### Production coverage

Both profiles produced the same [per-file measurements](Results/coverage.json). No paths were excluded. Counts below apply separately to each profile.

| Measure | Covered | Coverage | Target | Additional coverage at the measured denominator |
|---|---:|---:|---:|---:|
| Functions | 75 / 75 | 100% | No separate target | — |
| Lines | 2,449 / 2,613 | 93.72% | 95% | 34 lines |
| Branch outcomes | 823 / 1,270 | 64.80% | 90% | 320 outcomes |

The bounded size checks establish the four formulas below. They do not establish that every unobserved caller path is infeasible. The raw counters therefore determine the coverage decision.

### Checkpoint and size properties

The [Tamarin model](Formal/MCEL.spthy) starts with a provisioned head and models two ordered successors under a fixed signature profile. It represents canonical commitments by a free constructor, signatures by the built-in signing theory and verifier state by linear facts. The [proof log](Results/Evidence/17872706069.json) verifies one reachable trace and three universal statements.

| Lemma | Verified statement |
|---|---|
| `honest_chain` | Both successive checkpoints can be accepted in order without signing-key disclosure. This trace reaches the acceptance events used by the other lemmas. |
| `origin` | An accepted checkpoint was signed earlier under the verifier key or that key was disclosed earlier. |
| `predecessor` | The third checkpoint requires earlier acceptance of its specific predecessor. |
| `single_consumption` | Two acceptance events for the same key and checkpoint must occur at the same timepoint. |

The witness establishes reachability under the model assumptions. Linear state represents consumption within one history. Restart recovery, key rotation and durable storage require separate evidence.

[CBMC verified four assertions](Results/Evidence/17952669947.json) for the common 64-bit release expansion covering block length, key rotation payload length, proof path length and anchor reference length. Each assertion counts once.

## QSC evidence

MCEL uses cSHAKE256 for domain separation, SHA3-256 for digest operations, the selected signature adapter for checkpoints and RCS-256 for optional payload protection. The [component map](dependencies.json) links eight QSC records, preserves their original dispositions and identifies the matching and changed files. Primitive results retain their original parameters and configuration limits.

The selected signature entry point declarations matched. The two changed implementation units also produced matching preprocessed output using the pinned headers under Linux x64 with GCC 14.2. This supports source compatibility for those settings. Binary and ARM equivalence require separate evidence. The hosted build uses the QSC revision above. The [snapshot inventory](../cmake/QSC-SNAPSHOT-SHA256.txt) identifies a separate source distribution.

## Findings and acceptance limits

The reviewed results identified no confirmed product finding requiring repair. The assessment accepted 24 properties within scope, recorded 31 as blocked and classified 15 as inapplicable to the public interface. These decisions cover 70 properties. A blocked property identifies a requirement for additional evidence or a scope decision.

| Area | Requirements for full acceptance |
|---|---|
| Coverage | Meet the line and branch targets or approve justified feasibility dispositions for individual paths. |
| Diagnostics and measurement | Reconcile the [CodeQL analysis](https://github.com/QRCS-CORP/MCEL/actions/runs/51436235565) and applicable Clang diagnostics. Six uploads completed, but the alert count remains unknown. Complete the H-04 and H-06 controls and reconcile fuzzing evidence with its predeclared budget. |
| Implementation and dependencies | Complete source conformity, state, ownership and cleanup review. Verify actual provider failure propagation and configuration-specific QSC correspondence. |
| Analytical assurance | Resolve the remaining bounded state and conversion properties and applicable product timing and binary leakage requirements. |
| Formal scope and deployment | Resolve the outstanding model objectives, head custody, revocation, witness trust, capacity limits, restart recovery and nonce management. |
| Interoperability | Determine whether the fixture evidence meets the independent endpoint criterion for the offline ledger or supply independent endpoint evidence. |

The [property register](dispositions.json) maps these six areas to eleven requirements. Scoped acceptance covers the identified public results. Full qualification remains blocked until the applicable requirements are satisfied.

## Reproduction and integrity

Use the [evidence guide](Results/README.md) to locate a result by profile and artifact number. Each job links its original workflow at the executed revision. That workflow fixes the harness, build commands, inputs and tool configuration. The source revision in the table identifies the product under test.

From the repository root, run `(cd Assurance && sha256sum -c SHA256SUMS)` on a checkout with Git line endings preserved. The manifest covers every file in this directory except itself. The guide also provides an independent check of the original log bytes.
