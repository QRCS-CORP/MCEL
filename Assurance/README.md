# MCEL public assurance

The Merkle-Chained Evidence Ledger passed **149 functional groups in each of two signature profiles**. Both profiles met the production coverage targets with **98.35% line coverage and 92.76% branch coverage**. AddressSanitizer and UndefinedBehaviorSanitizer covered all 149 groups in each profile with leak detection enabled. The logs contain no sanitizer diagnostics. The assessment also verified nine reference outputs, four symbolic lemmas and seven bounded assertions.

On 28 December 2026 the QRCS campaign owner finalized [scoped engineering acceptance](index.json) of the public C reference implementation under **QRCS-PSAAS-1.1**, accepting the documented residual limitations and deferring further execution. Nine of eleven requirements are satisfied within scope. [Two requirements](#requirements-for-full-qualification) remain open for full technical qualification.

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
| Native platform evidence | Linux x64 and Windows x64 at the assessed revision. macOS ARM64 at [27adee8](https://github.com/QRCS-CORP/MCEL/tree/27adee8e37a7cd9f6f045eda0beed4522f26f42f), with matching implementation, native suite and build files. |
| Production coverage and sanitizers | Ubuntu 24.04 x64, Clang and LLVM 18.1.3, seven MCEL production translation units |

The [platform records](Results/platforms.json) preserve 33 native groups per profile on each platform. The wider runtime assessment adds 116 groups per profile. Commercial SDK, ABI and language bindings have separate qualification requirements.

## Evidence and results

The [job register](Results/jobs.json) identifies 26 hosted jobs. The [archive collection](Results/Archives/) retains their original outputs and six separate platform archives. Twenty supplied runtime evidence across the two profiles. Four examined the checkpoint model, size formulas, ledger contracts and index implementation. Two supporting jobs checked the analysis tool and retrieved the original CodeQL results. Platform records and QSC results are counted separately.

| Question | Evidence | Result |
|---|---|---|
| Do the reference commitments agree with the specification? | [Appendix A comparison](Results/Evidence/17872556207.json) | All nine outputs matched in one comparison. |
| Do the encoded artifacts match independent fixtures? | [DILITHIUM](Results/Evidence/17936973400.json) and [SPHINCSPLUS](Results/Evidence/17936662222.json) | Record, block, checkpoint and anchor encodings matched in both profiles. |
| How does the ledger respond to storage refusal and boundary conditions? | [DILITHIUM](Results/Evidence/17943135149.json) and [SPHINCSPLUS](Results/Evidence/17942284408.json) | Four storage outcomes, three pagination cases and one proof-buffer case passed per profile. |
| How does the implementation handle resource and policy limits? | [DILITHIUM](Results/Evidence/17952983315.json) and [SPHINCSPLUS](Results/Evidence/17953625582.json) | Six allocation cases, the sequence limit and key-buffer cleanup on provider refusal passed per profile. |
| Can a separate process adopt and verify an offline ledger? | [DILITHIUM](Results/Evidence/17955409300.json) and [SPHINCSPLUS](Results/Evidence/17956805396.json) | A verifier adopted a two-checkpoint history, reopened it, rejected an earlier audit endpoint and recovered after incomplete reads. Both processes used the same implementation. |
| Which boundary conditions did the API checks exercise? | [DILITHIUM](Results/Evidence/17994268812.json) and [SPHINCSPLUS](Results/Evidence/17994741975.json) | 27 checks per profile covered encoding, capacity, indexing, policy, allocation, disposal and storage. |
| How does the optimized release build handle missing arguments and boundary values? | [DILITHIUM](Results/Evidence/18001790304.json) and [SPHINCSPLUS](Results/Evidence/18000214334.json) | All 56 release API groups passed in each profile. The checks cover return values for input, size, callback and state conditions. |
| What did instrumentation cover? | [Runtime logs and counting method](Results/README.md) | 149 distinct groups per profile, including all 33 native groups. |

### Production coverage

Both profiles produced the same [per-file measurements](Results/coverage.json). No paths were excluded. Counts below apply separately to each profile.

| Measure | Covered | Coverage | Target | Result |
|---|---:|---:|---:|---|
| Functions | 75 / 75 | 100% | — | All functions reached |
| Lines | 2,570 / 2,613 | 98.35% | 95% | Met |
| Branch outcomes | 1,178 / 1,270 | 92.76% | 90% | Met |

The targets apply to the seven production units together in each profile. Every unit reached the line target. The review retained all 92 unobserved branch outcomes in each denominator. The [results guide](Results/README.md#coverage-by-translation-unit) shows how coverage varies by unit.

### Checkpoint and ledger properties

The [Tamarin model](Formal/MCEL.spthy) starts with a provisioned head and models two ordered successors under a fixed signature profile. It represents canonical commitments by a free constructor, signatures by the built-in signing theory and verifier state by linear facts. The [proof log](Results/Evidence/17872706069.json) verifies one reachable trace and three universal statements.

| Lemma | Verified statement |
|---|---|
| `honest_chain` | Both successive checkpoints can be accepted in order without signing-key disclosure. This trace reaches the acceptance events used by the other lemmas. |
| `origin` | An accepted checkpoint was signed earlier under the verifier key or that key was disclosed earlier. |
| `predecessor` | The third checkpoint requires earlier acceptance of its specific predecessor. |
| `single_consumption` | Two acceptance events for the same key and checkpoint must occur at the same timepoint. |

The witness establishes reachability under the model assumptions. Linear state represents consumption within one history. Restart recovery, key rotation and durable storage require separate evidence.

CBMC verified [four size assertions](Results/Evidence/17952669947.json) for block length, key rotation payload length, proof path length and anchor reference length. It also verified [three ledger assertions](Results/Evidence/17956815243.json) for immediate checkpoint ordering, conversion of witness counts to byte lengths and query disposal calls. The seven assertions apply to the common x64 expansions under the documented model assumptions.

### Source and API review

The 28 December 2026 review matched all **65 functions** in Annex B of [QRCS-MCEL-TS 1.2](../docs/pdf/mcel_specification.pdf) to their header declarations, definitions and exported object symbols in both profiles. The seven C files contain ten additional internal functions. The production inventory comprises these files and eight headers, including [mcelcommon.h](../Source/MCEL/mcelcommon.h). The documentation entry point and native tests sit outside that inventory.

| Module | Public functions | Contract checked |
|---|---:|---|
| [Ledger](../Source/MCEL/mcel.h) | 34 | Record headers occupy 58 bytes. Block and checkpoint headers occupy 62 bytes each. A checkpoint bundle occupies 158 bytes plus the profile signature. The store supplies write, read, append and size callbacks. Flush is optional. |
| [Domains](../Source/MCEL/domain.h) | 2 | The domain name and customization select the commitment context. The output occupies 32 bytes. |
| [Merkle tree](../Source/MCEL/merkle.h) | 7 | Raw membership paths use 32 bytes per level for two or more leaves. A full consistency witness supplies the newer leaf vector. Equal positive counts and equal roots also permit an empty witness at verification. |
| [Structured proofs](../Source/MCEL/proof.h) | 6 | A depth of *d* requires 90 + 33*d* bytes. The sibling hashes precede the direction bytes. Each byte identifies the current node, with zero for left and one for right. A singleton has depth zero. |
| [Anchors](../Source/MCEL/anchor.h) | 4 | The caller sets version one and clears the reserved byte. An eight-byte header precedes two nonempty fields of up to 65,535 bytes each. Decoded views borrow the input buffer. |
| [Index](../Source/MCEL/index.h) | 8 | Incremental batches advance by records processed, including records without keys. Callers release a returned position array with `qsc_memutils_alloc_free`. |
| [Queries](../Source/MCEL/query.h) | 4 | A nonempty key and accompanying index select lookup. Other requests scan record headers. A zero limit returns all remaining matches. Applications can select 10,000 explicitly. |

**Reading a query result.** Positions identify entries in the supplied array. Storage adapters return byte offsets separately. A keyed lookup retains index order and counts all filtered candidates before pagination. A sequential scan can reverse the input order. When it sets `hasmore`, its `totalmatches` counts only the skipped and returned matches. Use `mcel_query_count` for a full count of header matches. It ignores pagination and index keys.

**Source history.** The [December implementation revision](https://github.com/QRCS-CORP/MCEL/commit/9bb822a65a2c80dd72e33c63bd2a26e74245dce8) updated all seven units, including profile integration, artifact encoding, checkpoint storage, proof handling and indexing. The [native suite revision](https://github.com/QRCS-CORP/MCEL/commit/bc8dae10d7a56f583b32b31436a804181f41f4c0) removed five duplicate calls. One CTest entry runs 33 distinct groups. The [distribution revision](https://github.com/QRCS-CORP/MCEL/commit/d29c002951746a686266bb6d1880950293537139) removed the separate integration layer from the public tree. The assessed revision and [initial review input](https://github.com/QRCS-CORP/MCEL/tree/dec2b784365473bf13c8b94bc4683f7bf8305961) share the same source tree.

**Effect on evidence.** The revised comments describe the existing API, including profile-specific key sizes and the RCS-256 payload implementation. A local Linux x64 comparison against the assessed source produced identical preprocessed text and identical object bytes for all seven units in each profile. The [review record](index.json) identifies the two source trees, compiler and flags. The hosted results retain their original revisions. This comparison adds no runtime groups, platform qualification or leakage measurements.

**Retained analysis.** Six [CodeQL inventories](Results/Evidence/17956291380.json) each recorded 58 rules and zero results. [Clang](Results/Evidence/17956740678.json) reported zero diagnostics for the index implementation. The earlier assessment recorded no confirmed critical, high or medium finding requiring repair. The December 28 review covered functional correspondence and evidence integrity. The [open requirements](#requirements-for-full-qualification) still govern full acceptance.

## QSC evidence

MCEL uses cSHAKE256 for domain separation, SHA3-256 for digest operations, the selected signature adapter for checkpoints and RCS-256 for optional payload protection. The [component map](dependencies.json) links eight QSC records, preserves their original dispositions and identifies the matching and changed files. Primitive results retain their original parameters and configuration limits.

The selected signature entry point declarations matched. The two changed implementation units also produced matching preprocessed output using the pinned headers under Linux x64 with GCC 14.2. This supports source compatibility for those settings. Binary and ARM equivalence require separate evidence. The hosted build uses the QSC revision above. The [snapshot inventory](../cmake/QSC-SNAPSHOT-SHA256.txt) identifies a separate source distribution.

## Requirements for full qualification

The [property register](dispositions.json) records 48 properties accepted within scope, seven blocked and 15 inapplicable. Of 16 assurance disciplines, eleven are accepted within scope, three are blocked and two are inapplicable.

The [applicability review](dispositions.json) identifies four incomplete evidence records covering two mandatory requirements. On 28 December 2026 the campaign owner accepted the residual limitations of all four records for scoped engineering acceptance. The technical dispositions remain blocked, with additional execution deferred. This decision does not change applicability, acceptance criteria or evidence counts.

| Requirement | Evidence record | Decision |
|---|---|---|
| Fuzzing | `MCEL-MEAS-DILITHIUM` | Historical parser runs combine several interfaces. The records do not establish completion of the assessed DILITHIUM parser and stateful workloads. |
| Fuzzing | `MCEL-MEAS-SPHINCSPLUS` | The SPHINCSPLUS record has the same limitation. Each profile needs its own evidence or a documented basis for equivalence. |
| Timing and binary analysis | `MCEL-SR12-EMPIRICAL` | Historical screening lacks a reviewed link to the integrated public builds and their acceptance criteria. |
| Timing and binary analysis | `MCEL-SR12-BINARY` | Historical listings lack an accepted integrated binary assessment for both profiles. The object comparison above concerns documentation changes only. |

**Fuzzing.** Network handshakes fall outside this offline ledger. External artifact processing and repeated ledger operations remain in scope for TM-07, DR-11, SR-01, SR-13, AT-02 and AT-12. The [contract records](Results/README.md#runtime-records) cover specific boundary and recovery cases. Qualification requires a link between the assessed build, applicable targets, budgets declared before execution, corpus, logs, coverage and reviewed results. The host sets workload limits. The measured object sizes alone do not establish a bound on aggregate work.

**Timing and binary analysis.** SR-12 excludes framing and verification when all inputs are public. The conditional QSC results apply within their recorded scopes. Key handling and confidential record processing remain in scope. The [provider checks](Results/README.md#runtime-records) establish functional outcomes. Both integrated decisions require evidence for the assessed builds or a technically supported equivalent approved by the acceptance authority.

The host maintains the trusted checkpoint, manages key replacement and revocation, sets capacity limits and reconciles storage after interruption. The accepted results cover the public reference implementation under these conditions. The owner decision concludes the scoped public assessment without additional testing or private execution. Full qualification remains blocked under Section 5 of QRCS-PSAAS-1.1; commercial SDK and release acceptance remain separate.

## Reproduction and integrity

Use the [evidence guide](Results/README.md) to locate a result by profile and artifact number. Each job links its original workflow at the executed revision. That workflow fixes the harness, build commands, inputs and tool configuration. The source revision in the table identifies the product under test.

From the repository root, run `(cd Assurance && sha256sum -c SHA256SUMS)` on a checkout with Git line endings preserved. The manifest covers every file in this directory except itself. The guide also provides an independent check of the original log bytes.
