# MCEL public assurance

**The Merkle-Chained Evidence Ledger (MCEL) passed 149 distinct functional groups in each of its two signature profiles.** Both DILITHIUM and SPHINCSPLUS met the aggregate production coverage targets. The QRCS campaign owner accepted the public C reference implementation for the assessed scope on 28 December 2026. The review identified no confirmed critical, high or medium finding requiring repair.

[Results](#evidence-and-results) · [Qualification limits](#requirements-for-full-qualification) · [Evidence guide](Results/README.md) · [Owner decision](index.json) · [Job register](Results/jobs.json) · [Dependencies](dependencies.json) · [Checksums](SHA256SUMS)

## What a verifier can establish

Consider an audit of a single event exported from a larger ledger. The verifier needs to know whether the event has the expected bytes, whether it occupied the claimed position and whether its checkpoint belongs to the history the auditor trusts. MCEL lets the auditor check those questions offline.

1. **Check the record.** The writer commits to a precisely encoded header and the stored payload. The verifier computes the commitment again from the supplied bytes.
2. **Check its position.** The writer combines commitments in order in a Merkle tree. An inclusion proof supplies the neighboring hashes needed to reconstruct the root. The verifier authenticates both the root and the leaf count because the tree repeats the last node at an uneven level.
3. **Check the history.** Each signed checkpoint links to its predecessor. The verifier compares the chain with a checkpoint kept independently. A separate consistency witness uses the complete newer list of leaves to check whether an earlier list is its prefix.

A store can alter, withhold, reorder or replay evidence. A valid signature on an old checkpoint can still verify. The verifier therefore needs an authenticated public key and a trusted checkpoint outside the store. The result establishes what the writer committed to. The application decides which events to admit and whether the source of an event is reliable.

The host controls signing authority, key provisioning, clock policy and witness trust. It serializes access to shared ledger state. For encrypted records it also manages associated data and nonce uniqueness for each key across restarts. The [technical specification](../docs/pdf/mcel_specification.pdf) defines the encodings. The [formal analysis](../docs/pdf/mcel_formal.pdf) states the assumptions.

QRCS applied PSAAS 1.1 to the assessment and the QRCS Assurance Project Template to the documentation review of 30 December. The decision covers the offline ledger with these host responsibilities and the builds below.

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

**The writer and verifier agreed on the published history.** After reopening the ledger, the verifier rejected an earlier endpoint and recovered from incomplete reads. The process boundary matters here. The writer and verifier used separate processes running the same implementation. Independent byte fixtures supplied a separate check on the encoded formats.

The [job register](Results/jobs.json) covers 20 runtime jobs, four analytical jobs, one synthetic tool control and one CodeQL evidence recovery job. The [archive collection](Results/Archives/) contains those 26 records and six separate platform archives. Only the runtime jobs contribute to the functional group count.

| Question | Evidence | Result |
|---|---|---|
| Do the reference commitments agree with the specification? | [Appendix A comparison](Results/Evidence/17872556207.json) | All nine outputs matched in one comparison. |
| Do the encoded artifacts match independent fixtures? | [DILITHIUM](Results/Evidence/17936973400.json) and [SPHINCSPLUS](Results/Evidence/17936662222.json) | Record, block, checkpoint and anchor encodings matched in both profiles. |
| How does the ledger respond to storage refusal and boundary conditions? | [DILITHIUM](Results/Evidence/17943135149.json) and [SPHINCSPLUS](Results/Evidence/17942284408.json) | The writer refused to adopt a new head after a rejected overwrite. The proof check retried with exactly enough space after a short buffer. All eight cases passed per profile, including four storage cases, three pagination cases and one buffer check. |
| How does the implementation handle resource and policy limits? | [DILITHIUM](Results/Evidence/17952983315.json) and [SPHINCSPLUS](Results/Evidence/17953625582.json) | Six allocation cases, the sequence limit and key-buffer cleanup on provider refusal passed per profile. |
| Can a separate process adopt and verify an offline ledger? | [DILITHIUM](Results/Evidence/17955409300.json) and [SPHINCSPLUS](Results/Evidence/17956805396.json) | A verifier adopted a two-checkpoint history, reopened it, rejected an earlier audit endpoint and recovered after incomplete reads. Both processes used the same implementation. |
| Which boundary conditions did the API checks exercise? | [DILITHIUM](Results/Evidence/17994268812.json) and [SPHINCSPLUS](Results/Evidence/17994741975.json) | 27 checks per profile covered encoding, capacity, indexing, policy, allocation, disposal and storage. |
| How does the optimized release build handle missing arguments and boundary values? | [DILITHIUM](Results/Evidence/18001790304.json) and [SPHINCSPLUS](Results/Evidence/18000214334.json) | All 56 release API groups passed in each profile. The checks cover return values for input, size, callback and state conditions. |
| What did instrumentation cover? | [Runtime logs and counting method](Results/README.md) | All 149 groups per profile ran under AddressSanitizer and UndefinedBehaviorSanitizer with leak detection enabled. The logs contain no sanitizer diagnostics. |

### Production coverage

Both profiles produced the same [per-file measurements](Results/coverage.json). No paths were excluded. Counts below apply separately to each profile.

| Measure | Covered | Coverage | Target | Result |
|---|---:|---:|---:|---|
| Functions | 75 / 75 | 100% | — | All functions reached |
| Lines | 2,570 / 2,613 | 98.35% | 95% | Met |
| Branch outcomes | 1,178 / 1,270 | 92.76% | 90% | Met |

The targets apply to the seven production units together in each profile. Every unit reached the line target. The review retained all 92 unobserved branch outcomes in each denominator. The [results guide](Results/README.md#coverage-by-translation-unit) shows how coverage varies by unit.

### Checkpoint and ledger properties

The campaign asked whether the verifier can accept the expected sequence, what must precede acceptance and whether it can consume the same checkpoint twice. These are questions about a model of the protocol. The implementation checks below address specific calculations in C.

The [Tamarin model](Formal/MCEL.spthy) starts with a provisioned head and models two ordered successors under a fixed signature profile. It represents canonical commitments by a free constructor, signatures by the built-in signing theory and verifier state by linear facts. The [proof log](Results/Evidence/17872706069.json) verifies one reachable trace and three universal statements.

| Lemma | Verified statement |
|---|---|
| `honest_chain` | Both successive checkpoints can be accepted in order without signing-key disclosure. This trace reaches the acceptance events used by the other lemmas. |
| `origin` | An accepted checkpoint was signed earlier under the verifier key or that key was disclosed earlier. |
| `predecessor` | The third checkpoint requires earlier acceptance of its specific predecessor. |
| `single_consumption` | Two acceptance events for the same key and checkpoint must occur at the same timepoint. |

The witness establishes reachability under the model assumptions. Linear state represents consumption within one history. Restart recovery, key rotation and durable storage require separate evidence.

The C Bounded Model Checker (CBMC) verified [four size assertions](Results/Evidence/17952669947.json) for block length, key rotation payload length, proof path length and anchor reference length. It also verified [three ledger assertions](Results/Evidence/17956815243.json) for immediate checkpoint ordering, conversion of witness counts to byte lengths and query disposal calls. The seven assertions apply to the common x64 expansions under the documented model assumptions.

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

**Retained analysis.** Six [CodeQL inventories](Results/Evidence/17956291380.json) each recorded 58 rules and zero results. [Clang](Results/Evidence/17956740678.json) reported zero diagnostics for the index implementation. The review covered functional correspondence and evidence integrity. The CodeQL inventories report the original analyses. Retrieval of those inventories adds no scan.

## QSC evidence

MCEL uses cSHAKE256 for domain separation, SHA3-256 for digest operations, the selected signature adapter for checkpoints and RCS-256 for optional payload protection. The [component map](dependencies.json) links eight QSC records, preserves their original dispositions and identifies the matching and changed files. Primitive results retain their original parameters and configuration limits.

The selected signature entry point declarations matched. The two changed implementation units also produced matching preprocessed output using the pinned headers under Linux x64 with GCC 14.2. This supports source compatibility for those settings. Binary and ARM equivalence require separate evidence. The hosted build uses the QSC revision above. The [snapshot inventory](../cmake/QSC-SNAPSHOT-SHA256.txt) identifies a separate source distribution.

## Requirements for full qualification

**Conclusion.** The evidence supports the assessed record, proof and checkpoint behavior under the stated trust assumptions. Applications still need an independent reference for detecting rollback.

The owner finalized the engineering assessment with **nine of eleven requirements satisfied within scope**. Two requirements apply to broader qualification under section 5. The [owner disposition](dispositions.json) retains the four evidence records below and defers additional execution.

| Requirement | Evidence records | Scope of the retained evidence |
|---|---|---|
| Fuzzing | `MCEL-MEAS-DILITHIUM` and `MCEL-MEAS-SPHINCSPLUS` | The [boundary and recovery checks](Results/README.md#runtime-records) establish specific outcomes. Historical parser work combines several interfaces. It does not establish the planned parser and stateful workload budgets for each assessed profile. |
| Timing and binary analysis | `MCEL-SR12-EMPIRICAL` and `MCEL-SR12-BINARY` | Functional provider checks, historical screening and selected listings do not establish integrated timing or optimized binary behavior for confidential operations on these builds. The object comparison establishes equivalence across the comment edits. |

The [property register](dispositions.json) tracks 70 properties and 16 disciplines separately. The two requirements above account for seven properties and three disciplines that require further evidence for full qualification. Within scope, 48 properties and 11 disciplines are accepted. The other 15 properties and two disciplines are inapplicable.

External artifacts and repeated ledger operations fall within the workload review. Network handshakes fall outside this offline ledger. SR-12 applies to key handling and confidential record processing. It excludes framing and verification when all inputs are public. The host manages trusted checkpoints, replacement keys, revocation, capacity limits and recovery after interruption.

## Reproduction and integrity

Use the [evidence guide](Results/README.md) to locate a result by profile and artifact number. Each job links its original workflow at the executed revision. That workflow fixes the harness, build commands, inputs and tool configuration. The source revision in the table identifies the product under test.

From the repository root, run `(cd Assurance && sha256sum -c SHA256SUMS)` on a checkout with Git line endings preserved. The manifest covers every file in this directory except itself. The guide also provides an independent check of the original log bytes.
