# MCEL — Merkle-Chained Evidence Ledger

[Assurance report](Assurance/README.md) · [Technical specification](docs/pdf/mcel_specification.pdf) · [Build and test](#build-and-test) · [Security policy](.github/SECURITY.md) · [QRCS-PREL](License.txt)

MCEL lets an auditor verify a record and its position in a signed history without contacting the writer. The writer commits to the exact record bytes, groups the commitments in an ordered Merkle tree and signs a checkpoint linked to the previous checkpoint. The auditor supplies a trusted public key and an independently retained checkpoint.

**MCEL passed 149 distinct functional groups in each signature profile.** The DILITHIUM and SPHINCSPLUS builds each reached 98.35% line coverage and 92.76% branch coverage. The QRCS campaign owner accepted the [public C implementation for the assessed scope](Assurance/README.md) on 28 December 2026.

## Public proof-of-concept implementation

This repository provides the C11 reference library, native regression suite, technical specification and formal analysis for research and evaluation under QRCS-PREL. Applications supply storage callbacks and decide which events enter the ledger. For persistent local storage, signing-authority rotation and language bindings, see [MCEL Extended](#mcel-extended-mcele-commercial-sdk).

## Platforms and qualification

Suppose an auditor receives one event from an archive and needs to check its position in the ledger. The auditor can compare the event with its inclusion proof and a signed checkpoint. To detect a return to an earlier history, the auditor also needs a trusted checkpoint kept outside the archive. QRCS tested these steps separately.

| What QRCS tested | Procedure and result |
|---|---|
| [Record integrity and position](Assurance/Results/README.md#runtime-records) | Created records, sealed blocks and verified proofs. The native suite checked the original record and rejected an invalid proof direction. Both profiles passed 33 native groups on Linux x64 and Windows x64 at `25d5849` and on macOS ARM64 at `27adee8`. |
| [Offline verification](Assurance/README.md#evidence-and-results) | One process published two linked checkpoints. A second adopted the history, reopened it and refused an earlier endpoint. It recovered after incomplete reads. Both profiles passed. |
| [Storage and API behavior](Assurance/Results/README.md#runtime-records) | Refused storage writes, supplied short buffers and exercised pagination limits. The application retained the previous head after a refused overwrite. A proof request succeeded with the exact required capacity. |
| [Instrumented execution](Assurance/Results/README.md#runtime-records) | AddressSanitizer and UndefinedBehaviorSanitizer covered 149 distinct groups per profile with leak detection enabled. The retained logs show no sanitizer diagnostics. |
| [Coverage](Assurance/Results/README.md#coverage-by-translation-unit) | Both profiles reached 75 of 75 functions, 2,570 of 2,613 lines and 1,178 of 1,270 branch outcomes across seven production files. Both aggregate targets were met. |

**How to read the count.** The 33 native groups are part of the 149. Each profile recorded 200 executions, including 51 groups repeated under instrumentation. The additional platform runs show where the native suite passed. They add no new groups.

The [interface review](Assurance/README.md#source-and-api-review) matched 65 public functions to the declarations, exports and specification. Ten internal functions complete the coverage inventory. Nine reference outputs matched. The [checkpoint model and bounded checks](Assurance/README.md#checkpoint-and-ledger-properties) established four model results and seven assertions within their stated assumptions.

**Conclusion.** The results support offline verification of the tested evidence and checkpoint history. The owner accepted nine of eleven requirements within scope. [Full qualification](Assurance/README.md#requirements-for-full-qualification) still requires evidence for the planned fuzzing workloads and for timing and compiled-code behavior. The [evidence guide](Assurance/Results/README.md#archive-verification) links the 32 original archives and explains how to check their contents.

## Documentation

| Publication | Description |
|---|---|
| [MCEL Public Assurance](Assurance/README.md) | Qualification results, tested configurations, formal properties and evidence integrity |
| [MCEL Executive Summary](docs/pdf/mcel_summary.pdf) | Architecture, application opportunities and engineering assurance |
| [MCEL Technical Specification](docs/pdf/mcel_specification.pdf) | Revision 1.2 covers canonical encodings, commitment domains, verification and interoperability |
| [MCEL Formal Analysis](docs/pdf/mcel_formal.pdf) | Conditional cryptographic security reductions and reproducible commitment vectors |
| [Formal Analysis LaTeX Source](docs/formal/mcel_formal.tex) | Editable mathematical paper |

## Architecture

| Layer | Function |
|---|---|
| Record | Bind canonical header and exact stored payload with domain-separated cSHAKE-256 commitments. |
| Block | Aggregate an ordered set of record commitments into a duplicate-last Merkle tree. |
| Checkpoint | Sign the commitment to the checkpoint header, selected root and preceding checkpoint commitment. |
| Proof | Verify a selected leaf at its intended position under an authenticated root and count. |
| Anchor | Bind a checkpoint commitment to a canonical external reference for independent witnessing. |

The host selects storage, event admission, sequence allocation, block composition, time and retention rules. Optional indexing, query and policy interfaces work with the same canonical artifacts. MCEL operates offline and requires no consensus service.

## Cryptographic design and verification

- cSHAKE-256 commitment domains distinguish plaintext and ciphertext payloads, records, Merkle nodes, blocks, checkpoints and anchors.
- The reference checkpoint bundle is signed under the configured QSC signature profile. The Dilithium and SPHINCS+ configuration identifiers select different QSC parameters and signed-message encodings.
- Ordered inclusion proofs use authenticated root and leaf count. The duplicate-last tree rule means that a root alone does not uniquely bind the count.
- Full-leaf consistency witnesses establish prefix relationships between nested leaf vectors. Signed checkpoint links establish continuity between independently composed blocks.
- Optional RCS authenticated payload protection binds the stored ciphertext bytes. The application manages keys, nonce uniqueness and associated data.

A verified opening binds the bytes, position and history actually committed. Authenticate the initial verification key, expected count and retained checkpoint boundary independently. The application establishes event provenance, authorization, clock policy and witness authenticity. A valid signature does not imply that every source event was recorded or that a supplied head is the newest one. The companion formal analysis states the precise assumptions and reductions.

## Applications

- Record privileged access decisions and verify them against a retained checkpoint.
- Bind software releases to build inputs, artifact digests and approvals.
- Disclose individual custody events with portable inclusion proofs.
- Preserve industrial configuration changes, institutional records or AI execution receipts.

## Repository layout

```text
Assurance/         Public qualification report, evidence and checksums
Source/MCEL/       Public C library and headers
Source/MCELTest/   Native regression suite
Source/MCEL.sln    Visual Studio solution
cmake/             QSC snapshot verification and provenance
.github/workflows/ Build, CodeQL and documentation workflows
docs/pdf/          Public technical publications
docs/formal/       Formal analysis source
Doxyfile           API reference generation configuration
License.txt        QRCS-PREL evaluation license
```

## Build and test

Requires CMake 3.18 or newer (3.26+ recommended for the CTest commands below), a C11-capable compiler, Git (for automatic dependency retrieval) and a compatible QSC source tree. QSC is maintained separately at [QRCS-CORP/QSC](https://github.com/QRCS-CORP/QSC).

### Public compatibility build

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DMCEL_PROFILE=DILITHIUM
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --no-tests=error --output-on-failure --verbose
```

By default the standalone build retrieves QSC at the public commit recorded in `CMakeLists.txt`. Set `MCEL_QSC_GIT_TAG` explicitly to evaluate another revision. The [assessed compatibility build](Assurance/README.md#assessed-implementation) used QSC `9f15214`. Exact snapshot verification uses the separate inventory described below. If an enclosing application supplies a `qsc` CMake target, MCEL reuses it. The exported native target is `mcel`.

### Build against an existing QSC source tree

```sh
cmake -S . -B build-local -DCMAKE_BUILD_TYPE=Release \
  -DQSC_ROOT=/absolute/path/to/QSC/Source/QSC \
  -DMCEL_PROFILE=DILITHIUM
cmake --build build-local --config Release --parallel
ctest --test-dir build-local -C Release --no-tests=error --output-on-failure --verbose
```

`QSC_ROOT` is the directory containing `qsccommon.h`, not necessarily the repository root. To reproduce the separate snapshot build, use the authorized source snapshot matching `cmake/QSC-SNAPSHOT-SHA256.txt` and add `-DMCEL_VERIFY_QSC_SNAPSHOT=ON`. The manifest covers the original 345 immediate files including the recorded project metadata. Preserve the original file bytes and names. For a different checkout, review the impact on the configurations and claims you intend to reuse.

For the alternate profile, set `-DMCEL_PROFILE=SPHINCSPLUS` and use a fresh build directory. All participating native objects must use compatible signature parameters and ISA compiler flags. The compiler selects the variant at build time. Use `-DMCEL_BUILD_TESTS=OFF` for a library-only build. Tests default to enabled in a standalone configuration and disabled when embedded as a subproject. MCEL compiler warnings are errors by default. `MCEL_STRICT_WARNINGS` may be set to `OFF` for compatibility diagnostics without disabling warning reporting.

### Visual Studio

Open `Source/MCEL.sln` in Visual Studio 2022. The solution expects the separate QSC project at `../QSC/QSC/QSC.vcxproj` relative to the solution directory (that is, `QSC/QSC/QSC.vcxproj` from the repository root). Place or configure the matching QSC checkout accordingly. Alternatively use the CMake build with `-G "Visual Studio 17 2022" -A x64` and the explicit `QSC_ROOT` directory. The hosted Windows/MSVC x64 CMake build and native regression suite passed for both supplied signature profiles.

### Test reporting

CTest invokes the native regression application noninteractively. It prints a descriptive header, individual `[PASS]` or `[FAIL]` lines, and a summary. The process returns nonzero if a test fails. For an optional interactive close prompt, run the built executable with `--interactive` (or set it in Visual Studio's Debugging / Command Arguments). Never pass this option to automated runners.

## MCEL Extended (MCELE) Commercial SDK

MCELE combines the MCEL formats with the MCLR integration library and a versioned C ABI. Applications can embed a ledger without operating a separate ledger server.

### Commercial SDK capabilities

| Capability | SDK interface |
|---|---|
| Storage and recovery | Local files, synchronized writes, exclusive directory ownership, publication of committed lengths and recovery of uncommitted tails. |
| Retrieval | Direct offsets and bounded forward searches through the ABI. MCLR also supports indexed and reverse queries. Verify signed inclusion separately. |
| Authority management | Dual-signed transitions bind the current and next authorities to a checkpoint boundary and namespace. Offline verification starts at the original trusted public key. |
| Integration | ABI 1.0 exposes 27 entry points, opaque handles and explicit buffer capacities. C++17, C#/.NET 8, Rust, Python, Go and Java bindings share this ABI. |
| Operations | Serialized access per ledger owner, independent ledger instances and optional RCS-256 payload protection with caller-managed keys and nonces. |

### Integration and commercial availability

The public assessment covers the reference implementation. The SDK has its own integration, deployment and release records. The **QRCS Commercial Application Software License (QRCS-CASL)** and the applicable written agreement govern commercial SDK use.

## License and commercial integration

Copyright © 2025–2026 Quantum Resistant Cryptographic Solutions Corporation. All rights reserved. The public implementation is licensed under the [QRCS Public Research and Evaluation License (QRCS-PREL), Version 1.0](License.txt). Public access permits non-commercial evaluation, research and testing under its terms; commercial integration and operational deployment require a separate written agreement with QRCS. QSC is subject to its own applicable license. The Doxygen Awesome stylesheet retains its original MIT notice.

Commercial implementations, SDK distribution and licensing inquiries: [licensing@qrcscorp.ca](mailto:licensing@qrcscorp.ca). Technical and corporate inquiries: [contact@qrcscorp.ca](mailto:contact@qrcscorp.ca). See [QRCS Corporation](https://www.qrcscorp.ca) for product information and [Security Policy](.github/SECURITY.md) for private vulnerability reporting.
