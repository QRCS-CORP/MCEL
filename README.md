# MCEL: Merkle-Chained Evidence Ledger

[![Build](https://github.com/QRCS-CORP/MCEL/actions/workflows/build.yml/badge.svg?branch=main)](https://github.com/QRCS-CORP/MCEL/actions/workflows/build.yml)
[![CodeQL](https://github.com/QRCS-CORP/MCEL/actions/workflows/codeql-analysis.yml/badge.svg)](https://github.com/QRCS-CORP/MCEL/actions/workflows/codeql-analysis.yml)
[![CodeFactor](https://www.codefactor.io/repository/github/qrcs-corp/mcel/badge)](https://www.codefactor.io/repository/github/qrcs-corp/mcel)
[![Platforms](https://img.shields.io/badge/platforms-Linux%20|%20macOS%20|%20Windows-blue)](#platforms-and-qualification)
[![Security Policy](https://img.shields.io/badge/security-policy-blue)](https://github.com/QRCS-CORP/MCEL/security/policy)
[![License: QRCS-PREL](https://img.shields.io/badge/License-QRCS%20PREL-blue.svg)](https://github.com/QRCS-CORP/MCEL/blob/main/License.txt)
[![Language](https://img.shields.io/static/v1?label=Language&message=C%2011&color=blue)](#build-and-test)
[![GitHub release](https://img.shields.io/github/v/release/QRCS-CORP/MCEL)](https://github.com/QRCS-CORP/MCEL/releases)
[![GitHub Last Commit](https://img.shields.io/github/last-commit/QRCS-CORP/MCEL.svg)](https://github.com/QRCS-CORP/MCEL/commits/main)
[![Custom: Standard](https://img.shields.io/static/v1?label=Security%20Standard&message=MISRA%20Target&color=blue)](https://misra.org.uk/)
[![Custom: Target](https://img.shields.io/static/v1?label=Target%20Industry&message=Communications&color=brightgreen)](#applications)

**A general-purpose cryptographic evidence ledger for independently verifiable event history.**

MCEL transforms application records into canonical commitments, aggregates ordered record commitments in Merkle trees, and authenticates successive checkpoints using post-quantum signatures. A relying party can validate selected evidence and continuity with a trusted historical boundary without contacting the originating application or trusting its storage provider.

The public C reference library is intended for cryptographic review, research, interoperability testing and evaluation. **MCEL Extended (MCELE)** is the separately licensed commercial SDK, providing durable local storage, recovery, search, authenticated signing-authority transitions, an ABI and language bindings.

## Documentation

| Publication | Description |
|---|---|
| [MCEL Executive Summary](docs/pdf/mcel_summary.pdf) | Architecture, application opportunities and engineering assurance |
| [MCEL Technical Specification](docs/pdf/mcel_specification.pdf) | Revision 1.2: canonical encodings, commitment domains, verification and interoperability |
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

The construction does not require a consensus network, a prescribed database or a transport protocol. Application-selected storage callbacks supply persistence, while application policy governs event admission, sequence allocation, block composition, time and retention. Optional native indexing, query and policy interfaces facilitate integration without changing the cryptographic artifacts.

## Cryptographic design and verification

- cSHAKE-256 commitment domains distinguish plaintext and ciphertext payloads, records, Merkle nodes, blocks, checkpoints and anchors.
- The reference checkpoint bundle is signed under the configured QSC signature profile. The native implementation retains the historical Dilithium and SPHINCS+ configuration identifiers; use the actual selected QSC parameters and signed-message encoding.
- Ordered inclusion proofs use authenticated root and leaf count. The duplicate-last tree rule means that a root alone does not uniquely bind the count.
- Full-leaf consistency witnesses establish prefix relationships between nested leaf vectors. Signed checkpoint links establish continuity between independently composed blocks.
- Optional RCS authenticated payload protection binds the stored ciphertext bytes; keys, nonce uniqueness and associated data are application responsibilities.

A verified opening binds the bytes, position and history actually committed. Authenticate the initial verification key, expected count and retained checkpoint boundary independently. The application establishes event provenance, authorization, clock policy and witness authenticity. A valid signature does not imply that every source event was recorded or that a supplied head is the newest one. The companion formal analysis states the precise assumptions and reductions.

## Applications

- Enterprise security and identity: privileged operations, access decisions and authorization history.
- Software supply chain: build inputs, artifact digests, release approvals and provenance.
- Digital evidence custody: acquisition, transfer and independent disclosure.
- Industrial and institutional audit: configuration, maintenance and regulated operational history.
- AI execution accountability: identity, capability, authorization and observed execution receipts.

## Repository layout

```text
Source/MCEL/       Public C library and headers
Source/MCELTest/   Native regression suite
Source/MCEL.sln   Visual Studio solution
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

By default the standalone build retrieves QSC at the public commit recorded in `CMakeLists.txt`. Set `MCEL_QSC_GIT_TAG` explicitly to evaluate another revision. This is a compatibility configuration, not a claim that the public revision is byte-identical to the December 2026 qualification snapshot. The enclosing application may instead supply its own `qsc` CMake target; MCEL reuses it without compiling a duplicate dependency. The exported native target is `mcel`.

### Build against an existing QSC source tree

```sh
cmake -S . -B build-local -DCMAKE_BUILD_TYPE=Release \
  -DQSC_ROOT=/absolute/path/to/QSC/Source/QSC \
  -DMCEL_PROFILE=DILITHIUM
cmake --build build-local --config Release --parallel
ctest --test-dir build-local -C Release --no-tests=error --output-on-failure --verbose
```

`QSC_ROOT` is the directory containing `qsccommon.h`, not necessarily the repository root. For an exact qualification reproduction, use the authorized source snapshot matching `cmake/QSC-SNAPSHOT-SHA256.txt` and add `-DMCEL_VERIFY_QSC_SNAPSHOT=ON`. The manifest covers the original 345 immediate files including the recorded project metadata. Preserve the original file bytes and names. A different QSC checkout must be qualified separately.

For the alternate profile, set `-DMCEL_PROFILE=SPHINCSPLUS` and use a fresh build directory. All participating native objects must use compatible signature parameters and ISA compiler flags. These configurations are compile-time variants, not runtime CPU dispatch. Use `-DMCEL_BUILD_TESTS=OFF` for a library-only build; tests default to enabled in a standalone configuration and disabled when embedded as a subproject. MCEL compiler warnings are errors by default; `MCEL_STRICT_WARNINGS` may be set to `OFF` for compatibility diagnostics without disabling warning reporting.

### Visual Studio

Open `Source/MCEL.sln` in Visual Studio 2022. The solution expects the separate QSC project at `../QSC/QSC/QSC.vcxproj` relative to the solution directory (that is, `QSC/QSC/QSC.vcxproj` from the repository root). Place or configure the matching QSC checkout accordingly. Alternatively use the CMake build with `-G "Visual Studio 17 2022" -A x64` and the explicit `QSC_ROOT` directory. Windows execution remains a qualification gate.

### Test reporting

CTest invokes the native regression application noninteractively. It prints a descriptive header, individual `[PASS]` or `[FAIL]` lines, and a summary. The process returns nonzero if a test fails. For an optional interactive close prompt, run the built executable with `--interactive` (or set it in Visual Studio's Debugging / Command Arguments). Never pass this option to automated runners.

## Platforms and qualification

The public reference implementation has passed Linux x64 native regression testing using the identified QSC snapshot and both supplied signature profiles. Historical qualification also covers GCC compile-time accelerated builds, Clang scalar builds and the documented sanitizer and parser tests. See the technical specification and formal analysis for scope and reproducibility.

The repository CI defines Linux, macOS and Windows compatibility builds for both profiles. A configured runner is not a completed qualification. Windows/MSVC, native ARM64 and pinned UDIF runtime integration remain open; commercial SDK-specific qualification is maintained separately. No certification or production release approval is asserted by this public evaluation distribution.

## License and commercial integration

Copyright © 2025–2026 Quantum Resistant Cryptographic Solutions Corporation. All rights reserved. The public implementation is licensed under the [QRCS Public Research and Evaluation License (QRCS-PREL), Version 1.0](License.txt). Public access permits non-commercial evaluation, research and testing under its terms; commercial integration and operational deployment require a separate written agreement with QRCS. QSC is subject to its own applicable license. The Doxygen Awesome stylesheet retains its original MIT notice.

Commercial implementations, SDK distribution and licensing inquiries: [licensing@qrcscorp.ca](mailto:licensing@qrcscorp.ca). Technical and corporate inquiries: [contact@qrcscorp.ca](mailto:contact@qrcscorp.ca). See [QRCS Corporation](https://www.qrcscorp.ca) for product information and [Security Policy](.github/SECURITY.md) for private vulnerability reporting.
