# Reading the qualification evidence

Each artifact number opens the original result text and its SHA-256 digest. The [job register](jobs.json) maps each record to the GitHub run, job, archive digest, runner, workflow revision and individual checks. Workflow links identify the exact source used by each job.

## Runtime records

| Group | Checks per profile | DILITHIUM | SPHINCSPLUS | Recipe |
|---|---:|---|---|---|
| Native suite | 33 | [17872556207](Evidence/17872556207.json) | [17873020824](Evidence/17873020824.json) | [Workflow](https://github.com/QRCS-CORP/MCEL/blob/0faaa637f15842f11df8cf40e43e2c098c160650/.github/workflows/mcel-assurance.yml) |
| Signing, head, policy and query | 4 | [17889701832](Evidence/17889701832.json) | [17889403710](Evidence/17889403710.json) | [Workflow](https://github.com/QRCS-CORP/MCEL/blob/bfeb72bea92fe5abeafab24a5b8ac9c4197f99e9/.github/workflows/mcel-supplement.yml) |
| Wire formats and policy contexts | 6 | [17936973400](Evidence/17936973400.json) | [17936662222](Evidence/17936662222.json) | [Workflow](https://github.com/QRCS-CORP/MCEL/blob/d521f551399d8ad60783e365c23e0a2c6a1cf88b/.github/workflows/mcel-wire.yml) |
| Storage, pagination and proofs | 8 | [17943135149](Evidence/17943135149.json) | [17942284408](Evidence/17942284408.json) | [Workflow](https://github.com/QRCS-CORP/MCEL/blob/f7ee9b7760b037906f88a23519248689eaca207e/.github/workflows/mcel-contract.yml) |
| Instrumented native and supplemental groups | 37 | [17893039515](Evidence/17893039515.json) | [17893009658](Evidence/17893009658.json) | [Workflow](https://github.com/QRCS-CORP/MCEL/blob/ca37ca3473ea478dd797ed389cba9285511584f6/.github/workflows/mcel-runtime.yml) |
| Instrumented wire and contract groups | 14 | [17943022431](Evidence/17943022431.json) | [17942503706](Evidence/17942503706.json) | [Workflow](https://github.com/QRCS-CORP/MCEL/blob/3948818f63532a4039d679551caf5875b2af40fe/.github/workflows/mcel-sanitizers.yml) |
| Instrumented allocation, limit and provider checks | 8 | [17952983315](Evidence/17952983315.json) | [17953625582](Evidence/17953625582.json) | [Workflow](https://github.com/QRCS-CORP/MCEL/blob/084f7c7a672f1f3f594ba4fb3fdfacaa23d095d9/.github/workflows/mcel-residual.yml) |
| Instrumented offline exchange and API checks | 7 | [17955409300](Evidence/17955409300.json) | [17956805396](Evidence/17956805396.json) | [Workflow](https://github.com/QRCS-CORP/MCEL/blob/355b56e549990439fda6c1f315f0cdc8a7c98041/.github/workflows/mcel-public-qualification.yml) |
| Instrumented coverage checks | 27 | [17994268812](Evidence/17994268812.json) | [17994741975](Evidence/17994741975.json) | [Workflow](https://github.com/QRCS-CORP/MCEL/blob/1f385c52ed01d4078fabfc8eef84e24747005b0d/.github/workflows/mcel-coverage-delta.yml) |
| Instrumented release API checks | 56 | [18001790304](Evidence/18001790304.json) | [18000214334](Evidence/18000214334.json) | [Workflow](https://github.com/QRCS-CORP/MCEL/blob/85985864e2f0defcc86381979e3bd42f50045c06/.github/workflows/mcel-final-01.yml) |

The first four rows identify 51 groups. The instrumented sets of 37 and 14 cover exactly those groups. The four other instrumented sets add 8, 7, 27 and 56 groups respectively. Both profiles use the same 149 group names, for 298 observations across the two profiles.

The native DILITHIUM record also contains the independent Appendix A comparison. Its nine outputs cover plaintext, ciphertext, one record, two Merkle roots, a block, two checkpoints and an anchor. The four wire checks compare record, block, checkpoint and anchor bytes. The two CTX checks cover independent policy histories and payload rules.

The contract records separate callback outcomes, pagination and proof handling. ALLOC-01 through ALLOC-06 exercise recovery and ordering after allocation refusal. POLICY-01 checks the final successor and cursor exhaustion. KEY-01 checks native key-buffer cleanup when the substitute provider refuses a request.

EX-01 through EX-04 cover the producer and verifier processes. KEY-02 checks the selected adapter’s refusal status. LABEL-01 checks the borrowed domain name and PAGE-04 checks reverse scanning and disposal. The COV-01 through COV-27 records include each case description and the observed result.

API-01 through API-56 check status returns and boundary conditions in optimized release builds. The checks cover all seven production units and retain the documented application preconditions. Each release API record includes the ordered results, case descriptions and a map of branch outcomes. The map measures the combined effect of the 56 groups in that profile.

## Coverage by translation unit

The final LLVM exports agree for both profiles. Each fraction is covered over measured. The production boundary contains the seven MCEL translation units. Test fixtures and QSC sources are outside these totals.

| Source | Functions | Lines | Branch outcomes |
|---|---:|---:|---:|
| anchor.c | 4/4 | 150/150 | 68/70 |
| domain.c | 2/2 | 25/25 | 10/10 |
| index.c | 11/11 | 372/376 | 142/160 |
| mcel.c | 35/35 | 1,072/1,072 | 553/590 |
| merkle.c | 7/7 | 272/285 | 102/114 |
| proof.c | 8/8 | 370/385 | 164/172 |
| query.c | 8/8 | 309/320 | 139/154 |
| **Total** | **75/75** | **2,570/2,613** | **1,178/1,270** |

The release API jobs used the retained profile counters to reproduce the prior LLVM measurements. The production build commands and source mappings matched in each profile. Merging each profile’s new counters once added 21 covered lines and 251 branch outcomes. All 251 mapped outcomes were reached.

The 90% branch target applies to each profile across the seven units. The individual figures for `index.c` and `merkle.c` are 88.75% and 89.47% respectively. All outcomes remain in the totals. Follow `prior_coverage_artifact` in [jobs.json](jobs.json) to trace each merge and use [coverage.json](coverage.json) for the final measurements.

## Common evidence

| Method | Result | Reproduction source |
|---|---|---|
| Tamarin 1.10.0 with Maude 3.1 | [Solver output](Evidence/17872706069.json) | [Checkpoint model](../Formal/MCEL.spthy) and [workflow](https://github.com/QRCS-CORP/MCEL/blob/591839a8ba4b7a4a939b303a30283789f2fe69a3/.github/workflows/mcel-assurance.yml) |
| CBMC 6.6.0 | [Size assertions](Evidence/17952669947.json) | [Size workflow](https://github.com/QRCS-CORP/MCEL/blob/084f7c7a672f1f3f594ba4fb3fdfacaa23d095d9/.github/workflows/mcel-residual.yml) |
| CBMC 6.6.0 | [Ledger assertions](Evidence/17956815243.json) | [Ledger workflow](https://github.com/QRCS-CORP/MCEL/blob/355b56e549990439fda6c1f315f0cdc8a7c98041/.github/workflows/mcel-public-qualification.yml) |
| Clang 18.1.3 | [Index diagnostics and translation unit hashes](Evidence/17956740678.json) | [Index workflow](https://github.com/QRCS-CORP/MCEL/blob/355b56e549990439fda6c1f315f0cdc8a7c98041/.github/workflows/mcel-public-qualification.yml) |

Both CBMC jobs used a 64-bit target, an unwind bound of two and unwinding assertions. SIZE-01 through SIZE-04 cover block, rotation payload, proof path and anchor reference lengths. ORDER-01 checks immediate ordering, COUNT-01 checks the witness length conversion and OWN-01 checks query disposal. The three MODEL guards check the assumptions used by the ledger harness. Only the seven named product assertions count toward the result.

## Supporting records

The [CodeQL inventory](Evidence/17956291380.json) preserves the six analyses from the [original run](https://github.com/QRCS-CORP/MCEL/actions/runs/51436235565). The [H-04 control](Evidence/17955389385.json) detected the intended unused variable in a synthetic fixture. These [two supporting jobs](https://github.com/QRCS-CORP/MCEL/blob/355b56e549990439fda6c1f315f0cdc8a7c98041/.github/workflows/mcel-public-qualification.yml) contribute no functional groups or additional product scans.

## Platform provenance

[Six CTest records](platforms.json) contain the original LastTest.log text, source revisions and job links. Linux and Windows results come from the four completed native jobs at the assessed revision. The two macOS results come from the compatible revision identified in the report. These platform records confirm native behaviour and add no groups to the runtime count.

## Check a record

From the Assurance directory, verify the package manifest first. To verify the individual log bytes, decode each JSON text field as UTF-8 without changing line endings. This example checks every published text member, including the Windows records.

```sh
sha256sum -c SHA256SUMS
python3 - <<'PYTHON'
import hashlib
import json
from pathlib import Path

records = json.loads(Path("Results/platforms.json").read_text(encoding="utf-8"))
records.extend(json.loads(path.read_text(encoding="utf-8"))
               for path in Path("Results/Evidence").glob("*.json"))
for record in records:
    for name, item in record["members"].items():
        if hashlib.sha256(item["text"].encode("utf-8")).hexdigest() != item["sha256"]:
            raise SystemExit(f"Digest mismatch in {name}")
print(f"Verified member hashes in {len(records)} records")
PYTHON
```

A member digest covers the original file bytes. The archive digest covers the entire GitHub ZIP, including files outside the published selection. The package manifest covers the files in this distribution.

[Return to the assurance report](../README.md)
