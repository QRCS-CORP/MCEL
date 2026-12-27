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

The first four rows cover 51 distinct groups. The two sanitizer rows cover those same groups in sets of 37 and 14. The last row adds eight groups executed directly under instrumentation. For each profile the union contains 59 groups. The two profiles account for 118 group executions under instrumentation.

The native DILITHIUM record also contains the independent Appendix A comparison. Its nine outputs cover plaintext, ciphertext, one record, two Merkle roots, a block, two checkpoints and an anchor. The four wire checks compare record, block, checkpoint and anchor bytes. The two CTX checks cover independent policy histories and payload rules.

The contract records separate callback outcomes, pagination and proof handling. ALLOC-01 through ALLOC-06 exercise recovery and ordering after allocation refusal. POLICY-01 checks the final successor and cursor exhaustion. KEY-01 checks native key-buffer cleanup when the substitute provider refuses a request.

## Coverage by translation unit

The final LLVM exports agree for both profiles. Each fraction is covered over measured. The production boundary contains the seven MCEL translation units. Test fixtures and QSC sources are outside these totals.

| Source | Functions | Lines | Branch outcomes |
|---|---:|---:|---:|
| anchor.c | 4/4 | 150/150 | 41/70 |
| domain.c | 2/2 | 21/25 | 6/10 |
| index.c | 11/11 | 367/376 | 114/160 |
| mcel.c | 35/35 | 998/1072 | 351/590 |
| merkle.c | 7/7 | 257/285 | 70/114 |
| proof.c | 8/8 | 351/385 | 117/172 |
| query.c | 8/8 | 305/320 | 124/154 |
| **Total** | **75/75** | **2,449/2,613** | **823/1,270** |

The final two records in the runtime table contain the cumulative reports for their respective profiles. Each profile merges its earlier counters with the eight additional checks. Use [coverage.json](coverage.json) for the target calculation. Adding counts from successive exports would count covered paths more than once.

## Common evidence

| Method | Result | Reproduction source |
|---|---|---|
| Tamarin 1.10.0 with Maude 3.1 | [Solver output](Evidence/17872706069.json) | [Checkpoint model](../Formal/MCEL.spthy) and [workflow](https://github.com/QRCS-CORP/MCEL/blob/591839a8ba4b7a4a939b303a30283789f2fe69a3/.github/workflows/mcel-assurance.yml) |
| CBMC 6.6.0 | [Assertion verdicts](Evidence/17952669947.json) | [64-bit job](https://github.com/QRCS-CORP/MCEL/blob/084f7c7a672f1f3f594ba4fb3fdfacaa23d095d9/.github/workflows/mcel-residual.yml) |

CBMC used a 64-bit target, an unwind bound of two and unwinding assertions. SIZE-01 covers the block length, SIZE-02 the rotation payload, SIZE-03 the proof path and SIZE-04 the anchor reference. The common release formulas count once across the two profiles.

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
