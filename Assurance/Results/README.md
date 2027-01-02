# MCEL qualification results

**Both DILITHIUM and SPHINCSPLUS passed 149 distinct functional groups.** The tests followed records from commitment through block sealing and signed publication to offline verification. They also checked how the public C implementation responds to incomplete input, refused writes and resource limits.

[Assurance assessment](../README.md) · [Job register](jobs.json) · [Coverage](#coverage-by-translation-unit) · [Native platforms](#platform-provenance) · [Archive verification](#archive-verification)

## Runtime records

Each row identifies the checks in one job per profile. The number in a profile column opens an extract with the observations and their SHA-256 digests. The workflow identifies the harness and build settings at the executed revision. The [original archives](Archives/) retain the complete outputs.

For example, open the **Storage, pagination and proofs** row and read `contract.log`. The `STORE-03` check refused an overwrite and verified that the ledger did not adopt the new head. The `PROOF-01` check supplied a short buffer, then retried with the exact required capacity. Both passed in each profile.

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

**Counting the results.** Each profile records 200 group occurrences. The first four rows contain 51 groups. The instrumented sets of 37 and 14 repeat those same groups. The last four sets add 8, 7, 27 and 56 new groups. Removing the 51 repeats leaves **149 distinct groups per profile**. Both profiles use the same names, so the 400 occurrences represent 298 distinct combinations of profile and group. The separate platform jobs add no new group names.

### What the checks exercised

The 33 native groups exercised record commitments, block sealing, checkpoints, inclusion and consistency proofs, index changes, queries and recovery. The checks also covered invalid proof directions, record length and the integrity of a previously known head. The four supplemental groups covered a generated signing pair, a saved checkpoint head, checkpoint policy and a query by time and key.

The native DILITHIUM record also contains the independent Appendix A comparison. Its nine outputs cover plaintext, ciphertext, one record, two Merkle roots, a block, two checkpoints and an anchor. The four wire checks compare record, block, checkpoint and anchor bytes. The two CTX checks cover independent policy histories and payload rules.

The contract records separate callback outcomes, pagination and proof handling. ALLOC-01 through ALLOC-06 exercise recovery and ordering after allocation refusal. POLICY-01 checks the final successor and cursor exhaustion. KEY-01 checks native key-buffer cleanup when the substitute provider refuses a request.

EX-01 through EX-04 cover the producer and verifier processes. KEY-02 checks the selected adapter’s refusal status. LABEL-01 checks the borrowed domain name and PAGE-04 checks reverse scanning and disposal. The COV-01 through COV-27 records include each case description and the observed result.

API-01 through API-56 check status returns and boundary conditions in optimized release builds. The checks cover all seven production units and retain the documented application preconditions. Each release API record includes the ordered results, case descriptions and a map of branch outcomes. The map measures the combined effect of the 56 groups in that profile.

## Coverage by translation unit

**Both profiles met the aggregate targets.** Each reached 98.35% of lines against a 95% target and 92.76% of branch outcomes against a 90% target. Each fraction below shows the count reached over the count measured. The two profiles produced the same totals. The production boundary contains the seven MCEL translation units. Test fixtures and QSC sources are outside these totals.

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

The aggregate leaves 43 lines and 92 branch outcomes unobserved per profile. The index and Merkle units fell below 90% branch coverage individually. The acceptance threshold applies to the combined production code.

The release API jobs used the retained profile counters to reproduce the prior LLVM measurements. The production build commands and source mappings matched in each profile. Merging each profile’s new counters once added 21 covered lines and 251 branch outcomes. All 251 mapped outcomes were reached.

The 90% branch target applies to each profile across the seven units. The individual figures for `index.c` and `merkle.c` are 88.75% and 89.47% respectively. All outcomes remain in the totals. Follow `prior_coverage_artifact` in [jobs.json](jobs.json) to trace each merge and use [coverage.json](coverage.json) for the final measurements.

### Cumulative counts

The two profiles produced the same counts at each step. Each row gives the running totals for one profile. The instrumented reruns of earlier groups do not add a second copy of those groups.

| Last input added | Functions | Lines | Branch outcomes |
|---|---:|---:|---:|
| Native suite | 73 | 2,313 | 745 |
| Signing, head, policy and query | 75 | 2,358 | 774 |
| Wire formats and policy contexts | 75 | 2,364 | 784 |
| Storage, pagination and proofs | 75 | 2,434 | 807 |
| Allocation, limits and provider checks | 75 | 2,449 | 823 |
| Offline exchange and API checks | 75 | 2,510 | 846 |
| Additional coverage groups | 75 | 2,549 | 927 |
| Release API checks | 75 | 2,570 | 1,178 |

The [coverage history](coverage.json) records the digest of each LLVM export. For each of the fourteen merges, the archived `replay.json` matches the previous archive’s `coverage.json` byte for byte. Each `baseline.txt` identifies that previous archive and its SHA-256 digest. The job register now includes all fourteen predecessor links.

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

[Six CTest records](platforms.json) contain the original LastTest.log text, source revisions and job links. The [assessed run](https://github.com/QRCS-CORP/MCEL/actions/runs/51436235642) completed the four Linux and Windows jobs. Its two cancelled macOS jobs contribute no results. The two measured macOS ARM64 results come from [run 51434873282](https://github.com/QRCS-CORP/MCEL/actions/runs/51434873282) at the matching source revision shown in the report. These platform records confirm native behaviour and add no groups to the runtime count.

## Conclusion

The retained jobs support the [owner’s scoped decision](../index.json). The six platform records confirm where the 33 native groups ran. The broader instrumented results apply to the measured Linux builds. The [two remaining requirements](../README.md#requirements-for-full-qualification) concern the planned fuzzing workloads and timing and binary evidence.

## Archive verification

On 28 December 2026 the review matched all 32 selected jobs to their successful GitHub job records across 13 runs. The job IDs, revisions, archive IDs and archive digests matched. The 26 job archives contain 358 members listed in their internal manifests, plus the 26 manifests. The six platform archives each contain one CTest log. The package preserves all 390 entries and provides 177 text members directly in JSON.

The [catalogue](../index.json) records the archive byte count by artifact ID. The 32 archives occupy 5,560,415 bytes in total. All selected jobs belong to attempt 1 of their recorded runs.

Run these commands from the Assurance directory with Git line endings preserved. The first command checks the package. The Python example checks each original archive, all internal manifests, the selected text and the coverage history. It reads archives in place.

```sh
sha256sum -c SHA256SUMS
python3 - <<'PYTHON'
import hashlib
import json
import zipfile
from pathlib import Path

def digest(data):
    return hashlib.sha256(data).hexdigest()

def read(path):
    return json.loads(Path(path).read_bytes())

def check(condition, label):
    if not condition:
        raise SystemExit(f"Mismatch in {label}")

jobs = read("Results/jobs.json")
records = jobs + read("Results/platforms.json")
archives = {row["artifact"]: row for row in records}
check(len(records) == len(archives) == 32, "archive count")
members = 0
for row in records:
    path = Path(row["archive"])
    check(digest(path.read_bytes()) == row["archive_sha256"], path)
    record = read(row["evidence"]) if "evidence" in row else row
    with zipfile.ZipFile(path) as archive:
        if "evidence" in row:
            lines = archive.read("SHA256SUMS").decode().splitlines()
            check(len(lines) + 1 == len(archive.namelist()), path)
            for line in lines:
                expected, name = line.split(maxsplit=1)
                check(digest(archive.read(name.removeprefix("./"))) == expected, name)
        for name, item in record["members"].items():
            data = archive.read(name)
            check(data == item["text"].encode() and digest(data) == item["sha256"], name)
            members += 1
check(members == 177, "text member count")

coverage = read("Results/coverage.json")
for profile, history in coverage["history"].items():
    check(len(history) == 8, profile)
    previous = None
    for step in history:
        row = archives[step["artifact"]]
        check(row["profile"] == profile, profile)
        with zipfile.ZipFile(row["archive"]) as archive:
            export = archive.read("coverage.json")
            check(digest(export) == step["coverage_sha256"], row["id"])
            totals = json.loads(export)["data"][0]["totals"]
            for metric in ("functions", "lines", "branches"):
                check(totals[metric]["covered"] == step[metric], metric)
            if previous is not None:
                prior = archives[row["prior_coverage_artifact"]]
                check(prior["artifact"] == previous["artifact"], row["id"])
                baseline = archive.read("baseline.txt").decode().split()
                check(baseline == [str(prior["artifact"]), prior["archive_sha256"]], row["id"])
                check(digest(archive.read("replay.json")) == step["replay_sha256"]
                      == previous["coverage_sha256"], row["id"])
        previous = step
    check(previous["artifact"] == coverage["profiles"][profile], profile)
print(f"Verified {len(records)} archives, {members} text members and both coverage histories")
PYTHON
```

[Return to the assurance report](../README.md)
