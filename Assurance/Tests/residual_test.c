/* 2025-2026 Quantum Resistant Cryptographic Solutions Corporation
 * All Rights Reserved.
 *
 * NOTICE:
 * This software and all accompanying materials are the exclusive property of
 * Quantum Resistant Cryptographic Solutions Corporation (QRCS). The intellectual
 * and technical concepts contained herein are proprietary to QRCS and are
 * protected under applicable Canadian, U.S., and international copyright,
 * patent, and trade secret laws.
 *
 * CRYPTOGRAPHIC ALGORITHMS AND IMPLEMENTATIONS:
 * - This software includes implementations of cryptographic primitives and
 *   algorithms that are standardized or in the public domain, such as AES
 *   and SHA-3, which are not proprietary to QRCS.
 * - This software also includes cryptographic primitives, constructions, and
 *   algorithms designed by QRCS, including but not limited to RCS, SCB, CSX, QMAC, and
 *   related components, which are proprietary to QRCS.
 * - All source code, implementations, protocol compositions, optimizations,
 *   parameter selections, and engineering work contained in this software are
 *   original works of QRCS and are protected under this license.
 *
 * LICENSE AND USE RESTRICTIONS:
 * - This software is licensed under the Quantum Resistant Cryptographic Solutions
 *   Public Research and Evaluation License (QRCS-PREL), 2025-2026.
 * - Permission is granted solely for non-commercial evaluation, academic research,
 *   cryptographic analysis, interoperability testing, and feasibility assessment.
 * - Commercial use, production deployment, commercial redistribution, or
 *   integration into products or services is strictly prohibited without a
 *   separate written license agreement executed with QRCS.
 * - Licensing and authorized distribution are solely at the discretion of QRCS.
 *
 * EXPERIMENTAL CRYPTOGRAPHY NOTICE:
 * Portions of this software may include experimental, novel, or evolving
 * cryptographic designs. Use of this software is entirely at the user's risk.
 *
 * DISCLAIMER:
 * THIS SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO WARRANTIES OF MERCHANTABILITY, FITNESS
 * FOR A PARTICULAR PURPOSE, SECURITY, OR NON-INFRINGEMENT. QRCS DISCLAIMS ALL
 * LIABILITY FOR ANY DIRECT, INDIRECT, INCIDENTAL, OR CONSEQUENTIAL DAMAGES
 * ARISING FROM THE USE OR MISUSE OF THIS SOFTWARE.
 *
 * FULL LICENSE:
 * This software is subject to the Quantum Resistant Cryptographic Solutions
 * Public Research and Evaluation License (QRCS-PREL), 2025-2026. The complete license terms
 * are provided in the accompanying LICENSE file or at https://www.qrcscorp.ca.
 *
 * Written by: John G. Underhill
 * Contact: contact@qrcscorp.ca
 */

/*! \file residual_test.c
 * \brief Single-threaded MCEL allocation, pagination and policy contracts.
 * \details The Linux test linker redirects only calls to the allocation entry point.
 * Each refusal is armed for one allocation and explicitly disarmed before cleanup.
 */
#include "mcel.h"
#include "index.h"
#include "query.h"
#include "memutils.h"
#include <stdio.h>

/*! \brief Number of instrumented calls until one refusal. Zero disables refusal. */
static size_t remaining;
/*! \brief Records whether the requested allocation was refused. */
static bool refused;

/*! \brief Forward to the original QSC allocator via the test linker.
 * \param length Requested byte count.
 * \return Caller-owned allocation freed by qsc_memutils_alloc_free, or NULL on failure.
 */
extern void* __real_qsc_memutils_malloc(size_t length);

/*! \brief Apply a single refusal in this serial test process.
 * \param length Requested byte count.
 * \return NULL for refusal or allocation failure, otherwise caller-owned QSC storage.
 */
void* __wrap_qsc_memutils_malloc(size_t length)
{
	if (remaining != 0U)
	{
		--remaining;

		if (remaining == 0U)
		{
			refused = true;

			return NULL;
		}
	}

	return __real_qsc_memutils_malloc(length);
}

/*! \brief Arm a refusal for the current test only.
 * \param ordinal One-based allocation number within the selected call.
 */
static void residual_arm(size_t ordinal)
{
	refused = false;
	remaining = ordinal;
}

/*! \brief Disarm before cleanup and require an observed failure.
 * \param succeeded Return status of the selected operation.
 * \return True only for the expected refusal with a failed operation.
 */
static bool residual_failed(bool succeeded)
{
	remaining = 0U;

	return refused && !succeeded;
}

/*! \brief Check initialization recovery with a fresh local index.
 * \return True if the refused creation leaves no buckets and retry succeeds.
 */
static bool residual_create_test(void)
{
	mcel_index idx = { 0 };
	bool res;

	residual_arm(1U);
	res = residual_failed(mcel_index_create(&idx, 16U, mcel_index_type_primary));
	res = res && idx.buckets == NULL && mcel_index_create(&idx, 16U, mcel_index_type_primary);
	mcel_index_dispose(&idx);

	return res;
}

/*! \brief Refuse one insertion allocation and verify ownership on recovery.
 * \param ordinal One for the entry or two for its private key copy.
 * \return True if the failed insertion is absent and retry yields one position.
 */
static bool residual_insert(size_t ordinal)
{
	mcel_index idx = { 0 };
	const uint8_t key[2U] = { 1U, 5U };
	uint64_t* positions;
	size_t count;
	bool res;

	positions = NULL;
	count = 0U;
	res = mcel_index_create(&idx, 16U, mcel_index_type_primary);

	if (res)
	{
		residual_arm(ordinal);
		res = residual_failed(mcel_index_insert(&idx, key, sizeof(key), 19U));
		res = res && idx.entrycount == 0U && mcel_index_insert(&idx, key, sizeof(key), 19U) &&
			mcel_index_lookup(&idx, key, sizeof(key), &positions, &count) && count == 1U &&
			positions != NULL && positions[0U] == 19U;
	}

	if (positions != NULL)
	{
		qsc_memutils_alloc_free(positions);
	}

	mcel_index_dispose(&idx);

	return res;
}

/*! \brief Test recovery when the entry allocation is refused.
 * \return True on verified recovery.
 */
static bool residual_entry_test(void)
{
	return residual_insert(1U);
}

/*! \brief Test recovery when the copied index key allocation is refused.
 * \return True on verified recovery.
 */
static bool residual_key_test(void)
{
	return residual_insert(2U);
}

/*! \brief Check a failed indexed query followed by a clean retry.
 * \param ordinal One selects candidate allocation, two selects filtered positions.
 * \return True if no partial page escapes and the retry yields position zero.
 */
static bool residual_lookup(size_t ordinal)
{
	mcel_index idx = { 0 };
	mcel_record_header hdr = { 0 };
	const void* refs[1U] = { &hdr };
	mcel_query_result page = { 0 };
	mcel_query_filter filter = { 0 };
	uint8_t key[1U] = { 7U };
	bool res;

	filter.searchkey = key;
	filter.searchkeylen = sizeof(key);
	res = mcel_index_create(&idx, 16U, mcel_index_type_secondary) && mcel_index_insert(&idx, key, sizeof(key), 0U);

	if (res)
	{
		residual_arm(ordinal);
		res = residual_failed(mcel_query_execute(&page, refs, NULL, NULL, 1U, &filter, &idx));
		res = res && page.recpositions == NULL && page.count == 0U &&
			mcel_query_execute(&page, refs, NULL, NULL, 1U, &filter, &idx) && page.count == 1U &&
			page.usedindex != 0U && page.recpositions != NULL && page.recpositions[0U] == 0U;
	}

	mcel_query_result_dispose(&page);
	mcel_index_dispose(&idx);

	return res;
}

/*! \brief Test refused candidate storage.
 * \return True if the indexed query can recover.
 */
static bool residual_candidate_test(void)
{
	return residual_lookup(1U);
}

/*! \brief Test refused filtered result storage.
 * \return True if the indexed query can recover.
 */
static bool residual_result_test(void)
{
	return residual_lookup(2U);
}

/*! \brief Exercise query scan fallback after a refused output allocation.
 * \return True when retry selects only the requested type in ledger order.
 */
static bool residual_scan_test(void)
{
	mcel_index idx = { 0 };
	mcel_record_header list[3U] = { 0 };
	const void* refs[3U] = { &list[0U], &list[1U], &list[2U] };
	mcel_query_result page = { 0 };
	mcel_query_filter filter = { 0 };
	bool res;

	list[0U].type = 2U;
	list[1U].type = 1U;
	list[2U].type = 2U;
	filter.requiredtype = 2U;
	res = mcel_index_create(&idx, 16U, mcel_index_type_secondary);

	if (res)
	{
		residual_arm(1U);
		res = residual_failed(mcel_query_execute(&page, refs, NULL, NULL, 3U, &filter, &idx));
		res = res && page.recpositions == NULL && page.count == 0U &&
			mcel_query_execute(&page, refs, NULL, NULL, 3U, &filter, &idx) && page.usedindex == 0U &&
			page.count == 2U && page.recpositions != NULL && page.recpositions[0U] == 0U && page.recpositions[1U] == 2U;
	}

	mcel_query_result_dispose(&page);
	mcel_index_dispose(&idx);

	return res;
}

/*! \brief Check the final permitted checkpoint and the exhausted local policy cursor.
 * \return True on acceptance of the last successor and explicit exhaustion status thereafter.
 */
static bool residual_counter_test(void)
{
	mcel_policy policy = { 0 };
	mcel_policy_context ctx = { 0 };
	mcel_checkpoint_header next = { 0 };
	mcel_policy_errors err;
	bool res;

	policy.enforce_monotonic_seq = 1U;
	ctx.have_checkpoint = 1U;
	ctx.checkpoint.chk_sequence = UINT64_MAX - 1U;
	next.chk_sequence = UINT64_MAX;
	res = mcel_policy_apply(&err, &policy, &ctx, mcel_policyop_seal_checkpoint, NULL, &next) && err == mcel_policyerr_none;
	ctx.checkpoint.chk_sequence = UINT64_MAX;
	next.chk_sequence = 0U;
	res = res && !mcel_policy_apply(&err, &policy, &ctx, mcel_policyop_seal_checkpoint, NULL, &next) &&
		err == mcel_policyerr_sequence_invalid && ctx.checkpoint.chk_sequence == UINT64_MAX;

	return res;
}

/*! \brief Report a single named contract.
 * \param pass True for the expected postcondition.
 * \param label Borrowed constant description valid through the call.
 * \return One for success or zero for failure.
 */
static unsigned int residual_report(bool pass, const char* label)
{
	printf("[%s] %s\n", pass ? "PASS" : "FAIL", label);

	return pass ? 1U : 0U;
}

/*! \brief Run the isolated serial cases without console input.
 * \return Zero only if all seven contract groups pass.
 */
int main(void)
{
	unsigned int count;

	puts("MCEL allocation and policy qualification");
	count = residual_report(residual_create_test(), "ALLOC-01 bucket initialization recovery");
	count += residual_report(residual_entry_test(), "ALLOC-02 entry refusal and single retry");
	count += residual_report(residual_key_test(), "ALLOC-03 key copy rollback and retry");
	count += residual_report(residual_candidate_test(), "ALLOC-04 candidate lookup recovery");
	count += residual_report(residual_result_test(), "ALLOC-05 filtered page recovery");
	count += residual_report(residual_scan_test(), "ALLOC-06 fallback scan recovery and ordering");
	count += residual_report(residual_counter_test(), "POLICY-01 final successor and exhausted cursor");
	printf("%u of 7 residual checks passed\n", count);

	return count == 7U ? 0 : 1;
}
