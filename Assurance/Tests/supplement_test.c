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

/*! \file supplement_test.c
 * \brief Noninteractive public ledger API regression tests.
 */

#include "mcel.h"
#include "query.h"
#include "acp.h"
#include "consoleutils.h"
#include "intutils.h"
#include "memutils.h"

/*!
 * \brief Confirm that the public keypair wrapper supplies compatible signing and verification keys.
 * \return True if the signed commitment round trips with the expected lengths.
 * \remarks Uses only local buffers. Erases the owned signing key before return. Run serially.
 */
static bool mceltest_generated_pair(void)
{
	uint8_t sk[MCEL_ASYMMETRIC_SIGNING_KEY_SIZE] = { 0U };
	uint8_t pk[MCEL_ASYMMETRIC_VERIFY_KEY_SIZE] = { 0U };
	uint8_t sm[MCEL_CHECKPOINT_SIGNED_COMMIT_SIZE] = { 0U };
	uint8_t out[MCEL_CHECKPOINT_SIGNED_COMMIT_SIZE] = { 0U };
	const uint8_t commit[MCEL_BLOCK_HASH_SIZE] = { 0x45U };
	size_t smlen;
	size_t outlen;
	bool res;

	smlen = 0U;
	outlen = 0U;
	mcel_generate_keypair(sk, pk);
	res = mcel_checkpoint_sign(sm, &smlen, commit, sk, qsc_acp_generate);
	qsc_memutils_secure_erase(sk, sizeof(sk));

	if (res == true && smlen == sizeof(sm))
	{
		res = mcel_checkpoint_verify(out, &outlen, sm, smlen, pk);
		res = res && outlen == sizeof(commit) && qsc_intutils_are_equal8(out, commit, sizeof(commit));
	}
	else
	{
		res = false;
	}

	return res;
}

/*!
 * \brief Check empty, loaded and copied checkpoint head values.
 * \return False if availability or any copied header or commitment field differs.
 * \remarks The state and both snapshots are local. No shared store is accessed.
 */
static bool mceltest_head_snapshot(void)
{
	mcel_ledger_state state = { 0 };
	mcel_checkpoint_header hdr = { 0 };
	uint8_t digest[MCEL_BLOCK_HASH_SIZE] = { 0U };
	bool res;

	res = (mcel_ledger_get_checkpoint_head(&state, digest, &hdr) == false);
	state.have_head = 1U;
	state.head_header.version = MCEL_CHECKPOINT_VERSION;
	state.head_header.chk_sequence = 18U;
	state.head_header.first_record_seq = 44U;
	state.head_header.record_count = 3U;
	state.head_header.timestamp = 200U;
	state.head_header.keyid[0U] = 9U;
	state.head_commit[MCEL_BLOCK_HASH_SIZE - 1U] = 23U;
	res = res && mcel_ledger_get_checkpoint_head(&state, digest, &hdr);
	res = res && hdr.version == MCEL_CHECKPOINT_VERSION && hdr.chk_sequence == 18U &&
		hdr.first_record_seq == 44U && hdr.record_count == 3U && hdr.timestamp == 200U && hdr.flags == 0U;
	res = res && qsc_intutils_are_equal8(hdr.keyid, state.head_header.keyid, sizeof(hdr.keyid));
	res = res && qsc_intutils_are_equal8(digest, state.head_commit, sizeof(digest));
	state.head_header.keyid[0U] = 10U;
	state.head_commit[MCEL_BLOCK_HASH_SIZE - 1U] = 24U;

	return res && hdr.keyid[0U] == 9U && digest[MCEL_BLOCK_HASH_SIZE - 1U] == 23U;
}

/*!
 * \brief Check checkpoint succession, equal timestamps and required key identity.
 * \return False if a decision or its policy status differs from the contract.
 * \remarks Uses independent local policy and header values. No shared state.
 */
static bool mceltest_head_policy(void)
{
	mcel_policy policy = { 0 };
	mcel_policy_context ctx = { 0 };
	mcel_checkpoint_header next = { 0 };
	mcel_policy_errors err;
	bool res;

	policy.enforce_monotonic_seq = 1U;
	policy.enforce_monotonic_time = 1U;
	policy.enforce_keyid_link = 1U;
	ctx.have_checkpoint = 1U;
	ctx.checkpoint.chk_sequence = 7U;
	ctx.checkpoint.timestamp = 120U;
	ctx.checkpoint.keyid[0U] = 4U;
	next = ctx.checkpoint;
	next.chk_sequence = 8U;
	res = mcel_policy_apply(&err, &policy, &ctx, mcel_policyop_seal_checkpoint, NULL, &next) && err == mcel_policyerr_none;
	next.chk_sequence = 7U;
	res = res && !mcel_policy_apply(&err, &policy, &ctx, mcel_policyop_seal_checkpoint, NULL, &next) && err == mcel_policyerr_sequence_invalid;
	next.chk_sequence = 8U;
	next.timestamp = 119U;
	res = res && !mcel_policy_apply(&err, &policy, &ctx, mcel_policyop_seal_checkpoint, NULL, &next) && err == mcel_policyerr_timestamp_invalid;
	next.timestamp = 121U;
	next.keyid[0U] = 5U;
	res = res && !mcel_policy_apply(&err, &policy, &ctx, mcel_policyop_seal_checkpoint, NULL, &next) && err == mcel_policyerr_keyid_mismatch;

	return res;
}

/*!
 * \brief Count records in an exclusive time window with and without a key filter.
 * \return False on query error or unexpected result cardinality.
 * \remarks The borrowed headers remain valid through both calls. No shared state.
 */
static bool mceltest_query_window(void)
{
	mcel_record_header headers[4U] = { 0 };
	const void* refs[4U];
	mcel_query_filter filter = { 0 };
	size_t count;
	bool res;

	for (size_t i = 0U; i < 4U; ++i)
	{
		headers[i].timestamp = 10U + i;
		headers[i].keyid[0U] = (uint8_t)i;
		refs[i] = &headers[i];
	}

	count = 0U;
	mcel_query_filter_init(&filter);
	filter.afterts = 10U;
	filter.beforets = 13U;
	res = mcel_query_count(&count, refs, 4U, &filter) && count == 2U;
	filter.filterbykeyid = 1U;
	filter.keyid[0U] = 2U;
	res = res && mcel_query_count(&count, refs, 4U, &filter) && count == 1U;

	return res;
}

/*!
 * \brief Invoke all four public API checks sequentially without a console prompt.
 * \return Zero if all checks pass and one on any failed check.
 * \remarks Single-threaded console owner. Does not persist fixtures.
 */
int main(void)
{
	int status;

	status = 0;
	qsc_consoleutils_print_line("QRCS MCEL supplemental regression");
	if (mceltest_generated_pair() == true)
	{
		qsc_consoleutils_print_line("[PASS] Generated signing pair");
	}
	else
	{
		qsc_consoleutils_print_line("[FAIL] Generated signing pair - signing, length or commitment mismatch");
		status = 1;
	}

	if (mceltest_head_snapshot() == true)
	{
		qsc_consoleutils_print_line("[PASS] Checkpoint head snapshot");
	}
	else
	{
		qsc_consoleutils_print_line("[FAIL] Checkpoint head snapshot - availability or copy mismatch");
		status = 1;
	}

	if (mceltest_head_policy() == true)
	{
		qsc_consoleutils_print_line("[PASS] Checkpoint policy");
	}
	else
	{
		qsc_consoleutils_print_line("[FAIL] Checkpoint policy - successor, time or key decision mismatch");
		status = 1;
	}

	if (mceltest_query_window() == true)
	{
		qsc_consoleutils_print_line("[PASS] Time and key query");
	}
	else
	{
		qsc_consoleutils_print_line("[FAIL] Time and key query - expected two window records and one key match");
		status = 1;
	}

	qsc_consoleutils_print_line(status == 0 ? "Summary: four checks passed." : "Summary: regression failed.");

	return status;
}
