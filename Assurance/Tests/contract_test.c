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

/*! \file contract_test.c
 * \brief Single-threaded MCEL provider and consumer contract qualification.
 */
#include "mcel.h"
#include "index.h"
#include "query.h"
#include "merkle.h"
#include "proof.h"
#include "intutils.h"
#include "memutils.h"
#include "acp.h"
#include <stdio.h>

/*! \brief Caller-owned callback observations, used on one thread. */
typedef struct contract_store
{
	size_t calls; /*!< Number of callbacks observed. */
	size_t reject; /*!< One-based call to decline, zero for none. */
	bool ordered; /*!< Locations and framing match the expected sequence. */
	bool record; /*!< Select the record stream instead of checkpoint storage. */
	uint8_t history[MCEL_CHECKPOINT_BUNDLE_ENCODED_SIZE]; /*!< Disposable history copy. */
} contract_store;

/*! \brief Observe one synchronous provider call without retaining borrowed pointers.
 * \param context Exclusive contract_store for this case.
 * \param loc Borrowed location of loclen bytes.
 * \param loclen Location length in bytes.
 * \param data Borrowed object of datalen bytes.
 * \param datalen Encoded object length.
 * \param outpos Optional caller-owned position written on acceptance.
 * \return False on unexpected order, framing mismatch or scheduled refusal.
 */
static bool contract_append(void* context, const uint8_t* loc, size_t loclen, const uint8_t* data, size_t datalen, uint64_t* outpos)
{
	contract_store* store;
	bool res;

	store = (contract_store*)context;
	++store->calls;

	if (store->record)
	{
		store->ordered = store->calls == 1U && loclen == sizeof(MCEL_STORE_LOC_RECORDS) - 1U &&
			qsc_intutils_are_equal8(loc, (const uint8_t*)MCEL_STORE_LOC_RECORDS, loclen) &&
			datalen == MCEL_RECORD_HEADER_ENCODED_SIZE + MCEL_BLOCK_HASH_SIZE + 1U && data[datalen - 1U] == 0xA5U;
	}
	else if (store->calls == 1U)
	{
		store->ordered = loclen == sizeof(MCEL_STORE_LOC_CHECKPOINTS) - 1U &&
			qsc_intutils_are_equal8(loc, (const uint8_t*)MCEL_STORE_LOC_CHECKPOINTS, loclen) && datalen == sizeof(store->history);

		if (store->ordered)
		{
			qsc_memutils_copy(store->history, data, datalen);
		}
	}
	else
	{
		store->ordered = store->ordered && store->calls == 2U && loclen == sizeof(MCEL_STORE_LOC_HEAD) - 1U &&
			qsc_intutils_are_equal8(loc, (const uint8_t*)MCEL_STORE_LOC_HEAD, loclen) && datalen == sizeof(store->history) &&
			qsc_intutils_are_equal8(store->history, data, datalen);
	}

	res = store->ordered && store->calls != store->reject;

	if (res && outpos != NULL)
	{
		*outpos = 77U;
	}

	return res;
}

/*! \brief Observe an overwrite using the same exclusive provider context.
 * \param context Caller-owned contract_store.
 * \param loc Borrowed location of loclen bytes.
 * \param loclen Location length in bytes.
 * \param data Borrowed bundle of datalen bytes.
 * \param datalen Bundle length.
 * \return False on refusal or an out-of-order overwrite.
 */
static bool contract_write(void* context, const uint8_t* loc, size_t loclen, const uint8_t* data, size_t datalen)
{
	contract_store* store;

	store = (contract_store*)context;

	return store->calls == 1U && contract_append(context, loc, loclen, data, datalen, NULL);
}

/*! \brief Exercise one isolated head publication with a fresh disposable key.
 * \param reject One-based callback refusal or zero for success.
 * \param overwrite True to supply a separate overwrite callback.
 * \return True only if storage order, status and in-memory head agree.
 */
static bool contract_publish(size_t reject, bool overwrite)
{
	contract_store store = { 0 };
	mcel_store_callbacks callbacks = { 0 };
	mcel_ledger_state state = { 0 };
	mcel_checkpoint_header header = { 0 };
	uint8_t sk[MCEL_ASYMMETRIC_SIGNING_KEY_SIZE] = { 0 };
	uint8_t pk[MCEL_ASYMMETRIC_VERIFY_KEY_SIZE] = { 0 };
	uint8_t bundle[MCEL_CHECKPOINT_BUNDLE_ENCODED_SIZE] = { 0 };
	uint8_t commit[MCEL_BLOCK_HASH_SIZE] = { 0 };
	uint8_t root[MCEL_BLOCK_HASH_SIZE] = { 1U };
	const uint8_t ns[1U] = { 7U };
	bool res;

	store.reject = reject;
	callbacks.context = &store;
	callbacks.append = contract_append;

	if (overwrite)
	{
		callbacks.write = contract_write;
	}

	header.version = MCEL_CHECKPOINT_VERSION;
	header.chk_sequence = 1U;
	header.record_count = 1U;
	res = mcel_signature_generate_keypair(pk, sk, qsc_acp_generate) &&
		mcel_ledger_initialize(&state, &callbacks, ns, sizeof(ns), pk, bundle, sizeof(bundle));

	if (res)
	{
		bool published;

		published = mcel_ledger_seal_checkpoint(&state, commit, &header, root, sk, bundle, sizeof(bundle), NULL);
		res = store.ordered && store.calls == (reject == 1U ? 1U : 2U);

		if (reject != 0U)
		{
			res = res && !published && state.have_head == 0U;
		}
		else
		{
			res = res && published && state.have_head != 0U && state.head_header.chk_sequence == 1U &&
				qsc_intutils_are_equal8(commit, state.head_commit, sizeof(commit));
		}
	}

	qsc_memutils_secure_erase(sk, sizeof(sk));

	return res;
}

/*! \brief Check record append refusal using local provider state.
 * \return True when the framed record is declined exactly once.
 */
static bool contract_record_test(void)
{
	contract_store store = { 0 };
	mcel_store_callbacks callbacks = { 0 };
	mcel_ledger_state state = { 0 };
	mcel_record_header header = { 0 };
	uint8_t pk[MCEL_ASYMMETRIC_VERIFY_KEY_SIZE] = { 0 };
	uint8_t head[MCEL_CHECKPOINT_BUNDLE_ENCODED_SIZE] = { 0 };
	uint8_t commit[MCEL_BLOCK_HASH_SIZE] = { 0 };
	const uint8_t payload[1U] = { 0xA5U };

	store.reject = 1U;
	store.record = true;
	callbacks.context = &store;
	callbacks.append = contract_append;
	header.version = MCEL_RECORD_VERSION;
	header.payload_len = 1U;

	return mcel_ledger_initialize(&state, &callbacks, payload, sizeof(payload), pk, head, sizeof(head)) &&
		!mcel_ledger_append_record(&state, commit, NULL, &header, payload, sizeof(payload)) &&
		store.ordered && store.calls == 1U && state.have_head == 0U;
}

/*! \brief Verify an isolated history refusal.
 * \return True if the head is never submitted.
 */
static bool contract_history_test(void)
{
	return contract_publish(1U, true);
}

/*! \brief Verify an isolated head overwrite refusal.
 * \return True when history precedes refusal and no head is adopted.
 */
static bool contract_overwrite_test(void)
{
	return contract_publish(2U, true);
}

/*! \brief Verify the isolated append-only head path.
 * \return True if the same bundle reaches both stores and the ledger adopts it.
 */
static bool contract_fallback_test(void)
{
	return contract_publish(0U, false);
}

/*! \brief Evaluate one page of a local secondary index with a repeated key.
 * \param offset Number of qualifying records to skip.
 * \param missing True to select an unused key.
 * \return True if count, total, pagination and index use match the request.
 */
static bool contract_page(uint64_t offset, bool missing)
{
	mcel_index index = { 0 };
	mcel_query_result result = { 0 };
	mcel_query_filter filter = { 0 };
	mcel_record_header headers[5U] = { 0 };
	const void* refs[5U];
	uint8_t key[2U] = { 7U, 9U };
	bool res;

	res = mcel_index_create(&index, 16U, mcel_index_type_secondary);

	for (size_t i = 0U; i < 5U && res; ++i)
	{
		headers[i].type = i == 2U ? 2U : 1U;
		refs[i] = &headers[i];
		res = mcel_index_insert(&index, key, sizeof(key), i);
	}

	if (missing)
	{
		key[0U] = 8U;
	}

	mcel_query_filter_init(&filter);
	filter.searchkey = key;
	filter.searchkeylen = sizeof(key);
	filter.requiredtype = 1U;
	filter.offset = offset;
	filter.limit = 2U;
	res = res && mcel_query_execute(&result, refs, NULL, NULL, 5U, &filter, &index) && result.usedindex != 0U &&
		result.totalmatches == (missing ? 0U : 4U);

	if (missing || offset == 4U)
	{
		res = res && result.count == 0U && result.hasmore == 0U;
	}
	else
	{
		res = res && result.count == 2U && result.hasmore != 0U && result.recpositions != NULL &&
			result.recpositions[0U] != result.recpositions[1U] && result.recpositions[0U] < 5U && result.recpositions[1U] < 5U &&
			headers[result.recpositions[0U]].type == 1U && headers[result.recpositions[1U]].type == 1U;
	}

	mcel_query_result_dispose(&result);
	mcel_index_dispose(&index);

	return res;
}

/*! \brief Check a filtered interior page in a private fixture.
 * \return True for a limited page with more matches.
 */
static bool contract_middle_test(void)
{
	return contract_page(1U, false);
}

/*! \brief Check a private page starting at the match count.
 * \return True for an empty page retaining the match total.
 */
static bool contract_end_test(void)
{
	return contract_page(4U, false);
}

/*! \brief Check an absent secondary key in a private fixture.
 * \return True when an empty lookup succeeds.
 */
static bool contract_missing_test(void)
{
	return contract_page(0U, true);
}

/*! \brief Check exact proof capacity after a short destination on local data.
 * \return True if sizing, serialization and recovered membership agree.
 */
static bool contract_proof_test(void)
{
	mcel_merkle_proof proof = { 0 };
	mcel_merkle_proof decoded = { 0 };
	uint8_t leaves[5U * MCEL_BLOCK_HASH_SIZE] = { 0 };
	uint8_t root[MCEL_BLOCK_HASH_SIZE] = { 0 };
	uint8_t data[MCEL_PROOF_MAX_SERIALIZED_SIZE] = { 0 };
	size_t written;
	bool res;

	for (size_t i = 0U; i < sizeof(leaves); ++i)
	{
		leaves[i] = (uint8_t)i;
	}

	written = 0U;
	res = mcel_merkle_root(root, leaves, 5U) && mcel_proof_generate(&proof, leaves, 5U, 3U, root);

	if (res)
	{
		const size_t need = mcel_proof_serialized_size(proof.pathlength);

		res = need > 1U && need <= sizeof(data) && !mcel_proof_serialize(data, need - 1U, &proof, &written) &&
			mcel_proof_serialize(data, need, &proof, &written) && written == need &&
			mcel_proof_deserialize(&decoded, data, written) && mcel_proof_verify(&decoded, root, 5U);
	}

	mcel_proof_dispose(&decoded);
	mcel_proof_dispose(&proof);

	return res;
}
/*! \brief Report one comparison to the single-threaded console.
 * \param result True if the named comparison succeeded.
 * \param name Borrowed NUL-terminated description of the checked condition.
 * \return One on success, zero on failure.
 */
static unsigned int contract_report(bool result, const char* name)
{
	printf("[%s] %s\n", result ? "PASS" : "FAIL", name);

	return result ? 1U : 0U;
}

/*! \brief Run the eight noninteractive contract cases sequentially.
 * \return Zero only on complete success.
 */
int main(void)
{
	unsigned int count;

	puts("MCEL storage and consumer contract qualification");
	count = contract_report(contract_record_test(), "STORE-01 record refusal and framing");
	count += contract_report(contract_history_test(), "STORE-02 history refusal before publication");
	count += contract_report(contract_overwrite_test(), "STORE-03 overwrite refusal without head adoption");
	count += contract_report(contract_fallback_test(), "STORE-04 append-only head publication");
	count += contract_report(contract_middle_test(), "PAGE-01 filtered interior page");
	count += contract_report(contract_end_test(), "PAGE-02 final offset and retained count");
	count += contract_report(contract_missing_test(), "PAGE-03 empty secondary lookup");
	count += contract_report(contract_proof_test(), "PROOF-01 exact capacity after short buffer");
	printf("%u of 8 contract checks passed\n", count);

	return count == 8U ? 0 : 1;
}
