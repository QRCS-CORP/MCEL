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

/*! \file coverage_delta.c
 * \brief Serial public API contracts for the two Linux release profiles.
 * \details Only disposable objects are used. Allocation controls are process-local
 * and require exclusive access. The two redirects exist only in this test binary.
 */
#include "anchor.h"
#include "domain.h"
#include "index.h"
#include "mcel.h"
#include "merkle.h"
#include "proof.h"
#include "query.h"
#include "memutils.h"
#include <stdio.h>

/*! \brief One-based remaining malloc calls before refusal, zero when disabled. */
static size_t malloc_count;
/*! \brief One-based remaining calloc calls before refusal, zero when disabled. */
static size_t calloc_count;
/*! \brief Set by the serial allocation control after a requested refusal. */
static bool declined;

/*! \brief Forward an unmodified allocation through the Linux test linker.
 * \param length Nonzero allocation size in bytes.
 * \return Owned QSC storage or NULL on failure. Release with qsc_memutils_alloc_free.
 */
extern void* __real_qsc_memutils_malloc(size_t length);

/*! \brief Forward an unmodified zeroed allocation through the Linux test linker.
 * \param count Nonzero element count.
 * \param length Nonzero element size in bytes.
 * \return Owned zeroed QSC storage or NULL on failure. Release with qsc_memutils_alloc_free.
 */
extern void* __real_qsc_memutils_calloc(size_t count, size_t length);

/*! \brief Decline the selected serial allocation once.
 * \param length Nonzero allocation size in bytes.
 * \return Owned QSC storage or NULL on refusal or failure. Use qsc_memutils_alloc_free.
 */
void* __wrap_qsc_memutils_malloc(size_t length)
{
	if (malloc_count != 0U)
	{
		--malloc_count;

		if (malloc_count == 0U)
		{
			declined = true;

			return NULL;
		}
	}

	return __real_qsc_memutils_malloc(length);
}

/*! \brief Decline the selected serial zeroed allocation once.
 * \param count Nonzero element count.
 * \param length Nonzero element size in bytes.
 * \return Owned QSC storage or NULL on refusal or failure. Use qsc_memutils_alloc_free.
 */
void* __wrap_qsc_memutils_calloc(size_t count, size_t length)
{
	if (calloc_count != 0U)
	{
		--calloc_count;

		if (calloc_count == 0U)
		{
			declined = true;

			return NULL;
		}
	}

	return __real_qsc_memutils_calloc(count, length);
}

/*! \brief Arm one allocator for one call in the serial fixture.
 * \param ordinary One-based malloc ordinal or zero.
 * \param zeroed One-based calloc ordinal or zero. Exactly one ordinal must be nonzero.
 */
static void delta_arm(size_t ordinary, size_t zeroed)
{
	declined = false;
	malloc_count = ordinary;
	calloc_count = zeroed;
}

/*! \brief Restore both allocation paths before cleanup.
 * \param success Status returned by the observed API.
 * \return True only when a real refusal occurred and the API reported failure.
 */
static bool delta_declined(bool success)
{
	malloc_count = 0U;
	calloc_count = 0U;

	return declined && !success;
}

/*! \brief Check selective anchor lengths and validation without borrowed outputs.
 * \return True when the stated contract holds for the local fixture.
 */
static bool delta_anchor_views_test(void)
{
	const uint8_t data[] = { MCEL_ANCHOR_REFERENCE_VERSION, 0U, 2U, 0U, 0U, 1U, 0U, 2U, 4U, 5U, 6U };
	uint16_t chainlen = 0U;
	uint16_t reflen = 0U;

	return mcel_anchor_reference_verify(NULL, NULL, NULL, &chainlen, NULL, &reflen, data, sizeof(data)) &&
		chainlen == 1U && reflen == 2U &&
		mcel_anchor_reference_verify(NULL, NULL, NULL, NULL, NULL, NULL, data, sizeof(data));
}

/*! \brief Check anchor capacity and reserved field status.
 * \return True when the stated contract holds for the local fixture.
 */
static bool delta_anchor_capacity_test(void)
{
	const uint8_t chain[1U] = { 3U };
	const uint8_t ref[2U] = { 7U, 8U };
	uint8_t data[MCEL_ANCHOR_REFERENCE_HEADER_SIZE + 3U] = { 0U };
	mcel_anchor_reference anchor = { 0 };
	bool res;

	anchor.version = MCEL_ANCHOR_REFERENCE_VERSION;
	anchor.chain_id = chain;
	anchor.chain_id_len = 1U;
	anchor.reference = ref;
	anchor.reference_len = 2U;
	res = !mcel_anchor_reference_encode(data, sizeof(data) - 1U, &anchor);
	anchor.reserved = 1U;

	return res && !mcel_anchor_reference_encode(data, sizeof(data), &anchor);
}

/*! \brief Check anchor header length, version, reserved byte and nonempty field rules.
 * \return True when the stated contract holds for the local fixture.
 */
static bool delta_anchor_fields_test(void)
{
	uint8_t data[] = { MCEL_ANCHOR_REFERENCE_VERSION, 0U, 2U, 0U, 0U, 1U, 0U, 1U, 5U, 6U };
	bool res;

	res = !mcel_anchor_reference_verify(NULL, NULL, NULL, NULL, NULL, NULL, data, MCEL_ANCHOR_REFERENCE_HEADER_SIZE - 1U);
	data[0U] = 0U;
	res = res && !mcel_anchor_reference_verify(NULL, NULL, NULL, NULL, NULL, NULL, data, sizeof(data));
	data[0U] = MCEL_ANCHOR_REFERENCE_VERSION;
	data[3U] = 1U;
	res = res && !mcel_anchor_reference_verify(NULL, NULL, NULL, NULL, NULL, NULL, data, sizeof(data));
	data[3U] = 0U;
	data[5U] = 0U;
	res = res && !mcel_anchor_reference_verify(NULL, NULL, NULL, NULL, NULL, NULL, data, sizeof(data) - 1U);
	data[5U] = 1U;
	data[7U] = 0U;

	return res && !mcel_anchor_reference_verify(NULL, NULL, NULL, NULL, NULL, NULL, data, sizeof(data) - 1U);
}

/*! \brief Check anchor workspace refusal propagation.
 * \return True when the stated contract holds for the local fixture.
 */
static bool delta_anchor_storage_test(void)
{
	const uint8_t commit[MCEL_BLOCK_HASH_SIZE] = { 0U };
	const uint8_t ref[1U] = { 1U };
	uint8_t output[MCEL_ANCHOR_HASH_SIZE] = { 0U };

	delta_arm(1U, 0U);

	return delta_declined(mcel_anchor_commit(output, commit, ref, sizeof(ref)));
}

/*! \brief Check domain upper bound fallback and sentinel status.
 * \return True when the stated contract holds for the local fixture.
 */
static bool delta_domain_bounds_test(void)
{
	const uint8_t msg[1U] = { 0U };
	uint8_t output[MCEL_DOMAIN_HASH_SIZE] = { 0U };
	const mcel_domain_types past = (mcel_domain_types)MCEL_DOMAIN_STRING_DEPTH;

	return mcel_domain_to_name(past) == mcel_domain_to_name(mcel_domain_none) &&
		!mcel_domain_hash_message(output, mcel_domain_none, msg, sizeof(msg)) &&
		!mcel_merkle_root_hash(output, mcel_domain_none) && !mcel_merkle_root_hash(output, past);
}

/*! \brief Check distinct prefix keys in the same primary bucket and exact position ownership.
 * \return True when the stated contract holds for the local fixture.
 */
static bool delta_index_lengths_test(void)
{
	mcel_index index = { 0 };
	const uint8_t key[2U] = { 1U, 0U };
	uint64_t* positions = NULL;
	size_t count = 0U;
	bool res;

	res = mcel_index_create(&index, 4U, mcel_index_type_primary);

	if (res == true)
	{
		res = mcel_index_insert(&index, key, 1U, 21U) && mcel_index_insert(&index, key, 2U, 22U) &&
			mcel_index_lookup(&index, key, 1U, &positions, &count) && count == 1U &&
			positions != NULL && positions[0U] == 21U;

		if (positions != NULL)
		{
			qsc_memutils_alloc_free(positions);
		}

		mcel_index_dispose(&index);
	}

	return res;
}

/*! \brief Check preservation of the existing entry on resize refusal.
 * \return True when the stated contract holds for the local fixture.
 */
static bool delta_index_resize_test(void)
{
	mcel_index index = { 0 };
	const uint8_t key[2U] = { 1U, 2U };
	uint64_t* positions = NULL;
	size_t count = 0U;
	bool res;

	res = mcel_index_create(&index, 1U, mcel_index_type_primary);

	if (res == true)
	{
		res = mcel_index_insert(&index, key, 1U, 13U);

		if (res == true)
		{
			delta_arm(1U, 0U);
			res = delta_declined(mcel_index_insert(&index, key + 1U, 1U, 14U)) &&
				index.bucketcount == 1U && index.entrycount == 1U &&
				mcel_index_lookup(&index, key, 1U, &positions, &count) && count == 1U &&
				positions != NULL && positions[0U] == 13U;
		}

		if (positions != NULL)
		{
			qsc_memutils_alloc_free(positions);
		}

		mcel_index_dispose(&index);
	}

	return res;
}

/*! \brief Check flag-only fallback and unlimited reverse scan with an optional index.
 * \return True when the stated contract holds for the local fixture.
 */
static bool delta_filter_fallback_test(void)
{
	mcel_query_filter filter = { 0 };
	mcel_query_result result = { 0 };
	mcel_record_header first = { 0 };
	mcel_record_header last = { 0 };
	const void* headers[2U] = { &first, &last };
	mcel_index index = { 0 };
	bool res;

	last.flags = 1U;
	filter.requiredflags = 1U;
	filter.reverseorder = 1U;
	res = mcel_index_create(&index, 4U, mcel_index_type_secondary);

	if (res == true)
	{
		res = mcel_query_execute(&result, headers, NULL, NULL, 2U, &filter, &index) &&
			result.usedindex == 0U && result.count == 1U && result.recpositions != NULL &&
			result.recpositions[0U] == 1U && result.hasmore == 0U;
		mcel_query_result_dispose(&result);
		filter.requiredflags = 0U;
		res = res && mcel_query_execute(&result, headers, NULL, NULL, 2U, &filter, &index) &&
			result.count == 2U && result.recpositions != NULL && result.recpositions[0U] == 1U &&
			result.recpositions[1U] == 0U && result.hasmore == 0U;
		mcel_query_result_dispose(&result);
		mcel_index_dispose(&index);
	}

	return res;
}

/*! \brief Check indexed positions restricted to the supplied record window.
 * \return True when the stated contract holds for the local fixture.
 */
static bool delta_query_window_test(void)
{
	mcel_query_filter filter = { 0 };
	mcel_query_result result = { 0 };
	mcel_record_header record = { 0 };
	const void* headers[1U] = { &record };
	uint8_t key[1U] = { 4U };
	mcel_index index = { 0 };
	bool res;

	filter.searchkey = key;
	filter.searchkeylen = sizeof(key);
	res = mcel_index_create(&index, 4U, mcel_index_type_secondary);

	if (res == true)
	{
		res = mcel_index_insert(&index, key, sizeof(key), 0U) && mcel_index_insert(&index, key, sizeof(key), 1U) &&
			mcel_query_execute(&result, headers, NULL, NULL, 1U, &filter, &index) && result.usedindex == 1U &&
			result.totalmatches == 1U && result.count == 1U && result.recpositions != NULL && result.recpositions[0U] == 0U;
		mcel_query_result_dispose(&result);
		mcel_index_dispose(&index);
	}

	return res;
}

/*! \brief Check first record and checkpoint policy with unknown history.
 * \return True when the stated contract holds for the local fixture.
 */
static bool delta_initial_policy_test(void)
{
	mcel_policy policy = { 0 };
	mcel_policy_context ctx = { 0 };
	mcel_policy_errors err;
	mcel_record_header record = { 0 };
	mcel_checkpoint_header checkpoint = { 0 };
	bool res;

	record.sequence = 9U;
	record.timestamp = 10U;
	checkpoint.chk_sequence = 7U;
	checkpoint.timestamp = 10U;
	checkpoint.keyid[0U] = 1U;
	policy.enforce_monotonic_seq = 1U;
	policy.enforce_monotonic_time = 1U;
	policy.enforce_keyid_link = 1U;
	res = mcel_policy_apply(&err, &policy, &ctx, mcel_policyop_append_record, &record, NULL) && err == mcel_policyerr_none;
	res = res && mcel_policy_apply(&err, &policy, &ctx, mcel_policyop_seal_checkpoint, NULL, &checkpoint) && err == mcel_policyerr_none;
	policy.enforce_monotonic_seq = 0U;
	ctx.have_checkpoint = 1U;
	ctx.checkpoint = checkpoint;

	return res && mcel_policy_apply(&err, &policy, &ctx, mcel_policyop_seal_checkpoint, NULL, &checkpoint) &&
		err == mcel_policyerr_none && ctx.last_record_sequence == 0U && ctx.last_record_timestamp == 0U;
}

/*! \brief Check record type outside the configured policy mask width.
 * \return True when the stated contract holds for the local fixture.
 */
static bool delta_type_mask_test(void)
{
	mcel_policy policy = { 0 };
	mcel_policy_context ctx = { 0 };
	mcel_policy_errors err;
	mcel_record_header record = { 0 };

	policy.allowed_record_mask = UINT32_MAX;
	record.type = 32U;

	return !mcel_policy_apply(&err, &policy, &ctx, mcel_policyop_append_record, &record, NULL) &&
		err == mcel_policyerr_record_type_denied;
}

/*! \brief Check block and checkpoint serialization capacity status.
 * \return True when the stated contract holds for the local fixture.
 */
static bool delta_encoder_capacity_test(void)
{
	const uint8_t root[MCEL_BLOCK_HASH_SIZE] = { 0U };
	const uint8_t prior[MCEL_BLOCK_HASH_SIZE] = { 0U };
	const uint8_t leaf[MCEL_BLOCK_HASH_SIZE] = { 0U };
	const uint8_t signedbytes[MCEL_CHECKPOINT_SIGNED_COMMIT_SIZE] = { 0U };
	uint8_t output[MCEL_CHECKPOINT_BUNDLE_ENCODED_SIZE] = { 0U };
	mcel_block_header block = { 0 };
	mcel_checkpoint_header head = { 0 };

	block.record_count = 1U;
	head.record_count = 1U;

	return !mcel_block_encode(output, MCEL_BLOCK_ENCODED_FIXED_SIZE, &block, root, prior, leaf, 1U) &&
		!mcel_checkpoint_bundle_encode(output, sizeof(output) - 1U, &head, root, prior, signedbytes, sizeof(signedbytes));
}

/*! \brief Check rotation record capacity before header publication.
 * \return True when the stated contract holds for the local fixture.
 */
static bool delta_rotation_capacity_test(void)
{
	mcel_record_header record = { 0 };
	const uint8_t id[MCEL_CHECKPOINT_KEYID_SIZE] = { 0U };
	const uint8_t key[MCEL_ASYMMETRIC_VERIFY_KEY_SIZE] = { 0U };
	uint8_t payload[MCEL_KEYROTATE_PAYLOAD_KEY_SIZE] = { 0U };

	return mcel_keyrotate_record_create(&record, payload, sizeof(payload) - 1U, 1U, 0U, id, key, sizeof(key)) == 0U;
}

/*! \brief Check unrepresentable byte count and over-depth size requests on x64.
 * \return True when the stated contract holds for the local fixture.
 */
static bool delta_tree_sizes_test(void)
{
	const size_t count = SIZE_MAX / MCEL_MERKLE_HASH_SIZE + 1U;

	return mcel_merkle_consistency_proof_size(1U, count) == 0U &&
		mcel_merkle_proof_size((size_t)UINT32_MAX + 2U) == 0U &&
		mcel_proof_serialized_size(MCEL_MERKLE_PROOF_HASHES_MAX + 1U) == 0U;
}

/*! \brief Check membership and consistency buffer capacity status.
 * \return True when the stated contract holds for the local fixture.
 */
static bool delta_tree_capacity_test(void)
{
	const uint8_t leaves[2U * MCEL_BLOCK_HASH_SIZE] = { 1U };
	const uint8_t root[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t path[MCEL_BLOCK_HASH_SIZE] = { 0U };

	return !mcel_merkle_prove_member(path, sizeof(path) - 1U, leaves, 2U, 0U) &&
		!mcel_merkle_member_verify(root, leaves, path, sizeof(path) - 1U, 2U, 0U) &&
		!mcel_checkpoint_prove_consistency(path, sizeof(path), leaves, 1U, 2U);
}

/*! \brief Check empty tree result under the documented node domain.
 * \return True when the stated contract holds for the local fixture.
 */
static bool delta_empty_tree_test(void)
{
	uint8_t root[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t expected[MCEL_BLOCK_HASH_SIZE] = { 0U };

	return mcel_merkle_root(root, NULL, 0U) && mcel_merkle_root_hash(expected, mcel_domain_node) &&
		qsc_memutils_are_equal(root, expected, sizeof(root));
}

/*! \brief Check root workspace refusal at both allocation levels.
 * \return True when the stated contract holds for the local fixture.
 */
static bool delta_root_workspace_test(void)
{
	const uint8_t leaves[2U * MCEL_BLOCK_HASH_SIZE] = { 1U };
	uint8_t root[MCEL_BLOCK_HASH_SIZE] = { 0U };
	bool first;
	bool next;

	delta_arm(1U, 0U);
	first = delta_declined(mcel_merkle_root(root, leaves, 2U));
	delta_arm(2U, 0U);
	next = delta_declined(mcel_merkle_root(root, leaves, 2U));

	return first && next;
}

/*! \brief Check membership workspace refusal before and after leaf copy.
 * \return True when the stated contract holds for the local fixture.
 */
static bool delta_member_workspace_test(void)
{
	const uint8_t leaves[2U * MCEL_BLOCK_HASH_SIZE] = { 1U };
	uint8_t path[MCEL_BLOCK_HASH_SIZE] = { 0U };
	bool first;
	bool next;

	delta_arm(1U, 0U);
	first = delta_declined(mcel_merkle_prove_member(path, sizeof(path), leaves, 2U, 1U));
	delta_arm(2U, 0U);
	next = delta_declined(mcel_merkle_prove_member(path, sizeof(path), leaves, 2U, 1U));

	return first && next;
}

/*! \brief Check proof header extent, version, position and count consistency.
 * \return True when the stated contract holds for the local fixture.
 */
static bool delta_proof_framing_test(void)
{
	uint8_t data[MCEL_PROOF_HEADER_SIZE] = { 0U };
	mcel_merkle_proof proof = { 0 };
	bool res;

	res = !mcel_proof_deserialize(&proof, data, sizeof(data) - 1U);
	res = res && !mcel_proof_deserialize(&proof, data, sizeof(data));
	data[0U] = MCEL_PROOF_VERSION;
	data[1U] = MCEL_MERKLE_PROOF_HASHES_MAX + 1U;
	res = res && !mcel_proof_deserialize(&proof, data, sizeof(data));
	data[1U] = 0U;
	res = res && !mcel_proof_deserialize(&proof, data, sizeof(data));
	/* Count two requires a nonempty path in the fixed-width proof format. */
	data[17U] = 2U;
	res = res && !mcel_proof_deserialize(&proof, data, sizeof(data));
	mcel_proof_dispose(&proof);

	return res;
}

/*! \brief Observe one workspace refusal during construction of a two-leaf path.
 * \param ordinary One-based malloc ordinal or zero for the calloc path.
 * \param zeroed One-based calloc ordinal or zero for the malloc path.
 * \return True on observed refusal and release of all owned arrays. Serial use only.
 */
static bool delta_build_refusal(size_t ordinary, size_t zeroed)
{
	const uint8_t leaves[2U * MCEL_BLOCK_HASH_SIZE] = { 1U };
	uint8_t root[MCEL_BLOCK_HASH_SIZE] = { 0U };
	mcel_merkle_proof proof = { 0 };
	bool res;

	res = mcel_merkle_root(root, leaves, 2U);

	if (res == true)
	{
		delta_arm(ordinary, zeroed);
		res = delta_declined(mcel_proof_generate(&proof, leaves, 2U, 0U, root));
		res = res && proof.pathhashes == NULL && proof.pathdirections == NULL && proof.pathlength == 0U;
		mcel_proof_dispose(&proof);
	}

	return res;
}

/*! \brief Check proof path table and direction allocation cleanup.
 * \return True when the stated contract holds for the local fixture.
 */
static bool delta_proof_arrays_test(void)
{
	return delta_build_refusal(0U, 1U) && delta_build_refusal(1U, 0U);
}

/*! \brief Check proof level table and level count allocation cleanup.
 * \return True when the stated contract holds for the local fixture.
 */
static bool delta_proof_levels_test(void)
{
	return delta_build_refusal(0U, 2U) && delta_build_refusal(2U, 0U);
}

/*! \brief Check proof leaf, parent and sibling allocation cleanup.
 * \return True when the stated contract holds for the local fixture.
 */
static bool delta_proof_nodes_test(void)
{
	return delta_build_refusal(3U, 0U) && delta_build_refusal(4U, 0U) && delta_build_refusal(5U, 0U);
}

/*! \brief Observe one allocation refusal while reading a structurally complete path.
 * \param ordinary One-based malloc ordinal or zero for the calloc path.
 * \param zeroed One-based calloc ordinal or zero for the malloc path.
 * \return True on reported failure and released array ownership. Serial use only.
 */
static bool delta_read_refusal(size_t ordinary, size_t zeroed)
{
	uint8_t data[MCEL_PROOF_HEADER_SIZE + MCEL_BLOCK_HASH_SIZE + 1U] = { 0U };
	mcel_merkle_proof proof = { 0 };
	bool res;

	data[0U] = MCEL_PROOF_VERSION;
	data[1U] = 1U;
	data[17U] = 2U;
	delta_arm(ordinary, zeroed);
	res = delta_declined(mcel_proof_deserialize(&proof, data, sizeof(data)));
	res = res && proof.pathhashes == NULL && proof.pathdirections == NULL && proof.pathlength == 0U;
	mcel_proof_dispose(&proof);

	return res;
}

/*! \brief Check deserialized path ownership at each allocation boundary.
 * \return True when the stated contract holds for the local fixture.
 */
static bool delta_proof_read_test(void)
{
	return delta_read_refusal(0U, 1U) && delta_read_refusal(1U, 0U) && delta_read_refusal(2U, 0U);
}

/*! \brief Return no index keys for the single borrowed record in the serial fixture.
 * \param header Borrowed header, unused.
 * \param payload Optional borrowed bytes, unused.
 * \param length Payload size in bytes.
 * \param keys Receives NULL. No ownership transfers.
 * \param lengths Receives NULL. No ownership transfers.
 * \return Zero keys.
 */
static size_t delta_no_keys(const void* header, const uint8_t* payload, size_t length, uint8_t*** keys, size_t** lengths)
{
	(void)header;
	(void)payload;
	(void)length;
	*keys = NULL;
	*lengths = NULL;

	return 0U;
}

/*! \brief Check temporary verification storage versus in-place rebuild refusal.
 * \return True when the stated contract holds for the local fixture.
 */
static bool delta_index_rebuild_test(void)
{
	mcel_record_header record = { 0 };
	const void* headers[1U] = { &record };
	mcel_index index = { 0 };
	bool res;

	res = mcel_index_create(&index, 4U, mcel_index_type_secondary);

	if (res == true)
	{
		delta_arm(1U, 0U);
		res = delta_declined(mcel_index_verify(&index, headers, NULL, NULL, 1U, delta_no_keys));
		res = res && index.buckets != NULL && index.bucketcount == 4U;

		if (res == true)
		{
			delta_arm(1U, 0U);
			res = delta_declined(mcel_index_rebuild(&index, headers, NULL, NULL, 1U, delta_no_keys));
			res = res && index.buckets == NULL && index.entrycount == 0U;
		}

		mcel_index_dispose(&index);
	}

	return res;
}

/*! \brief Count unexpected appends in a serial fixture without storing any data.
 * \param context Borrowed pointer to a size_t counter.
 * \param loc Borrowed location, unused.
 * \param loclen Location size in bytes.
 * \param data Borrowed bytes, unused.
 * \param datalen Size in bytes.
 * \param outpos Optional position output, unchanged on failure.
 * \return False for every call.
 */
static bool delta_append(void* context, const uint8_t* loc, size_t loclen, const uint8_t* data, size_t datalen, uint64_t* outpos)
{
	size_t* calls = (size_t*)context;

	(void)loc;
	(void)loclen;
	(void)data;
	(void)datalen;
	(void)outpos;
	++(*calls);

	return false;
}

/*! \brief Check record workspace refusal before append.
 * \return True when the stated contract holds for the local fixture.
 */
static bool delta_record_workspace_test(void)
{
	mcel_ledger_state state = { 0 };
	mcel_record_header record = { 0 };
	uint8_t commit[MCEL_BLOCK_HASH_SIZE] = { 0U };
	const uint8_t data[1U] = { 2U };
	size_t calls = 0U;

	record.payload_len = 1U;
	state.store.context = &calls;
	state.store.append = delta_append;
	delta_arm(1U, 0U);

	return delta_declined(mcel_ledger_append_record(&state, commit, NULL, &record, data, sizeof(data))) && calls == 0U;
}

/*! \brief Check block capacity and workspace refusal before append.
 * \return True when the stated contract holds for the local fixture.
 */
static bool delta_block_workspace_test(void)
{
	mcel_ledger_state state = { 0 };
	mcel_block_header block = { 0 };
	uint8_t root[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t commit[MCEL_BLOCK_HASH_SIZE] = { 0U };
	const uint8_t leaf[MCEL_BLOCK_HASH_SIZE] = { 1U };
	uint8_t data[MCEL_BLOCK_ENCODED_FIXED_SIZE + MCEL_BLOCK_HASH_SIZE] = { 0U };
	size_t calls = 0U;
	bool res;

	block.record_count = 1U;
	state.store.context = &calls;
	state.store.append = delta_append;
	res = !mcel_ledger_seal_block(&state, root, commit, &block, leaf, 1U, data, sizeof(data) - 1U, NULL);
	delta_arm(1U, 0U);

	return delta_declined(mcel_ledger_seal_block(&state, root, commit, &block, leaf, 1U, data, sizeof(data), NULL)) &&
		res && calls == 0U;
}

/*! \brief Report the configured checkpoint extent without reading storage.
 * \param context Borrowed local call counter for one serial invocation.
 * \param loc Borrowed location bytes, unused.
 * \param loclen Location byte count, unused.
 * \param outlen Receives the configured checkpoint size in bytes.
 * \return True after setting the extent.
 */
static bool delta_extent(void* context, const uint8_t* loc, size_t loclen, uint64_t* outlen)
{
	size_t* calls = (size_t*)context;

	(void)loc;
	(void)loclen;
	++(*calls);
	*outlen = MCEL_CHECKPOINT_BUNDLE_ENCODED_SIZE;

	return true;
}

/*! \brief Count an unexpected read without writing caller memory.
 * \param context Borrowed serial call counter.
 * \param loc Borrowed location bytes, unused.
 * \param loclen Location byte count.
 * \param data Borrowed output buffer, unchanged.
 * \param datalen Capacity in bytes.
 * \param outread Receives zero bytes.
 * \return False for every call.
 */
static bool delta_read(void* context, const uint8_t* loc, size_t loclen, uint8_t* data, size_t datalen, size_t* outread)
{
	size_t* calls = (size_t*)context;

	(void)loc;
	(void)loclen;
	(void)data;
	(void)datalen;
	++(*calls);
	*outread = 0U;

	return false;
}

/*! \brief Check stored head size checked before any read.
 * \return True when the stated contract holds for the local fixture.
 */
static bool delta_head_capacity_test(void)
{
	mcel_ledger_state state = { 0 };
	mcel_store_callbacks store = { 0 };
	const uint8_t nsid[1U] = { 3U };
	const uint8_t publickey[MCEL_ASYMMETRIC_VERIFY_KEY_SIZE] = { 0U };
	uint8_t head[MCEL_CHECKPOINT_BUNDLE_ENCODED_SIZE] = { 0U };
	size_t calls = 0U;

	store.context = &calls;
	store.size = delta_extent;
	store.read = delta_read;

	return !mcel_ledger_initialize(&state, &store, nsid, sizeof(nsid), publickey, head, sizeof(head) - 1U) &&
		calls == 1U && state.have_head == 0U;
}

/*! \brief Run each supplemental contract once in the foreground.
 * \return Zero only when all named contracts pass. No interactive input is required.
 */
int main(void)
{
	unsigned int passed = 0U;

	puts("QRCS MCEL public API coverage qualification");

	if (delta_anchor_views_test() == true)
	{
		puts("[PASS] COV-01 selective anchor lengths and validation without borrowed outputs");
		++passed;
	}
	else
	{
		puts("[FAIL] COV-01 unexpected result for selective anchor lengths and validation without borrowed outputs");
	}

	if (delta_anchor_capacity_test() == true)
	{
		puts("[PASS] COV-02 anchor capacity and reserved field status");
		++passed;
	}
	else
	{
		puts("[FAIL] COV-02 unexpected result for anchor capacity and reserved field status");
	}

	if (delta_anchor_fields_test() == true)
	{
		puts("[PASS] COV-03 anchor header length, version, reserved byte and nonempty field rules");
		++passed;
	}
	else
	{
		puts("[FAIL] COV-03 unexpected result for anchor header length, version, reserved byte and nonempty field rules");
	}

	if (delta_anchor_storage_test() == true)
	{
		puts("[PASS] COV-04 anchor workspace refusal propagation");
		++passed;
	}
	else
	{
		puts("[FAIL] COV-04 unexpected result for anchor workspace refusal propagation");
	}

	if (delta_domain_bounds_test() == true)
	{
		puts("[PASS] COV-05 domain upper bound fallback and sentinel status");
		++passed;
	}
	else
	{
		puts("[FAIL] COV-05 unexpected result for domain upper bound fallback and sentinel status");
	}

	if (delta_index_lengths_test() == true)
	{
		puts("[PASS] COV-06 distinct prefix keys in the same primary bucket and exact position ownership");
		++passed;
	}
	else
	{
		puts("[FAIL] COV-06 unexpected result for distinct prefix keys in the same primary bucket and exact position ownership");
	}

	if (delta_index_resize_test() == true)
	{
		puts("[PASS] COV-07 preservation of the existing entry on resize refusal");
		++passed;
	}
	else
	{
		puts("[FAIL] COV-07 unexpected result for preservation of the existing entry on resize refusal");
	}

	if (delta_filter_fallback_test() == true)
	{
		puts("[PASS] COV-08 flag-only fallback and unlimited reverse scan with an optional index");
		++passed;
	}
	else
	{
		puts("[FAIL] COV-08 unexpected result for flag-only fallback and unlimited reverse scan with an optional index");
	}

	if (delta_query_window_test() == true)
	{
		puts("[PASS] COV-09 indexed positions restricted to the supplied record window");
		++passed;
	}
	else
	{
		puts("[FAIL] COV-09 unexpected result for indexed positions restricted to the supplied record window");
	}

	if (delta_initial_policy_test() == true)
	{
		puts("[PASS] COV-10 first record and checkpoint policy with unknown history");
		++passed;
	}
	else
	{
		puts("[FAIL] COV-10 unexpected result for first record and checkpoint policy with unknown history");
	}

	if (delta_type_mask_test() == true)
	{
		puts("[PASS] COV-11 record type outside the configured policy mask width");
		++passed;
	}
	else
	{
		puts("[FAIL] COV-11 unexpected result for record type outside the configured policy mask width");
	}

	if (delta_encoder_capacity_test() == true)
	{
		puts("[PASS] COV-12 block and checkpoint serialization capacity status");
		++passed;
	}
	else
	{
		puts("[FAIL] COV-12 unexpected result for block and checkpoint serialization capacity status");
	}

	if (delta_rotation_capacity_test() == true)
	{
		puts("[PASS] COV-13 rotation record capacity before header publication");
		++passed;
	}
	else
	{
		puts("[FAIL] COV-13 unexpected result for rotation record capacity before header publication");
	}

	if (delta_tree_sizes_test() == true)
	{
		puts("[PASS] COV-14 unrepresentable byte count and over-depth size requests on x64");
		++passed;
	}
	else
	{
		puts("[FAIL] COV-14 unexpected result for unrepresentable byte count and over-depth size requests on x64");
	}

	if (delta_tree_capacity_test() == true)
	{
		puts("[PASS] COV-15 membership and consistency buffer capacity status");
		++passed;
	}
	else
	{
		puts("[FAIL] COV-15 unexpected result for membership and consistency buffer capacity status");
	}

	if (delta_empty_tree_test() == true)
	{
		puts("[PASS] COV-16 empty tree result under the documented node domain");
		++passed;
	}
	else
	{
		puts("[FAIL] COV-16 unexpected result for empty tree result under the documented node domain");
	}

	if (delta_root_workspace_test() == true)
	{
		puts("[PASS] COV-17 root workspace refusal at both allocation levels");
		++passed;
	}
	else
	{
		puts("[FAIL] COV-17 unexpected result for root workspace refusal at both allocation levels");
	}

	if (delta_member_workspace_test() == true)
	{
		puts("[PASS] COV-18 membership workspace refusal before and after leaf copy");
		++passed;
	}
	else
	{
		puts("[FAIL] COV-18 unexpected result for membership workspace refusal before and after leaf copy");
	}

	if (delta_proof_framing_test() == true)
	{
		puts("[PASS] COV-19 proof header extent, version, position and count consistency");
		++passed;
	}
	else
	{
		puts("[FAIL] COV-19 unexpected result for proof header extent, version, position and count consistency");
	}

	if (delta_proof_arrays_test() == true)
	{
		puts("[PASS] COV-20 proof path table and direction allocation cleanup");
		++passed;
	}
	else
	{
		puts("[FAIL] COV-20 unexpected result for proof path table and direction allocation cleanup");
	}

	if (delta_proof_levels_test() == true)
	{
		puts("[PASS] COV-21 proof level table and level count allocation cleanup");
		++passed;
	}
	else
	{
		puts("[FAIL] COV-21 unexpected result for proof level table and level count allocation cleanup");
	}

	if (delta_proof_nodes_test() == true)
	{
		puts("[PASS] COV-22 proof leaf, parent and sibling allocation cleanup");
		++passed;
	}
	else
	{
		puts("[FAIL] COV-22 unexpected result for proof leaf, parent and sibling allocation cleanup");
	}

	if (delta_proof_read_test() == true)
	{
		puts("[PASS] COV-23 deserialized path ownership at each allocation boundary");
		++passed;
	}
	else
	{
		puts("[FAIL] COV-23 unexpected result for deserialized path ownership at each allocation boundary");
	}

	if (delta_index_rebuild_test() == true)
	{
		puts("[PASS] COV-24 temporary verification storage versus in-place rebuild refusal");
		++passed;
	}
	else
	{
		puts("[FAIL] COV-24 unexpected result for temporary verification storage versus in-place rebuild refusal");
	}

	if (delta_record_workspace_test() == true)
	{
		puts("[PASS] COV-25 record workspace refusal before append");
		++passed;
	}
	else
	{
		puts("[FAIL] COV-25 unexpected result for record workspace refusal before append");
	}

	if (delta_block_workspace_test() == true)
	{
		puts("[PASS] COV-26 block capacity and workspace refusal before append");
		++passed;
	}
	else
	{
		puts("[FAIL] COV-26 unexpected result for block capacity and workspace refusal before append");
	}

	if (delta_head_capacity_test() == true)
	{
		puts("[PASS] COV-27 stored head size checked before any read");
		++passed;
	}
	else
	{
		puts("[FAIL] COV-27 unexpected result for stored head size checked before any read");
	}

	printf("%u of 27 supplemental checks passed\n", passed);

	return (passed == 27U) ? 0 : 1;
}
