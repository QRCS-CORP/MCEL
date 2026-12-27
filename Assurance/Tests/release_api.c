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

/*! \file release_api.c
 * \brief Serial release-mode MCEL API response checks.
 * \details The harness checks the status returned by existing defensive
 * branches in the pinned optimized builds. Debug builds assert preconditions.
 * The checks give no permission to pass missing arguments in application code.
 * No signing, key generation or network access is required.
 */
#include "anchor.h"
#include "domain.h"
#include "index.h"
#include "mcel.h"
#include "merkle.h"
#include "proof.h"
#include "query.h"
#include <stdio.h>

#if !defined(NDEBUG) || defined(MCEL_DEBUG_MODE)
#error This fixture requires the optimized release configuration.
#endif

/*! \brief Decline an unused random byte request.
 * \param output Unused output buffer.
 * \param length Requested byte count.
 * \return False without changing caller storage.
 * \remarks Stateless. All pointers are borrowed for the call.
 */
static bool mceltest_refuse(uint8_t* output, size_t length)
{
	(void)output;
	(void)length;

	return false;
}

/*! \brief Provide an empty index extractor.
 * \param header Unused record header.
 * \param payload Unused payload bytes.
 * \param length Payload size in bytes.
 * \param keys Unused key destination.
 * \param sizes Unused key length destination.
 * \return Zero keys. Ownership stays with the caller.
 * \remarks Stateless. All pointers are borrowed for the call.
 */
static size_t mceltest_extract(const void* header, const uint8_t* payload, size_t length, uint8_t*** keys, size_t** sizes)
{
	(void)header;
	(void)payload;
	(void)length;
	(void)keys;
	(void)sizes;

	return 0U;
}

/*! \brief Decline a write.
 * \param context Unused storage context.
 * \param loc Unused location bytes.
 * \param loclen Location length in bytes.
 * \param data Unused source bytes.
 * \param length Source size in bytes.
 * \return False without changing caller storage.
 * \remarks Stateless. All pointers are borrowed for the call.
 */
static bool mceltest_write(void* context, const uint8_t* loc, size_t loclen, const uint8_t* data, size_t length)
{
	(void)context;
	(void)loc;
	(void)loclen;
	(void)data;
	(void)length;

	return false;
}

/*! \brief Decline an append.
 * \param context Unused storage context.
 * \param loc Unused location bytes.
 * \param loclen Location length in bytes.
 * \param data Unused source bytes.
 * \param length Source size in bytes.
 * \param offset Optional byte offset destination.
 * \return False without changing caller storage.
 * \remarks Stateless. All pointers are borrowed for the call.
 */
static bool mceltest_append(void* context, const uint8_t* loc, size_t loclen, const uint8_t* data, size_t length, uint64_t* offset)
{
	(void)context;
	(void)loc;
	(void)loclen;
	(void)data;
	(void)length;
	(void)offset;

	return false;
}

/*! \brief Decline a read.
 * \param context Unused storage context.
 * \param loc Unused location bytes.
 * \param loclen Location length in bytes.
 * \param data Unused receiving buffer.
 * \param length Requested size in bytes.
 * \param received Unused byte count destination.
 * \return False without changing caller storage.
 * \remarks Stateless. All pointers are borrowed for the call.
 */
static bool mceltest_read(void* context, const uint8_t* loc, size_t loclen, uint8_t* data, size_t length, size_t* received)
{
	(void)context;
	(void)loc;
	(void)loclen;
	(void)data;
	(void)length;
	(void)received;

	return false;
}

/*! \brief Report an empty ledger.
 * \param context Unused storage context.
 * \param loc Unused location bytes.
 * \param loclen Location length in bytes.
 * \param outlen Destination for the stored length in bytes.
 * \return True for a valid length destination, false otherwise.
 * \remarks Stateless. All pointers are borrowed for the call.
 */
static bool mceltest_size(void* context, const uint8_t* loc, size_t loclen, uint64_t* outlen)
{
	(void)context;
	(void)loc;
	(void)loclen;

	if (outlen != NULL)
	{
		*outlen = 0U;
	}

	return outlen != NULL;
}

/*! \brief Check anchor commitment input requirements.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_anchor_commit_test(void)
{
	uint8_t output[MCEL_CHECKPOINT_BUNDLE_ENCODED_SIZE] = { 0U };
	uint8_t bytes[4U * MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t hash[MCEL_BLOCK_HASH_SIZE] = { 0U };
	bool res;

	res = true;

	if (mcel_anchor_commit(NULL, hash, bytes, 1U) != false)
	{
		puts("Unexpected anchor_commit acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_anchor_commit(output, NULL, bytes, 1U) != false)
	{
		puts("Unexpected anchor_commit acceptance at argument 2 (NULL).");
		res = false;
	}

	if (mcel_anchor_commit(output, hash, NULL, 1U) != false)
	{
		puts("Unexpected anchor_commit acceptance at argument 3 (NULL).");
		res = false;
	}

	if (mcel_anchor_commit(output, hash, bytes, 0U) != false)
	{
		puts("Unexpected anchor_commit acceptance at argument 4 (0U).");
		res = false;
	}

	return res;
}

/*! \brief Check anchor fields and encoding arguments.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_anchor_reference_encode_test(void)
{
	mcel_anchor_reference anchor = { 0U };
	uint8_t output[MCEL_CHECKPOINT_BUNDLE_ENCODED_SIZE] = { 0U };
	uint8_t bytes[4U * MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t hash[MCEL_BLOCK_HASH_SIZE] = { 0U };
	bool res;

	res = true;

	anchor.chain_id = hash;
	anchor.reference = bytes;
	anchor.chain_id_len = 1U;
	anchor.reference_len = 1U;

	if (mcel_anchor_reference_encode(NULL, sizeof(output), &anchor) != false)
	{
		puts("Unexpected anchor_reference_encode acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_anchor_reference_encode(output, 0U, &anchor) != false)
	{
		puts("Unexpected anchor_reference_encode acceptance at argument 2 (0U).");
		res = false;
	}

	if (mcel_anchor_reference_encode(output, sizeof(output), NULL) != false)
	{
		puts("Unexpected anchor_reference_encode acceptance at argument 3 (NULL).");
		res = false;
	}

	anchor.chain_id = NULL;

	if (mcel_anchor_reference_encode(output, sizeof(output), &anchor) != false)
	{
		puts("Unexpected anchor acceptance for missing chain_id.");
		res = false;
	}

	anchor.chain_id = hash;

	anchor.reference = NULL;

	if (mcel_anchor_reference_encode(output, sizeof(output), &anchor) != false)
	{
		puts("Unexpected anchor acceptance for missing reference.");
		res = false;
	}

	anchor.reference = bytes;

	anchor.chain_id_len = 0U;

	if (mcel_anchor_reference_encode(output, sizeof(output), &anchor) != false)
	{
		puts("Unexpected anchor acceptance for missing chain_id_len.");
		res = false;
	}

	anchor.chain_id_len = 1U;

	anchor.reference_len = 0U;

	if (mcel_anchor_reference_encode(output, sizeof(output), &anchor) != false)
	{
		puts("Unexpected anchor acceptance for missing reference_len.");
		res = false;
	}

	anchor.reference_len = 1U;

	return res;
}

/*! \brief Check absent anchor input and empty encoding.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_anchor_reference_verify_test(void)
{
	uint8_t bytes[4U * MCEL_BLOCK_HASH_SIZE] = { 0U };
	bool res;

	res = true;

	if (mcel_anchor_reference_verify(NULL, NULL, NULL, NULL, NULL, NULL, NULL, sizeof(bytes)) != false)
	{
		puts("Unexpected anchor_reference_verify acceptance at argument 7 (NULL).");
		res = false;
	}

	if (mcel_anchor_reference_verify(NULL, NULL, NULL, NULL, NULL, NULL, bytes, 0U) != false)
	{
		puts("Unexpected anchor_reference_verify acceptance at argument 8 (0U).");
		res = false;
	}

	return res;
}

/*! \brief Check required domain digest destination.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_domain_hash_message_test(void)
{
	uint8_t bytes[4U * MCEL_BLOCK_HASH_SIZE] = { 0U };
	bool res;

	res = true;

	if (mcel_domain_hash_message(NULL, mcel_domain_plaintext, bytes, 1U) != false)
	{
		puts("Unexpected domain_hash_message acceptance at argument 1 (NULL).");
		res = false;
	}

	return res;
}

/*! \brief Check required index destination.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_index_create_test(void)
{
	bool res;

	res = true;

	if (mcel_index_create(NULL, 1U, 0U) != false)
	{
		puts("Unexpected index_create acceptance at argument 1 (NULL).");
		res = false;
	}

	return res;
}

/*! \brief Check index key and bucket prerequisites.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_index_insert_test(void)
{
	mcel_index index = { 0U };
	uint8_t hash[MCEL_BLOCK_HASH_SIZE] = { 0U };
	bool res;

	res = true;

	if (mcel_index_insert(NULL, hash, 1U, 0U) != false)
	{
		puts("Unexpected index_insert acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_index_insert(&index, NULL, 1U, 0U) != false)
	{
		puts("Unexpected index_insert acceptance at argument 2 (NULL).");
		res = false;
	}

	if (mcel_index_insert(&index, hash, 0U, 0U) != false)
	{
		puts("Unexpected index_insert acceptance at argument 3 (0U).");
		res = false;
	}

	if (mcel_index_insert(&index, hash, 1U, 0U) != false)
	{
		puts("Unexpected insertion into an empty bucket table.");
		res = false;
	}

	return res;
}

/*! \brief Check lookup key and result storage requirements.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_index_lookup_test(void)
{
	mcel_index index = { 0U };
	uint64_t* positions = NULL;
	size_t length = 0U;
	uint8_t hash[MCEL_BLOCK_HASH_SIZE] = { 0U };
	bool res;

	res = true;

	if (mcel_index_lookup(NULL, hash, 1U, &positions, &length) != false)
	{
		puts("Unexpected index_lookup acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_index_lookup(&index, NULL, 1U, &positions, &length) != false)
	{
		puts("Unexpected index_lookup acceptance at argument 2 (NULL).");
		res = false;
	}

	if (mcel_index_lookup(&index, hash, 0U, &positions, &length) != false)
	{
		puts("Unexpected index_lookup acceptance at argument 3 (0U).");
		res = false;
	}

	if (mcel_index_lookup(&index, hash, 1U, NULL, &length) != false)
	{
		puts("Unexpected index_lookup acceptance at argument 4 (NULL).");
		res = false;
	}

	if (mcel_index_lookup(&index, hash, 1U, &positions, NULL) != false)
	{
		puts("Unexpected index_lookup acceptance at argument 5 (NULL).");
		res = false;
	}

	return res;
}

/*! \brief Check index rebuild source and extractor requirements.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_index_rebuild_test(void)
{
	mcel_index index = { 0U };
	const void* headers[1] = { NULL };
	bool res;

	res = true;

	if (mcel_index_rebuild(NULL, headers, NULL, NULL, 1U, mceltest_extract) != false)
	{
		puts("Unexpected index_rebuild acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_index_rebuild(&index, NULL, NULL, NULL, 1U, mceltest_extract) != false)
	{
		puts("Unexpected index_rebuild acceptance at argument 2 (NULL).");
		res = false;
	}

	if (mcel_index_rebuild(&index, headers, NULL, NULL, 1U, NULL) != false)
	{
		puts("Unexpected index_rebuild acceptance at argument 6 (NULL).");
		res = false;
	}

	return res;
}

/*! \brief Check index update source and extractor requirements.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_index_update_test(void)
{
	mcel_index index = { 0U };
	const void* headers[1] = { NULL };
	bool res;

	res = true;

	if (mcel_index_update(NULL, headers, NULL, NULL, 1U, mceltest_extract) != false)
	{
		puts("Unexpected index_update acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_index_update(&index, NULL, NULL, NULL, 1U, mceltest_extract) != false)
	{
		puts("Unexpected index_update acceptance at argument 2 (NULL).");
		res = false;
	}

	if (mcel_index_update(&index, headers, NULL, NULL, 1U, NULL) != false)
	{
		puts("Unexpected index_update acceptance at argument 6 (NULL).");
		res = false;
	}

	return res;
}

/*! \brief Check index verify source and extractor requirements.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_index_verify_test(void)
{
	mcel_index index = { 0U };
	const void* headers[1] = { NULL };
	bool res;

	res = true;

	if (mcel_index_verify(NULL, headers, NULL, NULL, 1U, mceltest_extract) != false)
	{
		puts("Unexpected index_verify acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_index_verify(&index, NULL, NULL, NULL, 1U, mceltest_extract) != false)
	{
		puts("Unexpected index_verify acceptance at argument 2 (NULL).");
		res = false;
	}

	if (mcel_index_verify(&index, headers, NULL, NULL, 1U, NULL) != false)
	{
		puts("Unexpected index_verify acceptance at argument 6 (NULL).");
		res = false;
	}

	return res;
}

/*! \brief Check required index and digest arguments.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_index_compute_hash_test(void)
{
	mcel_index index = { 0U };
	uint8_t hash[MCEL_BLOCK_HASH_SIZE] = { 0U };
	bool res;

	res = true;

	if (mcel_index_compute_hash(NULL, hash) != false)
	{
		puts("Unexpected index_compute_hash acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_index_compute_hash(&index, NULL) != false)
	{
		puts("Unexpected index_compute_hash acceptance at argument 2 (NULL).");
		res = false;
	}

	return res;
}

/*! \brief Check block commitment inputs.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_block_commit_test(void)
{
	mcel_block_header block = { 0U };
	uint8_t output[MCEL_CHECKPOINT_BUNDLE_ENCODED_SIZE] = { 0U };
	uint8_t hash[MCEL_BLOCK_HASH_SIZE] = { 0U };
	bool res;

	res = true;

	if (mcel_block_commit(NULL, &block, hash) != false)
	{
		puts("Unexpected block_commit acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_block_commit(output, NULL, hash) != false)
	{
		puts("Unexpected block_commit acceptance at argument 2 (NULL).");
		res = false;
	}

	if (mcel_block_commit(output, &block, NULL) != false)
	{
		puts("Unexpected block_commit acceptance at argument 3 (NULL).");
		res = false;
	}

	return res;
}

/*! \brief Check block encoding buffers and count.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_block_encode_test(void)
{
	mcel_block_header block = { 0U };
	uint8_t output[MCEL_CHECKPOINT_BUNDLE_ENCODED_SIZE] = { 0U };
	uint8_t bytes[4U * MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t hash[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t second[MCEL_BLOCK_HASH_SIZE] = { 0U };
	bool res;

	res = true;

	if (mcel_block_encode(NULL, sizeof(output), &block, hash, second, bytes, 1U) != false)
	{
		puts("Unexpected block_encode acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_block_encode(output, 0U, &block, hash, second, bytes, 1U) != false)
	{
		puts("Unexpected block_encode acceptance at argument 2 (0U).");
		res = false;
	}

	if (mcel_block_encode(output, sizeof(output), NULL, hash, second, bytes, 1U) != false)
	{
		puts("Unexpected block_encode acceptance at argument 3 (NULL).");
		res = false;
	}

	if (mcel_block_encode(output, sizeof(output), &block, NULL, second, bytes, 1U) != false)
	{
		puts("Unexpected block_encode acceptance at argument 4 (NULL).");
		res = false;
	}

	if (mcel_block_encode(output, sizeof(output), &block, hash, NULL, bytes, 1U) != false)
	{
		puts("Unexpected block_encode acceptance at argument 5 (NULL).");
		res = false;
	}

	if (mcel_block_encode(output, sizeof(output), &block, hash, second, NULL, 1U) != false)
	{
		puts("Unexpected block_encode acceptance at argument 6 (NULL).");
		res = false;
	}

	if (mcel_block_encode(output, sizeof(output), &block, hash, second, bytes, 0U) != false)
	{
		puts("Unexpected block_encode acceptance at argument 7 (0U).");
		res = false;
	}

	return res;
}

/*! \brief Check zero record count sizing.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_block_encoded_size_test(void)
{
	bool res;

	res = true;

	if (mcel_block_encoded_size(0U) != 0U)
	{
		puts("Unexpected block_encoded_size acceptance at argument 1 (0U).");
		res = false;
	}

	return res;
}

/*! \brief Check block header arguments.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_block_encode_header_test(void)
{
	mcel_block_header block = { 0U };
	uint8_t output[MCEL_CHECKPOINT_BUNDLE_ENCODED_SIZE] = { 0U };
	bool res;

	res = true;

	if (mcel_block_encode_header(NULL, &block) != false)
	{
		puts("Unexpected block_encode_header acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_block_encode_header(output, NULL) != false)
	{
		puts("Unexpected block_encode_header acceptance at argument 2 (NULL).");
		res = false;
	}

	return res;
}

/*! \brief Check block outputs and missing leaf storage.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_block_seal_test(void)
{
	mcel_block_header block = { 0U };
	uint8_t bytes[4U * MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t hash[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t second[MCEL_BLOCK_HASH_SIZE] = { 0U };
	bool res;

	res = true;

	if (mcel_block_seal(NULL, second, &block, bytes, 1U) != false)
	{
		puts("Unexpected block_seal acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_block_seal(hash, NULL, &block, bytes, 1U) != false)
	{
		puts("Unexpected block_seal acceptance at argument 2 (NULL).");
		res = false;
	}

	if (mcel_block_seal(hash, second, NULL, bytes, 1U) != false)
	{
		puts("Unexpected block_seal acceptance at argument 3 (NULL).");
		res = false;
	}

	if (mcel_block_seal(hash, second, &block, NULL, 1U) != false)
	{
		puts("Unexpected block_seal acceptance at argument 4 (NULL).");
		res = false;
	}

	return res;
}

/*! \brief Check audit prerequisites and early stop on absent bundle.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_checkpoint_audit_path_verify_test(void)
{
	mcel_checkpoint_audit_item items[2] = { 0 };
	uint8_t hash[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t pubkey[MCEL_ASYMMETRIC_VERIFY_KEY_SIZE] = { 0U };
	bool res;

	res = true;

	if (mcel_checkpoint_audit_path_verify(NULL, items, 2U, pubkey) != false)
	{
		puts("Unexpected checkpoint_audit_path_verify acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_checkpoint_audit_path_verify(hash, NULL, 2U, pubkey) != false)
	{
		puts("Unexpected checkpoint_audit_path_verify acceptance at argument 2 (NULL).");
		res = false;
	}

	if (mcel_checkpoint_audit_path_verify(hash, items, 0U, pubkey) != false)
	{
		puts("Unexpected checkpoint_audit_path_verify acceptance at argument 3 (0U).");
		res = false;
	}

	if (mcel_checkpoint_audit_path_verify(hash, items, 2U, NULL) != false)
	{
		puts("Unexpected checkpoint_audit_path_verify acceptance at argument 4 (NULL).");
		res = false;
	}

	if (mcel_checkpoint_audit_path_verify(hash, items, 2U, pubkey) != false)
	{
		puts("Unexpected audit success without a first bundle.");
		res = false;
	}

	return res;
}

/*! \brief Check empty signature sizing.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_checkpoint_bundle_encoded_size_test(void)
{
	bool res;

	res = true;

	if (mcel_checkpoint_bundle_encoded_size(0U) != 0U)
	{
		puts("Unexpected checkpoint_bundle_encoded_size acceptance at argument 1 (0U).");
		res = false;
	}

	return res;
}

/*! \brief Check bundle buffers and signature length.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_checkpoint_bundle_encode_test(void)
{
	mcel_checkpoint_header checkpoint = { 0U };
	uint8_t output[MCEL_CHECKPOINT_BUNDLE_ENCODED_SIZE] = { 0U };
	uint8_t hash[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t second[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t sig[MCEL_CHECKPOINT_SIGNED_COMMIT_SIZE] = { 0U };
	bool res;

	res = true;

	if (mcel_checkpoint_bundle_encode(NULL, sizeof(output), &checkpoint, hash, second, sig, sizeof(sig)) != false)
	{
		puts("Unexpected checkpoint_bundle_encode acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_checkpoint_bundle_encode(output, 0U, &checkpoint, hash, second, sig, sizeof(sig)) != false)
	{
		puts("Unexpected checkpoint_bundle_encode acceptance at argument 2 (0U).");
		res = false;
	}

	if (mcel_checkpoint_bundle_encode(output, sizeof(output), NULL, hash, second, sig, sizeof(sig)) != false)
	{
		puts("Unexpected checkpoint_bundle_encode acceptance at argument 3 (NULL).");
		res = false;
	}

	if (mcel_checkpoint_bundle_encode(output, sizeof(output), &checkpoint, NULL, second, sig, sizeof(sig)) != false)
	{
		puts("Unexpected checkpoint_bundle_encode acceptance at argument 4 (NULL).");
		res = false;
	}

	if (mcel_checkpoint_bundle_encode(output, sizeof(output), &checkpoint, hash, NULL, sig, sizeof(sig)) != false)
	{
		puts("Unexpected checkpoint_bundle_encode acceptance at argument 5 (NULL).");
		res = false;
	}

	if (mcel_checkpoint_bundle_encode(output, sizeof(output), &checkpoint, hash, second, NULL, sizeof(sig)) != false)
	{
		puts("Unexpected checkpoint_bundle_encode acceptance at argument 6 (NULL).");
		res = false;
	}

	if (mcel_checkpoint_bundle_encode(output, sizeof(output), &checkpoint, hash, second, sig, 0U) != false)
	{
		puts("Unexpected checkpoint_bundle_encode acceptance at argument 7 (0U).");
		res = false;
	}

	return res;
}

/*! \brief Check bundle result and verification inputs.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_checkpoint_bundle_verify_test(void)
{
	mcel_checkpoint_header checkpoint = { 0U };
	uint8_t output[MCEL_CHECKPOINT_BUNDLE_ENCODED_SIZE] = { 0U };
	uint8_t hash[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t second[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t third[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t pubkey[MCEL_ASYMMETRIC_VERIFY_KEY_SIZE] = { 0U };
	bool res;

	res = true;

	if (mcel_checkpoint_bundle_verify(NULL, &checkpoint, second, third, output, sizeof(output), pubkey) != false)
	{
		puts("Unexpected checkpoint_bundle_verify acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_checkpoint_bundle_verify(hash, NULL, second, third, output, sizeof(output), pubkey) != false)
	{
		puts("Unexpected checkpoint_bundle_verify acceptance at argument 2 (NULL).");
		res = false;
	}

	if (mcel_checkpoint_bundle_verify(hash, &checkpoint, NULL, third, output, sizeof(output), pubkey) != false)
	{
		puts("Unexpected checkpoint_bundle_verify acceptance at argument 3 (NULL).");
		res = false;
	}

	if (mcel_checkpoint_bundle_verify(hash, &checkpoint, second, NULL, output, sizeof(output), pubkey) != false)
	{
		puts("Unexpected checkpoint_bundle_verify acceptance at argument 4 (NULL).");
		res = false;
	}

	if (mcel_checkpoint_bundle_verify(hash, &checkpoint, second, third, NULL, sizeof(output), pubkey) != false)
	{
		puts("Unexpected checkpoint_bundle_verify acceptance at argument 5 (NULL).");
		res = false;
	}

	if (mcel_checkpoint_bundle_verify(hash, &checkpoint, second, third, output, sizeof(output), NULL) != false)
	{
		puts("Unexpected checkpoint_bundle_verify acceptance at argument 7 (NULL).");
		res = false;
	}

	return res;
}

/*! \brief Check required checkpoint link inputs.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_checkpoint_chain_link_verify_test(void)
{
	mcel_checkpoint_header checkpoint = { 0U };
	mcel_checkpoint_header prior = { 0U };
	uint8_t hash[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t second[MCEL_BLOCK_HASH_SIZE] = { 0U };
	bool res;

	res = true;

	if (mcel_checkpoint_chain_link_verify(NULL, second, &prior, &checkpoint) != false)
	{
		puts("Unexpected checkpoint_chain_link_verify acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_checkpoint_chain_link_verify(hash, NULL, &prior, &checkpoint) != false)
	{
		puts("Unexpected checkpoint_chain_link_verify acceptance at argument 2 (NULL).");
		res = false;
	}

	if (mcel_checkpoint_chain_link_verify(hash, second, NULL, &checkpoint) != false)
	{
		puts("Unexpected checkpoint_chain_link_verify acceptance at argument 3 (NULL).");
		res = false;
	}

	if (mcel_checkpoint_chain_link_verify(hash, second, &prior, NULL) != false)
	{
		puts("Unexpected checkpoint_chain_link_verify acceptance at argument 4 (NULL).");
		res = false;
	}

	return res;
}

/*! \brief Check required checkpoint commitment inputs.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_checkpoint_commit_test(void)
{
	mcel_checkpoint_header checkpoint = { 0U };
	uint8_t hash[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t second[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t third[MCEL_BLOCK_HASH_SIZE] = { 0U };
	bool res;

	res = true;

	if (mcel_checkpoint_commit(NULL, &checkpoint, second, third) != false)
	{
		puts("Unexpected checkpoint_commit acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_checkpoint_commit(hash, NULL, second, third) != false)
	{
		puts("Unexpected checkpoint_commit acceptance at argument 2 (NULL).");
		res = false;
	}

	if (mcel_checkpoint_commit(hash, &checkpoint, NULL, third) != false)
	{
		puts("Unexpected checkpoint_commit acceptance at argument 3 (NULL).");
		res = false;
	}

	if (mcel_checkpoint_commit(hash, &checkpoint, second, NULL) != false)
	{
		puts("Unexpected checkpoint_commit acceptance at argument 4 (NULL).");
		res = false;
	}

	return res;
}

/*! \brief Check consistency witness count ordering and presence.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_checkpoint_consistency_verify_test(void)
{
	uint8_t bytes[4U * MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t hash[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t second[MCEL_BLOCK_HASH_SIZE] = { 0U };
	bool res;

	res = true;

	if (mcel_checkpoint_consistency_verify(NULL, second, 1U, 2U, bytes, 64U) != false)
	{
		puts("Unexpected checkpoint_consistency_verify acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_checkpoint_consistency_verify(hash, NULL, 1U, 2U, bytes, 64U) != false)
	{
		puts("Unexpected checkpoint_consistency_verify acceptance at argument 2 (NULL).");
		res = false;
	}

	if (mcel_checkpoint_consistency_verify(hash, second, 0U, 2U, bytes, 64U) != false)
	{
		puts("Unexpected checkpoint_consistency_verify acceptance at argument 3 (0U).");
		res = false;
	}

	if (mcel_checkpoint_consistency_verify(hash, second, 1U, 0U, bytes, 64U) != false)
	{
		puts("Unexpected checkpoint_consistency_verify acceptance at argument 4 (0U).");
		res = false;
	}

	if (mcel_checkpoint_consistency_verify(hash, second, 3U, 2U, bytes, 64U) != false)
	{
		puts("Unexpected checkpoint_consistency_verify acceptance at argument 3 (3U).");
		res = false;
	}

	if (mcel_checkpoint_consistency_verify(hash, second, 1U, 2U, NULL, 64U) != false)
	{
		puts("Unexpected checkpoint_consistency_verify acceptance at argument 5 (NULL).");
		res = false;
	}

	if (mcel_checkpoint_consistency_verify(hash, second, 1U, SIZE_MAX, bytes, 64U) != false)
	{
		puts("Unexpected checkpoint_consistency_verify acceptance at argument 4 (SIZE_MAX).");
		res = false;
	}

	if (mcel_checkpoint_consistency_verify(hash, second, 1U, 1U, bytes, 1U) != false)
	{
		puts("Unexpected equal-count acceptance with a one-byte witness.");
		res = false;
	}

	return res;
}

/*! \brief Check checkpoint decode arguments.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_checkpoint_decode_header_test(void)
{
	mcel_checkpoint_header checkpoint = { 0U };
	uint8_t bytes[4U * MCEL_BLOCK_HASH_SIZE] = { 0U };
	bool res;

	res = true;

	if (mcel_checkpoint_decode_header(NULL, bytes) != false)
	{
		puts("Unexpected checkpoint_decode_header acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_checkpoint_decode_header(&checkpoint, NULL) != false)
	{
		puts("Unexpected checkpoint_decode_header acceptance at argument 2 (NULL).");
		res = false;
	}

	return res;
}

/*! \brief Check checkpoint encode arguments.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_checkpoint_encode_header_test(void)
{
	mcel_checkpoint_header checkpoint = { 0U };
	uint8_t bytes[4U * MCEL_BLOCK_HASH_SIZE] = { 0U };
	bool res;

	res = true;

	if (mcel_checkpoint_encode_header(NULL, &checkpoint) != false)
	{
		puts("Unexpected checkpoint_encode_header acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_checkpoint_encode_header(bytes, NULL) != false)
	{
		puts("Unexpected checkpoint_encode_header acceptance at argument 2 (NULL).");
		res = false;
	}

	return res;
}

/*! \brief Check consistency proof output and count bounds.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_checkpoint_prove_consistency_test(void)
{
	uint8_t output[MCEL_CHECKPOINT_BUNDLE_ENCODED_SIZE] = { 0U };
	uint8_t bytes[4U * MCEL_BLOCK_HASH_SIZE] = { 0U };
	bool res;

	res = true;

	if (mcel_checkpoint_prove_consistency(NULL, sizeof(output), bytes, 1U, 2U) != false)
	{
		puts("Unexpected checkpoint_prove_consistency acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_checkpoint_prove_consistency(output, 0U, bytes, 1U, 2U) != false)
	{
		puts("Unexpected checkpoint_prove_consistency acceptance at argument 2 (0U).");
		res = false;
	}

	if (mcel_checkpoint_prove_consistency(output, sizeof(output), NULL, 1U, 2U) != false)
	{
		puts("Unexpected checkpoint_prove_consistency acceptance at argument 3 (NULL).");
		res = false;
	}

	if (mcel_checkpoint_prove_consistency(output, sizeof(output), bytes, 0U, 2U) != false)
	{
		puts("Unexpected checkpoint_prove_consistency acceptance at argument 4 (0U).");
		res = false;
	}

	if (mcel_checkpoint_prove_consistency(output, sizeof(output), bytes, 1U, 0U) != false)
	{
		puts("Unexpected checkpoint_prove_consistency acceptance at argument 5 (0U).");
		res = false;
	}

	if (mcel_checkpoint_prove_consistency(output, sizeof(output), bytes, 3U, 2U) != false)
	{
		puts("Unexpected checkpoint_prove_consistency acceptance at argument 4 (3U).");
		res = false;
	}

	if (mcel_checkpoint_prove_consistency(output, sizeof(output), bytes, 1U, SIZE_MAX) != false)
	{
		puts("Unexpected checkpoint_prove_consistency acceptance at argument 5 (SIZE_MAX).");
		res = false;
	}

	return res;
}

/*! \brief Check checkpoint sealing argument requirements.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_checkpoint_seal_test(void)
{
	mcel_checkpoint_header checkpoint = { 0U };
	size_t length = 0U;
	uint8_t hash[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t second[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t third[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t sig[MCEL_CHECKPOINT_SIGNED_COMMIT_SIZE] = { 0U };
	uint8_t key[MCEL_ASYMMETRIC_SIGNING_KEY_SIZE] = { 0U };
	bool res;

	res = true;

	if (mcel_checkpoint_seal(NULL, sig, &length, &checkpoint, second, third, key, mceltest_refuse) != false)
	{
		puts("Unexpected checkpoint_seal acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_checkpoint_seal(hash, NULL, &length, &checkpoint, second, third, key, mceltest_refuse) != false)
	{
		puts("Unexpected checkpoint_seal acceptance at argument 2 (NULL).");
		res = false;
	}

	if (mcel_checkpoint_seal(hash, sig, NULL, &checkpoint, second, third, key, mceltest_refuse) != false)
	{
		puts("Unexpected checkpoint_seal acceptance at argument 3 (NULL).");
		res = false;
	}

	if (mcel_checkpoint_seal(hash, sig, &length, NULL, second, third, key, mceltest_refuse) != false)
	{
		puts("Unexpected checkpoint_seal acceptance at argument 4 (NULL).");
		res = false;
	}

	if (mcel_checkpoint_seal(hash, sig, &length, &checkpoint, NULL, third, key, mceltest_refuse) != false)
	{
		puts("Unexpected checkpoint_seal acceptance at argument 5 (NULL).");
		res = false;
	}

	if (mcel_checkpoint_seal(hash, sig, &length, &checkpoint, second, NULL, key, mceltest_refuse) != false)
	{
		puts("Unexpected checkpoint_seal acceptance at argument 6 (NULL).");
		res = false;
	}

	if (mcel_checkpoint_seal(hash, sig, &length, &checkpoint, second, third, NULL, mceltest_refuse) != false)
	{
		puts("Unexpected checkpoint_seal acceptance at argument 7 (NULL).");
		res = false;
	}

	if (mcel_checkpoint_seal(hash, sig, &length, &checkpoint, second, third, key, NULL) != false)
	{
		puts("Unexpected checkpoint_seal acceptance at argument 8 (NULL).");
		res = false;
	}

	return res;
}

/*! \brief Check signing interface parameter checks.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_checkpoint_sign_test(void)
{
	size_t length = 0U;
	uint8_t hash[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t sig[MCEL_CHECKPOINT_SIGNED_COMMIT_SIZE] = { 0U };
	uint8_t key[MCEL_ASYMMETRIC_SIGNING_KEY_SIZE] = { 0U };
	bool res;

	res = true;

	if (mcel_checkpoint_sign(NULL, &length, hash, key, mceltest_refuse) != false)
	{
		puts("Unexpected checkpoint_sign acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_checkpoint_sign(sig, NULL, hash, key, mceltest_refuse) != false)
	{
		puts("Unexpected checkpoint_sign acceptance at argument 2 (NULL).");
		res = false;
	}

	if (mcel_checkpoint_sign(sig, &length, NULL, key, mceltest_refuse) != false)
	{
		puts("Unexpected checkpoint_sign acceptance at argument 3 (NULL).");
		res = false;
	}

	if (mcel_checkpoint_sign(sig, &length, hash, NULL, mceltest_refuse) != false)
	{
		puts("Unexpected checkpoint_sign acceptance at argument 4 (NULL).");
		res = false;
	}

	if (mcel_checkpoint_sign(sig, &length, hash, key, NULL) != false)
	{
		puts("Unexpected checkpoint_sign acceptance at argument 5 (NULL).");
		res = false;
	}

	return res;
}

/*! \brief Check verification interface parameter checks.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_checkpoint_verify_test(void)
{
	size_t length = 0U;
	uint8_t hash[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t sig[MCEL_CHECKPOINT_SIGNED_COMMIT_SIZE] = { 0U };
	uint8_t pubkey[MCEL_ASYMMETRIC_VERIFY_KEY_SIZE] = { 0U };
	bool res;

	res = true;

	if (mcel_checkpoint_verify(NULL, &length, sig, sizeof(sig), pubkey) != false)
	{
		puts("Unexpected checkpoint_verify acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_checkpoint_verify(hash, NULL, sig, sizeof(sig), pubkey) != false)
	{
		puts("Unexpected checkpoint_verify acceptance at argument 2 (NULL).");
		res = false;
	}

	if (mcel_checkpoint_verify(hash, &length, NULL, sizeof(sig), pubkey) != false)
	{
		puts("Unexpected checkpoint_verify acceptance at argument 3 (NULL).");
		res = false;
	}

	if (mcel_checkpoint_verify(hash, &length, sig, sizeof(sig), NULL) != false)
	{
		puts("Unexpected checkpoint_verify acceptance at argument 5 (NULL).");
		res = false;
	}

	return res;
}

/*! \brief Check empty rotation key sizing.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_keyrotate_payload_size_test(void)
{
	bool res;

	res = true;

	if (mcel_keyrotate_payload_size(0U) != 0U)
	{
		puts("Unexpected keyrotate_payload_size acceptance at argument 1 (0U).");
		res = false;
	}

	return res;
}

/*! \brief Check key rotation header and output requirements.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_keyrotate_record_create_test(void)
{
	mcel_record_header record = { 0U };
	uint8_t output[MCEL_CHECKPOINT_BUNDLE_ENCODED_SIZE] = { 0U };
	uint8_t hash[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t pubkey[MCEL_ASYMMETRIC_VERIFY_KEY_SIZE] = { 0U };
	bool res;

	res = true;

	if (mcel_keyrotate_record_create(NULL, output, sizeof(output), 0U, 0U, hash, pubkey, sizeof(pubkey)) != 0U)
	{
		puts("Unexpected keyrotate_record_create acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_keyrotate_record_create(&record, NULL, sizeof(output), 0U, 0U, hash, pubkey, sizeof(pubkey)) != 0U)
	{
		puts("Unexpected keyrotate_record_create acceptance at argument 2 (NULL).");
		res = false;
	}

	if (mcel_keyrotate_record_create(&record, output, 0U, 0U, 0U, hash, pubkey, sizeof(pubkey)) != 0U)
	{
		puts("Unexpected keyrotate_record_create acceptance at argument 3 (0U).");
		res = false;
	}

	if (mcel_keyrotate_record_create(&record, output, sizeof(output), 0U, 0U, NULL, pubkey, sizeof(pubkey)) != 0U)
	{
		puts("Unexpected keyrotate_record_create acceptance at argument 6 (NULL).");
		res = false;
	}

	if (mcel_keyrotate_record_create(&record, output, sizeof(output), 0U, 0U, hash, NULL, sizeof(pubkey)) != 0U)
	{
		puts("Unexpected keyrotate_record_create acceptance at argument 7 (NULL).");
		res = false;
	}

	if (mcel_keyrotate_record_create(&record, output, sizeof(output), 0U, 0U, hash, pubkey, 0U) != 0U)
	{
		puts("Unexpected keyrotate_record_create acceptance at argument 8 (0U).");
		res = false;
	}

	return res;
}

/*! \brief Check record append prerequisites and absent callback.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_ledger_append_record_test(void)
{
	mcel_record_header record = { 0U };
	mcel_ledger_state state = { 0U };
	uint8_t bytes[4U * MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t hash[MCEL_BLOCK_HASH_SIZE] = { 0U };
	bool res;

	res = true;

	record.payload_len = 1U;

	if (mcel_ledger_append_record(NULL, hash, NULL, &record, bytes, 1U) != false)
	{
		puts("Unexpected ledger_append_record acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_ledger_append_record(&state, NULL, NULL, &record, bytes, 1U) != false)
	{
		puts("Unexpected ledger_append_record acceptance at argument 2 (NULL).");
		res = false;
	}

	if (mcel_ledger_append_record(&state, hash, NULL, NULL, bytes, 1U) != false)
	{
		puts("Unexpected ledger_append_record acceptance at argument 4 (NULL).");
		res = false;
	}

	if (mcel_ledger_append_record(&state, hash, NULL, &record, NULL, 1U) != false)
	{
		puts("Unexpected ledger_append_record acceptance at argument 5 (NULL).");
		res = false;
	}

	if (mcel_ledger_append_record(&state, hash, NULL, &record, bytes, 0U) != false)
	{
		puts("Unexpected ledger_append_record acceptance at argument 6 (0U).");
		res = false;
	}

	if (mcel_ledger_append_record(&state, hash, NULL, &record, bytes, 1U) != false)
	{
		puts("Unexpected append without provider.");
		res = false;
	}

	return res;
}

/*! \brief Check ledger namespace and head buffer requirements.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_ledger_initialize_test(void)
{
	mcel_ledger_state state = { 0U };
	mcel_store_callbacks store = { 0U };
	uint8_t output[MCEL_CHECKPOINT_BUNDLE_ENCODED_SIZE] = { 0U };
	uint8_t bytes[4U * MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t pubkey[MCEL_ASYMMETRIC_VERIFY_KEY_SIZE] = { 0U };
	bool res;

	res = true;

	if (mcel_ledger_initialize(NULL, &store, bytes, 1U, pubkey, output, sizeof(output)) != false)
	{
		puts("Unexpected ledger_initialize acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_ledger_initialize(&state, NULL, bytes, 1U, pubkey, output, sizeof(output)) != false)
	{
		puts("Unexpected ledger_initialize acceptance at argument 2 (NULL).");
		res = false;
	}

	if (mcel_ledger_initialize(&state, &store, NULL, 1U, pubkey, output, sizeof(output)) != false)
	{
		puts("Unexpected ledger_initialize acceptance at argument 3 (NULL).");
		res = false;
	}

	if (mcel_ledger_initialize(&state, &store, bytes, 0U, pubkey, output, sizeof(output)) != false)
	{
		puts("Unexpected ledger_initialize acceptance at argument 4 (0U).");
		res = false;
	}

	if (mcel_ledger_initialize(&state, &store, bytes, 65U, pubkey, output, sizeof(output)) != false)
	{
		puts("Unexpected ledger_initialize acceptance at argument 4 (65U).");
		res = false;
	}

	if (mcel_ledger_initialize(&state, &store, bytes, 1U, NULL, output, sizeof(output)) != false)
	{
		puts("Unexpected ledger_initialize acceptance at argument 5 (NULL).");
		res = false;
	}

	if (mcel_ledger_initialize(&state, &store, bytes, 1U, pubkey, NULL, sizeof(output)) != false)
	{
		puts("Unexpected ledger_initialize acceptance at argument 6 (NULL).");
		res = false;
	}

	if (mcel_ledger_initialize(&state, &store, bytes, 1U, pubkey, output, 0U) != false)
	{
		puts("Unexpected ledger_initialize acceptance at argument 7 (0U).");
		res = false;
	}

	return res;
}

/*! \brief Check ledger head output requirements.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_ledger_get_checkpoint_head_test(void)
{
	mcel_checkpoint_header checkpoint = { 0U };
	mcel_ledger_state state = { 0U };
	uint8_t hash[MCEL_BLOCK_HASH_SIZE] = { 0U };
	bool res;

	res = true;

	if (mcel_ledger_get_checkpoint_head(NULL, hash, &checkpoint) != false)
	{
		puts("Unexpected ledger_get_checkpoint_head acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_ledger_get_checkpoint_head(&state, NULL, &checkpoint) != false)
	{
		puts("Unexpected ledger_get_checkpoint_head acceptance at argument 2 (NULL).");
		res = false;
	}

	if (mcel_ledger_get_checkpoint_head(&state, hash, NULL) != false)
	{
		puts("Unexpected ledger_get_checkpoint_head acceptance at argument 3 (NULL).");
		res = false;
	}

	return res;
}

/*! \brief Check ledger block requirements and absent append callback.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_ledger_seal_block_test(void)
{
	mcel_block_header block = { 0U };
	mcel_ledger_state state = { 0U };
	uint8_t output[MCEL_CHECKPOINT_BUNDLE_ENCODED_SIZE] = { 0U };
	uint8_t bytes[4U * MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t hash[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t second[MCEL_BLOCK_HASH_SIZE] = { 0U };
	bool res;

	res = true;

	if (mcel_ledger_seal_block(NULL, hash, second, &block, bytes, 1U, output, sizeof(output), NULL) != false)
	{
		puts("Unexpected ledger_seal_block acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_ledger_seal_block(&state, NULL, second, &block, bytes, 1U, output, sizeof(output), NULL) != false)
	{
		puts("Unexpected ledger_seal_block acceptance at argument 2 (NULL).");
		res = false;
	}

	if (mcel_ledger_seal_block(&state, hash, NULL, &block, bytes, 1U, output, sizeof(output), NULL) != false)
	{
		puts("Unexpected ledger_seal_block acceptance at argument 3 (NULL).");
		res = false;
	}

	if (mcel_ledger_seal_block(&state, hash, second, NULL, bytes, 1U, output, sizeof(output), NULL) != false)
	{
		puts("Unexpected ledger_seal_block acceptance at argument 4 (NULL).");
		res = false;
	}

	if (mcel_ledger_seal_block(&state, hash, second, &block, NULL, 1U, output, sizeof(output), NULL) != false)
	{
		puts("Unexpected ledger_seal_block acceptance at argument 5 (NULL).");
		res = false;
	}

	if (mcel_ledger_seal_block(&state, hash, second, &block, bytes, 0U, output, sizeof(output), NULL) != false)
	{
		puts("Unexpected ledger_seal_block acceptance at argument 6 (0U).");
		res = false;
	}

	if (mcel_ledger_seal_block(&state, hash, second, &block, bytes, 1U, NULL, sizeof(output), NULL) != false)
	{
		puts("Unexpected ledger_seal_block acceptance at argument 7 (NULL).");
		res = false;
	}

	if (mcel_ledger_seal_block(&state, hash, second, &block, bytes, 1U, output, 0U, NULL) != false)
	{
		puts("Unexpected ledger_seal_block acceptance at argument 8 (0U).");
		res = false;
	}

	if (mcel_ledger_seal_block(&state, hash, second, &block, bytes, 1U, output, sizeof(output), NULL) != false)
	{
		puts("Unexpected block seal without append provider.");
		res = false;
	}

	return res;
}

/*! \brief Check ledger checkpoint requirements and absent append callback.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_ledger_seal_checkpoint_test(void)
{
	mcel_checkpoint_header checkpoint = { 0U };
	mcel_ledger_state state = { 0U };
	uint8_t output[MCEL_CHECKPOINT_BUNDLE_ENCODED_SIZE] = { 0U };
	uint8_t hash[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t second[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t key[MCEL_ASYMMETRIC_SIGNING_KEY_SIZE] = { 0U };
	bool res;

	res = true;

	if (mcel_ledger_seal_checkpoint(NULL, hash, &checkpoint, second, key, output, sizeof(output), NULL) != false)
	{
		puts("Unexpected ledger_seal_checkpoint acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_ledger_seal_checkpoint(&state, NULL, &checkpoint, second, key, output, sizeof(output), NULL) != false)
	{
		puts("Unexpected ledger_seal_checkpoint acceptance at argument 2 (NULL).");
		res = false;
	}

	if (mcel_ledger_seal_checkpoint(&state, hash, NULL, second, key, output, sizeof(output), NULL) != false)
	{
		puts("Unexpected ledger_seal_checkpoint acceptance at argument 3 (NULL).");
		res = false;
	}

	if (mcel_ledger_seal_checkpoint(&state, hash, &checkpoint, NULL, key, output, sizeof(output), NULL) != false)
	{
		puts("Unexpected ledger_seal_checkpoint acceptance at argument 4 (NULL).");
		res = false;
	}

	if (mcel_ledger_seal_checkpoint(&state, hash, &checkpoint, second, NULL, output, sizeof(output), NULL) != false)
	{
		puts("Unexpected ledger_seal_checkpoint acceptance at argument 5 (NULL).");
		res = false;
	}

	if (mcel_ledger_seal_checkpoint(&state, hash, &checkpoint, second, key, NULL, sizeof(output), NULL) != false)
	{
		puts("Unexpected ledger_seal_checkpoint acceptance at argument 6 (NULL).");
		res = false;
	}

	if (mcel_ledger_seal_checkpoint(&state, hash, &checkpoint, second, key, output, 0U, NULL) != false)
	{
		puts("Unexpected ledger_seal_checkpoint acceptance at argument 7 (0U).");
		res = false;
	}

	if (mcel_ledger_seal_checkpoint(&state, hash, &checkpoint, second, key, output, sizeof(output), NULL) != false)
	{
		puts("Unexpected checkpoint seal without append provider.");
		res = false;
	}

	return res;
}

/*! \brief Check payload destination and length bounds.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_payload_commit_test(void)
{
	uint8_t bytes[4U * MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t hash[MCEL_BLOCK_HASH_SIZE] = { 0U };
	bool res;

	res = true;

	if (mcel_payload_commit(NULL, false, bytes, 1U) != false)
	{
		puts("Unexpected payload_commit acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_payload_commit(hash, false, NULL, 1U) != false)
	{
		puts("Unexpected payload_commit acceptance at argument 3 (NULL).");
		res = false;
	}

	if (mcel_payload_commit(hash, false, bytes, 0U) != false)
	{
		puts("Unexpected payload_commit acceptance at argument 4 (0U).");
		res = false;
	}

	if (mcel_payload_commit(hash, false, bytes, SIZE_MAX) != false)
	{
		puts("Unexpected payload_commit acceptance at argument 4 (SIZE_MAX).");
		res = false;
	}

	return res;
}

/*! \brief Check record decryption buffer requirements.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_record_decrypt_payload_test(void)
{
	uint8_t output[MCEL_CHECKPOINT_BUNDLE_ENCODED_SIZE] = { 0U };
	uint8_t bytes[4U * MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t hash[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t nonce[MCEL_RCS_NONCE_SIZE] = { 0U };
	uint8_t secret[MCEL_RCS256_KEY_SIZE] = { 0U };
	bool res;

	res = true;

	if (mcel_record_decrypt_payload(NULL, bytes, sizeof(bytes), hash, 1U, secret, nonce) != false)
	{
		puts("Unexpected record_decrypt_payload acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_record_decrypt_payload(output, NULL, sizeof(bytes), hash, 1U, secret, nonce) != false)
	{
		puts("Unexpected record_decrypt_payload acceptance at argument 2 (NULL).");
		res = false;
	}

	if (mcel_record_decrypt_payload(output, bytes, sizeof(bytes), NULL, 1U, secret, nonce) != false)
	{
		puts("Unexpected record_decrypt_payload acceptance at argument 4 (NULL).");
		res = false;
	}

	if (mcel_record_decrypt_payload(output, bytes, sizeof(bytes), hash, 1U, NULL, nonce) != false)
	{
		puts("Unexpected record_decrypt_payload acceptance at argument 6 (NULL).");
		res = false;
	}

	if (mcel_record_decrypt_payload(output, bytes, sizeof(bytes), hash, 1U, secret, NULL) != false)
	{
		puts("Unexpected record_decrypt_payload acceptance at argument 7 (NULL).");
		res = false;
	}

	return res;
}

/*! \brief Check record header arguments.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_record_encode_header_test(void)
{
	mcel_record_header record = { 0U };
	uint8_t output[MCEL_CHECKPOINT_BUNDLE_ENCODED_SIZE] = { 0U };
	bool res;

	res = true;

	if (mcel_record_encode_header(NULL, &record) != false)
	{
		puts("Unexpected record_encode_header acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_record_encode_header(output, NULL) != false)
	{
		puts("Unexpected record_encode_header acceptance at argument 2 (NULL).");
		res = false;
	}

	return res;
}

/*! \brief Check record encryption parameter and size checks.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_record_encrypt_payload_test(void)
{
	uint8_t output[MCEL_CHECKPOINT_BUNDLE_ENCODED_SIZE] = { 0U };
	uint8_t bytes[4U * MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t hash[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t nonce[MCEL_RCS_NONCE_SIZE] = { 0U };
	uint8_t secret[MCEL_RCS256_KEY_SIZE] = { 0U };
	bool res;

	res = true;

	if (mcel_record_encrypt_payload(NULL, bytes, 1U, hash, 1U, secret, nonce) != false)
	{
		puts("Unexpected record_encrypt_payload acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_record_encrypt_payload(output, NULL, 1U, hash, 1U, secret, nonce) != false)
	{
		puts("Unexpected record_encrypt_payload acceptance at argument 2 (NULL).");
		res = false;
	}

	if (mcel_record_encrypt_payload(output, bytes, 0U, hash, 1U, secret, nonce) != false)
	{
		puts("Unexpected record_encrypt_payload acceptance at argument 3 (0U).");
		res = false;
	}

	if (mcel_record_encrypt_payload(output, bytes, SIZE_MAX, hash, 1U, secret, nonce) != false)
	{
		puts("Unexpected record_encrypt_payload acceptance at argument 3 (SIZE_MAX).");
		res = false;
	}

	if (mcel_record_encrypt_payload(output, bytes, 1U, hash, 1U, NULL, nonce) != false)
	{
		puts("Unexpected record_encrypt_payload acceptance at argument 6 (NULL).");
		res = false;
	}

	if (mcel_record_encrypt_payload(output, bytes, 1U, hash, 1U, secret, NULL) != false)
	{
		puts("Unexpected record_encrypt_payload acceptance at argument 7 (NULL).");
		res = false;
	}

	return res;
}

/*! \brief Check required record commitment inputs.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_record_commit_test(void)
{
	mcel_record_header record = { 0U };
	uint8_t hash[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t second[MCEL_BLOCK_HASH_SIZE] = { 0U };
	bool res;

	res = true;

	if (mcel_record_commit(NULL, &record, second) != false)
	{
		puts("Unexpected record_commit acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_record_commit(hash, NULL, second) != false)
	{
		puts("Unexpected record_commit acceptance at argument 2 (NULL).");
		res = false;
	}

	if (mcel_record_commit(hash, &record, NULL) != false)
	{
		puts("Unexpected record_commit acceptance at argument 3 (NULL).");
		res = false;
	}

	return res;
}

/*! \brief Check storage callback requirements.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_store_callbacks_initialize_test(void)
{
	mcel_store_callbacks store = { 0U };
	mcel_store_callbacks copy = { 0U };
	bool res;

	res = true;

	if (mcel_store_callbacks_initialize(NULL, &store, NULL) != false)
	{
		puts("Unexpected store_callbacks_initialize acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_store_callbacks_initialize(&copy, NULL, NULL) != false)
	{
		puts("Unexpected store_callbacks_initialize acceptance at argument 2 (NULL).");
		res = false;
	}

	if (mcel_store_callbacks_initialize(&copy, &store, NULL) != false)
	{
		puts("Unexpected callback setup without write.");
		res = false;
	}

	store.write = mceltest_write;

	if (mcel_store_callbacks_initialize(&copy, &store, NULL) != false)
	{
		puts("Unexpected callback setup without read.");
		res = false;
	}

	store.read = mceltest_read;

	if (mcel_store_callbacks_initialize(&copy, &store, NULL) != false)
	{
		puts("Unexpected callback setup without append.");
		res = false;
	}

	store.append = mceltest_append;

	if (mcel_store_callbacks_initialize(&copy, &store, NULL) != false)
	{
		puts("Unexpected callback setup without size.");
		res = false;
	}

	return res;
}

/*! \brief Check policy context and operation header requirements.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_policy_apply_test(void)
{
	mcel_record_header record = { 0U };
	mcel_policy policy = { 0U };
	mcel_policy_context context = { 0U };
	mcel_policy_errors error = mcel_policyerr_none;
	bool res;

	res = true;

	if (mcel_policy_apply(NULL, &policy, &context, mcel_policyop_append_record, &record, NULL) != false)
	{
		puts("Unexpected policy_apply acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_policy_apply(&error, NULL, &context, mcel_policyop_append_record, &record, NULL) != false)
	{
		puts("Unexpected policy_apply acceptance at argument 2 (NULL).");
		res = false;
	}

	if (mcel_policy_apply(&error, &policy, NULL, mcel_policyop_append_record, &record, NULL) != false)
	{
		puts("Unexpected policy_apply acceptance at argument 3 (NULL).");
		res = false;
	}

	if (mcel_policy_apply(&error, &policy, &context, mcel_policyop_append_record, NULL, NULL) != false || error != mcel_policyerr_invalid_parameter)
	{
		puts("Unexpected append_record policy status without header.");
		res = false;
	}

	if (mcel_policy_apply(&error, &policy, &context, mcel_policyop_seal_checkpoint, NULL, NULL) != false || error != mcel_policyerr_invalid_parameter)
	{
		puts("Unexpected seal_checkpoint policy status without header.");
		res = false;
	}

	return res;
}

/*! \brief Check integrity prerequisites and empty store audit selection.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_ledger_verify_integrity_test(void)
{
	mcel_ledger_state state = { 0U };
	mcel_checkpoint_audit_item items[2] = { 0 };
	uint8_t output[MCEL_CHECKPOINT_BUNDLE_ENCODED_SIZE] = { 0U };
	uint8_t pubkey[MCEL_ASYMMETRIC_VERIFY_KEY_SIZE] = { 0U };
	bool res;

	res = true;

	if (mcel_ledger_verify_integrity(NULL, output, sizeof(output), NULL, 0U) != false)
	{
		puts("Unexpected ledger_verify_integrity acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_ledger_verify_integrity(&state, NULL, sizeof(output), NULL, 0U) != false)
	{
		puts("Unexpected ledger_verify_integrity acceptance at argument 2 (NULL).");
		res = false;
	}

	if (mcel_ledger_verify_integrity(&state, output, 0U, NULL, 0U) != false)
	{
		puts("Unexpected ledger_verify_integrity acceptance at argument 3 (0U).");
		res = false;
	}

	if (mcel_ledger_verify_integrity(&state, output, sizeof(output), NULL, 0U) != false)
	{
		puts("Unexpected integrity status without size.");
		res = false;
	}

	state.store.size = mceltest_size;

	if (mcel_ledger_verify_integrity(&state, output, sizeof(output), NULL, 0U) != false)
	{
		puts("Unexpected integrity status without read.");
		res = false;
	}

	state.store.read = mceltest_read;

	if (mcel_ledger_verify_integrity(&state, output, sizeof(output), NULL, 0U) != false)
	{
		puts("Unexpected integrity status without publickey.");
		res = false;
	}

	state.publickey = pubkey;

	state.have_head = 0U;

	if (mcel_ledger_verify_integrity(&state, output, sizeof(output), items, 0U) != true)
	{
		puts("Unexpected empty store status for head 0 and audit count 0.");
		res = false;
	}

	state.have_head = 0U;

	if (mcel_ledger_verify_integrity(&state, output, sizeof(output), items, 1U) != false)
	{
		puts("Unexpected empty store status for head 0 and audit count 1.");
		res = false;
	}

	state.have_head = 1U;

	if (mcel_ledger_verify_integrity(&state, output, sizeof(output), items, 0U) != false)
	{
		puts("Unexpected empty store status for head 1 and audit count 0.");
		res = false;
	}

	state.have_head = 1U;

	if (mcel_ledger_verify_integrity(&state, output, sizeof(output), items, 1U) != false)
	{
		puts("Unexpected empty store status for head 1 and audit count 1.");
		res = false;
	}

	return res;
}

/*! \brief Check zero and descending consistency counts.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_merkle_consistency_proof_size_test(void)
{
	bool res;

	res = true;

	if (mcel_merkle_consistency_proof_size(0U, 2U) != 0U)
	{
		puts("Unexpected merkle_consistency_proof_size acceptance at argument 1 (0U).");
		res = false;
	}

	if (mcel_merkle_consistency_proof_size(1U, 0U) != 0U)
	{
		puts("Unexpected merkle_consistency_proof_size acceptance at argument 2 (0U).");
		res = false;
	}

	if (mcel_merkle_consistency_proof_size(3U, 2U) != 0U)
	{
		puts("Unexpected merkle_consistency_proof_size acceptance at argument 1 (3U).");
		res = false;
	}

	return res;
}

/*! \brief Check empty tree proof size.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_merkle_proof_size_test(void)
{
	bool res;

	res = true;

	if (mcel_merkle_proof_size(0U) != 0U)
	{
		puts("Unexpected merkle_proof_size acceptance at argument 1 (0U).");
		res = false;
	}

	return res;
}

/*! \brief Check membership output and index bounds.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_merkle_prove_member_test(void)
{
	uint8_t bytes[4U * MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t path[MCEL_BLOCK_HASH_SIZE] = { 0U };
	bool res;

	res = true;

	if (mcel_merkle_prove_member(NULL, sizeof(path), bytes, 2U, 0U) != false)
	{
		puts("Unexpected merkle_prove_member acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_merkle_prove_member(path, 0U, bytes, 2U, 0U) != false)
	{
		puts("Unexpected merkle_prove_member acceptance at argument 2 (0U).");
		res = false;
	}

	if (mcel_merkle_prove_member(path, sizeof(path), NULL, 2U, 0U) != false)
	{
		puts("Unexpected merkle_prove_member acceptance at argument 3 (NULL).");
		res = false;
	}

	if (mcel_merkle_prove_member(path, sizeof(path), bytes, 1U, 0U) != false)
	{
		puts("Unexpected merkle_prove_member acceptance at argument 4 (1U).");
		res = false;
	}

	if (mcel_merkle_prove_member(path, sizeof(path), bytes, 2U, 2U) != false)
	{
		puts("Unexpected merkle_prove_member acceptance at argument 5 (2U).");
		res = false;
	}

	if (mcel_merkle_prove_member(path, sizeof(path), bytes, SIZE_MAX, 0U) != false)
	{
		puts("Unexpected merkle_prove_member acceptance at argument 4 (SIZE_MAX).");
		res = false;
	}

	return res;
}

/*! \brief Check root destination and count bounds.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_merkle_root_test(void)
{
	uint8_t bytes[4U * MCEL_BLOCK_HASH_SIZE] = { 0U };
	bool res;

	res = true;

	if (mcel_merkle_root(NULL, bytes, 2U) != false)
	{
		puts("Unexpected merkle_root acceptance at argument 1 (NULL).");
		res = false;
	}

	return res;
}

/*! \brief Check required root hash output.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_merkle_root_hash_test(void)
{
	bool res;

	res = true;

	if (mcel_merkle_root_hash(NULL, mcel_domain_node) != false)
	{
		puts("Unexpected merkle_root_hash acceptance at argument 1 (NULL).");
		res = false;
	}

	return res;
}

/*! \brief Check membership verification input requirements.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_merkle_member_verify_test(void)
{
	uint8_t hash[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t second[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t path[MCEL_BLOCK_HASH_SIZE] = { 0U };
	bool res;

	res = true;

	if (mcel_merkle_member_verify(NULL, second, path, sizeof(path), 2U, 0U) != false)
	{
		puts("Unexpected merkle_member_verify acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_merkle_member_verify(hash, NULL, path, sizeof(path), 2U, 0U) != false)
	{
		puts("Unexpected merkle_member_verify acceptance at argument 2 (NULL).");
		res = false;
	}

	if (mcel_merkle_member_verify(hash, second, NULL, sizeof(path), 2U, 0U) != false)
	{
		puts("Unexpected merkle_member_verify acceptance at argument 3 (NULL).");
		res = false;
	}

	if (mcel_merkle_member_verify(hash, second, path, 0U, 2U, 0U) != false)
	{
		puts("Unexpected merkle_member_verify acceptance at argument 4 (0U).");
		res = false;
	}

	if (mcel_merkle_member_verify(hash, second, path, sizeof(path), 1U, 0U) != false)
	{
		puts("Unexpected merkle_member_verify acceptance at argument 5 (1U).");
		res = false;
	}

	if (mcel_merkle_member_verify(hash, second, path, sizeof(path), 2U, 2U) != false)
	{
		puts("Unexpected merkle_member_verify acceptance at argument 6 (2U).");
		res = false;
	}

	return res;
}

/*! \brief Check proof construction arguments and position bounds.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_proof_generate_test(void)
{
	mcel_merkle_proof proof = { 0U };
	uint8_t bytes[4U * MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t hash[MCEL_BLOCK_HASH_SIZE] = { 0U };
	bool res;

	res = true;

	if (mcel_proof_generate(NULL, bytes, 2U, 0U, hash) != false)
	{
		puts("Unexpected proof_generate acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_proof_generate(&proof, NULL, 2U, 0U, hash) != false)
	{
		puts("Unexpected proof_generate acceptance at argument 2 (NULL).");
		res = false;
	}

	if (mcel_proof_generate(&proof, bytes, 0U, 0U, hash) != false)
	{
		puts("Unexpected proof_generate acceptance at argument 3 (0U).");
		res = false;
	}

	if (mcel_proof_generate(&proof, bytes, 2U, 0U, NULL) != false)
	{
		puts("Unexpected proof_generate acceptance at argument 5 (NULL).");
		res = false;
	}

	if (mcel_proof_generate(&proof, bytes, SIZE_MAX, 0U, hash) != false)
	{
		puts("Unexpected proof_generate acceptance at argument 3 (SIZE_MAX).");
		res = false;
	}

	if (mcel_proof_generate(&proof, bytes, 2U, 2U, hash) != false)
	{
		puts("Unexpected proof_generate acceptance at argument 4 (2U).");
		res = false;
	}

	return res;
}

/*! \brief Check proof metadata and borrowed path requirements.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_proof_verify_test(void)
{
	mcel_merkle_proof proof = { 0U };
	uint8_t bytes[4U * MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t hash[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t* nodes[1] = { NULL };
	bool res;

	res = true;

	if (mcel_proof_verify(NULL, hash, 2U) != false)
	{
		puts("Unexpected proof_verify acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_proof_verify(&proof, NULL, 2U) != false)
	{
		puts("Unexpected proof_verify acceptance at argument 2 (NULL).");
		res = false;
	}

	proof.ledgerrecordcount = 2U;

	proof.recordposition = 2U;

	if (mcel_proof_verify(&proof, hash, 2U) != false)
	{
		puts("Unexpected proof acceptance for position.");
		res = false;
	}

	proof.recordposition = 0U;

	if (mcel_proof_verify(&proof, hash, 2U) != false)
	{
		puts("Unexpected proof acceptance for version.");
		res = false;
	}

	proof.version = MCEL_PROOF_VERSION;
	proof.pathlength = MCEL_MERKLE_PROOF_HASHES_MAX + 1U;

	if (mcel_proof_verify(&proof, hash, 2U) != false)
	{
		puts("Unexpected proof acceptance for depth limit.");
		res = false;
	}

	proof.pathlength = 0U;

	if (mcel_proof_verify(&proof, hash, 2U) != false)
	{
		puts("Unexpected proof acceptance for path length.");
		res = false;
	}

	proof.pathlength = 1U;

	if (mcel_proof_verify(&proof, hash, 2U) != false)
	{
		puts("Unexpected proof acceptance for missing path.");
		res = false;
	}

	proof.pathhashes = nodes;

	if (mcel_proof_verify(&proof, hash, 2U) != false)
	{
		puts("Unexpected proof acceptance for missing directions.");
		res = false;
	}

	proof.pathdirections = bytes;

	if (mcel_proof_verify(&proof, hash, 2U) != false)
	{
		puts("Unexpected proof acceptance for absent sibling.");
		res = false;
	}

	return res;
}

/*! \brief Check proof serialization arguments and bounded length.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_proof_serialize_test(void)
{
	mcel_merkle_proof proof = { 0U };
	size_t length = 0U;
	uint8_t output[MCEL_CHECKPOINT_BUNDLE_ENCODED_SIZE] = { 0U };
	bool res;

	res = true;

	proof.pathlength = MCEL_MERKLE_PROOF_HASHES_MAX + 1U;

	if (mcel_proof_serialize(NULL, sizeof(output), &proof, &length) != false)
	{
		puts("Unexpected proof_serialize acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_proof_serialize(output, 0U, &proof, &length) != false)
	{
		puts("Unexpected proof_serialize acceptance at argument 2 (0U).");
		res = false;
	}

	if (mcel_proof_serialize(output, sizeof(output), NULL, &length) != false)
	{
		puts("Unexpected proof_serialize acceptance at argument 3 (NULL).");
		res = false;
	}

	if (mcel_proof_serialize(output, sizeof(output), &proof, NULL) != false)
	{
		puts("Unexpected proof_serialize acceptance at argument 4 (NULL).");
		res = false;
	}

	if (mcel_proof_serialize(output, sizeof(output), &proof, &length) != false)
	{
		puts("Unexpected serialization beyond path limit.");
		res = false;
	}

	return res;
}

/*! \brief Check proof input pointers.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_proof_deserialize_test(void)
{
	mcel_merkle_proof proof = { 0U };
	uint8_t bytes[4U * MCEL_BLOCK_HASH_SIZE] = { 0U };
	bool res;

	res = true;

	if (mcel_proof_deserialize(NULL, bytes, sizeof(bytes)) != false)
	{
		puts("Unexpected proof_deserialize acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_proof_deserialize(&proof, NULL, sizeof(bytes)) != false)
	{
		puts("Unexpected proof_deserialize acceptance at argument 2 (NULL).");
		res = false;
	}

	return res;
}

/*! \brief Check query inputs and position capacity.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_query_execute_test(void)
{
	mcel_query_filter filter = { 0U };
	mcel_query_result result = { 0U };
	const void* headers[1] = { NULL };
	bool res;

	res = true;

	if (mcel_query_execute(NULL, headers, NULL, NULL, 1U, &filter, NULL) != false)
	{
		puts("Unexpected query_execute acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_query_execute(&result, NULL, NULL, NULL, 1U, &filter, NULL) != false)
	{
		puts("Unexpected query_execute acceptance at argument 2 (NULL).");
		res = false;
	}

	if (mcel_query_execute(&result, headers, NULL, NULL, 1U, NULL, NULL) != false)
	{
		puts("Unexpected query_execute acceptance at argument 6 (NULL).");
		res = false;
	}

	if (mcel_query_execute(&result, headers, NULL, NULL, SIZE_MAX, &filter, NULL) != false)
	{
		puts("Unexpected query_execute acceptance at argument 5 (SIZE_MAX).");
		res = false;
	}

	return res;
}

/*! \brief Check count destination and filter requirements.
 * \return True if every release response agrees with its expected status.
 * \remarks Serial fixture. All inputs are local and borrowed for each call.
 */
static bool mceltest_query_count_test(void)
{
	mcel_query_filter filter = { 0U };
	const void* headers[1] = { NULL };
	size_t length = 0U;
	bool res;

	res = true;

	if (mcel_query_count(NULL, headers, 1U, &filter) != false)
	{
		puts("Unexpected query_count acceptance at argument 1 (NULL).");
		res = false;
	}

	if (mcel_query_count(&length, NULL, 1U, &filter) != false)
	{
		puts("Unexpected query_count acceptance at argument 2 (NULL).");
		res = false;
	}

	if (mcel_query_count(&length, headers, 1U, NULL) != false)
	{
		puts("Unexpected query_count acceptance at argument 4 (NULL).");
		res = false;
	}

	return res;
}

/*! \brief Run each release response check once in sequence on the calling thread.
 * \return Zero if all checks succeed, one on any unexpected response.
 */
int main(void)
{
	size_t passed;

	passed = 0U;
	puts("QRCS MCEL public release API qualification");

	if (mceltest_anchor_commit_test() == true)
	{
		puts("[PASS] API-01 anchor commitment input requirements");
		++passed;
	}
	else
	{
		puts("[FAIL] API-01 anchor commitment input requirements");
	}

	if (mceltest_anchor_reference_encode_test() == true)
	{
		puts("[PASS] API-02 anchor fields and encoding arguments");
		++passed;
	}
	else
	{
		puts("[FAIL] API-02 anchor fields and encoding arguments");
	}

	if (mceltest_anchor_reference_verify_test() == true)
	{
		puts("[PASS] API-03 absent anchor input and empty encoding");
		++passed;
	}
	else
	{
		puts("[FAIL] API-03 absent anchor input and empty encoding");
	}

	if (mceltest_domain_hash_message_test() == true)
	{
		puts("[PASS] API-04 required domain digest destination");
		++passed;
	}
	else
	{
		puts("[FAIL] API-04 required domain digest destination");
	}

	if (mceltest_index_create_test() == true)
	{
		puts("[PASS] API-05 required index destination");
		++passed;
	}
	else
	{
		puts("[FAIL] API-05 required index destination");
	}

	if (mceltest_index_insert_test() == true)
	{
		puts("[PASS] API-06 index key and bucket prerequisites");
		++passed;
	}
	else
	{
		puts("[FAIL] API-06 index key and bucket prerequisites");
	}

	if (mceltest_index_lookup_test() == true)
	{
		puts("[PASS] API-07 lookup key and result storage requirements");
		++passed;
	}
	else
	{
		puts("[FAIL] API-07 lookup key and result storage requirements");
	}

	if (mceltest_index_rebuild_test() == true)
	{
		puts("[PASS] API-08 index rebuild source and extractor requirements");
		++passed;
	}
	else
	{
		puts("[FAIL] API-08 index rebuild source and extractor requirements");
	}

	if (mceltest_index_update_test() == true)
	{
		puts("[PASS] API-09 index update source and extractor requirements");
		++passed;
	}
	else
	{
		puts("[FAIL] API-09 index update source and extractor requirements");
	}

	if (mceltest_index_verify_test() == true)
	{
		puts("[PASS] API-10 index verify source and extractor requirements");
		++passed;
	}
	else
	{
		puts("[FAIL] API-10 index verify source and extractor requirements");
	}

	if (mceltest_index_compute_hash_test() == true)
	{
		puts("[PASS] API-11 required index and digest arguments");
		++passed;
	}
	else
	{
		puts("[FAIL] API-11 required index and digest arguments");
	}

	if (mceltest_block_commit_test() == true)
	{
		puts("[PASS] API-12 block commitment inputs");
		++passed;
	}
	else
	{
		puts("[FAIL] API-12 block commitment inputs");
	}

	if (mceltest_block_encode_test() == true)
	{
		puts("[PASS] API-13 block encoding buffers and count");
		++passed;
	}
	else
	{
		puts("[FAIL] API-13 block encoding buffers and count");
	}

	if (mceltest_block_encoded_size_test() == true)
	{
		puts("[PASS] API-14 zero record count sizing");
		++passed;
	}
	else
	{
		puts("[FAIL] API-14 zero record count sizing");
	}

	if (mceltest_block_encode_header_test() == true)
	{
		puts("[PASS] API-15 block header arguments");
		++passed;
	}
	else
	{
		puts("[FAIL] API-15 block header arguments");
	}

	if (mceltest_block_seal_test() == true)
	{
		puts("[PASS] API-16 block outputs and missing leaf storage");
		++passed;
	}
	else
	{
		puts("[FAIL] API-16 block outputs and missing leaf storage");
	}

	if (mceltest_checkpoint_audit_path_verify_test() == true)
	{
		puts("[PASS] API-17 audit prerequisites and early stop on absent bundle");
		++passed;
	}
	else
	{
		puts("[FAIL] API-17 audit prerequisites and early stop on absent bundle");
	}

	if (mceltest_checkpoint_bundle_encoded_size_test() == true)
	{
		puts("[PASS] API-18 empty signature sizing");
		++passed;
	}
	else
	{
		puts("[FAIL] API-18 empty signature sizing");
	}

	if (mceltest_checkpoint_bundle_encode_test() == true)
	{
		puts("[PASS] API-19 bundle buffers and signature length");
		++passed;
	}
	else
	{
		puts("[FAIL] API-19 bundle buffers and signature length");
	}

	if (mceltest_checkpoint_bundle_verify_test() == true)
	{
		puts("[PASS] API-20 bundle result and verification inputs");
		++passed;
	}
	else
	{
		puts("[FAIL] API-20 bundle result and verification inputs");
	}

	if (mceltest_checkpoint_chain_link_verify_test() == true)
	{
		puts("[PASS] API-21 required checkpoint link inputs");
		++passed;
	}
	else
	{
		puts("[FAIL] API-21 required checkpoint link inputs");
	}

	if (mceltest_checkpoint_commit_test() == true)
	{
		puts("[PASS] API-22 required checkpoint commitment inputs");
		++passed;
	}
	else
	{
		puts("[FAIL] API-22 required checkpoint commitment inputs");
	}

	if (mceltest_checkpoint_consistency_verify_test() == true)
	{
		puts("[PASS] API-23 consistency witness count ordering and presence");
		++passed;
	}
	else
	{
		puts("[FAIL] API-23 consistency witness count ordering and presence");
	}

	if (mceltest_checkpoint_decode_header_test() == true)
	{
		puts("[PASS] API-24 checkpoint decode arguments");
		++passed;
	}
	else
	{
		puts("[FAIL] API-24 checkpoint decode arguments");
	}

	if (mceltest_checkpoint_encode_header_test() == true)
	{
		puts("[PASS] API-25 checkpoint encode arguments");
		++passed;
	}
	else
	{
		puts("[FAIL] API-25 checkpoint encode arguments");
	}

	if (mceltest_checkpoint_prove_consistency_test() == true)
	{
		puts("[PASS] API-26 consistency proof output and count bounds");
		++passed;
	}
	else
	{
		puts("[FAIL] API-26 consistency proof output and count bounds");
	}

	if (mceltest_checkpoint_seal_test() == true)
	{
		puts("[PASS] API-27 checkpoint sealing argument requirements");
		++passed;
	}
	else
	{
		puts("[FAIL] API-27 checkpoint sealing argument requirements");
	}

	if (mceltest_checkpoint_sign_test() == true)
	{
		puts("[PASS] API-28 signing interface parameter checks");
		++passed;
	}
	else
	{
		puts("[FAIL] API-28 signing interface parameter checks");
	}

	if (mceltest_checkpoint_verify_test() == true)
	{
		puts("[PASS] API-29 verification interface parameter checks");
		++passed;
	}
	else
	{
		puts("[FAIL] API-29 verification interface parameter checks");
	}

	if (mceltest_keyrotate_payload_size_test() == true)
	{
		puts("[PASS] API-30 empty rotation key sizing");
		++passed;
	}
	else
	{
		puts("[FAIL] API-30 empty rotation key sizing");
	}

	if (mceltest_keyrotate_record_create_test() == true)
	{
		puts("[PASS] API-31 key rotation header and output requirements");
		++passed;
	}
	else
	{
		puts("[FAIL] API-31 key rotation header and output requirements");
	}

	if (mceltest_ledger_append_record_test() == true)
	{
		puts("[PASS] API-32 record append prerequisites and absent callback");
		++passed;
	}
	else
	{
		puts("[FAIL] API-32 record append prerequisites and absent callback");
	}

	if (mceltest_ledger_initialize_test() == true)
	{
		puts("[PASS] API-33 ledger namespace and head buffer requirements");
		++passed;
	}
	else
	{
		puts("[FAIL] API-33 ledger namespace and head buffer requirements");
	}

	if (mceltest_ledger_get_checkpoint_head_test() == true)
	{
		puts("[PASS] API-34 ledger head output requirements");
		++passed;
	}
	else
	{
		puts("[FAIL] API-34 ledger head output requirements");
	}

	if (mceltest_ledger_seal_block_test() == true)
	{
		puts("[PASS] API-35 ledger block requirements and absent append callback");
		++passed;
	}
	else
	{
		puts("[FAIL] API-35 ledger block requirements and absent append callback");
	}

	if (mceltest_ledger_seal_checkpoint_test() == true)
	{
		puts("[PASS] API-36 ledger checkpoint requirements and absent append callback");
		++passed;
	}
	else
	{
		puts("[FAIL] API-36 ledger checkpoint requirements and absent append callback");
	}

	if (mceltest_payload_commit_test() == true)
	{
		puts("[PASS] API-37 payload destination and length bounds");
		++passed;
	}
	else
	{
		puts("[FAIL] API-37 payload destination and length bounds");
	}

	if (mceltest_record_decrypt_payload_test() == true)
	{
		puts("[PASS] API-38 record decryption buffer requirements");
		++passed;
	}
	else
	{
		puts("[FAIL] API-38 record decryption buffer requirements");
	}

	if (mceltest_record_encode_header_test() == true)
	{
		puts("[PASS] API-39 record header arguments");
		++passed;
	}
	else
	{
		puts("[FAIL] API-39 record header arguments");
	}

	if (mceltest_record_encrypt_payload_test() == true)
	{
		puts("[PASS] API-40 record encryption parameter and size checks");
		++passed;
	}
	else
	{
		puts("[FAIL] API-40 record encryption parameter and size checks");
	}

	if (mceltest_record_commit_test() == true)
	{
		puts("[PASS] API-41 required record commitment inputs");
		++passed;
	}
	else
	{
		puts("[FAIL] API-41 required record commitment inputs");
	}

	if (mceltest_store_callbacks_initialize_test() == true)
	{
		puts("[PASS] API-42 storage callback requirements");
		++passed;
	}
	else
	{
		puts("[FAIL] API-42 storage callback requirements");
	}

	if (mceltest_policy_apply_test() == true)
	{
		puts("[PASS] API-43 policy context and operation header requirements");
		++passed;
	}
	else
	{
		puts("[FAIL] API-43 policy context and operation header requirements");
	}

	if (mceltest_ledger_verify_integrity_test() == true)
	{
		puts("[PASS] API-44 integrity prerequisites and empty store audit selection");
		++passed;
	}
	else
	{
		puts("[FAIL] API-44 integrity prerequisites and empty store audit selection");
	}

	if (mceltest_merkle_consistency_proof_size_test() == true)
	{
		puts("[PASS] API-45 zero and descending consistency counts");
		++passed;
	}
	else
	{
		puts("[FAIL] API-45 zero and descending consistency counts");
	}

	if (mceltest_merkle_proof_size_test() == true)
	{
		puts("[PASS] API-46 empty tree proof size");
		++passed;
	}
	else
	{
		puts("[FAIL] API-46 empty tree proof size");
	}

	if (mceltest_merkle_prove_member_test() == true)
	{
		puts("[PASS] API-47 membership output and index bounds");
		++passed;
	}
	else
	{
		puts("[FAIL] API-47 membership output and index bounds");
	}

	if (mceltest_merkle_root_test() == true)
	{
		puts("[PASS] API-48 root destination and count bounds");
		++passed;
	}
	else
	{
		puts("[FAIL] API-48 root destination and count bounds");
	}

	if (mceltest_merkle_root_hash_test() == true)
	{
		puts("[PASS] API-49 required root hash output");
		++passed;
	}
	else
	{
		puts("[FAIL] API-49 required root hash output");
	}

	if (mceltest_merkle_member_verify_test() == true)
	{
		puts("[PASS] API-50 membership verification input requirements");
		++passed;
	}
	else
	{
		puts("[FAIL] API-50 membership verification input requirements");
	}

	if (mceltest_proof_generate_test() == true)
	{
		puts("[PASS] API-51 proof construction arguments and position bounds");
		++passed;
	}
	else
	{
		puts("[FAIL] API-51 proof construction arguments and position bounds");
	}

	if (mceltest_proof_verify_test() == true)
	{
		puts("[PASS] API-52 proof metadata and borrowed path requirements");
		++passed;
	}
	else
	{
		puts("[FAIL] API-52 proof metadata and borrowed path requirements");
	}

	if (mceltest_proof_serialize_test() == true)
	{
		puts("[PASS] API-53 proof serialization arguments and bounded length");
		++passed;
	}
	else
	{
		puts("[FAIL] API-53 proof serialization arguments and bounded length");
	}

	if (mceltest_proof_deserialize_test() == true)
	{
		puts("[PASS] API-54 proof input pointers");
		++passed;
	}
	else
	{
		puts("[FAIL] API-54 proof input pointers");
	}

	if (mceltest_query_execute_test() == true)
	{
		puts("[PASS] API-55 query inputs and position capacity");
		++passed;
	}
	else
	{
		puts("[FAIL] API-55 query inputs and position capacity");
	}

	if (mceltest_query_count_test() == true)
	{
		puts("[PASS] API-56 count destination and filter requirements");
		++passed;
	}
	else
	{
		puts("[FAIL] API-56 count destination and filter requirements");
	}

	printf("%zu of 56 release API checks passed\n", passed);

	return (passed == 56U) ? 0 : 1;
}
