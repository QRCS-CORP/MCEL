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

/*! \file appendix_test.c
 * \brief Verify the nine public Appendix A values against the native ledger API.
 */

#include "mcel.h"
#include "anchor.h"
#include "merkle.h"
#include "consoleutils.h"
#include "intutils.h"
#include "memutils.h"

/*!
 * \brief Compare a native result with a fixed commitment and report the named verdict.
 * \param ok True if the native operation succeeded.
 * \param actual Borrowed 32-byte result.
 * \param expected Borrowed 32-byte Appendix A value.
 * \param label Borrowed null-terminated object name.
 * \return True on successful computation and equality, false on error or mismatch.
 * \remarks No pointers are retained. Serialize access to the test console.
 */
static bool mceltest_appendix_check(bool ok, const uint8_t* actual, const uint8_t* expected, const char* label)
{
	bool res;

	res = ok && qsc_intutils_are_equal8(actual, expected, MCEL_BLOCK_HASH_SIZE);

	if (res == true)
	{
		qsc_consoleutils_print_safe("[PASS] ");
	}
	else if (ok == false)
	{
		qsc_consoleutils_print_safe("[FAIL] Native computation failed for ");
	}
	else
	{
		qsc_consoleutils_print_safe("[FAIL] Appendix A digest mismatch for ");
	}

	qsc_consoleutils_print_line(label);

	return res;
}

/*!
 * \brief Reproduce the dependent Appendix A ledger fixture in wire order.
 * \return True if every commitment matches, false on any API error or mismatch.
 * \remarks Uses disposable local buffers and immutable public vectors. Run serially.
 */
static bool mceltest_appendix_vectors(void)
{
	static const uint8_t exp_ptxt[MCEL_BLOCK_HASH_SIZE] =
	{
		0x81U, 0xEEU, 0xF3U, 0xA2U, 0x53U, 0xB6U, 0x1DU, 0x71U,
		0xE0U, 0x77U, 0x02U, 0x80U, 0xD6U, 0x77U, 0xD4U, 0xA7U,
		0xE7U, 0xC1U, 0x81U, 0x0FU, 0x42U, 0xFAU, 0x53U, 0x53U,
		0x82U, 0x62U, 0x08U, 0x27U, 0x05U, 0x82U, 0xD7U, 0x94U
	};
	static const uint8_t exp_ctxt[MCEL_BLOCK_HASH_SIZE] =
	{
		0x1FU, 0x0EU, 0x2BU, 0x20U, 0xFBU, 0x0FU, 0xA8U, 0xCFU,
		0xB5U, 0x64U, 0x88U, 0x51U, 0x86U, 0x7AU, 0x29U, 0x62U,
		0x31U, 0x84U, 0x8AU, 0x84U, 0x75U, 0x34U, 0x47U, 0x93U,
		0x9AU, 0x6DU, 0xD4U, 0x0AU, 0x4BU, 0xBEU, 0x59U, 0x61U
	};
	static const uint8_t exp_record[MCEL_BLOCK_HASH_SIZE] =
	{
		0x86U, 0x48U, 0xD9U, 0x83U, 0x07U, 0xB9U, 0x84U, 0x88U,
		0x35U, 0x8FU, 0x22U, 0x31U, 0x7CU, 0x27U, 0xE3U, 0x67U,
		0x67U, 0x87U, 0xA5U, 0xADU, 0xDFU, 0x50U, 0xDAU, 0x02U,
		0xF2U, 0xBCU, 0x57U, 0x0EU, 0xBEU, 0xC3U, 0x62U, 0xD3U
	};
	static const uint8_t exp_empty[MCEL_BLOCK_HASH_SIZE] =
	{
		0x15U, 0x38U, 0x38U, 0x3EU, 0xD7U, 0x4EU, 0x57U, 0x20U,
		0x1AU, 0x4AU, 0xB6U, 0x9DU, 0xF3U, 0xD2U, 0xB3U, 0x7DU,
		0xFCU, 0x65U, 0x0EU, 0xA1U, 0x48U, 0x86U, 0x38U, 0xB9U,
		0xDCU, 0xD3U, 0x52U, 0xABU, 0x19U, 0x84U, 0xACU, 0xF1U
	};
	static const uint8_t exp_root[MCEL_BLOCK_HASH_SIZE] =
	{
		0xB8U, 0x15U, 0x48U, 0x7FU, 0x3EU, 0xC6U, 0xEDU, 0x4AU,
		0x67U, 0xF4U, 0xD6U, 0x6CU, 0xFDU, 0xA1U, 0x42U, 0x03U,
		0x1EU, 0x3DU, 0xC7U, 0x92U, 0x19U, 0xAAU, 0x9CU, 0x5BU,
		0xECU, 0x1DU, 0x69U, 0x79U, 0xB9U, 0x95U, 0xF9U, 0x6AU
	};
	static const uint8_t exp_block[MCEL_BLOCK_HASH_SIZE] =
	{
		0x4DU, 0x98U, 0x42U, 0xD0U, 0xADU, 0x2AU, 0x61U, 0xF9U,
		0x72U, 0xBDU, 0x49U, 0xC8U, 0xBAU, 0xFBU, 0x51U, 0xBFU,
		0xD1U, 0x71U, 0x6FU, 0x73U, 0xCAU, 0x50U, 0xE8U, 0x01U,
		0xA2U, 0xCEU, 0x73U, 0xB1U, 0xDEU, 0xC1U, 0x1DU, 0x68U
	};
	static const uint8_t exp_first[MCEL_BLOCK_HASH_SIZE] =
	{
		0xB5U, 0x99U, 0xD2U, 0xB8U, 0xC4U, 0x3CU, 0xC9U, 0x8BU,
		0xF8U, 0xC4U, 0x71U, 0x51U, 0x83U, 0x8BU, 0x16U, 0x0CU,
		0xA0U, 0x3EU, 0x99U, 0x56U, 0x67U, 0x53U, 0x63U, 0x9FU,
		0xFBU, 0x89U, 0xB5U, 0x86U, 0x26U, 0x49U, 0xC5U, 0xBDU
	};
	static const uint8_t exp_second[MCEL_BLOCK_HASH_SIZE] =
	{
		0xF1U, 0x04U, 0x4AU, 0xA2U, 0xBAU, 0x16U, 0x60U, 0x8DU,
		0xA0U, 0x1DU, 0x23U, 0xECU, 0xC4U, 0xFCU, 0x3DU, 0x5CU,
		0x62U, 0xEBU, 0xA8U, 0x36U, 0x8BU, 0xB5U, 0xF3U, 0xD3U,
		0x02U, 0x58U, 0x9EU, 0x54U, 0xE2U, 0x36U, 0x70U, 0xCAU
	};
	static const uint8_t exp_anchor[MCEL_BLOCK_HASH_SIZE] =
	{
		0x86U, 0x54U, 0x0DU, 0x98U, 0x7FU, 0x64U, 0x47U, 0x53U,
		0xC5U, 0xFEU, 0xBDU, 0x07U, 0xBDU, 0xCEU, 0x8DU, 0x34U,
		0x55U, 0xADU, 0x7CU, 0xFBU, 0x70U, 0x84U, 0xA3U, 0xD6U,
		0x95U, 0x59U, 0xE4U, 0xC0U, 0xBEU, 0x0FU, 0x0CU, 0x50U
	};
	const uint8_t payload[6U] = { 0x41U, 0x42U, 0x43U, 0x44U, 0x45U, 0x46U };
	const uint8_t chain[4U] = { 0x74U, 0x65U, 0x73U, 0x74U };
	const uint8_t ref[2U] = { 0x30U, 0x31U };
	const uint8_t zero[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t leaves[3U * MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t root[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t digest[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t first[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t second[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t encoded[MCEL_ANCHOR_REFERENCE_HEADER_SIZE + sizeof(chain) + sizeof(ref)] = { 0U };
	mcel_record_header rec = { 0U };
	mcel_block_header blk = { 0U };
	mcel_checkpoint_header chk = { 0U };
	mcel_anchor_reference anchor = { 0U };
	bool ok;
	bool res;

	for (size_t i = 0U; i < sizeof(rec.keyid); ++i)
	{
		rec.keyid[i] = (uint8_t)i;
	}

	qsc_memutils_copy(blk.keyid, rec.keyid, sizeof(blk.keyid));
	qsc_memutils_copy(chk.keyid, rec.keyid, sizeof(chk.keyid));
	rec.sequence = 1U;
	rec.timestamp = 100U;
	rec.type = (uint32_t)mcel_record_type_event;
	rec.version = 1U;
	rec.payload_len = 1U;

	ok = mcel_payload_commit(digest, false, payload, 1U);
	res = mceltest_appendix_check(ok, digest, exp_ptxt, "PTXT");
	ok = ok && mcel_record_commit(leaves, &rec, digest);
	res = mceltest_appendix_check(ok, leaves, exp_record, "Record 1") && res;

	for (size_t i = 1U; i < 3U; ++i)
	{
		rec.sequence += 1U;
		rec.timestamp += 1U;
		rec.payload_len += 1U;
		ok = ok && mcel_payload_commit(digest, false, payload + ((i == 1U) ? 1U : 3U), rec.payload_len);
		ok = ok && mcel_record_commit(leaves + (i * MCEL_BLOCK_HASH_SIZE), &rec, digest);
	}

	ok = ok && mcel_merkle_root(root, leaves, 3U);
	res = mceltest_appendix_check(ok, root, exp_root, "Three-leaf root") && res;
	blk.block_sequence = 1U;
	blk.first_record_seq = 1U;
	blk.timestamp = 110U;
	blk.record_count = 3U;
	blk.version = 1U;
	res = mceltest_appendix_check(ok && mcel_block_commit(digest, &blk, root), digest, exp_block, "Block") && res;

	chk.chk_sequence = 1U;
	chk.first_record_seq = 1U;
	chk.timestamp = 111U;
	chk.record_count = 3U;
	chk.version = 1U;
	ok = ok && mcel_checkpoint_commit(first, &chk, root, zero);
	res = mceltest_appendix_check(ok, first, exp_first, "Checkpoint 1") && res;
	chk.chk_sequence = 2U;
	chk.timestamp = 112U;
	ok = ok && mcel_checkpoint_commit(second, &chk, root, first);
	res = mceltest_appendix_check(ok, second, exp_second, "Checkpoint 2") && res;

	anchor.version = 1U;
	anchor.type = 1U;
	anchor.chain_id = chain;
	anchor.reference = ref;
	anchor.chain_id_len = (uint16_t)sizeof(chain);
	anchor.reference_len = (uint16_t)sizeof(ref);
	ok = ok && mcel_anchor_reference_encode(encoded, sizeof(encoded), &anchor);
	ok = ok && mcel_anchor_commit(digest, second, encoded, sizeof(encoded));
	res = mceltest_appendix_check(ok, digest, exp_anchor, "Anchor") && res;

	ok = mcel_payload_commit(digest, true, payload, 1U);
	res = mceltest_appendix_check(ok, digest, exp_ctxt, "CTXT") && res;
	ok = mcel_merkle_root(digest, NULL, 0U);
	res = mceltest_appendix_check(ok, digest, exp_empty, "Empty root") && res;

	return res;
}

/*!
 * \brief Run the non-interactive Appendix A conformance fixture.
 * \return Zero for nine matching values, one on failure.
 * \remarks Single-threaded and non-blocking in CI.
 */
int main(void)
{
	bool res;

	qsc_consoleutils_print_line("QRCS MCEL Appendix A conformance test");
	res = mceltest_appendix_vectors();

	if (res == true)
	{
		qsc_consoleutils_print_line("Summary: all nine Appendix A commitments matched.");
	}
	else
	{
		qsc_consoleutils_print_line("Summary: Appendix A conformance failed.");
	}

	return res ? 0 : 1;
}
