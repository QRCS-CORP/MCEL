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

/*! \file wire_test.c
 * \brief Noninteractive, single-threaded comparisons with independent binary fixtures.
 */
#include "anchor.h"
#include "mcel.h"
#include "intutils.h"
#include <stdio.h>

/*! \brief Fill a caller-owned 32-byte identifier with a public pattern.
 * \param keyid Writable identifier, exclusively owned during the call.
 */
static void wire_keyid(uint8_t* keyid)
{
	for (size_t i = 0U; i < 32U; ++i)
	{
		keyid[i] = (uint8_t)i;
	}
}

/*! \brief Compare an encoded record with the first 58 fixture bytes.
 * \param input Borrowed fixture bytes, read only.
 * \return True on successful encoding and byte equality.
 */
static bool wire_record_test(const uint8_t* input)
{
	mcel_record_header hdr = { 0 };
	uint8_t output[MCEL_RECORD_HEADER_ENCODED_SIZE];

	wire_keyid(hdr.keyid);
	hdr.sequence = UINT64_C(0x0102030405060708);
	hdr.timestamp = UINT64_C(0x1112131415161718);
	hdr.payload_len = 66051U;
	hdr.type = 2U;
	hdr.version = 1U;

	return mcel_record_encode_header(output, &hdr) && qsc_intutils_are_equal8(output, input, sizeof(output));
}

/*! \brief Compare the block header with a 62-byte external encoding.
 * \param input Borrowed read-only block bytes.
 * \return True on successful encoding and byte equality.
 */
static bool wire_block_test(const uint8_t* input)
{
	mcel_block_header hdr = { 0 };
	uint8_t output[MCEL_BLOCK_HEADER_ENCODED_SIZE];

	wire_keyid(hdr.keyid);
	hdr.block_sequence = UINT64_C(0x0102030405060708);
	hdr.first_record_seq = UINT64_C(0x2122232425262728);
	hdr.timestamp = UINT64_C(0x1112131415161718);
	hdr.record_count = 257U;
	hdr.version = 1U;

	return mcel_block_encode_header(output, &hdr) && qsc_intutils_are_equal8(output, input, sizeof(output));
}

/*! \brief Decode external checkpoint fields and verify canonical re-encoding.
 * \param input Borrowed 62-byte read-only checkpoint.
 * \return False on a decoding, field, encoding or byte comparison error.
 */
static bool wire_checkpoint_test(const uint8_t* input)
{
	mcel_checkpoint_header hdr = { 0 };
	uint8_t output[MCEL_CHECKPOINT_HEADER_ENCODED_SIZE];
	uint8_t keyid[MCEL_CHECKPOINT_KEYID_SIZE];

	wire_keyid(keyid);

	return mcel_checkpoint_decode_header(&hdr, input) && hdr.chk_sequence == UINT64_C(0x3132333435363738) &&
		hdr.first_record_seq == UINT64_C(0x2122232425262728) && hdr.timestamp == UINT64_C(0x1112131415161718) &&
		hdr.record_count == 257U && hdr.flags == 0U && hdr.version == 1U &&
		qsc_intutils_are_equal8(hdr.keyid, keyid, sizeof(keyid)) && mcel_checkpoint_encode_header(output, &hdr) &&
		qsc_intutils_are_equal8(output, input, sizeof(output));
}

/*! \brief Verify the borrowed slices and canonical encoding of a binary anchor.
 * \param input Borrowed 268-byte read-only reference, valid throughout the call.
 * \return False on parsing, field, length, encoding or equality failure.
 */
static bool wire_anchor_test(const uint8_t* input)
{
	mcel_anchor_reference hdr = { 0 };
	const uint8_t chain[3U] = { 0x41U, 0x00U, 0xFFU };
	uint8_t reference[257U];
	uint8_t output[MCEL_ANCHOR_REFERENCE_HEADER_SIZE + sizeof(chain) + sizeof(reference)];

	for (size_t i = 0U; i < sizeof(reference); ++i)
	{
		reference[i] = (uint8_t)(i & 255U);
	}

	hdr.version = 1U;

	return mcel_anchor_reference_verify(&hdr.flags, &hdr.type, &hdr.chain_id, &hdr.chain_id_len,
		&hdr.reference, &hdr.reference_len, input, sizeof(output)) && hdr.flags == 0U && hdr.type == 1U &&
		hdr.chain_id_len == sizeof(chain) && hdr.reference_len == sizeof(reference) &&
		qsc_intutils_are_equal8(hdr.chain_id, chain, sizeof(chain)) &&
		qsc_intutils_are_equal8(hdr.reference, reference, sizeof(reference)) &&
		mcel_anchor_reference_encode(output, sizeof(output), &hdr) && qsc_intutils_are_equal8(output, input, sizeof(output));
}

/*! \brief Interleave two caller-owned record histories without sharing state.
 * \return True if both decisions and the unchanged histories match the contract.
 * \remarks Uses only local state and requires no shared locks.
 */
static bool wire_context_test(void)
{
	mcel_policy policy = { 0 };
	mcel_policy_context first = { 0 };
	mcel_policy_context second = { 0 };
	mcel_record_header record = { 0 };
	mcel_policy_errors err;

	policy.enforce_monotonic_seq = 1U;
	first.last_record_sequence = 17U;
	second.last_record_sequence = 23U;
	record.sequence = 20U;

	return mcel_policy_apply(&err, &policy, &first, mcel_policyop_append_record, &record, NULL) && err == mcel_policyerr_none &&
		!mcel_policy_apply(&err, &policy, &second, mcel_policyop_append_record, &record, NULL) && err == mcel_policyerr_sequence_invalid &&
		mcel_policy_apply(&err, &policy, &first, mcel_policyop_append_record, &record, NULL) && err == mcel_policyerr_none &&
		first.last_record_sequence == 17U && second.last_record_sequence == 23U;
}

/*! \brief Check the inclusive payload limit and type permissions in local state.
 * \return False on an unexpected policy decision or error code.
 * \remarks Uses no shared state.
 */
static bool wire_limits_test(void)
{
	mcel_policy policy = { 0 };
	mcel_policy_context ctx = { 0 };
	mcel_record_header record = { 0 };
	mcel_policy_errors err;
	bool res;

	policy.max_payload_size = 4096U;
	policy.allowed_record_mask = 4U;
	record.type = 2U;
	record.payload_len = 4096U;
	res = mcel_policy_apply(&err, &policy, &ctx, mcel_policyop_append_record, &record, NULL) && err == mcel_policyerr_none;
	record.payload_len = 4097U;
	res = res && !mcel_policy_apply(&err, &policy, &ctx, mcel_policyop_append_record, &record, NULL) && err == mcel_policyerr_payload_too_large;
	record.payload_len = 4096U;
	record.type = 1U;
	res = res && !mcel_policy_apply(&err, &policy, &ctx, mcel_policyop_append_record, &record, NULL) && err == mcel_policyerr_record_type_denied;

	return res;
}

/*! \brief Report one comparison to the single-threaded console.
 * \param result True if the named comparison succeeded.
 * \param name Borrowed NUL-terminated description of the checked condition.
 * \return One on success, zero on failure.
 */
static unsigned int wire_report(bool result, const char* name)
{
	printf("[%s] %s\n", result ? "PASS" : "FAIL", name);

	return result ? 1U : 0U;
}

/*! \brief Read exactly 450 binary bytes from Linux CI standard input.
 * \return Zero only when the fixture and all six comparisons succeed.
 */
int main(void)
{
	uint8_t input[450U];
	unsigned int count;

	puts("MCEL independent wire qualification");

	if (fread(input, 1U, sizeof(input), stdin) != sizeof(input) || getchar() != EOF || ferror(stdin) != 0)
	{
		puts("[FAIL] Expected exactly 450 fixture bytes");
		return 1;
	}

	count = wire_report(wire_record_test(input), "WIRE-01 record header encoding");
	count += wire_report(wire_block_test(input + 58U), "WIRE-02 block header encoding");
	count += wire_report(wire_checkpoint_test(input + 120U), "WIRE-03 checkpoint fields and encoding");
	count += wire_report(wire_anchor_test(input + 182U), "WIRE-04 binary anchor slices and encoding");
	count += wire_report(wire_context_test(), "CTX-01 independent sequence histories");
	count += wire_report(wire_limits_test(), "CTX-02 inclusive payload and record type policy");
	printf("%u of 6 wire checks passed\n", count);

	return count == 6U ? 0 : 1;
}
