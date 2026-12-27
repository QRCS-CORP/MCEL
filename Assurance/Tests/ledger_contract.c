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

/*! \file ledger_contract.c
 * \brief Serial CBMC contracts for the common 64-bit release expansion.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*! \brief Obtain an unconstrained unsigned 64-bit value.
 * \return Any value in the target domain.
 */
extern uint64_t nondet_u64(void);

/*! \brief Register a named assertion with CBMC.
 * \param condition Predicate required on every reachable evaluation.
 * \param description Borrowed static label.
 */
extern void __CPROVER_assert(_Bool condition, const char* description);

/*! \brief Track the one owned position token for the disposal model. */
static void* expected;
/*! \brief Track the caller object that the model must clear. */
static void* owner;
/*! \brief Track the byte length of the most recent clear. */
static size_t cleared;
/*! \brief Count disposal requests without invoking a real allocator. */
static unsigned int releases;

/*! \brief Model equality for two 32-byte arrays with identical zero tails.
 * \param a Borrowed first array.
 * \param b Borrowed second array.
 * \param length Must be 32 bytes.
 * \return Zero for equality and negative one otherwise. No timing semantics.
 */
static int32_t qsc_intutils_verify(const uint8_t* a, const uint8_t* b, size_t length)
{
	__CPROVER_assert(length == 32U, "MODEL-01 commitment width");

	return a[0U] == b[0U] ? 0 : -1;
}

/*! \brief Record transfer of the single abstract allocation token.
 * \param block Borrowed identity of the owned token, never dereferenced.
 */
static void qsc_memutils_alloc_free(void* block)
{
	__CPROVER_assert(block == expected, "MODEL-02 released identity");
	++releases;
}

/*! \brief Record a clear request to the caller-owned result.
 * \param output Borrowed object to clear, verified by identity.
 * \param length Requested byte length. The model observes the call only.
 */
static void qsc_memutils_clear(void* output, size_t length)
{
	__CPROVER_assert(output == owner, "MODEL-03 clear destination");
	cleared = length;
}

#include "ledger.inc"

/*! \brief Check the immediate successor relation for symbolic headers and both link outcomes. */
static void mceltest_order(void)
{
	mcel_checkpoint_header previous = { 0 };
	mcel_checkpoint_header current = { 0 };
	uint8_t left[32U] = { 0U };
	uint8_t right[32U] = { 0U };
	bool valid;
	bool result;

	previous.chk_sequence = nondet_u64();
	previous.first_record_seq = nondet_u64();
	previous.timestamp = nondet_u64();
	current.chk_sequence = nondet_u64();
	current.first_record_seq = nondet_u64();
	current.timestamp = nondet_u64();
	right[0U] = (uint8_t)(nondet_u64() & 1U);
	valid = right[0U] == 0U && current.chk_sequence > previous.chk_sequence &&
		current.chk_sequence - previous.chk_sequence == 1U &&
		current.first_record_seq >= previous.first_record_seq && current.timestamp >= previous.timestamp;
	result = mcel_checkpoint_chain_link_verify(left, right, &previous, &current);
	__CPROVER_assert(result == valid, "ORDER-01 successor and monotonic fields");
}

/*! \brief Check conversion from a bounded leaf count to the complete witness byte length. */
static void mceltest_length(void)
{
	size_t older;
	size_t newer;
	size_t length;
	bool valid;

	older = nondet_u64();
	newer = nondet_u64();
	length = mcel_merkle_consistency_proof_size(older, newer);
	valid = older > 0U && older <= newer && newer <= (UINT64_MAX >> 5U);
	__CPROVER_assert(valid ? (length >> 5U) == newer && (length & 31U) == 0U : length == 0U,
		"COUNT-01 consistency witness count to byte conversion");
}

/*! \brief Check release count and clear request for populated and empty query results. */
static void mceltest_disposal(void)
{
	mcel_query_result result = { 0 };
	uint64_t token = 0U;
	bool owns;

	owns = (nondet_u64() & 1U) != 0U;
	result.recpositions = owns ? &token : NULL;
	result.count = owns ? 1U : 0U;
	expected = result.recpositions;
	owner = &result;
	cleared = 0U;
	releases = 0U;
	mcel_query_result_dispose(&result);
	__CPROVER_assert(releases == (owns ? 1U : 0U) && cleared == sizeof(result), "OWN-01 result disposal contract");
}

/*! \brief Invoke the three independent assertions in a single serial verification.
 * \return Zero. CBMC reports each property separately.
 */
int main(void)
{
	mceltest_order();
	mceltest_length();
	mceltest_disposal();

	return 0;
}
