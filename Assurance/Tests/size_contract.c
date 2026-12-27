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

/*! \file size_contract.c
 * \brief Verify the 64-bit release size contracts of four profile-independent serializers.
 * \details The workflow checks both profile expansions and includes their common definitions.
 */
#include <stddef.h>
#include <stdint.h>
#include "sizes.inc"

/*! \brief Select an independent size in the complete target domain.
 * \return A symbolic size_t supplied by the verification tool.
 */
extern size_t nondet_size(void);

/*! \brief Register a named verification condition with CBMC.
 * \param condition Expression required to hold on every path.
 * \param description Borrowed static assertion description.
 */
extern void __CPROVER_assert(_Bool condition, const char* description);

/*! \brief Check block overhead and the record count domain. */
static void size_block_test(void)
{
	size_t n;
	size_t expected;

	n = nondet_size();
	expected = n > 0U && n <= UINT32_MAX ? 126U + (32U * n) : 0U;
	__CPROVER_assert(mcel_block_encoded_size(n) == expected, "SIZE-01 block length");
}

/*! \brief Check the key rotation payload overhead and two-byte length field. */
static void size_rotation_test(void)
{
	size_t n;
	size_t expected;

	n = nondet_size();
	expected = n > 0U && n <= UINT16_MAX ? 36U + n : 0U;
	__CPROVER_assert(mcel_keyrotate_payload_size(n) == expected, "SIZE-02 rotation payload length");
}

/*! \brief Check the empty path, supported depths and rejection of all larger depths. */
static void size_path_test(void)
{
	size_t n;
	size_t expected;

	n = nondet_size();
	expected = n <= 32U ? 90U + (33U * n) : 0U;
	__CPROVER_assert(mcel_proof_serialized_size(n) == expected, "SIZE-03 proof length");
}

/*! \brief Check that both anchor components are nonempty and fit their length fields. */
static void size_anchor_test(void)
{
	size_t chain;
	size_t reference;
	size_t expected;

	chain = nondet_size();
	reference = nondet_size();
	expected = chain > 0U && chain <= UINT16_MAX && reference > 0U && reference <= UINT16_MAX ? 8U + chain + reference : 0U;
	__CPROVER_assert(mcel_anchor_reference_encoded_size(chain, reference) == expected, "SIZE-04 anchor length");
}

/*! \brief Submit the four independent size contracts in sequence.
 * \return Zero after submission. The tool report determines acceptance.
 */
int main(void)
{
	size_block_test();
	size_rotation_test();
	size_path_test();
	size_anchor_test();

	return 0;
}
