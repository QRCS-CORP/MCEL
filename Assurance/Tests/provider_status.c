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

/*! \file provider_status.c
 * \brief Serial provider refusal contracts using disposable synthetic buffers.
 */
#include "mcel.h"
#include "acp.h"
#include "intutils.h"
#include "memutils.h"
#include <stdio.h>

/*! \brief Count adapter calls in this serial fixture only. */
static unsigned int calls;
/*! \brief True when the caller supplied the configured entropy callback. */
static bool configured;

#if defined(MCEL_CONFIG_DILITHIUM)
/*! \brief Select the test-only GNU wrapper for the DILITHIUM provider. */
#define TEST_KEYPAIR __wrap_qsc_dilithium_generate_keypair
#else
/*! \brief Select the test-only GNU wrapper for the SPHINCSPLUS provider. */
#define TEST_KEYPAIR __wrap_qsc_sphincsplus_generate_keypair
#endif

/*! \brief Simulate the configured key provider returning failure after touching both outputs.
 * \param publickey Borrowed writable buffer of MCEL_ASYMMETRIC_VERIFY_KEY_SIZE bytes.
 * \param privatekey Borrowed writable buffer of MCEL_ASYMMETRIC_SIGNING_KEY_SIZE bytes.
 * \param rng_generate Borrowed entropy callback, checked for identity only.
 * \return Always false. No entropy request or cryptographic operation takes place.
 */
bool TEST_KEYPAIR(uint8_t* publickey, uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
	++calls;
	configured = rng_generate == qsc_acp_generate;
	qsc_memutils_set_value(publickey, MCEL_ASYMMETRIC_VERIFY_KEY_SIZE, 0xA5U);
	qsc_memutils_set_value(privatekey, MCEL_ASYMMETRIC_SIGNING_KEY_SIZE, 0x5AU);

	return false;
}

/*! \brief Verify the caller clears both buffers when the key provider reports failure.
 * \return True for exactly one call with the expected callback and complete cleanup.
 */
static bool provider_clear_test(void)
{
	uint8_t pk[MCEL_ASYMMETRIC_VERIFY_KEY_SIZE] = { 0U };
	uint8_t sk[MCEL_ASYMMETRIC_SIGNING_KEY_SIZE] = { 0U };
	const uint8_t blankpk[MCEL_ASYMMETRIC_VERIFY_KEY_SIZE] = { 0U };
	const uint8_t blanksk[MCEL_ASYMMETRIC_SIGNING_KEY_SIZE] = { 0U };
	bool res;

	mcel_generate_keypair(sk, pk);
	res = configured && calls == 1U;
	res = res && qsc_intutils_verify(pk, blankpk, sizeof(pk)) == 0 && qsc_intutils_verify(sk, blanksk, sizeof(sk)) == 0;

	return res;
}

/*! \brief Execute only the new provider checks in declaration order.
 * \return Zero on complete success, one otherwise.
 */
int main(void)
{
	bool res;

	puts("MCEL native provider failure contract");
	res = provider_clear_test();
	printf("[%s] KEY-01 native key buffer cleanup on provider refusal\n", res ? "PASS" : "FAIL");
	printf("%u of 1 provider checks passed\n", res ? 1U : 0U);

	return res ? 0 : 1;
}
