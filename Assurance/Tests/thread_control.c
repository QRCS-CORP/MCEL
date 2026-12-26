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

/*! \file thread_control.c
 * \brief POSIX thread synchronization control for Linux hosted qualification.
 */

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>

/*!
 * \brief Write a known result in the worker thread.
 * \param context Borrowed pointer to one writable uint32_t owned by the joining thread.
 * \return The same pointer for comparison after a successful join.
 * \remarks The caller grants exclusive access until pthread_join completes.
 */
static void* mceltest_publish(void* context)
{
	uint32_t* result;

	result = (uint32_t*)context;
	*result = 42U;

	return context;
}

/*!
 * \brief Confirm the POSIX join publishes the worker result.
 * \return Zero on success or one for a thread or publication error.
 * \remarks Static storage remains valid on join failure. Run once in a dedicated process.
 */
int main(void)
{
	static uint32_t result = 0U;
	pthread_t worker;
	void* returned;
	int status;

	(void)puts("QRCS MCEL hosted synchronization control");
	returned = NULL;
	status = 1;

	if (pthread_create(&worker, NULL, mceltest_publish, &result) != 0)
	{
		(void)puts("[FAIL] Worker creation failed.");
	}
	else if (pthread_join(worker, &returned) != 0)
	{
		(void)puts("[FAIL] Worker join failed.");
	}
	else if (returned != &result || result != 42U)
	{
		(void)puts("[FAIL] Joined result mismatch.");
	}
	else
	{
		(void)puts("[PASS] Joined worker published the expected value.");
		status = 0;
	}

	return status;
}
