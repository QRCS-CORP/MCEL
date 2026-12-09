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

/*! \file mcel_test.c
 * \brief Native MCEL test harness; disposable fixtures only.
 */

#include "functions_test.h"
#include "consoleutils.h"
#include "stringutils.h"
#include <stdio.h>
#include <string.h>

/*!
 * \brief Print a test message.
 * \param message Borrowed NUL-terminated message, or NULL.
 */
static void mclr_test_print_message(const char* message)
{
	size_t slen;

	if (message != NULL)
	{
		slen = qsc_stringutils_string_size(message);

		if (slen != 0U)
		{
			qsc_consoleutils_print_line(message);
		}
		else
		{
			qsc_consoleutils_print_line("");
		}
	}
}

/*!
 * \brief Print the standalone test information header.
 */
static void print_title(void)
{
	mclr_test_print_message("***************************************************");
	mclr_test_print_message("* MCEL: Merkle Chained Event Ledger Test          *");
	mclr_test_print_message("*                                                 *");
	mclr_test_print_message("* Release:   v1.0.0.0 (A1)                        *");
	mclr_test_print_message("* License:   QRCS-PREL                            *");
	mclr_test_print_message("* Date:      January 30, 2026                     *");
	mclr_test_print_message("* Contact:   contact@qrcscorp.ca                  *");
	mclr_test_print_message("***************************************************");
	mclr_test_print_message("");
}

/*! \brief Execute the test suite.
 * \param argc The argument count.
 * \param argv The argument vector; --interactive requests a closing pause.
 * \return Zero on success; nonzero if a test fails.
 */
int main(int argc, char** argv)
{
	bool res;

	print_title();

	mclr_test_print_message("MCEL native cryptographic and ledger regression tests.");
	mclr_test_print_message("");

	res = mceltest_functions_run();

	if (res == true)
	{
		mclr_test_print_message("[PASS] MCEL native regression summary.");
	}
	else
	{
		mclr_test_print_message("[FAIL] MCEL native regression summary.");
	}

	mclr_test_print_message("");
	if (argc == 2 && strcmp(argv[1U], "--interactive") == 0)
	{
		mclr_test_print_message("Press Enter to close...");
		fflush(stdout);
		(void)qsc_consoleutils_get_wait();
	}

	return res == true ? 0 : 1;
}
