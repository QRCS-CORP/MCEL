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

/*! \file domain.c
 * \brief Native cryptographic ledger construction and auxiliary mechanisms.
 */

#include "domain.h"
#include "sha3.h"

/*! \brief Fixed MCEL customization strings indexed by domain identifier. */
static const char USBL_DOMAIN_NAME_STRINGS[MCEL_DOMAIN_STRING_DEPTH][MCEL_DOMAIN_STRING_WIDTH] =
{
	"MCEL-DOMAIN-NONE",
	"MCEL-DOMAIN-BLCK",
	"MCEL-DOMAIN-CHCK",
	"MCEL-DOMAIN-CTXT",
	"MCEL-DOMAIN-NODE",
	"MCEL-DOMAIN-PTXT",
	"MCEL-DOMAIN-RCRD",
	"MCEL-DOMAIN-ANCR",
};

/*!
 * \brief Returns the string representation of the domain types enumeration.
 *
 * \param domain The domain enumeration member.
 *
 * \return Borrowed static NUL-terminated name; invalid identifiers map to the NONE name. Do not free or modify it.
 */
const char* mcel_domain_to_name(mcel_domain_types domain)
{
	const char* res;

	if (domain > 0U && domain < MCEL_DOMAIN_STRING_DEPTH)
	{
		res = USBL_DOMAIN_NAME_STRINGS[(size_t)domain];
	}
	else
	{
		res = USBL_DOMAIN_NAME_STRINGS[0U];
	}

	return res;
}

/*!
 * \brief Compute a 32-byte MCEL domain-separated digest using cSHAKE-256.
 *
 * \param output A pointer to the output hash array of size \c MCEL_DOMAIN_HASH_SIZE.
 * \param domain The MCEL domain identifier.
 * \param msg [const] A pointer to the message bytes.
 * \param msglen The length of the message in bytes.
 *
 * \return Returns true on success.
 */
bool mcel_domain_hash_message(uint8_t* output, mcel_domain_types domain, const uint8_t* msg, size_t msglen)
{
	MCEL_ASSERT(output != NULL);

	bool res;

	res = false;

	if (output != NULL && domain > mcel_domain_none && domain < MCEL_DOMAIN_STRING_DEPTH)
	{
		const char* dcust;

		dcust = mcel_domain_to_name(domain);
		qsc_cshake256_compute(output, MCEL_DOMAIN_HASH_SIZE, msg, msglen, (const uint8_t*)MCEL_DOMAIN_NAME_STRING, sizeof(MCEL_DOMAIN_NAME_STRING) - 1U, (const uint8_t*)dcust, MCEL_DOMAIN_STRING_WIDTH - 1U);
		res = true;
	}

	return res;
}
