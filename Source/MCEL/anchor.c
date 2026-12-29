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

/*! \file anchor.c
 * \brief Native cryptographic ledger construction and auxiliary mechanisms.
 */

#include "anchor.h"
#include "domain.h"
#include "intutils.h"
#include "memutils.h"
#include "sha3.h"

/*!
 * \brief Compute a MCEL anchor commitment.
 *
 * \details
 * The anchor commitment binds a checkpoint commitment to an opaque external anchor
 * reference that is canonically encoded by the caller.
 *
 * \param output A pointer to the output commitment array of size \c MCEL_ANCHOR_HASH_SIZE.
 * \param chkcommit [const] A pointer to the checkpoint commitment array of size \c MCEL_ANCHOR_HASH_SIZE.
 * \param anchref [const] A pointer to the serialized anchor reference bytes.
 * \param reflen The length of the anchor reference in bytes.
 *
 * \return Returns true if the commitment was generated successfully, false on failure.
 */
bool mcel_anchor_commit(uint8_t* output, const uint8_t* chkcommit, const uint8_t* anchref, size_t reflen)
{
	MCEL_ASSERT(output != NULL);
	MCEL_ASSERT(chkcommit != NULL);
	MCEL_ASSERT(anchref != NULL);
	MCEL_ASSERT(reflen != 0U);

	bool res;

	res = false;

	if (output != NULL && chkcommit != NULL && anchref != NULL && reflen != 0U &&
	    reflen <= SIZE_MAX - (size_t)MCEL_ANCHOR_HASH_SIZE)
	{
		size_t mlen;
		uint8_t* msg;

		/* msg := chkcommit || anchref */
		mlen = (size_t)MCEL_ANCHOR_HASH_SIZE + reflen;
		msg = (uint8_t*)qsc_memutils_malloc(mlen);

		if (msg != NULL)
		{
			qsc_memutils_copy(msg, chkcommit, MCEL_ANCHOR_HASH_SIZE);
			qsc_memutils_copy(msg + (size_t)MCEL_ANCHOR_HASH_SIZE, anchref, reflen);
			res = mcel_domain_hash_message(output, mcel_domain_anchor, msg, mlen);
			qsc_memutils_alloc_free(msg);
		}
	}

	return res;
}

/*!
 * \brief Serialize an anchor reference into a canonical byte string.
 *
 * \param output A pointer to the output buffer.
 * \param outlen The length of the output buffer in bytes.
 * \param anchor [const] Borrowed reference. Set version to \c MCEL_ANCHOR_REFERENCE_VERSION and reserved to zero before encoding.
 *
 * \return Returns true if the reference was encoded successfully, false on failure.
 */
bool mcel_anchor_reference_encode(uint8_t* output, size_t outlen, const mcel_anchor_reference* anchor)
{
	MCEL_ASSERT(output != NULL);
	MCEL_ASSERT(outlen != 0U);
	MCEL_ASSERT(anchor != NULL);
	MCEL_ASSERT(anchor->chain_id != NULL);
	MCEL_ASSERT(anchor->reference != NULL);
	MCEL_ASSERT(anchor->chain_id_len != 0U);
	MCEL_ASSERT(anchor->reference_len != 0U);

	bool res;

	res = false;

	if (output != NULL && outlen != 0U && anchor != NULL && anchor->chain_id != NULL && anchor->reference != NULL &&
	    anchor->chain_id_len != 0U && anchor->reference_len != 0U)
	{
		size_t req;
		size_t pos;

		req = mcel_anchor_reference_encoded_size((size_t)anchor->chain_id_len, (size_t)anchor->reference_len);

		if (req != 0U && outlen >= req)
		{
			/* reserved must be zero for canonical encoding */
			if (anchor->reserved == 0U)
			{
				pos = 0;

				output[pos] = anchor->version;
				pos += sizeof(uint8_t);
				output[pos] = anchor->flags;
				pos += sizeof(uint8_t);
				output[pos] = anchor->type;
				pos += sizeof(uint8_t);
				output[pos] = 0U;
				pos += 1U;

				qsc_intutils_be16to8(output + pos, anchor->chain_id_len);
				pos += sizeof(uint16_t);
				qsc_intutils_be16to8(output + pos, anchor->reference_len);
				pos += sizeof(uint16_t);
				qsc_memutils_copy(output + pos, anchor->chain_id, (size_t)anchor->chain_id_len);
				pos += (size_t)anchor->chain_id_len;
				qsc_memutils_copy(output + pos, anchor->reference, (size_t)anchor->reference_len);
				pos += (size_t)anchor->reference_len;

				res = (pos == req);
			}
		}
	}

	return res;
}

/*!
 * \brief Get the required buffer size for an encoded MCEL anchor reference.
 *
 * \param cidlen The chain identifier length in bytes (1 to 65535).
 * \param reflen The reference length in bytes (1 to 65535).
 *
 * \return The required encoded size in bytes, or 0 on error.
 */
size_t mcel_anchor_reference_encoded_size(size_t cidlen, size_t reflen)
{
	size_t res;

	res = 0U;

	if (cidlen > 0U && reflen > 0U && cidlen <= 65535U && reflen <= 65535U)
	{
		res = (size_t)MCEL_ANCHOR_REFERENCE_HEADER_SIZE + cidlen + reflen;
	}

	return res;
}

/*!
 * \brief Verify a serialized MCEL anchor reference encoding.
 *
 * \details
 * This function verifies that an encoded anchor reference is well-formed and canonical.
 * It does not perform any network or chain validation.
 *
 * \param flags A pointer to the returned flags value, can be NULL.
 * \param type A pointer to the returned type value, can be NULL.
 * \param chainid Optional output receiving a borrowed view into input; valid only while input remains valid.
 * \param cidlen A pointer to the returned chain identifier length, can be NULL.
 * \param reference Optional output receiving a borrowed view into input; valid only while input remains valid.
 * \param reference_len A pointer to the returned reference length, can be NULL.
 * \param input [const] A pointer to the encoded anchor reference bytes.
 * \param inlen The length of the encoded anchor reference in bytes.
 *
 * \return Returns true if the encoding is valid and canonical.
 */
bool mcel_anchor_reference_verify(uint8_t* flags, uint8_t* type, const uint8_t** chainid, uint16_t* cidlen,
                                  const uint8_t** reference, uint16_t* reference_len, const uint8_t* input, size_t inlen)
{
	MCEL_ASSERT(input != NULL);
	MCEL_ASSERT(inlen != 0U);

	bool res;

	res = false;

	if (input != NULL && inlen != 0U)
	{
		size_t pos;
		uint8_t ver;
		uint8_t flg;
		uint8_t typ;
		uint8_t rsv;
		uint16_t clen;
		uint16_t rlen;
		size_t req;

		res = false;

		if (inlen >= (size_t)MCEL_ANCHOR_REFERENCE_HEADER_SIZE)
		{
			pos = 0;

			ver = input[pos];
			pos += sizeof(uint8_t);
			flg = input[pos];
			pos += sizeof(uint8_t);
			typ = input[pos];
			pos += sizeof(uint8_t);
			rsv = input[pos];
			pos += sizeof(uint8_t);
			clen = qsc_intutils_be8to16(input + pos);
			pos += sizeof(uint16_t);
			rlen = qsc_intutils_be8to16(input + pos);
			pos += sizeof(uint16_t);

			/* version must match */
			if (ver == (uint8_t)MCEL_ANCHOR_REFERENCE_VERSION && (rsv == 0U) && (clen != 0U) && (rlen != 0U))
			{
				req = (size_t)MCEL_ANCHOR_REFERENCE_HEADER_SIZE + (size_t)clen + (size_t)rlen;

				if (req == inlen)
				{
					/* chain and reference pointers */
					const uint8_t* cptr = input + pos;
					pos += (size_t)clen;

					const uint8_t* rptr = input + pos;
					pos += (size_t)rlen;

					/* must consume exactly */
					if (pos == inlen)
					{
						/* optional returns */
						if (flags != NULL)
						{
							*flags = flg;
						}

						if (type != NULL)
						{
							*type = typ;
						}

						if (chainid != NULL)
						{
							*chainid = cptr;
						}

						if (cidlen != NULL)
						{
							*cidlen = clen;
						}

						if (reference != NULL)
						{
							*reference = rptr;
						}

						if (reference_len != NULL)
						{
							*reference_len = rlen;
						}

						res = true;
					}
				}
			}
		}
	}

	return res;
}
