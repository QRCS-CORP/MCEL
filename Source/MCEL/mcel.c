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

/*! \file mcel.c
 * \brief Native cryptographic ledger construction and auxiliary mechanisms.
 */

#include "mcel.h"
#include "domain.h"
#include "merkle.h"
#include "acp.h"
#include "dilithium.h"
#include "intutils.h"
#include "memutils.h"
#include "rcs.h"
#include "sha3.h"
#include "timestamp.h"

/*!
 * \brief Test the policy bit corresponding to a record type.
 * \param mask Allowed record-type bit mask.
 * \param type Record type number.
 * \return True if the type is permitted.
 */
static bool policy_record_type_allowed(uint32_t mask, uint32_t type)
{
	bool res;

	res = false;

	if (type < 32U)
	{
		res = ((mask & (1UL << type)) != 0U);
	}

	return res;
}

/*!
 * \brief Compute a MCEL block commitment from a block header and Merkle root.
 *
 * \param output A pointer to the output commitment array of size \c MCEL_BLOCK_HASH_SIZE.
 * \param header [const] A pointer to the block header structure.
 * \param blkroot [const] A pointer to the block Merkle root array of size \c MCEL_BLOCK_HASH_SIZE.
 *
 * \return Returns true if the commitment was generated successfully.
 */
bool mcel_block_commit(uint8_t* output, const mcel_block_header* header, const uint8_t* blkroot)
{
	MCEL_ASSERT(output != NULL);
	MCEL_ASSERT(header != NULL);
	MCEL_ASSERT(blkroot != NULL);

	bool res;

	res = false;

	if (output != NULL && header != NULL && blkroot != NULL)
	{
		uint8_t enc[MCEL_BLOCK_HEADER_ENCODED_SIZE] = {0U};
		uint8_t buf[MCEL_BLOCK_HEADER_ENCODED_SIZE + (size_t)MCEL_BLOCK_HASH_SIZE] = {0U};

		/* canonically encode the block header */
		if (mcel_block_encode_header(enc, header) == true)
		{
			/* concatenate Enc(header) || blkroot */
			qsc_memutils_copy(buf, enc, MCEL_BLOCK_HEADER_ENCODED_SIZE);
			qsc_memutils_copy(buf + MCEL_BLOCK_HEADER_ENCODED_SIZE, blkroot, MCEL_BLOCK_HASH_SIZE);

			/* compute H(BLK; buf) */
			res = mcel_domain_hash_message(output, mcel_domain_block, buf, sizeof(buf));
		}
	}

	return res;
}

/*!
 * \brief Serialize a sealed MCEL block into a canonical byte string.
 *
 * \param output A pointer to the encoded block buffer.
 * \param outlen The length of the output buffer.
 * \param header [const] A pointer to the block header structure.
 * \param blkroot [const] A pointer to the block Merkle root array of size \c MCEL_BLOCK_HASH_SIZE.
 * \param blkcommit [const] A pointer to the block commitment array of size \c MCEL_BLOCK_HASH_SIZE.
 * \param reccommits [const] A pointer to an array of record commitments, each of size \c MCEL_BLOCK_HASH_SIZE.
 * \param reccount The number of record commitments in the array.
 *
 * \return Returns true if the block was serialized successfully.
 */
bool mcel_block_encode(uint8_t* output, size_t outlen, const mcel_block_header* header, const uint8_t* blkroot, const uint8_t* blkcommit, const uint8_t* reccommits, size_t reccount)
{
	MCEL_ASSERT(output != NULL);
	MCEL_ASSERT(outlen != 0);
	MCEL_ASSERT(header != NULL);
	MCEL_ASSERT(blkroot != NULL);
	MCEL_ASSERT(blkcommit != NULL);
	MCEL_ASSERT(reccommits != NULL);
	MCEL_ASSERT(reccount > 0U);

	bool res;

	res = false;

	if (output != NULL && outlen != 0U && header != NULL && blkroot != NULL && blkcommit != NULL && reccommits != NULL && reccount > 0U)
	{
		const size_t req = mcel_block_encoded_size(reccount);

		if (req != 0U && outlen >= req && reccount == (size_t)header->record_count)
		{
			uint8_t henc[MCEL_BLOCK_HEADER_ENCODED_SIZE] = {0U};
			size_t pos;

			res = mcel_block_encode_header(henc, header);

			if (res == true)
			{
				pos = 0;

				qsc_memutils_copy(output + pos, henc, sizeof(henc));
				pos += sizeof(henc);
				qsc_memutils_copy(output + pos, blkroot, MCEL_BLOCK_HASH_SIZE);
				pos += (size_t)MCEL_BLOCK_HASH_SIZE;
				qsc_memutils_copy(output + pos, blkcommit, MCEL_BLOCK_HASH_SIZE);
				pos += (size_t)MCEL_BLOCK_HASH_SIZE;
				qsc_memutils_copy(output + pos, reccommits, reccount * (size_t)MCEL_BLOCK_HASH_SIZE);
				pos += reccount * (size_t)MCEL_BLOCK_HASH_SIZE;

				res = (pos == req);
			}
		}
	}

	return res;
}

/*!
 * \brief Get the required buffer size for an encoded MCEL block.
 *
 * \param reccount The number of record commitments in the block.
 *
 * \return The required buffer size in bytes for \c mcel_block_encode or 0 on error.
 */
size_t mcel_block_encoded_size(size_t reccount)
{
	MCEL_ASSERT(reccount > 0U);

	size_t res;

	res = 0U;

	if (reccount > 0U && reccount <= UINT32_MAX &&
	    reccount <= ((SIZE_MAX - (size_t)MCEL_BLOCK_ENCODED_FIXED_SIZE) / (size_t)MCEL_BLOCK_HASH_SIZE))
	{
		res = (size_t)MCEL_BLOCK_ENCODED_FIXED_SIZE + (reccount * (size_t)MCEL_BLOCK_HASH_SIZE);
	}

	return res;
}

/*!
 * \brief Encode a MCEL block header using canonical fixed-size encoding.
 *
 * \param output A pointer to the output byte array of size \c MCEL_BLOCK_HEADER_ENCODED_SIZE.
 * \param header [const] A pointer to the block header structure.
 *
 * \return Returns true if the header was encoded successfully.
 */
bool mcel_block_encode_header(uint8_t* output, const mcel_block_header* header)
{
	MCEL_ASSERT(output != NULL);
	MCEL_ASSERT(header != NULL);

	size_t pos;
	bool res;

	res = false;

	if (output != NULL && header != NULL)
	{
		qsc_memutils_clear(output, MCEL_BLOCK_HEADER_ENCODED_SIZE);
		pos = 0U;

		qsc_intutils_be64to8(output + pos, header->block_sequence);
		pos += sizeof(uint64_t);
		qsc_intutils_be64to8(output + pos, header->first_record_seq);
		pos += sizeof(uint64_t);
		qsc_intutils_be64to8(output + pos, header->timestamp);
		pos += sizeof(uint64_t);
		qsc_intutils_be32to8(output + pos, header->record_count);
		pos += sizeof(uint32_t);
		output[pos] = header->flags;
		pos += sizeof(uint8_t);
		output[pos] = header->version;
		pos += sizeof(uint8_t);

		qsc_memutils_copy(output + pos, header->keyid, MCEL_BLOCK_KEYID_SIZE);
		pos += MCEL_BLOCK_KEYID_SIZE;

		res = (pos == (size_t)MCEL_BLOCK_HEADER_ENCODED_SIZE);
	}

	return res;
}

/*!
 * \brief Seal a MCEL block by computing the Merkle root and block commitment.
 *
 * \param blkroot A pointer to the output Merkle root array of size \c MCEL_BLOCK_HASH_SIZE.
 * \param blkcommit A pointer to the output block commitment array of size \c MCEL_BLOCK_HASH_SIZE.
 * \param header [const] A pointer to the block header structure.
 * \param reccommits [const] A pointer to an array of record commitments, each of size \c MCEL_BLOCK_HASH_SIZE.
 * \param reccount The number of record commitments in the array.
 *
 * \return Returns true if the block was sealed successfully.
 */
bool mcel_block_seal(uint8_t* blkroot, uint8_t* blkcommit, const mcel_block_header* header, const uint8_t* reccommits, size_t reccount)
{
	MCEL_ASSERT(blkroot != NULL);
	MCEL_ASSERT(blkcommit != NULL);
	MCEL_ASSERT(header != NULL);

	bool res;

	res = false;

	if (blkroot != NULL && blkcommit != NULL && header != NULL)
	{
		/* seal the block by computing the Merkle root of record commitments */
		res = mcel_merkle_root(blkroot, reccommits, reccount);

		if (res == true)
		{
			/* bind the block header to the root */
			res = mcel_block_commit(blkcommit, header, blkroot);
		}
	}

	return res;
}

/*!
 * \brief Verify an ordered audit path of MCEL checkpoint bundles.
 *
 * \param outheadcommit A pointer to the output last (head) checkpoint commitment array of size \c MCEL_BLOCK_HASH_SIZE.
 * \param items [const] A pointer to the ordered audit item array (oldest to newest).
 * \param itemcount The number of audit items in the array.
 * \param publickey [const] Borrowed verification key of \c MCEL_ASYMMETRIC_VERIFY_KEY_SIZE bytes.
 *
 * \return Returns true if the audit path was verified successfully.
 */
bool mcel_checkpoint_audit_path_verify(uint8_t* outheadcommit, const mcel_checkpoint_audit_item* items, size_t itemcount, const uint8_t* publickey)
{
	MCEL_ASSERT(outheadcommit != NULL);
	MCEL_ASSERT(items != NULL);
	MCEL_ASSERT(itemcount > 0U);
	MCEL_ASSERT(publickey != NULL);

	bool res;

	res = false;

	if (outheadcommit != NULL && items != NULL && itemcount > 0U && publickey != NULL)
	{
		uint8_t prevcommit[MCEL_BLOCK_HASH_SIZE] = {0U};
		mcel_checkpoint_header prevhdr;
		bool haveprev;

		qsc_memutils_clear(&prevhdr, sizeof(prevhdr));
		haveprev = false;

		res = true;

		for (size_t i = 0; i < itemcount && res == true; ++i)
		{
			mcel_checkpoint_header curhdr = {0U};
			uint8_t curcommit[MCEL_BLOCK_HASH_SIZE] = {0U};
			uint8_t curblkroot[MCEL_BLOCK_HASH_SIZE] = {0U};
			uint8_t curprevcommit[MCEL_BLOCK_HASH_SIZE] = {0U};

			/* verify current bundle signature and commitment correctness */
			if (items[i].bundle == NULL)
			{
				res = false;
			}
			else
			{
				res = mcel_checkpoint_bundle_verify(curcommit, &curhdr, curblkroot, curprevcommit, items[i].bundle, items[i].bundlelen, publickey);
			}

			if (res == true && haveprev == true)
			{
				/* verify chain linkage */
				res = mcel_checkpoint_chain_link_verify(prevcommit, curprevcommit, &prevhdr, &curhdr);
			}

			if (res == true)
			{
				/* carry forward */
				qsc_memutils_copy(prevcommit, curcommit, MCEL_BLOCK_HASH_SIZE);
				prevhdr = curhdr;
				haveprev = true;
			}
		}

		if (res == true && haveprev == true)
		{
			qsc_memutils_copy(outheadcommit, prevcommit, MCEL_BLOCK_HASH_SIZE);
		}
		else
		{
			qsc_memutils_clear(outheadcommit, MCEL_BLOCK_HASH_SIZE);
			res = false;
		}
	}

	return res;
}

/*!
 * \brief Get the required buffer size for an encoded MCEL checkpoint bundle.
 *
 * \param siglen The length of the signed commitment message in bytes.
 *
 * \return The required buffer size in bytes for \c mcel_checkpoint_bundle_encode or 0 on error.
 */
size_t mcel_checkpoint_bundle_encoded_size(size_t siglen)
{
	MCEL_ASSERT(siglen != 0U);

	size_t res;

	res = 0U;

	if (siglen != 0U && siglen <= (SIZE_MAX - (size_t)MCEL_CHECKPOINT_BUNDLE_FIXED_SIZE))
	{
		res = (size_t)MCEL_CHECKPOINT_BUNDLE_FIXED_SIZE + siglen;
	}

	return res;
}

/*!
 * \brief Serialize a MCEL checkpoint bundle into a canonical byte string.
 *
 * \param output A pointer to the output buffer.
 * \param outlen The length of the output buffer in bytes.
 * \param header [const] A pointer to the checkpoint header structure.
 * \param blkroot [const] A pointer to the sealed block Merkle root array of size \c MCEL_BLOCK_HASH_SIZE.
 * \param prevcommit [const] A pointer to the previous checkpoint commitment array of size \c MCEL_BLOCK_HASH_SIZE.
 * \param sigcommit [const] A pointer to the signed commitment message.
 * \param siglen The length of the signed commitment message in bytes.
 *
 * \return Returns true if the bundle was serialized successfully.
 */
bool mcel_checkpoint_bundle_encode(uint8_t* output, size_t outlen, const mcel_checkpoint_header* header,
                                   const uint8_t* blkroot, const uint8_t* prevcommit, const uint8_t* sigcommit, size_t siglen)
{
	MCEL_ASSERT(output != NULL);
	MCEL_ASSERT(outlen != 0U);
	MCEL_ASSERT(header != NULL);
	MCEL_ASSERT(blkroot != NULL);
	MCEL_ASSERT(prevcommit != NULL);
	MCEL_ASSERT(sigcommit != NULL);
	MCEL_ASSERT(siglen != 0U);

	bool res;

	res = false;

	if (output != NULL && outlen != 0U && header != NULL && blkroot != NULL && prevcommit != NULL && sigcommit != NULL && siglen != 0U)
	{
		uint8_t henc[MCEL_CHECKPOINT_HEADER_ENCODED_SIZE] = {0U};
		size_t pos;
		size_t req;

		/* required serialized length */
		req = mcel_checkpoint_bundle_encoded_size(siglen);

		if (req != 0U && outlen >= req)
		{
			/* encode header */
			res = mcel_checkpoint_encode_header(henc, header);

			if (res == true)
			{
				pos = 0U;

				qsc_memutils_copy(output + pos, henc, sizeof(henc));
				pos += sizeof(henc);
				qsc_memutils_copy(output + pos, blkroot, MCEL_BLOCK_HASH_SIZE);
				pos += (size_t)MCEL_BLOCK_HASH_SIZE;
				qsc_memutils_copy(output + pos, prevcommit, MCEL_BLOCK_HASH_SIZE);
				pos += (size_t)MCEL_BLOCK_HASH_SIZE;
				qsc_memutils_copy(output + pos, sigcommit, siglen);
				pos += siglen;

				res = (pos == req);
			}
		}
	}

	return res;
}

/*!
 * \brief Verify a serialized MCEL checkpoint bundle.
 *
 * \param chkcommit A pointer to the output checkpoint commitment array of size \c MCEL_BLOCK_HASH_SIZE.
 * \param header A pointer to the output checkpoint header structure.
 * \param blkroot A pointer to the output block Merkle root array of size \c MCEL_BLOCK_HASH_SIZE.
 * \param prevcommit A pointer to the output previous checkpoint commitment array of size \c MCEL_BLOCK_HASH_SIZE.
 * \param bundle [const] A pointer to the serialized checkpoint bundle.
 * \param bundlelen The length of the serialized bundle in bytes.
 * \param publickey [const] Borrowed verification key of \c MCEL_ASYMMETRIC_VERIFY_KEY_SIZE bytes.
 *
 * \return Returns true if the bundle was verified successfully.
 */
bool mcel_checkpoint_bundle_verify(uint8_t* chkcommit, mcel_checkpoint_header* header, uint8_t* blkroot, uint8_t* prevcommit,
                                   const uint8_t* bundle, size_t bundlelen, const uint8_t* publickey)
{
	MCEL_ASSERT(chkcommit != NULL);
	MCEL_ASSERT(header != NULL);
	MCEL_ASSERT(blkroot != NULL);
	MCEL_ASSERT(prevcommit != NULL);
	MCEL_ASSERT(bundle != NULL);
	MCEL_ASSERT(publickey != NULL);

	bool res;

	res = false;

	if (chkcommit != NULL && header != NULL && blkroot != NULL && prevcommit != NULL && bundle != NULL && publickey != NULL)
	{
		uint8_t henc[MCEL_CHECKPOINT_HEADER_ENCODED_SIZE] = {0U};
		const uint8_t* sigcommit;
		size_t pos;
		size_t siglen;

		/* The configured profile signs exactly one commitment. */
		if (bundlelen == (size_t)MCEL_CHECKPOINT_BUNDLE_ENCODED_SIZE)
		{
			pos = 0U;

			qsc_memutils_copy(henc, bundle + pos, sizeof(henc));
			pos += sizeof(henc);
			qsc_memutils_copy(blkroot, bundle + pos, MCEL_BLOCK_HASH_SIZE);
			pos += (size_t)MCEL_BLOCK_HASH_SIZE;
			qsc_memutils_copy(prevcommit, bundle + pos, MCEL_BLOCK_HASH_SIZE);
			pos += (size_t)MCEL_BLOCK_HASH_SIZE;

			/* signed commitment message is the remainder */
			sigcommit = bundle + pos;
			siglen = bundlelen - pos;

			/* decode header */
			res = mcel_checkpoint_decode_header(header, henc);

			if (res == true)
			{
				uint8_t expcommit[MCEL_BLOCK_HASH_SIZE] = {0U};
				uint8_t gotcommit[MCEL_BLOCK_HASH_SIZE] = {0U};
				size_t glen;

				/* recompute expected checkpoint commitment */
				res = mcel_checkpoint_commit(expcommit, header, blkroot, prevcommit);

				if (res == true)
				{
					/* verify signature and extract commitment */
					glen = 0U;
					res = mcel_checkpoint_verify(gotcommit, &glen, sigcommit, siglen, publickey);

					if (res == true && glen == MCEL_BLOCK_HASH_SIZE)
					{
						/* compare extracted commitment with recomputed commitment */
						res = (qsc_intutils_verify(expcommit, gotcommit, MCEL_BLOCK_HASH_SIZE) == 0U);

						if (res == true)
						{
							/* return the verified commitment */
							qsc_memutils_copy(chkcommit, expcommit, MCEL_BLOCK_HASH_SIZE);
						}
					}
				}
			}
		}
	}

	return res;
}

/*!
 * \brief Verify the chain linkage between two verified checkpoints.
 *
 * \param prevcommit [const] The previous checkpoint commitment array of size \c MCEL_BLOCK_HASH_SIZE.
 * \param curprevcommit [const] The current checkpoints embedded previous-commit array of size \c MCEL_BLOCK_HASH_SIZE.
 * \param prevhdr [const] A pointer to the previous checkpoint header structure.
 * \param curhdr [const] A pointer to the current checkpoint header structure.
 *
 * \return Returns true if the chain link is valid.
 */
bool mcel_checkpoint_chain_link_verify(const uint8_t* prevcommit, const uint8_t* curprevcommit, const mcel_checkpoint_header* prevhdr, const mcel_checkpoint_header* curhdr)
{
	MCEL_ASSERT(prevcommit != NULL);
	MCEL_ASSERT(curprevcommit != NULL);
	MCEL_ASSERT(prevhdr != NULL);
	MCEL_ASSERT(curhdr != NULL);

	bool res;

	res = false;

	if (prevcommit != NULL && curprevcommit != NULL && prevhdr != NULL && curhdr != NULL)
	{
		/* prev pointer matches previous checkpoint commitment */
		res = (qsc_intutils_verify(prevcommit, curprevcommit, MCEL_BLOCK_HASH_SIZE) == 0U);

		if (res == true)
		{
			/* enforce sequential checkpoint numbering */
			res = (prevhdr->chk_sequence != UINT64_MAX && curhdr->chk_sequence == (prevhdr->chk_sequence + 1U));

			if (res == true)
			{
				/* enforce record sequence monotonicity */
				res = (curhdr->first_record_seq >= prevhdr->first_record_seq);

				if (res == true)
				{
					/* enforce nondecreasing timestamps */
					res = (curhdr->timestamp >= prevhdr->timestamp);
				}
			}
		}
	}

	return res;
}

/*!
 * \brief Compute a MCEL checkpoint commitment from a checkpoint header, block root, and previous checkpoint commitment.
 *
 * \param output A pointer to the output commitment array of size \c MCEL_BLOCK_HASH_SIZE.
 * \param header [const] A pointer to the checkpoint header structure.
 * \param blkroot [const] A pointer to the block Merkle root array of size \c MCEL_BLOCK_HASH_SIZE.
 * \param pldcommit [const] A pointer to the previous checkpoint commitment array of size \c MCEL_BLOCK_HASH_SIZE.
 *
 * \return Returns true if the commitment was generated successfully.
 */
bool mcel_checkpoint_commit(uint8_t* output, const mcel_checkpoint_header* header, const uint8_t* blkroot, const uint8_t* pldcommit)
{
	MCEL_ASSERT(output != NULL);
	MCEL_ASSERT(header != NULL);
	MCEL_ASSERT(blkroot != NULL);
	MCEL_ASSERT(pldcommit != NULL);

	bool res;

	res = false;

	if (output != NULL && header != NULL && blkroot != NULL && pldcommit != NULL)
	{
		uint8_t enc[MCEL_CHECKPOINT_HEADER_ENCODED_SIZE] = {0U};
		uint8_t buf[MCEL_CHECKPOINT_HEADER_ENCODED_SIZE + MCEL_BLOCK_HASH_SIZE + MCEL_BLOCK_HASH_SIZE] = {0U};

		/* canonically encode the checkpoint header */
		if (mcel_checkpoint_encode_header(enc, header) == true)
		{
			/* concatenate Enc(header) || blkroot || pldcommit */
			qsc_memutils_copy(buf, enc, MCEL_CHECKPOINT_HEADER_ENCODED_SIZE);
			qsc_memutils_copy(buf + MCEL_CHECKPOINT_HEADER_ENCODED_SIZE, blkroot, MCEL_BLOCK_HASH_SIZE);
			qsc_memutils_copy(buf + MCEL_CHECKPOINT_HEADER_ENCODED_SIZE + (size_t)MCEL_BLOCK_HASH_SIZE, pldcommit, MCEL_BLOCK_HASH_SIZE);

			/* compute H(CHK; buf) */
			res = mcel_domain_hash_message(output, mcel_domain_checkpoint, buf, sizeof(buf));
		}
	}

	return res;
}

/*!
 * \brief Verify a MCEL Merkle consistency proof between two tree roots.
 *
 * \param firstroot [const] The older tree root hash.
 * \param secondroot [const] The newer tree root hash.
 * \param first Positive leaf count of the older tree.
 * \param second Leaf count of the newer tree, at least \c first.
 * \param proof [const] Ordered leaf commitments of the newer tree. May be NULL for an empty witness.
 * \param prooflen Exactly 32 times \c second bytes, or zero for equal counts and equal roots.
 *
 * \return Returns true if the consistency proof is valid.
 */
bool mcel_checkpoint_consistency_verify(const uint8_t* firstroot, const uint8_t* secondroot, size_t first, size_t second, const uint8_t* proof, size_t prooflen)
{
	MCEL_ASSERT(firstroot != NULL);
	MCEL_ASSERT(secondroot != NULL);
	MCEL_ASSERT(first > 0U);
	MCEL_ASSERT(second > 0U);
	MCEL_ASSERT(first <= second);

	bool res;

	res = false;

	if (firstroot != NULL && secondroot != NULL && first > 0U && second > 0U && first <= second)
	{
		if (first == second && prooflen == 0U)
		{
			res = (qsc_intutils_are_equal8(firstroot, secondroot, MCEL_BLOCK_HASH_SIZE) == true);
		}
		else if (proof != NULL && second <= SIZE_MAX / (size_t)MCEL_BLOCK_HASH_SIZE &&
		         prooflen == (second * (size_t)MCEL_BLOCK_HASH_SIZE))
		{
			uint8_t cfirst[MCEL_BLOCK_HASH_SIZE] = {0U};
			uint8_t csecond[MCEL_BLOCK_HASH_SIZE] = {0U};

			res = mcel_merkle_root(cfirst, proof, first);

			if (res == true)
			{
				res = mcel_merkle_root(csecond, proof, second);
			}

			if (res == true)
			{
				res = (qsc_intutils_are_equal8(cfirst, firstroot, MCEL_BLOCK_HASH_SIZE) == true);
			}

			if (res == true)
			{
				res = (qsc_intutils_are_equal8(csecond, secondroot, MCEL_BLOCK_HASH_SIZE) == true);
			}
		}
	}

	return res;
}

/*!
 * \brief Decode a MCEL checkpoint header from its canonical encoding.
 *
 * \param header A pointer to the receiving checkpoint header structure.
 * \param enc [const] A pointer to the encoded header bytes.
 *
 * \return Returns true on success.
 */
bool mcel_checkpoint_decode_header(mcel_checkpoint_header* header, const uint8_t* enc)
{
	MCEL_ASSERT(header != NULL);
	MCEL_ASSERT(enc != NULL);

	size_t pos;
	bool res;

	res = false;

	if (header != NULL && enc != NULL)
	{
		pos = 0U;

		header->chk_sequence = qsc_intutils_be8to64(enc + pos);
		pos += sizeof(uint64_t);
		header->first_record_seq = qsc_intutils_be8to64(enc + pos);
		pos += sizeof(uint64_t);
		header->timestamp = qsc_intutils_be8to64(enc + pos);
		pos += sizeof(uint64_t);
		header->record_count = qsc_intutils_be8to32(enc + pos);
		pos += sizeof(uint32_t);
		header->flags = enc[pos];
		pos += sizeof(uint8_t);
		header->version = enc[pos];
		pos += sizeof(uint8_t);

		qsc_memutils_copy(header->keyid, enc + pos, MCEL_CHECKPOINT_KEYID_SIZE);
		pos += MCEL_CHECKPOINT_KEYID_SIZE;
		res = (pos == (size_t)MCEL_CHECKPOINT_HEADER_ENCODED_SIZE);
	}

	return res;
}

/*!
 * \brief Encode a MCEL checkpoint header using canonical fixed-size encoding.
 *
 * \param output A pointer to the output byte array of size \c MCEL_CHECKPOINT_HEADER_ENCODED_SIZE.
 * \param header [const] A pointer to the checkpoint header structure.
 *
 * \return Returns true if the header was encoded successfully.
 */
bool mcel_checkpoint_encode_header(uint8_t* output, const mcel_checkpoint_header* header)
{
	MCEL_ASSERT(output != NULL);
	MCEL_ASSERT(header != NULL);

	size_t pos;
	bool res;

	res = false;

	if (output != NULL && header != NULL)
	{
		qsc_memutils_clear(output, MCEL_CHECKPOINT_HEADER_ENCODED_SIZE);
		pos = 0U;

		qsc_intutils_be64to8(output + pos, header->chk_sequence);
		pos += sizeof(uint64_t);
		qsc_intutils_be64to8(output + pos, header->first_record_seq);
		pos += sizeof(uint64_t);
		qsc_intutils_be64to8(output + pos, header->timestamp);
		pos += sizeof(uint64_t);
		qsc_intutils_be32to8(output + pos, header->record_count);
		pos += sizeof(uint32_t);
		output[pos] = header->flags;
		pos += sizeof(uint8_t);
		output[pos] = header->version;
		pos += sizeof(uint8_t);

		qsc_memutils_copy(output + pos, header->keyid, MCEL_CHECKPOINT_KEYID_SIZE);
		pos += MCEL_CHECKPOINT_KEYID_SIZE;
		res = (pos == (size_t)MCEL_CHECKPOINT_HEADER_ENCODED_SIZE);
	}

	return res;
}

/*!
 * \brief Generate a MCEL Merkle consistency proof between two tree sizes.
 *
 * \param proof A pointer to the output proof buffer.
 * \param prooflen Capacity of at least 32 times \c newcount bytes, including when the counts are equal.
 * \param leaves [const] A pointer to the leaf hash array (newcount * MCEL_BLOCK_HASH_SIZE).
 * \param oldcount Positive leaf count of the older tree, at most \c newcount.
 * \param newcount The leaf count of the newer tree.
 *
 * \return Returns true if the proof was generated successfully.
 */
bool mcel_checkpoint_prove_consistency(uint8_t* proof, size_t prooflen, const uint8_t* leaves, size_t oldcount, size_t newcount)
{
	MCEL_ASSERT(proof != NULL);
	MCEL_ASSERT(prooflen != 0U);
	MCEL_ASSERT(leaves != NULL);
	MCEL_ASSERT(oldcount > 0U);
	MCEL_ASSERT(newcount > 0U);
	MCEL_ASSERT(oldcount <= newcount);

	bool res;

	res = false;

	if (proof != NULL && prooflen != 0U && leaves != NULL && oldcount > 0U && newcount > 0U && oldcount <= newcount &&
	    newcount <= (SIZE_MAX / (size_t)MCEL_BLOCK_HASH_SIZE))
	{
		const size_t req = newcount * (size_t)MCEL_BLOCK_HASH_SIZE;

		if (prooflen >= req)
		{
			qsc_memutils_copy(proof, leaves, req);
			res = true;
		}
	}

	return res;
}

/*!
 * \brief Seal a MCEL checkpoint from a sealed block by generating the checkpoint commitment and signing it.
 *
 * \param chkcommit A pointer to the output checkpoint commitment array of size \c MCEL_BLOCK_HASH_SIZE.
 * \param sigcommit A pointer to the signed commitment output buffer of size \c MCEL_CHECKPOINT_SIGNED_COMMIT_SIZE.
 * \param siglen A pointer to the returned signed message length in bytes.
 * \param header [const] A pointer to the checkpoint header structure.
 * \param blkroot [const] A pointer to the sealed block Merkle root array of size \c MCEL_BLOCK_HASH_SIZE.
 * \param prevcommit [const] A pointer to the previous checkpoint commitment array of size \c MCEL_BLOCK_HASH_SIZE.
 * \param privatekey [const] Borrowed signing key of \c MCEL_ASYMMETRIC_SIGNING_KEY_SIZE bytes.
 * \param rng_generate A pointer to a secure RNG function.
 *
 * \return Returns true if the checkpoint was sealed successfully.
 */
bool mcel_checkpoint_seal(uint8_t* chkcommit, uint8_t* sigcommit, size_t* siglen, const mcel_checkpoint_header* header, const uint8_t* blkroot,
                          const uint8_t* prevcommit, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
	MCEL_ASSERT(chkcommit != NULL);
	MCEL_ASSERT(sigcommit != NULL);
	MCEL_ASSERT(siglen != NULL);
	MCEL_ASSERT(header != NULL);
	MCEL_ASSERT(blkroot != NULL);
	MCEL_ASSERT(prevcommit != NULL);
	MCEL_ASSERT(privatekey != NULL);
	MCEL_ASSERT(rng_generate != NULL);

	bool res;

	res = false;

	if (chkcommit != NULL && sigcommit != NULL && siglen != NULL && header != NULL && blkroot != NULL && prevcommit != NULL && privatekey != NULL && rng_generate != NULL)
	{
		/* generate the checkpoint commitment from header, sealed block root, and previous checkpoint */
		res = mcel_checkpoint_commit(chkcommit, header, blkroot, prevcommit);

		if (res == true)
		{
			/* sign the commitment to produce an auditable checkpoint artifact */
			res = mcel_checkpoint_sign(sigcommit, siglen, chkcommit, privatekey, rng_generate);
		}
	}

	return res;
}

/*!
 * \brief Sign a MCEL checkpoint commitment using the configured signature profile.
 *
 * \param sigcommit A pointer to the signed commitment output buffer of size \c MCEL_CHECKPOINT_SIGNED_COMMIT_SIZE.
 * \param siglen A pointer to the returned signed message length in bytes.
 * \param chkcommit [const] A pointer to the checkpoint commitment array of size \c MCEL_BLOCK_HASH_SIZE.
 * \param privatekey [const] Borrowed signing key of \c MCEL_ASYMMETRIC_SIGNING_KEY_SIZE bytes.
 * \param rng_generate A pointer to a secure RNG function.
 *
 * \return Returns true if the commitment was signed successfully.
 */
bool mcel_checkpoint_sign(uint8_t* sigcommit, size_t* siglen, const uint8_t* chkcommit, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
	MCEL_ASSERT(sigcommit != NULL);
	MCEL_ASSERT(siglen != NULL);
	MCEL_ASSERT(chkcommit != NULL);
	MCEL_ASSERT(privatekey != NULL);
	MCEL_ASSERT(rng_generate != NULL);

	bool res;

	res = false;

	if (sigcommit != NULL && siglen != NULL && chkcommit != NULL && privatekey != NULL && rng_generate != NULL)
	{
		res = mcel_signature_sign(sigcommit, siglen, chkcommit, (size_t)MCEL_BLOCK_HASH_SIZE, privatekey, rng_generate);

		if (res == true)
		{
			res = (*siglen == (size_t)MCEL_CHECKPOINT_SIGNED_COMMIT_SIZE);
		}
	}

	return res;
}

/*!
 * \brief Verify a MCEL signed checkpoint commitment using the configured signature profile.
 *
 * \param chkcommit A pointer to the output checkpoint commitment array of size \c MCEL_BLOCK_HASH_SIZE.
 * \param commitlen A pointer to the returned commitment length in bytes.
 * \param sigcommit [const] A pointer to the signed commitment message.
 * \param siglen The signed message length in bytes.
 * \param publickey [const] Borrowed verification key of \c MCEL_ASYMMETRIC_VERIFY_KEY_SIZE bytes.
 *
 * \return Returns true if the signature was verified successfully.
 */
bool mcel_checkpoint_verify(uint8_t* chkcommit, size_t* commitlen, const uint8_t* sigcommit, size_t siglen, const uint8_t* publickey)
{
	MCEL_ASSERT(chkcommit != NULL);
	MCEL_ASSERT(commitlen != NULL);
	MCEL_ASSERT(sigcommit != NULL);
	MCEL_ASSERT(publickey != NULL);

	bool res;

	res = false;

	if (chkcommit != NULL && commitlen != NULL && sigcommit != NULL && publickey != NULL &&
	    siglen == (size_t)MCEL_CHECKPOINT_SIGNED_COMMIT_SIZE)
	{
		/* verify extracts the original message */
		res = mcel_signature_verify(chkcommit, commitlen, sigcommit, siglen, publickey);

		/* The verified message must be exactly a 32-byte checkpoint commitment */
		if (res == true)
		{
			res = (*commitlen == (size_t)MCEL_BLOCK_HASH_SIZE);
		}
	}

	return res;
}

/*!
 * \brief Generate a signature keypair
 *
 * \param sigkey Signing key buffer of MCEL_ASYMMETRIC_SIGNING_KEY_SIZE bytes.
 * \param verkey Verification key buffer of MCEL_ASYMMETRIC_VERIFY_KEY_SIZE bytes.
 * \note If key generation fails, both output buffers are cleared. The existing void API does not report failure; use the configured signature key-generation API when status is required.
 */
void mcel_generate_keypair(uint8_t* sigkey, uint8_t* verkey)
{
	if (mcel_signature_generate_keypair(verkey, sigkey, qsc_acp_generate) == false)
	{
		qsc_memutils_secure_erase(sigkey, MCEL_ASYMMETRIC_SIGNING_KEY_SIZE);
		qsc_memutils_clear(verkey, MCEL_ASYMMETRIC_VERIFY_KEY_SIZE);
	}
}

/*!
 * \brief Get the required buffer size for a key rotation record payload.
 *
 * \param pubkeylen The new public key length in bytes.
 *
 * \return The required payload size in bytes.
 */
size_t mcel_keyrotate_payload_size(size_t pubkeylen)
{
	size_t res;

	res = 0U;

	if (pubkeylen > 0U && pubkeylen <= UINT16_MAX && pubkeylen <= (SIZE_MAX - (size_t)MCEL_KEYROTATE_PAYLOAD_FIXED_SIZE))
	{
		res = (size_t)MCEL_KEYROTATE_PAYLOAD_FIXED_SIZE + pubkeylen;
	}

	return res;
}

/*!
 * \brief Create a key rotation record header and payload.
 *
 * \param header A pointer to the receiving record header structure.
 * \param payload A pointer to the output payload buffer.
 * \param payloadlen The length of the output payload buffer in bytes.
 * \param sequence The record sequence number.
 * \param flags The record flags.
 * \param newkeyid [const] The new signer or policy identifier.
 * \param newpubkey [const] The new public key bytes.
 * \param pubkeylen The new public key length in bytes.
 *
 * \return Returns the payload length in bytes.
 */
size_t mcel_keyrotate_record_create(mcel_record_header* header, uint8_t* payload, size_t payloadlen, uint64_t sequence,
                                    uint8_t flags, const uint8_t* newkeyid, const uint8_t* newpubkey, size_t pubkeylen)
{
	MCEL_ASSERT(header != NULL);
	MCEL_ASSERT(payload != NULL);
	MCEL_ASSERT(payloadlen != 0U);
	MCEL_ASSERT(newkeyid != NULL);
	MCEL_ASSERT(newpubkey != NULL);
	MCEL_ASSERT(pubkeylen != 0U);

	size_t res;

	res = 0U;

	if (header != NULL && payload != NULL && payloadlen != 0U && newkeyid != NULL && newpubkey != NULL &&
	    pubkeylen != 0U && pubkeylen <= (size_t)UINT16_MAX)
	{
		size_t pos;
		const size_t req = mcel_keyrotate_payload_size(pubkeylen);

		if (req != 0U && payloadlen >= req && req <= (size_t)UINT32_MAX)
		{
			pos = 0U;

			payload[pos] = (uint8_t)MCEL_KEYROTATE_PAYLOAD_VERSION;
			pos += sizeof(uint8_t);
			payload[pos] = flags;
			pos += sizeof(uint8_t);
			qsc_memutils_copy(payload + pos, newkeyid, MCEL_CHECKPOINT_KEYID_SIZE);
			pos += (size_t)MCEL_CHECKPOINT_KEYID_SIZE;
			qsc_intutils_be16to8(payload + pos, (uint16_t)pubkeylen);
			pos += sizeof(uint16_t);
			qsc_memutils_copy(payload + pos, newpubkey, pubkeylen);
			pos += pubkeylen;
			res = pos;

			/* fill record header */
			qsc_memutils_clear(header, sizeof(mcel_record_header));

			header->version = (uint8_t)MCEL_RECORD_VERSION;
			header->type = (uint8_t)MCEL_RECORD_TYPE_KEYROTATE;
			header->flags = flags;
			header->sequence = sequence;
			header->timestamp = qsc_timestamp_datetime_utc();
			header->payload_len = (uint32_t)res;
		}
	}

	return res;
}

/*!
 * \brief Append a record to the ledger record log and return its commitment.
 *
 * \param state A pointer to the ledger state structure.
 * \param reccommit A pointer to the output record commitment array of size \c MCEL_BLOCK_HASH_SIZE.
 * \param outpos A pointer to the returned append position offset, can be NULL.
 * \param header [const] A pointer to the record header structure.
 * \param payload [const] A pointer to the record payload bytes.
 * \param paylen The payload length in bytes.
 *
 * \return Returns true if the record was committed and appended successfully.
 */
bool mcel_ledger_append_record(mcel_ledger_state* state, uint8_t* reccommit, uint64_t* outpos, const mcel_record_header* header, const uint8_t* payload, size_t paylen)
{
	MCEL_ASSERT(state != NULL);
	MCEL_ASSERT(reccommit != NULL);
	MCEL_ASSERT(header != NULL);
	MCEL_ASSERT(payload != NULL);
	MCEL_ASSERT(paylen != 0U);

	bool res;

	res = false;

	if (state != NULL && reccommit != NULL && header != NULL && payload != NULL && paylen != 0U &&
	    paylen == (size_t)header->payload_len &&
	    paylen <= SIZE_MAX - (size_t)MCEL_RECORD_HEADER_ENCODED_SIZE - (size_t)MCEL_BLOCK_HASH_SIZE)
	{
		const uint8_t* loc;
		size_t loclen;

		/* required storage primitive */
		if (state->store.append != NULL)
		{
			uint8_t pldcommit[MCEL_BLOCK_HASH_SIZE] = {0U};

			loc = (const uint8_t*)MCEL_STORE_LOC_RECORDS;
			loclen = sizeof(MCEL_STORE_LOC_RECORDS) - 1U;

			/* compute payload commitment */
			const bool encrypted = ((header->flags & (uint8_t)MCEL_RECORD_FLAG_ENCRYPTED) != 0U);
			res = mcel_payload_commit(pldcommit, encrypted, payload, paylen);

			if (res == true)
			{
				/* compute record commitment */
				res = mcel_record_commit(reccommit, header, pldcommit);

				if (res == true)
				{
					uint8_t henc[MCEL_RECORD_HEADER_ENCODED_SIZE] = {0U};
					size_t pos;
					size_t rlen;

					/* encode record header */
					res = mcel_record_encode_header(henc, header);

					if (res == true)
					{
						/* Canonical record serialization:
						   Enc(header) | payload_commit | payload */
						rlen = (size_t)MCEL_RECORD_HEADER_ENCODED_SIZE + (size_t)MCEL_BLOCK_HASH_SIZE + paylen;

						/* stack allocation is not safe for unbounded payload sizes */
						uint8_t* rbuf;

						rbuf = (uint8_t*)qsc_memutils_malloc(rlen);

						if (rbuf != NULL)
						{
							pos = 0;

							qsc_memutils_copy(rbuf + pos, henc, sizeof(henc));
							pos += sizeof(henc);
							qsc_memutils_copy(rbuf + pos, pldcommit, MCEL_BLOCK_HASH_SIZE);
							pos += (size_t)MCEL_BLOCK_HASH_SIZE;
							qsc_memutils_copy(rbuf + pos, payload, paylen);
							pos += paylen;

							res = (pos == rlen);

							if (res == true)
							{
								/* append to the host-managed record log */
								res = state->store.append(state->store.context, loc, loclen, rbuf, rlen, outpos);
							}

							qsc_memutils_alloc_free(rbuf);
						}
						else
						{
							res = false;
						}
					}
				}
			}
		}
	}

	return res;
}

/*!
 * \brief Initialize (open) a MCEL ledger namespace and load the checkpoint head if present.
 * \details The application owns the storage context and verification key; both must
 * remain valid for the ledger lifetime. Serialize access to the same state.
 * Namespace identity is operational context, not part of MCEL record commitments.
 *
 * \param state A pointer to the ledger state structure.
 * \param store [const] A pointer to an initialized storage callback table.
 * \param nsid [const] A pointer to the namespace identifier bytes.
 * \param nsidlen The namespace identifier length in bytes.
 * \param publickey [const] Borrowed verification key for the configured profile (MCEL_ASYMMETRIC_VERIFY_KEY_SIZE bytes).
 * \param headbuf A pointer to a caller-provided buffer used to read the head checkpoint bundle.
 * \param headbuflen The length of the head buffer in bytes.
 *
 * \return Returns true if the ledger was initialized successfully.
 */
bool mcel_ledger_initialize(mcel_ledger_state* state, const mcel_store_callbacks* store, const uint8_t* nsid, size_t nsidlen,
                            const uint8_t* publickey, uint8_t* headbuf, size_t headbuflen)
{
	MCEL_ASSERT(state != NULL);
	MCEL_ASSERT(store != NULL);
	MCEL_ASSERT(nsid != NULL);
	MCEL_ASSERT(nsidlen != 0U);
	MCEL_ASSERT(nsidlen <= (size_t)MCEL_LEDGER_NAMESPACE_ID_MAX);
	MCEL_ASSERT(publickey != NULL);
	MCEL_ASSERT(headbuf != NULL);
	MCEL_ASSERT(headbuflen != 0U);

	bool res;

	res = false;

	if (state != NULL && store != NULL && nsid != NULL && nsidlen != 0U && nsidlen <= (size_t)MCEL_LEDGER_NAMESPACE_ID_MAX &&
	    publickey != NULL && headbuf != NULL && headbuflen != 0U)
	{
		uint64_t headlen;
		size_t outread;
		const uint8_t* headloc;
		size_t headloclen;

		qsc_memutils_clear(state, sizeof(mcel_ledger_state));

		/* copy callbacks and namespace */
		qsc_memutils_copy(&state->store, store, sizeof(mcel_store_callbacks));
		qsc_memutils_copy(state->nsid, nsid, nsidlen);
		state->nsidlen = nsidlen;
		state->publickey = publickey;

		/* default: no head loaded */
		state->have_head = 0U;
		qsc_memutils_clear(state->head_commit, MCEL_BLOCK_HASH_SIZE);
		qsc_memutils_clear(&state->head_header, sizeof(mcel_checkpoint_header));

		headloc = (const uint8_t*)MCEL_STORE_LOC_HEAD;
		headloclen = sizeof(MCEL_STORE_LOC_HEAD) - 1U;
		headlen = 0U;
		outread = 0U;

		if (state->store.size == NULL || state->store.size(state->store.context, headloc, headloclen, &headlen) == false || headlen == 0U)
		{
			/* No readable head is present; initialize as a new empty ledger. */
			res = true;
		}
		else if (headlen <= (uint64_t)headbuflen && state->store.read != NULL &&
		         state->store.read(state->store.context, headloc, headloclen, headbuf, (size_t)headlen, &outread) == true &&
		         outread == (size_t)headlen)
		{
			uint8_t blkroot[MCEL_BLOCK_HASH_SIZE] = {0U};
			uint8_t prevcommit[MCEL_BLOCK_HASH_SIZE] = {0U};

			/* A stored head is authoritative. It must verify, or initialization fails. */
			res = mcel_checkpoint_bundle_verify(state->head_commit, &state->head_header, blkroot, prevcommit, headbuf, (size_t)headlen, state->publickey);

			if (res == true)
			{
				state->have_head = 1U;
			}
		}
	}

	return res;
}

/*!
 * \brief Get the current checkpoint head from the ledger state.
 *
 * \param state A pointer to the ledger state structure.
 * \param headcommit A pointer to the output head checkpoint commitment array of size \c MCEL_BLOCK_HASH_SIZE.
 * \param headheader A pointer to the output head checkpoint header structure.
 *
 * \return Returns true if the head is available, false if no head is loaded.
 */
bool mcel_ledger_get_checkpoint_head(mcel_ledger_state* state, uint8_t* headcommit, mcel_checkpoint_header* headheader)
{
	MCEL_ASSERT(state != NULL);
	MCEL_ASSERT(headcommit != NULL);
	MCEL_ASSERT(headheader != NULL);

	bool res;

	res = false;

	if (state != NULL && headcommit != NULL && headheader != NULL)
	{
		if (state->have_head != 0U)
		{
			qsc_memutils_copy(headcommit, state->head_commit, MCEL_BLOCK_HASH_SIZE);
			*headheader = state->head_header;
			res = true;
		}
	}

	return res;
}

/*!
 * \brief Seal a block from record commitments and write the sealed block through the storage callbacks.
 *
 * \param state A pointer to the ledger state structure.
 * \param blkroot A pointer to the output block Merkle root array of size \c MCEL_BLOCK_HASH_SIZE.
 * \param blkcommit A pointer to the output block commitment array of size \c MCEL_BLOCK_HASH_SIZE.
 * \param header [const] A pointer to the block header structure.
 * \param reccommits [const] A pointer to an array of record commitments (reccount * MCEL_BLOCK_HASH_SIZE).
 * \param reccount The number of record commitments.
 * \param blockbuf A pointer to a caller-provided buffer used to encode the sealed block.
 * \param blockbuflen The length of the block buffer in bytes.
 * \param outpos A pointer to the returned append position offset, can be NULL.
 *
 * \return Returns true if the block was sealed and stored successfully.
 */
bool mcel_ledger_seal_block(mcel_ledger_state* state, uint8_t* blkroot, uint8_t* blkcommit, const mcel_block_header* header, const uint8_t* reccommits,
                            size_t reccount, uint8_t* blockbuf, size_t blockbuflen, uint64_t* outpos)
{
	MCEL_ASSERT(state != NULL);
	MCEL_ASSERT(blkroot != NULL);
	MCEL_ASSERT(blkcommit != NULL);
	MCEL_ASSERT(header != NULL);
	MCEL_ASSERT(reccommits != NULL);
	MCEL_ASSERT(reccount > 0U);
	MCEL_ASSERT(blockbuf != NULL);
	MCEL_ASSERT(blockbuflen != 0U);

	bool res;

	res = false;

	if (state != NULL && blkroot != NULL && blkcommit != NULL && header != NULL && reccommits != NULL && reccount > 0U && blockbuf != NULL && blockbuflen != 0U)
	{
		const uint8_t* loc;
		size_t loclen;
		size_t encsz;

		if (state->store.append != NULL)
		{
			loc = (const uint8_t*)MCEL_STORE_LOC_BLOCKS;
			loclen = sizeof(MCEL_STORE_LOC_BLOCKS) - 1U;

			/* required encoded block size */
			encsz = mcel_block_encoded_size(reccount);

			if (encsz != 0U && blockbuflen >= encsz)
			{
				/* compute merkle root over record commitments */
				res = mcel_merkle_root(blkroot, reccommits, reccount);

				if (res == true)
				{
					/* compute block commitment */
					res = mcel_block_commit(blkcommit, header, blkroot);

					if (res == true)
					{
						/* encode sealed block */
						res = mcel_block_encode(blockbuf, encsz, header, blkroot, blkcommit, reccommits, reccount);

						if (res == true)
						{
							/* store sealed block */
							res = state->store.append(state->store.context, loc, loclen, blockbuf, encsz, outpos);
						}
					}
				}
			}
		}
	}

	return res;
}

/*!
 * \brief Seal and publish a checkpoint through the configured storage callbacks.
 * \param state The initialized ledger state; serialize calls that mutate it.
 * \param chkcommit The caller-owned output commitment, MCEL_BLOCK_HASH_SIZE bytes.
 * \param header The caller-owned checkpoint header.
 * \param blkroot The sealed block root, MCEL_BLOCK_HASH_SIZE bytes.
 * \param sigkey The private signing key for the configured signature profile.
 * \param bundlebuf The caller-owned checkpoint encoding buffer.
 * \param bundlebuflen The available capacity in bytes.
 * \param outpos The optional returned history append offset.
 * \return True only if the checkpoint is encoded, stored, and the head is updated; false on failure.
 * \note Insufficient capacity does not publish a checkpoint or advance the head. Outputs are not
 * evidence of success unless the function returns true. Storage failures follow the existing callback contract.
 */
bool mcel_ledger_seal_checkpoint(mcel_ledger_state* state, uint8_t* chkcommit, const mcel_checkpoint_header* header, const uint8_t* blkroot,
                                 const void* sigkey, uint8_t* bundlebuf, size_t bundlebuflen, uint64_t* outpos)
{
	MCEL_ASSERT(state != NULL);
	MCEL_ASSERT(chkcommit != NULL);
	MCEL_ASSERT(header != NULL);
	MCEL_ASSERT(blkroot != NULL);
	MCEL_ASSERT(sigkey != NULL);
	MCEL_ASSERT(bundlebuf != NULL);
	MCEL_ASSERT(bundlebuflen != 0U);

	bool res;

	res = false;

	if (state != NULL && chkcommit != NULL && header != NULL && blkroot != NULL && sigkey != NULL && bundlebuf != NULL && bundlebuflen != 0U)
	{
		uint8_t prevcommit[MCEL_BLOCK_HASH_SIZE] = {0U};
		uint8_t sigcommit[MCEL_CHECKPOINT_SIGNED_COMMIT_SIZE] = {0U};
		const uint8_t* headloc;
		const uint8_t* logloc;
		size_t bundlen;
		size_t headloclen;
		size_t logloclen;
		size_t siglen;

		/* required callbacks */
		if (state->store.append != NULL)
		{
			logloc = (const uint8_t*)MCEL_STORE_LOC_CHECKPOINTS;
			logloclen = sizeof(MCEL_STORE_LOC_CHECKPOINTS) - 1U;

			headloc = (const uint8_t*)MCEL_STORE_LOC_HEAD;
			headloclen = sizeof(MCEL_STORE_LOC_HEAD) - 1U;

			/* determine previous commitment */
			if (state->have_head != 0U)
			{
				qsc_memutils_copy(prevcommit, state->head_commit, MCEL_BLOCK_HASH_SIZE);
			}
			else
			{
				qsc_memutils_clear(prevcommit, MCEL_BLOCK_HASH_SIZE);
			}

			/* compute checkpoint commitment */
			res = mcel_checkpoint_commit(chkcommit, header, blkroot, prevcommit);

			if (res == true)
			{
				/* sign checkpoint commitment */
				siglen = 0;
				res = mcel_checkpoint_sign(sigcommit, &siglen, chkcommit, sigkey, qsc_acp_generate);

				if (res == true)
				{
					/* compute bundle size and encode */
					bundlen = mcel_checkpoint_bundle_encoded_size(siglen);

					if (bundlen != 0U && bundlebuflen >= bundlen)
					{
						res = mcel_checkpoint_bundle_encode(bundlebuf, bundlen, header, blkroot, prevcommit, sigcommit, siglen);

						if (res == true)
						{
							/* append checkpoint bundle to history log */
							res = state->store.append(state->store.context, logloc, logloclen, bundlebuf, bundlen, outpos);

							if (res == true)
							{
								/* update head pointer */
								if (state->store.write != NULL)
								{
									res = state->store.write(state->store.context, headloc, headloclen, bundlebuf, bundlen);
								}
								else
								{
									/* if no overwrite primitive, append head updates */
									res = state->store.append(state->store.context, headloc, headloclen, bundlebuf, bundlen, NULL);
								}
							}

							if (res == true)
							{
								/* update in-memory head */
								qsc_memutils_copy(state->head_commit, chkcommit, MCEL_BLOCK_HASH_SIZE);
								state->head_header = *header;
								state->have_head = 1U;
							}
						}
					}
					else
					{
						res = false;
					}
				}
			}
		}
	}

	return res;
}

/*!
 * \brief Verify the cryptographic integrity of the ledger state.
 *
 * \details
 * This function verifies the stored head checkpoint bundle (if present) by reading
 * it from the storage backend and validating its signature and commitment.
 * Optionally, an audit path may be provided to verify a sequence of checkpoint
 * bundles and their chain links.
 *
 * \param state A pointer to the ledger state structure.
 * \param headbuf A pointer to a caller-provided buffer used to read the head bundle.
 * \param headbuflen The length of the head buffer in bytes.
 * \param audit [const] An optional pointer to an audit path item array, can be NULL.
 * \param auditcount The number of audit items in the array, can be 0.
 *
 * \return Returns true if integrity checks succeeded, false on failure.
 */
bool mcel_ledger_verify_integrity(mcel_ledger_state* state, uint8_t* headbuf, size_t headbuflen, const mcel_checkpoint_audit_item* audit, size_t auditcount)
{
	MCEL_ASSERT(state != NULL);
	MCEL_ASSERT(headbuf != NULL);
	MCEL_ASSERT(headbuflen != 0U);

	bool res;

	res = false;

	if (state != NULL && headbuf != NULL && headbuflen != 0U)
	{
		const uint8_t* headloc;
		uint64_t headlen;
		size_t headloclen;
		size_t outread;

		if (state->store.size != NULL && state->store.read != NULL && state->publickey != NULL)
		{
			headloc = (const uint8_t*)MCEL_STORE_LOC_HEAD;
			headloclen = sizeof(MCEL_STORE_LOC_HEAD) - 1U;

			headlen = 0;
			outread = 0;

			/* no head present is not an integrity failure for an empty ledger */
			if (state->store.size(state->store.context, headloc, headloclen, &headlen) == false || headlen == 0U)
			{
				/* A known head must not be treated as an empty ledger. */
				if (state->have_head != 0U && (audit == NULL || auditcount == 0U))
				{
					res = false;
				}
				else if (audit != NULL && auditcount != 0U)
				{
					uint8_t head_commit[MCEL_BLOCK_HASH_SIZE] = {0U};
					res = mcel_checkpoint_audit_path_verify(head_commit, audit, auditcount, state->publickey);
				}
				else
				{
					res = true;
				}
			}
			else
			{
				if (headlen > (uint64_t)headbuflen)
				{
					res = false;
				}
				else if (state->store.read(state->store.context, headloc, headloclen, headbuf, (size_t)headlen, &outread) == false)
				{
					res = false;
				}
				else if (outread != (size_t)headlen)
				{
					res = false;
				}
				else
				{
					/* verify head bundle */
					uint8_t head_commit[MCEL_BLOCK_HASH_SIZE] = {0U};
					uint8_t blkroot[MCEL_BLOCK_HASH_SIZE] = {0U};
					uint8_t prevcommit[MCEL_BLOCK_HASH_SIZE] = {0U};
					mcel_checkpoint_header hdr;

					qsc_memutils_clear(&hdr, sizeof(hdr));
					res = mcel_checkpoint_bundle_verify(head_commit, &hdr, blkroot, prevcommit, headbuf, (size_t)headlen, state->publickey);

					if (res == true)
					{
						/* if state has a head loaded, confirm it matches storage */
						if (state->have_head != 0U)
						{
							res = (qsc_intutils_are_equal8(state->head_commit, head_commit, MCEL_BLOCK_HASH_SIZE) == true);
						}

						if (res == true)
						{
							/* refresh state head from storage */
							qsc_memutils_copy(state->head_commit, head_commit, MCEL_BLOCK_HASH_SIZE);
							state->head_header = hdr;
							state->have_head = 1U;
						}
					}
				}
			}
		}

		/* optional: verify caller-supplied audit path */
		if (res == true && audit != NULL && auditcount != 0U)
		{
			uint8_t audit_head[MCEL_BLOCK_HASH_SIZE] = {0U};

			res = mcel_checkpoint_audit_path_verify(audit_head, audit, auditcount, state->publickey);

			if (res == true)
			{
				/* audit path head must match stored head */
				res = (qsc_intutils_are_equal8(audit_head, state->head_commit, MCEL_BLOCK_HASH_SIZE) == true);
			}
		}
	}

	return res;
}

/*!
 * \brief Compute a MCEL payload commitment.
 *
 * \param output A pointer to the output hash array of size \c MCEL_BLOCK_HASH_SIZE.
 * \param encrypted Set to true if the payload is encrypted, false if plaintext.
 * \param payload [const] A pointer to the payload bytes.
 * \param paylen The length of the payload in bytes.
 *
 * \return Returns true on success.
 */
bool mcel_payload_commit(uint8_t* output, bool encrypted, const uint8_t* payload, size_t paylen)
{
	MCEL_ASSERT(output != NULL);
	MCEL_ASSERT(payload != NULL);

	bool res;

	res = false;

	if (output != NULL && payload != NULL && paylen != 0U)
	{
		const mcel_domain_types domain = encrypted ? mcel_domain_ciphertext : mcel_domain_plaintext;

		/* enforce a maximum payload size if configured (0 means unlimited). */
		if (paylen <= (size_t)MCEL_PAYLOAD_MAX_SIZE)
		{
			/* compute H(domain, payload) */
			res = mcel_domain_hash_message(output, domain, payload, paylen);
		}
	}

	return res;
}

/*!
 * \brief Apply namespace policy rules to a MCEL operation.
 *
 * \param perr A pointer to the returned policy error value.
 * \param policy [const] A pointer to the policy container.
 * \param state [const] A pointer to the policy context.
 * \param op The operation being authorized.
 * \param recordhdr [const] A pointer to the record header (append op), can be NULL otherwise.
 * \param checkpointhdr [const] A pointer to the checkpoint header (seal op), can be NULL otherwise.
 *
 * \return Returns true if the operation is allowed.
 */
bool mcel_policy_apply(mcel_policy_errors* perr, const mcel_policy* policy, const mcel_policy_context* state, mcel_policy_ops op,
                       const mcel_record_header* recordhdr, const mcel_checkpoint_header* checkpointhdr)
{
	MCEL_ASSERT(perr != NULL);
	MCEL_ASSERT(policy != NULL);
	MCEL_ASSERT(state != NULL);

	bool res;

	res = false;

	if (perr != NULL)
	{
		*perr = mcel_policyerr_none;

		if (policy != NULL && state != NULL)
		{
			if (op == mcel_policyop_append_record)
			{
				MCEL_ASSERT(recordhdr != NULL);

				if (recordhdr == NULL)
				{
					*perr = mcel_policyerr_invalid_parameter;
				}

				if (*perr == mcel_policyerr_none && policy->max_payload_size != 0U && (size_t)recordhdr->payload_len > policy->max_payload_size)
				{
					*perr = mcel_policyerr_payload_too_large;
				}

				if (*perr == mcel_policyerr_none && policy->allowed_record_mask != 0U && policy_record_type_allowed(policy->allowed_record_mask, recordhdr->type) == false)
				{
					*perr = mcel_policyerr_record_type_denied;
				}

				if (*perr == mcel_policyerr_none && policy->require_encryption != 0U && (recordhdr->flags & (uint8_t)MCEL_RECORD_FLAG_ENCRYPTED) == 0U)
				{
					*perr = mcel_policyerr_plaintext_denied;
				}

				if (*perr == mcel_policyerr_none && policy->enforce_monotonic_seq != 0U && state->last_record_sequence != 0U &&
				    recordhdr->sequence <= state->last_record_sequence)
				{
					*perr = mcel_policyerr_sequence_invalid;
				}

				if (*perr == mcel_policyerr_none && policy->enforce_monotonic_time != 0U && state->last_record_timestamp != 0U &&
				    recordhdr->timestamp < state->last_record_timestamp)
				{
					*perr = mcel_policyerr_timestamp_invalid;
				}
			}
			else if (op == mcel_policyop_seal_checkpoint)
			{
				MCEL_ASSERT(checkpointhdr != NULL);

				if (checkpointhdr == NULL)
				{
					*perr = mcel_policyerr_invalid_parameter;
				}

				if (*perr == mcel_policyerr_none && policy->enforce_monotonic_seq != 0U && state->have_checkpoint != 0U &&
				    (state->checkpoint.chk_sequence == UINT64_MAX || checkpointhdr->chk_sequence != (state->checkpoint.chk_sequence + 1U)))
				{
					*perr = mcel_policyerr_sequence_invalid;
				}

				if (*perr == mcel_policyerr_none && policy->enforce_monotonic_time != 0U && state->have_checkpoint != 0U &&
				    checkpointhdr->timestamp < state->checkpoint.timestamp)
				{
					*perr = mcel_policyerr_timestamp_invalid;
				}

				if (*perr == mcel_policyerr_none && policy->enforce_keyid_link != 0U && state->have_checkpoint != 0U &&
				    qsc_intutils_are_equal8(checkpointhdr->keyid, state->checkpoint.keyid, MCEL_CHECKPOINT_KEYID_SIZE) == false)
				{
					*perr = mcel_policyerr_keyid_mismatch;
				}
			}
			else
			{
				*perr = mcel_policyerr_invalid_parameter;
			}
		}
		else
		{
			*perr = mcel_policyerr_invalid_parameter;
		}

		res = (*perr == mcel_policyerr_none);
	}

	return res;
}

/*!
 * \brief Decrypt a record payload using the AEAD cipher.
 *
 * \param output A pointer to the plaintext output buffer of at least \c ctlen minus \c MCEL_RCS256_MAC_SIZE bytes.
 * \param ciphertext [const] A pointer to the ciphertext input buffer (includes tag).
 * \param ctlen The complete ciphertext length in bytes, including the authentication tag.
 * \param ad [const] A pointer to associated data, can be NULL if \c adlen is 0.
 * \param adlen The associated data length in bytes, at most UINT32_MAX.
 * \param key [const] Borrowed key of MCEL_RCS256_KEY_SIZE bytes.
 * \param nonce A pointer to the nonce array of size \c MCEL_RCS_NONCE_SIZE. Use a unique nonce for each encryption under the same key.
 *
 * \return Returns true if the transform completed, false on parameter or length failure.
 */
bool mcel_record_decrypt_payload(uint8_t* output, const uint8_t* ciphertext, size_t ctlen, const uint8_t* ad, size_t adlen, const uint8_t* key, uint8_t* nonce)
{
	MCEL_ASSERT(output != NULL);
	MCEL_ASSERT(ciphertext != NULL);
	MCEL_ASSERT(ctlen != 0U);
	MCEL_ASSERT(key != NULL);
	MCEL_ASSERT(nonce != NULL);

	bool res;

	res = false;

	if (output != NULL && ciphertext != NULL && ctlen > (size_t)MCEL_RCS256_MAC_SIZE &&
	    key != NULL && nonce != NULL && adlen <= UINT32_MAX && (adlen == 0U || ad != NULL))
	{
		qsc_rcs_state state = {0U};
		const qsc_rcs_keyparams kp = {.key = key, .keylen = MCEL_RCS256_KEY_SIZE, .nonce = nonce, .info = NULL, .infolen = 0U};

		qsc_rcs_initialize(&state, &kp, false);

		if (adlen != 0U)
		{
			qsc_rcs_set_associated(&state, ad, adlen);
		}

		res = qsc_rcs_transform(&state, output, ciphertext, ctlen - (size_t)MCEL_RCS256_MAC_SIZE);
		qsc_rcs_dispose(&state);
	}

	return res;
}

/*!
 * \brief Encode a MCEL record header using canonical fixed-size encoding.
 *
 * \param output A pointer to the output byte array of size \c MCEL_RECORD_HEADER_ENCODED_SIZE.
 * \param header [const] A pointer to the record header structure.
 *
 * \return Returns true if the header was encoded successfully.
 */
bool mcel_record_encode_header(uint8_t* output, const mcel_record_header* header)
{
	MCEL_ASSERT(output != NULL);
	MCEL_ASSERT(header != NULL);

	size_t pos;
	bool res;

	res = false;

	if (output != NULL && header != NULL)
	{
		qsc_memutils_clear(output, MCEL_RECORD_HEADER_ENCODED_SIZE);
		pos = 0U;

		qsc_intutils_be64to8(output + pos, header->sequence);
		pos += sizeof(uint64_t);
		qsc_intutils_be64to8(output + pos, header->timestamp);
		pos += sizeof(uint64_t);
		qsc_intutils_be32to8(output + pos, header->payload_len);
		pos += sizeof(uint32_t);
		qsc_intutils_be32to8(output + pos, header->type);
		pos += sizeof(uint32_t);
		output[pos] = header->flags;
		pos += sizeof(uint8_t);
		output[pos] = header->version;
		pos += sizeof(uint8_t);

		qsc_memutils_copy(output + pos, header->keyid, MCEL_RECORD_KEYID_SIZE);
		pos += MCEL_RECORD_KEYID_SIZE;
		res = (pos == (size_t)MCEL_RECORD_HEADER_ENCODED_SIZE);
	}

	return res;
}

/*!
 * \brief Encrypt a record payload using the AEAD cipher.
 *
 * \param output Caller-owned ciphertext buffer of at least ptlen plus MCEL_RCS256_MAC_SIZE bytes.
 * \param plaintext [const] A pointer to the plaintext input buffer.
 * \param ptlen The length of the plaintext in bytes.
 * \param ad [const] A pointer to associated data, can be NULL if \c adlen is 0.
 * \param adlen The associated data length in bytes, at most UINT32_MAX.
 * \param key [const] Borrowed key of MCEL_RCS256_KEY_SIZE bytes.
 * \param nonce A pointer to the nonce array of size \c MCEL_RCS_NONCE_SIZE. Use a unique nonce for each encryption under the same key.
 *
 * \return True if the authenticated encryption transform succeeds; false otherwise.
 */
bool mcel_record_encrypt_payload(uint8_t* output, const uint8_t* plaintext, size_t ptlen, const uint8_t* ad, size_t adlen, const uint8_t* key, uint8_t* nonce)
{
	MCEL_ASSERT(output != NULL);
	MCEL_ASSERT(plaintext != NULL);
	MCEL_ASSERT(ptlen != 0U);
	MCEL_ASSERT(key != NULL);
	MCEL_ASSERT(nonce != NULL);

	bool res;

	res = false;

	if (output != NULL && plaintext != NULL && ptlen != 0U && ptlen <= SIZE_MAX - (size_t)MCEL_RCS256_MAC_SIZE &&
	    key != NULL && nonce != NULL && adlen <= UINT32_MAX && (adlen == 0U || ad != NULL))
	{
		qsc_rcs_state state;
		const qsc_rcs_keyparams kp = {.key = key, .keylen = MCEL_RCS256_KEY_SIZE, .nonce = nonce, .info = NULL, .infolen = 0U};

		qsc_rcs_initialize(&state, &kp, true);

		if (adlen != 0U)
		{
			qsc_rcs_set_associated(&state, ad, adlen);
		}

		res = qsc_rcs_transform(&state, output, plaintext, ptlen);
		qsc_rcs_dispose(&state);
	}

	return res;
}

/*!
 * \brief Compute a MCEL record commitment from a record header and payload commitment.
 *
 * \param output A pointer to the output hash array of size \c MCEL_BLOCK_HASH_SIZE.
 * \param header [const] A pointer to the record header structure.
 * \param pldcommit [const] A pointer to the payload commitment array of size \c MCEL_BLOCK_HASH_SIZE.
 *
 * \return Returns true if the record commitment was generated successfully.
 */
bool mcel_record_commit(uint8_t* output, const mcel_record_header* header, const uint8_t* pldcommit)
{
	MCEL_ASSERT(output != NULL);
	MCEL_ASSERT(header != NULL);
	MCEL_ASSERT(pldcommit != NULL);

	bool res;

	res = false;

	if (output != NULL && header != NULL && pldcommit != NULL)
	{
		uint8_t enc[MCEL_RECORD_HEADER_ENCODED_SIZE] = {0U};
		uint8_t buf[MCEL_RECORD_HEADER_ENCODED_SIZE + MCEL_BLOCK_HASH_SIZE] = {0U};

		/* canonically encode the header */
		if (mcel_record_encode_header(enc, header) == true)
		{
			/* concatenate enc(header) || pldcommit */
			qsc_memutils_copy(buf, enc, MCEL_RECORD_HEADER_ENCODED_SIZE);
			qsc_memutils_copy(buf + MCEL_RECORD_HEADER_ENCODED_SIZE, pldcommit, MCEL_BLOCK_HASH_SIZE);

			/* compute H(rec, buf) */
			res = mcel_domain_hash_message(output, mcel_domain_record, buf, sizeof(buf));
		}
	}

	return res;
}

/*!
 * \brief Initialize and validate the MCEL storage callback table.
 *
 * \param output A pointer to the receiving callback table.
 * \param input [const] A pointer to the caller-supplied callback table.
 * \param context A pointer to the host-defined storage context.
 *
 * \return Returns true if the callback table is valid and initialized, false on failure.
 */
bool mcel_store_callbacks_initialize(mcel_store_callbacks* output, const mcel_store_callbacks* input, void* context)
{
	MCEL_ASSERT(output != NULL);
	MCEL_ASSERT(input != NULL);

	bool res;

	res = false;

	if (output != NULL && input != NULL)
	{
		/* required callbacks */
		MCEL_ASSERT(input->write != NULL);
		MCEL_ASSERT(input->read != NULL);
		MCEL_ASSERT(input->append != NULL);
		MCEL_ASSERT(input->size != NULL);

		if (input->write != NULL && input->read != NULL && input->append != NULL && input->size != NULL)
		{
			qsc_memutils_copy(output, input, sizeof(mcel_store_callbacks));
			output->context = context;

			res = true;
		}
	}

	return res;
}
