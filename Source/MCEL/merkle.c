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

/*! \file merkle.c
 * \brief Native cryptographic ledger construction and auxiliary mechanisms.
 */

#include "merkle.h"
#include "intutils.h"
#include "memutils.h"
#include "sha3.h"

/*!
 * \brief Get the required buffer size for a MCEL Merkle consistency proof.
 *
 * \param oldcount The leaf count of the older tree.
 * \param newcount The leaf count of the newer tree.
 *
 * \return The full vector size in bytes (32 times \c newcount), or zero on error.
 */
size_t mcel_merkle_consistency_proof_size(size_t oldcount, size_t newcount)
{
	MCEL_ASSERT(oldcount > 0U);
	MCEL_ASSERT(newcount > 0U);
	MCEL_ASSERT(oldcount <= newcount);

	size_t res;

	res = 0U;

	if (oldcount != 0U && newcount != 0U && oldcount <= newcount &&
	    newcount <= (SIZE_MAX / (size_t)MCEL_MERKLE_HASH_SIZE))
	{
		res = newcount * (size_t)MCEL_MERKLE_HASH_SIZE;
	}

	return res;
}

/*!
 * \brief Compute the MCEL Merkle node hash.
 *
 * \param output A pointer to the output node hash array of size \c MCEL_MERKLE_HASH_SIZE.
 * \param left A pointer to left node hash \c MCEL_MERKLE_HASH_SIZE.
 * \param right A pointer to right node hash \c MCEL_MERKLE_HASH_SIZE.
 *
 * \return Returns true if the Merkle root was computed successfully.
 */
bool mcel_merkle_node_hash(uint8_t* output, const uint8_t* left, const uint8_t* right)
{
	uint8_t buf[MCEL_MERKLE_NODE_SIZE] = {0U};
	bool res;

	qsc_memutils_copy(buf, left, MCEL_MERKLE_HASH_SIZE);
	qsc_memutils_copy(buf + MCEL_MERKLE_HASH_SIZE, right, MCEL_MERKLE_HASH_SIZE);
	res = mcel_domain_hash_message(output, mcel_domain_node, buf, sizeof(buf));

	return res;
}

/*!
 * \brief Get the required buffer size for a MCEL Merkle membership proof.
 *
 * \param count The number of leaves in the tree.
 *
 * \return The raw path size in bytes (32 per level), or zero for a singleton or unsupported size.
 */
size_t mcel_merkle_proof_size(size_t count)
{
	MCEL_ASSERT(count > 0U);

	size_t height;
	size_t level;
	size_t nodes;

	level = 0U;

	if (count > 0U)
	{
		nodes = count;
		height = 0U;

		while (nodes > 1U)
		{
			nodes = (nodes / 2U) + (nodes % 2U);
			++height;
		}

		/* guard against unreasonable trees */
		MCEL_ASSERT(height <= (size_t)MCEL_MERKLE_PROOF_HASHES_MAX);

		if (height <= (size_t)MCEL_MERKLE_PROOF_HASHES_MAX)
		{
			level = height * (size_t)MCEL_MERKLE_HASH_SIZE;
		}
	}

	return level;
}

/*!
 * \brief Generate a MCEL Merkle membership proof for a leaf index.
 *
 * \param proof A pointer to the output proof buffer.
 * \param prooflen Output capacity in bytes, at least \c mcel_merkle_proof_size(count) for two or more leaves.
 * \param leaves [const] A pointer to the leaf hash array (count * MCEL_MERKLE_HASH_SIZE).
 * \param count The number of leaves in the array.
 * \param index The leaf index to prove (0..count-1).
 *
 * \return Returns true if the proof was generated successfully.
 */
bool mcel_merkle_prove_member(uint8_t* proof, size_t prooflen, const uint8_t* leaves, size_t count, size_t index)
{
	MCEL_ASSERT(proof != NULL);
	MCEL_ASSERT(prooflen != 0U);
	MCEL_ASSERT(leaves != NULL);
	MCEL_ASSERT(count > 1U);
	MCEL_ASSERT(index < count);

	bool res;

	res = false;

	if (proof != NULL && prooflen != 0U && leaves != NULL && count > 1U && index < count &&
	    count <= SIZE_MAX / (size_t)MCEL_MERKLE_HASH_SIZE)
	{
		size_t req;

		req = mcel_merkle_proof_size(count);

		if (req != 0U && prooflen >= req)
		{
			uint8_t* level;
			uint8_t* next;
			size_t idx;
			size_t lcount;
			size_t ncount;
			size_t pos;

			lcount = count;
			idx = index;
			pos = 0;

			level = (uint8_t*)qsc_memutils_malloc(lcount * (size_t)MCEL_MERKLE_HASH_SIZE);

			if (level != NULL)
			{
				qsc_memutils_clear(level, lcount * (size_t)MCEL_MERKLE_HASH_SIZE);
				qsc_memutils_copy(level, leaves, lcount * (size_t)MCEL_MERKLE_HASH_SIZE);

				res = true;

				while (lcount > 1U && res == true)
				{
					/* sibling selection at this level */
					size_t sib;

					if ((idx % 2U) == 0U)
					{
						/* right sibling, or duplicate self if missing */
						sib = (idx + 1U < lcount) ? (idx + 1U) : idx;
					}
					else
					{
						/* left sibling always exists */
						sib = idx - 1U;
					}

					/* write sibling hash to proof */
					qsc_memutils_copy(proof + pos, level + (sib * (size_t)MCEL_MERKLE_HASH_SIZE), MCEL_MERKLE_HASH_SIZE);
					pos += (size_t)MCEL_MERKLE_HASH_SIZE;

					/* build next level */
					ncount = (lcount + 1U) / 2U;
					next = (uint8_t*)qsc_memutils_malloc(ncount * (size_t)MCEL_MERKLE_HASH_SIZE);

					if (next == NULL)
					{
						res = false;
						break;
					}

					for (size_t i = 0; i < ncount; ++i)
					{
						const uint8_t* left;
						const uint8_t* right;

						left = level + ((i * 2U) * (size_t)MCEL_MERKLE_HASH_SIZE);

						if ((i * 2U + 1U) < lcount)
						{
							right = level + (((i * 2U) + 1U) * (size_t)MCEL_MERKLE_HASH_SIZE);
						}
						else
						{
							right = left;
						}

						res = mcel_merkle_node_hash(next + (i * (size_t)MCEL_MERKLE_HASH_SIZE), left, right);

						if (res == false)
						{
							break;
						}
					}

					qsc_memutils_alloc_free(level);
					level = next;
					lcount = ncount;
					idx /= 2U;
				}

				if (level != NULL)
				{
					qsc_memutils_alloc_free(level);
				}

				/* pos must equal required proof size */
				if (res == true)
				{
					res = (pos == req);
				}
			}
		}
	}

	return res;
}

/*!
 * \brief Compute the MCEL Merkle root from an ordered list of leaf hashes.
 *
 * \param root A pointer to the output root hash array of size \c MCEL_MERKLE_HASH_SIZE.
 * \param leaves [const] A pointer to an array of leaf hashes, each of size \c MCEL_MERKLE_HASH_SIZE.
 * \param count The number of leaves in the array.
 *
 * \return Returns true if the Merkle root was computed successfully.
 */
bool mcel_merkle_root(uint8_t* root, const uint8_t* leaves, size_t count)
{
	MCEL_ASSERT(root != NULL);

	bool res;

	res = false;

	if (root != NULL)
	{
		uint8_t* level;
		uint8_t* next;
		size_t lcount;
		size_t ncount;

		if (count != 0)
		{
			if (leaves != NULL && count <= SIZE_MAX / (size_t)MCEL_MERKLE_HASH_SIZE)
			{
				lcount = count;

				/* allocate working buffers: lcount and ceil(lcount / 2) hashes */
				level = (uint8_t*)qsc_memutils_malloc(lcount * (size_t)MCEL_MERKLE_HASH_SIZE);

				if (level != NULL)
				{
					/* copy the leaves into the working level buffer */
					qsc_memutils_copy(level, leaves, lcount * (size_t)MCEL_MERKLE_HASH_SIZE);
					res = true;

					while (lcount > 1)
					{
						ncount = (lcount + 1) / 2;
						next = (uint8_t*)qsc_memutils_malloc(ncount * (size_t)MCEL_MERKLE_HASH_SIZE);

						if (next != NULL)
						{
							/* hash pairs left-to-right, duplicate the last node if odd */
							for (size_t i = 0; i < ncount; ++i)
							{
								const uint8_t* left;
								const uint8_t* right;

								left = level + ((i * 2) * (size_t)MCEL_MERKLE_HASH_SIZE);

								if ((i * 2 + 1) < lcount)
								{
									right = level + (((i * 2) + 1) * (size_t)MCEL_MERKLE_HASH_SIZE);
								}
								else
								{
									right = left;
								}

								res = mcel_merkle_node_hash(next + (i * (size_t)MCEL_MERKLE_HASH_SIZE), left, right);

								if (res == false)
								{
									qsc_memutils_alloc_free(next);
									break;
								}
							}

							qsc_memutils_alloc_free(level);

							if (res == false)
							{
								break;
							}

							level = next;
							lcount = ncount;
						}
						else
						{
							res = false;
							qsc_memutils_alloc_free(level);
							break;
						}
					}

					if (res == true)
					{
						/* the remaining element is the root */
						qsc_memutils_copy(root, level, MCEL_MERKLE_HASH_SIZE);
						qsc_memutils_alloc_free(level);
					}
				}
			}
		}
		else
		{
			/* an empty block root is a deterministic value */
			qsc_memutils_clear(root, MCEL_MERKLE_HASH_SIZE);
			res = mcel_merkle_root_hash(root, mcel_domain_node);
		}
	}

	return res;
}

/*!
 * \brief Compute the MCEL Merkle root hash.
 *
 * \param output A pointer to the output root hash array of size \c MCEL_MERKLE_HASH_SIZE.
 * \param domain The MCEL domain identifier.
 *
 * \return Returns true if the Merkle root was computed successfully.
 */
bool mcel_merkle_root_hash(uint8_t* output, mcel_domain_types domain)
{
	MCEL_ASSERT(output != NULL);

	bool res;

	res = false;

	if (output != NULL && domain > mcel_domain_none && domain < MCEL_DOMAIN_STRING_DEPTH)
	{
		const char* dcust;

		dcust = mcel_domain_to_name(domain);
		qsc_cshake256_compute(output, MCEL_MERKLE_HASH_SIZE, (const uint8_t*)MCEL_DOMAIN_NAME_STRING, sizeof(MCEL_DOMAIN_NAME_STRING) - 1U, NULL, 0U, (const uint8_t*)dcust, MCEL_DOMAIN_STRING_WIDTH - 1U);
		res = true;
	}

	return res;
}

/*!
 * \brief Verify a MCEL Merkle membership proof for a leaf hash.
 *
 * \param root A pointer to the Merkle root array of size \c MCEL_MERKLE_HASH_SIZE.
 * \param leaf [const] A pointer to the leaf hash array of size \c MCEL_MERKLE_HASH_SIZE.
 * \param proof [const] A pointer to the proof buffer containing sibling hashes.
 * \param prooflen Input capacity in bytes, at least \c mcel_merkle_proof_size(count) for two or more leaves.
 * \param count The number of leaves in the tree.
 * \param index The leaf index being proven (0..count-1).
 *
 * \return Returns true if the proof is valid.
 */
bool mcel_merkle_member_verify(const uint8_t* root, const uint8_t* leaf, const uint8_t* proof, size_t prooflen, size_t count, size_t index)
{
	MCEL_ASSERT(root != NULL);
	MCEL_ASSERT(leaf != NULL);
	MCEL_ASSERT(proof != NULL);
	MCEL_ASSERT(prooflen != 0U);
	MCEL_ASSERT(count > 1U);
	MCEL_ASSERT(index < count);

	bool res;

	res = false;

	if (root != NULL && leaf != NULL && proof != NULL && prooflen != 0U && count > 1U && index < count)
	{
		size_t req;

		req = mcel_merkle_proof_size(count);

		if (req != 0U && prooflen >= req)
		{
			uint8_t acc[MCEL_MERKLE_HASH_SIZE] = {0U};
			uint8_t tmp[MCEL_MERKLE_HASH_SIZE] = {0U};
			size_t idx;
			size_t nodes;
			size_t pos;

			qsc_memutils_copy(acc, leaf, MCEL_MERKLE_HASH_SIZE);

			idx = index;
			nodes = count;
			pos = 0U;

			res = true;

			while (nodes > 1U && res == true)
			{
				const uint8_t* sib;

				/* proof provides the sibling hash at this level */
				sib = proof + pos;
				pos += (size_t)MCEL_MERKLE_HASH_SIZE;

				if ((idx % 2U) == 0U)
				{
					/* An unpaired node must duplicate itself. */
					if (idx + 1U == nodes && qsc_intutils_verify(acc, sib, MCEL_MERKLE_HASH_SIZE) != 0)
					{
						res = false;
					}
					else
					{
						res = mcel_merkle_node_hash(tmp, acc, sib);
					}
				}
				else
				{
					/* current is right child, sibling is left */
					res = mcel_merkle_node_hash(tmp, sib, acc);
				}

				if (res == true)
				{
					qsc_memutils_copy(acc, tmp, MCEL_MERKLE_HASH_SIZE);
				}

				/* advance to next level */
				idx /= 2U;
				nodes = (nodes / 2U) + (nodes % 2U);
			}

			if (res == true)
			{
				/* proof must have been consumed exactly */
				res = (pos == req);

				if (res == true)
				{
					res = (qsc_intutils_verify(acc, root, MCEL_MERKLE_HASH_SIZE) == 0U);
				}
			}
		}
	}

	return res;
}
