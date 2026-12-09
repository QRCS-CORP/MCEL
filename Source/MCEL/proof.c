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

/*! \file proof.c
 * \brief Native cryptographic ledger construction and auxiliary mechanisms.
 */

#include "proof.h"
#include "mcel.h"
#include "memutils.h"
#include "intutils.h"
#include "timestamp.h"
#include <stdlib.h>
#include <string.h>

/*! \brief Compute the number of parent levels in a Merkle tree.
 * \param leaf_count The number of leaves.
 * \return The depth, zero for an empty or singleton tree.
 */
static size_t merkle_tree_depth(uint64_t leaf_count)
{
	/* calculate the depth of a Merkle tree with given leaf count */
	size_t depth;
	uint64_t n;

	depth = 0U;
	n = leaf_count;

	while (n > 1U)
	{
		++depth;
		n = (n / 2U) + (n % 2U);
	}

	return depth;
}

/*!
 * \brief Calculate the adjacent Merkle sibling position.
 * \param position Zero-based position at the current level.
 * \return Position of the sibling (before duplicate-last adjustment).
 */
static uint64_t get_sibling_position(uint64_t position)
{
	/* get the sibling position in the Merkle tree */
	uint64_t sibling;

	if ((position & 1U) == 1U)
	{
		sibling = position - 1U;
	}
	else
	{
		sibling = position + 1U;
	}

	return sibling;
}

/*!
 * \brief Generate a Merkle inclusion proof for a record at a specific position.
 *
 * \param proof A pointer to an unowned proof structure to populate; dispose a prior proof before reuse. On success, release the owned arrays with mcel_proof_dispose. On allocation failure, partially allocated arrays are released.
 * \param reccommits [const] Array of all record commitment hashes in the ledger.
 * \param reccount The total number of records in the ledger.
 * \param recposition The position of the target record (0..count-1).
 * \param merkleroot [const] The ledger Merkle root to bind to the proof.
 *
 * \return Returns true if the proof was generated successfully.
 */
bool mcel_proof_generate(mcel_merkle_proof* proof, const uint8_t* reccommits, size_t reccount, uint64_t recposition, const uint8_t* merkleroot)
{
	MCEL_ASSERT(proof != NULL);
	MCEL_ASSERT(reccommits != NULL);
	MCEL_ASSERT(reccount > 0U);
	MCEL_ASSERT(merkleroot != NULL);

	uint8_t** levelnodes;
	size_t* levelcounts;
	size_t currdepth;
	size_t maxdepth;
	bool res;

	res = false;

	if (proof != NULL && reccommits != NULL && reccount > 0U && merkleroot != NULL &&
	    reccount <= SIZE_MAX / (size_t)MCEL_BLOCK_HASH_SIZE)
	{
		if (recposition < reccount)
		{
			qsc_memutils_clear((uint8_t*)proof, sizeof(mcel_merkle_proof));
			maxdepth = merkle_tree_depth(reccount);

			if (maxdepth <= MCEL_MERKLE_PROOF_HASHES_MAX)
			{
				/* Set the owned array length before any allocation can fail. */
				proof->pathlength = maxdepth;

				if (maxdepth != 0U)
				{
					proof->pathhashes = (uint8_t**)qsc_memutils_calloc(maxdepth, sizeof(uint8_t*));
					proof->pathdirections = (uint8_t*)qsc_memutils_malloc(maxdepth);
				}

				if (maxdepth == 0U || (proof->pathhashes != NULL && proof->pathdirections != NULL))
				{

					/* allocate temporary storage for tree levels */
					levelnodes = (uint8_t**)qsc_memutils_calloc(maxdepth + 1U, sizeof(uint8_t*));
					levelcounts = (size_t*)qsc_memutils_malloc((maxdepth + 1U) * sizeof(size_t));

					if (levelnodes != NULL && levelcounts != NULL)
					{

						qsc_memutils_clear((uint8_t*)levelcounts, (maxdepth + 1U) * sizeof(size_t));

						/* initialize leaf level */
						levelcounts[0U] = reccount;
						levelnodes[0U] = (uint8_t*)qsc_memutils_malloc(reccount * MCEL_BLOCK_HASH_SIZE);

						if (levelnodes[0U] != NULL)
						{
							qsc_memutils_copy(levelnodes[0U], reccommits, reccount * MCEL_BLOCK_HASH_SIZE);

							/* copy target record hash */
							qsc_memutils_copy(proof->recordhash, reccommits + (recposition * MCEL_BLOCK_HASH_SIZE), MCEL_BLOCK_HASH_SIZE);

							/* build tree and collect proof path */
							currdepth = 0U;
							res = true;

							while (levelcounts[currdepth] > 1U && res == true)
							{
								size_t parcount;
								uint64_t posatlevel;
								uint64_t siblingpos;
								bool isright;

								parcount = (levelcounts[currdepth] + 1U) / 2U;
								levelnodes[currdepth + 1U] = (uint8_t*)qsc_memutils_malloc(parcount * MCEL_BLOCK_HASH_SIZE);

								if (levelnodes[currdepth + 1U] == NULL)
								{
									res = false;
									break;
								}

								levelcounts[currdepth + 1U] = parcount;

								/* Compute position at this level */
								posatlevel = recposition >> currdepth;
								siblingpos = get_sibling_position(posatlevel);
								isright = ((posatlevel & 1U) == 1U);

								/* allocate and copy sibling hash */
								proof->pathhashes[currdepth] = (uint8_t*)qsc_memutils_malloc(MCEL_BLOCK_HASH_SIZE);

								if (proof->pathhashes[currdepth] == NULL)
								{
									res = false;
									break;
								}

								if (siblingpos < levelcounts[currdepth])
								{
									qsc_memutils_copy(proof->pathhashes[currdepth], levelnodes[currdepth] + (siblingpos * MCEL_BLOCK_HASH_SIZE), MCEL_BLOCK_HASH_SIZE);
								}
								else
								{
									/* No sibling, use self */
									qsc_memutils_copy(proof->pathhashes[currdepth], levelnodes[currdepth] + (posatlevel * MCEL_BLOCK_HASH_SIZE), MCEL_BLOCK_HASH_SIZE);
								}

								proof->pathdirections[currdepth] = isright ? 1U : 0U;

								/* build parent level */
								for (size_t i = 0U; i < parcount; ++i)
								{
									const uint8_t* left;
									const uint8_t* right;

									left = levelnodes[currdepth] + ((i * 2U) * MCEL_BLOCK_HASH_SIZE);

									if ((i * 2U + 1U) < levelcounts[currdepth])
									{
										right = levelnodes[currdepth] + (((i * 2U) + 1U) * MCEL_BLOCK_HASH_SIZE);
									}
									else
									{
										right = left;
									}

									if (mcel_merkle_node_hash(levelnodes[currdepth + 1U] + (i * MCEL_BLOCK_HASH_SIZE), left, right) == false)
									{
										res = false;
										break;
									}
								}

								++currdepth;
							}

							if (res == true)
							{
								/* copy final root */
								qsc_memutils_copy(proof->merkleroot, levelnodes[currdepth], MCEL_BLOCK_HASH_SIZE);

								/* verify root matches expected */
								if (qsc_memutils_are_equal(proof->merkleroot, merkleroot, MCEL_BLOCK_HASH_SIZE) == false)
								{
									res = false;
								}
								else
								{
									proof->pathlength = currdepth;
									proof->ledgerrecordcount = reccount;
									proof->recordposition = recposition;
									proof->prooftimestamp = qsc_timestamp_epochtime_seconds();
									proof->version = MCEL_PROOF_VERSION;
								}
							}
						}

						/* free temporary level storage */
						for (size_t i = 0U; i <= maxdepth; ++i)
						{
							if (levelnodes[i] != NULL)
							{
								qsc_memutils_alloc_free(levelnodes[i]);
							}
						}
					}

					if (levelnodes != NULL)
					{
						qsc_memutils_alloc_free(levelnodes);
					}

					if (levelcounts != NULL)
					{
						qsc_memutils_alloc_free(levelcounts);
					}
				}
			}

			if (res == false)
			{
				mcel_proof_dispose(proof);
			}
		}
	}

	return res;
}

/*!
 * \brief Verify a Merkle inclusion proof against an expected root.
 *
 * \param proof [const] A pointer to the proof structure to verify.
 * \param exproot [const] The expected Merkle root (32 bytes).
 * \param exprecordcount The expected ledger record count.
 *
 * \return Returns true if the proof is valid.
 */
bool mcel_proof_verify(const mcel_merkle_proof* proof, const uint8_t* exproot, uint64_t exprecordcount)
{
	MCEL_ASSERT(proof != NULL);
	MCEL_ASSERT(exproot != NULL);

	bool res;

	res = false;

	if (proof != NULL && exproot != NULL)
	{
		uint8_t comphash[MCEL_BLOCK_HASH_SIZE] = {0U};
		uint64_t nodes = proof->ledgerrecordcount;

		/* verify proof metadata - reject if any check fails */
		if (proof->ledgerrecordcount == exprecordcount &&
		    proof->recordposition < proof->ledgerrecordcount &&
		    proof->version == MCEL_PROOF_VERSION &&
		    proof->pathlength <= MCEL_MERKLE_PROOF_HASHES_MAX &&
		    proof->pathlength == merkle_tree_depth(proof->ledgerrecordcount) &&
		    qsc_memutils_are_equal(proof->merkleroot, exproot, MCEL_BLOCK_HASH_SIZE) == true &&
		    (proof->pathlength == 0U || (proof->pathhashes != NULL && proof->pathdirections != NULL)))
		{
			/* start with record hash */
			qsc_memutils_copy(comphash, proof->recordhash, MCEL_BLOCK_HASH_SIZE);

			/* compute root by ascending the tree */
			res = true;

			for (size_t i = 0U; i < proof->pathlength; ++i)
			{
				uint8_t nodehash[MCEL_BLOCK_HASH_SIZE] = {0U};
				const uint8_t* left;
				const uint8_t* right;
				bool isright;

				if (proof->pathhashes[i] == NULL)
				{
					res = false;
					break;
				}

				/* Bind the proven position: derive the path direction from
				   recordposition rather than trusting the serialized direction
				   bit, and reject any proof whose stored bit is inconsistent.
				   This ties the leaf to position i, matching the honest
				   generator (direction[i] = (recordposition >> i) & 1). */
				isright = (((proof->recordposition >> i) & 1U) != 0U);

				if (proof->pathdirections[i] != (isright ? 1U : 0U))
				{
					res = false;
					break;
				}

				if (isright == true)
				{
					left = proof->pathhashes[i];
					right = comphash;
				}
				else
				{
					/* Odd final nodes are paired with themselves. */
					if ((proof->recordposition >> i) + 1U == nodes &&
					    qsc_intutils_verify(comphash, proof->pathhashes[i], MCEL_BLOCK_HASH_SIZE) != 0)
					{
						res = false;
						break;
					}

					left = comphash;
					right = proof->pathhashes[i];
				}

				if (mcel_merkle_node_hash(nodehash, left, right) == false)
				{
					res = false;
					break;
				}

				qsc_memutils_copy(comphash, nodehash, MCEL_BLOCK_HASH_SIZE);
				nodes = (nodes / 2U) + (nodes % 2U);
			}
		}

		/* verify computed root matches expected */
		if (res == true)
		{
			res = qsc_memutils_are_equal(comphash, exproot, MCEL_BLOCK_HASH_SIZE);
		}
	}

	return res;
}

/*!
 * \brief Serialize a Merkle proof into a canonical byte string.
 *
 * \param output A pointer to the output buffer.
 * \param outlen The length of the output buffer in bytes.
 * \param proof [const] A pointer to the proof structure to serialize.
 * \param written A pointer to receive the number of bytes written.
 *
 * \return Returns true if the proof was serialized successfully.
 */
bool mcel_proof_serialize(uint8_t* output, size_t outlen, const mcel_merkle_proof* proof, size_t* written)
{
	MCEL_ASSERT(output != NULL);
	MCEL_ASSERT(outlen > 0U);
	MCEL_ASSERT(proof != NULL);
	MCEL_ASSERT(written != NULL);

	bool res;

	res = false;

	if (output != NULL && outlen > 0U && proof != NULL && written != NULL)
	{
		size_t reqsize;
		size_t pos;

		reqsize = mcel_proof_serialized_size(proof->pathlength);

		if (reqsize != 0U && outlen >= reqsize)
		{
			pos = 0U;

			/* write version */
			output[pos] = proof->version;
			pos += sizeof(uint8_t);
			/* write path length */
			output[pos] = (uint8_t)proof->pathlength;
			pos += sizeof(uint8_t);
			/* write record position (8 bytes, big-endian) */
			qsc_intutils_be64to8(output + pos, proof->recordposition);
			pos += sizeof(uint64_t);
			/* write ledger record count (8 bytes, big-endian) */
			qsc_intutils_be64to8(output + pos, proof->ledgerrecordcount);
			pos += sizeof(uint64_t);
			/* write proof timestamp (8 bytes, big-endian) */
			qsc_intutils_be64to8(output + pos, proof->prooftimestamp);
			pos += sizeof(uint64_t);
			/* write record hash */
			qsc_memutils_copy(output + pos, proof->recordhash, MCEL_BLOCK_HASH_SIZE);
			pos += MCEL_BLOCK_HASH_SIZE;
			/* write merkle root */
			qsc_memutils_copy(output + pos, proof->merkleroot, MCEL_BLOCK_HASH_SIZE);
			pos += MCEL_BLOCK_HASH_SIZE;

			/* write path hashes and directions */
			for (size_t i = 0U; i < proof->pathlength; ++i)
			{
				qsc_memutils_copy(output + pos, proof->pathhashes[i], MCEL_BLOCK_HASH_SIZE);
				pos += MCEL_BLOCK_HASH_SIZE;
			}

			/* write direction bits (packed into bytes) */
			for (size_t i = 0U; i < proof->pathlength; ++i)
			{
				output[pos] = proof->pathdirections[i];
				pos += 1U;
			}

			*written = pos;
			res = true;
		}
	}

	return res;
}

/*!
 * \brief Deserialize a canonical proof byte string into a proof structure.
 *
 * \param proof A pointer to an unowned proof structure to populate; dispose a prior proof before reuse. On success, release the owned arrays with mcel_proof_dispose. On allocation failure, partially allocated arrays are released.
 * \param input [const] A pointer to the serialized proof bytes.
 * \param inplen The length of the input buffer in bytes.
 *
 * \return Returns true if the proof was deserialized successfully.
 */
bool mcel_proof_deserialize(mcel_merkle_proof* proof, const uint8_t* input, size_t inplen)
{
	MCEL_ASSERT(proof != NULL);
	MCEL_ASSERT(input != NULL);
	MCEL_ASSERT(inplen > 0U);

	bool res;

	res = false;

	if (proof != NULL && input != NULL && inplen >= MCEL_PROOF_HEADER_SIZE)
	{
		size_t pos;
		size_t path_length;
		size_t reqsize;

		qsc_memutils_clear((uint8_t*)proof, sizeof(mcel_merkle_proof));

		pos = 0U;

		/* read version */
		proof->version = input[pos];
		pos += sizeof(uint8_t);

		/* read path length */
		path_length = input[pos];
		pos += sizeof(uint8_t);

		reqsize = mcel_proof_serialized_size(path_length);

		if (proof->version == MCEL_PROOF_VERSION && reqsize != 0U && reqsize == inplen)
		{
			/* read record position */
			proof->recordposition = qsc_intutils_be8to64(input + pos);
			pos += sizeof(uint64_t);
			/* read ledger record count */
			proof->ledgerrecordcount = qsc_intutils_be8to64(input + pos);
			pos += sizeof(uint64_t);
			/* read proof timestamp */
			proof->prooftimestamp = qsc_intutils_be8to64(input + pos);
			pos += sizeof(uint64_t);
			/* read record hash */
			qsc_memutils_copy(proof->recordhash, input + pos, MCEL_BLOCK_HASH_SIZE);
			pos += MCEL_BLOCK_HASH_SIZE;
			/* read merkle root */
			qsc_memutils_copy(proof->merkleroot, input + pos, MCEL_BLOCK_HASH_SIZE);
			pos += MCEL_BLOCK_HASH_SIZE;

			if (proof->recordposition < proof->ledgerrecordcount &&
			    path_length == merkle_tree_depth(proof->ledgerrecordcount) && path_length == 0U)
			{
				res = true;
			}
			else if (proof->recordposition < proof->ledgerrecordcount &&
			         path_length == merkle_tree_depth(proof->ledgerrecordcount))
			{
				/* Retain ownership information even during partial allocation. */
				proof->pathlength = path_length;
				proof->pathhashes = (uint8_t**)qsc_memutils_calloc(path_length, sizeof(uint8_t*));
				proof->pathdirections = (uint8_t*)qsc_memutils_malloc(path_length);

				if (proof->pathhashes != NULL && proof->pathdirections != NULL)
				{

					qsc_memutils_clear(proof->pathdirections, path_length * sizeof(uint8_t));

					res = true;

					/* read path hashes */
					for (size_t i = 0U; i < path_length; ++i)
					{
						proof->pathhashes[i] = (uint8_t*)qsc_memutils_malloc(MCEL_BLOCK_HASH_SIZE);

						if (proof->pathhashes[i] == NULL)
						{
							res = false;
							break;
						}

						qsc_memutils_copy(proof->pathhashes[i], input + pos, MCEL_BLOCK_HASH_SIZE);
						pos += MCEL_BLOCK_HASH_SIZE;
					}

					if (res == true)
					{
						/* read direction bits */
						for (size_t i = 0U; i < path_length; ++i)
						{
							if (input[pos] != ((proof->recordposition >> i) & 1U))
							{
								res = false;
								break;
							}

							proof->pathdirections[i] = input[pos];
							pos += sizeof(uint8_t);
						}

						proof->pathlength = path_length;
					}
				}
			}
		}

		if (res == false)
		{
			mcel_proof_dispose(proof);
		}
	}

	return res;
}

/*!
 * \brief Get the required buffer size for a serialized Merkle proof.
 *
 * \param pathlen The number of sibling hashes in the proof path.
 *
 * \return The required buffer size in bytes or 0 on error.
 */
size_t mcel_proof_serialized_size(size_t pathlen)
{
	size_t size;

	size = 0U;

	if (pathlen <= MCEL_MERKLE_PROOF_HASHES_MAX &&
	    pathlen <= ((SIZE_MAX - (size_t)MCEL_PROOF_HEADER_SIZE) / ((size_t)MCEL_BLOCK_HASH_SIZE + 1U)))
	{
		size = (size_t)MCEL_PROOF_HEADER_SIZE + (pathlen * ((size_t)MCEL_BLOCK_HASH_SIZE + 1U));
	}

	return size;
}

/*!
 * \brief Free all resources associated with a Merkle proof.
 *
 * \param proof A pointer to the proof structure to dispose.
 */
void mcel_proof_dispose(mcel_merkle_proof* proof)
{
	if (proof != NULL)
	{
		if (proof->pathhashes != NULL)
		{
			for (size_t i = 0U; i < proof->pathlength; ++i)
			{
				if (proof->pathhashes[i] != NULL)
				{
					qsc_memutils_alloc_free(proof->pathhashes[i]);
				}
			}

			qsc_memutils_alloc_free(proof->pathhashes);
		}

		if (proof->pathdirections != NULL)
		{
			qsc_memutils_alloc_free(proof->pathdirections);
		}

		qsc_memutils_clear((uint8_t*)proof, sizeof(mcel_merkle_proof));
	}
}
