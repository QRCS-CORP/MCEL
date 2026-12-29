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

/*! \file index.c
 * \brief Native cryptographic ledger construction and auxiliary mechanisms.
 */

#include "index.h"
#include "memutils.h"
#include "sha3.h"

/*! \brief FNV-1a 32-bit offset basis for auxiliary index buckets. */
#define FNV1A_32_INIT 2166136261U
/*! \brief FNV-1a 32-bit multiplication constant. */
#define FNV1A_32_PRIME 16777619U

/*!
 * \brief Map a key to a bucket using FNV-1a.
 * \details This is an auxiliary table hash, not a cryptographic commitment.
 * \param key Borrowed key bytes.
 * \param keylen Key length in bytes.
 * \param bucket_count Number of buckets.
 * \return Bucket index; zero if the input is empty or invalid.
 */
static uint32_t index_hash_key(const uint8_t* key, size_t keylen, size_t bucket_count)
{
	/* internal hash function for index keys */
	uint32_t hash;

	hash = 0U;

	if (key != NULL && keylen > 0U && bucket_count > 0U)
	{
		/* Simple FNV-1a hash */
		hash = FNV1A_32_INIT;

		for (size_t i = 0; i < keylen; ++i)
		{
			hash ^= key[i];
			hash *= FNV1A_32_PRIME;
		}

		hash %= bucket_count;
	}

	return hash;
}

/*!
 * \brief Compare two public index keys.
 * \param key1 First borrowed key.
 * \param len1 First key length in bytes.
 * \param key2 Second borrowed key.
 * \param len2 Second key length in bytes.
 * \return True if both keys have equal length and contents.
 */
static bool index_keys_equal(const uint8_t* key1, size_t len1, const uint8_t* key2, size_t len2)
{
	/* compare two keys for equality */
	bool res;

	res = false;

	if (key1 != NULL && key2 != NULL && len1 == len2)
	{
		res = qsc_memutils_are_equal(key1, key2, len1);
	}

	return res;
}

/*! \brief Resize the initialized index without discarding existing entries.
 * \param index The initialized index, retaining ownership of its entries.
 * \param newbucketcount The requested bucket count.
 * \return True on success; false if allocation or size validation fails.
 */
static bool index_resize(mcel_index* index, size_t newbucketcount)
{
	/* resize index when load factor exceeds threshold */
	MCEL_ASSERT(index != NULL);
	MCEL_ASSERT(newbucketcount > 0U);

	mcel_index_entry** newbuckets;
	bool res;

	res = false;

	if (index != NULL && newbucketcount > 0U &&
	    newbucketcount <= SIZE_MAX / sizeof(mcel_index_entry*))
	{
		newbuckets = (mcel_index_entry**)qsc_memutils_malloc(newbucketcount * sizeof(mcel_index_entry*));

		if (newbuckets != NULL)
		{
			qsc_memutils_clear((uint8_t*)newbuckets, newbucketcount * sizeof(mcel_index_entry*));

			/* Rehash by prepending; doubling keeps each new bucket within one old bucket. */
			for (size_t i = 0U; i < index->bucketcount; ++i)
			{
				mcel_index_entry* entry;

				entry = index->buckets[i];

				while (entry != NULL)
				{
					mcel_index_entry* next;
					uint32_t newhash;

					next = entry->next;
					newhash = index_hash_key(entry->key, entry->keylen, newbucketcount);

					/* insert at head of new bucket chain */
					entry->next = newbuckets[newhash];
					newbuckets[newhash] = entry;

					entry = next;
				}
			}

			/* Restore the original relative order in each new bucket so a
			 * rebuild at the final capacity produces the same index hash. */
			for (size_t i = 0U; i < newbucketcount; ++i)
			{
				mcel_index_entry* entry;
				mcel_index_entry* previous;

				entry = newbuckets[i];
				previous = NULL;

				while (entry != NULL)
				{
					mcel_index_entry* next;

					next = entry->next;
					entry->next = previous;
					previous = entry;
					entry = next;
				}

				newbuckets[i] = previous;
			}

			/* Replace old buckets */
			qsc_memutils_alloc_free(index->buckets);
			index->buckets = newbuckets;
			index->bucketcount = newbucketcount;
			res = true;
		}
	}

	return res;
}

/*!
 * \brief Create and initialize a new MCEL index.
 *
 * \param index A pointer to the index structure to initialize.
 * \param bucketcount The initial number of hash table buckets (0 for default).
 * \param indextype The index type from \c mcel_index_types.
 *
 * \return Returns true if the index was created successfully.
 */
bool mcel_index_create(mcel_index* index, size_t bucketcount, uint8_t indextype)
{
	MCEL_ASSERT(index != NULL);

	bool res;

	res = false;

	if (index != NULL)
	{
		qsc_memutils_clear((uint8_t*)index, sizeof(mcel_index));

		if (bucketcount == 0U)
		{
			bucketcount = MCEL_INDEX_DEFAULT_BUCKETS;
		}

		if (bucketcount > SIZE_MAX / sizeof(mcel_index_entry*))
		{
			return false;
		}

		index->buckets = (mcel_index_entry**)qsc_memutils_malloc(bucketcount * sizeof(mcel_index_entry*));

		if (index->buckets != NULL)
		{
			qsc_memutils_clear((uint8_t*)index->buckets, bucketcount * sizeof(mcel_index_entry*));
			index->bucketcount = bucketcount;
			index->entrycount = 0U;
			index->indexedthrough = UINT64_MAX;
			index->indextype = indextype;
			index->buildtimestamp = 0U;
			qsc_memutils_clear(index->indexhash, MCEL_INDEX_HASH_SIZE);
			res = true;
		}
	}

	return res;
}

/*!
 * \brief Insert a key-position mapping into the index.
 *
 * \param index A pointer to the index structure.
 * \param key [const] A pointer to the key bytes.
 * \param keylen The key length in bytes.
 * \param recordpos The record position to associate with this key.
 *
 * \return Returns true if the entry was inserted successfully.
 */
bool mcel_index_insert(mcel_index* index, const uint8_t* key, size_t keylen, uint64_t recordpos)
{
	MCEL_ASSERT(index != NULL);
	MCEL_ASSERT(key != NULL);
	MCEL_ASSERT(keylen > 0U);

	bool res;

	res = false;

	if (index != NULL && key != NULL && keylen > 0U)
	{
		uint32_t hash;
		mcel_index_entry* entry;
		double loadfactor;

		if (index->bucketcount != 0U)
		{
			/* check if resize needed */
			loadfactor = (double)index->entrycount / (double)index->bucketcount;

			if (loadfactor > MCEL_INDEX_LOAD_FACTOR_MAX)
			{
				if (index->bucketcount > SIZE_MAX / 2U || index_resize(index, index->bucketcount * 2U) == false)
				{
					return false;
				}
			}

			hash = index_hash_key(key, keylen, index->bucketcount);

			/* for primary indices, check if key already exists */
			if (index->indextype == mcel_index_type_primary)
			{
				entry = index->buckets[hash];

				while (entry != NULL)
				{
					if (index_keys_equal(entry->key, entry->keylen, key, keylen) == true)
					{
						/* key already exists in primary index */
						return false;
					}

					entry = entry->next;
				}
			}

			/* create new entry */
			entry = (mcel_index_entry*)qsc_memutils_malloc(sizeof(mcel_index_entry));

			if (entry != NULL)
			{
				entry->key = (uint8_t*)qsc_memutils_malloc(keylen);

				if (entry->key != NULL)
				{
					qsc_memutils_copy(entry->key, key, keylen);
					entry->keylen = keylen;
					entry->recordpos = recordpos;

					/* Insert at head of chain */
					entry->next = index->buckets[hash];
					index->buckets[hash] = entry;
					++index->entrycount;

					res = true;
				}
				else
				{
					qsc_memutils_alloc_free(entry);
				}
			}
		}
	}

	return res;
}

/*!
 * \brief Lookup record positions for a given key.
 *
 * \param index [const] A pointer to the index structure.
 * \param key [const] A pointer to the key bytes to search for.
 * \param keylen The key length in bytes.
 * \param positionsout Caller receives NULL for no matches. Release a returned array with \c qsc_memutils_alloc_free.
 * \param countout A pointer to receive the number of matching positions.
 *
 * \return Returns true if the lookup succeeded (even if no matches found).
 */
bool mcel_index_lookup(const mcel_index* index, const uint8_t* key, size_t keylen, uint64_t** positionsout, size_t* countout)
{
	MCEL_ASSERT(index != NULL);
	MCEL_ASSERT(key != NULL);
	MCEL_ASSERT(keylen > 0U);
	MCEL_ASSERT(positionsout != NULL);
	MCEL_ASSERT(countout != NULL);

	bool res;

	res = false;

	if (index != NULL && key != NULL && keylen > 0U && positionsout != NULL && countout != NULL)
	{
		uint32_t hash;
		mcel_index_entry* entry;
		size_t match_count;
		uint64_t* positions;
		size_t allocsize;

		*positionsout = NULL;
		*countout = 0U;

		hash = index_hash_key(key, keylen, index->bucketcount);

		/* first pass: count matches */
		match_count = 0U;
		entry = index->buckets[hash];

		while (entry != NULL)
		{
			if (index_keys_equal(entry->key, entry->keylen, key, keylen) == true)
			{
				++match_count;
			}

			entry = entry->next;
		}

		if (match_count == 0U)
		{
			/* no matches found, but operation succeeded */
			res = true;
		}
		else if (match_count <= SIZE_MAX / sizeof(uint64_t))
		{
			/* second pass: collect positions */
			allocsize = match_count * sizeof(uint64_t);
			positions = (uint64_t*)qsc_memutils_malloc(allocsize);

			if (positions != NULL)
			{
				size_t idx;

				idx = 0U;
				entry = index->buckets[hash];

				while (entry != NULL && idx < match_count)
				{
					if (index_keys_equal(entry->key, entry->keylen, key, keylen) == true)
					{
						positions[idx] = entry->recordpos;
						++idx;
					}

					entry = entry->next;
				}

				*positionsout = positions;
				*countout = match_count;
				res = true;
			}
		}
	}

	return res;
}

/*!
 * \brief Rebuild an index from ledger records using a key extractor.
 *
 * \param index A pointer to the index structure (will be cleared first).
 * \param recheaders [const] Array of record header pointers.
 * \param recpayloads [const] Array of record payload pointers.
 * \param payloadlens [const] Array of payload lengths.
 * \param reccount The number of records to index.
 * \param extractor The key extraction callback function.
 *
 * \return Returns true if the index was rebuilt successfully.
 */
bool mcel_index_rebuild(mcel_index* index, const void** recheaders, const uint8_t** recpayloads, const size_t* payloadlens, size_t reccount, mcel_index_key_extractor extractor)
{
	MCEL_ASSERT(index != NULL);
	MCEL_ASSERT(recheaders != NULL);
	MCEL_ASSERT(extractor != NULL);

	bool res;
	size_t savedbucketcount;
	uint8_t savedindextype;

	res = false;

	if (index != NULL && recheaders != NULL && extractor != NULL)
	{
		/* save parameters before disposal */
		savedbucketcount = index->bucketcount;
		savedindextype = index->indextype;

		/* clear existing entries */
		mcel_index_dispose(index);

		/* recreate with saved parameters */
		if (mcel_index_create(index, savedbucketcount, savedindextype) == true)
		{
			res = mcel_index_update(index, recheaders, recpayloads, payloadlens, reccount, extractor);
		}
	}

	return res;
}

/*! \brief Append a consecutive batch to the auxiliary index.
 * \param index Initialized index; caller serializes access.
 * \param recheaders Borrowed array of record header pointers.
 * \param recpayloads Optional borrowed array of payload pointers.
 * \param payloadlens Optional array of payload byte lengths.
 * \param record_count Number of new records, including those yielding no keys.
 * \param extractor Key extraction callback; returned QSC allocations are released by this function.
 * \return True on success, including an empty batch; false on failure or position exhaustion.
 * \details An insertion failure can leave partial entries; rebuild before retrying.
 */
bool mcel_index_update(mcel_index* index, const void** recheaders, const uint8_t** recpayloads, const size_t* payloadlens, size_t record_count, mcel_index_key_extractor extractor)
{
	MCEL_ASSERT(index != NULL);
	MCEL_ASSERT(recheaders != NULL);
	MCEL_ASSERT(extractor != NULL);

	uint64_t firstpos;
	bool res;

	res = false;

	if (index != NULL && recheaders != NULL && extractor != NULL)
	{
		/* UINT64_MAX denotes an index that has not processed any records. */
		firstpos = (index->indexedthrough == UINT64_MAX) ? 0U : index->indexedthrough + 1U;
		res = record_count <= UINT64_MAX - firstpos;

		for (size_t i = 0; i < record_count && res == true; ++i)
		{
			uint8_t** keys;
			size_t* keylens;
			size_t keycount;
			const uint8_t* payload;
			size_t payloadlen;

			keys = NULL;
			keylens = NULL;
			payload = (recpayloads != NULL) ? recpayloads[i] : NULL;
			payloadlen = (payloadlens != NULL) ? payloadlens[i] : 0U;

			/* extract keys from this record */
			keycount = extractor(recheaders[i], payload, payloadlen, &keys, &keylens);

			/* insert each extracted key */
			for (size_t j = 0U; j < keycount; ++j)
			{
				if (mcel_index_insert(index, keys[j], keylens[j], firstpos + (uint64_t)i) == false)
				{
					res = false;
					break;
				}
			}

			/* free extractor allocations */
			if (keys != NULL)
			{
				for (size_t j = 0U; j < keycount; ++j)
				{
					if (keys[j] != NULL)
					{
						qsc_memutils_alloc_free(keys[j]);
					}
				}

				qsc_memutils_alloc_free(keys);
			}

			if (keylens != NULL)
			{
				qsc_memutils_alloc_free(keylens);
			}
		}

		if (res == true && record_count != 0U)
		{
			index->indexedthrough = firstpos + (uint64_t)record_count - 1U;
		}
	}

	return res;
}

/*!
 * \brief Compute an integrity hash over the index contents.
 *
 * \param index [const] A pointer to the index structure.
 * \param output A pointer to the output hash array of size \c MCEL_INDEX_HASH_SIZE.
 *
 * \return Returns true if the hash was computed successfully.
 */
bool mcel_index_compute_hash(const mcel_index* index, uint8_t* output)
{
	MCEL_ASSERT(index != NULL);
	MCEL_ASSERT(output != NULL);

	bool res;

	res = false;

	if (index != NULL && output != NULL)
	{
		qsc_keccak_state kstate = {0U};

		qsc_keccak_initialize_state(&kstate);

		/* Hash index metadata */
		qsc_sha3_update(&kstate, QSC_KECCAK_256_RATE, (const uint8_t*)&index->bucketcount, sizeof(index->bucketcount));
		qsc_sha3_update(&kstate, QSC_KECCAK_256_RATE, (const uint8_t*)&index->entrycount, sizeof(index->entrycount));
		qsc_sha3_update(&kstate, QSC_KECCAK_256_RATE, (const uint8_t*)&index->indexedthrough, sizeof(index->indexedthrough));
		qsc_sha3_update(&kstate, QSC_KECCAK_256_RATE, &index->indextype, sizeof(index->indextype));

		/* hash all entries in bucket order */
		for (size_t i = 0U; i < index->bucketcount; ++i)
		{
			mcel_index_entry* entry;

			entry = index->buckets[i];

			while (entry != NULL)
			{
				qsc_sha3_update(&kstate, QSC_KECCAK_256_RATE, entry->key, entry->keylen);
				qsc_sha3_update(&kstate, QSC_KECCAK_256_RATE, (const uint8_t*)&entry->recordpos, sizeof(entry->recordpos));
				entry = entry->next;
			}
		}

		qsc_sha3_finalize(&kstate, QSC_KECCAK_256_RATE, output);
		res = true;
	}

	return res;
}

/*!
 * \brief Verify index integrity against source records.
 *
 * \param index [const] A pointer to the index structure to verify.
 * \param recheaders [const] Array of record header pointers.
 * \param recpayloads [const] Array of record payload pointers.
 * \param payloadlens [const] Array of payload lengths.
 * \param reccount The number of records.
 * \param extractor The key extraction callback function.
 *
 * \return Returns true if the index is consistent with source records.
 */
bool mcel_index_verify(const mcel_index* index, const void** recheaders, const uint8_t** recpayloads, const size_t* payloadlens,
                       size_t reccount, mcel_index_key_extractor extractor)
{
	MCEL_ASSERT(index != NULL);
	MCEL_ASSERT(recheaders != NULL);
	MCEL_ASSERT(extractor != NULL);

	mcel_index rebuild;
	uint8_t hash1[MCEL_INDEX_HASH_SIZE] = {0U};
	uint8_t hash2[MCEL_INDEX_HASH_SIZE] = {0U};
	bool res;

	res = false;

	if (index != NULL && recheaders != NULL && extractor != NULL)
	{
		/* rebuild index from source records */
		if (mcel_index_create(&rebuild, index->bucketcount, index->indextype) == true)
		{
			if (mcel_index_update(&rebuild, recheaders, recpayloads, payloadlens, reccount, extractor) == true)
			{
				/* compare hashes */
				if (mcel_index_compute_hash(index, hash1) == true &&
				    mcel_index_compute_hash(&rebuild, hash2) == true)
				{
					res = qsc_memutils_are_equal(hash1, hash2, MCEL_INDEX_HASH_SIZE);
				}
			}

			mcel_index_dispose(&rebuild);
		}
	}

	return res;
}

/*!
 * \brief Free all resources associated with an index.
 *
 * \param index A pointer to the index structure to dispose.
 */
void mcel_index_dispose(mcel_index* index)
{
	if (index != NULL)
	{
		if (index->buckets != NULL)
		{
			for (size_t i = 0; i < index->bucketcount; ++i)
			{
				mcel_index_entry* entry;

				entry = index->buckets[i];

				while (entry != NULL)
				{
					mcel_index_entry* next;

					next = entry->next;

					if (entry->key != NULL)
					{
						qsc_memutils_alloc_free(entry->key);
					}

					qsc_memutils_alloc_free(entry);
					entry = next;
				}
			}

			qsc_memutils_alloc_free(index->buckets);
		}

		qsc_memutils_clear((uint8_t*)index, sizeof(mcel_index));
	}
}
