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

#ifndef MCEL_QUERY_H
/*! \brief Include guard for query.h. */
#define MCEL_QUERY_H

#include "mcelcommon.h"
#include "index.h"
#include "mcel.h"

/**
 * \file query.h
 * \brief MCEL query API for filtering and searching records
 * 
 * Queries return zero-based positions in the supplied header array. These
 * positions differ from the byte offsets returned by storage callbacks.
 *
 * A nonempty search key and a matching index select keyed lookup. The
 * caller supplies an index covering the same records in the same order.
 * Lookup filters candidates by header fields and retains index traversal
 * order. All other queries scan headers. The index scan strategy currently
 * delegates to the ledger scan. Scans do not evaluate a search key.
 *
 * Both paths skip offset matches before applying the limit. A zero limit
 * requests every remaining match. A limit bounds the number of returned
 * positions. Temporary storage can still scale with the candidate count.
 * Keep inputs stable for the call and serialize changes to a shared index.
 */

/*!
 * \def MCEL_QUERY_OFFSET_DEFAULT
 * \brief The default query offset (0 = start from beginning).
 */
#define MCEL_QUERY_OFFSET_DEFAULT 0U

/*!
 * \def MCEL_QUERY_LIMIT_DEFAULT
 * \brief The default query result limit (0 = no limit).
 */
#define MCEL_QUERY_LIMIT_DEFAULT 0U

/*!
 * \def MCEL_QUERY_LIMIT_MAX
 * \brief Optional application limit. Set \c limit explicitly to apply this value.
 */
#define MCEL_QUERY_LIMIT_MAX 10000U

/*!
 * \struct mcel_query_filter
 * \brief The MCEL query filter structure.
 *
 * \details
 * This structure defines the filter criteria for a ledger query. Filters are
 * combined by logical AND for the selected strategy. Header criteria set to
 * zero are inactive. The key identifier is active only when \c filterbykeyid is set.
 */
MCEL_EXPORT_API typedef struct mcel_query_filter
{
	uint8_t keyid[MCEL_RECORD_KEYID_SIZE]; /*!< Record keyid must match (if filterbykeyid is set) */
	uint8_t* searchkey; /*!< Borrowed index key for keyed lookup (NULL disables lookup) */
	uint64_t afterts; /*!< Include records after this timestamp (0 = no filter) */
	uint64_t beforets; /*!< Include records before this timestamp (0 = no filter) */
	uint64_t limit; /*!< Return at most this many results (0 = no limit) */
	uint64_t offset; /*!< Skip this many matching results (pagination) */
	size_t searchkeylen; /*!< Search key length in bytes */
	uint32_t requiredtype; /*!< Record type must match (0 = no filter) */
	uint16_t requiredflags; /*!< Record flags must have these bits set (0 = no filter) */
	uint16_t excludedflags; /*!< Record flags must NOT have these bits set (0 = no filter) */
	uint8_t filterbykeyid; /*!< Non-zero to filter by keyid field */
	uint8_t reverseorder; /*!< Nonzero scans headers from last to first. Keyed lookup retains index order. */
} mcel_query_filter;

/*!
 * \struct mcel_query_result
 * \brief The MCEL query result structure.
 *
 * \details
 * This structure contains the array of matching record positions and metadata
 * about the query execution. The caller is responsible for freeing the positions
 * array using \c mcel_query_result_dispose.
 */
MCEL_EXPORT_API typedef struct mcel_query_result
{
	uint64_t* recpositions; /*!< Array of matching record positions */
	uint64_t querytimeus; /*!< Query execution time in microseconds */
	uint64_t totalmatches; /*!< All filtered candidates for lookup. A truncated scan counts only skipped and returned matches. */
	size_t count; /*!< Number of results returned */
	uint8_t hasmore; /*!< Non-zero if more results exist beyond limit */
	uint8_t usedindex; /*!< Non-zero if query used an index */
} mcel_query_result;

/*!
 * \enum mcel_query_strategy
 * \brief Internal query execution strategy identifiers.
 */
typedef enum mcel_query_strategy
{
	mcel_query_strategy_index_lookup = 1U, /*!< Direct index lookup by key */
	mcel_query_strategy_index_scan = 2U, /*!< Reserved for index scans. Currently uses the ledger scan. */
	mcel_query_strategy_ledger_scan = 3U /*!< Full ledger scan */
} mcel_query_strategy;

/*!
 * \brief Execute a query against ledger records.
 *
 * \param result Caller-owned output. Dispose any previous positions with \c mcel_query_result_dispose before reuse.
 * \param recheaders [const] Array of record header pointers.
 * \param recpayloads Reserved for payloads. Currently unused and may be NULL.
 * \param payloadlens Reserved for payload lengths. Currently unused and may be NULL.
 * \param reccount The total number of records in the ledger.
 * \param filter [const] A pointer to the query filter structure.
 * \param index [const] A pointer to an optional index (NULL for no index).
 *
 * \return Returns true if the query executed successfully.
 */
MCEL_EXPORT_API bool mcel_query_execute(mcel_query_result* result, const void** recheaders, uint8_t** recpayloads, const size_t* payloadlens,
                                        size_t reccount, const mcel_query_filter* filter, const mcel_index* index);

/*!
 * \brief Count header matches across all records, independent of index keys, offset and limit.
 *
 * \param countout A pointer to receive the count of matching records.
 * \param recheaders [const] Array of record header pointers.
 * \param reccount The total number of records in the ledger.
 * \param filter [const] A pointer to the query filter structure.
 *
 * \return Returns true if the count succeeded.
 */
MCEL_EXPORT_API bool mcel_query_count(size_t* countout, const void** recheaders, size_t reccount, const mcel_query_filter* filter);

/*!
 * \brief Initialize a query filter with default values.
 *
 * \param filter A pointer to the filter structure to initialize.
 */
MCEL_EXPORT_API void mcel_query_filter_init(mcel_query_filter* filter);

/*!
 * \brief Free resources associated with a query result.
 *
 * \param result A pointer to the result structure to dispose.
 */
MCEL_EXPORT_API void mcel_query_result_dispose(mcel_query_result* result);

#endif
