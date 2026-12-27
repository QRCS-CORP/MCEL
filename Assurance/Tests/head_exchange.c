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

/*! \file head_exchange.c
 * \brief Serial offline exchange across two processes in an isolated CI directory.
 */
#include "mcel.h"
#include "domain.h"
#include "query.h"
#include "acp.h"
#include "intutils.h"
#include "memutils.h"
#include <stdio.h>

/*! \brief Two authenticated public checkpoints and a separate test trust record. */
typedef struct mceltest_exchange
{
	uint8_t pk[MCEL_ASYMMETRIC_VERIFY_KEY_SIZE]; /*!< Provisioned public key. */
	uint8_t head[MCEL_BLOCK_HASH_SIZE]; /*!< Expected final commitment. */
	uint8_t first[MCEL_CHECKPOINT_BUNDLE_ENCODED_SIZE]; /*!< First wire bundle. */
	uint8_t last[MCEL_CHECKPOINT_BUNDLE_ENCODED_SIZE]; /*!< Second wire bundle. */
} mceltest_exchange;

/*! \brief Borrowed callback storage for one serial consumer. */
typedef struct mceltest_reader
{
	const uint8_t* bytes; /*!< One complete bundle, or NULL for an empty store. */
	bool refuse; /*!< Report an unavailable read. */
	bool shortread; /*!< Report one byte less than the advertised size. */
} mceltest_reader;

/*! \brief Report the current test head size without retaining any pointers.
 * \param context Borrowed reader for the duration of the call.
 * \param loc Borrowed location of loclen bytes.
 * \param loclen Length of the location.
 * \param outlen Writable size in bytes.
 * \return True for a recognised head location, including an empty store.
 */
static bool mceltest_size(void* context, const uint8_t* loc, size_t loclen, uint64_t* outlen)
{
	const mceltest_reader* reader = (const mceltest_reader*)context;
	const uint8_t name[] = MCEL_STORE_LOC_HEAD;
	bool res;

	res = loclen == sizeof(name) - 1U && qsc_intutils_are_equal8(loc, name, loclen);

	if (res == true)
	{
		*outlen = reader->bytes == NULL ? 0U : MCEL_CHECKPOINT_BUNDLE_ENCODED_SIZE;
	}

	return res;
}

/*! \brief Copy one head into disjoint caller storage, with selectable read outcomes.
 * \param context Borrowed reader owned by the serial consumer.
 * \param loc Borrowed location of loclen bytes.
 * \param loclen Location length in bytes.
 * \param data Writable buffer of datalen bytes.
 * \param datalen Requested size of one encoded bundle.
 * \param outread Writable actual byte count, zero on refusal.
 * \return True for a completed read including the selected short read.
 */
static bool mceltest_read(void* context, const uint8_t* loc, size_t loclen, uint8_t* data, size_t datalen, size_t* outread)
{
	const mceltest_reader* reader = (const mceltest_reader*)context;
	uint64_t length = 0U;
	bool res;

	*outread = 0U;
	res = !reader->refuse && reader->bytes != NULL && mceltest_size(context, loc, loclen, &length) && length == datalen;

	if (res == true)
	{
		*outread = reader->shortread ? datalen - 1U : datalen;
		qsc_memutils_copy(data, reader->bytes, *outread);
	}

	return res;
}

/*! \brief Transfer a complete fixed-size public record to or from a disposable file.
 * \param name Borrowed local file name.
 * \param bytes Caller-owned record of length bytes, writable on input.
 * \param length Exact byte count.
 * \param emit True for the producer, false for the consumer.
 * \return False for open, framing, transfer or close errors. Run in one isolated directory.
 */
static bool mceltest_transfer(const char* name, uint8_t* bytes, size_t length, bool emit)
{
	FILE* stream;
	bool res;

	stream = fopen(name, emit ? "wb" : "rb");
	res = stream != NULL;

	if (res == true)
	{
		if (emit == true)
		{
			res = fwrite(bytes, 1U, length, stream) == length;
		}
		else
		{
			res = fread(bytes, 1U, length, stream) == length && fgetc(stream) == EOF && ferror(stream) == 0;
		}

		if (fclose(stream) != 0)
		{
			res = false;
		}
	}

	return res;
}

/*! \brief Transfer separate provisioning and public wire files in the job directory.
 * \param item Borrowed exchange buffers sized by the build profile.
 * \param emit True to publish the test files, false to read them.
 * \return True if all four files have the expected sizes. Serial use only.
 */
static bool mceltest_files(mceltest_exchange* item, bool emit)
{
	return mceltest_transfer("trust/key", item->pk, sizeof(item->pk), emit) &&
		mceltest_transfer("trust/head", item->head, sizeof(item->head), emit) &&
		mceltest_transfer("wire/first", item->first, sizeof(item->first), emit) &&
		mceltest_transfer("wire/last", item->last, sizeof(item->last), emit);
}

/*! \brief Seal a synthetic checkpoint under the configured profile.
 * \param bundle Output of MCEL_CHECKPOINT_BUNDLE_ENCODED_SIZE bytes.
 * \param head Output commitment of MCEL_BLOCK_HASH_SIZE bytes.
 * \param previous Borrowed predecessor of MCEL_BLOCK_HASH_SIZE bytes.
 * \param sk Borrowed signing key of MCEL_ASYMMETRIC_SIGNING_KEY_SIZE bytes.
 * \param sequence Test sequence 1 or 2.
 * \return False on signing or encoding failure. The caller retains all buffers.
 */
static bool mceltest_seal(uint8_t* bundle, uint8_t* head, const uint8_t* previous, const uint8_t* sk, uint64_t sequence)
{
	mcel_checkpoint_header header = { 0 };
	uint8_t root[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t message[MCEL_CHECKPOINT_SIGNED_COMMIT_SIZE] = { 0U };
	size_t length = 0U;

	header.version = MCEL_CHECKPOINT_VERSION;
	header.chk_sequence = sequence;
	header.first_record_seq = sequence;
	header.timestamp = sequence;
	header.record_count = 1U;
	root[0U] = (uint8_t)sequence;

	return mcel_checkpoint_seal(head, message, &length, &header, root, previous, sk, qsc_acp_generate) &&
		length == sizeof(message) && mcel_checkpoint_bundle_encode(bundle, MCEL_CHECKPOINT_BUNDLE_ENCODED_SIZE,
		&header, root, previous, message, length);
}

/*! \brief Create a two-bundle exchange without persisting the signing key.
 * \return True on successful production and transfer. Serial producer only.
 */
static bool mceltest_produce(void)
{
	mceltest_exchange item = { 0 };
	uint8_t sk[MCEL_ASYMMETRIC_SIGNING_KEY_SIZE] = { 0U };
	uint8_t initial[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t middle[MCEL_BLOCK_HASH_SIZE] = { 0U };
	bool res;

	res = mcel_signature_generate_keypair(item.pk, sk, qsc_acp_generate) &&
		mceltest_seal(item.first, middle, initial, sk, 1U) &&
		mceltest_seal(item.last, item.head, middle, sk, 2U);
	qsc_memutils_secure_erase(sk, sizeof(sk));

	return res && mceltest_files(&item, true);
}

/*! \brief Open the consumer over a caller-owned reader and trusted public key.
 * \param state Writable ledger, serialized by the caller.
 * \param reader Borrowed reader that outlives state.
 * \param item Borrowed exchange that outlives state.
 * \return False on initialization failure.
 */
static bool mceltest_open(mcel_ledger_state* state, mceltest_reader* reader, const mceltest_exchange* item)
{
	const uint8_t nsid[] = { 0x51U };
	uint8_t scratch[MCEL_CHECKPOINT_BUNDLE_ENCODED_SIZE] = { 0U };
	mcel_store_callbacks store = { 0 };

	store.context = reader;
	store.size = mceltest_size;
	store.read = mceltest_read;

	return mcel_ledger_initialize(state, &store, nsid, sizeof(nsid), item->pk, scratch, sizeof(scratch));
}

/*! \brief Verify first adoption and full ordered audit in the receiving process.
 * \param item Borrowed exchange for this serial test.
 * \return True on agreement with the separately supplied head and sequence.
 */
static bool mceltest_adoption(const mceltest_exchange* item)
{
	mceltest_reader reader = { 0 };
	mcel_ledger_state state = { 0 };
	mcel_checkpoint_audit_item audit[2U] = { { item->first, sizeof(item->first) }, { item->last, sizeof(item->last) } };
	uint8_t scratch[MCEL_CHECKPOINT_BUNDLE_ENCODED_SIZE] = { 0U };
	bool res;

	res = mceltest_open(&state, &reader, item) && state.have_head == 0U &&
		mcel_ledger_verify_integrity(&state, scratch, sizeof(scratch), NULL, 0U);
	reader.bytes = item->last;

	return res && mcel_ledger_verify_integrity(&state, scratch, sizeof(scratch), audit, 2U) &&
		state.have_head == 1U && state.head_header.chk_sequence == 2U &&
		qsc_intutils_are_equal8(state.head_commit, item->head, sizeof(item->head));
}

/*! \brief Check restoration and continuity of an already populated head.
 * \param item Borrowed exchange for this serial test.
 * \return True if the reopened state agrees with the supplied path and retained head.
 */
static bool mceltest_restore(const mceltest_exchange* item)
{
	mceltest_reader reader = { item->last, false, false };
	mcel_ledger_state state = { 0 };
	mcel_checkpoint_audit_item audit[2U] = { { item->first, sizeof(item->first) }, { item->last, sizeof(item->last) } };
	uint8_t scratch[MCEL_CHECKPOINT_BUNDLE_ENCODED_SIZE] = { 0U };

	return mceltest_open(&state, &reader, item) && state.have_head == 1U &&
		qsc_intutils_are_equal8(state.head_commit, item->head, sizeof(item->head)) &&
		mcel_ledger_verify_integrity(&state, scratch, sizeof(scratch), audit, 2U) &&
		!mcel_ledger_verify_integrity(&state, scratch, sizeof(scratch), audit, 1U) &&
		qsc_intutils_are_equal8(state.head_commit, item->head, sizeof(item->head));
}

/*! \brief Check integrity read outcomes and subsequent recovery on the same state.
 * \param item Borrowed exchange for this serial test.
 * \return True if all incomplete reads fail and a subsequent complete read succeeds.
 */
static bool mceltest_reads(const mceltest_exchange* item)
{
	mceltest_reader reader = { item->last, false, false };
	mcel_ledger_state state = { 0 };
	uint8_t scratch[MCEL_CHECKPOINT_BUNDLE_ENCODED_SIZE] = { 0U };
	bool res;

	res = mceltest_open(&state, &reader, item) &&
		!mcel_ledger_verify_integrity(&state, scratch, sizeof(scratch) - 1U, NULL, 0U);
	reader.refuse = true;
	res = res && !mcel_ledger_verify_integrity(&state, scratch, sizeof(scratch), NULL, 0U);
	reader.refuse = false;
	reader.shortread = true;
	res = res && !mcel_ledger_verify_integrity(&state, scratch, sizeof(scratch), NULL, 0U);
	reader.shortread = false;

	return res && qsc_intutils_are_equal8(state.head_commit, item->head, sizeof(item->head)) &&
		mcel_ledger_verify_integrity(&state, scratch, sizeof(scratch), NULL, 0U);
}

/*! \brief Record that the configured key adapter requested random bytes in this serial test. */
static bool requested;

/*! \brief Decline a test request without issuing any key material.
 * \param output Borrowed request buffer of length bytes, left untouched on refusal.
 * \param length Number of requested bytes.
 * \return Always false. Used only by the isolated refusal test.
 */
static bool mceltest_decline(uint8_t* output, size_t length)
{
	requested = output != NULL && length != 0U;

	return false;
}

/*! \brief Check failure status from the real signature adapter on callback refusal.
 * \return True only when the adapter calls the provider and returns failure. Serial only.
 */
static bool mceltest_request_status(void)
{
	uint8_t pk[MCEL_ASYMMETRIC_VERIFY_KEY_SIZE] = { 0U };
	uint8_t sk[MCEL_ASYMMETRIC_SIGNING_KEY_SIZE] = { 0U };
	bool res;

	requested = false;
	res = !mcel_signature_generate_keypair(pk, sk, mceltest_decline) && requested;
	qsc_memutils_secure_erase(sk, sizeof(sk));

	return res;
}

/*! \brief Check the borrowed sentinel name including its trailing NUL.
 * \return True if the NONE selector returns the specified immutable label.
 */
static bool mceltest_no_domain(void)
{
	const uint8_t expected[] = "MCEL-DOMAIN-NONE";
	const char* label;

	label = mcel_domain_to_name(mcel_domain_none);

	return label != NULL && qsc_intutils_are_equal8((const uint8_t*)label, expected, sizeof(expected));
}

/*! \brief Check disposal of an empty reverse page at the exact scan offset.
 * \return True if a counted match produces no remaining positions and disposal resets ownership.
 */
static bool mceltest_empty_scan(void)
{
	mcel_record_header header = { 0 };
	mcel_query_result page = { 0 };
	mcel_query_filter filter = { 0 };
	const void* headers[1U] = { &header };
	bool res;

	header.type = 1U;
	mcel_query_filter_init(&filter);
	filter.requiredtype = header.type;
	filter.offset = 1U;
	filter.reverseorder = 1U;
	filter.limit = 1U;
	res = mcel_query_execute(&page, headers, NULL, NULL, 1U, &filter, NULL) &&
		page.totalmatches == 1U && page.count == 0U && page.usedindex == 0U && page.hasmore == 0U;
	mcel_query_result_dispose(&page);

	return res && page.recpositions == NULL && page.totalmatches == 0U;
}

/*! \brief Execute the producer or consumer in a disposable, private working directory.
 * \param argc Argument count including a required single-character role.
 * \param argv Borrowed arguments. Use p for production or v for verification.
 * \return Zero on success, one on a contract failure or two on setup error.
 */
int main(int argc, char** argv)
{
	mceltest_exchange item = { 0 };
	unsigned int passed = 0U;

	puts("MCEL public checkpoint exchange");

	if (argc != 2 || argv[1][0] == '\0' || argv[1][1] != '\0')
	{
		return 2;
	}

	if (argv[1][0] == 'p')
	{
		if (mceltest_produce() == false)
		{
			puts("[FAIL] EX-01 publisher could not transfer two signed checkpoints");
			return 1;
		}

		puts("[PASS] EX-01 signed checkpoint pair published");
		return 0;
	}

	if (argv[1][0] != 'v' || !mceltest_files(&item, false))
	{
		puts("[FAIL] consumer could not load the exact trust and wire files");
		return 2;
	}

	if (mceltest_adoption(&item) == true)
	{
		puts("[PASS] EX-02 empty ledger adopted and audited the supplied head");
		++passed;
	}
	else
	{
		puts("[FAIL] EX-02 adoption, audit or trusted head comparison failed");
	}

	if (mceltest_restore(&item) == true)
	{
		puts("[PASS] EX-03 reopened head and audit endpoint agreement");
		++passed;
	}
	else
	{
		puts("[FAIL] EX-03 restored state or endpoint agreement failed");
	}

	if (mceltest_reads(&item) == true)
	{
		puts("[PASS] EX-04 incomplete reads and same-state recovery");
		++passed;
	}
	else
	{
		puts("[FAIL] EX-04 read outcome or retained head mismatch");
	}

	if (mceltest_request_status() == true)
	{
		puts("[PASS] KEY-02 configured adapter reported acquisition refusal");
		++passed;
	}
	else
	{
		puts("[FAIL] KEY-02 request or refusal status missing");
	}

	if (mceltest_no_domain() == true)
	{
		puts("[PASS] LABEL-01 borrowed NONE domain name");
		++passed;
	}
	else
	{
		puts("[FAIL] LABEL-01 unexpected sentinel name or terminator");
	}

	if (mceltest_empty_scan() == true)
	{
		puts("[PASS] PAGE-04 exhausted reverse scan and result disposal");
		++passed;
	}
	else
	{
		puts("[FAIL] PAGE-04 unexpected empty page or ownership state");
	}

	printf("%u of 6 consumer checks passed\n", passed);

	return passed == 6U ? 0 : 1;
}
