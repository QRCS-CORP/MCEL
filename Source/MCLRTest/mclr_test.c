/* 2025 Quantum Resistant Cryptographic Solutions Corporation
 * All Rights Reserved.
 *
 * NOTICE: This software and all accompanying materials are the exclusive
 * property of Quantum Resistant Cryptographic Solutions Corporation (QRCS).
 * The intellectual and technical concepts contained within this implementation
 * are proprietary to QRCS and its authorized licensors and are protected under
 * applicable U.S. and international copyright, patent, and trade secret laws.
 *
 * CRYPTOGRAPHIC STANDARDS:
 * - This software includes implementations of cryptographic algorithms such as
 *   SHA3, AES, and others. These algorithms are public domain or standardized
 *   by organizations such as NIST and are NOT the property of QRCS.
 * - However, all source code, optimizations, and implementations in this library
 *   are original works of QRCS and are protected under this license.
 *
 * RESTRICTIONS:
 * - Redistribution, modification, or unauthorized distribution of this software,
 *   in whole or in part, is strictly prohibited.
 * - This software is provided for non-commercial, educational, and research
 *   purposes only. Commercial use in any form is expressly forbidden.
 * - Licensing and authorized distribution are solely at the discretion of QRCS.
 * - Any use of this software implies acceptance of these restrictions.
 *
 * DISCLAIMER:
 * This software is provided "as is," without warranty of any kind, express or
 * implied, including but not limited to warranties of merchantability or fitness
 * for a particular purpose. QRCS disclaims all liability for any direct, indirect,
 * incidental, or consequential damages resulting from the use or misuse of this software.
 *
 * FULL LICENSE:
 * This software is subject to the **Quantum Resistant Cryptographic Solutions
 * Proprietary License (QRCS-PL)**. The complete license terms are included
 * in the LICENSE.txt file distributed with this software.
 *
 * Written by: John G. Underhill
 * Contact: contact@qrcscorp.ca
 */

#include "mclr_example.h"
#include "consoleutils.h"
#include "stringutils.h"
#include "acp.h"
#include "memutils.h"
#include <string.h>

static void mclr_test_print_error(char* desc, mclr_errors error)
{
    const char* msg;

    qsc_consoleutils_print_safe(desc);
    msg = mclr_error_to_string(error);

    if (msg != NULL)
    {
        qsc_consoleutils_print_line(msg);
    }
}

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

static void mclr_test_print_title(void)
{
    mclr_test_print_message("***************************************************");
    mclr_test_print_message("* MCLR: Merkle Chained Log Record (MCLR) Test     *");
    mclr_test_print_message("*                                                 *");
    mclr_test_print_message("* Release:   v1.0.0.0 (A1)                        *");
    mclr_test_print_message("* License:   QRCS-PL                              *");
    mclr_test_print_message("* Date:      January 30, 2026                     *");
    mclr_test_print_message("* Contact:   contact@qrcscorp.ca                  *");
    mclr_test_print_message("***************************************************");
    mclr_test_print_message("");
}

static bool mclr_ledger_tests_run()
{
    uint8_t blkroot[MCEL_BLOCK_HASH_SIZE] = { 0U };
    uint8_t bundle[MCEL_CHECKPOINT_BUNDLE_ENCODED_SIZE] = { 0U };
    uint8_t reccommits[3U * MCEL_BLOCK_HASH_SIZE] = { 0U };
    mclr_errors err;

    err = mclr_example_initialization_test(); 

    if (err == mclr_error_none)
    {
        mclr_test_print_message("Success! Initialization test has passed.");
        err = mclr_example_append_record_test();

        if (err == mclr_error_none)
        {
            mclr_test_print_message("Success! Record append test has passed.");
            err = mclr_example_block_seal_test(blkroot, reccommits);

            if (err == mclr_error_none)
            {
                mclr_test_print_message("Success! Block seal test has passed.");
                err = mclr_example_checkpoint_seal_test(blkroot, bundle);

                if (err == mclr_error_none)
                {
                    mclr_test_print_message("Success! Checkpoint seal test has passed.");
                    err = mclr_example_export_checkpoint_test(blkroot, bundle);

                    if (err == mclr_error_none)
                    {
                        mclr_test_print_message("Success! Export budle test has passed.");
                        err = mclr_example_inclusion_proof_test(blkroot, bundle, reccommits);

                        if (err == mclr_error_none)
                        {
                            mclr_test_print_message("Success! Inclusion proof test has passed.");
                        }
                        else
                        {
                            mclr_test_print_error(" Prove inclusion failed: ", err);
                        }
                    }
                    else
                    {
                        mclr_test_print_error("Export bundle failed: ", err);
                    }
                }
                else
                {
                    mclr_test_print_error("Seal checkpoint failed: ", err);
                }
            }
            else
            {
                mclr_test_print_error("Seal block failed: ", err);
            }
        }
        else
        {
            mclr_test_print_error("Append failed: ", err);
        }
    }
    else
    {
        mclr_test_print_error("mclr ledger_initialize failed: ", err);
    }

    mclr_example_cleanup();

    return (err == mclr_error_none);
}

static bool mclr_search_tests_run()
{
    uint8_t blkroot[MCEL_BLOCK_HASH_SIZE] = { 0U };
    uint8_t reccommits[3U * MCEL_BLOCK_HASH_SIZE] = { 0U };
    mclr_errors err;

    err = mclr_example_initialization_test();

    if (err == mclr_error_none)
    {
        err = mclr_example_append_record_test();

        if (err == mclr_error_none)
        {
            err = mclr_example_block_seal_test(blkroot, reccommits);

            if (err == mclr_error_none)
            {
                err = mclr_example_search_index_create_test();

                if (err == mclr_error_none)
                {
                    mclr_test_print_message("Success! Index creation test has passed.");
                    err = mclr_example_search_query_basic_test();

                    if (err == mclr_error_none)
                    {
                        mclr_test_print_message("Success! Query basic test has passed.");
                        err = mclr_example_search_query_advanced_test();

                        if (err == mclr_error_none)
                        {
                            mclr_test_print_message("Success! Proof verify test has passed.");
                            err = mclr_example_search_index_update_test();

                            if (err == mclr_error_none)
                            {
                                mclr_test_print_message("Success! Search index test has passed.");
                                err = mclr_example_search_integration_test();

                                if (err == mclr_error_none)
                                {
                                    mclr_test_print_message("Success! Search index integration has passed.");
                                }
                                else
                                {
                                    mclr_test_print_error("Search integration failed: ", err);
                                }
                            }
                            else
                            {
                                mclr_test_print_error("Search index failed: ", err);
                            }
                        }
                        else
                        {
                            mclr_test_print_error("Proof verify failed: ", err);
                        }
                    }
                    else
                    {
                        mclr_test_print_error("Proof serialize failed: ", err);
                    }
                }
                else
                {
                    mclr_test_print_error("Proof generate failed: ", err);
                }
            }
            else
            {
                mclr_test_print_error("Block seal failed: ", err);
            }
        }
        else
        {
            mclr_test_print_error("Append records failed: ", err);
        }
    }
    else
    {
        mclr_test_print_error("Initialization failed: ", err);
    }

    mclr_example_search_cleanup();

    return (err == mclr_error_none);
}

/*!
 * \brief Verify complete-chain acceptance and reject an invalid suffix.
 * \return True if the complete-chain verification conditions pass.
 */
static bool mclr_chain_rejection_test(void)
{
	uint8_t sk[MCEL_ASYMMETRIC_SIGNING_KEY_SIZE] = { 0U };
	uint8_t pk[MCEL_ASYMMETRIC_VERIFY_KEY_SIZE] = { 0U };
	uint8_t root[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t prev[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t firstcommit[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t secondcommit[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t head[MCEL_BLOCK_HASH_SIZE] = { 0U };
	uint8_t sig[MCEL_CHECKPOINT_SIGNED_COMMIT_SIZE] = { 0U };
	uint8_t first[MCEL_CHECKPOINT_BUNDLE_ENCODED_SIZE] = { 0U };
	uint8_t second[MCEL_CHECKPOINT_BUNDLE_ENCODED_SIZE] = { 0U };
	mcel_checkpoint_header hdr = { 0U };
	mcel_checkpoint_audit_item items[2U] = { 0U };
	size_t siglen = 0U;
	bool res;

	res = mcel_signature_generate_keypair(pk, sk, qsc_acp_generate);
	hdr.version = MCEL_CHECKPOINT_VERSION;
	hdr.chk_sequence = 1U;
	hdr.first_record_seq = 1U;
	hdr.record_count = 1U;

	if (res == true)
	{
		res = mcel_checkpoint_seal(firstcommit, sig, &siglen, &hdr, root, prev, sk, qsc_acp_generate) &&
			mcel_checkpoint_bundle_encode(first, sizeof(first), &hdr, root, prev, sig, siglen);
	}

	if (res == true)
	{
		hdr.chk_sequence = 2U;
		hdr.first_record_seq = 2U;
		res = mcel_checkpoint_seal(secondcommit, sig, &siglen, &hdr, root, firstcommit, sk, qsc_acp_generate) &&
			mcel_checkpoint_bundle_encode(second, sizeof(second), &hdr, root, firstcommit, sig, siglen);
	}

	if (res == true)
	{
		items[0U].bundle = first;
		items[0U].bundlelen = sizeof(first);
		items[1U].bundle = second;
		items[1U].bundlelen = sizeof(second);
		res = (mclr_checkpoint_verify_chain(items, 2U, pk, sizeof(pk), head) == mclr_error_none &&
			qsc_memutils_are_equal(head, secondcommit, sizeof(head)));
	}

	if (res == true)
	{
		second[sizeof(second) - 1U] ^= 1U;
		res = (mclr_checkpoint_verify_chain(items, 2U, pk, sizeof(pk), head) == mclr_error_integrity_failure &&
			qsc_memutils_are_equal(head, prev, sizeof(head)));

		if (res == false)
		{
			mclr_test_print_message("MCEL-02-M1: invalid final checkpoint accepted as valid prefix.");
		}
	}

	if (res == true)
	{
		items[1U].bundle = NULL;
		items[1U].bundlelen = 0U;
		res = (mclr_checkpoint_verify_chain(items, 2U, pk, sizeof(pk), head) == mclr_error_integrity_failure &&
			qsc_memutils_are_equal(head, prev, sizeof(head)));

		if (res == false)
		{
			mclr_test_print_message("MCEL-02-M2: absent final checkpoint accepted.");
		}
	}

	qsc_memutils_clear(sk, sizeof(sk));

	return res;
}

/*! \brief Execute the test suite.
 * \param argc The argument count.
 * \param argv The argument vector; --interactive requests a closing pause.
 * \return Zero on success; nonzero if a test fails.
 */
int main(int argc, char** argv)
{
	bool res = true;

	mclr_test_print_title();

	mclr_test_print_message("Running the MCLR ledger function set.");
	mclr_test_print_message("");

	if (mclr_ledger_tests_run() == true)
	{
		mclr_test_print_message("Success! The MCLR ledger tests have succeeded.");
	}
	else
	{
		mclr_test_print_message("Failure! The MCLR ledger tests have failed.");
		res = false;
	}

	mclr_test_print_message("");
	mclr_test_print_message("Running the MCLR search test set.");

	if (mclr_search_tests_run() == true)
	{
		mclr_test_print_message("Success! The MCLR search tests have succeeded.");
	}
	else
	{
		mclr_test_print_message("Failure! The MCLR search tests have failed.");
		res = false;
	}

	mclr_test_print_message("");
	mclr_test_print_message("Running the MCLR wrapper regression test set.");

	if (mclr_example_wrapper_regression_test() == mclr_error_none)
	{
		mclr_test_print_message("Success! The MCLR wrapper regression tests have succeeded.");
	}
	else
	{
		mclr_test_print_message("Failure! The MCLR wrapper regression tests have failed.");
		res = false;
	}

	mclr_test_print_message("");
	if (mclr_chain_rejection_test() == true)
	{
		mclr_test_print_message("PASS: MCLR complete-chain and invalid suffix verification.");
	}
	else
	{
		mclr_test_print_message("FAIL: MCLR complete-chain and invalid suffix verification.");
		res = false;
	}

	if (argc == 2 && strcmp(argv[1U], "--interactive") == 0)
	{
		mclr_test_print_message("Press any key to close...");
		qsc_consoleutils_get_wait();
	}

	return res == true ? 0 : 1;
}
