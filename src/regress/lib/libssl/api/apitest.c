/* $OpenBSD: apitest.c,v 1.3 2024/09/07 16:39:29 tb Exp $ */
/*
 * Copyright (c) 2020, 2021 Joel Sing <jsing@openbsd.org>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#include <err.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#ifndef CERTSDIR
#define CERTSDIR "."
#endif

const char *certs_path = CERTSDIR;

int debug = 0;

static int
ssl_ctx_use_ca_file(SSL_CTX *ssl_ctx, const char *ca_file)
{
	char *ca_path = NULL;
	int ret = 0;

	if (asprintf(&ca_path, "%s/%s", certs_path, ca_file) == -1)
		goto err;
	if (!SSL_CTX_load_verify_locations(ssl_ctx, ca_path, NULL)) {
		fprintf(stderr, "load_verify_locations(%s) failed\n", ca_path);
		goto err;
	}

	ret = 1;

 err:
	free(ca_path);

	return ret;
}

static int
ssl_ctx_use_keypair(SSL_CTX *ssl_ctx, const char *chain_file,
    const char *key_file)
{
	char *chain_path = NULL, *key_path = NULL;
	int ret = 0;

	if (asprintf(&chain_path, "%s/%s", certs_path, chain_file) == -1)
		goto err;
	if (SSL_CTX_use_certificate_chain_file(ssl_ctx, chain_path) != 1) {
		fprintf(stderr, "FAIL: Failed to load certificates\n");
		goto err;
	}
	if (asprintf(&key_path, "%s/%s", certs_path, key_file) == -1)
		goto err;
	if (SSL_CTX_use_PrivateKey_file(ssl_ctx, key_path,
	    SSL_FILETYPE_PEM) != 1) {
		fprintf(stderr, "FAIL: Failed to load private key\n");
		goto err;
	}

	ret = 1;

 err:
	free(chain_path);
	free(key_path);

	return ret;
}

static SSL *
tls_client(BIO *rbio, BIO *wbio)
{
	SSL_CTX *ssl_ctx = NULL;
	SSL *ssl = NULL;

	if ((ssl_ctx = SSL_CTX_new(TLS_method())) == NULL)
		errx(1, "client context");

	SSL_CTX_set_verify(ssl_ctx, SSL_VERIFY_PEER, NULL);

	if (!ssl_ctx_use_ca_file(ssl_ctx, "ca-root-rsa.pem"))
		goto failure;
	if (!ssl_ctx_use_keypair(ssl_ctx, "client1-rsa-chain.pem",
	    "client1-rsa.pem"))
		goto failure;

	if ((ssl = SSL_new(ssl_ctx)) == NULL)
		errx(1, "client ssl");

	BIO_up_ref(rbio);
	BIO_up_ref(wbio);

	SSL_set_bio(ssl, rbio, wbio);

 failure:
	SSL_CTX_free(ssl_ctx);

	return ssl;
}

static SSL *
tls_server(BIO *rbio, BIO *wbio)
{
	SSL_CTX *ssl_ctx = NULL;
	SSL *ssl = NULL;

	if ((ssl_ctx = SSL_CTX_new(TLS_method())) == NULL)
		errx(1, "server context");

	SSL_CTX_set_dh_auto(ssl_ctx, 2);

	SSL_CTX_set_verify(ssl_ctx,
	    SSL_VERIFY_PEER|SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);

	if (!ssl_ctx_use_ca_file(ssl_ctx, "ca-root-rsa.pem"))
		goto failure;
	if (!ssl_ctx_use_keypair(ssl_ctx, "server1-rsa-chain.pem",
	    "server1-rsa.pem"))
		goto failure;

	if ((ssl = SSL_new(ssl_ctx)) == NULL)
		errx(1, "server ssl");

	BIO_up_ref(rbio);
	BIO_up_ref(wbio);

	SSL_set_bio(ssl, rbio, wbio);

 failure:
	SSL_CTX_free(ssl_ctx);

	return ssl;
}

static int
ssl_error(SSL *ssl, const char *name, const char *desc, int ssl_ret)
{
	int ssl_err;

	ssl_err = SSL_get_error(ssl, ssl_ret);

	if (ssl_err == SSL_ERROR_WANT_READ) {
		return 1;
	} else if (ssl_err == SSL_ERROR_WANT_WRITE) {
		return 1;
	} else if (ssl_err == SSL_ERROR_SYSCALL && errno == 0) {
		/* Yup, this is apparently a thing... */
	} else {
		fprintf(stderr, "FAIL: %s %s failed - ssl err = %d, errno = %d\n",
		    name, desc, ssl_err, errno);
		ERR_print_errors_fp(stderr);
		return 0;
	}

	return 1;
}

static int
do_connect(SSL *ssl, const char *name, int *done)
{
	int ssl_ret;

	if ((ssl_ret = SSL_connect(ssl)) == 1) {
		fprintf(stderr, "INFO: %s connect done\n", name);
		*done = 1;
		return 1;
	}

	return ssl_error(ssl, name, "connect", ssl_ret);
}

static int
do_accept(SSL *ssl, const char *name, int *done)
{
	int ssl_ret;

	if ((ssl_ret = SSL_accept(ssl)) == 1) {
		fprintf(stderr, "INFO: %s accept done\n", name);
		*done = 1;
		return 1;
	}

	return ssl_error(ssl, name, "accept", ssl_ret);
}

typedef int (*ssl_func)(SSL *ssl, const char *name, int *done);

static int
do_client_server_loop(SSL *client, ssl_func client_func, SSL *server,
    ssl_func server_func)
{
	int client_done = 0, server_done = 0;
	int i = 0;

	do {
		if (!client_done) {
			if (debug)
				fprintf(stderr, "DEBUG: client loop\n");
			if (!client_func(client, "client", &client_done))
				return 0;
		}
		if (!server_done) {
			if (debug)
				fprintf(stderr, "DEBUG: server loop\n");
			if (!server_func(server, "server", &server_done))
				return 0;
		}
	} while (i++ < 100 && (!client_done || !server_done));

	if (!client_done || !server_done)
		fprintf(stderr, "FAIL: gave up\n");

	return client_done && server_done;
}

static int
ssl_get_peer_cert_chain_test(uint16_t tls_version)
{
	STACK_OF(X509) *peer_chain;
	X509 *peer_cert;
	BIO *client_wbio = NULL, *server_wbio = NULL;
	SSL *client = NULL, *server = NULL;
	int failed = 1;

	if ((client_wbio = BIO_new(BIO_s_mem())) == NULL)
		goto failure;
	if (BIO_set_mem_eof_return(client_wbio, -1) <= 0)
		goto failure;

	if ((server_wbio = BIO_new(BIO_s_mem())) == NULL)
		goto failure;
	if (BIO_set_mem_eof_return(server_wbio, -1) <= 0)
		goto failure;

	if ((client = tls_client(server_wbio, client_wbio)) == NULL)
		goto failure;
	if (tls_version != 0) {
		if (!SSL_set_min_proto_version(client, tls_version))
			goto failure;
		if (!SSL_set_max_proto_version(client, tls_version))
			goto failure;
	}

	if ((server = tls_server(client_wbio, server_wbio)) == NULL)
		goto failure;
	if (tls_version != 0) {
		if (!SSL_set_min_proto_version(server, tls_version))
			goto failure;
		if (!SSL_set_max_proto_version(server, tls_version))
			goto failure;
	}

	if (!do_client_server_loop(client, do_connect, server, do_accept)) {
		fprintf(stderr, "FAIL: client and server handshake failed\n");
		goto failure;
	}

	if (tls_version != 0) {
		if (SSL_version(client) != tls_version) {
			fprintf(stderr, "FAIL: client got TLS version %x, "
			    "want %x\n", SSL_version(client), tls_version);
			goto failure;
		}
		if (SSL_version(server) != tls_version) {
			fprintf(stderr, "FAIL: server got TLS version %x, "
			    "want %x\n", SSL_version(server), tls_version);
			goto failure;
		}
	}

	/*
	 * Due to the wonders of API inconsistency, SSL_get_peer_cert_chain()
	 * includes the peer's leaf certificate when called by the client,
	 * however it does not when called by the server. Furthermore, the
	 * certificate returned by SSL_get_peer_certificate() has already
	 * had its reference count incremented and must be freed, where as
	 * the certificates returned from SSL_get_peer_cert_chain() must
	 * not be freed... *sigh*
	 */
	peer_cert = SSL_get_peer_certificate(client);
	peer_chain = SSL_get_peer_cert_chain(client);
	X509_free(peer_cert);

	if (peer_cert == NULL) {
		fprintf(stderr, "FAIL: client got no peer cert\n");
		goto failure;
	}
	if (sk_X509_num(peer_chain) != 2) {
		fprintf(stderr, "FAIL: client got peer cert chain with %d "
		    "certificates, want 2\n", sk_X509_num(peer_chain));
		goto failure;
	}
	if (X509_cmp(peer_cert, sk_X509_value(peer_chain, 0)) != 0) {
		fprintf(stderr, "FAIL: client got peer cert chain without peer "
		    "certificate\n");
		goto failure;
	}

	peer_cert = SSL_get_peer_certificate(server);
	peer_chain = SSL_get_peer_cert_chain(server);
	X509_free(peer_cert);

	if (peer_cert == NULL) {
		fprintf(stderr, "FAIL: server got no peer cert\n");
		goto failure;
	}
	if (sk_X509_num(peer_chain) != 1) {
		fprintf(stderr, "FAIL: server got peer cert chain with %d "
		    "certificates, want 1\n", sk_X509_num(peer_chain));
		goto failure;
	}
	if (X509_cmp(peer_cert, sk_X509_value(peer_chain, 0)) == 0) {
		fprintf(stderr, "FAIL: server got peer cert chain with peer "
		    "certificate\n");
		goto failure;
	}

	fprintf(stderr, "INFO: Done!\n");

	failed = 0;

 failure:
	BIO_free(client_wbio);
	BIO_free(server_wbio);

	SSL_free(client);
	SSL_free(server);

	return failed;
}

static int
ssl_get_peer_cert_chain_tests(void)
{
	int failed = 0;

	fprintf(stderr, "\n== Testing SSL_get_peer_cert_chain()... ==\n");

	failed |= ssl_get_peer_cert_chain_test(0);
	failed |= ssl_get_peer_cert_chain_test(TLS1_3_VERSION);
	failed |= ssl_get_peer_cert_chain_test(TLS1_2_VERSION);

	return failed;
}

static const struct peer_key_usage_test {
	const char *desc;
	int pkey_type;
	uint16_t tls_version;
	const char *cipher;
	const char *key_usage;
	int want_connected;
} peer_key_usage_tests[] = {
	{
		.desc = "TLSv1.2 ECDHE-RSA, no key usage",
		.pkey_type = EVP_PKEY_RSA,
		.tls_version = TLS1_2_VERSION,
		.cipher = "ECDHE-RSA-AES128-GCM-SHA256",
		.key_usage = NULL,
		.want_connected = 1,
	},
	{
		.desc = "TLSv1.2 ECDHE-RSA, digitalSignature",
		.pkey_type = EVP_PKEY_RSA,
		.tls_version = TLS1_2_VERSION,
		.cipher = "ECDHE-RSA-AES128-GCM-SHA256",
		.key_usage = "digitalSignature",
		.want_connected = 1,
	},
	{
		.desc = "TLSv1.2 ECDHE-RSA, keyEncipherment",
		.pkey_type = EVP_PKEY_RSA,
		.tls_version = TLS1_2_VERSION,
		.cipher = "ECDHE-RSA-AES128-GCM-SHA256",
		.key_usage = "keyEncipherment",
		.want_connected = 0,
	},
	{
		.desc = "TLSv1.2 DHE-RSA, keyEncipherment",
		.pkey_type = EVP_PKEY_RSA,
		.tls_version = TLS1_2_VERSION,
		.cipher = "DHE-RSA-AES128-GCM-SHA256",
		.key_usage = "keyEncipherment",
		.want_connected = 0,
	},
	{
		.desc = "TLSv1.2 RSA key exchange, keyEncipherment",
		.pkey_type = EVP_PKEY_RSA,
		.tls_version = TLS1_2_VERSION,
		.cipher = "AES128-GCM-SHA256",
		.key_usage = "keyEncipherment",
		.want_connected = 1,
	},
	{
		.desc = "TLSv1.2 ECDHE-ECDSA, keyAgreement",
		.pkey_type = EVP_PKEY_EC,
		.tls_version = TLS1_2_VERSION,
		.cipher = "ECDHE-ECDSA-AES128-GCM-SHA256",
		.key_usage = "keyAgreement",
		.want_connected = 0,
	},
	{
		.desc = "TLSv1.3 RSA, no key usage",
		.pkey_type = EVP_PKEY_RSA,
		.tls_version = TLS1_3_VERSION,
		.key_usage = NULL,
		.want_connected = 1,
	},
	{
		.desc = "TLSv1.3 RSA, digitalSignature and keyEncipherment",
		.pkey_type = EVP_PKEY_RSA,
		.tls_version = TLS1_3_VERSION,
		.key_usage = "digitalSignature,keyEncipherment",
		.want_connected = 1,
	},
	{
		.desc = "TLSv1.3 RSA, keyEncipherment",
		.pkey_type = EVP_PKEY_RSA,
		.tls_version = TLS1_3_VERSION,
		.key_usage = "keyEncipherment",
		.want_connected = 0,
	},
	{
		.desc = "TLSv1.3 EC, digitalSignature",
		.pkey_type = EVP_PKEY_EC,
		.tls_version = TLS1_3_VERSION,
		.key_usage = "digitalSignature",
		.want_connected = 1,
	},
	{
		.desc = "TLSv1.3 EC, keyAgreement",
		.pkey_type = EVP_PKEY_EC,
		.tls_version = TLS1_3_VERSION,
		.key_usage = "keyAgreement",
		.want_connected = 0,
	},
};

#define N_PEER_KEY_USAGE_TESTS \
    (sizeof(peer_key_usage_tests) / sizeof(peer_key_usage_tests[0]))

static EVP_PKEY *
generate_key(int pkey_type)
{
	EVP_PKEY_CTX *pkey_ctx;
	EVP_PKEY *pkey = NULL;

	if ((pkey_ctx = EVP_PKEY_CTX_new_id(pkey_type, NULL)) == NULL)
		errx(1, "EVP_PKEY_CTX_new_id");
	if (EVP_PKEY_keygen_init(pkey_ctx) <= 0)
		errx(1, "EVP_PKEY_keygen_init");
	if (pkey_type == EVP_PKEY_RSA) {
		if (EVP_PKEY_CTX_set_rsa_keygen_bits(pkey_ctx, 2048) <= 0)
			errx(1, "EVP_PKEY_CTX_set_rsa_keygen_bits");
	} else {
		if (EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pkey_ctx,
		    NID_X9_62_prime256v1) <= 0)
			errx(1, "EVP_PKEY_CTX_set_ec_paramgen_curve_nid");
	}
	if (EVP_PKEY_keygen(pkey_ctx, &pkey) <= 0)
		errx(1, "EVP_PKEY_keygen");
	EVP_PKEY_CTX_free(pkey_ctx);

	return pkey;
}

static X509 *
self_signed_cert(EVP_PKEY *pkey, const char *key_usage)
{
	X509_EXTENSION *ext;
	X509_NAME *name;
	X509 *x509;

	if ((x509 = X509_new()) == NULL)
		errx(1, "X509_new");
	if (!X509_set_version(x509, 2))
		errx(1, "X509_set_version");
	if (!ASN1_INTEGER_set(X509_get_serialNumber(x509), 1))
		errx(1, "ASN1_INTEGER_set");
	if (X509_gmtime_adj(X509_getm_notBefore(x509), -3600) == NULL)
		errx(1, "X509_gmtime_adj");
	if (X509_gmtime_adj(X509_getm_notAfter(x509), 3600) == NULL)
		errx(1, "X509_gmtime_adj");
	name = X509_get_subject_name(x509);
	if (!X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
	    (const unsigned char *)"key usage test", -1, -1, 0))
		errx(1, "X509_NAME_add_entry_by_txt");
	if (!X509_set_issuer_name(x509, name))
		errx(1, "X509_set_issuer_name");
	if (!X509_set_pubkey(x509, pkey))
		errx(1, "X509_set_pubkey");

	/*
	 * The server refuses to use a certificate whose key usage does not
	 * allow signing. Have libcrypto cache the extensions before key usage
	 * is added, so that only the client sees it.
	 */
	if (!X509_sign(x509, pkey, EVP_sha256()))
		errx(1, "X509_sign");
	if (X509_check_purpose(x509, -1, 0) != 1)
		errx(1, "X509_check_purpose");

	if (key_usage != NULL) {
		if ((ext = X509V3_EXT_conf_nid(NULL, NULL, NID_key_usage,
		    key_usage)) == NULL)
			errx(1, "X509V3_EXT_conf_nid");
		if (!X509_add_ext(x509, ext, -1))
			errx(1, "X509_add_ext");
		X509_EXTENSION_free(ext);
		if (!X509_sign(x509, pkey, EVP_sha256()))
			errx(1, "X509_sign");
	}

	return x509;
}

static int
peer_key_usage_test(const struct peer_key_usage_test *test)
{
	SSL_CTX *client_ctx = NULL, *server_ctx = NULL;
	BIO *client_wbio = NULL, *server_wbio = NULL;
	SSL *client = NULL, *server = NULL;
	EVP_PKEY *pkey = NULL;
	X509 *x509 = NULL;
	int connected, i;
	int failed = 1;

	pkey = generate_key(test->pkey_type);
	x509 = self_signed_cert(pkey, test->key_usage);

	if ((client_ctx = SSL_CTX_new(TLS_method())) == NULL)
		errx(1, "client context");
	if ((server_ctx = SSL_CTX_new(TLS_method())) == NULL)
		errx(1, "server context");

	if (!SSL_CTX_set_min_proto_version(client_ctx, test->tls_version))
		goto failure;
	if (!SSL_CTX_set_max_proto_version(client_ctx, test->tls_version))
		goto failure;
	if (test->cipher != NULL) {
		if (!SSL_CTX_set_cipher_list(client_ctx, test->cipher))
			goto failure;
	}

	SSL_CTX_set_dh_auto(server_ctx, 2);
	if (!SSL_CTX_use_certificate(server_ctx, x509))
		goto failure;
	if (!SSL_CTX_use_PrivateKey(server_ctx, pkey))
		goto failure;

	if ((client = SSL_new(client_ctx)) == NULL)
		errx(1, "client ssl");
	if ((server = SSL_new(server_ctx)) == NULL)
		errx(1, "server ssl");

	if ((client_wbio = BIO_new(BIO_s_mem())) == NULL)
		goto failure;
	if (BIO_set_mem_eof_return(client_wbio, -1) <= 0)
		goto failure;
	if ((server_wbio = BIO_new(BIO_s_mem())) == NULL)
		goto failure;
	if (BIO_set_mem_eof_return(server_wbio, -1) <= 0)
		goto failure;

	BIO_up_ref(client_wbio);
	BIO_up_ref(server_wbio);
	SSL_set_bio(client, server_wbio, client_wbio);
	BIO_up_ref(client_wbio);
	BIO_up_ref(server_wbio);
	SSL_set_bio(server, client_wbio, server_wbio);

	for (i = 0; i < 10; i++) {
		if (!SSL_is_init_finished(client))
			SSL_connect(client);
		if (!SSL_is_init_finished(server))
			SSL_accept(server);
	}

	connected = SSL_is_init_finished(client);
	if (connected != test->want_connected) {
		fprintf(stderr, "FAIL: %s: client connected %d, want %d\n",
		    test->desc, connected, test->want_connected);
		ERR_print_errors_fp(stderr);
		goto failure;
	}

	failed = 0;

 failure:
	ERR_clear_error();

	BIO_free(client_wbio);
	BIO_free(server_wbio);

	SSL_free(client);
	SSL_free(server);

	SSL_CTX_free(client_ctx);
	SSL_CTX_free(server_ctx);

	X509_free(x509);
	EVP_PKEY_free(pkey);

	return failed;
}

static int
run_peer_key_usage_tests(void)
{
	size_t i;
	int failed = 0;

	fprintf(stderr, "\n== Testing server certificate key usage... ==\n");

	for (i = 0; i < N_PEER_KEY_USAGE_TESTS; i++)
		failed |= peer_key_usage_test(&peer_key_usage_tests[i]);

	return failed;
}

int
main(int argc, char **argv)
{
	int failed = 0;

	if (argc > 2) {
		fprintf(stderr, "usage: %s [certspath]\n", argv[0]);
		exit(1);
	}
	if (argc == 2)
		certs_path = argv[1];

	failed |= ssl_get_peer_cert_chain_tests();
	failed |= run_peer_key_usage_tests();

	return failed;
}
