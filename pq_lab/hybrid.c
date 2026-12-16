// SPDX-License-Identifier: GPL-3.0-only
// Experimental Linux host fixture. No sockets, disk credentials or token access.
#define _POSIX_C_SOURCE 200809L
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/resource.h>
#include <time.h>

#include <openssl/err.h>
#include <openssl/ssl.h>

#define CHECK(test) do { if (!(test)) { \
    fprintf(stderr, "TLS fixture failed at line %d\n", __LINE__); \
    exit(EXIT_FAILURE); \
} } while (0)

enum { SAMPLES = 31 };
static const char host[] = "fixture.invalid";
static const char *const groups[] = {"X25519", "X25519MLKEM768"};

struct measurement {
    uint64_t client_bytes, server_bytes, times[SAMPLES];
};

static uint64_t now(void)
{
    struct timespec ts;
    CHECK(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
    return (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

static SSL_CTX *context(void)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_method());
    CHECK(ctx && SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) == 1);
    CHECK(SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) == 1);
    CHECK(SSL_CTX_set_ciphersuites(ctx, "TLS_AES_128_GCM_SHA256") == 1);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    return ctx;
}

// Keep server authentication identical in both groups. Only key exchange varies.
static void identity(SSL_CTX *client, SSL_CTX *server)
{
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
    X509 *leaf = X509_new();
    CHECK(key && leaf && X509_set_version(leaf, 2));
    CHECK(ASN1_INTEGER_set(X509_get_serialNumber(leaf), 1));
    CHECK(X509_gmtime_adj(X509_getm_notBefore(leaf), -60));
    CHECK(X509_gmtime_adj(X509_getm_notAfter(leaf), 3600));
    X509_NAME *name = X509_NAME_new();
    CHECK(name && X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                             (const unsigned char *)host, -1, -1, 0));
    CHECK(X509_set_subject_name(leaf, name) && X509_set_issuer_name(leaf, name));
    X509_NAME_free(name);
    CHECK(X509_set_pubkey(leaf, key));
    CHECK(X509_sign(leaf, key, NULL) > 0);
    CHECK(SSL_CTX_use_certificate(server, leaf) == 1);
    CHECK(SSL_CTX_use_PrivateKey(server, key) == 1 && SSL_CTX_check_private_key(server));
    CHECK(SSL_CTX_set_num_tickets(server, 0) == 1);
    CHECK(X509_STORE_add_cert(SSL_CTX_get_cert_store(client), leaf));
    SSL_CTX_set_verify(client, SSL_VERIFY_PEER, NULL);
    X509_free(leaf);
    EVP_PKEY_free(key);
}

static void record(SSL *from, SSL *to)
{
    unsigned char msg[] = {0, 1, 2, 0xff}, received[sizeof msg];
    size_t n;
    CHECK(SSL_write_ex(from, msg, sizeof msg, &n) == 1 && n == sizeof msg);
    CHECK(SSL_read_ex(to, received, sizeof received, &n) == 1 && n == sizeof msg);
    CHECK(memcmp(msg, received, n) == 0);
}

static void trial(SSL_CTX *client, SSL_CTX *server, size_t cg, size_t sg,
                  struct measurement *out, size_t index)
{
    SSL *c = SSL_new(client), *s = SSL_new(server);
    BIO *left = NULL, *right = NULL;
    CHECK(c && s && BIO_new_bio_pair(&left, 0, &right, 0));
    SSL_set_bio(c, left, left);
    SSL_set_bio(s, right, right);
    SSL_set_connect_state(c);
    SSL_set_accept_state(s);
    CHECK(SSL_set1_groups_list(c, groups[cg]) == 1);
    CHECK(SSL_set1_groups_list(s, groups[sg]) == 1);

    // Drive both sides. A full flight fits in each BIO pair buffer.
    ERR_clear_error();
    uint64_t start = now();
    int rc = SSL_do_handshake(c);
    CHECK(rc < 0 && SSL_get_error(c, rc) == SSL_ERROR_WANT_READ);
    ERR_clear_error();
    rc = SSL_do_handshake(s);
    if (cg != sg) {
        CHECK(rc <= 0 && SSL_get_error(s, rc) == SSL_ERROR_SSL);
        unsigned long code = ERR_peek_last_error();
        int reason = ERR_GET_REASON(code);
        CHECK(ERR_GET_LIB(code) == ERR_LIB_SSL);
        CHECK(reason == SSL_R_NO_SUITABLE_KEY_SHARE || reason == SSL_R_NO_SHARED_GROUPS);
        CHECK(!SSL_is_init_finished(c) && !SSL_is_init_finished(s));
        ERR_clear_error();
    } else {
        CHECK(rc < 0 && SSL_get_error(s, rc) == SSL_ERROR_WANT_READ);
        CHECK(SSL_do_handshake(c) == 1);
        CHECK(SSL_do_handshake(s) == 1);
        uint64_t elapsed = now() - start;
        CHECK(SSL_version(c) == TLS1_3_VERSION && SSL_version(s) == TLS1_3_VERSION);
        CHECK(!SSL_session_reused(c) && !SSL_session_reused(s));
        CHECK(SSL_get_verify_result(c) == X509_V_OK && SSL_get0_peer_certificate(c));
        CHECK(X509_cmp(SSL_get0_peer_certificate(c), SSL_CTX_get0_certificate(server)) == 0);
        CHECK(SSL_get0_group_name(c) && !strcasecmp(SSL_get0_group_name(c), groups[cg]));
        CHECK(SSL_get0_group_name(s) && !strcasecmp(SSL_get0_group_name(s), groups[sg]));
        uint64_t sent = BIO_number_written(left), reply = BIO_number_written(right);
        CHECK(sent && reply && sent == BIO_number_read(right) && reply == BIO_number_read(left));
        if (index == 0) {
            out->client_bytes = sent;
            out->server_bytes = reply;
        }
        CHECK(sent == out->client_bytes && reply == out->server_bytes);
        record(c, s);
        record(s, c);
        out->times[index] = elapsed;
    }
    SSL_free(c);
    SSL_free(s);
}

static int order(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

int main(void)
{
    const struct rlimit zero = {0, 0};
    CHECK(setrlimit(RLIMIT_CORE, &zero) == 0 && !getenv("SSLKEYLOGFILE"));
    CHECK(OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL));
    SSL_CTX *client = context(), *server = context();
    identity(client, server);
    struct measurement data[2] = {0};
    for (size_t g = 0; g < 2; ++g) {
        trial(client, server, g, g, &data[g], 0); // Warm-up, overwritten below.
        trial(client, server, g, 1 - g, NULL, 0);
    }
    for (size_t i = 0; i < SAMPLES; ++i) {
        for (size_t j = 0; j < 2; ++j) {
            size_t g = (i + j) % 2;
            trial(client, server, g, g, &data[g], i);
        }
    }
    SSL_CTX_free(client);
    SSL_CTX_free(server);
    // Each side keeps its X25519 share. The client adds one ML-KEM-768
    // encapsulation key and the server adds one ciphertext.
    CHECK(data[1].client_bytes == data[0].client_bytes + 1184);
    CHECK(data[1].server_bytes == data[0].server_bytes + 1088);
    printf("{\"samples\":%d,\"mismatch_rejections\":2", SAMPLES);
    for (size_t g = 0; g < 2; ++g) {
        struct measurement *m = &data[g];
        qsort(m->times, SAMPLES, sizeof(uint64_t), order);
        printf(",\"%s\":{\"client_bytes\":%" PRIu64 ",\"server_bytes\":%" PRIu64
               ",\"median_ns\":%" PRIu64 "}", groups[g], m->client_bytes,
               m->server_bytes, m->times[SAMPLES / 2]);
    }
    puts("}");
    return EXIT_SUCCESS;
}
