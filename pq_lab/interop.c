// SPDX-License-Identifier: GPL-3.0-only
// Disposable host experiment. Compare the pinned portable code with OpenSSL.
#define _POSIX_C_SOURCE 200809L
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <mbedtls/platform.h>
#include <ml-kem-768.h>
#include <ml-dsa-65.h>
#include "ml-dsa-stream-cache.h"
#define MLD_CONFIG_PARAMETER_SET 65
#define MLD_CONFIG_NAMESPACE_PREFIX canokey_crypto_mldsa65
#define MLD_CONFIG_NO_SUPERCOP
#include <mldsa_native.h>

#define CHECK(test) do { if (!(test)) { \
    fprintf(stderr, "Interop fixture failed at line %d\n", __LINE__); \
    exit(EXIT_FAILURE); \
} } while (0)

enum { SAMPLES = 31, MESSAGE = 320, ARENA = 32768 };
_Static_assert(MLDSA_SIG_BYTES == 3309 && MLDSA_PK_BYTES == 1952, "wrong ML-DSA profile");
_Static_assert(MLKEM768_CIPHERTEXT_BYTES == 1088 && MLKEM768_PUBLIC_KEY_BYTES == 1184,
               "wrong ML-KEM profile");

// Count simultaneous requested payload bytes, excluding headers, alignment,
// caller buffers, stack, static caches and the independent OpenSSL provider.
static size_t live, peak, cap = SIZE_MAX;
static int refused;
enum { ALIGNMENT = 64 };

void *mbedtls_calloc(size_t count, size_t width)
{
    CHECK(width && count && count <= (SIZE_MAX - ALIGNMENT) / width);
    size_t bytes = count * width;
    if (bytes > cap - live) {
        refused = 1;
        return NULL;
    }
    void *base = NULL;
    CHECK(posix_memalign(&base, ALIGNMENT, bytes + ALIGNMENT) == 0);
    *(size_t *)base = bytes;
    live += bytes;
    if (peak < live)
        peak = live;
    return memset((uint8_t *)base + ALIGNMENT, 0, bytes);
}

void mbedtls_free(void *ptr)
{
    if (!ptr)
        return;
    uint8_t *base = (uint8_t *)ptr - ALIGNMENT;
    size_t bytes = *(size_t *)base;
    CHECK(bytes <= live);
    live -= bytes;
    OPENSSL_cleanse(ptr, bytes);
    free(base);
}

// All KEM inputs must be explicitly supplied by the test.
void random_buffer(uint8_t *buf, size_t len)
{
    (void)buf;
    (void)len;
    CHECK(0);
}

struct metric {
    uint64_t ns[SAMPLES];
    size_t bytes;
};
static struct metric kem_key, kem_enc, kem_dec, dsa_key, dsa_sign, dsa_mu, dsa_verify, p256, evp_dsa;

static uint64_t now(void)
{
    struct timespec ts;
    CHECK(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
    return (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

static uint64_t begin(void)
{
    CHECK(!live);
    peak = 0;
    return now();
}

static void end(struct metric *m, int i, uint64_t start)
{
    uint64_t delta = now() - start;
    CHECK(!live && delta > 0);
    if (i >= 0) {
        m->ns[i] = delta;
        if (m->bytes < peak)
            m->bytes = peak;
    }
}

static int order(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static void report(const char *label, struct metric *m)
{
    qsort(m->ns, SAMPLES, sizeof(uint64_t), order);
    printf(",\"%s\":{\"median_ns\":%" PRIu64 ",\"p95_ns\":%" PRIu64
           ",\"wrapper_heap_bytes\":", label, m->ns[SAMPLES / 2],
           m->ns[(95 * SAMPLES + 99) / 100 - 1]);
    if (m == &p256 || m == &evp_dsa)
        printf("null}");
    else
        printf("%zu}", m->bytes);
}

// Fresh provider keys. Derive public material independently from the same
// ephemeral seeds, then cross the implementation boundary in both directions.
static EVP_PKEY *generate(const char *name, uint8_t *seed, size_t n)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, name, NULL);
    EVP_PKEY *key = NULL;
    CHECK(ctx && EVP_PKEY_keygen_init(ctx) > 0 && EVP_PKEY_generate(ctx, &key) > 0);
    EVP_PKEY_CTX_free(ctx);
    size_t used = 0;
    CHECK(EVP_PKEY_get_octet_string_param(key, "seed", seed, n, &used) && used == n);
    return key;
}

static void check_public(EVP_PKEY *key, const uint8_t *pk, size_t n)
{
    uint8_t buf[MLDSA_PK_BYTES];
    size_t used = 0;
    CHECK(EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, buf, sizeof buf, &used));
    CHECK(used == n && !memcmp(buf, pk, n));
}

static void kem_trial(int i)
{
    uint8_t seed[64], coins[32], pk[1184], scratch[1184], ct[1088], ss[32], other[32];
    EVP_PKEY *key = generate("ML-KEM-768", seed, sizeof seed);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    CHECK(ctx && RAND_priv_bytes(coins, sizeof coins) == 1);
    uint64_t t = begin();
    CHECK(ml_kem_768_seed_to_public(pk, seed) == 0);
    end(&kem_key, i, t);
    check_public(key, pk, sizeof pk);

    t = begin();
    CHECK(ml_kem_768_encaps(ct, ss, pk, coins) == 0);
    end(&kem_enc, i, t);
    size_t len = sizeof other;
    CHECK(EVP_PKEY_decapsulate_init(ctx, NULL) > 0);
    CHECK(EVP_PKEY_decapsulate(ctx, other, &len, ct, sizeof ct) > 0);
    CHECK(len == sizeof ss && !CRYPTO_memcmp(ss, other, len));

    size_t size = sizeof ct;
    CHECK(EVP_PKEY_encapsulate_init(ctx, NULL) > 0);
    CHECK(EVP_PKEY_encapsulate(ctx, ct, &size, ss, &len) > 0);
    CHECK(size == sizeof ct && len == sizeof ss);
    t = begin();
    CHECK(ml_kem_768_decaps_seed(other, ct, seed, scratch) == 0);
    end(&kem_dec, i, t);
    CHECK(!memcmp(scratch, pk, sizeof pk) && !CRYPTO_memcmp(ss, other, len));

    // Invalid ciphertext uses implicit rejection. Both sides must produce
    // the same replacement secret and it must differ from the original.
    ct[0] ^= 1;
    CHECK(ml_kem_768_decaps_seed(other, ct, seed, scratch) == 0);
    CHECK(CRYPTO_memcmp(ss, other, sizeof ss));
    CHECK(EVP_PKEY_decapsulate_init(ctx, NULL) > 0);
    CHECK(EVP_PKEY_decapsulate(ctx, ss, &len, ct, sizeof ct) > 0);
    CHECK(len == sizeof ss && !CRYPTO_memcmp(ss, other, len));
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(key);
    OPENSSL_cleanse(seed, sizeof seed);
    OPENSSL_cleanse(coins, sizeof coins);
    OPENSSL_cleanse(ss, sizeof ss);
    OPENSSL_cleanse(other, sizeof other);
}

// The pinned wrapper streams from a cached signature. Exercise the exact
// output path including abort, then reassemble and independently verify it.
static int stream(uint8_t *sig, const uint8_t *message, const uint8_t *seed, const uint8_t *tr,
                  const uint8_t *mu)
{
    mldsa_sign_state_t state = {0};
    memcpy(state.seed, seed, sizeof state.seed);
    size_t pos = 0;
    do {
        size_t space = MLDSA_SIG_BYTES - pos;
        int n = mu ? ml_dsa_65_sign_seed_mu_streaming(sig + pos, space, &state, mu)
                   : ml_dsa_65_sign_seed_streaming(sig + pos, space, &state,
                                                   message, MESSAGE, NULL, 0, tr);
        if (n < 0) {
            ml_dsa_65_sign_streaming_abort(&state);
            CHECK(!mldsa_stream_cache_find(&state));
            OPENSSL_cleanse(&state, sizeof state);
            return -1;
        }
        CHECK(n > 0 && (size_t)n <= MLDSA_SIG_BYTES - pos);
        pos += (size_t)n;
    } while (state.phase);
    CHECK(pos == MLDSA_SIG_BYTES && !mldsa_stream_cache_find(&state));
    OPENSSL_cleanse(&state, sizeof state);
    return 0;
}

static size_t sign_evp(EVP_PKEY *key, const EVP_MD *hash, struct metric *m, int i,
                       const uint8_t *msg, uint8_t *out, size_t size)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    CHECK(ctx);
    uint64_t t = begin();
    CHECK(EVP_DigestSignInit(ctx, NULL, hash, NULL, key) == 1);
    CHECK(EVP_DigestSign(ctx, out, &size, msg, MESSAGE) == 1);
    end(m, i, t);
    EVP_MD_CTX_free(ctx);
    return size;
}

static int verify_evp(EVP_PKEY *key, const EVP_MD *hash, const uint8_t *msg,
                      const uint8_t *sig, size_t size)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    CHECK(ctx && EVP_DigestVerifyInit(ctx, NULL, hash, NULL, key) == 1);
    int rc = EVP_DigestVerify(ctx, sig, size, msg, MESSAGE);
    EVP_MD_CTX_free(ctx);
    return rc;
}

// The PIV wrapper takes mu, whereas the CTAP wrapper takes the message.
// FIPS 204, pure signing with empty context. Include mu construction in timing.
static void sign_mu(uint8_t *out, const uint8_t *msg, const uint8_t *seed, const uint8_t *tr)
{
    uint8_t mu[64], prefix[2] = {0};
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    CHECK(ctx && EVP_DigestInit_ex(ctx, EVP_shake256(), NULL) == 1);
    CHECK(EVP_DigestUpdate(ctx, tr, 64) == 1);
    CHECK(EVP_DigestUpdate(ctx, prefix, sizeof prefix) == 1);
    CHECK(EVP_DigestUpdate(ctx, msg, MESSAGE) == 1);
    CHECK(EVP_DigestFinalXOF(ctx, mu, sizeof mu) == 1);
    EVP_MD_CTX_free(ctx);
    CHECK(stream(out, msg, seed, tr, mu) == 0);
}

static void signature_trial(int i)
{
    uint8_t msg[MESSAGE], seed[32], tr[64], pk[1952], sig[3309], der[72];
    CHECK(RAND_bytes(msg, sizeof msg) == 1);
    EVP_PKEY *ec = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "prime256v1");
    EVP_PKEY *key = generate("ML-DSA-65", seed, sizeof seed);
    CHECK(ec);
    size_t len = sign_evp(ec, EVP_sha256(), &p256, i, msg, der, sizeof der);
    CHECK(verify_evp(ec, EVP_sha256(), msg, der, len) == 1);
    EVP_PKEY_free(ec);

    uint64_t t = begin();
    CHECK(ml_dsa_65_keygen(pk, NULL, tr, seed) == 0);
    end(&dsa_key, i, t);
    check_public(key, pk, sizeof pk);
    t = begin();
    CHECK(stream(sig, msg, seed, tr, NULL) == 0);
    end(&dsa_sign, i, t);
    CHECK(verify_evp(key, NULL, msg, sig, sizeof sig) == 1);
    uint8_t via_mu[MLDSA_SIG_BYTES];
    t = begin();
    sign_mu(via_mu, msg, seed, tr);
    end(&dsa_mu, i, t);
    // This particular wrapper uses deterministic signing.
    CHECK(!memcmp(sig, via_mu, sizeof sig));
    CHECK(verify_evp(key, NULL, msg, via_mu, sizeof via_mu) == 1);
    msg[0] ^= 1;
    CHECK(verify_evp(key, NULL, msg, sig, sizeof sig) == 0);
    msg[0] ^= 1;

    len = sign_evp(key, NULL, &evp_dsa, i, msg, sig, sizeof sig);
    CHECK(len == sizeof sig);
    t = begin();
    CHECK(canokey_crypto_mldsa65_verify(sig, len, msg, sizeof msg, NULL, 0, pk) == 0);
    end(&dsa_verify, i, t);
    msg[0] ^= 1;
    CHECK(canokey_crypto_mldsa65_verify(sig, len, msg, sizeof msg, NULL, 0, pk) == MLD_ERR_FAIL);
    msg[0] ^= 1;

    if (i == 0) {
        // Abort an actual partial stream and require the cache to be reusable.
        mldsa_sign_state_t state = {0};
        memcpy(state.seed, seed, sizeof seed);
        CHECK(ml_dsa_65_sign_seed_streaming(sig, sizeof sig, &state, msg, sizeof msg,
                                           NULL, 0, tr) > 0 && state.phase);
        CHECK(mldsa_stream_cache_find(&state) != NULL);
        ml_dsa_65_sign_streaming_abort(&state);
        CHECK(!live && !state.phase && !mldsa_stream_cache_find(&state));
        OPENSSL_cleanse(&state, sizeof state);

        // Model the current software arena with a payload-only cap.
        cap = ARENA;
        int rc = stream(sig, msg, seed, tr, NULL);
        CHECK(!live && ((refused && rc < 0) || (!refused && rc == 0)));
        cap = SIZE_MAX;
        CHECK(stream(sig, msg, seed, tr, NULL) == 0 && !live);
        CHECK(verify_evp(key, NULL, msg, sig, sizeof sig) == 1);
    }
    EVP_PKEY_free(key);
    OPENSSL_cleanse(seed, sizeof seed);
    OPENSSL_cleanse(tr, sizeof tr);
}

int main(void)
{
    const struct rlimit zero = {0, 0};
    CHECK(setrlimit(RLIMIT_CORE, &zero) == 0 && !getenv("SSLKEYLOGFILE"));
    CHECK(OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL));
    for (int i = -1; i < SAMPLES; ++i) {
        kem_trial(i);
        signature_trial(i);
        CHECK(!live);
    }
    printf("{\"samples\":%d,\"arena_refused\":%d", SAMPLES, refused);
    report("kem_public", &kem_key);
    report("kem_encap", &kem_enc);
    report("kem_decap_seed", &kem_dec);
    report("dsa_public", &dsa_key);
    report("dsa_stream", &dsa_sign);
    report("dsa_mu", &dsa_mu);
    report("dsa_verify", &dsa_verify);
    report("evp_p256", &p256);
    report("evp_mldsa65", &evp_dsa);
    puts("}");
    return EXIT_SUCCESS;
}
