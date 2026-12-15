/* Host-only AES tests for the pinned Pico Keys Mbed TLS implementation. */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "mbedtls/aes.h"
#include "mbedtls/gcm.h"

#if defined(MBEDTLS_AES_ALT) || defined(MBEDTLS_GCM_ALT)
#error Software AES and GCM are required for these checks
#endif

#define CHECK(test) do { if (!(test)) { fprintf(stderr, "KAT failed at line %d\n", __LINE__); exit(1); } } while (0)

static void hex(unsigned char *out, size_t n, const char *input) {
    CHECK(strlen(input) == 2 * n);
    for (size_t i = 0; i < n; ++i) {
        CHECK(sscanf(input + 2*i, "%2hhx", out + i) == 1);
    }
}

#define BYTES(name, value) unsigned char name[(sizeof(value)-1)/2]; hex(name, sizeof(name), value)

static void ecb192(void) {
    /* FIPS 197, Appendix C.2 */
    BYTES(key, "000102030405060708090a0b0c0d0e0f1011121314151617");
    BYTES(plain, "00112233445566778899aabbccddeeff");
    BYTES(expected, "dda97ca4864cdfe06eaf70a0ec0d7191");
    unsigned char buf[16];
    mbedtls_aes_context ctx;
    mbedtls_aes_init(&ctx);
    CHECK(mbedtls_aes_setkey_enc(&ctx, key, sizeof(key)*8) == 0);
    CHECK(mbedtls_aes_crypt_ecb(&ctx, MBEDTLS_AES_ENCRYPT, plain, buf) == 0);
    CHECK(memcmp(buf, expected, sizeof(buf)) == 0);
    CHECK(mbedtls_aes_setkey_dec(&ctx, key, sizeof(key)*8) == 0);
    CHECK(mbedtls_aes_crypt_ecb(&ctx, MBEDTLS_AES_DECRYPT, expected, buf) == 0);
    CHECK(memcmp(buf, plain, sizeof(buf)) == 0);
    mbedtls_aes_free(&ctx);
    puts("PASS AES-192 ECB known block, encrypt and decrypt");
}

static void gcm256(void) {
    /* AES-GCM test case 16, 96-bit IV, 160-bit AAD, 480-bit message. */
    BYTES(key, "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
    BYTES(iv, "cafebabefacedbaddecaf888");
    BYTES(aad, "feedfacedeadbeeffeedfacedeadbeefabaddad2");
    BYTES(plain, "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                 "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39");
    BYTES(cipher, "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
                  "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662");
    BYTES(tag, "76fc6ece0f4e1768cddf8853bb2d551b");
    unsigned char output[sizeof(plain)], got_tag[sizeof(tag)];
    mbedtls_gcm_context ctx;
    mbedtls_gcm_init(&ctx);
    CHECK(mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key, sizeof(key)*8) == 0);
    CHECK(mbedtls_gcm_crypt_and_tag(&ctx, MBEDTLS_GCM_ENCRYPT, sizeof(plain), iv, sizeof(iv),
                                    aad, sizeof(aad), plain, output, sizeof(got_tag), got_tag) == 0);
    CHECK(memcmp(output, cipher, sizeof(cipher)) == 0);
    CHECK(memcmp(got_tag, tag, sizeof(tag)) == 0);
    unsigned char *changes[] = {NULL, aad, tag, cipher, iv};
    for (size_t i = 0; i < sizeof(changes)/sizeof(*changes); ++i) {
        if (changes[i]) *changes[i] ^= 1;
        int ret = mbedtls_gcm_auth_decrypt(&ctx, sizeof(cipher), iv, sizeof(iv), aad,
                                           sizeof(aad), tag, sizeof(tag), cipher, output);
        if (!changes[i]) {
            CHECK(ret == 0 && memcmp(output, plain, sizeof(plain)) == 0);
        } else {
            CHECK(ret == MBEDTLS_ERR_GCM_AUTH_FAILED);
            *changes[i] ^= 1;
        }
    }
    mbedtls_gcm_free(&ctx);
    puts("PASS AES-256 GCM known ciphertext, AAD and tag, authenticated decryption, four tamper failures");
}

int main(void) {
    ecb192();
    gcm256();
    return 0;
}
