#include "seos_crypto.h"
#include <string.h>
#include <tiny_crypto/aes.h>
#include <tiny_crypto/des.h>
#include <tiny_crypto/hash.h>

bool seos_crypto_cbc(
    bool aes,
    bool encrypt,
    const uint8_t key[16],
    const uint8_t* iv,
    const uint8_t* input,
    size_t length,
    uint8_t* output) {
    const size_t block = aes ? 16 : 8;
    if(!key || !iv || !input || !output || length % block) return false;
    if(output != input) memmove(output, input, length);
    TC_status status;
    if(aes) {
        struct TC_AES_ctx ctx;
        status = TC_AES_init(&ctx, (TC_bytes){key, 16});
        if(status == TC_OK) status = TC_AES_set_iv(&ctx, (TC_bytes){iv, 16});
        if(status == TC_OK)
            status = encrypt ? TC_AES_CBC_encrypt(&ctx, (TC_buffer){output, length}) :
                               TC_AES_CBC_decrypt(&ctx, (TC_buffer){output, length});
        TC_AES_ctx_clear(&ctx);
    } else {
        struct TC_DES_ctx ctx;
        status = TC_DES_init(&ctx, (TC_bytes){key, 16});
        if(status == TC_OK) status = TC_DES_set_iv(&ctx, (TC_bytes){iv, 8});
        if(status == TC_OK)
            status = encrypt ? TC_DES_CBC_encrypt(&ctx, (TC_buffer){output, length}) :
                               TC_DES_CBC_decrypt(&ctx, (TC_buffer){output, length});
        TC_DES_ctx_clear(&ctx);
    }
    return status == TC_OK;
}

bool seos_crypto_sha1(const uint8_t* input, size_t length, uint8_t output[20]) {
    return TC_SHA1_digest((TC_bytes){input, length}, output) == TC_OK;
}

bool seos_crypto_sha256(const uint8_t* input, size_t length, uint8_t output[32]) {
    return TC_SHA256_digest((TC_bytes){input, length}, output) == TC_OK;
}

bool seos_crypto_cmac_parts(
    bool aes,
    const uint8_t key[16],
    const SeosCryptoPart* parts,
    size_t part_count,
    uint8_t* output) {
    if(!key || !parts || !output) return false;
    TC_status status;
    if(aes) {
        struct TC_AES_CMAC_ctx ctx;
        status = TC_AES_CMAC_init(&ctx, (TC_bytes){key, 16});
        for(size_t i = 0; status == TC_OK && i < part_count; i++) {
            status = TC_AES_CMAC_update(&ctx, (TC_bytes){parts[i].data, parts[i].length});
        }
        if(status == TC_OK) status = TC_AES_CMAC_final(&ctx, (TC_buffer){output, 16});
        TC_AES_CMAC_ctx_clear(&ctx);
    } else {
        struct TC_DES_CMAC_ctx ctx;
        status = TC_DES_CMAC_init(&ctx, (TC_bytes){key, 16});
        for(size_t i = 0; status == TC_OK && i < part_count; i++) {
            status = TC_DES_CMAC_update(&ctx, (TC_bytes){parts[i].data, parts[i].length});
        }
        if(status == TC_OK) status = TC_DES_CMAC_final(&ctx, (TC_buffer){output, 8});
        TC_DES_CMAC_ctx_clear(&ctx);
    }
    return status == TC_OK;
}
