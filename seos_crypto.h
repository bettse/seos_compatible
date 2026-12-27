#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    const uint8_t* data;
    size_t length;
} SeosCryptoPart;

bool seos_crypto_cbc(
    bool aes,
    bool encrypt,
    const uint8_t key[16],
    const uint8_t* iv,
    const uint8_t* input,
    size_t length,
    uint8_t* output);
bool seos_crypto_sha1(const uint8_t* input, size_t length, uint8_t output[20]);
bool seos_crypto_sha256(const uint8_t* input, size_t length, uint8_t output[32]);
bool seos_crypto_cmac_parts(
    bool aes,
    const uint8_t key[16],
    const SeosCryptoPart* parts,
    size_t part_count,
    uint8_t* output);
