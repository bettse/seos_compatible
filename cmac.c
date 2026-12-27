#include "cmac.h"
#include "seos_crypto.h"

bool aes_cmac(uint8_t* key, size_t key_len, uint8_t* message, size_t message_len, uint8_t* out) {
    if(key_len != 16 || !message || !out) return false;
    SeosCryptoPart part = {message, message_len};
    return seos_crypto_cmac_parts(true, key, &part, 1, out);
}

bool des_cmac(uint8_t* key, size_t key_len, uint8_t* message, size_t message_len, uint8_t* out) {
    if(key_len != 16 || !message || !out) return false;
    SeosCryptoPart part = {message, message_len};
    return seos_crypto_cmac_parts(false, key, &part, 1, out);
}
