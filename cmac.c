#include "cmac.h"
#include <tiny_crypto/aes.h>
#include <tiny_crypto/des.h>

bool aes_cmac(uint8_t* key, size_t key_len, uint8_t* message, size_t message_len, uint8_t* out) {
    if(key_len != 16 || !out) return false;
    return TC_AES_CMAC(
               (TC_bytes){key, key_len}, (TC_bytes){message, message_len}, (TC_buffer){out, 16}) ==
           TC_OK;
}

bool des_cmac(uint8_t* key, size_t key_len, uint8_t* message, size_t message_len, uint8_t* out) {
    if(key_len != 16 || !out) return false;
    return TC_DES_CMAC(
               (TC_bytes){key, key_len}, (TC_bytes){message, message_len}, (TC_buffer){out, 8}) ==
           TC_OK;
}
