#!/bin/sh
set -eu

# Pass a full tiny-crypto-c v3.0.1 source checkout, not its slim Flipper export.
source_root=${1:?usage: scripts/select-tiny-crypto.sh /path/to/tiny-crypto-c-v3.0.1}
python3 "$source_root/tools/select_sources.py" --preset none \
    --define TC_ENABLE_AES=ON \
    --define TC_AES_SBOX_MODE=fast \
    --define TC_AES_ENABLE_CBC_ENCRYPT=ON \
    --define TC_AES_ENABLE_CBC_DECRYPT=ON \
    --define TC_AES_ENABLE_CMAC=ON \
    --define TC_AES_CMAC_GENERATE_WIDTHS=none \
    --define TC_AES_CMAC_GENERATE_ONESHOT_WIDTHS=128 \
    --define TC_AES_CMAC_VERIFY_WIDTHS=none \
    --define TC_ENABLE_DES=ON \
    --define TC_DES_SBOX_MODE=fast \
    --define TC_DES_ENABLE_TDES=ON \
    --define TC_DES_CONTEXT_MAX_KEYS=d40 \
    --define TC_DES_ENABLE_CBC_ENCRYPT=ON \
    --define TC_DES_ENABLE_CBC_DECRYPT=ON \
    --define TC_DES_ENABLE_CMAC=ON \
    --define TC_DES_CMAC_TDEA2_GENERATE_ONESHOT=ON \
    --define TC_ENABLE_SHA1=ON \
    --define TC_SHA1_PUBLIC_ONESHOT=ON \
    --define TC_ENABLE_SHA256=ON \
    --define TC_SHA256_PUBLIC_ONESHOT=ON \
    --output-dir .
