/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "forward.h"

typedef enum LuksTokenType {
        LUKS_TOKEN_TPM2,
        LUKS_TOKEN_FIDO2,
        LUKS_TOKEN_PKCS11,
        _LUKS_TOKEN_TYPE_MAX,
        _LUKS_TOKEN_TYPE_INVALID = -EINVAL,
} LuksTokenType;

char* cryptsetup_make_bindname(const char *volume, LuksTokenType token_type);
int cryptsetup_discover_key(
                const char *key_file,
                const char *volume,
                LuksTokenType token_type,
                struct iovec *ret_key_data);
