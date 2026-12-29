/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <stdio.h>

#include "alloc-util.h"
#include "cryptsetup-keyfile.h"
#include "fileio.h"
#include "iovec-util.h"
#include "log.h"
#include "path-util.h"
#include "random-util.h"
#include "string-table.h"
#include "string-util.h"
#include "strv.h"

static const char* const luks_token_type_table[_LUKS_TOKEN_TYPE_MAX] = {
        [LUKS_TOKEN_TPM2]   = "tpm2",
        [LUKS_TOKEN_FIDO2]  = "fido2",
        [LUKS_TOKEN_PKCS11] = "pkcs11",
};

DEFINE_PRIVATE_STRING_TABLE_LOOKUP_TO_STRING(luks_token_type, LuksTokenType);

char* cryptsetup_make_bindname(const char *volume, LuksTokenType token_type) {
        const char *token_type_name = luks_token_type_to_string(token_type), *suffix;
        char *bindname;
        int r;

        switch (token_type) {

        case LUKS_TOKEN_FIDO2:
                suffix = "-salt";
                break;

        default:
                suffix = NULL;
        }

        r = asprintf(&bindname,
                     "@%" PRIx64"/cryptsetup%s%s%s/%s",
                     random_u64(),
                     token_type_name ? "-" : "",
                     strempty(token_type_name),
                     strempty(suffix),
                     volume);
        if (r < 0)
                return NULL;

        return bindname;
}

int cryptsetup_discover_key(
                const char *key_file,
                const char *volume,
                LuksTokenType token_type,
                struct iovec *ret_key_data) {

        _cleanup_free_ char *bindname = NULL;
        const char *token_type_name;
        int r;

        assert(key_file);
        assert(volume);
        assert(ret_key_data);

        bindname = cryptsetup_make_bindname(volume, token_type);
        if (!bindname)
                return log_oom();

        /* If a key file is not explicitly specified, search for a key in a well defined search path, and load it. */
        FOREACH_STRING(i, "/etc/cryptsetup-keys.d", "/run/cryptsetup-keys.d") {
                _cleanup_free_ char *joined = NULL;

                joined = path_join(i, key_file);
                if (!joined)
                        return log_oom();

                r = read_full_file_full(
                                AT_FDCWD, joined, UINT64_MAX, SIZE_MAX,
                                READ_FULL_FILE_SECURE|READ_FULL_FILE_WARN_WORLD_READABLE|READ_FULL_FILE_CONNECT_SOCKET,
                                bindname,
                                (char**) &ret_key_data->iov_base, &ret_key_data->iov_len);
                if (r == -E2BIG) {
                        log_warning_errno(r, "Key file '%s' too large, ignoring.", key_file);
                        continue;
                }
                if (r == -ENOENT)
                        continue;
                if (r < 0)
                        return log_error_errno(r, "Failed to load key file '%s': %m", key_file);

                token_type_name = luks_token_type_to_string(token_type);
                if (token_type_name)
                        log_debug("Automatically discovered encrypted key for volume '%s' (token type: %s).", volume, token_type_name);
                else
                        log_debug("Automatically discovered key for volume '%s'.", volume);

                return 1;
        }

        /* File not found, report by returning an empty key, but not failing */
        *ret_key_data = IOVEC_MAKE(NULL, 0);
        return 0;
}
