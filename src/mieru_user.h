/* Server-side mieru user discovery: user-hint lookup and authenticated
 * metadata decryption. Pure libc; cryptographic operations are delegated to
 * mieru_key.h and mieru_cipher.h. */
#ifndef MIERU_USER_H
#define MIERU_USER_H

#include <stddef.h>
#include <stdint.h>
#include "mieru_cipher.h"

#define MIERU_USER_KEY_WINDOWS 3
#define MIERU_USER_METADATA_LEN 32

typedef struct {
    /* Upstream User.Name is the external user ID; it is not hash-derived. */
    char     name[MIERU_MAX_USERNAME_LEN + 1];
    /* SHA256(password || 0x00 || name), prepared before table publication. */
    uint8_t  hashed_password[MIERU_SHA256_LEN];
    uint8_t  keys[MIERU_USER_KEY_WINDOWS][MIERU_KEY_LEN];
    uint64_t keys_valid_at;
} mieru_user_t;

typedef struct {
    mieru_user_t *users;
    size_t n;
} mieru_user_table_t;

/* Published user tables must be created with mieru_user_table_new() and
 * populated only with mieru_user_table_add(). Every nonempty username is
 * unique by its complete, case-sensitive byte sequence. Callers must treat
 * users and n as read-only after publication and must not ignore add errors. */
mieru_user_table_t *mieru_user_table_new(const mieru_user_t *initial,
                                         size_t n);
/* Add one identity before publication. Duplicate/invalid names or allocation
 * failure return -1 without changing the table; success returns 0. */
int mieru_user_table_add(
    mieru_user_table_t *t, const char *name,
    const uint8_t hashed_password[MIERU_SHA256_LEN]);
/* Wipe credentials and release a constructed table. NULL-safe. */
void mieru_user_table_free(mieru_user_table_t *t);

/* Return the first user whose hint matches nonce, or NULL when none matches.
 * SECURITY: the public 4-byte hint is compared with memcmp, not in constant
 * time, matching upstream. AEAD authentication remains the identity check. */
mieru_user_t *mieru_user_find_by_hint(mieru_user_table_t *t,
                                      const uint8_t nonce[MIERU_NONCE_LEN]);

/* Authenticate one encrypted metadata unit. Hint matches are tried first; if
 * none authenticates, nonmatching users are tried only when hint_mandatory is
 * false. now is Unix time in seconds and makes lazy key rotation testable.
 * enc_meta is the 32-byte metadata ciphertext followed by its 16-byte tag; the
 * nonce is supplied separately. On success recv_out retains the winning TCP
 * implicit-nonce state. On failure plain_meta and recv_out are unchanged. */
mieru_user_t *mieru_user_try_decrypt_meta(
    mieru_user_table_t *t, int hint_mandatory, uint64_t now,
    const uint8_t nonce[MIERU_NONCE_LEN],
    const uint8_t *enc_meta, size_t len,
    uint8_t plain_meta[MIERU_USER_METADATA_LEN], mieru_cipher_t *recv_out);

/* UDP discovery primitives: same hint/key-window semantics as the TCP API.
 * try_one authenticates exactly one user (all three key windows) against a
 * complete 72-byte nonce||metadata||tag; outputs unchanged on failure.
 * Caller owns ordering and commits source authentication only after dispatch. */
int mieru_user_hint_matches(const mieru_user_t *user,
    const uint8_t nonce[MIERU_NONCE_LEN]);
int mieru_user_try_one(mieru_user_t *user, uint64_t now,
    const uint8_t *wire, size_t len,
    uint8_t plain_meta[MIERU_USER_METADATA_LEN], mieru_cipher_t *recv_out);

#endif /* MIERU_USER_H */
