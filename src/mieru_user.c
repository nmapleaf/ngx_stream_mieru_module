/* Server-side mieru user discovery: hint-first authentication with optional
 * full-table fallback and lazily refreshed three-window keys. */
#include <stdlib.h>
#include <string.h>
#include "mieru_user.h"

#define MIERU_ENCRYPTED_METADATA_LEN \
    (MIERU_USER_METADATA_LEN + MIERU_TAG_LEN)

static void mieru_wipe(void *p, size_t len) {
    volatile uint8_t *vp = (volatile uint8_t *)p;
    while (len--) {
        *vp++ = 0;
    }
}

static int valid_user_name(const mieru_user_t *user) {
    const char *end = memchr(user->name, '\0', sizeof(user->name));
    return end != NULL && end != user->name;
}

int mieru_user_table_add(
    mieru_user_table_t *t, const char *name,
    const uint8_t hashed_password[MIERU_SHA256_LEN]) {
    mieru_user_t candidate;
    mieru_user_t *grown;
    size_t name_len;
    size_t new_count;
    size_t i;

    if (t == NULL || name == NULL || hashed_password == NULL ||
        (t->n != 0 && t->users == NULL)) {
        return -1;
    }
    name_len = strlen(name);
    if (name_len == 0 || name_len > MIERU_MAX_USERNAME_LEN) {
        return -1;
    }
    for (i = 0; i < t->n; i++) {
        const char *end = memchr(t->users[i].name, '\0',
                                 sizeof(t->users[i].name));
        size_t existing_len;

        if (end == NULL || end == t->users[i].name) {
            return -1;
        }
        existing_len = (size_t)(end - t->users[i].name);
        if (existing_len == name_len &&
            memcmp(t->users[i].name, name, name_len) == 0) {
            return -1;
        }
    }
    if (t->n >= SIZE_MAX / sizeof(*t->users)) {
        return -1;
    }

    memset(&candidate, 0, sizeof(candidate));
    memcpy(candidate.name, name, name_len + 1);
    memcpy(candidate.hashed_password, hashed_password, MIERU_SHA256_LEN);
    new_count = t->n + 1;
    grown = realloc(t->users, new_count * sizeof(*grown));
    if (grown == NULL) {
        mieru_wipe(&candidate, sizeof(candidate));
        return -1;
    }
    t->users = grown;
    t->users[t->n] = candidate;
    t->n = new_count;
    mieru_wipe(&candidate, sizeof(candidate));
    return 0;
}

mieru_user_table_t *mieru_user_table_new(const mieru_user_t *initial,
                                         size_t n) {
    mieru_user_table_t *t;
    size_t i;

    if (n != 0 && initial == NULL) {
        return NULL;
    }
    t = calloc(1, sizeof(*t));
    if (t == NULL) {
        return NULL;
    }
    for (i = 0; i < n; i++) {
        if (!valid_user_name(&initial[i]) ||
            mieru_user_table_add(t, initial[i].name,
                                 initial[i].hashed_password) != 0) {
            mieru_user_table_free(t);
            return NULL;
        }
    }
    return t;
}

void mieru_user_table_free(mieru_user_table_t *t) {
    if (t == NULL) {
        return;
    }
    if (t->users != NULL) {
        mieru_wipe(t->users, t->n * sizeof(*t->users));
        free(t->users);
    }
    mieru_wipe(t, sizeof(*t));
    free(t);
}

static int user_hint_matches(const mieru_user_t *user,
                             const uint8_t nonce[MIERU_NONCE_LEN]) {
    uint8_t hint[MIERU_HINT_SUFFIX_LEN];
    int matches;

    if (!valid_user_name(user)) {
        return 0;
    }
    mieru_cipher_nonce_user_hint(user->name, nonce, hint);
    matches = memcmp(hint,
                     nonce + MIERU_NONCE_LEN - MIERU_HINT_SUFFIX_LEN,
                     MIERU_HINT_SUFFIX_LEN) == 0;
    mieru_wipe(hint, sizeof(hint));
    return matches;
}

static uint64_t key_epoch(uint64_t now) {
    uint64_t remainder;
    uint64_t rounded;

    if (now > MIERU_MAX_GO_UNIX_SEC) {
        now = MIERU_MAX_GO_UNIX_SEC;
    }
    remainder = now % MIERU_KEY_REFRESH_SEC;
    rounded = now - remainder;
    if (remainder >= MIERU_KEY_REFRESH_SEC / 2) {
        rounded += MIERU_KEY_REFRESH_SEC;
    }
    return rounded;
}

static int keys_are_zero(const mieru_user_t *user) {
    const uint8_t *p = &user->keys[0][0];
    size_t i;
    uint8_t any = 0;
    for (i = 0; i < sizeof(user->keys); i++) {
        any |= p[i];
    }
    return any == 0;
}

static void refresh_user_keys(mieru_user_t *user, uint64_t now) {
    uint64_t epoch = key_epoch(now);
    uint8_t salts[MIERU_USER_KEY_WINDOWS][MIERU_SHA256_LEN];
    uint8_t keys[MIERU_USER_KEY_WINDOWS][MIERU_KEY_LEN];
    size_t i;

    if (user->keys_valid_at == epoch && !keys_are_zero(user)) {
        return;
    }
    mieru_time_salts(now, salts);
    for (i = 0; i < MIERU_USER_KEY_WINDOWS; i++) {
        mieru_derive_key(user->hashed_password, salts[i], keys[i]);
    }
    memcpy(user->keys, keys, sizeof(keys));
    user->keys_valid_at = epoch;
    mieru_wipe(salts, sizeof(salts));
    mieru_wipe(keys, sizeof(keys));
}

static int try_user(mieru_user_t *user, uint64_t now,
                    const uint8_t wire[MIERU_NONCE_LEN +
                                       MIERU_ENCRYPTED_METADATA_LEN],
                    uint8_t plain_meta[MIERU_USER_METADATA_LEN],
                    mieru_cipher_t *recv_out) {
    size_t i;

    if (!valid_user_name(user)) {
        return 0;
    }
    refresh_user_keys(user, now);
    for (i = 0; i < MIERU_USER_KEY_WINDOWS; i++) {
        mieru_cipher_t trial;
        uint8_t trial_plain[MIERU_USER_METADATA_LEN];
        size_t trial_len = 0;
        int rc;

        memset(&trial, 0, sizeof(trial));
        if (mieru_cipher_init(&trial, user->keys[i], user->name) != 0) {
            mieru_cipher_clean(&trial);
            return 0;
        }
        rc = mieru_cipher_decrypt(&trial, wire,
                                  MIERU_NONCE_LEN +
                                      MIERU_ENCRYPTED_METADATA_LEN,
                                  trial_plain, &trial_len);
        if (rc == 0 && trial_len == MIERU_USER_METADATA_LEN) {
            memcpy(plain_meta, trial_plain, MIERU_USER_METADATA_LEN);
            *recv_out = trial;
            mieru_wipe(trial_plain, sizeof(trial_plain));
            mieru_cipher_clean(&trial);
            return 1;
        }
        mieru_wipe(trial_plain, sizeof(trial_plain));
        mieru_cipher_clean(&trial);
    }
    return 0;
}

int mieru_user_hint_matches(const mieru_user_t *user,
                            const uint8_t nonce[MIERU_NONCE_LEN]) {
    return user && nonce && user_hint_matches(user, nonce);
}

int mieru_user_try_one(mieru_user_t *user, uint64_t now,
    const uint8_t *wire, size_t len,
    uint8_t plain_meta[MIERU_USER_METADATA_LEN], mieru_cipher_t *recv_out) {
    if (!user || !wire || !plain_meta || !recv_out ||
        len != MIERU_NONCE_LEN + MIERU_ENCRYPTED_METADATA_LEN) return 0;
    return try_user(user, now, wire, plain_meta, recv_out);
}

mieru_user_t *mieru_user_find_by_hint(mieru_user_table_t *t,
                                      const uint8_t nonce[MIERU_NONCE_LEN]) {
    size_t i;

    if (t == NULL || nonce == NULL || (t->n != 0 && t->users == NULL)) {
        return NULL;
    }
    for (i = 0; i < t->n; i++) {
        if (user_hint_matches(&t->users[i], nonce)) {
            return &t->users[i];
        }
    }
    return NULL;
}

mieru_user_t *mieru_user_try_decrypt_meta(
    mieru_user_table_t *t, int hint_mandatory, uint64_t now,
    const uint8_t nonce[MIERU_NONCE_LEN],
    const uint8_t *enc_meta, size_t len,
    uint8_t plain_meta[MIERU_USER_METADATA_LEN], mieru_cipher_t *recv_out) {
    uint8_t wire[MIERU_NONCE_LEN + MIERU_ENCRYPTED_METADATA_LEN];
    size_t i;

    if (t == NULL || nonce == NULL || enc_meta == NULL || plain_meta == NULL ||
        recv_out == NULL || len != MIERU_ENCRYPTED_METADATA_LEN ||
        (t->n != 0 && t->users == NULL)) {
        return NULL;
    }
    memcpy(wire, nonce, MIERU_NONCE_LEN);
    memcpy(wire + MIERU_NONCE_LEN, enc_meta, len);

    /* Preserve identity semantics when credentials are shared: every hint
     * match has precedence over every nonmatching fallback candidate. */
    for (i = 0; i < t->n; i++) {
        if (user_hint_matches(&t->users[i], nonce) &&
            try_user(&t->users[i], now, wire, plain_meta, recv_out)) {
            mieru_wipe(wire, sizeof(wire));
            return &t->users[i];
        }
    }
    if (hint_mandatory) {
        mieru_wipe(wire, sizeof(wire));
        return NULL;
    }

    for (i = 0; i < t->n; i++) {
        if (!user_hint_matches(&t->users[i], nonce) &&
            try_user(&t->users[i], now, wire, plain_meta, recv_out)) {
            mieru_wipe(wire, sizeof(wire));
            return &t->users[i];
        }
    }
    mieru_wipe(wire, sizeof(wire));
    return NULL;
}
