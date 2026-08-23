/* Tests for server user hint lookup, authenticated fallback, and lazy key
 * rotation. main() returns non-zero on failure. */
#include <stdio.h>
#include <string.h>
#include "vectors/vectors.h"
#include "../src/mieru_user.h"

#include "vectors/key_vectors.c"

static int failures = 0;

static void wipe(void *p, size_t len) {
    volatile uint8_t *vp = (volatile uint8_t *)p;
    while (len--) {
        *vp++ = 0;
    }
}

static void check_bytes(const char *name, const uint8_t *got,
                        const uint8_t *want, size_t len) {
    if (memcmp(got, want, len) != 0) {
        size_t i;
        printf("FAIL %s\n  got  ", name);
        for (i = 0; i < len; i++) printf("%02x", got[i]);
        printf("\n  want ");
        for (i = 0; i < len; i++) printf("%02x", want[i]);
        printf("\n");
        failures++;
    } else {
        printf("ok   %s\n", name);
    }
}

static void check_int(const char *name, int got, int want) {
    if (got != want) {
        printf("FAIL %s: got %d want %d\n", name, got, want);
        failures++;
    } else {
        printf("ok   %s\n", name);
    }
}

static void check_size(const char *name, size_t got, size_t want) {
    if (got != want) {
        printf("FAIL %s: got %zu want %zu\n", name, got, want);
        failures++;
    } else {
        printf("ok   %s\n", name);
    }
}

static void check_u64(const char *name, uint64_t got, uint64_t want) {
    if (got != want) {
        printf("FAIL %s: got %llu want %llu\n", name,
               (unsigned long long)got, (unsigned long long)want);
        failures++;
    } else {
        printf("ok   %s\n", name);
    }
}

static void check_ptr(const char *name, const void *got, const void *want) {
    if (got != want) {
        printf("FAIL %s: got %p want %p\n", name, got, want);
        failures++;
    } else {
        printf("ok   %s\n", name);
    }
}

static mieru_user_table_t *new_vector_user_table(void) {
    mieru_user_t initial[3];
    mieru_user_table_t *table;
    size_t i;

    memset(initial, 0, sizeof(initial));
    for (i = 0; i < 3; i++) {
        size_t name_len = strlen(goldvec_key_vectors[i].username);
        memcpy(initial[i].name, goldvec_key_vectors[i].username, name_len + 1);
        memcpy(initial[i].hashed_password,
               goldvec_key_vectors[i].hashed_password,
               MIERU_SHA256_LEN);
    }
    table = mieru_user_table_new(initial, 3);
    check_int("vector user table constructed", table != NULL, 1);
    wipe(initial, sizeof(initial));
    return table;
}

static void fill_nonce(uint8_t nonce[MIERU_NONCE_LEN], uint8_t seed) {
    size_t i;
    for (i = 0; i < MIERU_NONCE_LEN; i++) {
        nonce[i] = (uint8_t)(seed + 7U * (uint8_t)i);
    }
}

static void set_nonce_hint(const char *username,
                           uint8_t nonce[MIERU_NONCE_LEN]) {
    uint8_t hint[MIERU_HINT_SUFFIX_LEN];
    mieru_cipher_nonce_user_hint(username, nonce, hint);
    memcpy(nonce + MIERU_NONCE_LEN - MIERU_HINT_SUFFIX_LEN,
           hint, MIERU_HINT_SUFFIX_LEN);
    wipe(hint, sizeof(hint));
}

static int nonce_matches_name(const char *username,
                              const uint8_t nonce[MIERU_NONCE_LEN]) {
    uint8_t hint[MIERU_HINT_SUFFIX_LEN];
    int matches;
    mieru_cipher_nonce_user_hint(username, nonce, hint);
    matches = memcmp(hint,
                     nonce + MIERU_NONCE_LEN - MIERU_HINT_SUFFIX_LEN,
                     MIERU_HINT_SUFFIX_LEN) == 0;
    wipe(hint, sizeof(hint));
    return matches;
}

/* Choose a deterministic suffix that is not the hint of any table user. */
static void set_unmatched_hint(const mieru_user_table_t *table,
                               uint8_t nonce[MIERU_NONCE_LEN]) {
    uint32_t candidate;
    for (candidate = 0; ; candidate++) {
        size_t i;
        int matched = 0;
        nonce[20] = (uint8_t)(candidate >> 24);
        nonce[21] = (uint8_t)(candidate >> 16);
        nonce[22] = (uint8_t)(candidate >> 8);
        nonce[23] = (uint8_t)candidate;
        for (i = 0; i < table->n; i++) {
            if (nonce_matches_name(table->users[i].name, nonce)) {
                matched = 1;
                break;
            }
        }
        if (!matched) {
            return;
        }
    }
}

static void decrement_nonce(uint8_t nonce[MIERU_NONCE_LEN]) {
    int i;
    for (i = MIERU_NONCE_LEN - 1; i >= 0; i--) {
        uint8_t before = nonce[i];
        nonce[i]--;
        if (before != 0) {
            break;
        }
    }
}

/* Seal a first metadata ciphertext under an exact caller-provided nonce.
 * Preloading nonce-1 drives the real implicit-nonce encrypt path without
 * depending on its random first-nonce generator. */
static void seal_metadata(const char *username,
                          const uint8_t key[MIERU_KEY_LEN],
                          const uint8_t nonce[MIERU_NONCE_LEN],
                          const uint8_t plain[MIERU_USER_METADATA_LEN],
                          uint8_t enc_meta[MIERU_USER_METADATA_LEN + MIERU_TAG_LEN],
                          size_t *enc_len, mieru_cipher_t *sender) {
    uint8_t previous[MIERU_NONCE_LEN];
    memcpy(previous, nonce, sizeof(previous));
    decrement_nonce(previous);
    check_int("seal init", mieru_cipher_init(sender, key, username), 0);
    memcpy(sender->implicit_nonce, previous, sizeof(previous));
    sender->has_implicit_nonce = 1;
    check_int("seal metadata", mieru_cipher_encrypt(
                  sender, plain, MIERU_USER_METADATA_LEN, enc_meta, enc_len), 0);
    check_size("seal metadata len", *enc_len,
               MIERU_USER_METADATA_LEN + MIERU_TAG_LEN);
    check_bytes("seal exact nonce", sender->implicit_nonce, nonce,
                MIERU_NONCE_LEN);
    wipe(previous, sizeof(previous));
}

static void derive_keys_at(const uint8_t hashed[MIERU_SHA256_LEN], uint64_t now,
                           uint8_t keys[3][MIERU_KEY_LEN]) {
    uint8_t salts[3][MIERU_SHA256_LEN];
    size_t i;
    mieru_time_salts(now, salts);
    for (i = 0; i < 3; i++) {
        mieru_derive_key(hashed, salts[i], keys[i]);
    }
    wipe(salts, sizeof(salts));
}

/* Catches a broken scan, wrong nonce suffix offset, or returning a copy rather
 * than the table's authentication record. */
static void test_find_by_hint(void) {
    mieru_user_table_t *table = new_vector_user_table();
    mieru_user_table_t *empty = mieru_user_table_new(NULL, 0);
    uint8_t nonce[MIERU_NONCE_LEN];

    check_int("empty user table constructed", empty != NULL, 1);
    if (table == NULL || empty == NULL) {
        mieru_user_table_free(table);
        mieru_user_table_free(empty);
        return;
    }
    fill_nonce(nonce, 0x21);
    set_nonce_hint("bob", nonce);
    check_ptr("find hint bob",
              mieru_user_find_by_hint(table, nonce), &table->users[1]);
    check_ptr("find in empty table", mieru_user_find_by_hint(empty, nonce),
              NULL);

    set_unmatched_hint(table, nonce);
    check_ptr("find unmatched hint",
              mieru_user_find_by_hint(table, nonce), NULL);
    mieru_user_table_free(table);
    mieru_user_table_free(empty);
    wipe(nonce, sizeof(nonce));
}

/* Catches treating a hint as authentication, bypassing mandatory policy, or
 * omitting the authenticated full-table fallback when hints are optional. */
static void test_mandatory_hint_and_optional_fallback(void) {
    mieru_user_table_t *table = new_vector_user_table();
    const uint64_t now = goldvec_key_unix_time;
    uint8_t nonce[MIERU_NONCE_LEN];
    uint8_t plain[MIERU_USER_METADATA_LEN];
    uint8_t enc_meta[MIERU_USER_METADATA_LEN + MIERU_TAG_LEN];
    size_t enc_len = 0;
    uint8_t got[MIERU_USER_METADATA_LEN];
    uint8_t got_before[MIERU_USER_METADATA_LEN];
    mieru_cipher_t sender;
    mieru_cipher_t recv;
    mieru_cipher_t recv_before;
    size_t i;

    if (table == NULL) return;
    for (i = 0; i < sizeof(plain); i++) plain[i] = (uint8_t)(0x80U + i);
    fill_nonce(nonce, 0x31);
    set_unmatched_hint(table, nonce);
    seal_metadata("alice", goldvec_key_vectors[0].keys[1], nonce, plain,
                  enc_meta, &enc_len, &sender);

    memset(got, 0xA5, sizeof(got));
    memcpy(got_before, got, sizeof(got));
    memset(&recv, 0x5A, sizeof(recv));
    memcpy(&recv_before, &recv, sizeof(recv));
    check_ptr("mandatory unmatched hint rejected",
              mieru_user_try_decrypt_meta(table, 1, now, nonce,
                                          enc_meta, enc_len, got, &recv),
              NULL);
    check_bytes("mandatory reject plaintext untouched", got, got_before,
                sizeof(got));
    check_bytes("mandatory reject cipher untouched", (const uint8_t *)&recv,
                (const uint8_t *)&recv_before, sizeof(recv));

    check_ptr("optional unmatched hint fallback",
              mieru_user_try_decrypt_meta(table, 0, now, nonce,
                                          enc_meta, enc_len, got, &recv),
              &table->users[0]);
    check_bytes("optional fallback plaintext", got, plain, sizeof(plain));
    check_bytes("optional fallback recv nonce", recv.implicit_nonce, nonce,
                MIERU_NONCE_LEN);
    check_int("optional fallback recv has nonce", recv.has_implicit_nonce, 1);
    check_int("optional fallback recv username",
              strcmp(recv.username, "alice"), 0);

    mieru_user_table_free(table);
    wipe(nonce, sizeof(nonce));
    wipe(plain, sizeof(plain));
    wipe(enc_meta, sizeof(enc_meta));
    wipe(got, sizeof(got));
    wipe(got_before, sizeof(got_before));
    wipe(&recv_before, sizeof(recv_before));
    mieru_cipher_clean(&sender);
    mieru_cipher_clean(&recv);
}

/* Catches returning a hint match without AEAD authentication and verifies that
 * the installed receive cipher advances from the authenticated first nonce. */
static void test_hint_authenticates_and_initializes_recv(void) {
    mieru_user_table_t *table = new_vector_user_table();
    const uint64_t now = goldvec_key_unix_time;
    uint8_t nonce[MIERU_NONCE_LEN];
    uint8_t plain[MIERU_USER_METADATA_LEN];
    uint8_t enc_meta[MIERU_USER_METADATA_LEN + MIERU_TAG_LEN];
    size_t enc_len = 0;
    uint8_t got[MIERU_USER_METADATA_LEN];
    uint8_t got_before[MIERU_USER_METADATA_LEN];
    mieru_cipher_t sender;
    mieru_cipher_t recv;
    mieru_cipher_t recv_before;
    static const uint8_t next_plain[] = "next encrypted segment";
    uint8_t next_enc[sizeof(next_plain) + MIERU_TAG_LEN];
    size_t next_enc_len = 0;
    uint8_t next_got[sizeof(next_plain)];
    size_t next_got_len = 0;
    size_t i;

    if (table == NULL) return;
    for (i = 0; i < sizeof(plain); i++) plain[i] = (uint8_t)i;
    fill_nonce(nonce, 0x41);
    set_nonce_hint("alice", nonce);
    seal_metadata("alice", goldvec_key_vectors[0].keys[1], nonce, plain,
                  enc_meta, &enc_len, &sender);

    check_ptr("hinted alice authenticated",
              mieru_user_try_decrypt_meta(table, 1, now, nonce,
                                          enc_meta, enc_len, got, &recv),
              &table->users[0]);
    check_bytes("hinted alice plaintext", got, plain, sizeof(plain));

    check_int("next segment encrypt",
              mieru_cipher_encrypt(&sender, next_plain, sizeof(next_plain),
                                   next_enc, &next_enc_len), 0);
    check_int("next segment decrypt",
              mieru_cipher_decrypt(&recv, next_enc, next_enc_len,
                                   next_got, &next_got_len), 0);
    check_size("next segment plaintext len", next_got_len,
               sizeof(next_plain));
    check_bytes("next segment plaintext", next_got, next_plain,
                sizeof(next_plain));

    /* A valid hint with a bad tag must fail without committing either output. */
    enc_meta[enc_len - 1] ^= 0x80;
    memset(got, 0xA5, sizeof(got));
    memcpy(got_before, got, sizeof(got));
    memcpy(&recv_before, &recv, sizeof(recv));
    check_ptr("hint is not authentication",
              mieru_user_try_decrypt_meta(table, 1, now, nonce,
                                          enc_meta, enc_len, got, &recv),
              NULL);
    check_bytes("bad tag plaintext untouched", got, got_before, sizeof(got));
    check_bytes("bad tag cipher untouched", (const uint8_t *)&recv,
                (const uint8_t *)&recv_before, sizeof(recv));

    mieru_user_table_free(table);
    wipe(nonce, sizeof(nonce));
    wipe(plain, sizeof(plain));
    wipe(enc_meta, sizeof(enc_meta));
    wipe(got, sizeof(got));
    wipe(got_before, sizeof(got_before));
    wipe(&recv_before, sizeof(recv_before));
    wipe(next_enc, sizeof(next_enc));
    wipe(next_got, sizeof(next_got));
    mieru_cipher_clean(&sender);
    mieru_cipher_clean(&recv);
}

/* Catches case-folded username comparison in construction or hint lookup.
 * Alice's credential must not authenticate a lowercase alice ciphertext. */
static void test_username_is_case_sensitive(void) {
    mieru_user_t initial;
    mieru_user_table_t *table;
    uint8_t nonce[MIERU_NONCE_LEN];
    uint8_t plain[MIERU_USER_METADATA_LEN] = {0};
    uint8_t enc_meta[MIERU_USER_METADATA_LEN + MIERU_TAG_LEN];
    size_t enc_len = 0;
    uint8_t got[MIERU_USER_METADATA_LEN];
    uint8_t got_before[MIERU_USER_METADATA_LEN];
    mieru_cipher_t sender;
    mieru_cipher_t recv;
    mieru_cipher_t recv_before;
    uint8_t seed = 0x49;

    memset(&initial, 0, sizeof(initial));
    memcpy(initial.name, "Alice", sizeof("Alice"));
    mieru_hash_password("Alice", goldvec_key_vectors[0].password,
                        initial.hashed_password);
    table = mieru_user_table_new(&initial, 1);
    check_int("case-sensitive table constructed", table != NULL, 1);
    if (table == NULL) {
        wipe(&initial, sizeof(initial));
        return;
    }

    do {
        fill_nonce(nonce, seed++);
        set_nonce_hint("alice", nonce);
    } while (nonce_matches_name("Alice", nonce));
    check_ptr("Alice does not match alice hint",
              mieru_user_find_by_hint(table, nonce), NULL);
    seal_metadata("alice", goldvec_key_vectors[0].keys[1], nonce, plain,
                  enc_meta, &enc_len, &sender);
    memset(got, 0xA5, sizeof(got));
    memcpy(got_before, got, sizeof(got));
    memset(&recv, 0x5A, sizeof(recv));
    memcpy(&recv_before, &recv, sizeof(recv));
    check_ptr("Alice cannot authenticate alice credential",
              mieru_user_try_decrypt_meta(
                  table, 0, goldvec_key_unix_time, nonce, enc_meta, enc_len,
                  got, &recv),
              NULL);
    check_bytes("case reject plaintext untouched", got, got_before,
                sizeof(got));
    check_bytes("case reject cipher untouched", (const uint8_t *)&recv,
                (const uint8_t *)&recv_before, sizeof(recv));
    check_int("case-distinct username add accepted",
              mieru_user_table_add(
                  table, "alice", goldvec_key_vectors[0].hashed_password),
              0);
    check_size("case-distinct usernames coexist", table->n, 2);

    mieru_user_table_free(table);
    wipe(&initial, sizeof(initial));
    wipe(nonce, sizeof(nonce));
    wipe(plain, sizeof(plain));
    wipe(enc_meta, sizeof(enc_meta));
    wipe(got, sizeof(got));
    wipe(got_before, sizeof(got_before));
    wipe(&recv, sizeof(recv));
    wipe(&recv_before, sizeof(recv_before));
    mieru_cipher_clean(&sender);
}

/* Catches publishing duplicate identities and retaining a rotated credential
 * after a same-name add fails. The accepted old record remains authoritative. */
static void test_duplicate_username_rejected_atomically(void) {
    mieru_user_t initial[2];
    mieru_user_table_t *duplicate;
    mieru_user_table_t *table;
    uint8_t new_keys[3][MIERU_KEY_LEN];
    uint8_t nonce[MIERU_NONCE_LEN];
    uint8_t plain[MIERU_USER_METADATA_LEN] = {0};
    uint8_t enc_meta[MIERU_USER_METADATA_LEN + MIERU_TAG_LEN];
    size_t enc_len = 0;
    uint8_t got[MIERU_USER_METADATA_LEN];
    uint8_t got_before[MIERU_USER_METADATA_LEN];
    mieru_cipher_t sender;
    mieru_cipher_t recv;
    mieru_cipher_t recv_before;

    memset(initial, 0, sizeof(initial));
    memcpy(initial[0].name, "alice", sizeof("alice"));
    memcpy(initial[1].name, "alice", sizeof("alice"));
    memcpy(initial[0].hashed_password,
           goldvec_key_vectors[0].hashed_password, MIERU_SHA256_LEN);
    mieru_hash_password("alice", "rotated credential",
                        initial[1].hashed_password);

    duplicate = mieru_user_table_new(initial, 2);
    check_ptr("duplicate username construction rejected", duplicate, NULL);
    mieru_user_table_free(duplicate);

    table = mieru_user_table_new(initial, 1);
    check_int("old credential table constructed", table != NULL, 1);
    if (table == NULL) {
        wipe(initial, sizeof(initial));
        return;
    }
    check_int("same-name rotated credential rejected",
              mieru_user_table_add(table, "alice",
                                   initial[1].hashed_password),
              -1);
    check_size("duplicate add keeps table size", table->n, 1);
    check_bytes("duplicate add keeps old credential",
                table->users[0].hashed_password,
                goldvec_key_vectors[0].hashed_password, MIERU_SHA256_LEN);

    fill_nonce(nonce, 0xA1);
    set_nonce_hint("alice", nonce);
    seal_metadata("alice", goldvec_key_vectors[0].keys[1], nonce, plain,
                  enc_meta, &enc_len, &sender);
    check_ptr("old credential still authenticates",
              mieru_user_try_decrypt_meta(
                  table, 1, goldvec_key_unix_time, nonce, enc_meta, enc_len,
                  got, &recv),
              &table->users[0]);
    mieru_cipher_clean(&sender);
    mieru_cipher_clean(&recv);

    derive_keys_at(initial[1].hashed_password, goldvec_key_unix_time, new_keys);
    fill_nonce(nonce, 0xB1);
    set_nonce_hint("alice", nonce);
    seal_metadata("alice", new_keys[1], nonce, plain,
                  enc_meta, &enc_len, &sender);
    memset(got, 0xA5, sizeof(got));
    memcpy(got_before, got, sizeof(got));
    memset(&recv, 0x5A, sizeof(recv));
    memcpy(&recv_before, &recv, sizeof(recv));
    check_ptr("rejected new credential cannot authenticate",
              mieru_user_try_decrypt_meta(
                  table, 1, goldvec_key_unix_time, nonce, enc_meta, enc_len,
                  got, &recv),
              NULL);
    check_bytes("new credential reject plaintext untouched", got, got_before,
                sizeof(got));
    check_bytes("new credential reject cipher untouched",
                (const uint8_t *)&recv, (const uint8_t *)&recv_before,
                sizeof(recv));

    mieru_user_table_free(table);
    wipe(initial, sizeof(initial));
    wipe(new_keys, sizeof(new_keys));
    wipe(nonce, sizeof(nonce));
    wipe(plain, sizeof(plain));
    wipe(enc_meta, sizeof(enc_meta));
    wipe(got, sizeof(got));
    wipe(got_before, sizeof(got_before));
    wipe(&recv_before, sizeof(recv_before));
    mieru_cipher_clean(&sender);
    mieru_cipher_clean(&recv);
}

/* Catches fallback-before-hint ordering: with a shared credential, the hinted
 * identity must win even when a nonmatching user appears first in the table. */
static void test_hint_precedes_shared_credential_fallback(void) {
    mieru_user_t initial[2];
    mieru_user_table_t *table;
    uint8_t nonce[MIERU_NONCE_LEN];
    uint8_t plain[MIERU_USER_METADATA_LEN] = {0};
    uint8_t enc_meta[MIERU_USER_METADATA_LEN + MIERU_TAG_LEN];
    size_t enc_len = 0;
    uint8_t got[MIERU_USER_METADATA_LEN];
    mieru_cipher_t sender;
    mieru_cipher_t recv;

    memset(initial, 0, sizeof(initial));
    memcpy(initial[0].name, "bob", sizeof("bob"));
    memcpy(initial[1].name, "alice", sizeof("alice"));
    memcpy(initial[0].hashed_password, goldvec_key_vectors[0].hashed_password,
           MIERU_SHA256_LEN);
    memcpy(initial[1].hashed_password, goldvec_key_vectors[0].hashed_password,
           MIERU_SHA256_LEN);
    table = mieru_user_table_new(initial, 2);
    check_int("shared credential table constructed", table != NULL, 1);
    if (table == NULL) {
        wipe(initial, sizeof(initial));
        return;
    }
    fill_nonce(nonce, 0x51);
    set_nonce_hint("alice", nonce);
    seal_metadata("alice", goldvec_key_vectors[0].keys[1], nonce, plain,
                  enc_meta, &enc_len, &sender);

    check_ptr("hint identity precedes shared credential",
              mieru_user_try_decrypt_meta(table, 0, goldvec_key_unix_time,
                                          nonce, enc_meta, enc_len, got, &recv),
              &table->users[1]);
    check_int("shared credential selected username",
              strcmp(recv.username, "alice"), 0);

    mieru_user_table_free(table);
    wipe(initial, sizeof(initial));
    wipe(nonce, sizeof(nonce));
    wipe(plain, sizeof(plain));
    wipe(enc_meta, sizeof(enc_meta));
    wipe(got, sizeof(got));
    mieru_cipher_clean(&sender);
    mieru_cipher_clean(&recv);
}

/* Catches stale key caching at the Go Round(2min) half-interval boundary.
 * keys_valid_at is the rounded epoch, not merely the last call time. */
static void test_lazy_key_rotation(void) {
    mieru_user_t initial;
    mieru_user_table_t *table;
    mieru_user_t *user;
    const uint64_t before = 1756000019ULL; /* mod 120 == 59 */
    const uint64_t after = 1756000020ULL;  /* mod 120 == 60, rounds up */
    const uint64_t after_epoch = 1756000080ULL;
    uint8_t nonce[MIERU_NONCE_LEN];
    uint8_t plain[MIERU_USER_METADATA_LEN] = {0};
    uint8_t enc_meta[MIERU_USER_METADATA_LEN + MIERU_TAG_LEN];
    size_t enc_len = 0;
    uint8_t got[MIERU_USER_METADATA_LEN];
    uint8_t after_keys[3][MIERU_KEY_LEN];
    mieru_cipher_t sender;
    mieru_cipher_t recv;
    size_t i;

    memset(&initial, 0, sizeof(initial));
    memcpy(initial.name, "alice", sizeof("alice"));
    memcpy(initial.hashed_password, goldvec_key_vectors[0].hashed_password,
           MIERU_SHA256_LEN);
    table = mieru_user_table_new(&initial, 1);
    check_int("rotation table constructed", table != NULL, 1);
    if (table == NULL) {
        wipe(&initial, sizeof(initial));
        return;
    }
    user = &table->users[0];

    fill_nonce(nonce, 0x61);
    set_nonce_hint("alice", nonce);
    seal_metadata("alice", goldvec_key_vectors[0].keys[1], nonce, plain,
                  enc_meta, &enc_len, &sender);
    check_ptr("before boundary decrypt",
              mieru_user_try_decrypt_meta(table, 1, before, nonce,
                                          enc_meta, enc_len, got, &recv),
              user);
    check_u64("before boundary key epoch", user->keys_valid_at,
              goldvec_key_unix_time_rounded);
    for (i = 0; i < 3; i++) {
        char name[96];
        snprintf(name, sizeof(name), "before boundary keys[%zu]", i);
        check_bytes(name, user->keys[i], goldvec_key_vectors[0].keys[i],
                    MIERU_KEY_LEN);
    }
    mieru_cipher_clean(&sender);
    mieru_cipher_clean(&recv);

    derive_keys_at(user->hashed_password, after, after_keys);
    fill_nonce(nonce, 0x71);
    set_nonce_hint("alice", nonce);
    seal_metadata("alice", after_keys[1], nonce, plain,
                  enc_meta, &enc_len, &sender);
    check_ptr("after boundary decrypt",
              mieru_user_try_decrypt_meta(table, 1, after, nonce,
                                          enc_meta, enc_len, got, &recv),
              user);
    check_u64("after boundary key epoch", user->keys_valid_at, after_epoch);
    for (i = 0; i < 3; i++) {
        char name[96];
        snprintf(name, sizeof(name), "after boundary keys[%zu]", i);
        check_bytes(name, user->keys[i], after_keys[i], MIERU_KEY_LEN);
    }

    mieru_user_table_free(table);
    wipe(&initial, sizeof(initial));
    wipe(nonce, sizeof(nonce));
    wipe(plain, sizeof(plain));
    wipe(enc_meta, sizeof(enc_meta));
    wipe(got, sizeof(got));
    wipe(after_keys, sizeof(after_keys));
    mieru_cipher_clean(&sender);
    mieru_cipher_clean(&recv);
}

/* Catches accepting a non-metadata ciphertext length or partially installing
 * output state on a rejected unit. */
static void test_rejects_wrong_metadata_length(void) {
    mieru_user_table_t *table = new_vector_user_table();
    uint8_t nonce[MIERU_NONCE_LEN];
    uint8_t enc_meta[MIERU_USER_METADATA_LEN + MIERU_TAG_LEN] = {0};
    uint8_t got[MIERU_USER_METADATA_LEN];
    uint8_t got_before[MIERU_USER_METADATA_LEN];
    mieru_cipher_t recv;
    mieru_cipher_t recv_before;

    if (table == NULL) return;
    fill_nonce(nonce, 0x81);
    set_nonce_hint("alice", nonce);
    memset(got, 0xA5, sizeof(got));
    memcpy(got_before, got, sizeof(got));
    memset(&recv, 0x5A, sizeof(recv));
    memcpy(&recv_before, &recv, sizeof(recv));

    check_ptr("short metadata rejected",
              mieru_user_try_decrypt_meta(
                  table, 0, goldvec_key_unix_time, nonce, enc_meta,
                  sizeof(enc_meta) - 1, got, &recv),
              NULL);
    check_bytes("short metadata plaintext untouched", got, got_before,
                sizeof(got));
    check_bytes("short metadata cipher untouched", (const uint8_t *)&recv,
                (const uint8_t *)&recv_before, sizeof(recv));

    mieru_user_table_free(table);
    wipe(nonce, sizeof(nonce));
    wipe(enc_meta, sizeof(enc_meta));
    wipe(got, sizeof(got));
    wipe(got_before, sizeof(got_before));
    wipe(&recv, sizeof(recv));
    wipe(&recv_before, sizeof(recv_before));
}

int main(void) {
    test_find_by_hint();
    test_mandatory_hint_and_optional_fallback();
    test_hint_authenticates_and_initializes_recv();
    test_username_is_case_sensitive();
    test_duplicate_username_rejected_atomically();
    test_hint_precedes_shared_credential_fallback();
    test_lazy_key_rotation();
    test_rejects_wrong_metadata_length();

    if (failures) {
        printf("%d test(s) FAILED\n", failures);
        return 1;
    }
    printf("all tests passed\n");
    return 0;
}
