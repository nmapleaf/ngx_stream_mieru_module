/* mieru traffic pattern (nonce / padding / low-entropy) core configuration.
 * Aligned with upstream enfein/mieru v3.41.0 with commit e8d3469 deprecating
 * LOW_ENTROPY_MODE_56 (normalized to 48) and without protocol v4's
 * LOW_ENTROPY_MODE_ASCII. Pure C + libc; never include nginx headers. */
#ifndef MIERU_TRAFFIC_PATTERN_H
#define MIERU_TRAFFIC_PATTERN_H

#include <stddef.h>
#include <stdint.h>

#define MIERU_TP_MAX_PADDING_LEN          255
#define MIERU_TP_MAX_NONCE_PREFIX_LEN     12
#define MIERU_TP_MAX_CUSTOM_HEX_ITEMS     32

typedef enum {
    MIERU_NONCE_TYPE_RANDOM = 0,
    MIERU_NONCE_TYPE_PRINTABLE = 1,
    MIERU_NONCE_TYPE_PRINTABLE_SUBSET = 2,
    MIERU_NONCE_TYPE_FIXED = 3
} mieru_nonce_type_t;

typedef enum {
    MIERU_LOW_ENTROPY_MODE_OFF = 0,
    MIERU_LOW_ENTROPY_MODE_32 = 1,
    MIERU_LOW_ENTROPY_MODE_40 = 2,
    MIERU_LOW_ENTROPY_MODE_48 = 3,
    MIERU_LOW_ENTROPY_MODE_56 = 4,
    MIERU_LOW_ENTROPY_MODE_ASCII = 5
} mieru_low_entropy_mode_t;

typedef struct {
    uint8_t bytes[MIERU_TP_MAX_NONCE_PREFIX_LEN];
    uint8_t len;
} mieru_nonce_prefix_t;

typedef struct {
    int has_seed;
    int32_t seed;
    int has_unlock_all;
    int unlock_all;

    struct {
        int has_type;
        int32_t type;
        int has_apply_to_all_udp;
        int apply_to_all_udp;
        int has_min_len;
        int32_t min_len;
        int has_max_len;
        int32_t max_len;
        size_t n_custom_prefixes;
        mieru_nonce_prefix_t custom_prefixes[MIERU_TP_MAX_CUSTOM_HEX_ITEMS];
    } nonce;

    struct {
        int has_max_middle_len;
        int32_t max_middle_len;
        int has_max_end_len;
        int32_t max_end_len;
    } padding;

    struct {
        int has_mode;
        int32_t mode;
        int has_mask_rotation;
        int32_t mask_rotation;
    } low_entropy;
} mieru_traffic_pattern_raw_t;

/* Pure value structure; safe to copy and embed in value-owned structs. */
typedef struct {
    uint8_t enabled; /* 0 = disabled legacy defaults; 1 = resolved pattern */
    uint8_t nonce_type;
    uint8_t nonce_apply_to_all_udp;
    uint8_t nonce_min_len;
    uint8_t nonce_max_len;
    size_t nonce_n_fixed;
    mieru_nonce_prefix_t nonce_fixed[MIERU_TP_MAX_CUSTOM_HEX_ITEMS];
    uint8_t max_middle_padding_len;
    uint8_t max_end_padding_len;
    uint8_t low_entropy_enabled;
    uint8_t low_entropy_mode;
    uint8_t low_entropy_mask_rotation;
} mieru_traffic_pattern_t;

void mieru_traffic_pattern_init_default(mieru_traffic_pattern_t *tp);

/* Decode unprefixed hex into at most 12 bytes. Empty string is valid (len=0).
 * Returns 0 on success or -1 on invalid input; out is unchanged on failure. */
int mieru_nonce_pattern_decode_hex(const char *hex, size_t hex_len,
                                   mieru_nonce_prefix_t *out);

/* Validate raw configuration; returns 0 or -1 (message in errbuf if given). */
int mieru_traffic_pattern_validate(const mieru_traffic_pattern_raw_t *raw,
                                   char *errbuf, size_t errlen);

/* Resolve implicit fields deterministically from seed. Returns 0 or -1;
 * out is unchanged on failure. */
int mieru_traffic_pattern_resolve(const mieru_traffic_pattern_raw_t *raw,
                                  mieru_traffic_pattern_t *out,
                                  char *errbuf, size_t errlen);

/* Validate an already-resolved / effective traffic pattern value. */
int mieru_traffic_pattern_validate_effective(const mieru_traffic_pattern_t *tp);

/* Strict standard Base64 + protobuf wire decode of appctl.TrafficPattern.
 * On success writes raw config and *tcp_fragment_enabled (when non-NULL, set
 * to whether TCPFragment.enable was true). On failure returns -1 and leaves
 * both outputs unchanged. */
int mieru_traffic_pattern_decode_base64(const char *b64, size_t b64_len,
                                        mieru_traffic_pattern_raw_t *out,
                                        int *tcp_fragment_enabled,
                                        char *errbuf, size_t errlen);

#endif /* MIERU_TRAFFIC_PATTERN_H */
