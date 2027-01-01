/* mieru segment metadata, low-entropy body codec, and padding generation.
 * Semantics match mieru v3.36 pkg/protocol. This header and implementation use
 * libc only and never include nginx headers. */
#ifndef MIERU_SEGMENT_H
#define MIERU_SEGMENT_H

#include <stddef.h>
#include <stdint.h>

#define MIERU_METADATA_LEN             32
#define MIERU_MAX_PAYLOAD              32768
#define MIERU_MAX_PAYLOAD_LE32         32764
#define MIERU_MAX_SESSION_OPEN_PAYLOAD 1024
#define MIERU_MAX_PADDING_LEN          255

typedef enum {
    MIERU_PROTOCOL_CLOSE_CONN_REQUEST              = 0,
    MIERU_PROTOCOL_CLOSE_CONN_RESPONSE             = 1,
    MIERU_PROTOCOL_OPEN_SESSION_REQUEST            = 2,
    MIERU_PROTOCOL_OPEN_SESSION_RESPONSE           = 3,
    MIERU_PROTOCOL_CLOSE_SESSION_REQUEST           = 4,
    MIERU_PROTOCOL_CLOSE_SESSION_RESPONSE          = 5,
    MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER           = 6,
    MIERU_PROTOCOL_DATA_SERVER_TO_CLIENT           = 7,
    MIERU_PROTOCOL_ACK_CLIENT_TO_SERVER            = 8,
    MIERU_PROTOCOL_ACK_SERVER_TO_CLIENT            = 9,
    MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER_LOW_ENTROPY = 10,
    MIERU_PROTOCOL_DATA_SERVER_TO_CLIENT_LOW_ENTROPY = 11
} mieru_protocol_type_t;

typedef struct {
    uint8_t protocol;
    uint32_t timestamp_min;
    uint32_t session_id;
    uint32_t seq;
    uint8_t status_code;
    uint16_t payload_len;
    uint8_t suffix_len;
} mieru_session_meta_t;

typedef struct {
    uint8_t protocol;
    uint8_t low_entropy_mode;
    uint32_t timestamp_min;
    uint32_t session_id;
    uint32_t seq;
    uint32_t unack_seq;
    uint16_t window_size;
    uint8_t fragment;
    uint8_t prefix_len;
    uint16_t payload_len;
    uint8_t suffix_len;
    uint32_t le_mask;
    uint16_t le_extracted_len;
    uint8_t le_mask_rotation;
} mieru_data_meta_t;

/* Marshal always emits 32 bytes and zeroes reserved/type-inapplicable fields.
 * The caller supplies timestamp_min in the structure. */
void mieru_session_meta_marshal(const mieru_session_meta_t *m,
                                uint8_t out[MIERU_METADATA_LEN]);
void mieru_data_meta_marshal(const mieru_data_meta_t *m,
                             uint8_t out[MIERU_METADATA_LEN]);

/* Unmarshal returns 0 on success or -1 on invalid protocol, timestamp, length,
 * or low-entropy parameters. The accepted timestamp interval is inclusive:
 * |now_min - timestamp_min| <= 1. On error, the output structure is unchanged. */
int mieru_session_meta_unmarshal(const uint8_t in[MIERU_METADATA_LEN],
                                 uint32_t now_min,
                                 mieru_session_meta_t *m);
int mieru_data_meta_unmarshal(const uint8_t in[MIERU_METADATA_LEN],
                              uint32_t now_min,
                              mieru_data_meta_t *m);

/* Low-entropy operates on the AEAD ciphertext body only. The 16-byte tag is
 * not encoded and is carried immediately after the encoded body by the caller.
 * outlen is assigned only on success. mode 1..4 means 4..7 source bytes per
 * 8-byte encoded chunk; pad_bit must be 0 or 1. */
int mieru_low_entropy_encode(uint8_t mode, uint32_t half_mask,
                             uint8_t rotation, uint8_t pad_bit,
                             const uint8_t *in, size_t inlen,
                             uint8_t *out, size_t *outlen);
int mieru_low_entropy_decode(const mieru_data_meta_t *m,
                             const uint8_t *in, size_t inlen,
                             uint8_t *out, size_t *outlen);

/* 供 UDP usession 复用: encoded plaintext-body length and UDP fragment
 * capacity. mode must be 1..4; encoded_len is unchanged on failure.
 * No encoding or allocation occurs. mtu includes the 88-byte overhead. */
int mieru_low_entropy_encoded_len(size_t extracted_len, uint8_t mode,
                                  size_t *encoded_len);
int mieru_low_entropy_fragment_size(int mtu, uint8_t mode);

/* 供 UDP 低熵发送复用: fresh camouflage half-mask (16/20/24/28 one-bits).
 * Reuses the padding RNG's unbiased bounded draws. Output unchanged on error. */
int mieru_low_entropy_new_mask(uint8_t mode, uint32_t *mask);

/* Stable rng values matching pkg/rng.FixedIntV and FixedIntVH for mieru
 * AppVersion 3.36.0. NULL hint is treated as the empty string. */
int mieru_fixed_int_v(int n, const char *hint);
int mieru_fixed_int_vh(int n);
/* FixedIntV / FixedIntVH with an explicit AppVersion string instead of the
 * compiled-in legacy MIERU_FIXED_INT_VERSION (traffic pattern uses 3.41.0). */
int mieru_fixed_int_v_ver(int n, const char *hint, const char *version);
int mieru_fixed_int_vh_ver(int n, const char *version);
/* Upstream pkg/rng.FixedInt: SHA256(hint) (no version separator), first byte
 * masked with 0x7F, big-endian uint32 mod n. n <= 0 returns 0; NULL hint is
 * the empty string. */
int mieru_fixed_int(int n, const char *hint);

/* Generate 0..min(maxlen,255) bytes. prefer_ascii selects the upstream-style
 * ASCII strategy. Its minimum printable run is host/version-stable at
 * 24 + mieru_fixed_int_vh(17), capped by maxlen; otherwise random binary
 * padding is generated. */
size_t mieru_padding_generate(uint8_t *out, size_t maxlen, int prefer_ascii);

#endif /* MIERU_SEGMENT_H */
