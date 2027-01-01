/* mieru v3.36 metadata, low-entropy body codec, and padding generation.
 * Ground truth: pkg/protocol/metadata.go, low_entropy.go, padding.go, and
 * pkg/rng/rng.go. libc only; no nginx headers. */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "mieru_segment.h"
#include "mieru_sha256.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define MIERU_LOW_ENTROPY_CHUNK_LEN       8U
#define MIERU_RECOMMENDED_ASCII_BASE      24U
#define MIERU_FIXED_INT_VERSION           "3.36.0"
#ifdef HOST_NAME_MAX
#define MIERU_HOSTNAME_BUFFER_LEN         (HOST_NAME_MAX + 1)
#else
#define MIERU_HOSTNAME_BUFFER_LEN         (_POSIX_HOST_NAME_MAX + 1)
#endif

static uint16_t load_u16be(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t load_u32be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

int mieru_fixed_int(int n, const char *hint) {
    mieru_sha256_ctx_t ctx;
    uint8_t digest[MIERU_SHA256_LEN];
    uint32_t value;

    if (n <= 0) {
        return 0;
    }
    if (hint == NULL) {
        hint = "";
    }
    mieru_sha256_init(&ctx);
    mieru_sha256_update(&ctx, (const uint8_t *)hint, strlen(hint));
    mieru_sha256_final(&ctx, digest);
    digest[0] &= UINT8_C(0x7f);
    value = load_u32be(digest);
    memset(digest, 0, sizeof(digest));
    return (int)(value % (uint32_t)n);
}

int mieru_fixed_int_v_ver(int n, const char *hint, const char *version) {
    static const uint8_t separator = (uint8_t)' ';
    mieru_sha256_ctx_t ctx;
    uint8_t digest[MIERU_SHA256_LEN];
    uint32_t value;

    if (n <= 0) {
        return 0;
    }
    if (hint == NULL) {
        hint = "";
    }
    if (version == NULL) {
        version = "";
    }
    mieru_sha256_init(&ctx);
    mieru_sha256_update(&ctx, (const uint8_t *)hint, strlen(hint));
    mieru_sha256_update(&ctx, &separator, 1);
    mieru_sha256_update(&ctx, (const uint8_t *)version, strlen(version));
    mieru_sha256_final(&ctx, digest);
    digest[0] &= UINT8_C(0x7f);
    value = load_u32be(digest);
    memset(digest, 0, sizeof(digest));
    return (int)(value % (uint32_t)n);
}

int mieru_fixed_int_v(int n, const char *hint) {
    return mieru_fixed_int_v_ver(n, hint, MIERU_FIXED_INT_VERSION);
}

int mieru_fixed_int_vh_ver(int n, const char *version) {
    char hostname[MIERU_HOSTNAME_BUFFER_LEN] = {0};

    if (gethostname(hostname, sizeof(hostname)) != 0) {
        hostname[0] = '\0';
    }
    return mieru_fixed_int_v_ver(n, hostname, version);
}

int mieru_fixed_int_vh(int n) {
    return mieru_fixed_int_vh_ver(n, MIERU_FIXED_INT_VERSION);
}

static uint64_t load_u64be(const uint8_t *p) {
    uint64_t v = 0;
    size_t i;
    for (i = 0; i < 8; i++) {
        v = (v << 8) | (uint64_t)p[i];
    }
    return v;
}

static void store_u16be(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void store_u32be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static void store_u64be(uint8_t *p, uint64_t v) {
    size_t i;
    for (i = 0; i < 8; i++) {
        p[7 - i] = (uint8_t)v;
        v >>= 8;
    }
}

static int timestamp_valid(uint32_t now_min, uint32_t timestamp_min) {
    if (now_min >= timestamp_min) {
        return now_min - timestamp_min <= 1;
    }
    return timestamp_min - now_min <= 1;
}

static int is_session_protocol(uint8_t protocol) {
    return protocol >= MIERU_PROTOCOL_OPEN_SESSION_REQUEST &&
           protocol <= MIERU_PROTOCOL_CLOSE_SESSION_RESPONSE;
}

static int is_data_ack_protocol(uint8_t protocol) {
    return protocol >= MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER &&
           protocol <= MIERU_PROTOCOL_DATA_SERVER_TO_CLIENT_LOW_ENTROPY;
}

static int is_low_entropy_protocol(uint8_t protocol) {
    return protocol == MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER_LOW_ENTROPY ||
           protocol == MIERU_PROTOCOL_DATA_SERVER_TO_CLIENT_LOW_ENTROPY;
}

void mieru_session_meta_marshal(const mieru_session_meta_t *m,
                                uint8_t out[MIERU_METADATA_LEN]) {
    if (m == NULL || out == NULL) {
        return;
    }
    memset(out, 0, MIERU_METADATA_LEN);
    out[0] = m->protocol;
    store_u32be(out + 2, m->timestamp_min);
    store_u32be(out + 6, m->session_id);
    store_u32be(out + 10, m->seq);
    out[14] = m->status_code;
    store_u16be(out + 15, m->payload_len);
    out[17] = m->suffix_len;
}

int mieru_session_meta_unmarshal(const uint8_t in[MIERU_METADATA_LEN],
                                 uint32_t now_min,
                                 mieru_session_meta_t *m) {
    mieru_session_meta_t decoded;
    uint32_t timestamp_min;
    uint16_t payload_len;

    if (in == NULL || m == NULL) {
        return -1;
    }
    if (!is_session_protocol(in[0])) {
        return -1;
    }
    timestamp_min = load_u32be(in + 2);
    if (!timestamp_valid(now_min, timestamp_min)) {
        return -1;
    }
    payload_len = load_u16be(in + 15);
    if (payload_len > MIERU_MAX_SESSION_OPEN_PAYLOAD) {
        return -1;
    }

    memset(&decoded, 0, sizeof(decoded));
    decoded.protocol = in[0];
    decoded.timestamp_min = timestamp_min;
    decoded.session_id = load_u32be(in + 6);
    decoded.seq = load_u32be(in + 10);
    decoded.status_code = in[14];
    decoded.payload_len = payload_len;
    decoded.suffix_len = in[17];
    *m = decoded;
    return 0;
}

void mieru_data_meta_marshal(const mieru_data_meta_t *m,
                             uint8_t out[MIERU_METADATA_LEN]) {
    int low_entropy;

    if (m == NULL || out == NULL) {
        return;
    }
    memset(out, 0, MIERU_METADATA_LEN);
    low_entropy = is_low_entropy_protocol(m->protocol);
    out[0] = m->protocol;
    if (low_entropy) {
        out[1] = m->low_entropy_mode;
    }
    store_u32be(out + 2, m->timestamp_min);
    store_u32be(out + 6, m->session_id);
    store_u32be(out + 10, m->seq);
    store_u32be(out + 14, m->unack_seq);
    store_u16be(out + 18, m->window_size);
    out[20] = m->fragment;
    out[21] = m->prefix_len;
    store_u16be(out + 22, m->payload_len);
    out[24] = m->suffix_len;
    if (low_entropy) {
        store_u32be(out + 25, m->le_mask);
        store_u16be(out + 29, m->le_extracted_len);
        out[31] = m->le_mask_rotation;
    }
}

typedef struct {
    size_t source_bytes_per_chunk;
    unsigned half_mask_ones;
} low_entropy_params_t;

static int low_entropy_params(uint8_t mode, low_entropy_params_t *params) {
    if (params == NULL) {
        return -1;
    }
    switch (mode) {
    case 1:
        params->source_bytes_per_chunk = 4;
        params->half_mask_ones = 16;
        return 0;
    case 2:
        params->source_bytes_per_chunk = 5;
        params->half_mask_ones = 20;
        return 0;
    case 3:
        params->source_bytes_per_chunk = 6;
        params->half_mask_ones = 24;
        return 0;
    case 4:
        params->source_bytes_per_chunk = 7;
        params->half_mask_ones = 28;
        return 0;
    default:
        return -1;
    }
}

static unsigned popcount32(uint32_t v) {
    unsigned count = 0;
    while (v != 0) {
        v &= v - 1;
        count++;
    }
    return count;
}

static int low_entropy_rotation_valid(uint8_t rotation) {
    if (rotation == 0 || rotation <= 15) {
        return 1;
    }
    return rotation <= 240 && rotation % 16 == 0;
}

int mieru_low_entropy_fragment_size(int mtu, uint8_t mode) {
    low_entropy_params_t params;
    if (mtu <= 88 || low_entropy_params(mode, &params) != 0) return -1;
    size_t chunks = (size_t)(mtu - 88) / MIERU_LOW_ENTROPY_CHUNK_LEN;
    if (chunks == 0 || chunks > UINT16_MAX / MIERU_LOW_ENTROPY_CHUNK_LEN)
        return -1;
    return (int)(chunks * params.source_bytes_per_chunk);
}

static int low_entropy_codec_params_valid(uint8_t mode, uint32_t half_mask,
                                          uint8_t rotation,
                                          low_entropy_params_t *params) {
    if (low_entropy_params(mode, params) != 0) {
        return 0;
    }
    if (popcount32(half_mask) != params->half_mask_ones) {
        return 0;
    }
    return low_entropy_rotation_valid(rotation);
}

/* Mirrors lowEntropyEncodedPayloadLen, with zero admitted for metadata
 * validation because validateLowEntropyDataAckMetadata explicitly allows the
 * (extracted=0,payload=0) pair before invoking the codec. */
int mieru_low_entropy_encoded_len(size_t extracted_len, uint8_t mode,
                                   size_t *encoded_len) {
    low_entropy_params_t params;
    size_t chunks;

    if (encoded_len == NULL || low_entropy_params(mode, &params) != 0 ||
        extracted_len > MIERU_MAX_PAYLOAD) {
        return -1;
    }
    if (extracted_len == 0) {
        *encoded_len = 0;
        return 0;
    }
    chunks = extracted_len / params.source_bytes_per_chunk;
    if (extracted_len % params.source_bytes_per_chunk != 0) {
        chunks++;
    }
    if (chunks > UINT16_MAX / MIERU_LOW_ENTROPY_CHUNK_LEN) {
        return -1;
    }
    *encoded_len = chunks * MIERU_LOW_ENTROPY_CHUNK_LEN;
    return 0;
}

static int low_entropy_metadata_valid(const mieru_data_meta_t *m) {
    low_entropy_params_t params;
    size_t expected_len;

    if (m == NULL || !is_low_entropy_protocol(m->protocol) ||
        m->le_extracted_len > MIERU_MAX_PAYLOAD ||
        m->payload_len % MIERU_LOW_ENTROPY_CHUNK_LEN != 0 ||
        !low_entropy_codec_params_valid(m->low_entropy_mode, m->le_mask,
                                        m->le_mask_rotation, &params)) {
        return 0;
    }
    if (m->le_extracted_len == 0) {
        return m->payload_len == 0;
    }
    if (mieru_low_entropy_encoded_len(m->le_extracted_len, m->low_entropy_mode,
                                &expected_len) != 0) {
        return 0;
    }
    return expected_len == m->payload_len;
}

int mieru_data_meta_unmarshal(const uint8_t in[MIERU_METADATA_LEN],
                              uint32_t now_min,
                              mieru_data_meta_t *m) {
    mieru_data_meta_t decoded;
    uint32_t timestamp_min;

    if (in == NULL || m == NULL || !is_data_ack_protocol(in[0])) {
        return -1;
    }
    timestamp_min = load_u32be(in + 2);
    if (!timestamp_valid(now_min, timestamp_min)) {
        return -1;
    }

    memset(&decoded, 0, sizeof(decoded));
    decoded.protocol = in[0];
    decoded.timestamp_min = timestamp_min;
    decoded.session_id = load_u32be(in + 6);
    decoded.seq = load_u32be(in + 10);
    decoded.unack_seq = load_u32be(in + 14);
    decoded.window_size = load_u16be(in + 18);
    decoded.fragment = in[20];
    decoded.prefix_len = in[21];
    decoded.payload_len = load_u16be(in + 22);
    decoded.suffix_len = in[24];
    if (is_low_entropy_protocol(decoded.protocol)) {
        decoded.low_entropy_mode = in[1];
        decoded.le_mask = load_u32be(in + 25);
        decoded.le_extracted_len = load_u16be(in + 29);
        decoded.le_mask_rotation = in[31];
        if (!low_entropy_metadata_valid(&decoded)) {
            return -1;
        }
    }

    *m = decoded;
    return 0;
}

static uint64_t rotate_left64(uint64_t value, unsigned shift) {
    shift &= 63U;
    if (shift == 0) {
        return value;
    }
    return (value << shift) | (value >> (64U - shift));
}

static uint64_t rotate_right64(uint64_t value, unsigned shift) {
    shift &= 63U;
    if (shift == 0) {
        return value;
    }
    return (value >> shift) | (value << (64U - shift));
}

static uint64_t low_entropy_chunk_mask(uint64_t initial_mask,
                                       uint8_t rotation,
                                       size_t chunk_index) {
    unsigned shift;

    if (rotation == 0 || chunk_index == 0) {
        return initial_mask;
    }
    if (rotation <= 15) {
        shift = (unsigned)(((chunk_index & 63U) * rotation) & 63U);
        return rotate_right64(initial_mask, shift);
    }
    shift = (unsigned)(((chunk_index & 63U) * (rotation / 16U)) & 63U);
    return rotate_left64(initial_mask, shift);
}

static uint64_t pdep64(uint64_t value, uint64_t mask) {
    uint64_t result = 0;
    uint64_t source_bit = 1;

    while (mask != 0) {
        uint64_t mask_bit = mask & (UINT64_C(0) - mask);
        if ((value & source_bit) != 0) {
            result |= mask_bit;
        }
        mask &= mask - 1;
        source_bit <<= 1;
    }
    return result;
}

static uint64_t pext64(uint64_t value, uint64_t mask) {
    uint64_t result = 0;
    uint64_t result_bit = 1;

    while (mask != 0) {
        uint64_t mask_bit = mask & (UINT64_C(0) - mask);
        if ((value & mask_bit) != 0) {
            result |= result_bit;
        }
        mask &= mask - 1;
        result_bit <<= 1;
    }
    return result;
}

static uint64_t low_bits(unsigned count) {
    if (count >= 64) {
        return UINT64_MAX;
    }
    return (UINT64_C(1) << count) - 1;
}

int mieru_low_entropy_encode(uint8_t mode, uint32_t half_mask,
                             uint8_t rotation, uint8_t pad_bit,
                             const uint8_t *in, size_t inlen,
                             uint8_t *out, size_t *outlen) {
    low_entropy_params_t params;
    uint64_t initial_mask;
    size_t encoded_len;
    size_t source_offset;
    size_t chunk_index;

    if (outlen == NULL || inlen == 0 || in == NULL || out == NULL ||
        pad_bit > 1 ||
        !low_entropy_codec_params_valid(mode, half_mask, rotation, &params) ||
        mieru_low_entropy_encoded_len(inlen, mode, &encoded_len) != 0) {
        return -1;
    }

    initial_mask = ((uint64_t)half_mask << 32) | half_mask;
    source_offset = 0;
    chunk_index = 0;
    while (source_offset < inlen) {
        size_t source_len = params.source_bytes_per_chunk;
        uint64_t source = 0;
        uint64_t chunk_mask;
        uint64_t data_mask;
        uint64_t chunk;
        size_t i;

        if (source_len > inlen - source_offset) {
            source_len = inlen - source_offset;
        }
        for (i = 0; i < source_len; i++) {
            source = (source << 8) | in[source_offset + i];
        }
        chunk_mask = low_entropy_chunk_mask(initial_mask, rotation,
                                            chunk_index);
        data_mask = pdep64(low_bits((unsigned)(source_len * 8)), chunk_mask);
        chunk = pdep64(source, chunk_mask);
        if (pad_bit == 1) {
            chunk |= ~data_mask;
        }
        store_u64be(out + chunk_index * MIERU_LOW_ENTROPY_CHUNK_LEN,
                    chunk);
        source_offset += source_len;
        chunk_index++;
    }
    *outlen = encoded_len;
    return 0;
}

static int low_entropy_padding_valid(const mieru_data_meta_t *m,
                                     const uint8_t *in,
                                     const low_entropy_params_t *params) {
    uint64_t initial_mask = ((uint64_t)m->le_mask << 32) | m->le_mask;
    size_t decoded_offset = 0;
    size_t chunk_index = 0;
    uint8_t padding_bit = 0;

    while (decoded_offset < m->le_extracted_len) {
        size_t source_len = params->source_bytes_per_chunk;
        uint64_t chunk;
        uint64_t chunk_mask;
        uint64_t data_mask;
        uint64_t padding_mask;
        uint64_t padding;

        if (source_len > (size_t)m->le_extracted_len - decoded_offset) {
            source_len = (size_t)m->le_extracted_len - decoded_offset;
        }
        chunk = load_u64be(in + chunk_index * MIERU_LOW_ENTROPY_CHUNK_LEN);
        chunk_mask = low_entropy_chunk_mask(initial_mask,
                                            m->le_mask_rotation,
                                            chunk_index);
        data_mask = pdep64(low_bits((unsigned)(source_len * 8)), chunk_mask);
        padding_mask = ~data_mask;
        padding = chunk & padding_mask;
        if (chunk_index == 0) {
            if (padding == 0) {
                padding_bit = 0;
            } else if (padding == padding_mask) {
                padding_bit = 1;
            } else {
                return 0;
            }
        } else if ((padding_bit == 0 && padding != 0) ||
                   (padding_bit == 1 && padding != padding_mask)) {
            return 0;
        }
        decoded_offset += source_len;
        chunk_index++;
    }
    return 1;
}

int mieru_low_entropy_decode(const mieru_data_meta_t *m,
                             const uint8_t *in, size_t inlen,
                             uint8_t *out, size_t *outlen) {
    low_entropy_params_t params;
    uint64_t initial_mask;
    size_t decoded_offset;
    size_t chunk_index;

    if (outlen == NULL || m == NULL || !low_entropy_metadata_valid(m) ||
        m->le_extracted_len == 0 || inlen != m->payload_len || in == NULL ||
        out == NULL ||
        low_entropy_params(m->low_entropy_mode, &params) != 0) {
        return -1;
    }
    if (!low_entropy_padding_valid(m, in, &params)) {
        return -1;
    }

    initial_mask = ((uint64_t)m->le_mask << 32) | m->le_mask;
    decoded_offset = 0;
    chunk_index = 0;
    while (decoded_offset < m->le_extracted_len) {
        size_t source_len = params.source_bytes_per_chunk;
        uint64_t chunk;
        uint64_t chunk_mask;
        uint64_t source;
        size_t i;

        if (source_len > (size_t)m->le_extracted_len - decoded_offset) {
            source_len = (size_t)m->le_extracted_len - decoded_offset;
        }
        chunk = load_u64be(in + chunk_index * MIERU_LOW_ENTROPY_CHUNK_LEN);
        chunk_mask = low_entropy_chunk_mask(initial_mask,
                                            m->le_mask_rotation,
                                            chunk_index);
        source = pext64(chunk, chunk_mask);
        for (i = 0; i < source_len; i++) {
            unsigned shift = (unsigned)((source_len - i - 1) * 8);
            out[decoded_offset + i] = (uint8_t)(source >> shift);
        }
        decoded_offset += source_len;
        chunk_index++;
    }
    *outlen = m->le_extracted_len;
    return 0;
}

/* /dev/urandom is consumed through libc stdio. The xorshift fallback is only
 * for environments where that device is unavailable; it is seeded from
 * process-local changing values and is never used as protocol key material. */
static uint64_t fallback_random_state;
static FILE *random_source;
static int random_source_initialized;

static uint64_t fallback_random_u64(void) {
    uint64_t x = fallback_random_state;
    if (x == 0) {
        x = ((uint64_t)(unsigned long)time(NULL) << 32) ^
            (uint64_t)(unsigned long)clock() ^
            (uint64_t)(uintptr_t)&fallback_random_state ^
            UINT64_C(0x9e3779b97f4a7c15);
        if (x == 0) {
            x = UINT64_C(0xa0761d6478bd642f);
        }
    }
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    fallback_random_state = x;
    return x * UINT64_C(0x2545f4914f6cdd1d);
}

static void fill_random(uint8_t *out, size_t len) {
    size_t done = 0;

    if (!random_source_initialized) {
        random_source = fopen("/dev/urandom", "rb");
        if (random_source != NULL) {
            /* Avoid duplicated stdio read buffers if a process forks after the
             * first padding call; the shared device offset still advances. */
            (void)setvbuf(random_source, NULL, _IONBF, 0);
        }
        random_source_initialized = 1;
    }
    if (random_source != NULL) {
        while (done < len) {
            size_t n = fread(out + done, 1, len - done, random_source);
            if (n == 0) {
                clearerr(random_source);
                break;
            }
            done += n;
        }
    }
    while (done < len) {
        uint64_t r = fallback_random_u64();
        unsigned i;
        for (i = 0; i < 8 && done < len; i++) {
            out[done++] = (uint8_t)(r >> (i * 8));
        }
    }
}

static size_t random_bounded(size_t bound) {
    uint64_t r;
    uint64_t b;
    uint64_t threshold;

    if (bound <= 1) {
        return 0;
    }
    b = (uint64_t)bound;
    threshold = (UINT64_C(0) - b) % b;
    do {
        fill_random((uint8_t *)&r, sizeof(r));
    } while (r < threshold);
    return (size_t)(r % b);
}

int mieru_low_entropy_new_mask(uint8_t mode, uint32_t *mask) {
    low_entropy_params_t params;
    unsigned positions[32];
    uint32_t result = 0;
    if (!mask || low_entropy_params(mode, &params)) return -1;
    for (unsigned i = 0; i < 32; i++) positions[i] = i;
    /* Partial Fisher-Yates: sample positions without replacement. */
    for (unsigned i = 0; i < params.half_mask_ones; i++) {
        unsigned j = i + (unsigned)random_bounded(32u - i);
        unsigned tmp = positions[i];
        positions[i] = positions[j];
        positions[j] = tmp;
        result |= UINT32_C(1) << positions[i];
    }
    *mask = result;
    return 0;
}

static void make_printable(uint8_t *out, size_t begin, size_t end) {
    size_t i;
    for (i = begin; i < end; i++) {
        uint8_t low;
        if (out[i] >= 0x20 && out[i] <= 0x7e) {
            continue;
        }
        low = (uint8_t)(out[i] & 0x7f);
        if ((out[i] & 0x80) != 0 && low >= 0x20 && low <= 0x7e) {
            out[i] = low;
        } else {
            out[i] = (uint8_t)(0x20 + random_bounded(0x7e - 0x20 + 1));
        }
    }
}

size_t mieru_padding_generate(uint8_t *out, size_t maxlen,
                              int prefer_ascii) {
    size_t effective_max = maxlen;
    size_t length;

    if (effective_max > MIERU_MAX_PADDING_LEN) {
        effective_max = MIERU_MAX_PADDING_LEN;
    }
    if (effective_max == 0 || out == NULL) {
        return 0;
    }
    if (!prefer_ascii) {
        length = random_bounded(effective_max + 1);
        fill_random(out, length);
        return length;
    }

    {
        size_t min_ascii = MIERU_RECOMMENDED_ASCII_BASE +
                           (size_t)mieru_fixed_int_vh(17);
        size_t begin = 0;
        if (min_ascii > effective_max) {
            min_ascii = effective_max;
        }
        length = min_ascii + random_bounded(effective_max - min_ascii + 1);
        fill_random(out, length);
        if (length > min_ascii) {
            /* Upstream mrand.Intn(length-min) deliberately excludes the final
             * possible start position; preserve that distribution. */
            begin = random_bounded(length - min_ascii);
        }
        make_printable(out, begin, begin + min_ascii);
    }
    return length;
}
