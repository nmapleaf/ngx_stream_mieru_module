/* See mieru_traffic_pattern.h. Pure libc + mieru_segment helpers. */
#include "mieru_traffic_pattern.h"

#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mieru_segment.h"

static void tp_set_err(char *errbuf, size_t errlen, const char *fmt, ...) {
    va_list ap;
    if (errbuf == NULL || errlen == 0) {
        return;
    }
    va_start(ap, fmt);
    vsnprintf(errbuf, errlen, fmt, ap);
    va_end(ap);
}

static int mask_rotation_valid_int(int32_t v) {
    return v >= 0 && (v <= 15 || (v <= 240 && v % 16 == 0));
}

void mieru_traffic_pattern_init_default(mieru_traffic_pattern_t *tp) {
    if (tp == NULL) {
        return;
    }
    memset(tp, 0, sizeof(*tp));
    tp->enabled = 0;
    tp->nonce_type = MIERU_NONCE_TYPE_RANDOM;
    tp->max_middle_padding_len = MIERU_TP_MAX_PADDING_LEN;
    tp->max_end_padding_len = MIERU_TP_MAX_PADDING_LEN;
    tp->low_entropy_enabled = 0;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

int mieru_nonce_pattern_decode_hex(const char *hex, size_t hex_len,
                                   mieru_nonce_prefix_t *out) {
    mieru_nonce_prefix_t tmp;
    size_t i, n;

    if (out == NULL || (hex == NULL && hex_len != 0) || hex_len % 2 != 0) {
        return -1;
    }
    n = hex_len / 2;
    if (n > MIERU_TP_MAX_NONCE_PREFIX_LEN) {
        return -1;
    }
    memset(&tmp, 0, sizeof(tmp));
    tmp.len = (uint8_t)n;
    for (i = 0; i < n; i++) {
        int hi = hex_nibble(hex[2 * i]);
        int lo = hex_nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            return -1;
        }
        tmp.bytes[i] = (uint8_t)((hi << 4) | lo);
    }
    *out = tmp;
    return 0;
}

int mieru_traffic_pattern_validate(const mieru_traffic_pattern_raw_t *raw,
                                   char *errbuf, size_t errlen) {
    size_t i;

    if (raw == NULL) {
        tp_set_err(errbuf, errlen, "traffic pattern is null");
        return -1;
    }
    if (raw->nonce.has_type &&
        (raw->nonce.type < 0 || raw->nonce.type > MIERU_NONCE_TYPE_FIXED)) {
        tp_set_err(errbuf, errlen, "NoncePattern type %d is invalid",
                   (int)raw->nonce.type);
        return -1;
    }
    if (raw->nonce.has_min_len &&
        (raw->nonce.min_len < 0 ||
         raw->nonce.min_len > MIERU_TP_MAX_NONCE_PREFIX_LEN)) {
        tp_set_err(errbuf, errlen, "NoncePattern minLen %d is out of range",
                   (int)raw->nonce.min_len);
        return -1;
    }
    if (raw->nonce.has_max_len &&
        (raw->nonce.max_len < 0 ||
         raw->nonce.max_len > MIERU_TP_MAX_NONCE_PREFIX_LEN)) {
        tp_set_err(errbuf, errlen, "NoncePattern maxLen %d is out of range",
                   (int)raw->nonce.max_len);
        return -1;
    }
    if (raw->nonce.has_min_len && raw->nonce.has_max_len &&
        raw->nonce.min_len > raw->nonce.max_len) {
        tp_set_err(errbuf, errlen, "NoncePattern minLen %d > maxLen %d",
                   (int)raw->nonce.min_len, (int)raw->nonce.max_len);
        return -1;
    }
    if (raw->nonce.n_custom_prefixes > MIERU_TP_MAX_CUSTOM_HEX_ITEMS) {
        tp_set_err(errbuf, errlen, "NoncePattern customHexStrings count %zu exceeds %d",
                   raw->nonce.n_custom_prefixes,
                   MIERU_TP_MAX_CUSTOM_HEX_ITEMS);
        return -1;
    }
    for (i = 0; i < raw->nonce.n_custom_prefixes; i++) {
        if (raw->nonce.custom_prefixes[i].len >
            MIERU_TP_MAX_NONCE_PREFIX_LEN) {
            tp_set_err(errbuf, errlen,
                       "NoncePattern customHexStrings[%zu] length exceeds 12",
                       i);
            return -1;
        }
    }
    if (raw->padding.has_max_middle_len &&
        (raw->padding.max_middle_len < 0 ||
         raw->padding.max_middle_len > MIERU_TP_MAX_PADDING_LEN)) {
        tp_set_err(errbuf, errlen,
                   "PaddingPattern maxMiddlePaddingLen %d is out of range",
                   (int)raw->padding.max_middle_len);
        return -1;
    }
    if (raw->padding.has_max_end_len &&
        (raw->padding.max_end_len < 0 ||
         raw->padding.max_end_len > MIERU_TP_MAX_PADDING_LEN)) {
        tp_set_err(errbuf, errlen,
                   "PaddingPattern maxEndPaddingLen %d is out of range",
                   (int)raw->padding.max_end_len);
        return -1;
    }
    if (raw->low_entropy.has_mode) {
        if (raw->low_entropy.mode == MIERU_LOW_ENTROPY_MODE_ASCII) {
            tp_set_err(errbuf, errlen,
                       "LOW_ENTROPY_MODE_ASCII is not supported in protocol v3");
            return -1;
        }
        if (raw->low_entropy.mode < 0 ||
            raw->low_entropy.mode > MIERU_LOW_ENTROPY_MODE_56) {
            tp_set_err(errbuf, errlen, "LowEntropyPattern mode %d is invalid",
                       (int)raw->low_entropy.mode);
            return -1;
        }
    }
    if (raw->low_entropy.has_mask_rotation &&
        !mask_rotation_valid_int(raw->low_entropy.mask_rotation)) {
        tp_set_err(errbuf, errlen,
                   "LowEntropyPattern maskRotation %d is invalid",
                   (int)raw->low_entropy.mask_rotation);
        return -1;
    }
    return 0;
}

int mieru_traffic_pattern_resolve(const mieru_traffic_pattern_raw_t *raw,
                                  mieru_traffic_pattern_t *out,
                                  char *errbuf, size_t errlen) {
    mieru_traffic_pattern_t tp;
    int32_t seed;
    int unlock_all;
    int min_len, max_len;
    int mode, rot_idx;

    if (mieru_traffic_pattern_validate(raw, errbuf, errlen) != 0 ||
        out == NULL) {
        return -1;
    }
    memset(&tp, 0, sizeof(tp));
    seed = raw->has_seed
                 ? raw->seed
                 : (int32_t)mieru_fixed_int_vh_ver(INT32_MAX, "3.41.0");
    unlock_all = raw->has_unlock_all ? (raw->unlock_all != 0) : 0;

    if (raw->nonce.has_type) {
        tp.nonce_type = (uint8_t)raw->nonce.type;
    } else {
        char hint[64];
        snprintf(hint, sizeof(hint), "%" PRId32 ":nonce.type", seed);
        if (unlock_all) {
            tp.nonce_type = (uint8_t)mieru_fixed_int(3, hint);
        } else {
            tp.nonce_type = (uint8_t)(mieru_fixed_int(2, hint) + 1);
        }
    }

    if (raw->nonce.has_apply_to_all_udp) {
        tp.nonce_apply_to_all_udp =
            raw->nonce.apply_to_all_udp != 0 ? 1 : 0;
    } else {
        char hint[64];
        snprintf(hint, sizeof(hint), "%" PRId32 ":nonce.applyToAllUDPPacket",
                 seed);
        tp.nonce_apply_to_all_udp =
            mieru_fixed_int(2, hint) == 1 ? 1 : 0;
    }

    if (raw->nonce.has_min_len) {
        min_len = (int)raw->nonce.min_len;
    } else if (unlock_all) {
        char hint[64];
        snprintf(hint, sizeof(hint), "%" PRId32 ":nonce.minLen", seed);
        min_len = mieru_fixed_int(13, hint);
    } else {
        char hint[64];
        snprintf(hint, sizeof(hint), "%" PRId32 ":nonce.minLen", seed);
        min_len = mieru_fixed_int(7, hint) + 6;
    }
    if (raw->nonce.has_max_len) {
        max_len = (int)raw->nonce.max_len;
    } else {
        char hint[64];
        snprintf(hint, sizeof(hint), "%" PRId32 ":nonce.maxLen", seed);
        max_len = min_len + mieru_fixed_int(13 - min_len, hint);
    }
    /* Upstream cipher.go nonceRewriteLen clamps minLen down to maxLen when an
     * explicit maxLen ends up below the implicit minLen. */
    if (min_len > max_len) {
        min_len = max_len;
    }
    tp.nonce_min_len = (uint8_t)min_len;
    tp.nonce_max_len = (uint8_t)max_len;

    tp.nonce_n_fixed = raw->nonce.n_custom_prefixes;
    if (tp.nonce_n_fixed > 0) {
        memcpy(tp.nonce_fixed, raw->nonce.custom_prefixes,
               tp.nonce_n_fixed * sizeof(tp.nonce_fixed[0]));
    }

    if (raw->padding.has_max_middle_len) {
        tp.max_middle_padding_len = (uint8_t)raw->padding.max_middle_len;
    } else {
        char hint[64];
        int v;
        snprintf(hint, sizeof(hint), "%" PRId32 ":padding.maxMiddlePaddingLen",
                 seed);
        v = mieru_fixed_int(MIERU_TP_MAX_PADDING_LEN + 1, hint) - 128;
        if (v < 0) {
            v = 0;
        }
        tp.max_middle_padding_len = (uint8_t)v;
    }

    if (raw->padding.has_max_end_len) {
        tp.max_end_padding_len = (uint8_t)raw->padding.max_end_len;
    } else if (unlock_all) {
        char hint[64];
        snprintf(hint, sizeof(hint), "%" PRId32 ":padding.maxEndPaddingLen",
                 seed);
        tp.max_end_padding_len =
            (uint8_t)mieru_fixed_int(MIERU_TP_MAX_PADDING_LEN + 1, hint);
    } else {
        tp.max_end_padding_len = MIERU_TP_MAX_PADDING_LEN;
    }

    if (raw->low_entropy.has_mode) {
        mode = (int)raw->low_entropy.mode;
        if (mode == MIERU_LOW_ENTROPY_MODE_56) {
            mode = MIERU_LOW_ENTROPY_MODE_48;
        }
    } else if (unlock_all) {
        static const uint8_t modes[4] = {
            MIERU_LOW_ENTROPY_MODE_OFF,
            MIERU_LOW_ENTROPY_MODE_32,
            MIERU_LOW_ENTROPY_MODE_40,
            MIERU_LOW_ENTROPY_MODE_48
        };
        char hint[64];
        snprintf(hint, sizeof(hint), "%" PRId32 ":lowEntropy.mode", seed);
        mode = modes[mieru_fixed_int(4, hint)];
    } else {
        mode = MIERU_LOW_ENTROPY_MODE_OFF;
    }
    tp.low_entropy_mode = (uint8_t)mode;
    tp.low_entropy_enabled = mode != MIERU_LOW_ENTROPY_MODE_OFF ? 1 : 0;

    if (raw->low_entropy.has_mask_rotation) {
        tp.low_entropy_mask_rotation = (uint8_t)raw->low_entropy.mask_rotation;
    } else {
        char hint[64];
        snprintf(hint, sizeof(hint), "%" PRId32 ":lowEntropy.maskRotation",
                 seed);
        rot_idx = mieru_fixed_int(31, hint);
        if (rot_idx <= 15) {
            tp.low_entropy_mask_rotation = (uint8_t)rot_idx;
        } else {
            tp.low_entropy_mask_rotation = (uint8_t)((rot_idx - 15) * 16);
        }
    }

    tp.enabled = 1;
    *out = tp;
    return 0;
}

int mieru_traffic_pattern_validate_effective(const mieru_traffic_pattern_t *tp) {
    size_t i;
    uint8_t rot;

    if (tp == NULL || tp->enabled > 1) {
        return -1;
    }
    if (!tp->enabled) {
        return 0;
    }
    if (tp->nonce_type > MIERU_NONCE_TYPE_FIXED ||
        tp->nonce_apply_to_all_udp > 1 ||
        tp->nonce_min_len > MIERU_TP_MAX_NONCE_PREFIX_LEN ||
        tp->nonce_max_len > MIERU_TP_MAX_NONCE_PREFIX_LEN ||
        tp->nonce_n_fixed > MIERU_TP_MAX_CUSTOM_HEX_ITEMS) {
        return -1;
    }
    for (i = 0; i < tp->nonce_n_fixed; i++) {
        if (tp->nonce_fixed[i].len > MIERU_TP_MAX_NONCE_PREFIX_LEN) {
            return -1;
        }
    }
    if (tp->low_entropy_enabled > 1) {
        return -1;
    }
    if (tp->low_entropy_enabled) {
        if (tp->low_entropy_mode < MIERU_LOW_ENTROPY_MODE_32 ||
            tp->low_entropy_mode > MIERU_LOW_ENTROPY_MODE_48) {
            return -1;
        }
    } else if (tp->low_entropy_mode != MIERU_LOW_ENTROPY_MODE_OFF) {
        return -1;
    }
    rot = tp->low_entropy_mask_rotation;
    if (!(rot <= 15 || (rot <= 240 && rot % 16 == 0))) {
        return -1;
    }
    return 0;
}

static int b64_value(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static int base64_decode_strict(const char *b64, size_t b64_len,
                                uint8_t **out_buf, size_t *out_len) {
    uint8_t *buf;
    size_t i, pos = 0;

    *out_buf = NULL;
    *out_len = 0;
    if (b64_len == 0) {
        return 0;
    }
    if (b64 == NULL || b64_len % 4 != 0) {
        return -1;
    }
    buf = malloc((b64_len / 4) * 3);
    if (buf == NULL) {
        return -1;
    }
    for (i = 0; i < b64_len; i += 4) {
        int v0 = b64_value(b64[i]);
        int v1 = b64_value(b64[i + 1]);
        int v2, v3;
        int last = (i + 4 == b64_len);
        if (v0 < 0 || v1 < 0) {
            free(buf);
            return -1;
        }
        if (b64[i + 2] == '=') {
            if (!last || b64[i + 3] != '=') {
                free(buf);
                return -1;
            }
            buf[pos++] = (uint8_t)((v0 << 2) | (v1 >> 4));
            continue;
        }
        v2 = b64_value(b64[i + 2]);
        if (v2 < 0) {
            free(buf);
            return -1;
        }
        if (b64[i + 3] == '=') {
            if (!last) {
                free(buf);
                return -1;
            }
            buf[pos++] = (uint8_t)((v0 << 2) | (v1 >> 4));
            buf[pos++] = (uint8_t)((v1 << 4) | (v2 >> 2));
            continue;
        }
        v3 = b64_value(b64[i + 3]);
        if (v3 < 0) {
            free(buf);
            return -1;
        }
        buf[pos++] = (uint8_t)((v0 << 2) | (v1 >> 4));
        buf[pos++] = (uint8_t)((v1 << 4) | (v2 >> 2));
        buf[pos++] = (uint8_t)((v2 << 6) | v3);
    }
    *out_buf = buf;
    *out_len = pos;
    return 0;
}

static int pb_read_varint(const uint8_t **p, const uint8_t *end,
                          uint64_t *value) {
    uint64_t result = 0;
    unsigned shift;
    const uint8_t *cur = *p;

    for (shift = 0; shift < 64; shift += 7) {
        uint8_t byte;
        if (cur >= end) {
            return -1;
        }
        byte = *cur++;
        if (shift == 63 && (byte & 0xFEu) != 0) {
            return -1;
        }
        result |= (uint64_t)(byte & 0x7Fu) << shift;
        if ((byte & 0x80u) == 0) {
            *p = cur;
            *value = result;
            return 0;
        }
    }
    return -1;
}

static int32_t pb_varint_to_i32(uint64_t v) {
    uint32_t u = (uint32_t)(v & UINT64_C(0xffffffff));
    if (u & UINT32_C(0x80000000)) {
        return (int32_t)((int64_t)u - INT64_C(4294967296));
    }
    return (int32_t)u;
}

static int pb_skip_field(uint32_t wire_type, const uint8_t **p,
                         const uint8_t *end) {
    uint64_t n;
    switch (wire_type) {
    case 0:
        return pb_read_varint(p, end, &n);
    case 1:
        if ((size_t)(end - *p) < 8) return -1;
        *p += 8;
        return 0;
    case 2:
        if (pb_read_varint(p, end, &n) != 0 ||
            n > (uint64_t)(end - *p)) {
            return -1;
        }
        *p += (size_t)n;
        return 0;
    case 5:
        if ((size_t)(end - *p) < 4) return -1;
        *p += 4;
        return 0;
    default:
        return -1;
    }
}

static int pb_read_len(const uint8_t **p, const uint8_t *end,
                       const uint8_t **sub_start, const uint8_t **sub_end) {
    uint64_t n;
    if (pb_read_varint(p, end, &n) != 0 || n > (uint64_t)(end - *p)) {
        return -1;
    }
    *sub_start = *p;
    *sub_end = *p + (size_t)n;
    *p = *sub_end;
    return 0;
}

static int decode_nonce_message(const uint8_t *p, const uint8_t *end,
                                mieru_traffic_pattern_raw_t *raw) {
    while (p < end) {
        uint64_t tag, v;
        if (pb_read_varint(&p, end, &tag) != 0 || (tag >> 3) == 0 ||
            (tag >> 3) > UINT64_C(0x1fffffff)) return -1;
        switch ((uint32_t)(tag >> 3)) {
        case 1:
            if ((tag & 7) == 0) {
                if (pb_read_varint(&p, end, &v) != 0) return -1;
                raw->nonce.has_type = 1;
                raw->nonce.type = pb_varint_to_i32(v);
            } else if (pb_skip_field((uint32_t)(tag & 7), &p, end) != 0) return -1;
            break;
        case 2:
            if ((tag & 7) == 0) {
                if (pb_read_varint(&p, end, &v) != 0) return -1;
                raw->nonce.has_apply_to_all_udp = 1;
                raw->nonce.apply_to_all_udp = v != 0;
            } else if (pb_skip_field((uint32_t)(tag & 7), &p, end) != 0) return -1;
            break;
        case 3:
            if ((tag & 7) == 0) {
                if (pb_read_varint(&p, end, &v) != 0) return -1;
                raw->nonce.has_min_len = 1;
                raw->nonce.min_len = pb_varint_to_i32(v);
            } else if (pb_skip_field((uint32_t)(tag & 7), &p, end) != 0) return -1;
            break;
        case 4:
            if ((tag & 7) == 0) {
                if (pb_read_varint(&p, end, &v) != 0) return -1;
                raw->nonce.has_max_len = 1;
                raw->nonce.max_len = pb_varint_to_i32(v);
            } else if (pb_skip_field((uint32_t)(tag & 7), &p, end) != 0) return -1;
            break;
        case 5: {
            const uint8_t *sub_end;
            const uint8_t *sub_p;
            if ((tag & 7) != 2) {
                if (pb_skip_field((uint32_t)(tag & 7), &p, end) != 0) return -1;
                break;
            }
            if (pb_read_len(&p, end, &sub_p, &sub_end) != 0) return -1;
            if (raw->nonce.n_custom_prefixes >=
                MIERU_TP_MAX_CUSTOM_HEX_ITEMS) {
                return -1;
            }
            if (mieru_nonce_pattern_decode_hex(
                    (const char *)sub_p, (size_t)(sub_end - sub_p),
                    &raw->nonce.custom_prefixes[
                        raw->nonce.n_custom_prefixes]) != 0) {
                return -1;
            }
            raw->nonce.n_custom_prefixes++;
            break;
        }
        default:
            if (pb_skip_field((uint32_t)(tag & 7), &p, end) != 0) return -1;
            break;
        }
    }
    return 0;
}

static int decode_tcp_fragment_message(const uint8_t *p, const uint8_t *end,
                                       int *tcp_fragment_enabled) {
    while (p < end) {
        uint64_t tag, v;
        if (pb_read_varint(&p, end, &tag) != 0 || (tag >> 3) == 0 ||
            (tag >> 3) > UINT64_C(0x1fffffff)) {
            return -1;
        }
        if ((tag & 7) == 0 && (tag >> 3) == 1) {
            if (pb_read_varint(&p, end, &v) != 0) {
                return -1;
            }
            *tcp_fragment_enabled = v != 0 ? 1 : 0;
        } else if (pb_skip_field((uint32_t)(tag & 7), &p, end) != 0) {
            return -1;
        }
    }
    return 0;
}

static int decode_padding_message(const uint8_t *p, const uint8_t *end,
                                  mieru_traffic_pattern_raw_t *raw) {
    while (p < end) {
        uint64_t tag, v;
        if (pb_read_varint(&p, end, &tag) != 0 || (tag >> 3) == 0 ||
            (tag >> 3) > UINT64_C(0x1fffffff)) return -1;
        if ((tag & 7) == 0 && ((tag >> 3) == 1 || (tag >> 3) == 2)) {
            if (pb_read_varint(&p, end, &v) != 0) return -1;
            if ((tag >> 3) == 1) {
                raw->padding.has_max_middle_len = 1;
                raw->padding.max_middle_len = pb_varint_to_i32(v);
            } else {
                raw->padding.has_max_end_len = 1;
                raw->padding.max_end_len = pb_varint_to_i32(v);
            }
        } else if (pb_skip_field((uint32_t)(tag & 7), &p, end) != 0) {
            return -1;
        }
    }
    return 0;
}

static int decode_low_entropy_message(const uint8_t *p, const uint8_t *end,
                                      mieru_traffic_pattern_raw_t *raw) {
    while (p < end) {
        uint64_t tag, v;
        if (pb_read_varint(&p, end, &tag) != 0 || (tag >> 3) == 0 ||
            (tag >> 3) > UINT64_C(0x1fffffff)) return -1;
        if ((tag & 7) == 0 && ((tag >> 3) == 1 || (tag >> 3) == 2)) {
            if (pb_read_varint(&p, end, &v) != 0) return -1;
            if ((tag >> 3) == 1) {
                raw->low_entropy.has_mode = 1;
                raw->low_entropy.mode = pb_varint_to_i32(v);
            } else {
                raw->low_entropy.has_mask_rotation = 1;
                raw->low_entropy.mask_rotation = pb_varint_to_i32(v);
            }
        } else if (pb_skip_field((uint32_t)(tag & 7), &p, end) != 0) {
            return -1;
        }
    }
    return 0;
}

int mieru_traffic_pattern_decode_base64(const char *b64, size_t b64_len,
                                        mieru_traffic_pattern_raw_t *out,
                                        int *tcp_fragment_enabled,
                                        char *errbuf, size_t errlen) {
    uint8_t *decoded = NULL;
    size_t decoded_len = 0;
    const uint8_t *p, *end;
    mieru_traffic_pattern_raw_t tmp;
    int frag = 0;

    if (out == NULL ||
        base64_decode_strict(b64, b64_len, &decoded, &decoded_len) != 0) {
        tp_set_err(errbuf, errlen, "decode base64 string failed");
        return -1;
    }
    memset(&tmp, 0, sizeof(tmp));
    if (decoded_len == 0) {
        free(decoded);
        *out = tmp;
        if (tcp_fragment_enabled != NULL) {
            *tcp_fragment_enabled = 0;
        }
        return 0;
    }
    p = decoded;
    end = decoded + decoded_len;
    while (p < end) {
        uint64_t tag, v, fnum;
        uint32_t field_no, wire_type;
        const uint8_t *sub_end, *sub_p;

        if (pb_read_varint(&p, end, &tag) != 0) {
            tp_set_err(errbuf, errlen, "proto.Unmarshal: bad tag varint");
            goto fail;
        }
        fnum = tag >> 3;
        wire_type = (uint32_t)(tag & 7);
        if (fnum == 0 || fnum > UINT64_C(0x1fffffff)) {
            tp_set_err(errbuf, errlen, "proto.Unmarshal: invalid field number");
            goto fail;
        }
        field_no = (uint32_t)fnum;

        if (field_no == 1 && wire_type == 0) {
            if (pb_read_varint(&p, end, &v) != 0) goto fail;
            tmp.has_seed = 1;
            tmp.seed = pb_varint_to_i32(v);
        } else if (field_no == 2 && wire_type == 0) {
            if (pb_read_varint(&p, end, &v) != 0) goto fail;
            tmp.has_unlock_all = 1;
            tmp.unlock_all = v != 0;
        } else if (field_no == 3 && wire_type == 2) {
            if (pb_read_len(&p, end, &sub_p, &sub_end) != 0) goto fail;
            if (decode_tcp_fragment_message(sub_p, sub_end, &frag) != 0) {
                goto fail;
            }
        } else if (field_no == 4 && wire_type == 2) {
            if (pb_read_len(&p, end, &sub_p, &sub_end) != 0) goto fail;
            if (decode_nonce_message(sub_p, sub_end, &tmp) != 0) goto fail;
        } else if (field_no == 5 && wire_type == 2) {
            if (pb_read_len(&p, end, &sub_p, &sub_end) != 0) goto fail;
            if (decode_padding_message(sub_p, sub_end, &tmp) != 0) goto fail;
        } else if (field_no == 6 && wire_type == 2) {
            if (pb_read_len(&p, end, &sub_p, &sub_end) != 0) goto fail;
            if (decode_low_entropy_message(sub_p, sub_end, &tmp) != 0) {
                goto fail;
            }
        } else if (pb_skip_field(wire_type, &p, end) != 0) {
            tp_set_err(errbuf, errlen, "proto.Unmarshal: invalid wire field");
            goto fail;
        }
    }
    free(decoded);
    *out = tmp;
    if (tcp_fragment_enabled != NULL) {
        *tcp_fragment_enabled = frag;
    }
    return 0;

fail:
    free(decoded);
    tp_set_err(errbuf, errlen, "proto.Unmarshal: malformed message");
    return -1;
}
