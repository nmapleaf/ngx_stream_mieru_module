/* 黄金向量类型声明（手写文件，勿由 goldvec 覆盖）。
 *
 * 数据定义在 key_vectors.c / cipher_vectors.c / segment_vectors.c，均为
 * static const，由对应测试源文件直接 #include 使用。
 *
 * 字段语义均对齐 mieru v3.36 上游实现（/tmp/mieru @ v3.36.0，
 * pkg/cipher 与 pkg/protocol），见任务计划的“关键协议事实”表。
 */
#ifndef MIERU_GOLDVEC_VECTORS_H
#define MIERU_GOLDVEC_VECTORS_H

#include <stddef.h>
#include <stdint.h>

#define GV_KEY_LEN             32 /* PBKDF2 派生 key（cipher.DefaultKeyLen） */
#define GV_HASHED_PASSWORD_LEN 32 /* SHA-256 输出 */
#define GV_TIME_SALT_LEN       32 /* SHA-256 输出 */
#define GV_NUM_TIME_SALTS      3  /* {t-2m, t, t+2m} */
#define GV_NONCE_LEN           24 /* XChaCha20 nonce（cipher.DefaultNonceSize） */
#define GV_TAG_LEN             16 /* Poly1305 tag（cipher.DefaultOverhead） */
#define GV_HINT_PREFIX_LEN     16 /* cipher.NoncePrefixLenForUserHint */
#define GV_HINT_SUFFIX_LEN     4  /* cipher.NonceSuffixLenForUserHint */

/* key 向量：一组（用户名， 密码）在固定 unixTime 下的派生结果。 */
typedef struct {
    const char *username; /* C 字符串；非 ASCII 字节以 "\xNN" 转义拼接表示 */
    const char *password;
    /* hashed_password = SHA256(password || 0x00 || username) */
    uint8_t hashed_password[GV_HASHED_PASSWORD_LEN];
    /* keys[i] = PBKDF2-HMAC-SHA256(hashed_password, time_salts[i], 64, 32) */
    uint8_t keys[GV_NUM_TIME_SALTS][GV_KEY_LEN];
} gv_key_vector_t;

/* 时间盐向量：钉住 Go time.Time.Round(2min) 语义（就近取整、半程进上），
 * salts[i] = SHA256(bigendian_uint64((rounded + (i-1)*120) 的 unix 秒))。 */
typedef struct {
    uint64_t unix_time; /* 输入 unix 秒 */
    uint64_t rounded;   /* Round(2min) 后的 unix 秒 */
    uint8_t salts[GV_NUM_TIME_SALTS][GV_TIME_SALT_LEN];
} gv_time_salt_vector_t;

/* 显式 nonce AEAD 加解密对：
 * ciphertext = XChaCha20-Poly1305.Seal(key, nonce, plaintext)，
 * 不含 nonce 前缀，ciphertext_len = plaintext_len + GV_TAG_LEN。 */
typedef struct {
    uint8_t nonce[GV_NONCE_LEN];
    const uint8_t *plaintext; /* 可为 NULL（plaintext_len == 0） */
    size_t plaintext_len;
    const uint8_t *ciphertext;
    size_t ciphertext_len;
} gv_aead_vector_t;

/* implicit nonce 序列的一段：ciphertext 不含 nonce 前缀。
 * 线序：首段 = first_nonce || segments[0].ciphertext；
 * 第 i>=1 段 = segments[i].ciphertext（nonce 由对端大端 +1 推进）。 */
typedef struct {
    const uint8_t *plaintext; /* 可为 NULL（plaintext_len == 0） */
    size_t plaintext_len;
    const uint8_t *ciphertext;
    size_t ciphertext_len;
} gv_implicit_segment_t;

/* user hint 替换前/后期望值：
 * post_nonce[20:24] = SHA256(username || pre_nonce[0:16])[:4]，其余字节不变。
 * 注意：上游用 hint 后的 nonce 做 AEAD seal/open。 */
typedef struct {
    const char *username;
    uint8_t pre_nonce[GV_NONCE_LEN];
    uint8_t post_nonce[GV_NONCE_LEN];
} gv_user_hint_vector_t;

#define GV_METADATA_LEN 32 /* protocol.MetadataLength */

/* Go FixedIntVH 派生值及生成该值时的 hostname。测试以记录的 hostname
 * 调用对应 bound 的 FixedIntV 对拍，不能依赖测试运行主机名。 */
typedef struct {
    const char *hostname;
    int value;
} gv_fixed_int_vh_vector_t;

/* 固定时间 session metadata 输入及 Go wrapper 产生的 wire。 */
typedef struct {
    const char *name;
    uint8_t protocol;
    uint32_t timestamp_min;
    uint32_t session_id;
    uint32_t seq;
    uint8_t status_code;
    uint16_t payload_len;
    uint8_t suffix_len;
    uint8_t wire[GV_METADATA_LEN];
} gv_session_meta_vector_t;

/* 固定时间 data/ack metadata 输入及 Go wrapper 产生的 wire。 */
typedef struct {
    const char *name;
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
    uint8_t wire[GV_METADATA_LEN];
} gv_data_meta_vector_t;

/* low-entropy body + tag 场景。encoded_len 只含 body；wire_len 还含
 * 紧随其后的原样 16-byte tag。data_meta_index 指向对应 metadata。 */
typedef struct {
    const char *name;
    size_t data_meta_index;
    uint8_t mode;
    uint32_t half_mask;
    uint8_t rotation;
    uint8_t padding_bit;
    const uint8_t *source;
    size_t source_len;
    const uint8_t *encoded_wire;
    size_t encoded_len;
    size_t wire_len;
} gv_low_entropy_vector_t;

/* One plaintext Write made by the real Go client Session after its SOCKS
 * request. Stream transport preserves these chunks as individual data
 * segments for this fixture. */
typedef struct {
    const uint8_t *data;
    size_t len;
} gv_stream_chunk_t;

/* Real client-to-server StreamUnderlay capture. unix_sec restores the key and
 * metadata time used when this nondeterministic (nonce/padding) fixture was
 * generated. segment_lengths records every writeOneSegment wire boundary. */
typedef struct {
    const char *username;
    const char *password;
    uint64_t unix_sec;
    uint32_t session_id;
    uint16_t mtu;
    const char *target_host;
    size_t target_host_len;
    uint16_t target_port;
    const uint8_t *socks_request;
    size_t socks_request_len;
    const gv_stream_chunk_t *client_chunks;
    size_t client_chunk_count;
    const size_t *segment_lengths;
    size_t segment_count;
    const uint8_t *client_wire;
    size_t client_wire_len;
} gv_stream_vector_t;

#endif /* MIERU_GOLDVEC_VECTORS_H */
