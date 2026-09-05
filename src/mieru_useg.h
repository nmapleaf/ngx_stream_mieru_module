/* Ordered UDP session buffers; libc only, single-threaded event loop. */
#ifndef MIERU_USEG_H
#define MIERU_USEG_H

#include <stdint.h>
#include "mieru_cipher.h"

typedef struct mieru_useg_node {
    /* 非拥有、仅在 encode_seg 同步调用期间有效、usession/树均不得保存该指针、所有权副本由注册表持有。
     * usession input copies explicitly clear block before queue insertion. */
    const mieru_cipher_t *block;
    uint32_t seq;
    uint8_t protocol;
    uint32_t unack_seq;
    uint16_t window_size;
    uint8_t status_code;
    uint8_t *payload;
    /* payload_len=缓冲实际明文字节数（所有权/拷贝边界以它为准），
     * wire_payload_len=Go metadata.payloadLen 线格式值（低熵=编码后长度，
     * 明文时等于 payload_len）；任务 4 marshal 用 wire_payload_len、
     * 拷贝用 payload_len。 */
    uint32_t payload_len;
    uint16_t wire_payload_len;
    uint8_t fragment;
    uint8_t low_entropy_mode;
    uint16_t extracted_payload_len;
    uint8_t low_entropy_mask_rotation;
    uint32_t session_id;
    int64_t tx_time_us;
    int64_t tx_timeout_us;
    uint32_t tx_count;
    uint32_t ack_count;
} mieru_useg_node_t;

typedef struct mieru_useg_tree mieru_useg_tree_t;

/* 所有权规则：
 * 节点由调用方 malloc；insert 成功后树接管节点与 payload 所有权；
 * delete_min/delete_min_if 把所有权交还调用方（调用方负责释放，提供 mieru_useg_node_free()）；
 * replace 时被顶替节点+payload 由树内直接释放；
 * mieru_useg_free/mieru_useg_clear 释放树内全部节点+payload。
 * Rejected inserts retain caller ownership. Transferred nodes/payloads must
 * be independently freeable, not shared or reinserted while owned by a tree.
 */
mieru_useg_tree_t *mieru_useg_new(uint32_t cap); /* Allocation failure: NULL. */
void mieru_useg_free(mieru_useg_tree_t *t);
void mieru_useg_clear(mieru_useg_tree_t *t);
/* 1: inserted/replaced; 0: NULL tree/node, full, or invalid protocol.
 * Accepts session (including close-session) and data, not ACK/close-connection.
 * Capacity is checked before replacement, matching Go. Optional replaced is
 * set to 1 only for successful replacement, otherwise 0.
 */
int mieru_useg_insert(mieru_useg_tree_t *t, mieru_useg_node_t *n, int *replaced);
mieru_useg_node_t *mieru_useg_delete_min(mieru_useg_tree_t *t);
/* Checks only the minimum. NULL on empty/false/NULL predicate; ownership
 * transfers only when a node is actually removed. Predicate must not mutate
 * the tree or its ordering keys.
 */
mieru_useg_node_t *mieru_useg_delete_min_if(mieru_useg_tree_t *t,
    int (*pred)(const mieru_useg_node_t *, void *), void *ctx);
/* Ascending unsigned seq order; iterator returning 0 stops immediately.
 * During iteration, insertion/deletion/clear/free and seq mutation are
 * prohibited. Other node fields may be updated (e.g. retransmission state).
 */
void mieru_useg_ascend(mieru_useg_tree_t *t,
    int (*iter)(mieru_useg_node_t *, void *), void *ctx);
/* 0: success; -1: empty/NULL argument, leaving *out unchanged. */
int mieru_useg_min_seq(mieru_useg_tree_t *t, uint32_t *out);
int mieru_useg_max_seq(mieru_useg_tree_t *t, uint32_t *out);
uint32_t mieru_useg_len(mieru_useg_tree_t *t);
uint32_t mieru_useg_remaining(mieru_useg_tree_t *t);
void mieru_useg_node_free(mieru_useg_node_t *n);

#endif /* MIERU_USEG_H */
