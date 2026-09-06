/* Test-only wire adapter: reuse the production codec, never duplicate crypto.
 * argv: encode|decode user password wall-second [protocol sid seq unack]
 * Binary stdin/stdout for encode; authenticated JSON for decode. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "mieru_packet.h"

int main(int argc, char **argv)
{
    uint8_t input[65536], output[66000], hash[32], salts[3][32], key[32];
    mieru_cipher_t block;
    mieru_useg_node_t seg = {0};
    size_t len;
    uint64_t wall;
    if (argc != 5 && argc != 9) return 2;
    wall = strtoull(argv[4], NULL, 10);
    len = fread(input, 1, sizeof(input), stdin);
    if (ferror(stdin) || !feof(stdin)) return 2;
    mieru_hash_password(argv[2], argv[3], hash);
    mieru_time_salts(wall, salts);
    mieru_derive_key(hash, salts[1], key);
    if (mieru_cipher_init(&block, key, argv[2])) return 2;
    if (!strcmp(argv[1], "encode") && argc == 9) {
        mieru_packet_config_t cfg = { .mtu = 1400 };
        mieru_packet_t *pk = mieru_packet_new(&cfg);
        if (!pk) return 2;
        mieru_packet_set_time(pk, 0, wall);
        seg.protocol = (uint8_t)strtoul(argv[5], NULL, 10);
        seg.session_id = (uint32_t)strtoul(argv[6], NULL, 10);
        seg.seq = (uint32_t)strtoul(argv[7], NULL, 10);
        seg.unack_seq = (uint32_t)strtoul(argv[8], NULL, 10);
        seg.window_size = 128;
        seg.block = &block;
        seg.payload = input;
        seg.payload_len = (uint32_t)len;
        seg.wire_payload_len = (uint16_t)len;
        ptrdiff_t n = mieru_packet_encode_seg(pk, &seg, output, sizeof(output));
        mieru_packet_free(pk);
        if (n < 0 || fwrite(output, 1, (size_t)n, stdout) != (size_t)n) return 2;
    } else if (!strcmp(argv[1], "decode") && argc == 5) {
        if (mieru_packet_decode_seg(&block, input, len, (uint32_t)(wall / 60), &seg)) return 2;
        printf("{\"protocol\":%u,\"sid\":%u,\"seq\":%u,\"unack\":%u,\"payload\":\"",
               seg.protocol, seg.session_id, seg.seq, seg.unack_seq);
        for (size_t i = 0; i < seg.payload_len; i++) printf("%02x", seg.payload[i]);
        puts("\"}");
        free(seg.payload);
    } else return 2;
    mieru_cipher_clean(&block);
    return 0;
}
