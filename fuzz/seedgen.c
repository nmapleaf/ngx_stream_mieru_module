/* Seed corpus generator for the mieru segment fuzz target.
 *
 * Emits goldvec-derived seed files into a corpus directory so that libFuzzer
 * (clang -fsanitize=fuzzer) starts from valid encrypted segments and their
 * metadata, covering the decrypt-success paths before mutation exploration.
 *
 * Usage: seedgen <corpus_dir>
 * Each file is a distinct wire frame the mux can consume as one input. */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../src/mieru_key.h"
#include "../tests/vectors/segment_vectors.c"
#include "../tests/vectors/stream_vectors.c"

static int write_file(const char *dir, const char *name,
                      const uint8_t *data, size_t len)
{
    char path[1024];
    FILE *fp;
    int n;

    n = snprintf(path, sizeof(path), "%s/%s", dir, name);
    if (n <= 0 || (size_t)n >= sizeof(path)) {
        return -1;
    }
    fp = fopen(path, "wb");
    if (fp == NULL) {
        return -1;
    }
    if (fwrite(data, 1, len, fp) != len) {
        fclose(fp);
        return -1;
    }
    fclose(fp);
    return 0;
}

int main(int argc, char **argv)
{
    const char *dir;
    size_t offset = 0;
    size_t i;

    if (argc != 2) {
        fprintf(stderr, "usage: seedgen <corpus_dir>\n");
        return 1;
    }
    dir = argv[1];

    /* Stream segment boundaries: each is one writeOneSegment wire frame. */
    for (i = 0; i < goldvec_stream_vector.segment_count; i++) {
        char name[64];
        size_t seg = goldvec_stream_vector.segment_lengths[i];
        if (offset + seg > goldvec_stream_vector.client_wire_len) {
            break;
        }
        snprintf(name, sizeof(name), "stream_seg_%02zu", i);
        if (write_file(dir, name,
                       goldvec_stream_vector.client_wire + offset,
                       seg) != 0) {
            fprintf(stderr, "seedgen: failed to write %s\n", name);
            return 1;
        }
        offset += seg;
    }

    /* Full client wire as one seed. */
    if (write_file(dir, "stream_full_wire",
                   goldvec_stream_vector.client_wire,
                   goldvec_stream_vector.client_wire_len) != 0) {
        fprintf(stderr, "seedgen: failed to write stream_full_wire\n");
        return 1;
    }

    /* Metadata-only wire vectors (raw plaintext metadata bytes): these exercise
     * the unmarshal path directly when combined as a body with a nonce prefix by
     * mutation, and also serve as small probes. */
    for (i = 0; i < sizeof(goldvec_session_meta_vectors) /
                     sizeof(goldvec_session_meta_vectors[0]); i++) {
        char name[64];
        snprintf(name, sizeof(name), "session_meta_%02zu", i);
        if (write_file(dir, name, goldvec_session_meta_vectors[i].wire,
                       sizeof(goldvec_session_meta_vectors[i].wire)) != 0) {
            fprintf(stderr, "seedgen: failed to write %s\n", name);
            return 1;
        }
    }
    for (i = 0; i < sizeof(goldvec_data_meta_vectors) /
                     sizeof(goldvec_data_meta_vectors[0]); i++) {
        char name[64];
        snprintf(name, sizeof(name), "data_meta_%02zu", i);
        if (write_file(dir, name, goldvec_data_meta_vectors[i].wire,
                       sizeof(goldvec_data_meta_vectors[i].wire)) != 0) {
            fprintf(stderr, "seedgen: failed to write %s\n", name);
            return 1;
        }
    }

    fprintf(stderr, "seedgen: wrote corpus to %s\n", dir);
    return 0;
}