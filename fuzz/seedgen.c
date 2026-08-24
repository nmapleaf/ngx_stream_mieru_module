/* Seed corpus generator for the mieru segment fuzz target.
 *
 * Emits goldvec-derived seed files into a corpus directory so that libFuzzer
 * (clang -fsanitize=fuzzer) starts from valid encrypted segments and their
 * metadata, covering the decrypt-success paths before mutation exploration.
 *
 * Seeds are cumulative wire prefixes (seg0, seg0+seg1, seg0+seg1+seg2, ...)
 * rather than isolated later segments, because the mux uses an implicit nonce
 * that advances after the first segment — an isolated later segment cannot
 * decrypt. The full client wire is also emitted as one seed.
 *
 * Metadata-only wire vectors (raw plaintext metadata bytes) are included as
 * small probes; they exercise the unmarshal path directly when mutation
 * combines them with a nonce prefix.
 *
 * Known coverage gap: the goldvec stream fixture does not contain
 * low-entropy (dataC2SLowEntropy / dataS2CLowEntropy) wire segments, and the
 * low_entropy_vectors are codec-layer encoded payloads without a full wire
 * frame (nonce + encrypted metadata). The current mux fuzz target feeds
 * bytes to mieru_mux_input, which runs AEAD open before any low-entropy
 * decode — these payload samples cannot reach the decoder because the AEAD
 * layer rejects them first. True low-entropy wire coverage requires a custom
 * mutator that decrypts → mutates metadata → re-encrypts. This is declared
 * as a known limitation; the low-entropy decode path is NOT exercised by
 * the current corpus.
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

    /* Cumulative wire prefixes: seg0, seg0+seg1, seg0+seg1+seg2, ...
     * An isolated later segment cannot decrypt (implicit nonce has advanced),
     * so we emit cumulative prefixes that are each a valid wire the mux can
     * consume incrementally. */
    offset = 0;
    for (i = 0; i < goldvec_stream_vector.segment_count; i++) {
        char name[64];
        size_t cum = offset + goldvec_stream_vector.segment_lengths[i];

        if (cum > goldvec_stream_vector.client_wire_len) {
            break;
        }
        snprintf(name, sizeof(name), "stream_cum_%02zu", i);
        if (write_file(dir, name,
                       goldvec_stream_vector.client_wire, cum) != 0) {
            fprintf(stderr, "seedgen: failed to write %s\n", name);
            return 1;
        }
        offset = cum;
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

    /* Low-entropy encoded payload vectors: these are codec-layer encoded
     * payloads (not full wire frames). They are included as corpus samples
     * for the mutator to recombine, but the current mux fuzz target cannot
     * consume them through to the low-entropy decoder — the AEAD layer
     * rejects them first because they are not legally encrypted. True
     * low-entropy wire coverage requires a custom mutator (see file header). */
    for (i = 0; i < sizeof(goldvec_low_entropy_vectors) /
                     sizeof(goldvec_low_entropy_vectors[0]); i++) {
        char name[64];
        snprintf(name, sizeof(name), "le_payload_%02zu", i);
        if (write_file(dir, name, goldvec_low_entropy_vectors[i].encoded_wire,
                       goldvec_low_entropy_vectors[i].wire_len) != 0) {
            fprintf(stderr, "seedgen: failed to write %s\n", name);
            return 1;
        }
    }

    fprintf(stderr, "seedgen: wrote corpus to %s\n", dir);
    return 0;
}