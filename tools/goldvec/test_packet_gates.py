#!/usr/bin/env python3
"""Reproducible task-5 rejection probes; run after make vectors, without concurrency.

Only the fixture and private build/ wrapper are temporarily changed; finally
restores both byte-for-byte. Logs live under build/packet-gate-evidence/.
"""
import pathlib
import re
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[2]
LOGS = ROOT / "build/packet-gate-evidence"


def run(label, command, expected, diagnostic, cwd=ROOT):
    result = subprocess.run(command, cwd=cwd, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, timeout=180)
    (LOGS / (label + ".log")).write_text(result.stdout)
    assert (result.returncode == 0) == expected, (label, result.returncode)
    assert diagnostic in result.stdout, (label, "missing diagnostic", diagnostic)
    if expected:
        assert not re.search(r'AddressSanitizer|LeakSanitizer|runtime error:', result.stdout), label
    print(f"{label}: exit={result.returncode}; {diagnostic}", flush=True)


def fixture_probes():
    path = ROOT / "tests/vectors/packet_vectors.c"
    original = path.read_bytes()
    text = original.decode()
    try:
        # Remove whole records, not their backing byte arrays. The compiler
        # must succeed and the executable's per-user gate must reject.
        for user in ("alice", "bob", "miaomiao"):
            mutated, removed = re.subn(
                r'    \{ "capture-' + user + r'-[^\n]*\n[^\n]*\n[^\n]*\n',
                '', text)
            assert removed >= 4, (user, removed)
            # Let C infer the reduced record count rather than zero-filling
            # the generator's explicit array bound with null records.
            mutated = re.sub(r'goldvec_packet_vectors\[\d+\]',
                             'goldvec_packet_vectors[]', mutated)
            path.write_text(mutated)
            print(f"remove-{user}: removed {removed} captured records", flush=True)
            run("remove-" + user, ["make", "test"], False,
                "capture_counts[i] >= 4 && capture_coverage[i] == 15")
        mutated, changed = re.subn(
            r'(    \{ "(?!capture-)[^\n]+, 1500, )0(, 0,\n)',
            r'\g<1>1\2', text, count=1)
        assert changed == 1
        path.write_text(mutated)
        run("synthetic-as-captured", ["make", "test"], False,
            'v->captured == (strncmp(v->name, "capture-", 8) == 0)')
    finally:
        path.write_bytes(original)
    run("fixture-restored", ["make", "test"], True, "packet golden:")


def close_probes():
    path = ROOT / "build/goldvec-mieru-src/pkg/protocol/export_goldvec.go"
    original = path.read_bytes()
    text = original.decode()
    anchor = '\t\tp.Name = fmt.Sprintf("capture-%s-%d", username, i)\n'
    assert text.count(anchor) == 1
    # Mutate a real captured close wire *before* original decrypt/parse.
    # Re-authenticate metadata/body with the recorded nonce, so rejection
    # cannot be attributed to AEAD failure or to malformed packet framing.
    injection = '''
        mutationMeta, mutationPayload, mutationErr := goldvecParsePacket(block, p.Wire)
        if mutationErr != nil { return nil, mutationErr }
        if mutationMeta[0] == uint8(closeSessionRequest) {
            MUTATION
            mutationSuffix := append([]byte(nil), p.Wire[len(p.Wire)-int(mutationMeta[17]):]...)
            mutationNonce := append([]byte(nil), p.Wire[:24]...)
            mutationWire := make([]byte, 72)
            copy(mutationWire, mutationNonce)
            if err := block.EncryptWithNonce(mutationWire[24:24], mutationNonce, mutationMeta); err != nil { return nil, err }
            if len(mutationPayload) > 0 {
                body := make([]byte, len(mutationPayload)+16)
                if err := block.EncryptWithNonce(body[:0], mutationNonce, mutationPayload); err != nil { return nil, err }
                mutationWire = append(mutationWire, body...)
            }
            p.Wire = append(mutationWire, mutationSuffix...)
        }
'''
    try:
        for protocol in (4, 5):
            # Response probes convert a captured request into a valid response
            # at the next allocation first, then corrupt exactly one field.
            setup = '' if protocol == 4 else (
                'mutationMeta[0] = uint8(closeSessionResponse)\n'
                'binary.BigEndian.PutUint32(mutationMeta[10:], uint32(len(chunks)+1))\n')
            for field, mutation in (
                ("status", "mutationMeta[14] = 1"),
                ("payload", "mutationPayload = []byte{0x42}; binary.BigEndian.PutUint16(mutationMeta[15:], 1)"),
                ("seq", "binary.BigEndian.PutUint32(mutationMeta[10:], 99)"),
            ):
                path.write_text(text.replace(anchor, anchor + injection.replace('MUTATION', setup + mutation)))
                run(f"close-{protocol}-{field}",
                    ["go", "run", ".", "packet", "../../build/packet-gate-evidence/rejected.c"],
                    False, f"captured close protocol {protocol}:", ROOT / "tools/goldvec")
    finally:
        path.write_bytes(original)
    run("generator-restored", ["go", "run", ".", "packet",
        "../../build/packet-gate-evidence/restored.c"], True,
        "wrote", ROOT / "tools/goldvec")


def ack_probes():
    path = ROOT / "build/goldvec-mieru-src/pkg/protocol/export_goldvec.go"
    original = path.read_bytes()
    text = original.decode()
    anchor = '\t\tp.Name = fmt.Sprintf("capture-%s-%d", username, i)\n'
    assert text.count(anchor) == 1
    # Mutate authenticated ACK wire, preserving dataAck prefix/suffix framing.
    # There is no ACK statusCode field; bytes 14-17 encode unAckSeq.
    injection = '''
        mutationMeta, mutationPayload, mutationErr := goldvecParsePacket(block, p.Wire)
        if mutationErr != nil { return nil, mutationErr }
        if mutationMeta[0] == uint8(ackClientToServer) {
            mutationPrefix := append([]byte(nil), p.Wire[72:72+int(mutationMeta[21])]...)
            mutationSuffix := append([]byte(nil), p.Wire[len(p.Wire)-int(mutationMeta[24]):]...)
            MUTATION
            mutationNonce := append([]byte(nil), p.Wire[:24]...)
            mutationWire := make([]byte, 72)
            copy(mutationWire, mutationNonce)
            if err := block.EncryptWithNonce(mutationWire[24:24], mutationNonce, mutationMeta); err != nil { return nil, err }
            mutationWire = append(mutationWire, mutationPrefix...)
            if len(mutationPayload) > 0 {
                body := make([]byte, len(mutationPayload)+16)
                if err := block.EncryptWithNonce(body[:0], mutationNonce, mutationPayload); err != nil { return nil, err }
                mutationWire = append(mutationWire, body...)
            }
            p.Wire = append(mutationWire, mutationSuffix...)
        }
'''
    try:
        for field, mutation in (
            ("payload", "mutationPayload = []byte{0x42}; binary.BigEndian.PutUint16(mutationMeta[22:], 1)"),
            ("seq", "binary.BigEndian.PutUint32(mutationMeta[10:], uint32(len(chunks)))"),
        ):
            path.write_text(text.replace(anchor, anchor + injection.replace('MUTATION', mutation)))
            run("ack-" + field,
                ["go", "run", ".", "packet", "../../build/packet-gate-evidence/rejected.c"],
                False, "captured ack " + field + "=", ROOT / "tools/goldvec")
    finally:
        path.write_bytes(original)
    run("ack-generator-restored", ["go", "run", ".", "packet",
        "../../build/packet-gate-evidence/restored.c"], True,
        "wrote", ROOT / "tools/goldvec")


if __name__ == "__main__":
    LOGS.mkdir(parents=True, exist_ok=True)
    fixture_probes()
    close_probes()
    ack_probes()
