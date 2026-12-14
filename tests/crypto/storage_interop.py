# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya
"""Read and write Kanhe's local storage with the Python cryptography APIs.

Use only disposable keys and files. The protocol verifier's CBOR codec is
independent of the C++ writer. This test does not change the verifier.
"""

import argparse
import base64
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

try:
    from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.serialization import load_der_private_key, load_der_public_key
except ImportError:
    print("Storage interop needs verifiers/python/requirements.txt")
    sys.exit(1 if os.environ.get("KANHE_PYTHON") else 77)

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "verifiers/python"))
from kanhe_verify.cbor import decode, encode

SUITE = "ML-KEM-768/AES-256-GCM"


def run(program, *args):
    output = subprocess.check_output([program, *args, "--json"], stdin=subprocess.DEVNULL)
    return json.loads(output)


def b64(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def read_key(der, password=""):
    # OpenSSL's default PKCS #8 contains both the seed and expanded key.
    # cryptography reads only the seed form. Ask the system tool to convert
    # the key, in memory. It never sees a storage envelope or its plaintext.
    seed_form = subprocess.check_output(
        ["openssl", "pkey", "-inform", "DER", "-outform", "DER",
         "-provparam", "ml-kem.output_formats=seed-only",
         "-provparam", "ml-dsa.output_formats=seed-only", "-passin", "env:TEST_SLOT"],
        input=der, env={**os.environ, "TEST_SLOT": password})
    return load_der_private_key(seed_form, None)


def context(enc, purpose, identity):
    return (b"Kanhe storage v2 ML-KEM-768 AES-256-GCM" + enc
            + len(purpose).to_bytes(4, "big") + purpose + identity)


def decrypt(key, enc, ct, purpose, identity):
    assert isinstance(key, MLKEM768PrivateKey) and len(enc) == 1100
    secret = key.decapsulate(enc[:1088])
    return AESGCM(secret).decrypt(enc[1088:], ct, context(enc, purpose, identity))


def encrypt(key, plain, purpose, identity):
    secret, ciphertext = key.public_key().encapsulate()
    nonce = os.urandom(12)
    enc = ciphertext + nonce
    return enc, AESGCM(secret).encrypt(nonce, plain, context(enc, purpose, identity))


def check_vault():
    os.environ["KANHE_PASSPHRASE"] = "storage interoperability test"
    for name in ("root", "log"):
        run(KANHE, "key", "generate", "--out", name)
    ledger = run(KANHE, "init", "--ledger", "a", "--name", "Test", "--root-key",
                 "root", "--log-key", "log", "--vault-kem", "ml-kem-768")
    data = b"attachment\x00with\x00binary data"
    Path("file.bin").write_bytes(data)
    issued = run(KANHE, "record", "issue", "--ledger", "a", "--as", "root",
                 "--type", "example.org.file/1", "--field", "place=Harbour",
                 "--attach", "file.bin", "--keep-files")
    record = issued["record"]["id"]
    identity = bytes.fromhex(ledger["ledger_id"] + record)
    folder = Path("a/vault")
    key = read_key((folder / "vault.key").read_bytes(), os.environ["KANHE_PASSPHRASE"])
    assert decode((folder / "vault.pub").read_bytes()) == {
        1: "ML-KEM-768", 2: key.public_key().public_bytes_raw()}
    fields = decode((folder / "records" / (record + ".cbor")).read_bytes())
    assert fields[1] == 2 and fields[2] == SUITE
    private = decode(decrypt(key, fields[3], fields[4], b"Kanhe record vault v1", identity))
    assert private[1][0][0] == "place" and private[1][0][2] == "Harbour"
    file = folder / "files" / record / "0.cbor"
    box = decode(file.read_bytes())
    assert box[1] == 2 and box[2] == SUITE
    purpose, aad = b"Kanhe record file v1", identity + b"file.bin"
    assert decrypt(key, box[3], box[4], purpose, aad) == data
    box[3], box[4] = encrypt(key, data, purpose, aad)
    file.write_bytes(encode(box))
    run(KANHE, "record", "file", "get", "--ledger", "a", record, "file.bin", "--out", "opened")
    assert Path("opened").read_bytes() == data


def check_console():
    Path("credential").write_bytes(encode({1: "localhost", 2: os.urandom(16), 3: [-19, os.urandom(32)]}))
    made = run(CONSOLE, "setup", "--ledger", "b", "--name", "Owner",
               "--credential", "credential", "--long-term")
    code = made["recovery_code"]
    Path("code").write_text(code + "\n")
    saved = run(CONSOLE, "backup", "now", "--ledger", "b", "--folder", "copies",
                "--unlock-file", "code")
    backup = decode(Path(saved["file"]).read_bytes())
    assert backup[1] == "kanhe-sealed-backup" and backup[2] == 2
    node = read_key(backup[5], code.replace("-", ""))
    folder = Path("b/console")
    name, pub = (folder / "node.pub").read_text().strip().split(":")
    assert name == "ML-KEM-768" and b64(pub) == node.public_key().public_bytes_raw()
    for path, aad in (("keys/log.sealed", b"log"), ("vault.sealed", b"vault key")):
        obj = json.loads((folder / path).read_bytes())
        assert obj["storage"] == SUITE
        der = decrypt(node, b64(obj["enc"]), b64(obj["ciphertext"]), b"Kanhe console key v1", aad)
        key = read_key(der)
        assert b64(obj["public_key"]) == key.public_key().public_bytes_raw()
    aad = backup[3] + backup[4].to_bytes(8, "big") + backup[5]
    purpose = b"Kanhe sealed backup v1"
    plain = decrypt(node, backup[6], backup[7], purpose, aad)
    backup[6], backup[7] = encrypt(node, plain, purpose, aad)
    Path("copy.kanhebackup").write_bytes(encode(backup))
    restored = run(CONSOLE, "restore", "copy.kanhebackup", "--ledger", "c",
                   "--recovery-code-file", "code")
    assert restored["ledger_id"] == backup[3].hex() and restored["entries"] > 0

    # Both layers can be valid on their own and still describe different
    # backups. Seal the original signed bytes with inconsistent metadata.
    for field, other in ((3, bytes(32)), (4, backup[4] + 1)):
        copy = {**backup, field: other}
        aad = copy[3] + copy[4].to_bytes(8, "big") + copy[5]
        copy[6], copy[7] = encrypt(node, plain, purpose, aad)
        Path("mismatch.kanhebackup").write_bytes(encode(copy))
        for options in ([], ["--post-quantum"]):
            failed = subprocess.run([CONSOLE, "restore", "mismatch.kanhebackup", "--ledger", "d",
                                     "--recovery-code-file", "code", *options],
                                    capture_output=True, stdin=subprocess.DEVNULL)
            assert failed.returncode == 2 and b"does not match its sealed header" in failed.stderr
            assert not Path("d").exists() and not list(Path.cwd().glob(".kanhe-restore-*"))


def check_decapsulation(checkout):
    """Run NIST's published decapsulation values through actual kept-file reads."""
    sys.path.insert(0, str(ROOT / "tools/testvectors"))
    from import_acvp import KEM, load

    source = checkout / "gen-val/json-files"
    group = next(g for g in load(source, KEM, "prompt")
                 if g["parameterSet"] == "ML-KEM-768" and g["function"] == "decapsulation")
    expected = {t["tcId"]: bytes.fromhex(t["k"]) for g in load(source, KEM, "expectedResults")
                if g["tgId"] == group["tgId"] for t in g["tests"]}
    assert len(expected) == len(group["tests"]) == 10
    for test in group["tests"]:
        # RFC 9935, expandedKey variant. The test secret stays in the
        # temporary directory and out of argv, logs and checked-in fixtures.
        config = f"""asn1=SEQUENCE:key
[key]
version=INTEGER:0
algorithm=SEQUENCE:algorithm
privateKey=OCTWRAP,FORMAT:HEX,OCTETSTRING:{test["dk"]}
[algorithm]
algorithm=OID:2.16.840.1.101.3.4.4.2
"""
        subprocess.run(["openssl", "asn1parse", "-genconf", "/dev/stdin", "-noout", "-out", "vault.der"],
                       input=config.encode(), check=True, stdout=subprocess.DEVNULL)
        public = subprocess.check_output(["openssl", "pkey", "-in", "vault.der", "-inform", "DER",
                                          "-pubout", "-outform", "DER"])
        recipient = load_der_public_key(public).public_bytes_raw()
        Path("public.cbor").write_bytes(encode({1: "ML-KEM-768", 2: recipient}))
        folder = Path(f"acvp-{test['tcId']}")
        ledger = run(KANHE, "init", "--ledger", folder, "--name", "Test", "--root-key", "root",
                     "--log-key", "log", "--vault-public-key", "public.cbor")
        plain = b"ACVP decapsulation case " + str(test["tcId"]).encode()
        Path("kept.bin").write_bytes(plain)
        issued = run(KANHE, "record", "issue", "--ledger", folder, "--as", "root",
                     "--type", "example.org.file/1", "--field", "name=test",
                     "--attach", "kept.bin", "--keep-files")
        record = issued["record"]["id"]
        file = folder / "vault/files" / record / "0.cbor"
        box = decode(file.read_bytes())
        assert box[1] == 2 and box[2] == SUITE
        identity = bytes.fromhex(ledger["ledger_id"] + record) + b"kept.bin"
        enc = bytes.fromhex(test["c"]) + os.urandom(12)
        aad = context(enc, b"Kanhe record file v1", identity)
        box[3] = enc
        box[4] = AESGCM(expected[test["tcId"]]).encrypt(enc[-12:], plain, aad)
        file.write_bytes(encode(box))
        get = ["record", "file", "get", "--ledger", folder, record, "kept.bin", "--vault-key", "vault.der"]
        run(KANHE, *get, "--out", folder / "opened.bin")
        assert (folder / "opened.bin").read_bytes() == plain
        box[4] = box[4][:-1] + bytes([box[4][-1] ^ 1])
        file.write_bytes(encode(box))
        bad = subprocess.run([KANHE, *get, "--out", "wrong.bin"], capture_output=True,
                             stdin=subprocess.DEVNULL)
        assert bad.returncode == 2 and not Path("wrong.bin").exists()
    print("NIST ML-KEM-768 decapsulation passed for ten kept files and ten altered tags")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kanhe", type=Path)
    parser.add_argument("console", type=Path)
    parser.add_argument("--acvp", type=Path, help="also check decapsulation with a pinned ACVP-Server checkout")
    args = parser.parse_args()
    KANHE, CONSOLE = args.kanhe.resolve(), args.console.resolve()
    checkout = args.acvp.resolve() if args.acvp else None
    os.umask(0o077)
    for name in ("KANHE_LEDGER", "KANHE_SERVER", "KANHE_TOKEN"):
        os.environ.pop(name, None)
    with tempfile.TemporaryDirectory() as work:
        os.chdir(work)
        check_vault()
        check_console()
        if checkout:
            check_decapsulation(checkout)
    print("Storage interop passed in both directions")
