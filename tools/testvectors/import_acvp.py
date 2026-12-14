# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya
"""Extract public test cases from NIST's ACVP-Server repository.

Use a checkout at the revision below. Test suites use only the resulting
JSON and need no network, private keys or NIST software to run these cases.
"""

import argparse
import hashlib
import json
from pathlib import Path

REVISION = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
REPOSITORY = "https://github.com/usnistgov/ACVP-Server"
SIGN = "ML-DSA-sigGen-FIPS204"
VERIFY = "ML-DSA-sigVer-FIPS204"
KEM = "ML-KEM-encapDecap-FIPS203"
DIGESTS = {
    f"{SIGN}/internalProjection.json": "ba88872cab864233a00a440bd8702fc6592ab28c46f556d608c82e36a6b0d3b6",
    f"{VERIFY}/prompt.json": "c079f98addbde09bb8a577fa37683fa592a32e82ea116f1de21c91eda8c8c9bb",
    f"{VERIFY}/expectedResults.json": "09404115e6ae01df4d7da39d26923f5e7d0f4f4aa8337968e06151ec322e4013",
    f"{KEM}/prompt.json": "ace9bd00814c71c9b1043438533c28c81f57b880d795ff1ab0d0b5a5edc2f29d",
    f"{KEM}/expectedResults.json": "47709884b4d8b462f5fa7de8b5f88a06b9a774e223c55f32c004351c65fcf122",
}
ALGORITHMS = {"ML-DSA-44": -48, "ML-DSA-65": -49, "ML-DSA-87": -50}


def load(root, suite, name):
    path = f"{suite}/{name}.json"
    raw = (root / path).read_bytes()
    if hashlib.sha256(raw).hexdigest() != DIGESTS[path]:
        raise ValueError(f"unexpected {path}, use ACVP-Server revision {REVISION}")
    return json.loads(raw)["testGroups"]


def answers(root, suite):
    return {(group["tgId"], test["tcId"]): test["testPassed"]
            for group in load(root, suite, "expectedResults")
            for test in group["tests"] if "testPassed" in test}


def extract(root):
    signatures = []
    verified = answers(root, VERIFY)
    for suite, name in ((SIGN, "internalProjection"), (VERIFY, "prompt")):
        for group in load(root, suite, name):
            # Kanhe uses the external pure signature interface with no context.
            if group["signatureInterface"] != "external" or group["preHash"] != "pure":
                continue
            for test in group["tests"]:
                if test["context"] != "":
                    continue
                gid, tid = group["tgId"], test["tcId"]
                # Select only public fields. Signing projections include private values.
                signatures.append({
                    "source": suite, "group": gid, "case": tid,
                    "algorithm": ALGORITHMS[group["parameterSet"]],
                    "public_key": test["pk"].lower(), "message": test["message"].lower(),
                    "signature": test["signature"].lower(),
                    "valid": suite == SIGN or verified[gid, tid],
                })

    recipients = []
    checked = answers(root, KEM)
    for group in load(root, KEM, "prompt"):
        if group["parameterSet"] != "ML-KEM-768" or group["function"] != "encapsulationKeyCheck":
            continue
        for test in group["tests"]:
            gid, tid = group["tgId"], test["tcId"]
            recipients.append({
                "source": KEM, "group": gid, "case": tid,
                "public_key": test["ek"].lower(), "valid": checked[gid, tid],
            })
    return {
        "source": "National Institute of Standards and Technology (NIST), ACVP",
        "url": f"{REPOSITORY}/tree/{REVISION}/gen-val/json-files",
        "selection": "2026-12-14. Public values only, with lowercase hex and COSE signature IDs.",
        "signatures": signatures, "ml_kem_768_recipients": recipients,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path, help=f"{REPOSITORY} at {REVISION}")
    parser.add_argument("--output", type=Path,
                        default=Path(__file__).resolve().parents[2] / "testvectors/acvp.json")
    args = parser.parse_args()
    data = extract(args.checkout / "gen-val/json-files")
    args.output.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
