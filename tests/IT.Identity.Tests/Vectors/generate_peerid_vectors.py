"""Independent oracle for IT.Identity peer ID vectors (proposal v1, not frozen).

Uses only the Python standard library (hashlib, base64), so the vectors do not come from the C# code under test.
Run from the repository root:
    python tests/IT.Identity.Tests/Vectors/generate_peerid_vectors.py
"""
import base64
import hashlib
import json
import pathlib

root = pathlib.Path(__file__).resolve().parents[3]
keygen = json.loads((root / "tests/IT.Cryptography.Tests/Vectors/mldsa87-keygen.json").read_text())

DOMAIN = b"IT.Network identity fingerprint v1\x00"
SUITE = "mldsa87-sha512"

cases = []
for case in keygen["cases"][:3]:
    pk = bytes.fromhex(case["pk"])
    suite = SUITE.encode("ascii")
    fingerprint = hashlib.sha512(DOMAIN + bytes([len(suite)]) + suite + len(pk).to_bytes(4, "big") + pk).digest()
    encoded = base64.b32encode(fingerprint).decode("ascii").rstrip("=").lower()
    cases.append({
        "acvpTcId": case["tcId"],
        "seed": case["seed"],
        "fingerprint": fingerprint.hex(),
        "peerId": f"it1:{SUITE}:{encoded}",
    })

out = {
    "source": "generate_peerid_vectors.py (Python hashlib/base64) over ACVP ML-DSA-87 keyGen public keys; proposal v1, not frozen",
    "cases": cases,
}
(pathlib.Path(__file__).parent / "peerid-mldsa87-sha512.json").write_text(json.dumps(out, indent=2) + "\n", newline="\n")
