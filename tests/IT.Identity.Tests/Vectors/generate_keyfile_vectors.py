"""Independent oracle for IT.Identity encrypted key file vectors (format proposal v1, not frozen).

Requires argon2-cffi and cryptography (pip install argon2-cffi cryptography); neither is used by the library.
Run from the repository root:
    python tests/IT.Identity.Tests/Vectors/generate_keyfile_vectors.py
Salt and nonce are fixed here so the output is reproducible; the library always uses fresh random values.
"""
import json
import pathlib
import struct

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def seal(secret, passphrase, content_type, t, m, p, salt, nonce):
    ct = content_type.encode("ascii")
    header = (b"ITNETKEY" + bytes([1, 1, 1, len(ct)]) + ct + struct.pack(">III", t, m, p)
              + salt + nonce + struct.pack(">I", len(secret)))
    key = hash_secret_raw(passphrase, salt, time_cost=t, memory_cost=m, parallelism=p, hash_len=32, type=Type.ID, version=0x13)
    return header + AESGCM(key).encrypt(nonce, secret, header)


cases = []
for (t, m, p, secret_len) in [(1, 64, 1, 32), (3, 256, 4, 64), (2, 1024, 2, 0)]:
    secret = bytes(range(secret_len))
    passphrase = "pässwörd-{}".format(t).encode("utf-8")
    salt = bytes(range(16, 32))
    nonce = bytes(range(32, 44))
    content_type = "it.identity.primary.mldsa87"
    cases.append({
        "passphrase": passphrase.hex(),
        "contentType": content_type,
        "secret": secret.hex(),
        "file": seal(secret, passphrase, content_type, t, m, p, salt, nonce).hex(),
    })

out = {
    "source": "generate_keyfile_vectors.py (argon2-cffi, cryptography AESGCM); format proposal v1, not frozen",
    "cases": cases,
}
(pathlib.Path(__file__).parent / "keyfile-v1.json").write_text(json.dumps(out, indent=2) + "\n", newline="\n")
