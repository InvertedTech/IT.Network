# Phase 5 discovery topic vectors

Status: **proposal v1, not frozen** (see docs/STATUS.md, Phase 5 owner questions).

Derivations (`src/IT.Network.Discovery/DiscoveryTopics.cs`; labels ASCII, names UTF-8):

```text
public(name)    = SHA-512("IT.Network public topic v1" || 0x00 || name)[0..32]
private(secret) = HKDF-SHA-512(ikm = secret, salt = empty, info = "IT.Network private topic v1", length = 32)
peer(peerId)    = SHA-512("IT.Network peer topic v1" || 0x00 || canonical peer ID text)[0..32]
```

The vectors were computed independently with Python `hashlib`/`hmac` (RFC 5869 HKDF written out by hand), not with
the C# implementation, and are asserted by `tests/IT.Network.Discovery.Tests/DiscoveryTopicsTests.cs`.

| Kind | Input | Topic (hex) |
|---|---|---|
| public | `example` | `434c2fa39231235cc2266c15914b5a2048514174a8230ea20ca8fee69df9927d` |
| public | `café ☕` (U+00E9, U+2615) | `c6207e38f62d6928b6df468d5bf8800fe615329a99cfb29bdafee2f14f0ed5e2` |
| private | bytes `00 01 … 1f` | `aadf672695c5008141dce5e40d262ebb6773d7349bbe53e6a2427fb1711648ca` |
| private | bytes `00 01 … 1e 20` (last byte differs) | `74c8e247d27fa0373f450dc48ba551dd1494ce2508d21bf3d9afd1b59b12f453` |
| private | 64 × `42` | `b6d42d16548e728b47a696cdc10252d4dc8a32833a1155309225e4112ecb3f85` |
| peer | `it1:mldsa87-sha512:y3znvlwbfezhuvugfe4bctibbfikzgoqbkojevv5th5quhfyaqam3ehs5ema4mc33b3a5pfmotg2kgrpr36ekybzh5f2lb37flqqnxy` | `69ee7d9163c89f374a951fdcbfded48fd528443943073c8239fba8e38bad3610` |

Reproduction:

```python
import hashlib, hmac
pub = lambda n: hashlib.sha512(b"IT.Network public topic v1\x00" + n.encode()).digest()[:32].hex()
def priv(s):
    prk = hmac.new(b"\x00" * 64, s, hashlib.sha512).digest()
    return hmac.new(prk, b"IT.Network private topic v1\x01", hashlib.sha512).digest()[:32].hex()
peer = lambda p: hashlib.sha512(b"IT.Network peer topic v1\x00" + p.encode()).digest()[:32].hex()
```
