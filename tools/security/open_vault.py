"""Independent Lockwell vault reader, written only from docs/SECURITY.md.

Uses argon2-cffi (reference Argon2 C code) and PyNaCl (libsodium), none of the
Rust crates Lockwell uses, to check that the format is as documented and the
cryptography is standard.
"""
import base64
import json
import struct
import sys
from pathlib import Path

from argon2.low_level import Type, hash_secret_raw
from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_decrypt as xdec


def aad(label, *parts):
    return label.encode() + b"".join(b"\0" + p for p in parts)


def open_vault(path, password):
    data = Path(path).read_bytes()
    assert data[:4] == b"LKWV", "magic"
    version, hlen = struct.unpack_from("<HI", data, 4)
    assert version == 1, "version"
    header_bytes = data[: 10 + hlen]
    header = json.loads(data[10 : 10 + hlen])
    (blen,) = struct.unpack_from("<I", data, 10 + hlen)
    body = json.loads(data[14 + hlen : 14 + hlen + blen])
    assert 14 + hlen + blen == len(data), "body must end the file"
    kdf = header["kdf"]
    kek = hash_secret_raw(password, base64.b64decode(kdf["salt"]), time_cost=kdf["iterations"],
                          memory_cost=kdf["memory_kib"], parallelism=kdf["parallelism"], hash_len=32, type=Type.ID)

    def unseal(key, sealed, ad):
        return xdec(base64.b64decode(sealed["data"]), ad, base64.b64decode(sealed["nonce"]), key)

    vault_key = unseal(kek, body["wrapped_key"], aad("lockwell/key/v1", header_bytes))
    manifest = json.loads(unseal(vault_key, body["manifest"], aad("lockwell/manifest/v1", header_bytes)))
    items = []
    for it in body["items"]:
        ad = aad("lockwell/item/v1", header["vault_uuid"].encode(), it["id"].encode())
        items.append(json.loads(unseal(vault_key, it, ad)))
    return header, vault_key, manifest, items


if __name__ == "__main__":
    header, key, manifest, items = open_vault(sys.argv[1], sys.argv[2].encode())
    print("kdf:", {k: v for k, v in header["kdf"].items() if k != "salt"})
    print("vaults:", [v["name"] for v in manifest["vaults"]])
    for i in items:
        print("item:", i["title"], {f["key"]: f["value"] for f in i["fields"] if f["value"]})
