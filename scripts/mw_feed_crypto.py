#!/usr/bin/env python3
import base64, hashlib, os, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PUB_B64 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEqYswGYsF0bZHJSnUXCbqfJFNOrzOeeU7CzwZhuPdAauuvVLlXGpg1lXgc3ApkjsWjoIuVsAxXBaIlIZxBhXBGQ=="
CERT_SHA256 = "0bc74d4ca06ae6c0fe94d5f183e343dde52b132e27dfe0f9b8eaeb3e5102b6da"
AAD = b"MW_VIP_ENC_V1"

def derive_key() -> bytes:
    h = hashlib.sha256()
    h.update(b"MW_VIP_AES256_V1|")
    h.update(PUB_B64.encode("ascii"))
    h.update(b"|")
    h.update(CERT_SHA256.encode("ascii"))
    return h.digest()

def encrypt_text(plaintext: str) -> str:
    iv = os.urandom(12)
    ct = AESGCM(derive_key()).encrypt(iv, plaintext.encode("utf-8"), AAD)
    iv_b64 = base64.urlsafe_b64encode(iv).decode("ascii")
    ct_b64 = base64.urlsafe_b64encode(ct).decode("ascii")
    return f"V1:{iv_b64}:{ct_b64}"

def decrypt_text(packed: str) -> str:
    s = packed.strip()
    if not s.startswith("V1:"):
        return s
    _, iv_b64, ct_b64 = s.split(":", 2)
    iv = base64.urlsafe_b64decode(iv_b64 + "=" * (-len(iv_b64) % 4))
    ct = base64.urlsafe_b64decode(ct_b64 + "=" * (-len(ct_b64) % 4))
    return AESGCM(derive_key()).decrypt(iv, ct, AAD).decode("utf-8")

if __name__ == "__main__":
    if len(sys.argv) < 4 or sys.argv[1] not in ("enc", "dec"):
        sys.exit("Usage: mw_feed_crypto.py <enc|dec> <in_file> <out_file|->")
    mode, inp, outp = sys.argv[1], sys.argv[2], sys.argv[3]
    raw = open(inp, "r", encoding="utf-8").read()
    res = encrypt_text(raw) if mode == "enc" else decrypt_text(raw)
    if outp == "-":
        sys.stdout.write(res)
    else:
        open(outp, "w", encoding="utf-8").write(res)
        print(f"[OK] {mode.upper()}: {inp} -> {outp} ({len(res)} B)")
