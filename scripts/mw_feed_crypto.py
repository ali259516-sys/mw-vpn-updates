#!/usr/bin/env python3
# MW_DUAL_KEY_CRYPTO_V4: Dual-Key AES-256-GCM Envelope (V1 default + V2 zero-downtime rotation)
from __future__ import annotations
import base64, hashlib, os, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PUB_B64 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEqYswGYsF0bZHJSnUXCbqfJFNOrzOeeU7CzwZhuPdAauuvVLlXGpg1lXgc3ApkjsWjoIuVsAxXBaIlIZxBhXBGQ=="
CERT_SHA256 = "0bc74d4ca06ae6c0fe94d5f183e343dde52b132e27dfe0f9b8eaeb3e5102b6da"
AAD = b"MW_VIP_ENC_V1"
AAD_V1 = AAD
AAD_V2 = b"MW_VIP_ENC_V2"
DEFAULT_V2_DOMAIN = "MW_ROT_2026_Q4"

def derive_key() -> bytes:
    h = hashlib.sha256()
    h.update(b"MW_VIP_AES256_V1|")
    h.update(PUB_B64.encode("ascii"))
    h.update(b"|")
    h.update(CERT_SHA256.encode("ascii"))
    return h.digest()

def derive_key_v2(domain: str | None = None) -> bytes:
    dom = (domain if domain is not None else os.environ.get("MW_FEED_CRYPTO_V2_DOMAIN", DEFAULT_V2_DOMAIN)).strip() or DEFAULT_V2_DOMAIN
    h = hashlib.sha256()
    h.update(b"MW_VIP_AES256_V2|")
    h.update(PUB_B64.encode("ascii"))
    h.update(b"|")
    h.update(CERT_SHA256.encode("ascii"))
    h.update(b"|")
    h.update(dom.encode("utf-8"))
    return h.digest()

def _b64u_decode(part: str) -> bytes:
    clean = part.strip().rstrip("=")
    return base64.urlsafe_b64decode(clean + "=" * (-len(clean) % 4))

def _v2_decrypt_domains() -> list[str]:
    out = []
    primary = os.environ.get("MW_FEED_CRYPTO_V2_DOMAIN", DEFAULT_V2_DOMAIN).strip() or DEFAULT_V2_DOMAIN
    out.append(primary)
    for extra in os.environ.get("MW_FEED_CRYPTO_V2_FALLBACK_DOMAINS", "").split(","):
        d = extra.strip()
        if d and d not in out:
            out.append(d)
    if DEFAULT_V2_DOMAIN not in out:
        out.append(DEFAULT_V2_DOMAIN)
    return out

def encrypt_text(plaintext: str, version: str | None = None) -> str:
    ver = (version or os.environ.get("MW_FEED_CRYPTO_VER", "V1")).strip().upper()
    if ver not in ("V1", "V2"):
        ver = "V1"
    iv = os.urandom(12)
    key = derive_key_v2() if ver == "V2" else derive_key()
    aad = AAD_V2 if ver == "V2" else AAD_V1
    ct = AESGCM(key).encrypt(iv, plaintext.encode("utf-8"), aad)
    iv_b64 = base64.urlsafe_b64encode(iv).decode("ascii")
    ct_b64 = base64.urlsafe_b64encode(ct).decode("ascii")
    return f"{ver}:{iv_b64}:{ct_b64}"

def _parse_envelope(s: str, ver: str) -> tuple[bytes, bytes]:
    parts = s.split(":", 2)
    if len(parts) != 3 or not parts[1] or not parts[2]:
        raise ValueError(f"Malformed {ver} envelope")
    iv = _b64u_decode(parts[1])
    if len(iv) != 12:
        raise ValueError(f"Invalid {ver} GCM IV length")
    ct = _b64u_decode(parts[2])
    if len(ct) < 16:
        raise ValueError(f"Invalid {ver} GCM ciphertext length")
    return iv, ct

def decrypt_text(packed: str) -> str:
    s = packed.strip().lstrip("\ufeff")
    if s.startswith("V1:"):
        iv, ct = _parse_envelope(s, "V1")
        return AESGCM(derive_key()).decrypt(iv, ct, AAD_V1).decode("utf-8")
    if s.startswith("V2:"):
        iv, ct = _parse_envelope(s, "V2")
        last_err = None
        for dom in _v2_decrypt_domains():
            try:
                return AESGCM(derive_key_v2(dom)).decrypt(iv, ct, AAD_V2).decode("utf-8")
            except Exception as ex:
                last_err = ex
        raise last_err if last_err is not None else ValueError("V2 decryption failed")
    return s

if __name__ == "__main__":
    if len(sys.argv) < 4 or sys.argv[1] not in ("enc", "dec", "enc2"):
        sys.exit("Usage: mw_feed_crypto.py <enc|enc2|dec> <in_file> <out_file|->")
    mode, inp, outp = sys.argv[1], sys.argv[2], sys.argv[3]
    with open(inp, "r", encoding="utf-8") as fin:
        raw = fin.read()
    if mode == "enc":
        res = encrypt_text(raw, "V1")
    elif mode == "enc2":
        res = encrypt_text(raw, "V2")
    else:
        res = decrypt_text(raw)
    if outp == "-":
        sys.stdout.write(res)
    else:
        with open(outp, "w", encoding="utf-8") as fout:
            fout.write(res)
        print(f"[OK] {mode.upper()}: {inp} -> {outp} ({len(res)} B)")
