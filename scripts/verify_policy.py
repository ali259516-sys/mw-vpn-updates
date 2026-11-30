#!/usr/bin/env python3
import base64
import gzip
import json
import os
import re
import subprocess
import sys
import tempfile
import time

PUB_X509_B64 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEqYswGYsF0bZHJSnUXCbqfJFNOrzOeeU7CzwZhuPdAauuvVLlXGpg1lXgc3ApkjsWjoIuVsAxXBaIlIZxBhXBGQ=="
FCM_INLINE_LIMIT = 3650
POLICY_FILE = sys.argv[1] if len(sys.argv) > 1 else "update.json"

def pub_pem_text():
    lines = [PUB_X509_B64[i:i+64] for i in range(0, len(PUB_X509_B64), 64)]
    return "-----BEGIN PUBLIC KEY-----\n" + "\n".join(lines) + "\n-----END PUBLIC KEY-----\n"

def verify_ecdsa(payload: str, sig_b64url: str, pub_pem_path: str, tmp_dir: str, label: str):
    if not sig_b64url:
        raise ValueError(f"Missing signature: {label}")
    pad = sig_b64url + "=" * (-len(sig_b64url) % 4)
    sig_der = base64.urlsafe_b64decode(pad.encode("ascii"))
    msg_p = os.path.join(tmp_dir, f"{label}.msg")
    sig_p = os.path.join(tmp_dir, f"{label}.sig")
    with open(msg_p, "wb") as f:
        f.write(payload.encode("utf-8"))
    with open(sig_p, "wb") as f:
        f.write(sig_der)
    r = subprocess.run(
        ["openssl", "dgst", "-sha256", "-verify", pub_pem_path, "-signature", sig_p, msg_p],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    if r.returncode != 0:
        raise ValueError(f"ECDSA verification FAILED for {label}: {r.stdout.strip()} {r.stderr.strip()}")

def main():
    if not os.path.isfile(POLICY_FILE):
        sys.exit(f"[FAIL] Policy file not found: {POLICY_FILE}")

    raw_bytes = open(POLICY_FILE, "rb").read()
    m = json.loads(raw_bytes.decode("utf-8"))

    seq = int(m["seq"])
    ver_code = int(m["version_code"])
    ver_name = str(m.get("version_name", ""))
    min_ver = int(m.get("min_version_code", 0))
    apk_url = str(m.get("apk_url", ""))
    apk_sha = str(m.get("apk_sha256", ""))
    apk_size = int(m.get("apk_size", 0))
    changelog = str(m.get("changelog", ""))
    kill_sw = bool(m.get("kill_switch", False))
    kill_msg = str(m.get("kill_message", ""))
    rev_list = [str(x).strip().upper() for x in (m.get("revoked_devices") or []) if str(x).strip()]
    rev_csv = ",".join(rev_list)

    if seq <= 0:
        sys.exit("[FAIL] seq must be > 0")
    if apk_url and not apk_url.startswith("https://"):
        sys.exit(f"[FAIL] apk_url must start with https:// (got: {apk_url})")
    if apk_sha and not re.fullmatch(r"[0-9a-fA-F]{64}", apk_sha):
        sys.exit(f"[FAIL] apk_sha256 is not valid 64-hex SHA-256")

    canon_v1 = f"MWVPN_OTA_V1|{seq}|{ver_code}|{ver_name}|{min_ver}|{apk_url}|{apk_sha}|{apk_size}|{changelog}"
    canon_v2 = f"MWVPN_CTRL_V2|{seq}|{ver_code}|{ver_name}|{min_ver}|{apk_url}|{apk_sha}|{apk_size}|{changelog}|{'1' if kill_sw else '0'}|{kill_msg}|{rev_csv}"

    sig_v1 = str(m.get("sig", "")).strip()
    sig_v2 = str(m.get("sig_v2", "")).strip()
    ext_b64 = str(m.get("ext_b64", "")).strip()
    sig_ext = str(m.get("sig_ext", "")).strip()

    with tempfile.TemporaryDirectory(prefix="mw_guard_") as td:
        pub_p = os.path.join(td, "pub.pem")
        with open(pub_p, "w", encoding="ascii") as f:
            f.write(pub_pem_text())

        verify_ecdsa(canon_v1, sig_v1, pub_p, td, "sig_v1")
        verify_ecdsa(canon_v2, sig_v2, pub_p, td, "sig_v2")

        ext_obj = {}
        if ext_b64:
            verify_ecdsa(f"MWVPN_EXT_V1|{seq}|{ext_b64}", sig_ext, pub_p, td, "sig_ext")
            pad = ext_b64 + "=" * (-len(ext_b64) % 4)
            ext_obj = json.loads(base64.urlsafe_b64decode(pad.encode("ascii")).decode("utf-8"))
        if os.path.isfile("push.json"):
            po = json.load(open("push.json", encoding="utf-8"))
            p_seq = int(po.get("seq", 0))
            p_canon = f"MWVPN_PUSH_V1|{p_seq}|{int(po.get('id', 0))}|{po.get('title', '')}|{po.get('body', '')}|{po.get('url', '')}|{po.get('img_url', '')}"
            verify_ecdsa(p_canon, str(po.get("sig_push", "")).strip(), pub_p, td, "sig_push")
        if os.path.isfile("ads.json"):
            ao = json.load(open("ads.json", encoding="utf-8"))
            a_seq = int(ao.get("seq", 0))
            a_b64 = str(ao.get("ads_b64", "")).strip()
            verify_ecdsa(f"MWVPN_ADS_V1|{a_seq}|{a_b64}", str(ao.get("sig_ads", "")).strip(), pub_p, td, "sig_ads")
        if os.path.isfile("network.json"):
            no = json.load(open("network.json", encoding="utf-8"))
            n_seq = int(no.get("seq", 0))
            n_b64 = str(no.get("net_b64", "")).strip()
            verify_ecdsa(f"MWVPN_NET_V1|{n_seq}|{n_b64}", str(no.get("sig_net", "")).strip(), pub_p, td, "sig_net")


    # FCM inline GZIP payload size check
    gz_b64_len = len(base64.b64encode(gzip.compress(raw_bytes, compresslevel=9)))
    fcm_ok = gz_b64_len <= FCM_INLINE_LIMIT

    # Policy health stats
    now_ms = int(time.time() * 1000)
    grants = ext_obj.get("grants") if isinstance(ext_obj.get("grants"), dict) else {}
    g_active = g_expired = 0
    for g in grants.values():
        if isinstance(g, dict):
            exp = int(g.get("exp", 0) or 0)
            if exp == 0 or exp > now_ms:
                g_active += 1
            else:
                g_expired += 1
    ads_items = ((ext_obj.get("ads") or {}).get("items") or []) if isinstance(ext_obj.get("ads"), dict) else []
    push_ad = ext_obj.get("push_ad") if isinstance(ext_obj.get("push_ad"), dict) else {}
    push_active = int(push_ad.get("id", 0) or 0) > 0

    lines = [
        "=== MW VPN CI Policy Guard ===",
        f"  [OK] ECDSA P-256 Signatures : sig_v1=VALID | sig_v2=VALID | sig_ext={'VALID' if ext_b64 else 'N/A'}",
        f"  [OK] Policy Release         : seq={seq} | v{ver_name} (code={ver_code}, min={min_ver}) | kill_switch={kill_sw}",
        f"  [OK] Content Stats          : grants={g_active} active / {g_expired} expired | revoked={len(rev_list)} | banners={len(ads_items)} | top_push={'ON' if push_active else 'OFF'}",
        f"  [{'OK' if fcm_ok else 'WARN'}] FCM Inline GZIP Size  : {gz_b64_len} / {FCM_INLINE_LIMIT} bytes ({'0-HTTP instant OK' if fcm_ok else 'EXCEEDS 3650B -> prune expired grants!'})",
    ]
    report = "\n".join(lines)
    print(report)

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as sf:
            sf.write("### MW VPN Policy Guard Report\n```text\n" + report + "\n```\n")

    if not fcm_ok:
        print("::warning::update.json compressed size exceeds 3650B FCM inline threshold!")
    if g_expired > 0:
        print(f"::notice::{g_expired} expired grant(s) remain in update.json — consider pruning from MW Admin.")

if __name__ == "__main__":
    main()
