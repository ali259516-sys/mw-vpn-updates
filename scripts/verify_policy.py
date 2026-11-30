#!/usr/bin/env python3
import base64, gzip, json, os, re, subprocess, sys, tempfile, time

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
    with open(msg_p, "wb") as f: f.write(payload.encode("utf-8"))
    with open(sig_p, "wb") as f: f.write(sig_der)
    r = subprocess.run(
        ["openssl", "dgst", "-sha256", "-verify", pub_pem_path, "-signature", sig_p, msg_p],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    if r.returncode != 0:
        raise ValueError(f"ECDSA verification FAILED for {label}: {r.stdout.strip()} {r.stderr.strip()}")

def b64u_json(s: str, label: str) -> dict:
    pad = s + "=" * (-len(s) % 4)
    obj = json.loads(base64.urlsafe_b64decode(pad.encode("ascii")).decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError(f"{label} decoded payload is not a JSON object")
    return obj

def gz_b64_size(raw_bytes: bytes) -> int:
    return len(base64.b64encode(gzip.compress(raw_bytes, compresslevel=9)))

def main():
    if not os.path.isfile(POLICY_FILE):
        sys.exit(f"[FAIL] Policy file not found: {POLICY_FILE}")

    raw_bytes = open(POLICY_FILE, "rb").read()
    m = json.loads(raw_bytes.decode("utf-8"))

    seq = int(m["seq"])
    ver_code = int(m["version_code"])
    ver_name = str(m.get("version_name", "")).strip()
    min_ver = int(m.get("min_version_code", 0))
    apk_url = str(m.get("apk_url", "")).strip()
    apk_sha = str(m.get("apk_sha256", "")).strip().lower()
    apk_size = int(m.get("apk_size", 0))
    changelog = str(m.get("changelog", "")).strip()
    kill_sw = bool(m.get("kill_switch", False))
    kill_msg = str(m.get("kill_message", "")).strip()
    rev_list = sorted({str(x).strip().upper() for x in (m.get("revoked_devices") or []) if str(x).strip()})
    rev_csv = ",".join(rev_list)

    if seq <= 0: sys.exit("[FAIL] seq must be > 0")
    if apk_url and not apk_url.startswith("https://"): sys.exit(f"[FAIL] apk_url must start with https://")
    if apk_sha and not re.fullmatch(r"[0-9a-f]{64}", apk_sha): sys.exit("[FAIL] apk_sha256 is not valid 64-hex SHA-256")

    canon_v1 = f"MWVPN_OTA_V1|{seq}|{ver_code}|{ver_name}|{min_ver}|{apk_url}|{apk_sha}|{apk_size}|{changelog}"
    canon_v2 = f"MWVPN_CTRL_V2|{seq}|{ver_code}|{ver_name}|{min_ver}|{apk_url}|{apk_sha}|{apk_size}|{changelog}|{'1' if kill_sw else '0'}|{kill_msg}|{rev_csv}"

    sig_v1 = str(m.get("sig", "")).strip()
    sig_v2 = str(m.get("sig_v2", "")).strip()
    ext_b64 = str(m.get("ext_b64", "")).strip()
    sig_ext = str(m.get("sig_ext", "")).strip()

    ch_sizes = {"update.json": gz_b64_size(raw_bytes)}
    ch_sigs = []
    ads_items_cnt = 0
    push_active = False

    with tempfile.TemporaryDirectory(prefix="mw_guard_") as td:
        pub_p = os.path.join(td, "pub.pem")
        with open(pub_p, "w", encoding="ascii") as f: f.write(pub_pem_text())

        verify_ecdsa(canon_v1, sig_v1, pub_p, td, "sig_v1")
        verify_ecdsa(canon_v2, sig_v2, pub_p, td, "sig_v2")
        ext_obj = {}
        if ext_b64:
            verify_ecdsa(f"MWVPN_EXT_V1|{seq}|{ext_b64}", sig_ext, pub_p, td, "sig_ext")
            ext_obj = b64u_json(ext_b64, "ext_b64")
        ch_sigs.append(f"update(v1+v2{'+ext' if ext_b64 else ''})=VALID")

        if os.path.isfile("push.json"):
            pb = open("push.json", "rb").read()
            po = json.loads(pb.decode("utf-8"))
            p_seq = int(po.get("seq", 0))
            if p_seq <= 0: raise ValueError("push.json seq must be > 0")
            p_id = int(po.get("id", 0))
            p_canon = f"MWVPN_PUSH_V1|{p_seq}|{p_id}|{str(po.get('title', '')).strip()}|{str(po.get('body', '')).strip()}|{str(po.get('url', '')).strip()}|{str(po.get('img_url', '')).strip()}"
            verify_ecdsa(p_canon, str(po.get("sig_push", "")).strip(), pub_p, td, "sig_push")
            ch_sizes["push.json"] = gz_b64_size(pb)
            ch_sigs.append("push=VALID")
            push_active = p_id > 0

        if os.path.isfile("ads.json"):
            ab_raw = open("ads.json", "rb").read()
            ao = json.loads(ab_raw.decode("utf-8"))
            a_seq = int(ao.get("seq", 0))
            a_b64 = str(ao.get("ads_b64", "")).strip()
            if a_seq <= 0 or not a_b64: raise ValueError("ads.json invalid seq or ads_b64")
            verify_ecdsa(f"MWVPN_ADS_V1|{a_seq}|{a_b64}", str(ao.get("sig_ads", "")).strip(), pub_p, td, "sig_ads")
            ads_obj = b64u_json(a_b64, "ads_b64")
            ads_items_cnt = len(((ads_obj.get("ads") or {}).get("items") or []))
            ch_sizes["ads.json"] = gz_b64_size(ab_raw)
            ch_sigs.append("ads=VALID")

        if os.path.isfile("network.json"):
            nb_raw = open("network.json", "rb").read()
            no = json.loads(nb_raw.decode("utf-8"))
            n_seq = int(no.get("seq", 0))
            n_b64 = str(no.get("net_b64", "")).strip()
            if n_seq <= 0 or not n_b64: raise ValueError("network.json invalid seq or net_b64")
            verify_ecdsa(f"MWVPN_NET_V1|{n_seq}|{n_b64}", str(no.get("sig_net", "")).strip(), pub_p, td, "sig_net")
            b64u_json(n_b64, "net_b64")
            ch_sizes["network.json"] = gz_b64_size(nb_raw)
            ch_sigs.append("network=VALID")

    now_ms = int(time.time() * 1000)
    grants = ext_obj.get("grants") if isinstance(ext_obj.get("grants"), dict) else {}
    g_active = g_expired = 0
    for g in grants.values():
        if isinstance(g, dict):
            exp = int(g.get("exp", 0) or 0)
            if exp == 0 or exp > now_ms: g_active += 1
            else: g_expired += 1
    if not os.path.isfile("ads.json") and isinstance(ext_obj.get("ads"), dict):
        ads_items_cnt = len(ext_obj["ads"].get("items") or [])
    if not os.path.isfile("push.json") and isinstance(ext_obj.get("push_ad"), dict):
        push_active = int(ext_obj["push_ad"].get("id", 0) or 0) > 0

    over_budget = [f"{k}={v}B" for k, v in ch_sizes.items() if v > FCM_INLINE_LIMIT]
    sizes_str = " | ".join(f"{k}={v}B" for k, v in ch_sizes.items())
    lines = [
        "=== MW VPN CI Policy Guard (4-Channel Zero-Trust) ===",
        f"  [OK] ECDSA P-256 Signatures : {' | '.join(ch_sigs)}",
        f"  [OK] Policy Release         : seq={seq} | v{ver_name} (code={ver_code}, min={min_ver}) | kill_switch={kill_sw}",
        f"  [OK] Content Stats          : grants={g_active} active / {g_expired} expired | revoked={len(rev_list)} | banners={ads_items_cnt} | top_push={'ON' if push_active else 'OFF'}",
        f"  [{'WARN' if over_budget else 'OK'}] FCM Inline GZIP Sizes  : {sizes_str} (limit {FCM_INLINE_LIMIT}B)",
    ]
    report = "\n".join(lines)
    print(report)

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as sf:
            sf.write("### MW VPN Policy Guard Report\n```text\n" + report + "\n```\n")
    if over_budget:
        print(f"::warning::FCM inline GZIP threshold exceeded: {', '.join(over_budget)}")
    if g_expired > 0:
        print(f"::notice::{g_expired} expired grant(s) remain in update.json — consider pruning from MW Admin.")

if __name__ == "__main__":
    main()
