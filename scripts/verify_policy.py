#!/usr/bin/env python3
import base64, gzip, hashlib, json, os, re, subprocess, sys, tempfile, time, urllib.error, urllib.parse, urllib.request

PUB_X509_B64 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEqYswGYsF0bZHJSnUXCbqfJFNOrzOeeU7CzwZhuPdAauuvVLlXGpg1lXgc3ApkjsWjoIuVsAxXBaIlIZxBhXBGQ=="
FCM_INLINE_LIMIT = 3650
POLICY_FILE = sys.argv[1] if len(sys.argv) > 1 else "update.json"
BASE_DIR = os.path.dirname(os.path.abspath(POLICY_FILE)) or "."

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

def b64u_decode_bytes(s: str) -> bytes:
    pad = s + "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(pad.encode("ascii"))

def b64u_json(s: str, label: str) -> dict:
    obj = json.loads(b64u_decode_bytes(s).decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError(f"{label} decoded payload is not a JSON object")
    return obj

def gz_b64_size(raw_bytes: bytes) -> int:
    return len(base64.b64encode(gzip.compress(raw_bytes, compresslevel=9)))

def verify_remote_release_apk(apk_url: str, expected_size: int):
    max_bytes = max(expected_size + 4096, 64 * 1024 * 1024)
    last_err = None
    for attempt in range(3):
        req = urllib.request.Request(apk_url, headers={"User-Agent": "MW-PolicyGuard/3.0"})
        try:
            with urllib.request.urlopen(req, timeout=45) as resp:
                h = hashlib.sha256()
                total = 0
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        raise ValueError(f"Remote APK exceeds safety limit ({total} > {max_bytes})")
                    h.update(chunk)
                return total, h.hexdigest()
        except urllib.error.HTTPError as e:
            last_err = RuntimeError(f"HTTP {e.code} fetching release APK: {apk_url}")
            if e.code in (429, 500, 502, 503, 504) and attempt < 2:
                time.sleep(2 * (attempt + 1))
                continue
            raise last_err
        except Exception as ex:
            last_err = ex
            if attempt < 2:
                time.sleep(2 * (attempt + 1))
                continue
            raise last_err
    raise last_err

def apk_meta_unchanged_from_prev(apk_url: str, apk_sha: str, apk_size: int) -> bool:
    try:
        repo_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        base_ref = "HEAD~1"
        ev_path = os.environ.get("GITHUB_EVENT_PATH", "").strip()
        if ev_path and os.path.isfile(ev_path):
            try:
                with open(ev_path, "r", encoding="utf-8") as _ef:
                    _ev = json.load(_ef)
                _bef = str(_ev.get("before") or "").strip()
                if len(_bef) == 40 and set(_bef) != {"0"}:
                    base_ref = _bef
            except Exception:
                pass
        prev_raw = subprocess.check_output(
            ["git", "show", f"{base_ref}:update.json"],
            cwd=repo_dir, stderr=subprocess.DEVNULL, text=True
        )
        prev_obj = json.loads(prev_raw)
        return (
            str(prev_obj.get("apk_url", "")).strip() == apk_url
            and str(prev_obj.get("apk_sha256", "")).strip().lower() == apk_sha
            and int(prev_obj.get("apk_size", 0) or 0) == apk_size
        )
    except Exception:
        return False

def check_prev_seq(fname: str, new_seq: int):
    try:
        prev_raw = subprocess.check_output(
            ["git", "show", f"HEAD~1:{fname}"],
            cwd=BASE_DIR, stderr=subprocess.DEVNULL, text=True
        )
        prev_obj = json.loads(prev_raw)
        prev_seq = int(prev_obj.get("seq", 0))
        if prev_seq > 0 and new_seq < prev_seq:
            raise ValueError(f"Anti-rollback FAILED for {fname}: seq {new_seq} < prev {prev_seq}")
    except (subprocess.CalledProcessError, FileNotFoundError):
        pass

def main():
    if not os.path.isfile(POLICY_FILE):
        sys.exit(f"[FAIL] Policy file not found: {POLICY_FILE}")

    for req_ch in ("push.json", "ads.json", "network.json"):
        req_p = os.path.join(BASE_DIR, req_ch)
        if not os.path.isfile(req_p):
            sys.exit(f"[FAIL] Required signed channel missing: {req_ch}")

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

    if seq <= 0:
        sys.exit("[FAIL] seq must be > 0")
    if ver_code <= 0 or min_ver < 0 or min_ver > ver_code:
        sys.exit(f"[FAIL] Invalid version bounds: version_code={ver_code}, min_version_code={min_ver}")
    if not apk_url or not apk_url.startswith("https://"):
        sys.exit("[FAIL] apk_url must start with https://")
    if not re.fullmatch(r"[0-9a-f]{64}", apk_sha):
        sys.exit("[FAIL] apk_sha256 is not valid 64-hex SHA-256")
    if apk_size <= 0:
        sys.exit("[FAIL] apk_size must be > 0")

    apk_clean_url = apk_url.split("?")[0]
    apk_fname = urllib.parse.unquote(os.path.basename(apk_clean_url))
    local_apk = os.path.join(BASE_DIR, "releases", apk_fname)
    is_gh_release = bool(re.fullmatch(
        r"https://github\.com/[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+/releases/download/[^/\s]+/[^/\s]+\.apk",
        apk_clean_url,
    ))
    is_cf_mirror_apk = bool(re.fullmatch(
        r"https://[A-Za-z0-9.\-]+/apk/[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+\.apk",
        apk_clean_url,
    ))
    apk_source_tag = "local"
    if is_cf_mirror_apk or is_gh_release:
        apk_source_tag = "CF-Mirror-APK" if is_cf_mirror_apk else "GitHub-Release"
        force_apk = os.environ.get("MW_FORCE_APK_VERIFY", "0").strip() == "1"
        if os.environ.get("MW_OFFLINE_VERIFY", "0").strip() == "1":
            print(f"  [INFO] Offline verify mode: skipped remote SHA-256 fetch for {apk_fname}")
        elif not force_apk and apk_meta_unchanged_from_prev(apk_url, apk_sha, apk_size):
            print(f"  [INFO] APK unchanged from base commit ({apk_fname}) — skipped remote download (ECDSA strictly verified)")
        else:
            real_size, real_sha = verify_remote_release_apk(apk_url, apk_size)
            if real_size != apk_size:
                sys.exit(f"[FAIL] Remote APK size mismatch ({apk_source_tag}): manifest={apk_size}, remote={real_size}")
            if real_sha != apk_sha:
                sys.exit(f"[FAIL] Remote APK SHA-256 mismatch ({apk_source_tag}): manifest={apk_sha}, remote={real_sha}")
    elif os.path.isfile(local_apk):
        real_size = os.path.getsize(local_apk)
        h_loc = hashlib.sha256()
        with open(local_apk, "rb") as af:
            while True:
                blk = af.read(65536)
                if not blk:
                    break
                h_loc.update(blk)
        real_sha = h_loc.hexdigest()
        if real_size != apk_size:
            sys.exit(f"[FAIL] Local APK size mismatch: manifest={apk_size}, file={real_size}")
        if real_sha != apk_sha:
            sys.exit(f"[FAIL] Local APK SHA-256 mismatch: manifest={apk_sha}, file={real_sha}")
    else:
        sys.exit(f"[FAIL] Referenced APK not found in releases/ and not a valid Mirror/Release URL: {apk_fname}")

    check_prev_seq("update.json", seq)

    canon_v1 = f"MWVPN_OTA_V1|{seq}|{ver_code}|{ver_name}|{min_ver}|{apk_url}|{apk_sha}|{apk_size}|{changelog}"
    canon_v2 = f"MWVPN_CTRL_V2|{seq}|{ver_code}|{ver_name}|{min_ver}|{apk_url}|{apk_sha}|{apk_size}|{changelog}|{'1' if kill_sw else '0'}|{kill_msg}|{rev_csv}"

    sig_v1 = str(m.get("sig", "")).strip()
    sig_v2 = str(m.get("sig_v2", "")).strip()
    ext_b64 = str(m.get("ext_b64", "")).strip()
    sig_ext = str(m.get("sig_ext", "")).strip()

    ch_sizes = {"update.json": gz_b64_size(raw_bytes)}
    ch_sigs = []

    with tempfile.TemporaryDirectory(prefix="mw_guard_") as td:
        pub_p = os.path.join(td, "pub.pem")
        with open(pub_p, "w", encoding="ascii") as f:
            f.write(pub_pem_text())

        verify_ecdsa(canon_v1, sig_v1, pub_p, td, "sig_v1")
        verify_ecdsa(canon_v2, sig_v2, pub_p, td, "sig_v2")
        ext_obj = {}
        if ext_b64:
            verify_ecdsa(f"MWVPN_EXT_V1|{seq}|{ext_b64}", sig_ext, pub_p, td, "sig_ext")
            ext_obj = b64u_json(ext_b64, "ext_b64")
            for mu in (ext_obj.get("ctrl_mirrors") or []):
                if not isinstance(mu, str) or not mu.startswith("https://"):
                    raise ValueError(f"Invalid ctrl_mirror URL: {mu}")
        ch_sigs.append(f"update(v1+v2{'+ext' if ext_b64 else ''})=VALID")

        pb = open(os.path.join(BASE_DIR, "push.json"), "rb").read()
        po = json.loads(pb.decode("utf-8"))
        p_seq = int(po.get("seq", 0))
        if p_seq <= 0:
            raise ValueError("push.json seq must be > 0")
        check_prev_seq("push.json", p_seq)
        p_id = int(po.get("id", 0))
        p_canon = f"MWVPN_PUSH_V1|{p_seq}|{p_id}|{str(po.get('title', '')).strip()}|{str(po.get('body', '')).strip()}|{str(po.get('url', '')).strip()}|{str(po.get('img_url', '')).strip()}"
        verify_ecdsa(p_canon, str(po.get("sig_push", "")).strip(), pub_p, td, "sig_push")
        ch_sizes["push.json"] = gz_b64_size(pb)
        ch_sigs.append("push=VALID")
        push_active = p_id > 0

        ab_raw = open(os.path.join(BASE_DIR, "ads.json"), "rb").read()
        ao = json.loads(ab_raw.decode("utf-8"))
        a_seq = int(ao.get("seq", 0))
        a_b64 = str(ao.get("ads_b64", "")).strip()
        if a_seq <= 0 or not a_b64:
            raise ValueError("ads.json invalid seq or ads_b64")
        check_prev_seq("ads.json", a_seq)
        verify_ecdsa(f"MWVPN_ADS_V1|{a_seq}|{a_b64}", str(ao.get("sig_ads", "")).strip(), pub_p, td, "sig_ads")
        ads_obj = b64u_json(a_b64, "ads_b64")
        ads_items = (ads_obj.get("ads") or {}).get("items") or []
        for it in ads_items:
            if isinstance(it, dict):
                iu = str(it.get("img_url", "")).strip()
                lu = str(it.get("url", "")).strip()
                if iu and not iu.startswith("https://"):
                    raise ValueError(f"Invalid ad img_url: {iu}")
                if lu and not lu.startswith("https://"):
                    raise ValueError(f"Invalid ad url: {lu}")
        ads_items_cnt = len(ads_items)
        ch_sizes["ads.json"] = gz_b64_size(ab_raw)
        ch_sigs.append("ads=VALID")

        nb_raw = open(os.path.join(BASE_DIR, "network.json"), "rb").read()
        no = json.loads(nb_raw.decode("utf-8"))
        n_seq = int(no.get("seq", 0))
        n_b64 = str(no.get("net_b64", "")).strip()
        if n_seq <= 0 or not n_b64:
            raise ValueError("network.json invalid seq or net_b64")
        check_prev_seq("network.json", n_seq)
        verify_ecdsa(f"MWVPN_NET_V1|{n_seq}|{n_b64}", str(no.get("sig_net", "")).strip(), pub_p, td, "sig_net")
        net_obj = b64u_json(n_b64, "net_b64")
        vip_enc = str(net_obj.get("vip_enc", "")).strip()
        if vip_enc:
            parts = vip_enc.split(":")
            if len(parts) != 3 or parts[0] not in ("V1", "V2"):
                raise ValueError("network.json vip_enc malformed envelope")
            iv_bytes = b64u_decode_bytes(parts[1])
            ct_bytes = b64u_decode_bytes(parts[2])
            if len(iv_bytes) != 12 or len(ct_bytes) < 17:
                raise ValueError("network.json vip_enc invalid AES-GCM iv/ct length")
        ch_sizes["network.json"] = gz_b64_size(nb_raw)
        ch_sigs.append("network=VALID")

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

    over_budget = [
        f"{k}={v}B" for k, v in ch_sizes.items()
        if (k != "network.json" and v > FCM_INLINE_LIMIT) or (k == "network.json" and len(nb_raw) > 131072)
    ]
    sizes_str = " | ".join(f"{k}={v}B" for k, v in ch_sizes.items())
    lines = [
        "=== MW VPN CI Policy Guard (4-Channel Zero-Trust v2) ===",
        f"  [OK] ECDSA P-256 Signatures : {' | '.join(ch_sigs)}",
        f"  [OK] Policy & APK Match     : seq={seq} | v{ver_name} (code={ver_code}, min={min_ver}) | {apk_fname} ({apk_size}B, {apk_source_tag}) ✓",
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
