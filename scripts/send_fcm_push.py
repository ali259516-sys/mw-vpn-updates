#!/usr/bin/env python3
import base64, gzip, json, os, subprocess, sys, tempfile, time, urllib.error, urllib.parse, urllib.request

PUB_X509_B64 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEqYswGYsF0bZHJSnUXCbqfJFNOrzOeeU7CzwZhuPdAauuvVLlXGpg1lXgc3ApkjsWjoIuVsAxXBaIlIZxBhXBGQ=="
VALID_CHANNELS = ("push.json", "ads.json", "network.json", "update.json")

def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

def pub_pem_text() -> str:
    lines = [PUB_X509_B64[i:i+64] for i in range(0, len(PUB_X509_B64), 64)]
    return "-----BEGIN PUBLIC KEY-----\n" + "\n".join(lines) + "\n-----END PUBLIC KEY-----\n"

def verify_ecdsa_sig(payload: str, sig_b64url: str, label: str) -> None:
    if not sig_b64url:
        raise ValueError(f"Missing ECDSA signature: {label}")
    pad = sig_b64url + "=" * (-len(sig_b64url) % 4)
    sig_der = base64.urlsafe_b64decode(pad.encode("ascii"))
    with tempfile.TemporaryDirectory(prefix="mw_fcm_ecdsa_") as td:
        pub_p = os.path.join(td, "pub.pem")
        msg_p = os.path.join(td, "msg.bin")
        sig_p = os.path.join(td, "sig.der")
        open(pub_p, "w", encoding="ascii").write(pub_pem_text())
        open(msg_p, "wb").write(payload.encode("utf-8"))
        open(sig_p, "wb").write(sig_der)
        r = subprocess.run(
            ["openssl", "dgst", "-sha256", "-verify", pub_p, "-signature", sig_p, msg_p],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )
        if r.returncode != 0:
            raise ValueError(f"ECDSA FAILED ({label}): {r.stderr.strip()}")

def http_post_retry(url: str, data: bytes, headers: dict, label: str, attempts: int = 3) -> str:
    last_err = None
    for idx in range(1, attempts + 1):
        req = urllib.request.Request(url, data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                return resp.read().decode("utf-8", errors="ignore")
        except urllib.error.HTTPError as e:
            err_body = e.read().decode("utf-8", errors="ignore")
            last_err = RuntimeError(f"{label} HTTP {e.code}: {err_body}")
            if e.code in (429, 500, 502, 503, 504) and idx < attempts:
                time.sleep(idx * 2)
                continue
            raise last_err
        except Exception as ex:
            last_err = ex
            if idx < attempts:
                time.sleep(idx * 2)
                continue
            raise last_err
    raise last_err

def get_oauth2_token(sa: dict) -> str:
    now = int(time.time())
    header = {"alg": "RS256", "typ": "JWT"}
    claims = {
        "iss": sa["client_email"],
        "scope": "https://www.googleapis.com/auth/firebase.messaging",
        "aud": sa.get("token_uri", "https://oauth2.googleapis.com/token"),
        "iat": now, "exp": now + 3600,
    }
    signing_input = f"{b64u(json.dumps(header, separators=(',', ':')).encode())}.{b64u(json.dumps(claims, separators=(',', ':')).encode())}"
    with tempfile.NamedTemporaryFile("w", delete=False) as kf:
        kf.write(sa["private_key"])
        key_path = kf.name
    try:
        os.chmod(key_path, 0o600)
        sig = subprocess.check_output(["openssl", "dgst", "-sha256", "-sign", key_path], input=signing_input.encode("ascii"))
    finally:
        try:
            os.remove(key_path)
        except OSError:
            pass
    form = urllib.parse.urlencode({"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": f"{signing_input}.{b64u(sig)}"}).encode("ascii")
    raw_tok = http_post_retry(sa.get("token_uri", "https://oauth2.googleapis.com/token"), form, {"Content-Type": "application/x-www-form-urlencoded"}, "OAuth2", 3)
    return json.loads(raw_tok)["access_token"]

def detect_changed_targets() -> list:
    if os.environ.get("GITHUB_EVENT_NAME", "").strip().lower() == "workflow_dispatch":
        # MW_FCM_DISPATCH_CHANNELS_V1: Optional MW_FCM_CHANNEL=all | update.json,network.json,...
        ch_env = os.environ.get("MW_FCM_CHANNEL", "").strip().lower()
        if ch_env == "all":
            return [c for c in VALID_CHANNELS if os.path.isfile(c)]
        if ch_env:
            picked = []
            for tok in ch_env.split(","):
                name = tok.strip()
                if name and not name.endswith(".json"):
                    name += ".json"
                if name in VALID_CHANNELS and os.path.isfile(name) and name not in picked:
                    picked.append(name)
            if picked:
                return picked
        return ["update.json"] if os.path.isfile("update.json") else []
    before = os.environ.get("GITHUB_EVENT_BEFORE", "").strip()
    if before and len(before) == 40 and set(before) != {"0"}:
        try:
            out = subprocess.check_output(["git", "diff", "--name-only", before, "HEAD"], text=True, stderr=subprocess.DEVNULL)
            changed = [ln.strip() for ln in out.splitlines() if ln.strip() in VALID_CHANNELS]
            if changed:
                return list(dict.fromkeys(changed))
        except Exception:
            pass
    try:
        out = subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD"], text=True)
        changed = [ln.strip() for ln in out.splitlines() if ln.strip() in VALID_CHANNELS]
        if changed:
            return list(dict.fromkeys(changed))
    except Exception:
        pass
    return ["update.json"] if os.path.isfile("update.json") else []

def validate_file_cryptographically(fname: str, raw_bytes: bytes) -> dict:
    obj = json.loads(raw_bytes.decode("utf-8"))
    if not isinstance(obj, dict) or int(obj.get("seq", 0)) <= 0:
        raise ValueError(f"{fname} invalid root or seq")
    seq = int(obj["seq"])
    if fname == "push.json":
        p_id = int(obj.get("id", 0))
        canon = f"MWVPN_PUSH_V1|{seq}|{p_id}|{str(obj.get('title', '')).strip()}|{str(obj.get('body', '')).strip()}|{str(obj.get('url', '')).strip()}|{str(obj.get('img_url', '')).strip()}"
        verify_ecdsa_sig(canon, str(obj.get("sig_push", "")).strip(), "sig_push")
    elif fname == "ads.json":
        ab = str(obj.get("ads_b64", "")).strip()
        verify_ecdsa_sig(f"MWVPN_ADS_V1|{seq}|{ab}", str(obj.get("sig_ads", "")).strip(), "sig_ads")
        json.loads(base64.urlsafe_b64decode(ab + "=" * (-len(ab) % 4)).decode("utf-8"))
    elif fname == "network.json":
        nb = str(obj.get("net_b64", "")).strip()
        verify_ecdsa_sig(f"MWVPN_NET_V1|{seq}|{nb}", str(obj.get("sig_net", "")).strip(), "sig_net")
        json.loads(base64.urlsafe_b64decode(nb + "=" * (-len(nb) % 4)).decode("utf-8"))
    else:
        ver_code = int(obj.get("version_code", 0))
        ver_name = str(obj.get("version_name", "")).strip()
        min_ver = int(obj.get("min_version_code", 0))
        apk_url = str(obj.get("apk_url", "")).strip()
        apk_sha = str(obj.get("apk_sha256", "")).strip().lower()
        apk_size = int(obj.get("apk_size", 0))
        changelog = str(obj.get("changelog", "")).strip()
        kill_flag = "1" if bool(obj.get("kill_switch", False)) else "0"
        kill_msg = str(obj.get("kill_message", "")).strip()
        rev_csv = ",".join(sorted({str(x).strip().upper() for x in (obj.get("revoked_devices") or []) if str(x).strip()}))

        canon_v1 = f"MWVPN_OTA_V1|{seq}|{ver_code}|{ver_name}|{min_ver}|{apk_url}|{apk_sha}|{apk_size}|{changelog}"
        verify_ecdsa_sig(canon_v1, str(obj.get("sig", "")).strip(), "sig_v1")

        canon_v2 = f"MWVPN_CTRL_V2|{seq}|{ver_code}|{ver_name}|{min_ver}|{apk_url}|{apk_sha}|{apk_size}|{changelog}|{kill_flag}|{kill_msg}|{rev_csv}"
        verify_ecdsa_sig(canon_v2, str(obj.get("sig_v2", "")).strip(), "sig_v2")

        eb = str(obj.get("ext_b64", "")).strip()
        if eb:
            verify_ecdsa_sig(f"MWVPN_EXT_V1|{seq}|{eb}", str(obj.get("sig_ext", "")).strip(), "sig_ext")
            json.loads(base64.urlsafe_b64decode(eb + "=" * (-len(eb) % 4)).decode("utf-8"))
    return obj

def purge_cdn_file(fname: str) -> None:
    repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if not repo:
        return
    try:
        req = urllib.request.Request(f"https://purge.jsdelivr.net/gh/{repo}@main/{fname}", headers={"User-Agent": "MW-FCM-Guard/4.0"})
        with urllib.request.urlopen(req, timeout=8) as resp:
            resp.read(256)
    except Exception:
        pass

def send_fcm_for_verified(project_id: str, access_token: str, commit_sha: str, fname: str, raw_bytes: bytes, obj: dict) -> None:
    seq = str(obj.get("seq", 0))
    compressed = base64.b64encode(gzip.compress(raw_bytes, compresslevel=9)).decode("ascii")
    raw_gz_len = len(compressed)
    if fname == "push.json":
        kind, collapse_key, gz_key = "push", "mw_push_alert", "mw_push_gz"
    elif fname == "ads.json":
        kind, collapse_key, gz_key = "ads", "mw_ads_sync", "mw_ads_gz"
    elif fname == "network.json":
        kind, collapse_key, gz_key = "network", "mw_net_sync", "mw_net_gz"
    else:
        kind, collapse_key, gz_key = "policy", "mw_policy_sync", "mw_gz"

    data_payload = {"mw_wake": "1", "mw_kind": kind, "mw_sha": commit_sha, "mw_seq": seq, "mw_ts": str(int(time.time()))}
    gz_sent = 0
    if raw_gz_len <= 3650:
        data_payload[gz_key] = compressed
        gz_sent = raw_gz_len
    payload = {
        "message": {
            "topic": "mw_all",
            "android": {"priority": "HIGH", "collapse_key": collapse_key, "ttl": "86400s"},
            "data": data_payload,
        }
    }
    body = http_post_retry(
        f"https://fcm.googleapis.com/v1/projects/{project_id}/messages:send",
        json.dumps(payload).encode("utf-8"),
        {"Authorization": f"Bearer {access_token}", "Content-Type": "application/json; charset=UTF-8"},
        f"FCM({fname})",
        3,
    )
    print(f"[OK] Verified & High-Priority FCM sent [{fname}] (seq={seq}, sha={commit_sha[:8]}, gz={gz_sent}/{raw_gz_len}B): {body}")

def main() -> int:
    targets = [f for f in detect_changed_targets() if os.path.isfile(f)]
    if not targets:
        return 0

    verified_batch = []
    for fname in targets:
        raw_bytes = open(fname, "rb").read()
        obj = validate_file_cryptographically(fname, raw_bytes)
        verified_batch.append((fname, raw_bytes, obj))

    for fname, _, _ in verified_batch:
        purge_cdn_file(fname)

    sendable = []
    for fname, raw_bytes, obj in verified_batch:
        if fname == "push.json" and int(obj.get("id", 0)) <= 0:
            print("[SKIP] push.json has id=0 (cleared banner) — skipping high-priority fleet wakeup.")
            continue
        sendable.append((fname, raw_bytes, obj))

    if not sendable:
        return 0

    sa_raw = os.environ.get("FCM_SERVICE_ACCOUNT_JSON", "").strip()
    if not sa_raw:
        print("[ERROR] FCM_SERVICE_ACCOUNT_JSON not configured.", file=sys.stderr)
        return 1

    time.sleep(3)
    sa = json.loads(sa_raw)
    tok = get_oauth2_token(sa)
    sha = os.environ.get("GITHUB_SHA", "").strip().lower()
    for fname, raw_bytes, obj in sendable:
        send_fcm_for_verified(sa["project_id"], tok, sha, fname, raw_bytes, obj)
    return 0

if __name__ == "__main__":
    sys.exit(main())
