#!/usr/bin/env python3
import base64
import gzip
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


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
        "iat": now,
        "exp": now + 3600,
    }
    signing_input = f"{b64u(json.dumps(header, separators=(',', ':')).encode())}.{b64u(json.dumps(claims, separators=(',', ':')).encode())}"
    with tempfile.NamedTemporaryFile("w", delete=False) as kf:
        kf.write(sa["private_key"])
        key_path = kf.name
    try:
        os.chmod(key_path, 0o600)
        sig = subprocess.check_output(
            ["openssl", "dgst", "-sha256", "-sign", key_path],
            input=signing_input.encode("ascii"),
        )
    finally:
        try:
            os.remove(key_path)
        except OSError:
            pass
    assertion = f"{signing_input}.{b64u(sig)}"
    form = urllib.parse.urlencode({
        "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
        "assertion": assertion,
    }).encode("ascii")
    raw_tok = http_post_retry(
        sa.get("token_uri", "https://oauth2.googleapis.com/token"),
        form,
        {"Content-Type": "application/x-www-form-urlencoded"},
        "OAuth2",
        attempts=3,
    )
    return json.loads(raw_tok)["access_token"]


def detect_changed_targets() -> list:
    event = os.environ.get("GITHUB_EVENT_NAME", "").strip().lower()
    if event == "workflow_dispatch":
        return ["update.json"] if os.path.isfile("update.json") else []
    try:
        out = subprocess.check_output(
            ["git", "diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD"],
            text=True,
        )
        changed = [ln.strip() for ln in out.splitlines() if ln.strip() in ("push.json", "ads.json", "update.json")]
        if changed:
            return changed
    except Exception:
        pass
    return ["update.json"] if os.path.isfile("update.json") else []


def validate_file(fname: str, raw_bytes: bytes) -> dict:
    obj = json.loads(raw_bytes.decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError(f"{fname} root is not JSON object")
    if int(obj.get("seq", 0)) <= 0:
        raise ValueError(f"{fname} seq must be > 0")
    if fname == "push.json":
        if not str(obj.get("sig_push", "")).strip():
            raise ValueError("push.json missing sig_push")
    elif fname == "ads.json":
        if not str(obj.get("sig_ads", "")).strip():
            raise ValueError("ads.json missing sig_ads")
        ab = str(obj.get("ads_b64", "")).strip()
        if not ab:
            raise ValueError("ads.json missing ads_b64")
        pad = "=" * ((4 - len(ab) % 4) % 4)
        json.loads(base64.urlsafe_b64decode(ab + pad).decode("utf-8"))
    else:
        if not str(obj.get("sig_v2", "")).strip():
            raise ValueError("update.json missing sig_v2")
        eb = str(obj.get("ext_b64", "")).strip()
        if eb:
            pad = "=" * ((4 - len(eb) % 4) % 4)
            json.loads(base64.urlsafe_b64decode(eb + pad).decode("utf-8"))
    return obj


def purge_cdn_file(fname: str) -> None:
    repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if not repo:
        return
    try:
        url = f"https://purge.jsdelivr.net/gh/{repo}@main/{fname}"
        req = urllib.request.Request(url, headers={"User-Agent": "MW-FCM-Guard/3.0"})
        with urllib.request.urlopen(req, timeout=8) as resp:
            resp.read(256)
        print(f"[OK] jsDelivr CDN purged for {repo}@main/{fname}")
    except Exception as ex:
        print(f"[WARN] jsDelivr purge skipped for {fname}: {ex}")


def send_fcm_for_file(project_id: str, access_token: str, commit_sha: str, fname: str) -> None:
    raw_bytes = open(fname, "rb").read()
    obj = validate_file(fname, raw_bytes)
    seq = str(obj.get("seq", 0))

    compressed = base64.b64encode(gzip.compress(raw_bytes, compresslevel=9)).decode("ascii")
    raw_gz_len = len(compressed)

    if fname == "push.json":
        kind, collapse_key, gz_key = "push", "mw_push_alert", "mw_push_gz"
    elif fname == "ads.json":
        kind, collapse_key, gz_key = "ads", "mw_ads_sync", "mw_ads_gz"
    else:
        kind, collapse_key, gz_key = "policy", "mw_policy_sync", "mw_gz"

    purge_cdn_file(fname)

    data_payload = {
        "mw_wake": "1",
        "mw_kind": kind,
        "mw_sha": commit_sha,
        "mw_seq": seq,
        "mw_ts": str(int(time.time())),
    }
    gz_sent = 0
    if raw_gz_len <= 3650:
        data_payload[gz_key] = compressed
        gz_sent = raw_gz_len
    else:
        print(f"[WARN] Compressed {fname} is {raw_gz_len}B (>3650B); sending SHA wakeup only.")

    payload = {
        "message": {
            "topic": "mw_all",
            "android": {
                "priority": "HIGH",
                "collapse_key": collapse_key,
                "ttl": "86400s",
            },
            "data": data_payload,
        }
    }
    url = f"https://fcm.googleapis.com/v1/projects/{project_id}/messages:send"
    body = http_post_retry(
        url,
        json.dumps(payload).encode("utf-8"),
        {
            "Authorization": f"Bearer {access_token}",
            "Content-Type": "application/json; charset=UTF-8",
        },
        f"FCM({fname})",
        attempts=3,
    )
    print(f"[OK] High-Priority FCM sent [{fname}] (seq={seq}, sha={commit_sha[:8]}, gz={gz_sent}/{raw_gz_len}B): {body}")


def main() -> int:
    sa_raw = os.environ.get("FCM_SERVICE_ACCOUNT_JSON", "").strip()
    if not sa_raw:
        print("[ERROR] Secret FCM_SERVICE_ACCOUNT_JSON is missing!")
        return 1

    targets = [f for f in detect_changed_targets() if os.path.isfile(f)]
    if not targets:
        print("[WARN] No target manifest files found — nothing to push.")
        return 0

    sa = json.loads(sa_raw)
    project_id = sa["project_id"]
    commit_sha = os.environ.get("GITHUB_SHA", "").strip().lower()
    access_token = get_oauth2_token(sa)

    for fname in targets:
        try:
            send_fcm_for_file(project_id, access_token, commit_sha, fname)
        except Exception as ex:
            print(f"[ERROR] Failed on {fname}: {ex}")
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
