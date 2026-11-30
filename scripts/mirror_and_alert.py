#!/usr/bin/env python3
import base64
import datetime
import gzip
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

EVENT_BRANCH = os.environ.get("EVENT_BRANCH", "main").strip()
GL_PROJECT = os.environ.get("GITLAB_PROJECT", "").strip()
GL_TOKEN = os.environ.get("GITLAB_TOKEN", "").strip()
TG_TOKEN = os.environ.get("TG_BOT_TOKEN", "").strip()
TG_CHAT = os.environ.get("TG_CHAT_ID", "").strip()
GH_REPO = os.environ.get("GITHUB_REPOSITORY", "mw-vpn-updates")


def send_telegram(text: str) -> str:
    if not TG_TOKEN or not TG_CHAT:
        return "SKIPPED (TG_BOT_TOKEN / TG_CHAT_ID not configured)"
    url = f"https://api.telegram.org/bot{TG_TOKEN}/sendMessage"
    payload = json.dumps({
        "chat_id": TG_CHAT,
        "text": text,
        "disable_web_page_preview": True,
    }).encode("utf-8")
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return "SENT ✓" if r.status == 200 else f"HTTP {r.status}"
    except Exception as e:
        return f"FAILED ({e})"


def mirror_file_to_gitlab(local_path: str, remote_path: str, target_branch: str, commit_msg: str) -> str:
    if not GL_PROJECT or not GL_TOKEN:
        return "SKIPPED (GITLAB_PROJECT / GITLAB_TOKEN not configured)"
    if not os.path.isfile(local_path):
        return f"MISSING ({local_path})"

    raw = open(local_path, "rb").read()
    b64 = base64.b64encode(raw).decode("ascii")
    enc_proj = urllib.parse.quote(GL_PROJECT, safe="")
    enc_file = urllib.parse.quote(remote_path, safe="")
    base_url = f"https://gitlab.com/api/v4/projects/{enc_proj}/repository/files/{enc_file}"
    headers = {
        "PRIVATE-TOKEN": GL_TOKEN,
        "Content-Type": "application/json",
        "User-Agent": "MW-MirrorGuard/1.0",
    }

    exists = False
    try:
        req_get = urllib.request.Request(f"{base_url}?ref={urllib.parse.quote(target_branch, safe='')}", headers=headers)
        with urllib.request.urlopen(req_get, timeout=15) as r:
            if r.status == 200:
                exists = True
    except urllib.error.HTTPError as e:
        if e.code != 404:
            return f"CHECK_ERR (HTTP {e.code})"
    except Exception as e:
        return f"NET_ERR ({e})"

    if exists:
        body = {
            "branch": target_branch,
            "content": b64,
            "encoding": "base64",
            "commit_message": commit_msg,
        }
        req = urllib.request.Request(base_url, data=json.dumps(body).encode("utf-8"), headers=headers, method="PUT")
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                return f"UPDATED ✓ ({len(raw)} B)"
        except urllib.error.HTTPError as e:
            return f"PUT_ERR (HTTP {e.code})"
        except Exception as e:
            return f"PUT_NET_ERR ({e})"

    # File or branch does not exist yet -> try POST with start_branch=main, then fallback without start_branch
    for payload in (
        {"branch": target_branch, "start_branch": "main", "content": b64, "encoding": "base64", "commit_message": commit_msg},
        {"branch": target_branch, "content": b64, "encoding": "base64", "commit_message": commit_msg},
    ):
        req = urllib.request.Request(base_url, data=json.dumps(payload).encode("utf-8"), headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                if r.status in (200, 201):
                    return f"CREATED ✓ ({len(raw)} B)"
        except urllib.error.HTTPError as e:
            last_err = f"POST_ERR (HTTP {e.code})"
        except Exception as e:
            last_err = f"POST_NET_ERR ({e})"
    return last_err


def main():
    now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    print(f"=== MW Mirror & Telegram Alert ({EVENT_BRANCH} @ {now_utc}) ===")

    if EVENT_BRANCH == "admin-vault":
        gl_res = mirror_file_to_gitlab(
            "admin_vault.enc",
            "admin_vault.enc",
            "admin-vault",
            f"Mirror encrypted admin_vault.enc ({now_utc})",
        )
        print(f"  * GitLab Vault Mirror : {gl_res}")
        sz = os.path.getsize("admin_vault.enc") if os.path.isfile("admin_vault.enc") else 0
        msg = (
            f"🔐 MW Admin Vault Sync ({GH_REPO})\n"
            f"• الوقت: {now_utc}\n"
            f"• حجم الخزنة المشفّرة: {sz} B\n"
            f"• مرآة GitLab: {gl_res}"
        )
        tg_res = send_telegram(msg)
        print(f"  * Telegram Alert      : {tg_res}")
        if "ERR" in gl_res or "FAILED" in gl_res:
            sys.exit(1)
        return

    # Default: main branch (update.json)
    gl_res = mirror_file_to_gitlab(
        "update.json",
        "update.json",
        "main",
        f"Mirror signed update.json ({now_utc})",
    )
    print(f"  * GitLab Policy Mirror: {gl_res}")
    for sidecar in ("push.json", "ads.json", "network.json"):
        if os.path.isfile(sidecar):
            sc_res = mirror_file_to_gitlab(sidecar, sidecar, "main", f"Mirror signed {sidecar} ({now_utc})")
            print(f"  * GitLab {sidecar:<12}: {sc_res}")

    seq = 0
    ver = "?"
    kill_sw = False
    fcm_gz = 0
    grants_cnt = 0
    if os.path.isfile("update.json"):
        raw = open("update.json", "rb").read()
        fcm_gz = len(base64.b64encode(gzip.compress(raw, compresslevel=9)))
        m = json.loads(raw.decode("utf-8"))
        seq = int(m.get("seq", 0))
        ver = f"v{m.get('version_name', '?')} (code {m.get('version_code', 0)})"
        kill_sw = bool(m.get("kill_switch", False))
        ext_b64 = str(m.get("ext_b64", "")).strip()
        if ext_b64:
            ext_obj = json.loads(base64.urlsafe_b64decode(ext_b64 + "=" * (-len(ext_b64) % 4)).decode("utf-8"))
            if isinstance(ext_obj.get("grants"), dict):
                grants_cnt = len(ext_obj["grants"])

    fcm_flag = "✅ فوري" if fcm_gz <= 3650 else "⚠️ فوق 3650B"
    msg = (
        f"🛡️ MW Policy Updated ({GH_REPO})\n"
        f"• seq: {seq} | {ver}\n"
        f"• Kill Switch: {'🚨 مفعّل' if kill_sw else 'طبيعي ✓'} | الاشتراكات: {grants_cnt}\n"
        f"• حجم FCM: {fcm_gz}/3650 B ({fcm_flag})\n"
        f"• مرآة GitLab: {gl_res}"
    )
    tg_res = send_telegram(msg)
    print(f"  * Telegram Alert      : {tg_res}")
    if "ERR" in gl_res or "FAILED" in gl_res:
        sys.exit(1)


if __name__ == "__main__":
    main()
