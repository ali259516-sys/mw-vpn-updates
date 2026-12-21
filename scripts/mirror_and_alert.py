#!/usr/bin/env python3
import base64, datetime, gzip, hashlib, json, os, sys, time, urllib.error, urllib.parse, urllib.request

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
    payload = json.dumps({"chat_id": TG_CHAT, "text": text[:3900], "disable_web_page_preview": True}).encode("utf-8")
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return "SENT ✓" if r.status == 200 else f"HTTP {r.status}"
    except Exception as e:
        return f"FAILED ({e})"


def send_telegram_document(file_path: str, caption: str) -> str:
    """Off-Site DR 3rd Copy: send encrypted admin_vault.enc attachment to Telegram."""
    if not TG_TOKEN or not TG_CHAT or not os.path.isfile(file_path):
        return "SKIPPED"
    raw = open(file_path, "rb").read()
    fname = os.path.basename(file_path)
    boundary = f"----MWVaultDR{int(time.time() * 1000)}"
    parts = [
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"chat_id\"\r\n\r\n{TG_CHAT}\r\n".encode("utf-8"),
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"caption\"\r\n\r\n{caption[:950]}\r\n".encode("utf-8"),
        (
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"document\"; filename=\"{fname}\"\r\n"
            f"Content-Type: application/octet-stream\r\n\r\n"
        ).encode("utf-8") + raw + b"\r\n",
        f"--{boundary}--\r\n".encode("utf-8"),
    ]
    body = b"".join(parts)
    req = urllib.request.Request(
        f"https://api.telegram.org/bot{TG_TOKEN}/sendDocument",
        data=body,
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return "SENT ✓" if r.status == 200 else f"HTTP {r.status}"
    except Exception as e:
        return f"FAILED ({e})"


def is_mirror_failure(res: str) -> bool:
    return any(k in res for k in ("ERR", "FAILED", "MISSING"))


def mirror_file_to_gitlab(local_path: str, remote_path: str, target_branch: str, commit_msg: str) -> str:
    if not GL_PROJECT or not GL_TOKEN:
        return "SKIPPED (GITLAB not configured)"
    if not os.path.isfile(local_path):
        return f"MISSING ({local_path})"

    raw = open(local_path, "rb").read()
    local_sha256 = hashlib.sha256(raw).hexdigest()
    b64 = base64.b64encode(raw).decode("ascii")
    enc_proj = urllib.parse.quote(GL_PROJECT, safe="")
    enc_file = urllib.parse.quote(remote_path, safe="")
    base_url = f"https://gitlab.com/api/v4/projects/{enc_proj}/repository/files/{enc_file}"
    headers = {"PRIVATE-TOKEN": GL_TOKEN, "Content-Type": "application/json", "User-Agent": "MW-MirrorGuard/3.2"}

    last_res = "ERR_UNKNOWN"
    for attempt in range(1, 4):
        exists = False
        check_retry = False
        try:
            req_get = urllib.request.Request(f"{base_url}?ref={urllib.parse.quote(target_branch, safe='')}", headers=headers)
            with urllib.request.urlopen(req_get, timeout=15) as r:
                if r.status == 200:
                    exists = True
                    meta = json.loads(r.read().decode("utf-8", errors="ignore"))
                    remote_sha256 = str(meta.get("content_sha256", "")).strip().lower()
                    if remote_sha256 and remote_sha256 == local_sha256:
                        return f"UNCHANGED ✓ ({len(raw)} B)"
        except urllib.error.HTTPError as e:
            if e.code == 404:
                exists = False
            elif e.code in (429, 500, 502, 503, 504):
                last_res = f"CHECK_ERR (HTTP {e.code})"
                check_retry = True
            else:
                return f"CHECK_ERR (HTTP {e.code})"
        except Exception as e:
            last_res = f"NET_ERR ({e})"
            check_retry = True

        if check_retry:
            if attempt < 3:
                time.sleep(attempt * 2)
                continue
            return last_res

        if exists:
            body = {"branch": target_branch, "content": b64, "encoding": "base64", "commit_message": commit_msg}
            req = urllib.request.Request(base_url, data=json.dumps(body).encode("utf-8"), headers=headers, method="PUT")
            try:
                with urllib.request.urlopen(req, timeout=20) as r:
                    return f"UPDATED ✓ ({len(raw)} B)"
            except urllib.error.HTTPError as e:
                last_res = f"PUT_ERR (HTTP {e.code})"
                if e.code in (429, 500, 502, 503, 504) and attempt < 3:
                    time.sleep(attempt * 2)
                    continue
                return last_res
            except Exception as e:
                last_res = f"PUT_NET_ERR ({e})"
                if attempt < 3:
                    time.sleep(attempt * 2)
                    continue
                return last_res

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
                last_res = f"POST_ERR (HTTP {e.code})"
            except Exception as e:
                last_res = f"POST_NET_ERR ({e})"
        if attempt < 3:
            time.sleep(attempt * 2)
    return last_res


def main():
    now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    print(f"=== MW Mirror & Telegram Alert v3.2 ({EVENT_BRANCH} @ {now_utc}) ===")

    if EVENT_BRANCH == "admin-vault":
        gl_res = mirror_file_to_gitlab("admin_vault.enc", "admin_vault.enc", "admin-vault", f"Mirror encrypted admin_vault.enc ({now_utc})")
        print(f"  * GitLab Vault Mirror : {gl_res}")
        changed = gl_res.startswith(("UPDATED", "CREATED"))
        failed = is_mirror_failure(gl_res)
        if changed or failed:
            sz = os.path.getsize("admin_vault.enc") if os.path.isfile("admin_vault.enc") else 0
            cap = f"🔐 MW Admin Vault DR Backup ({GH_REPO})\n• الوقت: {now_utc}\n• الحجم المشفّر: {sz} B\n• مرآة GitLab: {gl_res}"
            if os.path.isfile("admin_vault.enc"):
                doc_res = send_telegram_document("admin_vault.enc", cap)
                print(f"  * Telegram Encrypted Backup File: {doc_res}")
                if not doc_res.startswith("SENT"):
                    print(f"  * Telegram Text Fallback       : {send_telegram(cap)}")
            else:
                print(f"  * Telegram Alert               : {send_telegram(cap)}")
        else:
            print("  * Vault unchanged — silent DR check ✓")
        if failed:
            sys.exit(1)
        return

    channel_results = {}
    for fn in ("update.json", "push.json", "ads.json", "network.json"):
        res = mirror_file_to_gitlab(fn, fn, "main", f"Mirror signed {fn} ({now_utc})")
        channel_results[fn] = res
        print(f"  * GitLab {fn:<12}: {res}")

    failed_ch = [f"{k}:{v}" for k, v in channel_results.items() if is_mirror_failure(v)]
    gl_summary = ("الكل متزامن ✓ (" + str(len(channel_results)) + "/4)") if not failed_ch else ("فشل: " + ", ".join(failed_ch))
    if all("SKIPPED" in v for v in channel_results.values()):
        gl_summary = "SKIPPED"

    seq, ver, kill_sw, fcm_gz, grants_cnt = 0, "?", False, 0, 0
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
    changed_ch = [k for k, v in channel_results.items() if v.startswith(("UPDATED", "CREATED"))]
    ch_line = f"\n• القنوات المحدّثة: {', '.join(changed_ch)}" if changed_ch else "\n• الحالة: مزامنة/فحص دوري"
    gl_line = "" if gl_summary == "SKIPPED" else f"\n• مرآة GitLab: {gl_summary}"
    msg = (
        f"🛡️ MW Policy Updated ({GH_REPO})\n"
        f"• seq: {seq} | {ver}\n"
        f"• Kill Switch: {'🚨 مفعّل' if kill_sw else 'طبيعي ✓'} | الاشتراكات: {grants_cnt}\n"
        f"• حجم FCM: {fcm_gz}/3650 B ({fcm_flag}){ch_line}{gl_line}"
    )
    print(f"  * Telegram Alert      : {send_telegram(msg)}")
    if failed_ch:
        sys.exit(1)


if __name__ == "__main__":
    main()
