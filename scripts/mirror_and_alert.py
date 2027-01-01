#!/usr/bin/env python3
import base64, datetime, gzip, hashlib, json, os, sys, time, urllib.error, urllib.parse, urllib.request

EVENT_BRANCH = os.environ.get("EVENT_BRANCH", "main").strip()
GL_PROJECT = os.environ.get("GITLAB_PROJECT", "").strip()
GL_TOKEN = os.environ.get("GITLAB_TOKEN", "").strip()
GL_SSH_KEY = os.environ.get("GITLAB_SSH_KEY", "").strip()
GL_SSH_URL = os.environ.get("GITLAB_SSH_URL", "").strip()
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


# MW_GITLAB_SSH_ETERNAL_V2: Permanent Zero-Expiry GitLab SSH Deploy Key Engine (with Zero-Downtime REST fallback)
def _normalize_ssh_private_key(raw_key: str) -> str:
    k = (raw_key or "").strip()
    if len(k) >= 2 and ((k[0] == '"' and k[-1] == '"') or (k[0] == "'" and k[-1] == "'")):
        k = k[1:-1].strip()
    if not k:
        return ""
    if "\\n" in k and "\n" not in k:
        k = k.replace("\\n", "\n")
    if "BEGIN " not in k or "PRIVATE KEY" not in k:
        try:
            compact = "".join(k.split())
            dec = base64.b64decode(compact + "=" * (-len(compact) % 4)).decode("utf-8", errors="ignore").strip()
            if "BEGIN " in dec and "PRIVATE KEY" in dec:
                k = dec
        except Exception:
            pass
    if "BEGIN " not in k or "PRIVATE KEY" not in k:
        return ""
    k = k.replace("\r\n", "\n").replace("\r", "\n")
    return k if k.endswith("\n") else (k + "\n")


def _coerce_gitlab_ssh_url(val: str) -> str:
    p = (val or "").strip()
    if not p:
        return ""
    if p.startswith(("git@", "ssh://", "file://")):
        return p
    if p.startswith(("http://", "https://")):
        parsed = urllib.parse.urlsplit(p)
        host = (parsed.hostname or "gitlab.com").strip()
        path = parsed.path.strip("/")
        if path:
            return f"git@{host}:{path if path.endswith('.git') else path + '.git'}"
        return ""
    if "%2f" in p.lower():
        p = urllib.parse.unquote(p)
    if "/" in p and " " not in p:
        path = p.strip("/")
        return f"git@gitlab.com:{path if path.endswith('.git') else path + '.git'}"
    return ""


def _resolve_gitlab_ssh_url(ssh_url: str, gl_project: str) -> str:
    return _coerce_gitlab_ssh_url(ssh_url) or _coerce_gitlab_ssh_url(gl_project)


def _write_secure_key(key_path: str, norm_key: str) -> None:
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as kf:
        kf.write(norm_key)
    os.chmod(key_path, 0o600)


def _wipe_file_quietly(path: str) -> None:
    try:
        if path and os.path.isfile(path):
            sz = os.path.getsize(path)
            with open(path, "r+b") as wf:
                wf.write(b"\x00" * max(sz, 64))
                wf.flush()
            os.unlink(path)
    except Exception:
        pass


def _build_ssh_git_env(tmp_dir: str, raw_key: str) -> tuple:
    import shlex
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    key_path = ""
    norm_key = _normalize_ssh_private_key(raw_key)
    if norm_key:
        key_path = os.path.join(tmp_dir, "id_gitlab_deploy")
        kh_path = os.path.join(tmp_dir, "known_hosts")
        _write_secure_key(key_path, norm_key)
        env["GIT_SSH_COMMAND"] = (
            f"ssh -i {shlex.quote(key_path)} "
            "-o IdentitiesOnly=yes -o BatchMode=yes "
            "-o StrictHostKeyChecking=accept-new "
            "-o GlobalKnownHostsFile=/dev/null "
            f"-o UserKnownHostsFile={shlex.quote(kh_path)} "
            "-o ConnectTimeout=15 -o ServerAliveInterval=10"
        )
    return env, key_path


def mirror_files_via_gitlab_ssh(
    files_spec: list,
    target_branch: str,
    commit_msg: str,
    ssh_key=None,
    ssh_url=None,
    gl_project=None,
) -> dict:
    import shutil, subprocess, tempfile
    key_val = GL_SSH_KEY if ssh_key is None else ssh_key
    url_val = _resolve_gitlab_ssh_url(
        GL_SSH_URL if ssh_url is None else ssh_url,
        GL_PROJECT if gl_project is None else gl_project,
    )
    if not url_val:
        return {lp: "SSH_URL_ERR (set GITLAB_SSH_URL or group/repo in GITLAB_PROJECT)" for lp, _ in files_spec}
    if not url_val.startswith("file://") and not _normalize_ssh_private_key(key_val):
        return {lp: "SSH_KEY_ERR (invalid private key; paste private key, not .pub)" for lp, _ in files_spec}

    last_err = "SSH_ERR_UNKNOWN"
    for attempt in range(1, 4):
        tmp_dir = tempfile.mkdtemp(prefix="mw_gl_ssh_")
        key_path = ""
        try:
            git_env, key_path = _build_ssh_git_env(tmp_dir, key_val)
            repo_dir = os.path.join(tmp_dir, "repo")
            ls = subprocess.run(
                ["git", "ls-remote", "--heads", url_val, f"refs/heads/{target_branch}"],
                env=git_env, capture_output=True, text=True, timeout=30,
            )
            if ls.returncode != 0:
                err_s = (ls.stderr or ls.stdout or "").strip().splitlines()
                tail = err_s[-1][:140] if err_s else f"rc={ls.returncode}"
                last_err = f"SSH_NET_ERR ({tail})"
                if attempt < 3:
                    time.sleep(attempt * 2)
                    continue
                return {lp: last_err for lp, _ in files_spec}

            branch_exists = bool((ls.stdout or '').strip())
            if branch_exists:
                cl = subprocess.run(
                    ["git", "clone", "--depth", "1", "--single-branch", "--branch", target_branch, "--no-tags", url_val, repo_dir],
                    env=git_env, capture_output=True, text=True, timeout=45,
                )
                if cl.returncode != 0:
                    err_s = (cl.stderr or cl.stdout or "").strip().splitlines()
                    last_err = f"SSH_CLONE_ERR ({err_s[-1][:120] if err_s else cl.returncode})"
                    if attempt < 3:
                        time.sleep(attempt * 2)
                        continue
                    return {lp: last_err for lp, _ in files_spec}
            else:
                os.makedirs(repo_dir, exist_ok=True)
                subprocess.run(["git", "init", "-q"], cwd=repo_dir, env=git_env, check=True, timeout=15)
                subprocess.run(["git", "remote", "add", "origin", url_val], cwd=repo_dir, env=git_env, check=True, timeout=15)
                subprocess.run(["git", "checkout", "--orphan", target_branch], cwd=repo_dir, env=git_env, check=True, capture_output=True, timeout=15)

            subprocess.run(["git", "config", "core.autocrlf", "false"], cwd=repo_dir, env=git_env, check=True, timeout=10)
            results = {}
            pending = []
            for local_path, remote_path in files_spec:
                if not os.path.isfile(local_path):
                    results[local_path] = f"MISSING ({local_path})"
                    continue
                with open(local_path, "rb") as fin:
                    raw = fin.read()
                local_sha = hashlib.sha256(raw).hexdigest()
                dst_path = os.path.join(repo_dir, remote_path)
                existed = os.path.isfile(dst_path)
                if existed:
                    with open(dst_path, "rb") as fcur:
                        rem_sha = hashlib.sha256(fcur.read()).hexdigest()
                    if rem_sha == local_sha:
                        results[local_path] = f"UNCHANGED ✓ [SSH] ({len(raw)} B)"
                        continue
                dst_parent = os.path.dirname(dst_path)
                if dst_parent:
                    os.makedirs(dst_parent, exist_ok=True)
                with open(dst_path, "wb") as fout:
                    fout.write(raw)
                subprocess.run(["git", "add", "--", remote_path], cwd=repo_dir, env=git_env, check=True, timeout=15)
                pending.append((local_path, "UPDATED" if existed else "CREATED", len(raw)))

            if not pending:
                return results

            diff_chk = subprocess.run(["git", "diff", "--cached", "--quiet"], cwd=repo_dir, env=git_env, timeout=15)
            if diff_chk.returncode == 0:
                for lp, _, sz in pending:
                    results[lp] = f"UNCHANGED ✓ [SSH] ({sz} B)"
                return results

            subprocess.run(["git", "config", "user.name", "mw-mirror-bot"], cwd=repo_dir, env=git_env, check=True, timeout=10)
            subprocess.run(["git", "config", "user.email", "bot@maintenanceworld.local"], cwd=repo_dir, env=git_env, check=True, timeout=10)
            cm = subprocess.run(["git", "commit", "-m", commit_msg], cwd=repo_dir, env=git_env, capture_output=True, text=True, timeout=20)
            if cm.returncode != 0:
                err_s = (cm.stderr or cm.stdout or "").strip().splitlines()
                last_err = f"SSH_COMMIT_ERR ({err_s[-1][:120] if err_s else cm.returncode})"
                if attempt < 3:
                    time.sleep(attempt * 2)
                    continue
                for lp, _, _ in pending:
                    results[lp] = last_err
                return results

            ps = subprocess.run(
                ["git", "push", "origin", f"HEAD:refs/heads/{target_branch}"],
                cwd=repo_dir, env=git_env, capture_output=True, text=True, timeout=45,
            )
            if ps.returncode != 0:
                err_s = (ps.stderr or ps.stdout or "").strip().splitlines()
                last_err = f"SSH_PUSH_ERR ({err_s[-1][:120] if err_s else ps.returncode})"
                if attempt < 3:
                    time.sleep(attempt * 2)
                    continue
                for lp, _, _ in pending:
                    results[lp] = last_err
                return results

            for lp, kind, sz in pending:
                results[lp] = f"{kind} ✓ [SSH] ({sz} B)"
            return results
        except Exception as ex:
            last_err = f"SSH_EXC_ERR ({ex})"
            if attempt < 3:
                time.sleep(attempt * 2)
                continue
            return {lp: last_err for lp, _ in files_spec}
        finally:
            _wipe_file_quietly(key_path)
            shutil.rmtree(tmp_dir, ignore_errors=True)
    return {lp: last_err for lp, _ in files_spec}


def _should_use_gitlab_ssh() -> bool:
    if not GL_SSH_KEY:
        return False
    if _resolve_gitlab_ssh_url(GL_SSH_URL, GL_PROJECT):
        return True
    if GL_TOKEN:
        print("  ! [WARN] GITLAB_SSH_KEY set but GITLAB_SSH_URL missing for numeric GITLAB_PROJECT — falling back to REST token.")
        return False
    return True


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
        if _should_use_gitlab_ssh():
            gl_res = mirror_files_via_gitlab_ssh([("admin_vault.enc", "admin_vault.enc")], "admin-vault", f"Mirror encrypted admin_vault.enc ({now_utc})").get("admin_vault.enc", "SSH_ERR")
        else:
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

    _policy_files = ("update.json", "push.json", "ads.json", "network.json")
    if _should_use_gitlab_ssh():
        channel_results = mirror_files_via_gitlab_ssh([(fn, fn) for fn in _policy_files], "main", f"Mirror signed policy channels ({now_utc})")
        for fn in _policy_files:
            print(f"  * GitLab {fn:<12}: {channel_results.get(fn, 'SSH_ERR')}")
    else:
        channel_results = {}
        for fn in _policy_files:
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
