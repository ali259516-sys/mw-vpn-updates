#!/usr/bin/env python3
import base64, gzip, ipaddress, json, os, re, struct, subprocess, sys, tempfile, time, urllib.error, urllib.parse, urllib.request, zlib
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    import mw_feed_crypto as mfc
except Exception:
    mfc = None

OWNER = "ali259516-sys"
REPO = "mw-vpn-updates"
PUB_X509_B64 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEqYswGYsF0bZHJSnUXCbqfJFNOrzOeeU7CzwZhuPdAauuvVLlXGpg1lXgc3ApkjsWjoIuVsAxXBaIlIZxBhXBGQ=="
DEFAULT_MIRROR1_URL = "https://mw-ctrl-mirror.ali259516.workers.dev/update.json"
DEFAULT_MIRROR2_URL = "https://mw-ctrl-mirror2.syria148421.workers.dev/update.json"
VIP1_URL = "https://mw-vip1.ali259516.workers.dev/"
VIP2_URL = "https://mw-vip2.syria148421.workers.dev/"
GH_RELAY_PING_URL = "https://mw-gh-relay.ali259516.workers.dev/v1/ping"
CRON_TRIGGER_HEALTH_URL = "https://mw-cron-trigger.ali259516.workers.dev/health"
BEACON_URL = "https://mw-beacon.syria148421.workers.dev/"
PAGES_URL = f"https://{OWNER}.github.io/{REPO}/"

MIN_MAIN_SERVERS = 40
MIN_GHOST_COUNTRIES = 5
MIN_ICHANCY_COUNTRIES = 2
FCM_WARN_B64_BYTES = 3200
MAX_FEED_AGE_HOURS = 8.0
MAX_ROUTE_POOL_AGE_HOURS = 12.0
REPO_WARN_KB = 250_000
ADSHIELD_MAGIC = 0x5341574D
MIN_ADSHIELD_RULES = 20_000
MAX_ADSHIELD_AGE_HOURS = 36.0

ICHANCY_CORE_CCS = {
    "CA", "FI", "NO", "DE", "IE", "CH", "AT", "CZ", "PL", "BR", "JP", "SG", "JO", "EG",
}
BLOCKED_CCS = {
    "IR", "SY", "CU", "KP", "RU", "BY", "CN", "HK", "MO", "AF", "MM", "SD", "SS",
    "VE", "YE", "IQ", "LY", "SO", "CF", "CD", "ER", "ZW", "XX", "T1", "A1", "A2", "EU",
}


def http_get_bytes(url, timeout=20, extra_headers=None, retries=3, max_bytes=6 * 1024 * 1024):
    hdrs = {"User-Agent": "MW-Watchdog/5.6", "Accept-Encoding": "identity"}
    if extra_headers:
        hdrs.update(extra_headers)
    last_err = None
    for i in range(retries + 1):
        try:
            req = urllib.request.Request(url, headers=hdrs, method="GET")
            with urllib.request.urlopen(req, timeout=timeout) as r:
                hl = {k.lower(): v for k, v in r.headers.items()}
                return r.status, hl, r.read(max_bytes)
        except urllib.error.HTTPError as e:
            last_err = e
            if e.code in (429, 500, 502, 503, 504) and i < retries:
                time.sleep(2.0 * (i + 1))
                continue
            raise
        except Exception as e:
            last_err = e
            if i < retries:
                time.sleep(2.0 * (i + 1))
    raise last_err


def http_get(url, timeout=15, extra_headers=None, retries=3):
    hdrs = {"User-Agent": "MW-Watchdog/5.6"}
    if extra_headers:
        hdrs.update(extra_headers)
    last_err = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers=hdrs)
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as e:
            last_err = e
            if e.code in (429, 500, 502, 503, 504) and attempt + 1 < retries:
                time.sleep(1.5 * (attempt + 1))
                continue
            raise
        except Exception as e:
            last_err = e
            if attempt + 1 < retries:
                time.sleep(1.5 * (attempt + 1))
                continue
            raise
    raise last_err


def http_status(url, method="HEAD", timeout=12, retries=3, extra_headers=None):
    hdrs = {"User-Agent": "MW-Watchdog/5.6"}
    if extra_headers:
        hdrs.update(extra_headers)
    last_code = 0
    for attempt in range(retries):
        req = urllib.request.Request(url, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status
        except urllib.error.HTTPError as e:
            last_code = e.code
            if e.code in (429, 500, 502, 503, 504) and attempt + 1 < retries:
                time.sleep(1.5 * (attempt + 1))
                continue
            return e.code
        except Exception:
            last_code = 0
            if attempt + 1 < retries:
                time.sleep(1.5 * (attempt + 1))
                continue
    return last_code


def check_download_url(url: str) -> int:
    st = http_status(url, "HEAD")
    if st in (200, 206):
        return st
    return http_status(url, "GET", extra_headers={"Range": "bytes=0-0"})


def gh_api_headers():
    tok = os.environ.get("GITHUB_TOKEN", "").strip()
    h = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "MW-Watchdog/5.6",
    }
    if tok:
        h["Authorization"] = f"Bearer {tok}"
    return h


# MW_WATCHDOG_CIRCUIT_BREAKER_V62: Stateless Cooldown (25m) + 3x Consecutive Failure Breaker (3h window)
CB_COOLDOWN_SEC = 25 * 60
CB_WINDOW_SEC = 3 * 3600
CB_MAX_CONSEC_FAILS = 3


def _parse_iso_epoch(ts_str: str) -> float:
    try:
        s = str(ts_str or "").strip()
        if not s:
            return 0.0
        return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
    except Exception:
        return 0.0


def _eval_dispatch_circuit(runs: list, now_ts: float | None = None) -> str | None:
    if not runs:
        return None
    valid = [r for r in runs if isinstance(r, dict)]
    if not valid:
        return None
    now = float(now_ts if now_ts is not None else time.time())
    if any(r.get("status") in ("queued", "in_progress", "waiting") for r in valid):
        return "already-running"
    valid.sort(key=lambda r: _parse_iso_epoch(r.get("created_at") or r.get("updated_at") or ""), reverse=True)
    # 1) Cooldown guard against rapid re-dispatching (tolerant of <=5m clock skew)
    for r in valid:
        if r.get("event") == "workflow_dispatch":
            rts = _parse_iso_epoch(r.get("created_at") or r.get("updated_at") or "")
            if rts > 0 and -300 <= (now - rts) < CB_COOLDOWN_SEC:
                return f"cooldown({max(0, int((now - rts) // 60))}m<{CB_COOLDOWN_SEC // 60}m)"
            break
    # 2) Circuit breaker: stop burning Actions minutes after 3 consecutive failures within 3h
    consec_fails = 0
    for r in valid:
        if r.get("status") != "completed":
            continue
        rts = _parse_iso_epoch(r.get("updated_at") or r.get("created_at") or "")
        if rts > 0 and (now - rts) > CB_WINDOW_SEC:
            break
        conc = str(r.get("conclusion") or "").lower()
        if conc in ("failure", "timed_out", "startup_failure"):
            consec_fails += 1
            if consec_fails >= CB_MAX_CONSEC_FAILS:
                return f"circuit-open({consec_fails}x-fail/3h)"
        elif conc == "success":
            break
    return None


def auto_dispatch_workflow(wf_file: str, inputs: dict | None = None) -> str:
    """Self-healing: trigger workflow_dispatch with active-run, cooldown & 3x-fail circuit breaker."""
    tok = os.environ.get("GITHUB_TOKEN", "").strip()
    if not tok:
        return "skipped(no-token)"
    hdrs = gh_api_headers()
    try:
        r_raw = http_get(
            f"https://api.github.com/repos/{OWNER}/{REPO}/actions/workflows/{wf_file}/runs?per_page=10",
            extra_headers=hdrs,
        )
        runs = (json.loads(r_raw).get("workflow_runs") or [])
        guard_msg = _eval_dispatch_circuit(runs)
        if guard_msg:
            return guard_msg
    except Exception:
        pass

    payload: dict = {"ref": "main"}
    if inputs:
        payload["inputs"] = inputs
    hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(
        f"https://api.github.com/repos/{OWNER}/{REPO}/actions/workflows/{wf_file}/dispatches",
        data=json.dumps(payload).encode("utf-8"),
        headers=hdrs,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return "dispatched ✓" if r.status == 204 else f"HTTP {r.status}"
    except urllib.error.HTTPError as e:
        return f"HTTP {e.code}"
    except Exception as ex:
        return str(ex)[:60]


def normalize_mirror_base(url: str) -> str:
    b = (url or "").strip().split("?", 1)[0]
    if b.endswith("/update.json"):
        b = b[:-len("update.json")]
    if not b.endswith("/"):
        b += "/"
    return b


def check_adshield_health(alerts, mirror_bases, bust, heal_set):
    gh_gz_len = 0
    adshield_bad = False
    try:
        st, _, gz_raw = http_get_bytes(
            f"https://raw.githubusercontent.com/{OWNER}/{REPO}/feeds/adshield.bin.gz?t={bust}",
            timeout=25,
            max_bytes=6 * 1024 * 1024,
        )
        if st != 200 or len(gz_raw) < 32 or gz_raw[:2] != b"\x1f\x8b":
            alerts.append(f"❌ تلف أو غياب feeds/adshield.bin.gz على GitHub (HTTP {st}, {len(gz_raw)} B)!")
            adshield_bad = True
        else:
            gh_gz_len = len(gz_raw)
            blob = gzip.decompress(gz_raw)
            if len(blob) < 56 or len(blob) > 6 * 1024 * 1024:
                alerts.append(f"❌ حجم adshield.bin بعد فك الضغط غير صالح ({len(blob)} B)!")
                adshield_bad = True
            else:
                magic, ver, _fl, seq, _seed, boff, bblk, hoff, hcnt, coff, ccnt, crc, _res = struct.unpack(
                    "<IHHQQIIIIIIII", blob[:56]
                )
                if magic != ADSHIELD_MAGIC or ver != 1:
                    alerts.append(f"❌ ترويسة MWAS غير صالحة في adshield.bin (magic={magic:#x}, ver={ver})!")
                    adshield_bad = True
                elif bblk == 0 or boff + bblk * 64 > len(blob) or hoff + hcnt * 8 > len(blob) or coff + ccnt * 12 > len(blob):
                    alerts.append("❌ حدود أقسام adshield.bin غير صالحة أو مبتورة!")
                    adshield_bad = True
                elif (zlib.crc32(blob[56:]) & 0xFFFFFFFF) != crc:
                    alerts.append("❌ فشل فحص السلامة CRC32 لقاعدة adshield.bin!")
                    adshield_bad = True
                else:
                    if hcnt < MIN_ADSHIELD_RULES:
                        alerts.append(f"⚠️ انخفاض قواعد AdShield إلى {hcnt} (الحد الآمن: {MIN_ADSHIELD_RULES}).")
                        adshield_bad = True
                    if 1_700_000_000 <= seq <= 2_100_000_000:
                        ads_age_h = (time.time() - seq) / 3600.0
                        if ads_age_h > MAX_ADSHIELD_AGE_HOURS:
                            alerts.append(f"⚠️ قاعدة AdShield لم تتحدّث منذ {ads_age_h:.1f} ساعة!")
                            adshield_bad = True
    except Exception as e:
        alerts.append(f"❌ خطأ بفحص قاعدة feeds/adshield.bin.gz: {e}")
        adshield_bad = True

    if adshield_bad:
        heal_set.add("adshield_sync.yml")

    probes = [(f"مرآة CF M{i}", [f"{mb}adshield.bin.gz"]) for i, mb in enumerate(mirror_bases, 1)]
    probes.append((
        "jsDelivr",
        [
            f"https://cdn.jsdelivr.net/gh/{OWNER}/{REPO}@feeds/adshield.bin.gz",
            f"https://fastly.jsdelivr.net/gh/{OWNER}/{REPO}@feeds/adshield.bin.gz",
            f"https://gcore.jsdelivr.net/gh/{OWNER}/{REPO}@feeds/adshield.bin.gz",
        ],
    ))
    cf_mirrors_healthy = True
    for label, url_list in probes:
        last_err = None
        ok_probe = False
        all_transient_503 = True
        for idx_u, probe_url in enumerate(url_list):
            try:
                st, hl, head = http_get_bytes(
                    probe_url,
                    timeout=15,
                    extra_headers={"Range": "bytes=0-63"},
                    retries=2 if len(url_list) > 1 else 3,
                    max_bytes=64,
                )
                cr = hl.get("content-range", "")
                tot_s = cr.rsplit("/", 1)[-1].strip() if "/" in cr else hl.get("content-length", "")
                tot_b = int(tot_s) if tot_s.isdigit() else 0
                if st not in (200, 206) or head[:2] != b"\x1f\x8b":
                    last_err = f"محتوى غير صالح (HTTP {st})"
                    if st not in (502, 503, 504):
                        all_transient_503 = False
                    continue
                ok_probe = True
                if idx_u > 0:
                    print(f"[WATCHDOG] {label} adshield.bin.gz OK via fallback edge #{idx_u + 1}", flush=True)
                if tot_b > 0 and tot_b < 50_000:
                    alerts.append(f"⚠️ حجم adshield.bin.gz في {label} صغير جداً ({tot_b} B).")
                elif gh_gz_len > 0 and tot_b > 0 and abs(tot_b - gh_gz_len) > 512 * 1024:
                    alerts.append(f"⚠️ تفاوت غير طبيعي بحجم adshield.bin.gz في {label} ({tot_b} B vs GH {gh_gz_len} B).")
                    if label.startswith("مرآة CF"):
                        heal_set.add("sync_ctrl_mirror.yml")
                break
            except Exception as e:
                last_err = str(e)
                low_e = last_err.lower()
                if not any(tok in low_e for tok in ("503", "502", "504", "max_conn")):
                    all_transient_503 = False
        if not ok_probe:
            if label.startswith("مرآة CF"):
                cf_mirrors_healthy = False
                alerts.append(f"❌ {label} لا تستجيب لـ adshield.bin.gz: {last_err}")
                heal_set.add("sync_ctrl_mirror.yml")
            elif label == "jsDelivr" and not adshield_bad and gh_gz_len > 0 and cf_mirrors_healthy and all_transient_503:
                print(f"[WATCHDOG] WARN: jsDelivr transient 503/502 (GH + CF Mirrors OK): {last_err}", flush=True)
            else:
                alerts.append(f"❌ {label} لا تستجيب لـ adshield.bin.gz: {last_err}")


def decode_if_v1(raw):
    s = (raw or "").lstrip("\ufeff").strip()
    if s.startswith("S1:"):
        c2 = s.find(":", 3)
        if c2 > 3:
            s = s[c2 + 1:].strip()
    if s.startswith(("V1:", "V2:")) and mfc is not None:
        return mfc.decrypt_text(s)
    return s


def verify_ecdsa(payload: str, sig_b64url: str, pub_pem_path: str, td: str, label: str):
    if not sig_b64url:
        raise ValueError(f"missing {label}")
    pad = sig_b64url + "=" * (-len(sig_b64url) % 4)
    sig_der = base64.urlsafe_b64decode(pad.encode("ascii"))
    mp = os.path.join(td, f"{label}.msg")
    sp = os.path.join(td, f"{label}.sig")
    with open(mp, "wb") as f:
        f.write(payload.encode("utf-8"))
    with open(sp, "wb") as f:
        f.write(sig_der)
    r = subprocess.run(
        ["openssl", "dgst", "-sha256", "-verify", pub_pem_path, "-signature", sp, mp],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    if r.returncode != 0:
        raise ValueError(f"invalid {label}")


_WD_CDN_NETS = (
    ipaddress.ip_network("104.16.0.0/12"), ipaddress.ip_network("172.64.0.0/13"),
    ipaddress.ip_network("162.158.0.0/15"), ipaddress.ip_network("188.114.96.0/20"),
    ipaddress.ip_network("198.41.128.0/17"), ipaddress.ip_network("108.162.192.0/18"),
    ipaddress.ip_network("141.101.64.0/18"), ipaddress.ip_network("190.93.240.0/20"),
    ipaddress.ip_network("197.234.240.0/22"), ipaddress.ip_network("173.245.48.0/20"),
    ipaddress.ip_network("103.21.244.0/22"), ipaddress.ip_network("103.22.200.0/22"),
    ipaddress.ip_network("103.31.4.0/22"), ipaddress.ip_network("151.101.0.0/16"),
    ipaddress.ip_network("199.232.0.0/16"),
)


def _is_cdn_anycast_host(host: str) -> bool:
    if not host:
        return False
    try:
        addr = ipaddress.ip_address(host.strip())
        return addr.version == 4 and any(addr in net for net in _WD_CDN_NETS)
    except ValueError:
        return False


def _safe_epoch(val) -> int:
    if isinstance(val, bool) or val is None:
        return 0
    if isinstance(val, (int, float)):
        return int(val)
    s = str(val).strip()
    return int(s) if s.isdigit() else 0


def host_of(uri: str) -> str:
    u = (uri or "").strip()
    lo = u.lower()
    if lo.startswith("vmess://"):
        try:
            b = u[8:].split("#", 1)[0].strip()
            j = json.loads(base64.urlsafe_b64decode(b + "=" * (-len(b) % 4)).decode("utf-8", "ignore"))
            return str(j.get("add", "")).strip().lower().rstrip(".")
        except Exception:
            return ""
    if lo.startswith("ss://"):
        body = u[5:].split("#", 1)[0].split("?", 1)[0].strip()
        if "@" not in body:
            try:
                body = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)).decode("utf-8", "ignore").strip()
            except Exception:
                return ""
        if "@" in body:
            hp = body.rsplit("@", 1)[1].strip().split("/", 1)[0]
            if hp.startswith("[") and "]" in hp:
                return hp[1:hp.index("]")].lower().rstrip(".")
            if ":" in hp:
                return hp.rsplit(":", 1)[0].strip().lower().rstrip(".")
        return ""
    u_clean = u.split("#", 1)[0].split("?", 1)[0]
    m = re.search(r"@(\[[^\]]+\]|[^:/?#]+):", u_clean)
    return m.group(1).strip("[]").lower().rstrip(".") if m else ""


def send_tg(msg):
    tok = os.environ.get("TG_BOT_TOKEN", "").strip()
    cid = os.environ.get("TG_CHAT_ID", "").strip()
    print(msg, flush=True)
    if not tok or not cid:
        return
    try:
        data = urllib.parse.urlencode({"chat_id": cid, "text": msg[:3900]}).encode("utf-8")
        req = urllib.request.Request(f"https://api.telegram.org/bot{tok}/sendMessage", data=data)
        urllib.request.urlopen(req, timeout=15).read()
    except Exception as e:
        print(f"[TG] Delivery warning: {e}", flush=True)


# MW_WATCHDOG_GITLAB_SSH_V2: Permanent Zero-Expiry SSH check (retry + secure key + Zero-Downtime REST fallback)
def _wd_normalize_ssh_key(raw_key: str) -> str:
    import base64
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


def _wd_coerce_gitlab_ssh_url(val: str) -> str:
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


def _wd_resolve_gitlab_ssh_url(ssh_url: str, gl_proj: str) -> str:
    return _wd_coerce_gitlab_ssh_url(ssh_url) or _wd_coerce_gitlab_ssh_url(gl_proj)


def check_gitlab_mirror(alerts: list, ch_seqs: dict, heal_set: set):
    gl_proj = os.environ.get("GITLAB_PROJECT", "").strip()
    gl_tok = os.environ.get("GITLAB_TOKEN", "").strip()
    gl_ssh_key = os.environ.get("GITLAB_SSH_KEY", "").strip()
    gl_ssh_url = os.environ.get("GITLAB_SSH_URL", "").strip()
    lagged = False
    target_url = _wd_resolve_gitlab_ssh_url(gl_ssh_url, gl_proj)
    use_ssh = bool(gl_ssh_key and (target_url or not gl_tok))

    if use_ssh:
        import shlex, shutil, subprocess, tempfile
        norm_key = _wd_normalize_ssh_key(gl_ssh_key)
        if not target_url or (not target_url.startswith("file://") and not norm_key):
            alerts.append("⚠️ إعداد SSH لمرآة GitLab ناقص (تحقق من GITLAB_SSH_KEY و GITLAB_SSH_URL/GITLAB_PROJECT).")
            return
        last_clone_err = ""
        for attempt in range(1, 3):
            tmp_dir = tempfile.mkdtemp(prefix="mw_wd_gl_")
            key_path = ""
            try:
                repo_dir = os.path.join(tmp_dir, "repo")
                env = dict(os.environ)
                env["GIT_TERMINAL_PROMPT"] = "0"
                if norm_key:
                    key_path = os.path.join(tmp_dir, "id_gl")
                    kh_path = os.path.join(tmp_dir, "known_hosts")
                    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as kf:
                        kf.write(norm_key)
                    os.chmod(key_path, 0o600)
                    env["GIT_SSH_COMMAND"] = (
                        f"ssh -i {shlex.quote(key_path)} -o IdentitiesOnly=yes -o BatchMode=yes "
                        "-o StrictHostKeyChecking=accept-new -o GlobalKnownHostsFile=/dev/null "
                        f"-o UserKnownHostsFile={shlex.quote(kh_path)} -o ConnectTimeout=15"
                    )
                cl = subprocess.run(
                    ["git", "clone", "--depth", "1", "--single-branch", "--branch", "main", "--no-tags", target_url, repo_dir],
                    env=env, capture_output=True, text=True, timeout=40,
                )
                if cl.returncode != 0:
                    err_lns = (cl.stderr or cl.stdout or "").strip().splitlines()
                    last_clone_err = err_lns[-1][:140] if err_lns else f"rc={cl.returncode}"
                    if attempt < 2:
                        time.sleep(2)
                        continue
                    alerts.append(f"⚠️ تعذّر فحص مرآة GitLab عبر SSH: {last_clone_err}")
                    return
                for ch in ("update.json", "push.json", "ads.json", "network.json"):
                    gh_seq = int(ch_seqs.get(ch) or 0)
                    if gh_seq <= 0:
                        continue
                    ch_fp = os.path.join(repo_dir, ch)
                    if not os.path.isfile(ch_fp):
                        alerts.append(f"⚠️ ملف {ch} مفقود في مرآة GitLab (SSH).")
                        lagged = True
                        continue
                    try:
                        with open(ch_fp, "r", encoding="utf-8") as cf:
                            gl_seq = int(json.load(cf).get("seq") or 0)
                        if gl_seq < gh_seq:
                            alerts.append(f"⚠️ مرآة GitLab متأخرة في {ch} (gitlab={gl_seq} < main={gh_seq}).")
                            lagged = True
                    except Exception as e:
                        alerts.append(f"⚠️ تعذّر قراءة {ch} في مرآة GitLab (SSH): {e}")
                break
            except Exception as e:
                last_clone_err = str(e)
                if attempt < 2:
                    time.sleep(2)
                    continue
                alerts.append(f"⚠️ خطأ أثناء فحص مرآة GitLab عبر SSH: {e}")
            finally:
                try:
                    if key_path and os.path.isfile(key_path):
                        with open(key_path, "r+b") as wf:
                            wf.write(b"\x00" * max(os.path.getsize(key_path), 64))
                        os.unlink(key_path)
                except Exception:
                    pass
                shutil.rmtree(tmp_dir, ignore_errors=True)
        if lagged:
            heal_set.add("mirror_vault_guard.yml")
        return

    if not gl_proj or not gl_tok:
        return
    enc_proj = urllib.parse.quote(gl_proj, safe="")
    gl_hdrs = {"PRIVATE-TOKEN": gl_tok}
    for ch in ("update.json", "push.json", "ads.json", "network.json"):
        gh_seq = int(ch_seqs.get(ch) or 0)
        if gh_seq <= 0:
            continue
        try:
            raw = http_get(
                f"https://gitlab.com/api/v4/projects/{enc_proj}/repository/files/{urllib.parse.quote(ch, safe='')}/raw?ref=main",
                timeout=15,
                extra_headers=gl_hdrs,
            )
            gl_seq = int(json.loads(raw).get("seq") or 0)
            if gl_seq < gh_seq:
                alerts.append(f"⚠️ مرآة GitLab متأخرة في {ch} (gitlab={gl_seq} < main={gh_seq}).")
                lagged = True
        except Exception as e:
            alerts.append(f"⚠️ تعذّر فحص مرآة GitLab ({ch}): {e}")
    if lagged:
        heal_set.add("mirror_vault_guard.yml")


def check_github_health(alerts: list):
    hdrs = gh_api_headers()
    try:
        repo_meta = json.loads(http_get(f"https://api.github.com/repos/{OWNER}/{REPO}", extra_headers=hdrs))
        size_kb = int(repo_meta.get("size", 0))
        if size_kb >= REPO_WARN_KB:
            alerts.append(
                f"⚠️ حجم المستودع وصل {size_kb / 1024.0:.1f} MB (الحد الموصى به 250 MB — انقل ملفات APK إلى GitHub Releases)."
            )
    except Exception as e:
        print(f"[WARN] Repo size check skipped: {e}", flush=True)

    try:
        wfs_raw = http_get(f"https://api.github.com/repos/{OWNER}/{REPO}/actions/workflows?per_page=30", extra_headers=hdrs)
        wfs = (json.loads(wfs_raw).get("workflows") or [])
    except Exception as e:
        print(f"[WARN] Workflows list skipped: {e}", flush=True)
        return

    for wf in wfs:
        wf_state = str(wf.get("state") or "")
        wf_path = str(wf.get("path", "")).strip()
        wf_name = str(wf.get("name", wf_path)).strip()
        if wf_state == "disabled_inactivity":
            alerts.append(f"🚨 تم إيقاف Workflow '{wf_name}' تلقائياً بسبب خمول 60 يوم (disabled_inactivity) — أعد تفعيله فوراً!")
            continue
        if wf_state != "active":
            continue
        wf_id = wf.get("id")
        if not wf_id or wf_path.endswith("/watchdog.yml") or wf_path.startswith("dynamic/"):
            continue
        try:
            runs_raw = http_get(
                f"https://api.github.com/repos/{OWNER}/{REPO}/actions/workflows/{wf_id}/runs?status=completed&per_page=10",
                extra_headers=hdrs,
            )
            runs = [
                r for r in (json.loads(runs_raw).get("workflow_runs") or [])
                if r.get("conclusion") not in (None, "cancelled", "skipped")
            ]
            if len(runs) >= 2 and runs[0].get("conclusion") in ("failure", "timed_out") and runs[1].get("conclusion") in ("failure", "timed_out"):
                extra = ""
                if any(k in (wf_name + " " + wf_path).lower() for k in ("vault", "gitlab")):
                    extra = " (تحقّق من صلاحية توكن GitLab السنوي)"
                alerts.append(
                    f"❌ فشل متكرر في Workflow '{wf_name}' ({os.path.basename(wf_path)}): آخر تشغيلين انتهيا بـ {runs[0].get('conclusion')}{extra}."
                )
        except Exception as e:
            print(f"[WARN] Could not inspect runs for {wf_path}: {e}", flush=True)


# MW_WATCHDOG_AUTONOMY_V60_R2: Autonomous Auto-Inbox Health + Workflow Auto-Reviver
MAX_FEEDS_INBOX_AGE_HOURS = 26.0
MIN_FEEDS_INBOX_ITEMS = 3
MAX_VIP_INBOX_AGE_HOURS = 72.0


def _parse_ver_tuple(ver_s: str) -> tuple:
    nums = []
    for p in str(ver_s or "").strip().split("."):
        if p.isdigit():
            nums.append(int(p))
    return tuple(nums) if nums else (0, 0)


def check_auto_inboxes_health(alerts: list, mirror_bases: list, bust: int, heal_set: set):
    specs = (
        ("feeds-inbox", "feeds_inbox.enc", MAX_FEEDS_INBOX_AGE_HOURS, MIN_FEEDS_INBOX_ITEMS, "dyn_feeds_hunter.yml", "صندوق المصادر التلقائي"),
        ("vip-inbox", "vip_inbox.enc", MAX_VIP_INBOX_AGE_HOURS, 0, None, "صندوق الراصد VIP"),
    )
    now_ep = time.time()
    for br, fn, max_age_h, min_items, heal_wf, ar_label in specs:
        urls = [f"https://raw.githubusercontent.com/{OWNER}/{REPO}/{br}/{fn}?t={bust}"] + [
            f"{mb}{fn}?nocache=1&t={bust}" for mb in mirror_bases
        ]
        raw_enc = None
        last_err = None
        for u in urls:
            try:
                txt = http_get(u, timeout=18, retries=2).strip()
                if txt.startswith(("V1:", "V2:", "S1:")):
                    raw_enc = txt
                    break
                last_err = "تغليف غير صالح"
            except Exception as ex:
                last_err = str(ex)
        if not raw_enc:
            alerts.append(f"❌ تعذّر جلب {ar_label} ({br}/{fn}): {last_err}")
            if heal_wf:
                heal_set.add(heal_wf)
            continue
        try:
            dec = decode_if_v1(raw_enc)
            obj = json.loads(dec)
            if not isinstance(obj, dict) or not isinstance(obj.get("items"), list):
                raise ValueError("JSON schema missing items[]")
            items = obj["items"]
            upd_ep = _safe_epoch(obj.get("updated_at"))
            if min_items > 0 and len(items) < min_items:
                alerts.append(f"⚠️ انخفاض عناصر {ar_label} ({fn}) إلى {len(items)} (الحد الآمن: {min_items}).")
                if heal_wf:
                    heal_set.add(heal_wf)
            if upd_ep <= 0:
                alerts.append(f"⚠️ غياب طابع الزمن updated_at في {ar_label} ({fn}).")
                if heal_wf:
                    heal_set.add(heal_wf)
            else:
                age_h = (now_ep - upd_ep) / 3600.0
                if age_h > max_age_h:
                    alerts.append(f"⚠️ {ar_label} ({fn}) لم يتحدّث منذ {age_h:.1f} ساعة (الحد: {max_age_h:.0f}h).")
                    if heal_wf:
                        heal_set.add(heal_wf)
            _ib_seq = int(obj.get("seq") or 0)
            print(f"[WATCHDOG] {fn} OK: items={len(items)}, blocked={len(obj.get('blocked') or {})}, seq={_ib_seq}", flush=True)
        except Exception as ex:
            alerts.append(f"❌ تلف أو فشل فك تشفير {ar_label} ({fn}): {ex}")
            if heal_wf:
                heal_set.add(heal_wf)


def check_inactive_workflows_heal(alerts: list, heal_set: set):
    hdrs = gh_api_headers()
    if "Authorization" not in hdrs:
        return
    try:
        raw = http_get(f"https://api.github.com/repos/{OWNER}/{REPO}/actions/workflows?per_page=100", extra_headers=hdrs, retries=2)
        wfs = (json.loads(raw) or {}).get("workflows") or []
        revived = []
        failed = []
        for wf in wfs:
            if wf.get("state") == "disabled_inactivity":
                wid = wf.get("id")
                wname = wf.get("name") or wf.get("path") or str(wid)
                req = urllib.request.Request(
                    f"https://api.github.com/repos/{OWNER}/{REPO}/actions/workflows/{wid}/enable",
                    headers=hdrs,
                    method="PUT",
                )
                try:
                    with urllib.request.urlopen(req, timeout=15) as r:
                        if r.status in (200, 201, 204):
                            revived.append(str(wname))
                        else:
                            failed.append(f"{wname} (HTTP {r.status})")
                except urllib.error.HTTPError as he:
                    try:
                        he.close()
                    except Exception:
                        pass
                    failed.append(f"{wname} (HTTP {he.code})")
                except Exception as ex:
                    failed.append(f"{wname} ({ex})")
        if revived:
            alerts.append("♻️ تم إنعاش Workflows معطّلة تلقائياً (60d-Guard): " + ", ".join(revived))
            heal_set.add("repo_longevity.yml")
        if failed:
            alerts.append("❌ فشل إنعاش Workflows معطّلة: " + ", ".join(failed))
    except Exception as ex:
        print(f"[WATCHDOG] WARN: workflow state audit skipped ({ex})", flush=True)


def main():
    alerts = []
    heal_set = set()
    ch_seqs = {}
    ch_objs = {}
    bust = int(datetime.now(timezone.utc).timestamp() // 10)
    pub_pem = "-----BEGIN PUBLIC KEY-----\n" + "\n".join(PUB_X509_B64[i:i+64] for i in range(0, len(PUB_X509_B64), 64)) + "\n-----END PUBLIC KEY-----\n"

    with tempfile.TemporaryDirectory(prefix="mw_wd_") as td:
        pub_p = os.path.join(td, "pub.pem")
        with open(pub_p, "w", encoding="ascii") as f:
            f.write(pub_pem)

        for ch in ("update.json", "push.json", "ads.json", "network.json"):
            try:
                raw = http_get(f"https://raw.githubusercontent.com/{OWNER}/{REPO}/main/{ch}?t={bust}")
                obj = json.loads(raw)
                ch_objs[ch] = obj
                seq = int(obj.get("seq", 0))
                ch_seqs[ch] = seq
                if seq <= 0:
                    alerts.append(f"❌ ملف {ch} يحوي seq غير صالح!")
                elif ch == "update.json":
                    vc = int(obj.get("version_code", 0))
                    vn = str(obj.get("version_name", "")).strip()
                    mv = int(obj.get("min_version_code", 0))
                    au = str(obj.get("apk_url", "")).strip()
                    ash = str(obj.get("apk_sha256", "")).strip().lower()
                    asz = int(obj.get("apk_size", 0))
                    cl = str(obj.get("changelog", "")).strip()
                    ks = "1" if bool(obj.get("kill_switch", False)) else "0"
                    km = str(obj.get("kill_message", "")).strip()
                    rev_csv = ",".join(sorted({str(x).strip().upper() for x in (obj.get("revoked_devices") or []) if str(x).strip()}))
                    verify_ecdsa(f"MWVPN_OTA_V1|{seq}|{vc}|{vn}|{mv}|{au}|{ash}|{asz}|{cl}", str(obj.get("sig", "")).strip(), pub_p, td, "wd_u1")
                    verify_ecdsa(f"MWVPN_CTRL_V2|{seq}|{vc}|{vn}|{mv}|{au}|{ash}|{asz}|{cl}|{ks}|{km}|{rev_csv}", str(obj.get("sig_v2", "")).strip(), pub_p, td, "wd_u2")
                    eb = str(obj.get("ext_b64", "")).strip()
                    if eb:
                        verify_ecdsa(f"MWVPN_EXT_V1|{seq}|{eb}", str(obj.get("sig_ext", "")).strip(), pub_p, td, "wd_ext")
                elif ch == "push.json":
                    cp = f"MWVPN_PUSH_V1|{seq}|{int(obj.get('id',0))}|{str(obj.get('title','')).strip()}|{str(obj.get('body','')).strip()}|{str(obj.get('url','')).strip()}|{str(obj.get('img_url','')).strip()}"
                    verify_ecdsa(cp, str(obj.get("sig_push", "")).strip(), pub_p, td, "wd_push")
                elif ch == "ads.json":
                    ab = str(obj.get("ads_b64", "")).strip()
                    verify_ecdsa(f"MWVPN_ADS_V1|{seq}|{ab}", str(obj.get("sig_ads", "")).strip(), pub_p, td, "wd_ads")
                elif ch == "network.json":
                    nb = str(obj.get("net_b64", "")).strip()
                    verify_ecdsa(f"MWVPN_NET_V1|{seq}|{nb}", str(obj.get("sig_net", "")).strip(), pub_p, td, "wd_net")

                gz_len = len(base64.b64encode(gzip.compress(raw.encode("utf-8"), compresslevel=9)))
                if ch == "network.json":
                    net_raw_len = len(raw.encode("utf-8"))
                    if net_raw_len > 131072:
                        alerts.append(f"⚠️ حجم network.json تضخّم بشكل غير طبيعي ({net_raw_len} B > 128 KB).")
                elif gz_len > FCM_WARN_B64_BYTES:
                    alerts.append(f"⚠️ حجم {ch} المضغوط وصل {gz_len} / 3650 B (اقترب من حد FCM).")
            except Exception as e:
                alerts.append(f"❌ فشل التحقق التشفيري أو القراءة لـ {ch}: {e}")

    apk_url = str((ch_objs.get("update.json") or {}).get("apk_url", "")).strip()
    if apk_url:
        st_apk = check_download_url(apk_url)
        if st_apk not in (200, 206):
            alerts.append(f"❌ رابط ملف APK الرسمي غير متاح (HTTP {st_apk}): {apk_url}")
    try:
        ab = str((ch_objs.get("ads.json") or {}).get("ads_b64", "")).strip()
        if ab:
            ads_dec = json.loads(base64.urlsafe_b64decode(ab + "=" * (-len(ab) % 4)).decode("utf-8"))
            for it in ((ads_dec.get("ads") or {}).get("items") or []):
                iu = str((it or {}).get("img_url", "")).strip()
                if iu:
                    st_img = check_download_url(iu)
                    if st_img not in (200, 206):
                        alerts.append(f"⚠️ صورة إعلان مكسورة (HTTP {st_img}): {iu}")
    except Exception:
        pass

    # Verify & Auto-Purge all 4 signed channels on jsDelivr (multi-edge + throttle-aware v3)
    _js_hosts = ("cdn.jsdelivr.net", "fastly.jsdelivr.net", "gcore.jsdelivr.net")
    lagging_cdn = {}
    soft_purge = set()
    for _ch_cdn in ("update.json", "push.json", "ads.json", "network.json"):
        _main_seq = int(ch_seqs.get(_ch_cdn) or 0)
        if _main_seq <= 0:
            continue
        _cdn_ok = False
        _cdn_last_e = None
        _best_seq = -1
        _best_host = ""
        _any_stale = False
        for _js_host in _js_hosts:
            try:
                _cdn_obj = json.loads(http_get(f"https://{_js_host}/gh/{OWNER}/{REPO}@main/{_ch_cdn}?t={bust}", retries=2))
                _cdn_seq = int(_cdn_obj.get("seq") or 0)
                _cdn_ok = True
                if _cdn_seq > _best_seq:
                    _best_seq = _cdn_seq
                    _best_host = _js_host
                if _cdn_seq >= _main_seq:
                    break
                _any_stale = True
            except Exception as e:
                _cdn_last_e = e
        if not _cdn_ok:
            alerts.append(f"❌ تعذّر الوصول لـ jsDelivr ({_ch_cdn}): {_cdn_last_e}")
        elif _best_seq >= _main_seq:
            if _any_stale:
                soft_purge.add(_ch_cdn)
                print(f"[WATCHDOG] jsDelivr {_ch_cdn} synced via {_best_host} (seq={_best_seq}); stale edge detected -> gentle purge", flush=True)
        else:
            lagging_cdn[_ch_cdn] = (_best_seq, _main_seq)

    for _pfn in sorted(soft_purge):
        try:
            http_get(f"https://purge.jsdelivr.net/gh/{OWNER}/{REPO}@main/{_pfn}")
        except Exception:
            pass

    if lagging_cdn:
        _throttled = set()
        for _pfn in sorted(lagging_cdn.keys()):
            try:
                _pr_raw = http_get(f"https://purge.jsdelivr.net/gh/{OWNER}/{REPO}@main/{_pfn}")
                _pr_obj = json.loads(_pr_raw)
                if any(isinstance(v, dict) and v.get("throttled") is True for v in (_pr_obj.get("paths") or {}).values()):
                    _throttled.add(_pfn)
            except Exception as _pe:
                if "429" in str(_pe):
                    _throttled.add(_pfn)
        _waits = (5,) if set(lagging_cdn.keys()).issubset(_throttled) else (5, 10, 15)
        for _wait_s in _waits:
            time.sleep(_wait_s)
            for _ch_cdn in list(lagging_cdn.keys()):
                _main_seq = lagging_cdn[_ch_cdn][1]
                _best_seq = lagging_cdn[_ch_cdn][0]
                _synced = False
                for _js_host in _js_hosts:
                    try:
                        _cdn_obj = json.loads(http_get(f"https://{_js_host}/gh/{OWNER}/{REPO}@main/{_ch_cdn}?t={int(time.time())}", retries=2))
                        _cdn_seq = int(_cdn_obj.get("seq") or 0)
                        if _cdn_seq > _best_seq:
                            _best_seq = _cdn_seq
                        if _cdn_seq >= _main_seq:
                            print(f"[WATCHDOG] Auto-Purge synced jsDelivr {_ch_cdn} via {_js_host} (seq={_cdn_seq})", flush=True)
                            del lagging_cdn[_ch_cdn]
                            _synced = True
                            break
                    except Exception:
                        continue
                if not _synced:
                    lagging_cdn[_ch_cdn] = (_best_seq, _main_seq)
            if not lagging_cdn:
                break
        for _ch_cdn, (_cdn_seq, _main_seq) in sorted(lagging_cdn.items()):
            if _cdn_seq <= 0:
                _within_ttl = False
            elif _main_seq > 1_000_000_000 and _cdn_seq > 1_000_000_000:
                _within_ttl = (_main_seq - _cdn_seq) <= 43200
            else:
                _within_ttl = (_main_seq - _cdn_seq) <= 2
            if _ch_cdn in _throttled and _within_ttl:
                print(f"[WATCHDOG] INFO: jsDelivr purge throttled for {_ch_cdn} (cdn={_cdn_seq} < main={_main_seq}); M1/M2 cover traffic.", flush=True)
            else:
                alerts.append(f"⚠️ كاش jsDelivr متأخر في {_ch_cdn} حتى بعد Auto-Purge (cdn={_cdn_seq} < main={_main_seq}).")

    # MW_WD_ZERO_CACHE_ENC_V1: Prefer 0s-cache GitHub Contents API (validated payload) to avoid raw CDN false-positive overlaps
    def _fetch_enc_fresh(br_name: str, fn_name: str) -> str:
        if (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "").strip():
            try:
                _h = dict(gh_api_headers())
                _h["Accept"] = "application/vnd.github.raw+json"
                _h["Cache-Control"] = "no-cache"
                _res = http_get(
                    f"https://api.github.com/repos/{OWNER}/{REPO}/contents/{fn_name}?ref={br_name}",
                    extra_headers=_h,
                )
                _s = (_res or "").strip()
                if _s.startswith(("V1:", "V2:", "S1:")) or "://" in _s:
                    return _res
            except Exception:
                pass
        return http_get(f"https://raw.githubusercontent.com/{OWNER}/{REPO}/{br_name}/{fn_name}?t={bust}")

    main_hosts = set()
    try:
        raw_enc = _fetch_enc_fresh("feeds", "vip_clean.enc")
        dec = decode_if_v1(raw_enc)
        if "://" not in dec:
            alerts.append("❌ تلف أو فشل فك تشفير feeds/vip_clean.enc!")
        else:
            lines = [l for l in dec.splitlines() if "://" in l and not l.strip().startswith("#")]
            for l in lines:
                h = host_of(l)
                if h and not _is_cdn_anycast_host(h):
                    main_hosts.add(h)
            if len(lines) < MIN_MAIN_SERVERS:
                alerts.append(f"⚠️ انخفاض سيرفرات الراصد الرئيسي إلى {len(lines)} (الحد الآمن: {MIN_MAIN_SERVERS}).")
        commits = json.loads(http_get(f"https://api.github.com/repos/{OWNER}/{REPO}/commits/feeds", extra_headers=gh_api_headers()))
        dt_str = commits["commit"]["committer"]["date"].replace("Z", "+00:00")
        age_h = (datetime.now(timezone.utc) - datetime.fromisoformat(dt_str)).total_seconds() / 3600.0
        if age_h > MAX_FEED_AGE_HOURS:
            alerts.append(f"⚠️ الراصد الرئيسي لم يتحدّث منذ {age_h:.1f} ساعة!")
    except Exception as e:
        alerts.append(f"❌ خطأ بفحص فرع feeds / vip_clean.enc: {e}")

    try:
        raw_rp = _fetch_enc_fresh("route-pool", "route_pool.enc")
        rp = json.loads(decode_if_v1(raw_rp))
        ccs = rp.get("countries", {}) if isinstance(rp, dict) else {}
        active_ccs = [k for k, v in ccs.items() if isinstance(v, list) and len(v) > 0]
        if len(active_ccs) < MIN_GHOST_COUNTRIES:
            alerts.append(f"⚠️ انخفاض دول القائمة السرية النشطة إلى {len(active_ccs)} دول فقط.")
        ich_active = [k for k in active_ccs if k.upper() in ICHANCY_CORE_CCS]
        if len(ich_active) < MIN_ICHANCY_COUNTRIES:
            alerts.append(f"⚠️ انخفاض دول iChancy النشطة في القائمة السرية إلى {len(ich_active)} فقط.")
        bad_found = sorted(k for k in active_ccs if k.upper() in BLOCKED_CCS)
        if bad_found:
            # MW_WATCHDOG_ROUTE_AUTOHEAL_V61: Auto-dispatch route_hunter.yml on overlap/bad-cc/stale/error
            alerts.append(f"⚠️ وجود دول محظورة في القائمة السرية: {', '.join(bad_found)}")
            heal_set.add("route_hunter.yml")
        ov_cnt = 0
        if main_hosts:
            for arr in ccs.values():
                if not isinstance(arr, list):
                    continue
                for it in arr:
                    if isinstance(it, dict):
                        gh = host_of(it.get("uri", ""))
                        if gh and not _is_cdn_anycast_host(gh) and gh in main_hosts:
                            ov_cnt += 1
        if ov_cnt > 0:
            alerts.append(f"⚠️ اكتشاف تداخل ({ov_cnt} سيرفر) بين الراصد السري والرئيسي!")
            heal_set.add("route_hunter.yml")
        upd_ep = (_safe_epoch(rp.get("updated_epoch")) or _safe_epoch(rp.get("updated_at"))) if isinstance(rp, dict) else 0
        if upd_ep > 0:
            rp_age_h = (datetime.now(timezone.utc).timestamp() - upd_ep) / 3600.0
        else:
            rp_commits = json.loads(http_get(f"https://api.github.com/repos/{OWNER}/{REPO}/commits/route-pool", extra_headers=gh_api_headers()))
            rp_dt = rp_commits["commit"]["committer"]["date"].replace("Z", "+00:00")
            rp_age_h = (datetime.now(timezone.utc) - datetime.fromisoformat(rp_dt)).total_seconds() / 3600.0
        if rp_age_h > MAX_ROUTE_POOL_AGE_HOURS:
            alerts.append(f"⚠️ راصد التوجيه السري لم يتحدّث منذ {rp_age_h:.1f} ساعة!")
            heal_set.add("route_hunter.yml")
    except Exception as e:
        alerts.append(f"❌ خطأ بفحص فرع route-pool / route_pool.enc: {e}")
        heal_set.add("route_hunter.yml")

    # Check BOTH Cloudflare Control Mirrors (M1 + M2)
    m1_base = normalize_mirror_base(os.environ.get("CTRL_MIRROR_URL") or DEFAULT_MIRROR1_URL)
    m2_base = normalize_mirror_base(os.environ.get("CTRL_MIRROR2_URL") or DEFAULT_MIRROR2_URL)
    mirror_bases = [m1_base] if m1_base == m2_base else [m1_base, m2_base]

    for idx_m, base_m in enumerate(mirror_bases, 1):
        m_tag = f"مرآة Cloudflare M{idx_m}"
        try:
            h_obj = json.loads(http_get(f"{base_m}health?t={bust}"))
            if h_obj.get("ok") is not True or h_obj.get("kv_bound") is not True:
                alerts.append(f"❌ {m_tag} (/health) غير سليمة: {h_obj}")
            elif _parse_ver_tuple(h_obj.get("ver")) < (4, 3):
                alerts.append(f"⚠️ إصدار {m_tag} قديم ({h_obj.get('ver')} < 4.3) — يحتاج نشر worker.js v4.3.")
        except Exception as e:
            alerts.append(f"❌ فشل فحص /health لـ {m_tag}: {e}")

        for ch in ("update.json", "push.json", "ads.json", "network.json"):
            try:
                m_obj = json.loads(http_get(f"{base_m}{ch}?nocache=1&t={bust}"))
                m_seq = int(m_obj.get("seq", 0))
                gh_seq = ch_seqs.get(ch, 0)
                if m_seq < gh_seq:
                    alerts.append(f"⚠️ {m_tag} متأخرة في {ch} (mirror={m_seq} < main={gh_seq}).")
                    heal_set.add("sync_ctrl_mirror.yml")
            except Exception as e:
                alerts.append(f"❌ {m_tag} لا تستجيب في {ch}: {e}")
        for enc_f in ("route_pool.enc", "vip_clean.enc", "vip_inbox.enc", "feeds_inbox.enc"):
            try:
                m_enc = http_get(f"{base_m}{enc_f}?t={bust}")
                if not m_enc.strip().startswith(("V1:", "V2:", "S1:")):
                    alerts.append(f"⚠️ {m_tag} أعادت محتوى غير صالح لـ {enc_f}.")
                    heal_set.add("sync_ctrl_mirror.yml")
            except Exception as e:
                alerts.append(f"❌ {m_tag} لا تستجيب في {enc_f}: {e}")
                heal_set.add("sync_ctrl_mirror.yml")

    # Core Workers + Cron Trigger + GitHub Pages
    if http_status(VIP1_URL, "GET") != 200:
        alerts.append("❌ العامل mw-vip1 لا يستجيب (المتوقع HTTP 200).")
    if http_status(VIP2_URL, "GET") != 200:
        alerts.append("❌ العامل mw-vip2 لا يستجيب (المتوقع HTTP 200).")
    if http_status(GH_RELAY_PING_URL, "GET") != 401:
        alerts.append("❌ العامل mw-gh-relay لا يستجيب بشكل سليم (المتوقع HTTP 401 بدون مفتاح).")
    if http_status(BEACON_URL, "GET") != 200:
        alerts.append("❌ العامل mw-beacon لا يستجيب (المتوقع HTTP 200).")
    try:
        ct_obj = json.loads(http_get(f"{CRON_TRIGGER_HEALTH_URL}?t={bust}"))
        if ct_obj.get("ok") is not True:
            alerts.append(f"❌ العامل mw-cron-trigger غير سليم: {ct_obj}")
    except Exception as e:
        alerts.append(f"❌ العامل mw-cron-trigger لا يستجيب: {e}")

    if http_status(PAGES_URL, "GET") != 200:
        alerts.append(f"⚠️ صفحة التحميل والخصوصية (GitHub Pages) لا تستجيب بـ HTTP 200: {PAGES_URL}")

    check_adshield_health(alerts, mirror_bases, bust, heal_set)
    check_auto_inboxes_health(alerts, mirror_bases, bust, heal_set)
    check_gitlab_mirror(alerts, ch_seqs, heal_set)
    check_github_health(alerts)
    check_inactive_workflows_heal(alerts, heal_set)

    # Execute Self-Healing Dispatches if needed
    heal_notes = []
    for wf in sorted(heal_set):
        wf_inputs = {"force": "true"} if wf == "adshield_sync.yml" else ({"force_heartbeat": "true"} if wf == "repo_longevity.yml" else None)
        res = auto_dispatch_workflow(wf, wf_inputs)
        heal_notes.append(f"• {wf}: {res}")

    if alerts:
        body = "🚨 تنبيه مراقبة منظومة MW VPN (Watchdog v6.2):\n\n" + "\n".join(alerts)
        if heal_notes:
            body += "\n\n🛠️ إصلاح ذاتي تلقائي (Auto-Heal):\n" + "\n".join(heal_notes)
        send_tg(body)
        sys.exit(1)
    print(f"[✓] Watchdog v6.2: All 4 channels, ECDSA sigs, jsDelivr, Dual Mirrors ({len(mirror_bases)}× v4.3), Beacon D1, CronTrigger, Pages, GitLab, Feeds, Route-Pool, AdShield & Workflows healthy.")


if __name__ == "__main__":
    main()
