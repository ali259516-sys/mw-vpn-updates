#!/usr/bin/env python3
import base64, gzip, json, os, sys, urllib.parse, urllib.request
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    import mw_feed_crypto as mfc
except Exception:
    mfc = None

OWNER = "ali259516-sys"
REPO = "mw-vpn-updates"
MIN_MAIN_SERVERS = 40
MIN_GHOST_COUNTRIES = 5
FCM_WARN_B64_BYTES = 3400
MAX_FEED_AGE_HOURS = 8.0
MAX_ROUTE_POOL_AGE_HOURS = 12.0

def http_get(url, timeout=15, extra_headers=None):
    hdrs = {"User-Agent": "MW-Watchdog/3.0"}
    if extra_headers:
        hdrs.update(extra_headers)
    req = urllib.request.Request(url, headers=hdrs)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", errors="replace")

def gh_api_headers():
    tok = os.environ.get("GITHUB_TOKEN", "").strip()
    h = {"Accept": "application/vnd.github+json"}
    if tok:
        h["Authorization"] = f"Bearer {tok}"
    return h

def decode_if_v1(raw):
    s = raw.strip()
    if s.startswith("V1:") and mfc is not None:
        return mfc.decrypt_text(s)
    return s

def send_tg(msg):
    tok = os.environ.get("TG_BOT_TOKEN", "").strip()
    cid = os.environ.get("TG_CHAT_ID", "").strip()
    print(msg, flush=True)
    if not tok or not cid:
        return
    data = urllib.parse.urlencode({"chat_id": cid, "text": msg[:3900]}).encode("utf-8")
    req = urllib.request.Request(f"https://api.telegram.org/bot{tok}/sendMessage", data=data)
    urllib.request.urlopen(req, timeout=15).read()

def main():
    alerts = []
    ch_seqs = {}
    sig_keys = {"update.json": "sig_v2", "push.json": "sig_push", "ads.json": "sig_ads", "network.json": "sig_net"}

    for ch, skey in sig_keys.items():
        try:
            raw = http_get(f"https://raw.githubusercontent.com/{OWNER}/{REPO}/main/{ch}?t={int(datetime.now(timezone.utc).timestamp() // 10)}")
            obj = json.loads(raw)
            ch_seqs[ch] = int(obj.get("seq", 0))
            if not obj.get(skey):
                alerts.append(f"❌ ملف {ch} بدون توقيع {skey}!")
            gz_len = len(base64.b64encode(gzip.compress(raw.encode("utf-8"), compresslevel=9)))
            if gz_len > FCM_WARN_B64_BYTES:
                alerts.append(f"⚠️ حجم {ch} المضغوط وصل {gz_len} / 3650 B.")
        except Exception as e:
            alerts.append(f"❌ تعذّر قراءة {ch}: {e}")

    import re as _re
    bust = int(datetime.now(timezone.utc).timestamp() // 10)
    blocked_ccs = {"IR", "SY", "CU", "KP", "RU", "BY", "CN", "HK", "MO"}
    main_hosts = set()

    def _host_of(uri: str) -> str:
        u = (uri or "").strip()
        if u.lower().startswith("vmess://"):
            try:
                b = u[8:].split("#", 1)[0].strip()
                j = json.loads(base64.urlsafe_b64decode(b + "=" * (-len(b) % 4)).decode("utf-8", "ignore"))
                return str(j.get("add", "")).strip().lower()
            except Exception:
                return ""
        m = _re.search(r"@([^:/?#]+):", u)
        return m.group(1).lower() if m else ""

    # Check feeds branch (explicit .enc verification + age)
    try:
        raw_enc = http_get(f"https://raw.githubusercontent.com/{OWNER}/{REPO}/feeds/vip_clean.enc?t={bust}")
        dec = decode_if_v1(raw_enc)
        if "://" not in dec:
            alerts.append("❌ تلف أو فشل فك تشفير feeds/vip_clean.enc!")
        else:
            lines = [l for l in dec.splitlines() if "://" in l and not l.strip().startswith("#")]
            for l in lines:
                h = _host_of(l)
                if h: main_hosts.add(h)
            if len(lines) < MIN_MAIN_SERVERS:
                alerts.append(f"⚠️ انخفاض سيرفرات الراصد الرئيسي إلى {len(lines)} (الحد الآمن: {MIN_MAIN_SERVERS}).")
        commits = json.loads(http_get(f"https://api.github.com/repos/{OWNER}/{REPO}/commits/feeds", extra_headers=gh_api_headers()))
        dt_str = commits["commit"]["committer"]["date"].replace("Z", "+00:00")
        age_h = (datetime.now(timezone.utc) - datetime.fromisoformat(dt_str)).total_seconds() / 3600.0
        if age_h > MAX_FEED_AGE_HOURS:
            alerts.append(f"⚠️ الراصد الرئيسي لم يتحدّث منذ {age_h:.1f} ساعة!")
    except Exception as e:
        alerts.append(f"❌ خطأ بفحص فرع feeds / vip_clean.enc: {e}")

    # Check route-pool branch (explicit .enc verification + zero-overlap + blocked-cc + age)
    try:
        raw_rp = http_get(f"https://raw.githubusercontent.com/{OWNER}/{REPO}/route-pool/route_pool.enc?t={bust}")
        rp = json.loads(decode_if_v1(raw_rp))
        ccs = rp.get("countries", {}) if isinstance(rp, dict) else {}
        active_ccs = [k for k, v in ccs.items() if isinstance(v, list) and len(v) > 0]
        if len(active_ccs) < MIN_GHOST_COUNTRIES:
            alerts.append(f"⚠️ انخفاض دول القائمة السرية النشطة إلى {len(active_ccs)} دول فقط.")
        bad_found = sorted(k for k in active_ccs if k.upper() in blocked_ccs)
        if bad_found:
            alerts.append(f"⚠️ وجود دول محظورة في القائمة السرية: {', '.join(bad_found)}")
        ov_cnt = 0
        if main_hosts:
            for arr in ccs.values():
                if not isinstance(arr, list): continue
                for it in arr:
                    if isinstance(it, dict) and _host_of(it.get("uri", "")) in main_hosts:
                        ov_cnt += 1
        if ov_cnt > 0:
            alerts.append(f"⚠️ اكتشاف تداخل ({ov_cnt} سيرفر) بين الراصد السري والرئيسي!")
        upd_ep = int(rp.get("updated_epoch", 0) or 0) if isinstance(rp, dict) else 0
        if upd_ep > 0:
            rp_age_h = (datetime.now(timezone.utc).timestamp() - upd_ep) / 3600.0
        else:
            rp_commits = json.loads(http_get(f"https://api.github.com/repos/{OWNER}/{REPO}/commits/route-pool", extra_headers=gh_api_headers()))
            rp_dt = rp_commits["commit"]["committer"]["date"].replace("Z", "+00:00")
            rp_age_h = (datetime.now(timezone.utc) - datetime.fromisoformat(rp_dt)).total_seconds() / 3600.0
        if rp_age_h > MAX_ROUTE_POOL_AGE_HOURS:
            alerts.append(f"⚠️ راصد التوجيه السري لم يتحدّث منذ {rp_age_h:.1f} ساعة!")
    except Exception as e:
        alerts.append(f"❌ خطأ بفحص فرع route-pool / route_pool.enc: {e}")

    # Check all 4 channels on Cloudflare Control Mirror
    mirror = os.environ.get("CTRL_MIRROR_URL", "").strip()
    if mirror:
        base_m = mirror.split("?", 1)[0]
        if base_m.endswith("/update.json"):
            base_m = base_m[:-len("update.json")]
        elif not base_m.endswith("/"):
            base_m += "/"
        for ch in sig_keys.keys():
            try:
                m_obj = json.loads(http_get(f"{base_m}{ch}?t={bust}"))
                m_seq = int(m_obj.get("seq", 0))
                gh_seq = ch_seqs.get(ch, 0)
                if m_seq < gh_seq:
                    alerts.append(f"⚠️ مرآة Cloudflare متأخرة في {ch} (mirror={m_seq} < main={gh_seq}).")
            except Exception as e:
                alerts.append(f"❌ مرآة Cloudflare لا تستجيب في {ch}: {e}")

    if alerts:
        send_tg("🚨 تنبيه مراقبة منظومة MW VPN:\n\n" + "\n".join(alerts))
        sys.exit(1)
    print("[✓] All MW VPN cloud channels, encrypted feeds, route-pool & mirror healthy — silent exit.")

if __name__ == "__main__":
    main()
