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

def http_get(url, timeout=15):
    req = urllib.request.Request(url, headers={"User-Agent": "MW-Watchdog/2.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", errors="replace")

def decode_if_v1(raw):
    s = raw.strip()
    if s.startswith("V1:") and mfc is not None:
        return mfc.decrypt_text(s)
    return s

def send_tg(msg):
    tok = os.environ.get("TG_BOT_TOKEN", "").strip()
    cid = os.environ.get("TG_CHAT_ID", "").strip()
    if not tok or not cid:
        print(msg)
        return
    data = urllib.parse.urlencode({"chat_id": cid, "text": msg}).encode("utf-8")
    req = urllib.request.Request(f"https://api.telegram.org/bot{tok}/sendMessage", data=data)
    urllib.request.urlopen(req, timeout=15).read()

def main():
    alerts = []
    upd = {}

    try:
        upd_raw = http_get(f"https://raw.githubusercontent.com/{OWNER}/{REPO}/main/update.json")
        upd = json.loads(upd_raw)
        gz_b64_len = len(base64.b64encode(gzip.compress(upd_raw.encode("utf-8"), compresslevel=9)))
        if not upd.get("sig_v2"):
            alerts.append("❌ ملف update.json بدون توقيع sig_v2!")
        if gz_b64_len > FCM_WARN_B64_BYTES:
            alerts.append(f"⚠️ حجم الإشعار الفوري (FCM) وصل إلى {gz_b64_len} / 3650 B — اضغط (ضغط ميزانية FCM) بتطبيق الإدارة.")
    except Exception as e:
        alerts.append(f"❌ تعذّر قراءة update.json: {e}")

    try:
        txt = None
        for fname in ("vip_clean.enc", "vip_clean.txt"):
            try:
                raw = http_get(f"https://raw.githubusercontent.com/{OWNER}/{REPO}/feeds/{fname}")
                dec = decode_if_v1(raw)
                if "://" in dec:
                    txt = dec
                    break
            except Exception:
                continue
        if txt is None:
            alerts.append("❌ تعذّر قراءة قائمة الراصد الرئيسي (vip_clean.enc/.txt)")
        else:
            lines = [l for l in txt.splitlines() if "://" in l and not l.strip().startswith("#")]
            if len(lines) < MIN_MAIN_SERVERS:
                alerts.append(f"⚠️ انخفاض سيرفرات الراصد الرئيسي إلى {len(lines)} (الحد الآمن: {MIN_MAIN_SERVERS}).")
        commits = json.loads(http_get(f"https://api.github.com/repos/{OWNER}/{REPO}/commits/feeds"))
        dt_str = commits["commit"]["committer"]["date"].replace("Z", "+00:00")
        age_h = (datetime.now(timezone.utc) - datetime.fromisoformat(dt_str)).total_seconds() / 3600.0
        if age_h > MAX_FEED_AGE_HOURS:
            alerts.append(f"⚠️ الراصد الرئيسي لم يتحدّث منذ {age_h:.1f} ساعة!")
    except Exception as e:
        alerts.append(f"❌ خطأ بفحص فرع feeds: {e}")

    try:
        rp = None
        for fname in ("route_pool.enc", "route_pool.json"):
            try:
                raw = http_get(f"https://raw.githubusercontent.com/{OWNER}/{REPO}/route-pool/{fname}")
                dec = decode_if_v1(raw)
                obj = json.loads(dec)
                if isinstance(obj, dict) and "countries" in obj:
                    rp = obj
                    break
            except Exception:
                continue
        if rp is None:
            alerts.append("❌ تعذّر قراءة القائمة السرية (route_pool.enc/.json)")
        else:
            ccs = rp.get("countries", {})
            active_ccs = [k for k, v in ccs.items() if isinstance(v, list) and len(v) > 0]
            if len(active_ccs) < MIN_GHOST_COUNTRIES:
                alerts.append(f"⚠️ انخفاض دول القائمة السرية النشطة إلى {len(active_ccs)} دول فقط.")
    except Exception as e:
        alerts.append(f"❌ خطأ بفحص route-pool: {e}")

    mirror = os.environ.get("CTRL_MIRROR_URL", "").strip()
    if mirror:
        try:
            m_obj = json.loads(http_get(mirror))
            if m_obj.get("seq", 0) < upd.get("seq", 0):
                alerts.append(f"⚠️ مرآة Cloudflare متأخرة (mirror seq={m_obj.get('seq')} < main seq={upd.get('seq')}).")
        except Exception as e:
            alerts.append(f"❌ مرآة Cloudflare لا تستجيب: {e}")

    if alerts:
        send_tg("🚨 تنبيه مراقبة منظومة MW VPN:\n\n" + "\n".join(alerts))
        sys.exit(1)
    print("[✓] All MW VPN systems healthy — silent exit.")

if __name__ == "__main__":
    main()
