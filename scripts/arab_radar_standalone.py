#!/usr/bin/env python3
"""MW MENA & Near-East Radar v2.5 — Arab + Fast Near-East (TR/CY/GR/RO/BG) + Hy2 + Multi-Year Auto-Heal."""
import base64
import concurrent.futures
import html
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

PING_BUDGET_SEC = 180
SCAN_BUDGET_SEC = 780
MAX_VERIFY_NODES = 2500
STATE_FILE = "arab_sources_state.json"
DISCOVERY_INTERVAL_SEC = 86400
DISCOVERY_BUDGET_SEC = 12.0
MAX_DISC_FEEDS = 15
MAX_DISC_TG = 12

ARAB_CC_FLAGS = {
    "AE": "🇦🇪 الإمارات",
    "SA": "🇸🇦 السعودية",
    "EG": "🇪🇬 مصر",
    "JO": "🇯🇴 الأردن",
    "QA": "🇶🇦 قطر",
    "KW": "🇰🇼 الكويت",
    "BH": "🇧🇭 البحرين",
    "OM": "🇴🇲 عُمان",
    "MA": "🇲🇦 المغرب",
    "TN": "🇹🇳 تونس",
    "DZ": "🇩🇿 الجزائر",
    "LB": "🇱🇧 لبنان",
    "IQ": "🇮🇶 العراق",
    "LY": "🇱🇾 ليبيا",
    "YE": "🇾🇪 اليمن",
    "SD": "🇸🇩 السودان",
    "PS": "🇵🇸 فلسطين",
    "SY": "🇸🇾 سوريا",
    "TR": "🇹🇷 تركيا",
    "CY": "🇨🇾 قبرص",
    "GR": "🇬🇷 اليونان",
    "RO": "🇷🇴 رومانيا",
    "BG": "🇧🇬 بلغاريا",
}
ARAB_CC = set(ARAB_CC_FLAGS.keys())

ARAB_HINT_RE = re.compile(
    r"(🇦🇪|🇸🇦|🇪🇬|🇯🇴|🇶🇦|🇰🇼|🇧🇭|🇴🇲|🇲🇦|🇹🇳|🇩🇿|🇱🇧|🇮🇶|🇹🇷|🇨🇾|🇬🇷|🇷🇴|🇧🇬|"
    r"\b(?:AE|SA|EG|JO|QA|KW|BH|OM|MA|TN|DZ|LB|IQ|TR|CY|GR|RO|BG|UAE|DUBAI|ABUDHABI|RIYADH|JEDDAH|CAIRO|AMMAN|DOHA|KUWAIT|BAHRAIN|OMAN|MOROCCO|EGYPT|JORDAN|SAUDI|ARAB|MENA|TURKEY|ISTANBUL|ANKARA|CYPRUS|GREECE|ATHENS|ROMANIA|BUCHAREST|BULGARIA|SOFIA)\b)",
    re.I,
)

# Expanded GitHub + Direct Web Aggregator Feeds
BASE_FEEDS = [
    # Country-specific Arab feeds (v2go)
    ("https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/AE.txt", "AE"),
    ("https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/SA.txt", "SA"),
    ("https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/EG.txt", "EG"),
    ("https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/JO.txt", "JO"),
    ("https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/QA.txt", "QA"),
    ("https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/KW.txt", "KW"),
    ("https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/BH.txt", "BH"),
    ("https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/OM.txt", "OM"),
    ("https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/MA.txt", "MA"),
    ("https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/TN.txt", "TN"),
    ("https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/DZ.txt", "DZ"),
    ("https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/LB.txt", "LB"),
    ("https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/IQ.txt", "IQ"),
    # Fast Near-East feeds (TR/GR/RO/BG)
    ("https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/TR.txt", "TR"),
    ("https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/GR.txt", "GR"),
    ("https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/RO.txt", "RO"),
    ("https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/BG.txt", "BG"),
    # ConfigForge-V2Ray
    ("https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/ae/all.txt", "AE"),
    ("https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/sa/all.txt", "SA"),
    ("https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/eg/all.txt", "EG"),
    ("https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/jo/all.txt", "JO"),
    ("https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/qa/all.txt", "QA"),
    ("https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/kw/all.txt", "KW"),
    ("https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/bh/all.txt", "BH"),
    ("https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/om/all.txt", "OM"),
    ("https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/ma/all.txt", "MA"),
    ("https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/tn/all.txt", "TN"),
    # SoliSpirit
    ("https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/United_Arab_Emirates.txt", "AE"),
    ("https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Saudi_Arabia.txt", "SA"),
    ("https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Egypt.txt", "EG"),
    ("https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Jordan.txt", "JO"),
    ("https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Qatar.txt", "QA"),
    ("https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Kuwait.txt", "KW"),
    ("https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Bahrain.txt", "BH"),
    ("https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Oman.txt", "OM"),
    ("https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Morocco.txt", "MA"),
    # OpenRay
    ("https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/AE.txt", "AE"),
    ("https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/SA.txt", "SA"),
    ("https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/EG.txt", "EG"),
    ("https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/JO.txt", "JO"),
    ("https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/BH.txt", "BH"),
    ("https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/QA.txt", "QA"),
    ("https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/KW.txt", "KW"),
    ("https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/all_valid_proxies.txt", None),
    # High-volume GitHub Aggregators
    ("https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/vless.txt", None),
    ("https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/trojan.txt", None),
    ("https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/ss.txt", None),
    ("https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/vless.txt", None),
    ("https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/trojan.txt", None),
    ("https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/ss.txt", None),
    ("https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/vless.txt", None),
    ("https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/trojan.txt", None),
    ("https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/ss.txt", None),
    # VMess Aggregators (MW_ARAB_VMESS_XHTTP_V21)
    ("https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/vmess.txt", None),
    ("https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/vmess.txt", None),
    ("https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/vmess.txt", None),
    # Direct Web Aggregators
    ("https://radarhub.top/by-protocol/vless.txt", None),
    ("https://radarhub.top/by-protocol/vmess.txt", None),
    ("https://radarhub.top/by-protocol/trojan.txt", None),
    ("https://radarhub.top/by-protocol/shadowsocks.txt", None),
    # Hysteria2 Aggregators (MW_ARAB_HY2_V24)
    ("https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/hy2.txt", None),
    ("https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/hysteria2.txt", None),
    ("https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Protocols/hysteria2.txt", None),
    ("https://radarhub.top/by-protocol/hysteria2.txt", None),
]

BASE_TG_CHANNELS = [
    "v2ray_free_conf", "V2rayNGn", "PrivateVPNs", "DirectVPN",
    "v2rayng_org", "Outline_Vpn", "vpn_tehran", "v2ray_saz",
    "freev2raym", "v2ray_alpha", "ConfigsHUB", "v2rayng_vpnrog",
    "v2rayng_fast", "v2ray_outlineir", "v2ray_configs_pool", "v2rayng_config_amin",
    "V2rayCollectorDonate", "v2ray_vmess_vless", "free_v2rayyy", "v2ray_ng_free",
    "v2rayng_v", "v2ray_sub", "v2ray_reality_new", "proxystore11",
]

URI_EXTRACT_RE = re.compile(r"(?:vless|vmess|trojan|ss|hy2|hysteria2)://[^\s<>\"'`]+", re.I)
TG_MENTION_RE = re.compile(r"https?://t\.me/(?:s/)?([A-Za-z][A-Za-z0-9_]{4,30})\b")
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{12}$")
SID_RE = re.compile(r"^[0-9a-fA-F]{0,16}$")

_PORT_LOCK = threading.Lock()
_NEXT_PORT = 32000
# MW_ARAB_DIAG_V1
_DIAG_LOCK = threading.Lock()
# MW_ARAB_DIAG_V2
_DIAG = {"xray_fail": 0, "curl_fail": 0, "trace_ok": 0, "cc": {}, "fail_proto": {}, "first_err": ""}

def _diag_inc(key: str, cc: str = "", err: str = "", proto: str = ""):
    with _DIAG_LOCK:
        if key in ("xray_fail", "curl_fail", "trace_ok"):
            _DIAG[key] += 1
        if cc:
            _DIAG["cc"][cc] = _DIAG["cc"].get(cc, 0) + 1
        if proto:
            _DIAG["fail_proto"][proto] = _DIAG["fail_proto"].get(proto, 0) + 1
        if err and not _DIAG["first_err"]:
            clean_lines = [
                ln.strip() for ln in err.splitlines()
                if ln.strip() and not ln.strip().startswith(("Xray ", "A unified platform"))
            ]
            joined = " | ".join(clean_lines) if clean_lines else err.strip().replace("\n", " | ")
            _DIAG["first_err"] = joined[-240:]


def alloc_port() -> int:
    global _NEXT_PORT
    with _PORT_LOCK:
        for _ in range(2000):
            p = _NEXT_PORT
            _NEXT_PORT = 32000 if _NEXT_PORT >= 42000 else _NEXT_PORT + 1
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                try:
                    s.bind(("127.0.0.1", p))
                    return p
                except OSError:
                    continue
    return 39999


def b64_flex_decode(s: str) -> bytes:
    s = re.sub(r"\s+", "", (s or "").strip())
    if not s:
        return b""
    s = s.replace("-", "+").replace("_", "/")
    s += "=" * ((4 - len(s) % 4) % 4)
    try:
        return base64.b64decode(s, validate=False)
    except Exception:
        return b""


def is_public_ip(ip_s: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_s)
        return ip.is_global and not (ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_multicast)
    except ValueError:
        return False


def fetch_url(url: str, timeout: int = 8) -> str:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (Linux; Android 14)", "Accept-Encoding": "identity"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read(2_000_000).decode("utf-8", errors="ignore").lstrip("\ufeff")
    except Exception:
        return ""


# === Full Auto-Heal State Engine (persisted via actions/cache, zero repo writes) ===
def load_state(path: str = STATE_FILE) -> dict:
    try:
        if os.path.isfile(path):
            d = json.loads(open(path, "r", encoding="utf-8").read())
            if isinstance(d, dict):
                d.setdefault("feed_stats", {})
                d.setdefault("tg_stats", {})
                d.setdefault("disc_feeds", [])
                d.setdefault("disc_tg", [])
                d.setdefault("prev_nodes", [])
                d.setdefault("last_discovery", 0)
                return d
    except Exception:
        pass
    return {"feed_stats": {}, "tg_stats": {}, "disc_feeds": [], "disc_tg": [], "prev_nodes": [], "last_discovery": 0}


def save_state(state: dict, path: str = STATE_FILE):
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(state, f, ensure_ascii=False, separators=(",", ":"))
    except Exception:
        pass


def select_active_feeds(base_feeds: list, state: dict, now_ep: int):
    stats = state.get("feed_stats") or {}
    active, skipped, seen = [], 0, set()
    all_f = list(base_feeds) + [
        (it["url"], it.get("hint"))
        for it in (state.get("disc_feeds") or [])
        if isinstance(it, dict) and isinstance(it.get("url"), str) and it["url"].startswith("https://")
    ]
    for u, hint in all_f:
        if u in seen:
            continue
        seen.add(u)
        if int((stats.get(u) or {}).get("cd", 0) or 0) > now_ep:
            skipped += 1
            continue
        active.append((u, hint))
    return (list(base_feeds), 0) if len(active) < 10 else (active, skipped)


def select_active_tg(base_tg: list, state: dict, now_ep: int):
    stats = state.get("tg_stats") or {}
    active, skipped, seen = [], 0, set()
    for ch in list(base_tg) + list(state.get("disc_tg") or []):
        c = str(ch).strip()
        if not c or c.lower() in seen:
            continue
        seen.add(c.lower())
        if int((stats.get(c) or {}).get("cd", 0) or 0) > now_ep:
            skipped += 1
            continue
        active.append(c)
    return (list(base_tg), 0) if len(active) < 6 else (active, skipped)


def update_health(state: dict, feed_res: dict, tg_res: dict, base_urls: set, base_tg: set, now_ep: int):
    fstats = state.setdefault("feed_stats", {})
    for u, ok in feed_res.items():
        if ok:
            fstats[u] = {"f": 0, "cd": 0}
        else:
            f = int((fstats.get(u) or {}).get("f", 0) or 0) + 1
            cd = (now_ep + 7 * 86400) if f >= 6 else ((now_ep + 48 * 3600) if f >= 3 else 0)
            fstats[u] = {"f": f, "cd": cd}

    kept_df = []
    for it in (state.get("disc_feeds") or []):
        if isinstance(it, dict) and it.get("url") and it["url"] not in base_urls:
            if int((fstats.get(it["url"]) or {}).get("f", 0) or 0) < 3:
                kept_df.append(it)
            else:
                fstats.pop(it["url"], None)
    state["disc_feeds"] = kept_df[:MAX_DISC_FEEDS]

    tstats = state.setdefault("tg_stats", {})
    for ch, ok in tg_res.items():
        if ok:
            tstats[ch] = {"f": 0, "cd": 0}
        else:
            f = int((tstats.get(ch) or {}).get("f", 0) or 0) + 1
            cd = (now_ep + 7 * 86400) if f >= 6 else ((now_ep + 48 * 3600) if f >= 3 else 0)
            tstats[ch] = {"f": f, "cd": cd}

    kept_tg = []
    for ch in (state.get("disc_tg") or []):
        if ch and ch not in base_tg and int((tstats.get(ch) or {}).get("f", 0) or 0) < 3:
            kept_tg.append(ch)
        elif ch not in base_tg:
            tstats.pop(ch, None)
    state["disc_tg"] = kept_tg[:MAX_DISC_TG]


def discover_github_arab_urls(state: dict, existing_urls: set, now_ep: int) -> int:
    tok = (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "").strip()
    if not tok or (now_ep - int(state.get("last_discovery", 0) or 0) < DISCOVERY_INTERVAL_SEC):
        return 0
    disc = state.setdefault("disc_feeds", [])
    if len(disc) >= MAX_DISC_FEEDS:
        state["last_discovery"] = now_ep
        return 0
    deadline = time.monotonic() + DISCOVERY_BUDGET_SEC
    since_d = time.strftime("%Y-%m-%d", time.gmtime(max(0, now_ep - 60 * 86400)))
    headers = {"Authorization": f"Bearer {tok}", "Accept": "application/vnd.github+json", "User-Agent": "MW-ArabRadar/2.0"}
    queries = [
        f"v2ray configs arab OR mena OR uae OR saudi pushed:>{since_d}",
        f"vless reality country split pushed:>{since_d}",
    ]
    paths = ("Splitted-By-Country/AE.txt", "Splitted-By-Country/SA.txt", "Splitted-By-Country/EG.txt", "all_configs.txt", "sub.txt")
    added = 0
    for q in queries:
        if time.monotonic() >= deadline or len(disc) >= MAX_DISC_FEEDS:
            break
        u = f"https://api.github.com/search/repositories?q={urllib.parse.quote(q)}&sort=updated&order=desc&per_page=5"
        try:
            with urllib.request.urlopen(urllib.request.Request(u, headers=headers), timeout=4) as r:
                items = json.loads(r.read(200_000).decode("utf-8", "ignore")).get("items") or []
        except Exception:
            continue
        for repo in items:
            if time.monotonic() >= deadline or len(disc) >= MAX_DISC_FEEDS:
                break
            full = repo.get("full_name") or ""
            br = repo.get("default_branch") or "main"
            if not full or full.lower().startswith("ali259516-sys/"):
                continue
            for cp in paths:
                if time.monotonic() >= deadline or len(disc) >= MAX_DISC_FEEDS:
                    break
                ru = f"https://raw.githubusercontent.com/{full}/{br}/{cp}"
                if ru in existing_urls:
                    continue
                body = fetch_url(ru, timeout=3)
                if not body:
                    continue
                if "://" not in body:
                    dec = b64_flex_decode(body[:1024])
                    body = dec.decode("utf-8", "ignore") if dec else ""
                if body and any(s in body for s in ("vless://", "vmess://", "trojan://", "ss://", "hy2://", "hysteria2://")):
                    existing_urls.add(ru)
                    disc.append({"url": ru, "hint": None, "added": now_ep})
                    added += 1
                    break
    state["last_discovery"] = now_ep
    return added


def _parse_qs_raw(query: str) -> dict:
    out = {}
    for pair in (query or "").split("&"):
        if "=" not in pair:
            continue
        k, v = pair.split("=", 1)
        kl = urllib.parse.unquote(k).strip().lower()
        if kl and kl not in out:
            out[kl] = urllib.parse.unquote(v).strip()
    return out


def _build_stream_settings(net: str, sec: str, q: dict, host: str):
    net = "tcp" if net == "raw" else ("xhttp" if net == "splithttp" else net)
    if net not in ("tcp", "ws", "grpc", "httpupgrade", "xhttp") or sec not in ("tls", "reality", "none"):
        return None
    stream = {"network": net, "security": sec}
    path = (q.get("path") or "/").strip() or "/"
    wh = (q.get("host") or "").strip()
    if net == "ws":
        ws = {"path": path}
        if wh:
            ws["headers"] = {"Host": wh}
        stream["wsSettings"] = ws
    elif net == "grpc":
        stream["grpcSettings"] = {"serviceName": (q.get("servicename") or q.get("path") or "GunService").strip("/")}
    elif net == "httpupgrade":
        hu = {"path": path}
        if wh:
            hu["host"] = wh
        stream["httpupgradeSettings"] = hu
    elif net == "xhttp":
        xh = {"path": path}
        if wh:
            xh["host"] = wh
        mode = (q.get("mode") or "").strip()
        if mode:
            xh["mode"] = mode
        stream["xhttpSettings"] = xh

    if sec == "tls":
        sni = (q.get("sni") or wh or host).strip().lower()
        stream["tlsSettings"] = {"serverName": sni, "fingerprint": "chrome"}
    elif sec == "reality":
        pbk = (q.get("pbk") or "").strip()
        sni = (q.get("sni") or "").strip().lower()
        sid = (q.get("sid") or "").strip().lower()
        if not pbk or not sni or not SID_RE.fullmatch(sid):
            return None
        stream["realitySettings"] = {"serverName": sni, "publicKey": pbk, "shortId": sid, "fingerprint": "chrome"}
    return stream


def _format_export_uri(uri: str, label: str) -> str:
    if uri.lower().startswith("vmess://"):
        try:
            dec = b64_flex_decode(uri[8:].strip())
            if dec:
                j = json.loads(dec.decode("utf-8", errors="ignore"))
                if isinstance(j, dict):
                    j["ps"] = label
                    return "vmess://" + base64.b64encode(json.dumps(j, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).decode("ascii")
        except Exception:
            pass
        return uri
    return f"{uri}#{urllib.parse.quote(label)}"


def parse_uri_flat(raw_line: str, feed_hint=None):
    """Parse vless/vmess/trojan/ss URI into Xray 26.12.22+ flat outbound settings (with httpupgrade/xhttp)."""
    try:
        raw_line = raw_line.strip().lstrip("\ufeff").rstrip(".,;)]}")
        if not raw_line or len(raw_line) > 2048:
            return None
        parts = raw_line.split("#", 1)
        clean_uri = parts[0].strip().rstrip(".,;)]}")
        frag = urllib.parse.unquote(parts[1]) if len(parts) > 1 else ""
        if not clean_uri or any(c in clean_uri for c in ("\r", "\n", "\0", " ")):
            return None

        arab_hint = bool(feed_hint in ARAB_CC or ARAB_HINT_RE.search(frag) or ARAB_HINT_RE.search(clean_uri))
        low = clean_uri.lower()

        if low.startswith("vless://"):
            p = urllib.parse.urlsplit(clean_uri)
            host = (p.hostname or "").strip().lower()
            port = p.port or 443
            uid = urllib.parse.unquote(p.username or "").strip()
            if not host or not (1 <= port <= 65535) or not UUID_RE.fullmatch(uid):
                return None
            q = _parse_qs_raw(p.query)
            net = (q.get("type") or "tcp").strip().lower()
            sec = (q.get("security") or "none").strip().lower()
            # MW_ARAB_VLESS_TLS_ONLY
            if sec not in ("tls", "reality"):
                return None
            stream = _build_stream_settings(net, sec, q, host)
            if not stream:
                return None
            st = {"address": host, "port": int(port), "id": uid, "encryption": "none"}
            flow = (q.get("flow") or "").strip()
            if flow and flow.lower() != "none" and stream["network"] == "tcp":
                st["flow"] = flow
            ob = {"protocol": "vless", "settings": st, "streamSettings": stream}
            return (host, int(port), clean_uri, ob, arab_hint)

        if low.startswith("vmess://"):
            raw_b64 = clean_uri[8:].strip()
            dec = b64_flex_decode(raw_b64)
            if not dec:
                return None
            j = json.loads(dec.decode("utf-8", errors="ignore"))
            if not isinstance(j, dict):
                return None
            host = str(j.get("add") or "").strip().lower()
            port = int(str(j.get("port") or "0").strip())
            uid = str(j.get("id") or "").strip()
            if not host or not (1 <= port <= 65535) or not UUID_RE.fullmatch(uid):
                return None
            ps = str(j.get("ps") or "")
            if not arab_hint and ARAB_HINT_RE.search(ps):
                arab_hint = True
            net = str(j.get("net") or "tcp").strip().lower()
            sec = "tls" if str(j.get("tls") or "").strip().lower() == "tls" else "none"
            q = {
                "path": str(j.get("path") or "/"),
                "host": str(j.get("host") or ""),
                "sni": str(j.get("sni") or j.get("host") or host),
                "servicename": str(j.get("path") or "GunService"),
            }
            stream = _build_stream_settings(net, sec, q, host)
            if not stream:
                return None
            st = {"address": host, "port": port, "id": uid, "security": str(j.get("scy") or "auto").strip() or "auto"}
            ob = {"protocol": "vmess", "settings": st, "streamSettings": stream}
            return (host, port, clean_uri, ob, arab_hint)

        if low.startswith("trojan://"):
            p = urllib.parse.urlsplit(clean_uri)
            host = (p.hostname or "").strip().lower()
            port = p.port or 443
            pwd = urllib.parse.unquote(p.username or "").strip()
            if not host or not (1 <= port <= 65535) or not pwd:
                return None
            q = _parse_qs_raw(p.query)
            net = (q.get("type") or "tcp").strip().lower()
            stream = _build_stream_settings(net, "tls", q, host)
            if not stream:
                return None
            ob = {"protocol": "trojan", "settings": {"address": host, "port": int(port), "password": pwd}, "streamSettings": stream}
            return (host, int(port), clean_uri, ob, arab_hint)

        if low.startswith("ss://"):
            body = clean_uri[5:].split("?", 1)[0]
            if "@" in body:
                userinfo, hostport = body.rsplit("@", 1)
                dec = b64_flex_decode(userinfo).decode("utf-8", errors="ignore") if ":" not in userinfo else urllib.parse.unquote(userinfo)
            else:
                dec_all = b64_flex_decode(body).decode("utf-8", errors="ignore")
                if "@" not in dec_all:
                    return None
                dec, hostport = dec_all.rsplit("@", 1)
            if ":" not in dec or ":" not in hostport:
                return None
            method, pwd = dec.split(":", 1)
            method = method.strip().lower()
            hp = urllib.parse.urlsplit(f"//{hostport}")
            host = (hp.hostname or "").strip().lower()
            port = hp.port or 0
            if not host or not (1 <= port <= 65535) or not method or not pwd:
                return None
            ob = {"protocol": "shadowsocks", "settings": {"address": host, "port": int(port), "method": method, "password": pwd}}
            return (host, int(port), clean_uri, ob, arab_hint)

        if low.startswith(("hy2://", "hysteria2://")):
            p = urllib.parse.urlsplit(clean_uri)
            host = (p.hostname or "").strip().lower()
            port = p.port or 443
            auth = urllib.parse.unquote(p.username or "").strip()
            if p.password:
                auth = f"{auth}:{urllib.parse.unquote(p.password)}"
            if not host or not (1 <= port <= 65535) or not auth:
                return None
            q = _parse_qs_raw(p.query)
            obfs = (q.get("obfs") or "").strip().lower()
            obfs_pwd = (q.get("obfs-password") or "").strip()
            if obfs and obfs != "none" and not (obfs == "salamander" and obfs_pwd):
                return None
            sni = (q.get("sni") or host).strip().lower()
            stream = {
                "network": "hysteria",
                "hysteriaSettings": {"version": 2, "auth": auth},
                "security": "tls",
                "tlsSettings": {"serverName": sni, "alpn": ["h3"]},
            }
            if obfs == "salamander" and obfs_pwd:
                stream["finalmask"] = {"udp": [{"type": "salamander", "settings": {"password": obfs_pwd}}]}
            ob = {"protocol": "hysteria", "settings": {"version": 2, "address": host, "port": int(port)}, "streamSettings": stream}
            return (host, int(port), clean_uri, ob, arab_hint)
    except Exception:
        return None
    return None
def tcp_ping(host: str, port: int, deadline: float):
    if time.monotonic() >= deadline:
        return (-1, None)
    try:
        infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
        if not infos:
            return (-1, None)
        ipv4 = infos[0][4][0]
        if not is_public_ip(ipv4):
            return (-1, None)
        t0 = time.monotonic()
        with socket.create_connection((ipv4, port), timeout=1.6):
            return (max(1, int((time.monotonic() - t0) * 1000)), ipv4)
    except Exception:
        return (-1, None)


def wait_port(port: int, proc, timeout: float = 2.5) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if proc.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.15):
                return True
        except OSError:
            time.sleep(0.05)
    return False


# MW_ARAB_GEO_PRERANK_V23
_DEMOTE_CC = {"US", "DE", "NL", "FR", "GB", "CA", "JP", "SG", "AU"}

def geo_pre_rank(reachable: list) -> list:
    """Batch-lookup entry IPs via ip-api.com (15s cap) to prioritize Arab entry IPs & demote US/EU."""
    reachable.sort(key=lambda x: (not x[4], x[5]))
    uniq_ips = []
    seen = set()
    for it in reachable:
        ip = it[6]
        if ip not in seen:
            seen.add(ip)
            uniq_ips.append(ip)
        if len(uniq_ips) >= 1400:
            break
    ip_cc = {}
    geo_dl = time.monotonic() + 15.0
    for i in range(0, len(uniq_ips), 100):
        if time.monotonic() >= geo_dl:
            break
        batch = uniq_ips[i:i + 100]
        try:
            req = urllib.request.Request(
                "http://ip-api.com/batch?fields=query,countryCode",
                data=json.dumps(batch).encode("utf-8"),
                headers={"Content-Type": "application/json", "User-Agent": "MW-ArabRadar/2.3"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=3.5) as r:
                arr = json.loads(r.read(200_000).decode("utf-8", errors="ignore"))
                if isinstance(arr, list):
                    for row in arr:
                        if isinstance(row, dict) and row.get("query") and row.get("countryCode"):
                            ip_cc[row["query"]] = str(row["countryCode"]).upper()
        except Exception:
            break
    def _rank(x):
        cc = ip_cc.get(x[6], "")
        if cc in ARAB_CC:
            tier = 0
        elif x[4]:
            tier = 1
        elif cc and cc not in _DEMOTE_CC:
            tier = 2
        elif not cc:
            tier = 2
        else:
            tier = 3
        return (tier, x[5])
    reachable.sort(key=_rank)
    return reachable


def verify_arab_node(item, deadline: float):
    if time.monotonic() >= deadline:
        return None
    host, port, uri, outbound, arab_hint, tcp_ms, ipv4 = item
    socks_port = alloc_port()
    ob = json.loads(json.dumps(outbound))
    ob["settings"]["address"] = ipv4
    cfg = {
        "log": {"loglevel": "none"},
        "inbounds": [{"listen": "127.0.0.1", "port": socks_port, "protocol": "socks", "settings": {"udp": False}}],
        "outbounds": [ob],
    }
    proc = None
    cfg_path = None
    err_path = None
    err_f = None
    base_curl = ["curl", "-sS", "--http1.1", "--max-filesize", "131072", "--socks5-hostname", f"127.0.0.1:{socks_port}"]
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
            json.dump(cfg, tf)
            cfg_path = tf.name
        err_path = cfg_path + ".err"
        err_f = open(err_path, "wb")
        proc = subprocess.Popen(["xray", "run", "-c", cfg_path], stdout=err_f, stderr=subprocess.STDOUT)
        if not wait_port(socks_port, proc, 2.5):
            err_msg = ""
            try:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=0.5)
                    except Exception:
                        proc.kill()
                        proc.wait(timeout=0.5)
                err_f.flush()
                err_f.close()
                err_f = None
                with open(err_path, "rb") as _efr:
                    err_msg = _efr.read(2048).decode("utf-8", errors="ignore")
            except Exception:
                pass
            _diag_inc("xray_fail", proto=ob["protocol"].upper(), err=err_msg or "xray_port_timeout")
            return None

        t0 = time.monotonic()
        r1 = subprocess.run(
            base_curl + ["-m", "7", "https://www.cloudflare.com/cdn-cgi/trace"],
            capture_output=True, encoding="utf-8", errors="replace", timeout=9,
        )
        ttfb = max(30, int((time.monotonic() - t0) * 1000))
        if r1.returncode != 0:
            _diag_inc("curl_fail", err=f"curl_rc={r1.returncode}:{(r1.stderr or '')[:80]}")
            return None
        m_loc = re.search(r"^loc=([A-Z]{2})\b", r1.stdout, re.M)
        if not m_loc:
            _diag_inc("curl_fail", err="no_loc_in_trace")
            return None
        cc = m_loc.group(1).upper()
        _diag_inc("trace_ok", cc=cc)
        if cc not in ARAB_CC:
            return None
        m_ip = re.search(r"^ip=([^\s]+)", r1.stdout, re.M)
        exit_ip = m_ip.group(1).strip().lower() if m_ip else ipv4
        m_warp = re.search(r"^warp=([^\s]+)", r1.stdout, re.M)
        is_warp = bool(m_warp and m_warp.group(1).strip().lower() != "off")

        speed_kbps = 0
        r_spd = subprocess.run(
            base_curl + ["-m", "6", "-o", os.devnull, "-w", "%{http_code}:%{speed_download}", "https://speed.cloudflare.com/__down?bytes=32768"],
            capture_output=True, encoding="utf-8", errors="replace", timeout=8,
        )
        if r_spd.returncode == 0 and ":" in (r_spd.stdout or ""):
            sc_s, sp_s = r_spd.stdout.strip().split(":", 1)
            if sc_s == "200":
                speed_kbps = int(float(sp_s) / 1024.0)

        return {
            "cc": cc,
            "proto": ob["protocol"].upper(),
            "exit_ip": exit_ip,
            "ttfb": ttfb,
            "tcp_ms": tcp_ms,
            "speed_kbps": speed_kbps,
            "is_warp": is_warp,
            "uri": uri,
        }
    except Exception:
        return None
    finally:
        if proc:
            try:
                if proc.stdout:
                    proc.stdout.close()
            except Exception:
                pass
            try:
                proc.terminate()
                proc.wait(timeout=1.2)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        if err_f is not None:
            try:
                err_f.close()
            except Exception:
                pass
        for _rmp in (cfg_path, err_path):
            if _rmp and os.path.exists(_rmp):
                try:
                    os.remove(_rmp)
                except Exception:
                    pass


def tg_send_message(token: str, chat_id: str, text: str, parse_mode=None):
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    body_dict = {"chat_id": chat_id, "text": text, "disable_web_page_preview": True}
    if parse_mode:
        body_dict["parse_mode"] = parse_mode
    payload = json.dumps(body_dict).encode("utf-8")
    last_err = None
    for att in range(3):
        try:
            req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(req, timeout=20) as r:
                return r.status == 200
        except urllib.error.HTTPError as e:
            last_err = e
            if e.code in (429, 500, 502, 503, 504) and att < 2:
                time.sleep(2.0 * (att + 1))
                continue
            raise
        except Exception as e:
            last_err = e
            if att < 2:
                time.sleep(1.5 * (att + 1))
                continue
            raise
    raise last_err


def tg_send_document(token: str, chat_id: str, filename: str, content: bytes, caption: str):
    boundary = f"----MWArabRadar{int(time.time())}"
    parts = [
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"chat_id\"\r\n\r\n{chat_id}\r\n".encode(),
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"caption\"\r\n\r\n{caption}\r\n".encode(),
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"document\"; filename=\"{filename}\"\r\nContent-Type: text/plain\r\n\r\n".encode()
        + content
        + b"\r\n",
        f"--{boundary}--\r\n".encode(),
    ]
    body = b"".join(parts)
    url = f"https://api.telegram.org/bot{token}/sendDocument"
    req = urllib.request.Request(url, data=body, headers={"Content-Type": f"multipart/form-data; boundary={boundary}"}, method="POST")
    with urllib.request.urlopen(req, timeout=25) as r:
        return r.status == 200


def main():
    socket.setdefaulttimeout(4.0)
    t_start = time.monotonic()
    now_ep = int(time.time())
    ping_dl = t_start + PING_BUDGET_SEC
    scan_dl = t_start + SCAN_BUDGET_SEC

    state = load_state()
    base_urls = {u for u, _ in BASE_FEEDS}
    base_tg = set(BASE_TG_CHANNELS)
    known_urls = base_urls | {it.get("url", "") for it in (state.get("disc_feeds") or []) if isinstance(it, dict)}
    disc_new = discover_github_arab_urls(state, known_urls, now_ep)

    active_feeds, skip_f = select_active_feeds(BASE_FEEDS, state, now_ep)
    active_tg, skip_tg = select_active_tg(BASE_TG_CHANNELS, state, now_ep)

    raw_items = []
    seen_hp = set()

    # Phase 0: Carry-over previous verified Arab nodes (highest priority)
    for prev_u in (state.get("prev_nodes") or [])[:80]:
        p = parse_uri_flat(str(prev_u), "AE")
        if p:
            k = (p[0], p[1])
            if k not in seen_hp:
                seen_hp.add(k)
                raw_items.append(p)

    # Phase 1: Parallel fetch GitHub/Web feeds + Telegram public channels
    feed_res, tg_res = {}, {}
    new_tg_cands = set()
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
        gh_futs = [(ex.submit(fetch_url, u, 8), u, hint) for u, hint in active_feeds]
        tg_futs = [(ex.submit(fetch_url, f"https://t.me/s/{ch}", 8), ch) for ch in active_tg]

        gh_ok = 0
        for fut, u, hint in gh_futs:
            txt = fut.result()
            ok = bool(txt and len(txt.strip()) >= 20)
            feed_res[u] = ok
            if not ok:
                continue
            gh_ok += 1
            if "://" not in txt:
                dec = b64_flex_decode(txt)
                txt = dec.decode("utf-8", errors="ignore") if dec else ""
            for ln in txt.splitlines():
                p = parse_uri_flat(ln, hint)
                if p:
                    k = (p[0], p[1])
                    if k not in seen_hp:
                        seen_hp.add(k)
                        raw_items.append(p)

        tg_ok = 0
        for fut, ch in tg_futs:
            page = fut.result()
            ok = bool(page and "tgme_widget_message" in page)
            tg_res[ch] = ok
            if not ok:
                continue
            tg_ok += 1
            unesc = html.unescape(page)
            for m in URI_EXTRACT_RE.finditer(unesc):
                p = parse_uri_flat(m.group(0), None)
                if p:
                    k = (p[0], p[1])
                    if k not in seen_hp:
                        seen_hp.add(k)
                        raw_items.append(p)
            if len(state.get("disc_tg") or []) < MAX_DISC_TG:
                for tm in TG_MENTION_RE.finditer(unesc):
                    cand = tm.group(1)
                    if cand.lower() not in {x.lower() for x in base_tg} and any(k in cand.lower() for k in ("v2ray", "vpn", "proxy", "config", "xray")):
                        new_tg_cands.add(cand)

    # Register newly discovered Telegram channels (capped)
    disc_tg_list = state.setdefault("disc_tg", [])
    existing_tg_low = {c.lower() for c in base_tg} | {c.lower() for c in disc_tg_list}
    for cand in sorted(new_tg_cands):
        if len(disc_tg_list) >= MAX_DISC_TG:
            break
        if cand.lower() not in existing_tg_low:
            disc_tg_list.append(cand)
            existing_tg_low.add(cand.lower())

    update_health(state, feed_res, tg_res, base_urls, base_tg, now_ep)

    arab_hinted = [x for x in raw_items if x[4]]
    general = [x for x in raw_items if not x[4]]
    to_ping = arab_hinted[:2500] + general[:3000]

    # Phase 2: Parallel TCP Ping
    reachable = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:
        futs = {ex.submit(tcp_ping, x[0], x[1], ping_dl): x for x in to_ping}
        for fut in concurrent.futures.as_completed(futs):
            ms, ipv4 = fut.result()
            if ipv4 and 0 < ms <= 1500:
                x = futs[fut]
                reachable.append((x[0], x[1], x[2], x[3], x[4], ms, ipv4))

    reachable = geo_pre_rank(reachable)
    to_verify = reachable[:MAX_VERIFY_NODES]

    # Phase 3: Parallel Real-Exit Arab Verification via Xray 26.12.22
    verified = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=24) as ex:
        futs = [ex.submit(verify_arab_node, it, scan_dl) for it in to_verify]
        for fut in concurrent.futures.as_completed(futs):
            res = fut.result()
            if res:
                verified.append(res)

    verified.sort(key=lambda x: (x["is_warp"], x["ttfb"], -x["speed_kbps"]))
    dedup = []
    seen_exit = set()
    for v in verified:
        ek = (v["cc"], v["exit_ip"], v["proto"])
        if ek not in seen_exit:
            seen_exit.add(ek)
            dedup.append(v)

    # MW_NODE_STREAK_V1: Track how many consecutive cycles each server survives
    prev_streaks = state.get("node_streaks") if isinstance(state.get("node_streaks"), dict) else {}
    new_streaks = {}
    for v in dedup:
        nkey = v["uri"].split("#", 1)[0]
        st_cnt = int(prev_streaks.get(nkey, 0)) + 1
        new_streaks[nkey] = st_cnt
        v["streak"] = st_cnt
    state["node_streaks"] = new_streaks
    if dedup:
        state["prev_nodes"] = [v["uri"] for v in dedup[:60]]
    save_state(state)

    elapsed = time.monotonic() - t_start
    print(
        f"[ARAB-RADAR] elapsed={elapsed:.1f}s | feeds={gh_ok}/{len(active_feeds)} (cd={skip_f}, disc+={disc_new}) | "
        f"tg={tg_ok}/{len(active_tg)} (cd={skip_tg}, disc_tg={len(state.get('disc_tg') or [])}) | "
        f"hinted={len(arab_hinted)} | tcp_ok={len(reachable)} | verified_arab={len(dedup)}",
        flush=True,
    )
    top_cc = ",".join(f"{k}:{v}" for k, v in sorted(_DIAG["cc"].items(), key=lambda kv: -kv[1])[:6]) or "none"
    fp_s = ",".join(f"{k}:{v}" for k, v in sorted(_DIAG["fail_proto"].items(), key=lambda kv: -kv[1])) or "none"
    print(
        f"[ARAB-DIAG] xray_fail={_DIAG['xray_fail']} ({fp_s}) | curl_fail={_DIAG['curl_fail']} | "
        f"trace_ok={_DIAG['trace_ok']} | top_cc={top_cc} | err={_DIAG['first_err'] or 'none'}",
        flush=True,
    )

    if not dedup:
        # MW_ARAB_TG_HEARTBEAT_V23
        print("[ARAB-RADAR] No real Arab exit servers found in this cycle — sending Telegram heartbeat.", flush=True)
        tg_tok = (os.environ.get("TELEGRAM_BOT_TOKEN") or os.environ.get("TG_BOT_TOKEN") or "").strip()
        tg_cid = (os.environ.get("TELEGRAM_CHAT_ID") or os.environ.get("TG_CHAT_ID") or "").strip()
        if tg_tok and tg_cid:
            ts_utc = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())
            hb = (
                f"🛰️ راصد الشرق الأوسط والجوار v2.5 (نبض دوري)\n"
                f"⏱️ {ts_utc} | المدة: {elapsed:.0f}s\n"
                f"🔎 تم فحص {len(to_verify)} سيرفر (شغّال فعلياً: {_DIAG['trace_ok']}) — لم يُرصد Exit IP عربي أو من دول الجوار بهذه الجولة.\n"
                f"🌍 أبرز الدول المرصودة: {top_cc}"
            )
            try:
                tg_send_message(tg_tok, tg_cid, hb)
                print("[✓] Sent Telegram heartbeat (0 Arab servers)!", flush=True)
            except Exception as e:
                print(f"[WARN] Telegram heartbeat failed: {e}", flush=True)
        else:
            print("[WARN] Telegram secrets missing — cannot send heartbeat.", flush=True)
        return

    by_cc = {}
    for v in dedup:
        by_cc.setdefault(v["cc"], []).append(v)

    ts_utc = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())
    cc_summary = " | ".join(f"{ARAB_CC_FLAGS.get(cc, cc)} ({len(arr)})" for cc, arr in sorted(by_cc.items(), key=lambda kv: -len(kv[1])))

    lines = [
        f"🛰️ راصد الشرق الأوسط والجوار v2.5 (MENA + Near-East | Hy2)",
        f"⏱️ {ts_utc} | المدة: {elapsed:.0f}s",
        f"✅ تم رصد {len(dedup)} سيرفر سريع عبر {len(by_cc)} دولة (عربي + جوار):",
        cc_summary,
        "──────────────────",
    ]
    export_uris = []
    for v in dedup:
        lbl = f"{ARAB_CC_FLAGS.get(v['cc'], v['cc'])} | {v['proto']} | {v['ttfb']}ms | {v['speed_kbps']}KB/s"
        export_uris.append(_format_export_uri(v["uri"], lbl))

    # MW_TG_TAP_COPY_HTML_V1: Wrap each server URI in <code> for one-tap copy in Telegram
    html_lines = [html.escape(x) for x in lines]
    # MW_VIP_INBOX_SYNC_V2
    _vip_badges = {}
    try:
        try:
            from mw_vip_inbox import sync_arab_candidates as _sync_vip_inbox
        except ImportError:
            from scripts.mw_vip_inbox import sync_arab_candidates as _sync_vip_inbox
        _vip_cands = [
            {"uri": _u.strip(), "cc": _v.get("cc", ""), "kbps": int(_v.get("speed_kbps") or 0), "rtt": int(_v.get("ttfb") or 0)}
            for _v, _u in zip(dedup[:20], export_uris[:20]) if str(_u or "").strip()
        ]
        _vip_badges = _sync_vip_inbox(_vip_cands, source_tag="arab_radar")
    except Exception as _ve:
        print(f"[VIP-INBOX] skip: {_ve}", flush=True)
    cur_len = sum(len(x) + 1 for x in html_lines)
    for v, u in zip(dedup[:8], export_uris[:8]):
        _st = int(v.get("streak", 1))
        _badge = "🆕 جديد" if _st <= 1 else (f"🔁 مستمر (جولة {_st})" if _st == 2 else f"🔥 مستمر (جولة {_st})")
        _vb = _vip_badges.get(str(u or "").strip(), "")
        _vb_txt = f" | {_vb}" if _vb else ""
        hdr = html.escape(f"{ARAB_CC_FLAGS.get(v['cc'], v['cc'])} | {v['proto']} | {v['ttfb']}ms | {v['speed_kbps']}KB/s | {_badge}{_vb_txt}")
        code_u = f"<code>{html.escape(u)}</code>"
        if cur_len + len(hdr) + len(code_u) + 2 > 3950:
            break
        html_lines.append(hdr)
        html_lines.append(code_u)
        cur_len += len(hdr) + len(code_u) + 2

    msg = "\n".join(html_lines)
    tg_tok = (os.environ.get("TELEGRAM_BOT_TOKEN") or os.environ.get("TG_BOT_TOKEN") or "").strip()
    tg_cid = (os.environ.get("TELEGRAM_CHAT_ID") or os.environ.get("TG_CHAT_ID") or "").strip()

    if not tg_tok or not tg_cid:
        print("[WARN] Telegram secrets not set — printing results to log only.", flush=True)
        print(msg, flush=True)
        return

    tg_send_message(tg_tok, tg_cid, msg, parse_mode="HTML")
    if len(export_uris) > 8:
        tg_send_document(
            tg_tok,
            tg_cid,
            f"mena_neareast_servers_{time.strftime('%Y%m%d_%H%M', time.gmtime())}.txt",
            ("\n".join(export_uris) + "\n").encode("utf-8"),
            f"📄 القائمة الكاملة ({len(export_uris)} سيرفر عربي حقيقي)",
        )
    print(f"[✓] Sent {len(dedup)} verified Arab servers to Telegram!", flush=True)


if __name__ == "__main__":
    main()
