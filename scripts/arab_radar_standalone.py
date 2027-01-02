#!/usr/bin/env python3
"""MW MENA & Near-East Radar v4.4 LTS (MW_ARAB_RADAR_GEO_V44_LTS) — Team Cymru Bulk/DoH ASN + Quality Gate + URI Sanitizer + UCB1 Brain."""
import base64
import concurrent.futures
import gzip
import hashlib
import html
import ipaddress
import json
import math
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
MAX_VERIFY_NODES = 2200
MAX_GENERAL_PER_SRC = 350
MIN_SPEED_KBPS = 50
MIN_SPEED_FALLBACK_KBPS = 25
MAX_DIFF_RTT_MS = 450
MIN_GEO_SCORE = 50.0
STATE_FILE = "arab_sources_state.json"
BRAIN_REPO = os.environ.get("GITHUB_REPOSITORY", "ali259516-sys/mw-vpn-updates")
BRAIN_BRANCH = "route-pool"
BRAIN_PATH = "arab_geo_brain.json.gz"
BRAIN_SYNC_INTERVAL_SEC = 86400
DISCOVERY_INTERVAL_SEC = 86400
DISCOVERY_BUDGET_SEC = 12.0
MAX_DISC_FEEDS = 15
MAX_DISC_TG = 12
UCB_DECAY = 0.94
UCB_EXPLORE_C = 1.15
EXPLORE_RATIO = 0.20

# Cloudflare Edge PoP (Colo) Affinity relative to Levant/Gulf submarine cables
_MENA_CORE_COLOS = frozenset({
    "DXB", "AUH", "RUH", "JED", "DMM", "BAH", "DOH", "KWI", "MCT",
    "AMM", "CAI", "BGW", "BEY", "IST", "ANK", "ADB", "LCA", "ATH",
    "SKG", "SOF", "OTP", "MRS", "PMO", "TUN", "ALG", "CMN", "KBP", "KIV",
})
_NEAR_EU_COLOS = frozenset({
    "VIE", "BUD", "MXP", "FCO", "FRA", "ZRH", "PRG", "WAW", "BEG", "ZAG", "SKP", "TIA",
})
_HAIRPIN_COLOS = frozenset({
    "IAD", "EWR", "ORD", "LAX", "SJC", "DFW", "MIA", "ATL", "SEA", "BOS",
    "DEN", "YYZ", "YVR", "NRT", "KIX", "SIN", "HKG", "SYD", "MEL", "GRU",
})

_PROTO_STEALTH_WEIGHT = {
    "VLESS-REALITY": 100,
    "HYSTERIA2": 92,
    "SS-2022": 82,
    "TROJAN": 76,
    "VLESS-TLS": 74,
    "VLESS": 68,
    "VMESS-TLS": 62,
    "VMESS": 52,
    "SHADOWSOCKS": 45,
}
_HIGH_STEALTH_PROTOS = frozenset({"VLESS-REALITY", "HYSTERIA2", "SS-2022", "TROJAN", "VLESS-TLS"})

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


# === Full Auto-Heal & UCB1 Self-Learning Geo-Brain (actions/cache + 24h route-pool gzip backup) ===
def _gh_brain_api(method: str, path: str, token: str, payload: dict = None, timeout: int = 12):
    url = f"https://api.github.com/repos/{BRAIN_REPO}{path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    hdrs = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "MW-ArabRadar-GeoBrain/4.4",
    }
    if data is not None:
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode("utf-8", errors="ignore")
            return r.status, (json.loads(raw) if raw.strip() else {})
    except urllib.error.HTTPError as e:
        return e.code, {}
    except Exception:
        return 0, {}


def _restore_brain_from_repo() -> dict:
    tok = (os.environ.get("GITHUB_TOKEN") or "").strip()
    if not tok:
        return {}
    st, obj = _gh_brain_api("GET", f"/contents/{BRAIN_PATH}?ref={BRAIN_BRANCH}", tok)
    if st != 200 or not isinstance(obj, dict) or not obj.get("content"):
        return {}
    try:
        raw_gz = base64.b64decode(obj["content"])
        data = json.loads(gzip.decompress(raw_gz).decode("utf-8"))
        if isinstance(data, dict):
            print("[GEO-BRAIN] Restored persistent brain snapshot from route-pool.", flush=True)
            return data
    except Exception:
        pass
    return {}


def _backup_brain_to_repo(state: dict, now_ep: int) -> None:
    tok = (os.environ.get("GITHUB_TOKEN") or "").strip()
    if not tok:
        return
    last_sync = int(state.get("last_brain_sync", 0) or 0)
    if now_ep - last_sync < BRAIN_SYNC_INTERVAL_SEC:
        return
    try:
        snap = dict(state)
        snap["last_brain_sync"] = now_ep
        payload_bytes = gzip.compress(json.dumps(snap, ensure_ascii=False, separators=(",", ":")).encode("utf-8"), compresslevel=9)
        b64_content = base64.b64encode(payload_bytes).decode("ascii")
        for attempt in range(2):
            st_g, obj_g = _gh_brain_api("GET", f"/contents/{BRAIN_PATH}?ref={BRAIN_BRANCH}", tok)
            sha = obj_g.get("sha") if (st_g == 200 and isinstance(obj_g, dict)) else None
            body = {
                "message": f"chore(geo-brain): daily snapshot (rounds={state.get('brain_rounds', 0)})",
                "content": b64_content,
                "branch": BRAIN_BRANCH,
            }
            if sha:
                body["sha"] = sha
            st_p, _ = _gh_brain_api("PUT", f"/contents/{BRAIN_PATH}", tok, payload=body)
            if st_p in (200, 201):
                state["last_brain_sync"] = now_ep
                print(f"[GEO-BRAIN] Synced compressed brain ({len(payload_bytes)}B) -> {BRAIN_BRANCH}/{BRAIN_PATH}", flush=True)
                return
            if st_p == 409 and attempt == 0:
                time.sleep(1.0)
                continue
            return
    except Exception:
        pass


def _ensure_state_schema(d: dict) -> dict:
    d.setdefault("feed_stats", {})
    d.setdefault("tg_stats", {})
    d.setdefault("disc_feeds", [])
    d.setdefault("disc_tg", [])
    d.setdefault("prev_nodes", [])
    d.setdefault("last_discovery", 0)
    d.setdefault("last_brain_sync", 0)
    d.setdefault("brain_rounds", 0)
    d.setdefault("src_ucb", {})
    d.setdefault("asn_brain", {})
    d.setdefault("node_brain", {})
    d.setdefault("node_streaks", {})
    return d


def load_state(path: str = STATE_FILE) -> dict:
    try:
        if os.path.isfile(path):
            d = json.loads(open(path, "r", encoding="utf-8").read())
            if isinstance(d, dict):
                return _ensure_state_schema(d)
    except Exception:
        pass
    restored = _restore_brain_from_repo()
    if restored:
        return _ensure_state_schema(restored)
    return _ensure_state_schema({})


def _prune_brain(state: dict, now_ep: int) -> None:
    # Keep state compact (<80KB) over multi-year autonomous operation
    nb = state.get("node_brain")
    if isinstance(nb, dict) and len(nb) > 400:
        ranked = sorted(nb.items(), key=lambda kv: (int(kv[1].get("last", 0)), float(kv[1].get("ema_score", 0.0))), reverse=True)
        state["node_brain"] = dict(ranked[:400])
    ab = state.get("asn_brain")
    if isinstance(ab, dict) and len(ab) > 250:
        ranked = sorted(
            ab.items(),
            key=lambda kv: (float(kv[1].get("r", 0.0)) / (float(kv[1].get("n", 0.0)) + 2.0), int(kv[1].get("last", 0))),
            reverse=True,
        )
        state["asn_brain"] = dict(ranked[:250])
    sb = state.get("src_ucb")
    if isinstance(sb, dict) and len(sb) > 180:
        ranked = sorted(sb.items(), key=lambda kv: (float(kv[1].get("r", 0.0)), int(kv[1].get("last", 0))), reverse=True)
        state["src_ucb"] = dict(ranked[:180])


def save_state(state: dict, path: str = STATE_FILE, now_ep: int = 0):
    now_v = now_ep or int(time.time())
    _prune_brain(state, now_v)
    _backup_brain_to_repo(state, now_v)
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(state, f, ensure_ascii=False, separators=(",", ":"))
    except Exception:
        pass


def ucb1_score(src_ucb: dict, key: str, total_rounds: int) -> float:
    st = src_ucb.get(key)
    if not isinstance(st, dict):
        return 1.85  # Optimistic prior for unseen sources (auto-exploration)
    n = max(0.0, float(st.get("n", 0.0)))
    r = max(0.0, float(st.get("r", 0.0)))
    mean_r = r / (n + 1.0)
    explore = UCB_EXPLORE_C * math.sqrt(math.log(max(2, total_rounds) + 2.0) / (n + 1.0))
    return mean_r + explore


def update_ucb_and_asn_brain(state: dict, active_src_keys: list, verified: list, now_ep: int, tested_asns: dict = None) -> None:
    rounds = int(state.get("brain_rounds", 0) or 0) + 1
    state["brain_rounds"] = rounds

    src_ucb = state.setdefault("src_ucb", {})
    # Time-decay historical counts so the brain adapts continuously to shifting feeds
    for sk, rec in list(src_ucb.items()):
        if isinstance(rec, dict):
            rec["n"] = round(float(rec.get("n", 0.0)) * UCB_DECAY, 4)
            rec["r"] = round(float(rec.get("r", 0.0)) * UCB_DECAY, 4)

    src_rewards = {}
    for v in verified:
        real_srcs = [s for s in (v.get("real_srcs") or []) if s and s != "carry:prev"]
        if not real_srcs:
            sk0 = v.get("src_id") or ""
            if sk0 and sk0 != "carry:prev":
                real_srcs = [sk0]
        if not real_srcs:
            continue
        share = (float(v.get("score", 50.0)) / 100.0) / float(min(len(real_srcs), 3))
        for sk in real_srcs[:3]:
            src_rewards[sk] = src_rewards.get(sk, 0.0) + share

    for sk in set(active_src_keys) | set(src_rewards.keys()):
        if not sk or sk == "carry:prev":
            continue
        rec = src_ucb.get(sk)
        if not isinstance(rec, dict):
            rec = {"n": 0.0, "r": 0.0, "z": 0, "last": now_ep}
        rew = float(src_rewards.get(sk, 0.0))
        rec["n"] = round(float(rec.get("n", 0.0)) + 1.0, 4)
        rec["r"] = round(float(rec.get("r", 0.0)) + min(rew, 5.0), 4)
        rec["z"] = 0 if rew > 0.0 else (int(rec.get("z", 0) or 0) + 1)
        rec["last"] = now_ep
        src_ucb[sk] = rec

    # Bayesian ASN Hit-Rate Brain: tracks both attempts (tested_asns) and verified MENA wins
    asn_brain = state.setdefault("asn_brain", {})
    for ak, rec in list(asn_brain.items()):
        if isinstance(rec, dict):
            rec["n"] = round(float(rec.get("n", 0.0)) * UCB_DECAY, 4)
            rec["r"] = round(float(rec.get("r", 0.0)) * UCB_DECAY, 4)

    tested_asns = tested_asns or {}
    asn_wins = {}
    asn_meta = {}
    for v in verified:
        asn = str(v.get("entry_asn") or "").strip()
        if not asn:
            continue
        asn_wins[asn] = asn_wins.get(asn, 0.0) + (float(v.get("score", 50.0)) / 100.0)
        asn_meta[asn] = (float(v.get("diff_rtt", 180)), v.get("cc", ""))

    for asn in set(tested_asns.keys()) | set(asn_wins.keys()):
        if not asn:
            continue
        tried_cnt = max(float(tested_asns.get(asn, 0)), 1.0 if asn in asn_wins else 0.0)
        if tried_cnt <= 0.0:
            continue
        tried_capped = min(tried_cnt, 15.0)
        win_r = float(asn_wins.get(asn, 0.0))
        rec = asn_brain.get(asn)
        if not isinstance(rec, dict):
            if win_r <= 0.0 and tried_cnt < 3:
                continue  # Don't bloat brain with one-off dead ASNs
            d_rtt, cc_v = asn_meta.get(asn, (180.0, ""))
            rec = {"n": 0.0, "r": 0.0, "ema_rtt": d_rtt, "cc": cc_v, "last": now_ep}
        rec["n"] = round(float(rec.get("n", 0.0)) + tried_capped, 4)
        rec["r"] = round(float(rec.get("r", 0.0)) + min(win_r, tried_capped), 4)
        if asn in asn_meta:
            d_rtt, cc_v = asn_meta[asn]
            rec["ema_rtt"] = round(0.65 * d_rtt + 0.35 * float(rec.get("ema_rtt", 180.0)), 1)
            if cc_v:
                rec["cc"] = cc_v
        rec["last"] = now_ep
        asn_brain[asn] = rec


def select_active_feeds(base_feeds: list, state: dict, now_ep: int):
    stats = state.get("feed_stats") or {}
    src_ucb = state.get("src_ucb") or {}
    rounds = int(state.get("brain_rounds", 0) or 0)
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
    if len(active) < 10:
        active, skipped = list(base_feeds), 0
    active.sort(key=lambda uh: (-ucb1_score(src_ucb, f"f:{uh[0]}", rounds), uh[1] is None))
    return active, skipped


def select_active_tg(base_tg: list, state: dict, now_ep: int):
    stats = state.get("tg_stats") or {}
    src_ucb = state.get("src_ucb") or {}
    rounds = int(state.get("brain_rounds", 0) or 0)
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
    if len(active) < 6:
        active, skipped = list(base_tg), 0
    active.sort(key=lambda c: -ucb1_score(src_ucb, f"tg:{c.lower()}", rounds))
    return active, skipped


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


def subnet24_key(ip_s: str) -> str:
    try:
        ip_obj = ipaddress.ip_address(str(ip_s or "").strip().strip("[]"))
        if ip_obj.version == 4:
            p = str(ip_obj).split(".")
            return f"{p[0]}.{p[1]}.{p[2]}.0/24"
        return str(ipaddress.ip_network(f"{ip_obj}/48", strict=False))
    except Exception:
        return ""


def _parse_cymru_response(resp_txt: str, valid_ips: set) -> dict:
    """Parse Team Cymru bulk WHOIS verbose output (supports MOAS) -> {ip: (cc, asn)}."""
    out = {}
    for ln in (resp_txt or "").splitlines():
        if "|" not in ln:
            continue
        parts = [p.strip() for p in ln.split("|")]
        if len(parts) < 4:
            continue
        as_toks = parts[0].split()
        first_as = as_toks[0] if as_toks else ""
        ip_v, cc_v = parts[1], parts[3].upper()
        if ip_v not in valid_ips:
            continue
        asn_v = f"AS{first_as}" if first_as.isdigit() else ""
        cc_clean = cc_v if (len(cc_v) == 2 and cc_v.isalpha()) else ""
        if asn_v or cc_clean:
            out[ip_v] = (cc_clean, asn_v)
    return out


def _parse_cymru_dns_txt(txt_data: str) -> tuple:
    """Parse Team Cymru DNS TXT record ('9009 | 82.22.99.0/24 | BG | ripencc | ...') -> (cc, asn)."""
    s = str(txt_data or "").strip().strip('"').strip("'")
    parts = [p.strip() for p in s.split("|")]
    if len(parts) < 3:
        return ("", "")
    as_toks = parts[0].split()
    first_as = as_toks[0] if as_toks else ""
    asn_v = f"AS{first_as}" if first_as.isdigit() else ""
    cc_v = parts[2].upper()
    cc_clean = cc_v if (len(cc_v) == 2 and cc_v.isalpha()) else ""
    return (cc_clean, asn_v)


def _bulk_cymru_asn_lookup(ips: list, timeout: float = 4.0, total_budget: float = 12.0) -> dict:
    """Zero-rate-limit bulk ASN + Country lookup via Team Cymru WHOIS (whois.cymru.com:43)."""
    out = {}
    clean_ips = []
    seen = set()
    for raw_ip in ips:
        s = str(raw_ip or "").strip().strip("[]")
        if not s or s in seen:
            continue
        try:
            ipaddress.ip_address(s)
            seen.add(s)
            clean_ips.append(s)
        except ValueError:
            continue
    if not clean_ips:
        return out

    dl = time.monotonic() + max(3.0, total_budget)
    chunk_size = 500
    for i in range(0, len(clean_ips), chunk_size):
        if time.monotonic() >= dl:
            break
        chunk = clean_ips[i:i + chunk_size]
        chunk_set = set(chunk)
        payload = ("begin\nverbose\n" + "\n".join(chunk) + "\nend\n").encode("ascii", errors="ignore")
        sock = None
        try:
            rem = max(1.5, min(timeout, dl - time.monotonic()))
            sock = socket.create_connection(("whois.cymru.com", 43), timeout=rem)
            sock.settimeout(rem)
            sock.sendall(payload)
            try:
                sock.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            bufs = []
            total_b = 0
            while total_b < 2_500_000 and time.monotonic() < dl:
                b = sock.recv(16384)
                if not b:
                    break
                bufs.append(b)
                total_b += len(b)
            resp_txt = b"".join(bufs).decode("utf-8", errors="ignore")
            out.update(_parse_cymru_response(resp_txt, chunk_set))
        except Exception:
            break
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
    return out


def _doh_cymru_asn_lookup(ips: list, timeout: float = 3.5) -> dict:
    """Firewall-proof HTTPS (443) fallback: Team Cymru origin ASN via Cloudflare DoH TXT."""
    clean_v4 = []
    seen = set()
    for raw_ip in ips:
        s = str(raw_ip or "").strip().strip("[]")
        if not s or s in seen:
            continue
        try:
            ip_obj = ipaddress.ip_address(s)
            if ip_obj.version == 4:
                seen.add(s)
                clean_v4.append(s)
        except ValueError:
            continue
        if len(clean_v4) >= 60:
            break
    if not clean_v4:
        return {}

    def _one(ip_s: str):
        rev = ".".join(reversed(ip_s.split(".")))
        url = f"https://cloudflare-dns.com/dns-query?name={rev}.origin.asn.cymru.com&type=TXT"
        req = urllib.request.Request(
            url,
            headers={"Accept": "application/dns-json", "User-Agent": "MW-ArabRadar/4.4"},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                obj = json.loads(r.read(16384).decode("utf-8", errors="ignore"))
                for ans in (obj.get("Answer") or []):
                    if isinstance(ans, dict) and int(ans.get("type") or 0) == 16:
                        cc_v, asn_v = _parse_cymru_dns_txt(ans.get("data", ""))
                        if asn_v or cc_v:
                            return ip_s, (cc_v, asn_v)
        except Exception:
            pass
        return ip_s, None

    out = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        for ip_s, val in ex.map(_one, clean_v4):
            if val:
                out[ip_s] = val
    return out


def _sanitize_export_uri(uri: str) -> str:
    """Fix malformed '?&' and strip spam/unused query params (e.g. SpiderV2ray host / path=/ on plain TCP)."""
    raw = str(uri or "").strip()
    core = raw.split("#", 1)[0]
    low = core.lower()
    if not low.startswith(("vless://", "trojan://", "hy2://", "hysteria2://")) or "?" not in core:
        return core
    try:
        base_part, qs_part = core.split("?", 1)
        pairs = urllib.parse.parse_qsl(qs_part, keep_blank_values=False)
        if not pairs:
            return base_part
        qmap = {k.lower(): v for k, v in pairs}
        net_t = qmap.get("type", "tcp").lower()
        hdr_t = qmap.get("headertype", "none").lower()
        sni_l = qmap.get("sni", "").lower()
        is_plain_tcp = net_t in ("", "tcp", "raw") and hdr_t in ("", "none")
        cleaned = []
        seen_k = set()
        for k, v in pairs:
            kl = k.lower()
            if kl in seen_k:
                continue
            if is_plain_tcp:
                if kl == "host" and (len(v) > 64 or "_" in v or (sni_l and v.lower() == sni_l)):
                    continue
                if kl == "path" and (v in ("", "/") or len(v) > 64):
                    continue
                if kl == "headertype" and v.lower() == "none":
                    continue
            seen_k.add(kl)
            cleaned.append((k, v))
        if not cleaned:
            return base_part
        enc_qs = urllib.parse.urlencode(cleaned, safe="/:@!$'()*,;~-")
        return f"{base_part}?{enc_qs}"
    except Exception:
        return core


_PROTO_SHORT_TAG = {
    "VLESS-REALITY": "REALITY",
    "HYSTERIA2": "HY2",
    "SS-2022": "SS22",
    "SHADOWSOCKS": "SS",
    "VLESS-TLS": "VLESS",
    "VMESS-TLS": "VMESS",
    "TROJAN": "TROJAN",
}


def _tg_utf16_len(s: str) -> int:
    """Exact Telegram Bot API rendered character length (UTF-16 code units)."""
    return len(str(s or "").encode("utf-16-le")) // 2


def _compact_uri_label(v: dict) -> str:
    """Short ASCII+Flag URI fragment (~51 encoded chars) so all 8/8 nodes always fit in Telegram."""
    cc = str(v.get("cc") or "").strip().upper()
    flag_full = ARAB_CC_FLAGS.get(cc, "")
    flag = flag_full.split()[0] if flag_full else ""
    colo = str(v.get("colo") or "").strip().upper()
    loc_tag = f"{cc}-{colo}" if colo else cc
    p_raw = str(v.get("proto_detail") or v.get("proto") or "VPN").upper()
    p_short = _PROTO_SHORT_TAG.get(p_raw, p_raw)
    drtt = int(v.get("diff_rtt") or 0)
    spd = int(v.get("speed_kbps") or 0)
    prefix = f"{flag} {loc_tag}" if flag else loc_tag
    return f"{prefix}/{p_short}/{drtt}ms/{spd}K"


def _filter_quality_nodes(verified: list) -> tuple:
    """Adaptive hard quality gate: 50KB/s elite floor (requires >=4 distinct /24s) -> 25KB/s fallback -> outage fail-safe."""
    if not verified:
        return [], 0

    def _apply(min_spd: int, min_sc: float) -> list:
        out = []
        for v in verified:
            spd_v = int(v.get("speed_kbps") or 0)
            drtt_v = int(v.get("diff_rtt") or 9999)
            sc_v = float(v.get("score") or 0.0)
            if drtt_v > MAX_DIFF_RTT_MS:
                continue
            if spd_v < min_spd or sc_v < min_sc:
                continue
            out.append(v)
        return out

    def _distinct_groups(nodes: list) -> int:
        return len({
            (v.get("entry_sub24") or v.get("exit_ip") or str(v.get("uri") or "").split("#", 1)[0])
            for v in nodes
        })

    speed_probe_alive = any(int(v.get("speed_kbps") or 0) >= MIN_SPEED_FALLBACK_KBPS for v in verified)
    if speed_probe_alive:
        kept = _apply(MIN_SPEED_KBPS, MIN_GEO_SCORE)
        if _distinct_groups(kept) < 4:
            fb = _apply(MIN_SPEED_FALLBACK_KBPS, MIN_GEO_SCORE)
            if _distinct_groups(fb) > _distinct_groups(kept) or len(fb) > len(kept):
                kept = fb
    else:
        kept = _apply(0, MIN_GEO_SCORE - 10.0)
    return kept, (len(verified) - len(kept))


def extract_operator_cluster(uri: str, outbound: dict = None) -> str:
    """Deterministic operator fingerprint: sha1(proto:credential:port) catching SIP002, legacy SS & hy2 clones."""
    core = str(uri or "").strip().split("#", 1)[0]
    low = core.lower()
    proto = ""
    cred = ""
    port = ""
    try:
        if low.startswith("ss://"):
            proto = "ss"
            body = core[5:]
            if "@" in body:
                userinfo, hp = body.split("@", 1)
                dec = (b64_flex_decode(userinfo) or b"").decode("utf-8", errors="ignore") if ":" not in userinfo else urllib.parse.unquote(userinfo)
                hp_clean = hp.split("/", 1)[0].split("?", 1)[0]
            else:
                full = (b64_flex_decode(body.split("?", 1)[0]) or b"").decode("utf-8", errors="ignore")
                if "@" in full:
                    dec, hp_clean = full.rsplit("@", 1)
                else:
                    dec, hp_clean = "", ""
            if ":" in dec:
                _, cred = dec.split(":", 1)
            if ":" in hp_clean:
                port = hp_clean.rsplit(":", 1)[-1]
        elif low.startswith("vmess://"):
            proto = "vmess"
            raw_j = (b64_flex_decode(core[8:]) or b"").decode("utf-8", errors="ignore")
            obj = json.loads(raw_j) if raw_j.strip().startswith("{") else {}
            cred = str(obj.get("id") or "")
            port = str(obj.get("port") or "")
        elif "://" in core:
            p = urllib.parse.urlsplit(core)
            proto = p.scheme.lower()
            if proto == "hy2":
                proto = "hysteria2"
            cred = urllib.parse.unquote(p.username or "").strip()
            port = str(p.port or 443)
    except Exception:
        pass
    if not cred and isinstance(outbound, dict):
        proto = str(outbound.get("protocol") or proto).lower()
        if proto == "hy2":
            proto = "hysteria2"
        st = outbound.get("settings") or {}
        cred = str(st.get("id") or st.get("password") or "")
        port = str(st.get("port") or port or "")
    if not cred:
        return ""
    return hashlib.sha1(f"{proto}:{cred}:{port}".encode("utf-8")).hexdigest()[:12]


def detect_proto_detail(uri: str, outbound: dict) -> str:
    low = str(uri or "").strip().lower()
    if low.startswith(("hy2://", "hysteria2://")):
        return "HYSTERIA2"
    proto = str((outbound or {}).get("protocol") or "").upper()
    st = (outbound or {}).get("settings") or {}
    ss = (outbound or {}).get("streamSettings") or {}
    sec = str(ss.get("security") or "").lower()
    if proto == "VLESS":
        if sec == "reality":
            return "VLESS-REALITY"
        return "VLESS-TLS" if sec == "tls" else "VLESS"
    if proto == "SHADOWSOCKS":
        meth = str(st.get("method") or "").lower()
        return "SS-2022" if meth.startswith("2022-") else "SHADOWSOCKS"
    if proto == "VMESS":
        return "VMESS-TLS" if sec == "tls" else "VMESS"
    if proto == "TROJAN":
        return "TROJAN"
    return proto or "UNKNOWN"


def _parse_speed_probe_output(stdout_txt: str, tcp_ms: int, fallback_ttfb: int):
    """Parse multi-URL curl Keep-Alive metrics using pure HTTP RTT (starttransfer - pretransfer)."""
    warm_rtts = []
    speed_kbps = 0
    m_lines = [ln.strip() for ln in (stdout_txt or "").splitlines() if ln.startswith("MWM:")]
    for idx, mln in enumerate(m_lines):
        parts = mln.split(":")
        if len(parts) < 6:
            continue
        try:
            sc_s = parts[1]
            pre_s = float(parts[2] or 0.0)
            ttfb_s = float(parts[3] or 0.0)
            tot_s = float(parts[4] or 0.0)
            sz_s = float(parts[5] or 0.0)
        except ValueError:
            continue
        http_rtt_s = max(0.0, ttfb_s - pre_s) if ttfb_s >= pre_s else ttfb_s
        if idx >= 1 and sz_s <= 64 and sc_s == "200" and http_rtt_s > 0.0:
            warm_rtts.append(int(round(http_rtt_s * 1000.0)))
        elif sz_s >= 16384 and (sc_s == "200" or sz_s >= 32768):
            xfer_s = max(0.05, tot_s - ttfb_s)
            speed_kbps = max(speed_kbps, int(round((sz_s / 1024.0) / xfer_s)))

    if warm_rtts:
        warm_sorted = sorted(warm_rtts)
        warm_rtt_ms = warm_sorted[len(warm_sorted) // 2]
        jitter_ms = (warm_sorted[-1] - warm_sorted[0]) if len(warm_sorted) >= 2 else 0
        diff_rtt = max(5, warm_rtt_ms - max(1, int(tcp_ms)))
    else:
        warm_rtt_ms = fallback_ttfb
        jitter_ms = 0
        diff_rtt = max(10, int((fallback_ttfb - max(1, int(tcp_ms))) * 0.5))
    return warm_rtt_ms, diff_rtt, jitter_ms, speed_kbps


def compute_geo_score(
    diff_rtt: int,
    speed_kbps: int,
    jitter_ms: int,
    proto_detail: str,
    colo: str,
    entry_cc: str,
    exit_cc: str,
    is_warp: bool,
    streak: int,
    prev_ema_score: float = None,
) -> float:
    # 1) Differential MENA Geo-Topology Score (0..100)
    g_mena = max(0.0, min(100.0, 100.0 - max(0, diff_rtt - 20) * 0.32))
    c_up = str(colo or "").strip().upper()
    if c_up in _MENA_CORE_COLOS:
        g_mena += 15.0
    elif c_up in _NEAR_EU_COLOS:
        g_mena += 5.0
    elif c_up in _HAIRPIN_COLOS:
        g_mena -= 25.0
    if entry_cc and exit_cc and entry_cc == exit_cc:
        g_mena += 8.0
    elif entry_cc in ARAB_CC:
        g_mena += 4.0
    if is_warp:
        g_mena -= 20.0
    g_mena = max(0.0, min(100.0, g_mena))

    # 2) Sustained Throughput Score (0..100, log-scaled)
    t_sustained = min(100.0, 28.0 * math.log1p(max(0, speed_kbps) / 25.0))

    # 3) EWMA Survival Maturity (0..100, smooth saturation so legacy clusters don't monopolize)
    s_ewma = min(100.0, 20.0 + 80.0 * (1.0 - math.exp(-max(1, streak) / 6.0)))

    # 4) DPI Resistance / Stealth Weight (0..100)
    p_stealth = float(_PROTO_STEALTH_WEIGHT.get(proto_detail, 50))

    # 5) Jitter Stability (0..100)
    j_stab = max(0.0, min(100.0, 100.0 - max(0, jitter_ms) * 0.8))

    cur = 0.30 * g_mena + 0.25 * t_sustained + 0.18 * s_ewma + 0.17 * p_stealth + 0.10 * j_stab
    if prev_ema_score is not None and prev_ema_score > 0.0:
        blended = 0.65 * cur + 0.35 * float(prev_ema_score)
    else:
        blended = cur
    return round(max(0.0, min(100.0, blended)), 1)


def select_diverse_mena_nodes(
    verified: list,
    max_per_sub24: int = 1,
    max_per_cluster_cc: int = 1,
    max_per_cluster: int = 3,
    max_per_asn: int = 5,
) -> list:
    """Hard /24 + country-aware operator cluster + ASN diversity caps with DPI-stealth priority."""
    if not verified:
        return []
    best_by_ep = {}
    for v in verified:
        ek = (v["cc"], v["exit_ip"], v.get("proto_detail") or v["proto"])
        prev = best_by_ep.get(ek)
        if prev is None or v.get("score", 0.0) > prev.get("score", 0.0):
            best_by_ep[ek] = v
    pool = sorted(best_by_ep.values(), key=lambda x: (-float(x.get("score", 0.0)), int(x.get("diff_rtt", 999)), -int(x.get("speed_kbps", 0))))

    picked = []
    sub_cnt = {}
    clus_cnt = {}
    clus_cc_cnt = {}
    asn_cnt = {}
    cc_cnt = {}
    used_uris = set()

    def _try_add(v, allow_rare_cc: bool = False) -> bool:
        uk = v["uri"].split("#", 1)[0]
        if uk in used_uris:
            return False
        s_en = v.get("entry_sub24") or ""
        s_ex = v.get("exit_sub24") or ""
        cid = v.get("cluster_id") or ""
        asn = v.get("entry_asn") or ""
        cc = v.get("cc") or ""
        if s_en and sub_cnt.get(s_en, 0) >= max_per_sub24:
            return False
        if s_ex and s_ex != s_en and sub_cnt.get(s_ex, 0) >= max_per_sub24:
            return False
        if cid:
            if clus_cc_cnt.get((cid, cc), 0) >= max_per_cluster_cc:
                return False
            is_unrepresented_cc = allow_rare_cc and cc and cc_cnt.get(cc, 0) == 0
            eff_clus_cap = (max_per_cluster + 1) if is_unrepresented_cc else max_per_cluster
            if clus_cnt.get(cid, 0) >= eff_clus_cap:
                return False
        if asn and asn_cnt.get(asn, 0) >= max_per_asn:
            return False
        picked.append(v)
        used_uris.add(uk)
        if s_en:
            sub_cnt[s_en] = sub_cnt.get(s_en, 0) + 1
        if s_ex and s_ex != s_en:
            sub_cnt[s_ex] = sub_cnt.get(s_ex, 0) + 1
        if cid:
            clus_cnt[cid] = clus_cnt.get(cid, 0) + 1
            clus_cc_cnt[(cid, cc)] = clus_cc_cnt.get((cid, cc), 0) + 1
        if asn:
            asn_cnt[asn] = asn_cnt.get(asn, 0) + 1
        if cc:
            cc_cnt[cc] = cc_cnt.get(cc, 0) + 1
        return True

    # Pass A: Priority seats for DPI-resistant protocols (VLESS-REALITY / HY2 / SS-2022 / TROJAN / VLESS-TLS)
    for v in pool:
        if (v.get("proto_detail") or v["proto"]) in _HIGH_STEALTH_PROTOS:
            _try_add(v, allow_rare_cc=False)

    # Pass B: Fill remaining seats under strict diversity caps
    for v in pool:
        _try_add(v, allow_rare_cc=False)

    # Pass C: Ensure unrepresented Arab countries aren't left empty while still respecting /24 & 1-per-CC
    for v in pool:
        if cc_cnt.get(v.get("cc") or "", 0) == 0:
            _try_add(v, allow_rare_cc=True)

    picked.sort(key=lambda x: (-float(x.get("score", 0.0)), int(x.get("diff_rtt", 999)), -int(x.get("speed_kbps", 0))))
    return picked


def geo_pre_rank(reachable: list, state: dict = None, hp_src: dict = None, hp_real_srcs: dict = None) -> list:
    """Bulk ASN+CC via Team Cymru WHOIS (zero rate-limit) + ip-api fallback + UCB1/Bayesian-ASN pre-ranking."""
    state = state or {}
    hp_src = hp_src or {}
    hp_real_srcs = hp_real_srcs or {}
    asn_brain = state.get("asn_brain") or {}
    src_ucb = state.get("src_ucb") or {}
    rounds = int(state.get("brain_rounds", 0) or 0)

    reachable.sort(key=lambda x: (not x[4], x[5]))
    uniq_ips = []
    seen = set()
    for it in reachable:
        ip = it[6]
        if ip not in seen:
            seen.add(ip)
            uniq_ips.append(ip)
        if len(uniq_ips) >= 2500:
            break

    # Primary: Team Cymru Bulk WHOIS (fast, zero rate-limit, returns ASN + CC)
    ip_meta = _bulk_cymru_asn_lookup(uniq_ips, timeout=4.0, total_budget=12.0)
    cymru_hits = sum(1 for v in ip_meta.values() if v[1])

    # Secondary fallback: ip-api.com batch ONLY for IPs unresolved by Cymru (capped to avoid 429)
    missing_ips = [ip for ip in uniq_ips if (ip not in ip_meta) or (not ip_meta[ip][0] or not ip_meta[ip][1])]
    if missing_ips:
        geo_dl = time.monotonic() + 8.0
        for i in range(0, min(len(missing_ips), 500), 100):
            if time.monotonic() >= geo_dl:
                break
            batch = missing_ips[i:i + 100]
            try:
                req = urllib.request.Request(
                    "http://ip-api.com/batch?fields=query,countryCode,as",
                    data=json.dumps(batch).encode("utf-8"),
                    headers={"Content-Type": "application/json", "User-Agent": "MW-ArabRadar/4.4"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=3.0) as r:
                    arr = json.loads(r.read(300_000).decode("utf-8", errors="ignore"))
                    if isinstance(arr, list):
                        for row in arr:
                            if isinstance(row, dict) and row.get("query"):
                                qip = row["query"]
                                prev_cc, prev_asn = ip_meta.get(qip, ("", ""))
                                cc_v = prev_cc or str(row.get("countryCode") or "").upper()
                                as_raw = str(row.get("as") or "").strip()
                                asn_v = prev_asn or (as_raw.split()[0].upper() if as_raw.upper().startswith("AS") else "")
                                ip_meta[qip] = (cc_v, asn_v)
            except Exception:
                break

    print(f"[GEO-ASN] uniq_ips={len(uniq_ips)} | cymru_asn={cymru_hits} | total_meta={len(ip_meta)}", flush=True)

    enriched = []
    for x in reachable:
        cc_v, asn_v = ip_meta.get(x[6], ("", ""))
        hp_k = (x[0], x[1])
        src_id = hp_src.get(hp_k, "")
        r_srcs = sorted(hp_real_srcs.get(hp_k) or ())
        enriched.append((x[0], x[1], x[2], x[3], x[4], x[5], x[6], cc_v, asn_v, src_id, r_srcs))

    def _rank(x):
        cc = x[7]
        asn = x[8]
        src_id = x[9]
        r_srcs = x[10]
        asn_rec = asn_brain.get(asn) if asn else None
        asn_yield = (float(asn_rec.get("r", 0.0)) / (float(asn_rec.get("n", 0.0)) + 2.0)) if isinstance(asn_rec, dict) else 0.0
        if src_id == "carry:prev":
            s_ucb = 3.0
        elif r_srcs:
            s_ucb = max(ucb1_score(src_ucb, sk, rounds) for sk in r_srcs)
        elif src_id:
            s_ucb = ucb1_score(src_ucb, src_id, rounds)
        else:
            s_ucb = 1.0
        p_det = detect_proto_detail(x[2], x[3])
        stealth_bonus = 0 if p_det in _HIGH_STEALTH_PROTOS else 1

        if src_id == "carry:prev":
            tier = 0
        elif cc in ARAB_CC or asn_yield >= 0.25:
            tier = 1
        elif x[4]:
            tier = 2
        elif (not cc) or (cc not in _DEMOTE_CC):
            tier = 3
        else:
            tier = 4
        return (tier, -round(asn_yield, 2), stealth_bonus, -round(s_ucb, 2), x[5])

    enriched.sort(key=_rank)

    # Pre-verify Anti-Cluster throttle: don't burn Xray budget verifying 30 clones of the same cluster/subnet
    primary = []
    deferred = []
    clus_pre = {}
    sub_pre = {}
    for it in enriched:
        cid = extract_operator_cluster(it[2], it[3])
        s24 = subnet24_key(it[6])
        if (cid and clus_pre.get(cid, 0) >= 4) or (s24 and sub_pre.get(s24, 0) >= 2):
            deferred.append(it)
            continue
        primary.append(it)
        if cid:
            clus_pre[cid] = clus_pre.get(cid, 0) + 1
        if s24:
            sub_pre[s24] = sub_pre.get(s24, 0) + 1

    # Inject 20% Exploration slice from unseen/deferred candidates so the brain stays adaptive
    exp_cap = max(20, int(MAX_VERIFY_NODES * EXPLORE_RATIO))
    main_cap = max(100, MAX_VERIFY_NODES - exp_cap)
    head = primary[:main_cap]
    tail_pool = primary[main_cap:] + deferred
    return head + tail_pool[:exp_cap]


def verify_arab_node(item, deadline: float):
    if time.monotonic() >= deadline:
        return None
    if len(item) >= 11:
        host, port, uri, outbound, arab_hint, tcp_ms, ipv4, entry_cc, entry_asn, src_id, real_srcs = item[:11]
    elif len(item) >= 10:
        host, port, uri, outbound, arab_hint, tcp_ms, ipv4, entry_cc, entry_asn, src_id = item[:10]
        real_srcs = [src_id] if (src_id and src_id != "carry:prev") else []
    else:
        host, port, uri, outbound, arab_hint, tcp_ms, ipv4 = item[:7]
        entry_cc, entry_asn, src_id, real_srcs = "", "", "", []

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
    trace_curl = ["curl", "-sS", "--http1.1", "--connect-timeout", "5", "--max-filesize", "65536", "--socks5-hostname", f"127.0.0.1:{socks_port}"]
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
            trace_curl + ["-m", "7", "https://www.cloudflare.com/cdn-cgi/trace"],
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
        m_colo = re.search(r"^colo=([A-Z]{3})\b", r1.stdout, re.M)
        colo = m_colo.group(1).upper() if m_colo else ""

        # Stage 2: Unbuffered Keep-Alive Warm Pure-HTTP RTT + Jitter + Real 384KB Sustained Throughput
        speed_curl = [
            "curl", "-sS", "-N", "--http1.1", "--connect-timeout", "4", "--max-filesize", "524288",
            "--socks5-hostname", f"127.0.0.1:{socks_port}",
            "-m", "5",
            "-w", "MWM:%{http_code}:%{time_pretransfer}:%{time_starttransfer}:%{time_total}:%{size_download}\n",
            "-o", os.devnull, "https://speed.cloudflare.com/__down?bytes=1",
            "-o", os.devnull, "https://speed.cloudflare.com/__down?bytes=1",
            "-o", os.devnull, "https://speed.cloudflare.com/__down?bytes=1",
            "-o", os.devnull, "https://speed.cloudflare.com/__down?bytes=393216",
        ]
        spd_out = ""
        try:
            r_spd = subprocess.run(speed_curl, capture_output=True, encoding="utf-8", errors="replace", timeout=18)
            spd_out = r_spd.stdout or ""
        except subprocess.TimeoutExpired as te:
            raw_o = te.stdout
            if isinstance(raw_o, bytes):
                spd_out = raw_o.decode("utf-8", errors="replace")
            elif isinstance(raw_o, str):
                spd_out = raw_o
        except Exception:
            pass

        warm_rtt_ms, diff_rtt, jitter_ms, speed_kbps = _parse_speed_probe_output(spd_out, tcp_ms, ttfb)
        proto_detail = detect_proto_detail(uri, ob)
        cluster_id = extract_operator_cluster(uri, ob)

        return {
            "cc": cc,
            "proto": ob["protocol"].upper(),
            "proto_detail": proto_detail,
            "exit_ip": exit_ip,
            "entry_ip": ipv4,
            "entry_cc": entry_cc,
            "entry_asn": entry_asn,
            "entry_sub24": subnet24_key(ipv4),
            "exit_sub24": subnet24_key(exit_ip),
            "cluster_id": cluster_id,
            "src_id": src_id,
            "real_srcs": list(real_srcs),
            "colo": colo,
            "ttfb": ttfb,
            "warm_rtt": warm_rtt_ms,
            "diff_rtt": diff_rtt,
            "jitter_ms": jitter_ms,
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
    hp_src = {}
    hp_real_srcs = {}
    gen_per_src = {}

    # Phase 0: Carry-over previous verified Arab nodes (highest priority)
    for prev_u in (state.get("prev_nodes") or [])[:80]:
        p = parse_uri_flat(str(prev_u), "AE")
        if p:
            k = (p[0], p[1])
            if k not in seen_hp:
                seen_hp.add(k)
                hp_src[k] = "carry:prev"
                raw_items.append(p)

    # Phase 1: Parallel fetch GitHub/Web feeds + Telegram public channels (ordered by UCB1 yield)
    feed_res, tg_res = {}, {}
    active_src_keys = []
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
            sk = f"f:{u}"
            active_src_keys.append(sk)
            if "://" not in txt:
                dec = b64_flex_decode(txt)
                txt = dec.decode("utf-8", errors="ignore") if dec else ""
            for ln in txt.splitlines():
                p = parse_uri_flat(ln, hint)
                if p:
                    k = (p[0], p[1])
                    hp_real_srcs.setdefault(k, set()).add(sk)
                    if k not in seen_hp:
                        if not p[4]:
                            if gen_per_src.get(sk, 0) >= MAX_GENERAL_PER_SRC:
                                continue
                            gen_per_src[sk] = gen_per_src.get(sk, 0) + 1
                        seen_hp.add(k)
                        hp_src[k] = sk
                        raw_items.append(p)

        tg_ok = 0
        for fut, ch in tg_futs:
            page = fut.result()
            ok = bool(page and "tgme_widget_message" in page)
            tg_res[ch] = ok
            if not ok:
                continue
            tg_ok += 1
            sk = f"tg:{ch.lower()}"
            active_src_keys.append(sk)
            unesc = html.unescape(page)
            for m in URI_EXTRACT_RE.finditer(unesc):
                p = parse_uri_flat(m.group(0), None)
                if p:
                    k = (p[0], p[1])
                    hp_real_srcs.setdefault(k, set()).add(sk)
                    if k not in seen_hp:
                        if not p[4]:
                            if gen_per_src.get(sk, 0) >= MAX_GENERAL_PER_SRC:
                                continue
                            gen_per_src[sk] = gen_per_src.get(sk, 0) + 1
                        seen_hp.add(k)
                        hp_src[k] = sk
                        raw_items.append(p)
            if len(state.get("disc_tg") or []) < MAX_DISC_TG:
                for tm in TG_MENTION_RE.finditer(unesc):
                    cand = tm.group(1)
                    if cand.lower() not in {x.lower() for x in base_tg} and any(k in cand.lower() for k in ("v2ray", "vpn", "proxy", "config", "xray")):
                        new_tg_cands.add(cand)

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

    reachable = geo_pre_rank(reachable, state=state, hp_src=hp_src, hp_real_srcs=hp_real_srcs)
    to_verify = reachable[:MAX_VERIFY_NODES]

    # Count per-ASN verification attempts for true Bayesian hit-rate learning
    tested_asns = {}
    for it in to_verify:
        if len(it) >= 9 and it[8]:
            tested_asns[it[8]] = tested_asns.get(it[8], 0) + 1

    # Phase 3: Parallel Real-Exit MENA Geo-Topology Verification via Xray 26.12.22
    verified = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=24) as ex:
        futs = [ex.submit(verify_arab_node, it, scan_dl) for it in to_verify]
        for fut in concurrent.futures.as_completed(futs):
            res = fut.result()
            if res:
                verified.append(res)

    # Backfill missing entry_asn/entry_cc on verified nodes (Cymru WHOIS -> firewall-proof Cloudflare DoH TXT)
    missing_v_ips = [v["entry_ip"] for v in verified if v.get("entry_ip") and not v.get("entry_asn")]
    if missing_v_ips:
        bf_meta = _bulk_cymru_asn_lookup(missing_v_ips, timeout=3.5, total_budget=6.0)
        still_missing = [ip for ip in missing_v_ips if ip not in bf_meta or not bf_meta[ip][1]]
        if still_missing:
            bf_meta.update(_doh_cymru_asn_lookup(still_missing, timeout=3.5))
        for v in verified:
            if not v.get("entry_asn") and v.get("entry_ip") in bf_meta:
                bf_cc, bf_asn = bf_meta[v["entry_ip"]]
                if bf_asn:
                    v["entry_asn"] = bf_asn
                    tested_asns[bf_asn] = tested_asns.get(bf_asn, 0) + 1
                if bf_cc and not v.get("entry_cc"):
                    v["entry_cc"] = bf_cc

    # Phase 4: EWMA Survival + Composite Geo-Score + Hard Quality Gate + Country-Aware Anti-Cluster
    prev_streaks = state.get("node_streaks") if isinstance(state.get("node_streaks"), dict) else {}
    node_brain = state.setdefault("node_brain", {})

    for v in verified:
        nkey = v["uri"].split("#", 1)[0]
        st_cnt = int(prev_streaks.get(nkey, 0)) + 1
        v["streak"] = st_cnt
        prev_nb = node_brain.get(nkey) if isinstance(node_brain.get(nkey), dict) else None
        prev_ema = float(prev_nb.get("ema_score", 0.0)) if prev_nb else None
        v["score"] = compute_geo_score(
            diff_rtt=int(v["diff_rtt"]),
            speed_kbps=int(v["speed_kbps"]),
            jitter_ms=int(v["jitter_ms"]),
            proto_detail=v["proto_detail"],
            colo=v["colo"],
            entry_cc=v["entry_cc"],
            exit_cc=v["cc"],
            is_warp=bool(v["is_warp"]),
            streak=st_cnt,
            prev_ema_score=prev_ema,
        )

    quality_verified, q_dropped = _filter_quality_nodes(verified)
    dedup = select_diverse_mena_nodes(quality_verified, max_per_sub24=1, max_per_cluster_cc=1, max_per_cluster=3, max_per_asn=5)

    new_streaks = {}
    for v in dedup:
        nkey = v["uri"].split("#", 1)[0]
        new_streaks[nkey] = v["streak"]
        node_brain[nkey] = {
            "ema_score": v["score"],
            "speed": int(v["speed_kbps"]),
            "diff_rtt": int(v["diff_rtt"]),
            "colo": v["colo"],
            "last": now_ep,
        }
    state["node_streaks"] = new_streaks
    update_ucb_and_asn_brain(state, active_src_keys, dedup, now_ep, tested_asns=tested_asns)
    if dedup:
        state["prev_nodes"] = [v["uri"] for v in dedup[:60]]
    save_state(state, now_ep=now_ep)

    elapsed = time.monotonic() - t_start
    uniq_clusters = len({v.get("cluster_id") or v["exit_ip"] for v in dedup})
    print(
        f"[ARAB-RADAR v4.4 LTS] elapsed={elapsed:.1f}s | feeds={gh_ok}/{len(active_feeds)} (cd={skip_f}, disc+={disc_new}) | "
        f"tg={tg_ok}/{len(active_tg)} (cd={skip_tg}, disc_tg={len(state.get('disc_tg') or [])}) | "
        f"tcp_ok={len(reachable)} | raw_verified={len(verified)} | q_drop={q_dropped} | diverse_mena={len(dedup)} (clusters={uniq_clusters}) | "
        f"brain_rounds={state.get('brain_rounds', 0)} asns={len(state.get('asn_brain') or {})}",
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
        print("[ARAB-RADAR] No quality Arab exit servers found in this cycle — sending Telegram heartbeat.", flush=True)
        tg_tok = (os.environ.get("TELEGRAM_BOT_TOKEN") or os.environ.get("TG_BOT_TOKEN") or "").strip()
        tg_cid = (os.environ.get("TELEGRAM_CHAT_ID") or os.environ.get("TG_CHAT_ID") or "").strip()
        if tg_tok and tg_cid:
            ts_utc = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())
            hb = (
                f"🛰️ راصد الشرق الأوسط الجيوشبكي v4.4 LTS (نبض دوري)\n"
                f"⏱️ {ts_utc} | المدة: {elapsed:.0f}s | جولات التعلم: {state.get('brain_rounds', 0)}\n"
                f"🔎 تم فحص {len(to_verify)} سيرفر (شغّال فعلياً: {_DIAG['trace_ok']} | مرفوض جودة: {q_dropped}) — لم يُرصد سيرفر عربي سريع بهذه الجولة.\n"
                f"🌍 أبرز الدول المرصودة: {top_cc}"
            )
            try:
                tg_send_message(tg_tok, tg_cid, hb)
                print("[✓] Sent Telegram heartbeat (0 quality Arab servers)!", flush=True)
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
        f"🛰️ راصد الشرق الأوسط الجيوشبكي v4.4 LTS (Geo-Topology + Cymru ASN Brain)",
        f"⏱️ {ts_utc} | المدة: {elapsed:.0f}s | مشغّلين مستقلين: {uniq_clusters} | ذاكرة ASN: {len(state.get('asn_brain') or {})}",
        f"✅ تم رصد {len(dedup)} سيرفر متنوع عبر {len(by_cc)} دولة (عربي + جوار):",
        cc_summary,
        "──────────────────",
    ]
    export_uris = []
    for v in dedup:
        clean_u = _sanitize_export_uri(v["uri"])
        export_uris.append(_format_export_uri(clean_u, _compact_uri_label(v)))

    html_lines = [html.escape(x) for x in lines]
    _vip_badges = {}
    try:
        try:
            from mw_vip_inbox import sync_arab_candidates as _sync_vip_inbox
        except ImportError:
            from scripts.mw_vip_inbox import sync_arab_candidates as _sync_vip_inbox
        _vip_cands = [
            {
                "uri": _u.strip(),
                "cc": _v.get("cc", ""),
                "kbps": int(_v.get("speed_kbps") or 0),
                "rtt": int(_v.get("diff_rtt") or _v.get("ttfb") or 0),
                "score": float(_v.get("score") or 0.0),
            }
            for _v, _u in zip(dedup, export_uris) if str(_u or "").strip()
        ]
        _vip_badges = _sync_vip_inbox(_vip_cands, source_tag="arab_radar_v4")
    except Exception as _ve:
        print(f"[VIP-INBOX] skip: {_ve}", flush=True)

    # Top-8 display in Telegram: strictly max 1 server per operator cluster first
    top_display = []
    disp_clus = set()
    overflow_disp = []
    for pair in zip(dedup, export_uris):
        cid = pair[0].get("cluster_id") or ""
        if cid and cid in disp_clus:
            overflow_disp.append(pair)
            continue
        top_display.append(pair)
        if cid:
            disp_clus.add(cid)
        if len(top_display) >= 8:
            break
    if len(top_display) < 8 and overflow_disp:
        top_display.extend(overflow_disp[: 8 - len(top_display)])

    # Exact Telegram 4096 UTF-16 code-unit budget (safe ceiling 4020)
    rendered_u16 = sum(_tg_utf16_len(x) + 1 for x in lines)
    shown_count = 0
    for v, u in top_display:
        _st = int(v.get("streak", 1))
        _badge = "🆕 جديد" if _st <= 1 else (f"🔁 جولة {_st}" if _st == 2 else f"🔥 جولة {_st}")
        _vb = _vip_badges.get(str(u or "").strip(), "")
        _vb_txt = f" | {_vb}" if _vb else ""
        _colo = f" [{v['colo']}]" if v.get("colo") else ""
        _jit = f"±{v['jitter_ms']}ms" if v.get("jitter_ms") else ""
        plain_hdr = (
            f"{ARAB_CC_FLAGS.get(v['cc'], v['cc'])}{_colo} | {v['proto_detail']} | "
            f"Δ{v['diff_rtt']}ms{_jit} | {v['speed_kbps']}KB/s | ⭐{v['score']:.0f} | {_badge}{_vb_txt}"
        )
        add_u16 = _tg_utf16_len(plain_hdr) + _tg_utf16_len(u) + 2
        if rendered_u16 + add_u16 > 4020:
            break
        html_lines.append(html.escape(plain_hdr))
        html_lines.append(f"<code>{html.escape(u)}</code>")
        rendered_u16 += add_u16
        shown_count += 1

    msg = "\n".join(html_lines)
    tg_tok = (os.environ.get("TELEGRAM_BOT_TOKEN") or os.environ.get("TG_BOT_TOKEN") or "").strip()
    tg_cid = (os.environ.get("TELEGRAM_CHAT_ID") or os.environ.get("TG_CHAT_ID") or "").strip()

    if not tg_tok or not tg_cid:
        print("[WARN] Telegram secrets not set — printing results to log only.", flush=True)
        print(msg, flush=True)
        return

    tg_send_message(tg_tok, tg_cid, msg, parse_mode="HTML")
    if len(export_uris) > shown_count:
        tg_send_document(
            tg_tok,
            tg_cid,
            f"mena_geo_v4_servers_{time.strftime('%Y%m%d_%H%M', time.gmtime())}.txt",
            ("\n".join(export_uris) + "\n").encode("utf-8"),
            f"📄 القائمة الجيوشبكية الكاملة ({len(export_uris)} سيرفر | {uniq_clusters} مشغّل مستقل | مرفوض جودة: {q_dropped})",
        )
    print(f"[✓] Sent {len(dedup)} verified Geo-v4.4 LTS MENA servers ({shown_count} inline) to Telegram!", flush=True)


if __name__ == "__main__":
    main()
