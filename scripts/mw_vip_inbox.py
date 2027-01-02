#!/usr/bin/env python3
"""
MW VPN Smart VIP Auto-Inbox Engine (v3.2 — Integrated Long-Term Architecture)
- Dedicated isolated branch `vip-inbox` -> `vip_inbox.enc` (AES-256-GCM V1).
- Accepts ALL MENA + Near-East + Instant Arab radar servers (cap 180).
- Filters unsupported protocols (hy2/hysteria2 while app HY2 engine is fail-closed).
- 3-Level Canonical Fingerprint (vless / vmess / trojan / ss / ss-2022 / IPv6),
  case-accurate for Trojan passwords, transport-aware, CDN/Anycast-safe,
  and query-safe Legacy/SIP002 Shadowsocks parity.
- Honors Admin Suite 7-day blocklist (`blocked` / `blocked_ep`) while allowing
  explicit manual re-injection into live VIP (`update.json`) to take precedence.
- Zero-spam commit throttle + Optimistic CAS retry on HTTP 409/422.
"""
import base64
import ipaddress
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE and _HERE not in sys.path:
    sys.path.insert(0, _HERE)

try:
    from mw_feed_crypto import decrypt_text as _dec_v1, encrypt_text as _enc_v1
except Exception:
    try:
        from scripts.mw_feed_crypto import decrypt_text as _dec_v1, encrypt_text as _enc_v1
    except Exception:
        _dec_v1 = None
        _enc_v1 = None

OWNER = os.environ.get("MW_GH_OWNER", "ali259516-sys")
REPO = os.environ.get("MW_GH_REPO", "mw-vpn-updates")
INBOX_BRANCH = "vip-inbox"
INBOX_PATH = "vip_inbox.enc"
MAX_INBOX_ITEMS = 180
MAX_BLOCKED_ENTRIES = 500
INBOX_TTL_SEC = 72 * 3600
TOUCH_REFRESH_SEC = 12 * 3600
SUPPORTED_VIP_SCHEMES = ("vless", "vmess", "trojan", "ss")
# MW_VIP_GEO_SNI_HYGIENE_V6: Blocked CC + Bogon + SS-2022/Legacy + Trojan-Slash + Fail-Closed Reality + /24 /64 Domain Caps
BLOCKED_VIP_CCS = frozenset({"IL", "CN", "IR", "RU", "BY", "KP", "CU", "SY"})
MAX_VIP_PER_SUBNET24 = 2
MAX_VIP_PER_CLUSTER = 3
MAX_VIP_PER_SNI = 20
_BAD_REALITY_SNIS = frozenset({"localhost", "localhost.localdomain", "example.com", "example.org", "example.net", "test.com", "invalid", "local"})
_FQDN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)*\.(?:[a-z]{2,24}|xn--[a-z0-9\-]{2,59})$")
_PBK_RE = re.compile(r"^[A-Za-z0-9_\-+/=]{32,64}$")


def _is_bogon_vip_host(host: str) -> bool:
    h = (host or "").strip().lower().strip("[]").rstrip(".")
    if not h:
        return True
    if h in ("localhost", "localhost.localdomain") or h.endswith((".local", ".internal", ".lan", ".invalid")):
        return True
    try:
        ip = ipaddress.ip_address(h)
        return not ip.is_global
    except ValueError:
        return False


def _vip_subnet24_key(host: str) -> str:
    h = (host or "").strip().lower().strip("[]").rstrip(".")
    if not h or _is_shared_cdn_host(h):
        return ""
    try:
        ip = ipaddress.ip_address(h)
        if isinstance(ip, ipaddress.IPv4Address):
            parts = str(ip).split(".")
            return f"{parts[0]}.{parts[1]}.{parts[2]}"
        if isinstance(ip, ipaddress.IPv6Address):
            return f"v6:{ipaddress.IPv6Network((ip, 64), strict=False).network_address.compressed}"
    except ValueError:
        if "." in h:
            return f"dom:{h}"
    return ""


def _norm_vip_sni(raw_sni: str) -> str:
    s = (raw_sni or "").strip().lower().rstrip(".")
    if not s or s.startswith("["):
        return ""
    if ":" in s:
        s = s.split(":", 1)[0].strip().rstrip(".")
    if s.startswith("www.") and s.count(".") >= 2:
        s = s[4:]
    return s


def _extract_host_from_hp(hp: str) -> str:
    s = (hp or "").strip().split("/", 1)[0].strip()
    if not s:
        return ""
    if s.startswith("[") and "]" in s:
        return s[1:s.index("]")].strip().lower()
    if s.count(":") == 1:
        return s.rsplit(":", 1)[0].strip().lower()
    return s.lower()


def _inspect_vip_hygiene(uri: str) -> tuple:
    """Return (ok, reason, host, sni, is_reality). Fail-closed, SS-2022/Legacy & Trojan-slash safe."""
    u = (uri or "").strip()
    if not u or "://" not in u:
        return (False, "empty", "", "", False)
    core = u.split("#", 1)[0].strip()
    scheme = core.split("://", 1)[0].lower()
    if scheme == "vmess":
        try:
            obj = json.loads(_b64_flex(core[8:]).decode("utf-8", errors="ignore"))
            host = str(obj.get("add") or "").strip().lower().strip("[]")
            if _is_bogon_vip_host(host):
                return (False, "bogon_host", host, "", False)
            sni = _norm_vip_sni(str(obj.get("sni") or obj.get("host") or ""))
            return (True, "", host, sni, False)
        except Exception:
            return (False, "bad_vmess", "", "", False)
    try:
        if scheme == "ss":
            auth_part = core[5:].split("?", 1)[0].strip()
            if "@" in auth_part:
                hp = auth_part.rsplit("@", 1)[1].strip()
                host = _extract_host_from_hp(hp)
            else:
                try:
                    b64_token = auth_part.split("/", 1)[0].strip()
                    dec_ss = _b64_flex(b64_token).decode("utf-8", errors="ignore")
                    if "@" not in dec_ss:
                        return (False, "bad_ss", "", "", False)
                    host = _extract_host_from_hp(dec_ss.rsplit("@", 1)[1])
                except Exception:
                    return (False, "bad_ss", "", "", False)
            if not host or _is_bogon_vip_host(host):
                return (False, "bogon_ss_host", host, "", False)
            return (True, "", host, "", False)
        rest = core.split("://", 1)[1]
        before_q, query_s = (rest.split("?", 1) + [""])[:2]
        p = urllib.parse.urlsplit(core)
        if p.username is None and "@" in before_q:
            host = _extract_host_from_hp(before_q.rsplit("@", 1)[1])
        else:
            host = (p.hostname or "").strip().lower().strip("[]")
        if _is_bogon_vip_host(host):
            return (False, "bogon_host", host, "", False)
        q_raw = urllib.parse.parse_qs(query_s, keep_blank_values=False)
        q = {k.lower(): v for k, v in q_raw.items()}
        sec = (q.get("security", [""])[0] or "").strip().lower()
        raw_sni = (q.get("sni", [""])[0] or q.get("peer", [""])[0] or "").strip()
        sni = _norm_vip_sni(raw_sni)
        is_reality = (scheme == "vless" and sec == "reality")
        if is_reality:
            pbk = (q.get("pbk", [""])[0] or "").strip().replace(" ", "+")
            if not _PBK_RE.match(pbk):
                return (False, "bad_reality_pbk", host, sni, True)
            if not sni or len(sni) > 253 or not _FQDN_RE.match(sni) or sni in _BAD_REALITY_SNIS or sni.endswith((".local", ".internal", ".lan", ".invalid")):
                return (False, "bad_reality_sni", host, sni, True)
            try:
                ipaddress.ip_address(sni)
                return (False, "ip_reality_sni", host, sni, True)
            except ValueError:
                pass
        return (True, "", host, sni, is_reality)
    except Exception:
        return (False, "parse_err", "", "", False)


# MW_VIP_HARD_CLUSTER_V42
def _vip_operator_cluster_key(uri: str) -> str:
    """Cluster fingerprint sha1(proto:cred:port) to enforce hard anti-monopoly in VIP Inbox."""
    core = str(uri or "").strip().split("#", 1)[0]
    low = core.lower()
    proto, cred, port = "", "", ""
    try:
        if low.startswith("ss://"):
            proto = "ss"
            body = core[5:]
            if "@" in body:
                userinfo, hp = body.split("@", 1)
                dec = (_b64_flex(userinfo) or b"").decode("utf-8", errors="ignore") if ":" not in userinfo else urllib.parse.unquote(userinfo)
                hp_clean = hp.split("/", 1)[0].split("?", 1)[0]
            else:
                full = (_b64_flex(body.split("?", 1)[0]) or b"").decode("utf-8", errors="ignore")
                dec, hp_clean = full.rsplit("@", 1) if "@" in full else ("", "")
            if ":" in dec:
                _, cred = dec.split(":", 1)
            if ":" in hp_clean:
                port = hp_clean.rsplit(":", 1)[-1]
        elif low.startswith("vmess://"):
            proto = "vmess"
            raw_j = (_b64_flex(core[8:]) or b"").decode("utf-8", errors="ignore")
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
        return ""
    if not cred:
        return ""
    return hashlib.sha1(f"{proto}:{cred}:{port}".encode("utf-8")).hexdigest()[:12]


def _vip_proto_stealth_tier(uri: str) -> int:
    low = str(uri or "").strip().lower()
    if low.startswith("vless://"):
        return 4 if ("security=reality" in low or "pbk=" in low) else 3
    if low.startswith("trojan://"):
        return 3
    if low.startswith("ss://"):
        if "2022-" in low:
            return 3
        core = str(uri or "").strip().split("#", 1)[0][5:]
        uinfo = core.split("@", 1)[0] if "@" in core else core.split("?", 1)[0]
        dec = (_b64_flex(uinfo) or b"").decode("utf-8", errors="ignore").lower()
        return 3 if dec.startswith("2022-") else 1
    if low.startswith("vmess://"):
        return 2
    return 1


def _select_diverse_vip_items(items: list, max_items: int) -> list:
    if not items or max_items <= 0:
        return []
    annotated = []
    for it in items:
        icc = str(it.get("cc") or "").strip().upper()
        if icc in BLOCKED_VIP_CCS:
            continue
        u = str(it.get("uri") or "")
        ok_h, _, host, sni, is_real = _inspect_vip_hygiene(u)
        if not ok_h:
            continue
        sub24 = _vip_subnet24_key(host)
        clus = _vip_operator_cluster_key(u)
        ts_v = int(it.get("ts") or 0)
        kb_v = int(it.get("kbps") or 0)
        sc_v = float(it.get("score") or 0.0)
        rtt_v = int(it.get("rtt") or 9999)
        sort_k = (ts_v // 21600, 1 if is_real else 0, _vip_proto_stealth_tier(u), round(sc_v, 1), kb_v, -rtt_v, ts_v)
        annotated.append((sort_k, sub24, clus, sni, it))
    annotated.sort(key=lambda x: x[0], reverse=True)
    picked = []
    sni_overflow = []
    sub_cnt = {}
    clus_cnt = {}
    sni_cnt = {}
    for _, sub24, clus, sni, it in annotated:
        if len(picked) >= max_items:
            break
        # Hard caps on /24 subnet & operator cluster (never re-injected via overflow)
        if sub24 and sub_cnt.get(sub24, 0) >= MAX_VIP_PER_SUBNET24:
            continue
        if clus and clus_cnt.get(clus, 0) >= MAX_VIP_PER_CLUSTER:
            continue
        if sni and sni_cnt.get(sni, 0) >= MAX_VIP_PER_SNI:
            sni_overflow.append(it)
            continue
        picked.append(it)
        if sub24:
            sub_cnt[sub24] = sub_cnt.get(sub24, 0) + 1
        if clus:
            clus_cnt[clus] = clus_cnt.get(clus, 0) + 1
        if sni:
            sni_cnt[sni] = sni_cnt.get(sni, 0) + 1
    if len(picked) < max_items and sni_overflow:
        picked.extend(sni_overflow[: max_items - len(picked)])
    return picked

_CDN_NETS = tuple(
    ipaddress.ip_network(c)
    for c in (
        # Cloudflare
        "104.16.0.0/12", "172.64.0.0/13", "162.158.0.0/15", "188.114.96.0/20",
        "198.41.128.0/17", "190.93.240.0/20", "141.101.64.0/18", "108.162.192.0/18",
        "131.0.72.0/22", "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22",
        "103.31.4.0/22",
        # Fastly / Gcore
        "151.101.0.0/16", "199.232.0.0/16", "92.223.64.0/18",
    )
)
_CDN_SUFFIXES = (
    ".workers.dev", ".pages.dev", ".cloudflare.net", ".cloudflare.com",
    ".fastly.net", ".cloudfront.net", ".akamaiedge.net", ".gcorelabs.com",
)


def _b64_flex(s: str) -> bytes:
    s = (s or "").strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s)


def _is_shared_cdn_host(host: str) -> bool:
    h = (host or "").strip().lower().strip("[]")
    if not h:
        return False
    if any(h.endswith(sfx) for sfx in _CDN_SUFFIXES):
        return True
    try:
        ip = ipaddress.ip_address(h)
        if isinstance(ip, ipaddress.IPv4Address):
            return any(ip in net for net in _CDN_NETS)
    except ValueError:
        pass
    return False


def _fmt_ep(host: str, port: int) -> str:
    h = (host or "").strip().lower().strip("[]")
    if not h or port <= 0 or port > 65535:
        return ""
    return f"[{h}]:{port}" if ":" in h else f"{h}:{port}"


def is_supported_vip_uri(uri: str) -> bool:
    u = (uri or "").strip()
    if "://" not in u:
        return False
    scheme = u.split("://", 1)[0].lower()
    return scheme in SUPPORTED_VIP_SCHEMES


def canonical_vip_keys(uri: str):
    """Return (strict_fp, dedicated_ep_key) for vless/vmess/trojan/ss/ss-2022."""
    u = (uri or "").strip()
    if not u or "://" not in u:
        return ("", "")
    core = u.split("#", 1)[0].strip()
    scheme = core.split("://", 1)[0].lower()

    if scheme == "vmess":
        try:
            obj = json.loads(_b64_flex(core[8:]).decode("utf-8", errors="ignore"))
            host = str(obj.get("add") or "").strip().lower().strip("[]")
            port = int(str(obj.get("port") or "0").strip() or "0")
            uid = str(obj.get("id") or "").strip().lower()
            net = str(obj.get("net") or "tcp").strip().lower()
            sni = str(obj.get("sni") or obj.get("host") or "").strip().lower()
            path = str(obj.get("path") or "").strip()
            ep_full = _fmt_ep(host, port)
            if ep_full:
                ded_ep = "" if _is_shared_cdn_host(host) else ep_full
                return (f"vmess|{ep_full}|{uid}|{net}|{sni}|{path}", ded_ep)
        except Exception:
            pass
        return (core.lower(), "")

    if scheme == "ss":
        try:
            base_rest = core[5:].split("?", 1)[0].strip()
            if "@" in base_rest:
                auth_part, hp_part = base_rest.rsplit("@", 1)
                hp = hp_part.split("/", 1)[0].strip()
                auth_raw = auth_part.strip()
                auth_unq = urllib.parse.unquote(auth_raw)
                if ":" in auth_unq:
                    auth_norm = auth_unq
                else:
                    auth_norm = auth_raw
                    try:
                        dec_a = _b64_flex(auth_unq).decode("utf-8", errors="ignore").strip()
                        if ":" in dec_a:
                            auth_norm = dec_a
                    except Exception:
                        pass
            else:
                dec = _b64_flex(base_rest.split("/", 1)[0]).decode("utf-8", errors="ignore")
                if "@" not in dec:
                    return (core.lower(), "")
                auth_norm, hp = dec.rsplit("@", 1)
                auth_norm = auth_norm.strip()
                hp = hp.split("/", 1)[0].strip()
            if hp.startswith("[") and "]:" in hp:
                host, p_s = hp[1:].split("]:", 1)
            elif ":" in hp:
                host, p_s = hp.rsplit(":", 1)
            else:
                return (core.lower(), "")
            host = host.strip().lower()
            port = int(p_s.strip())
            ep_full = _fmt_ep(host, port)
            if ep_full:
                ded_ep = "" if _is_shared_cdn_host(host) else ep_full
                return (f"ss|{ep_full}|{auth_norm}", ded_ep)
        except Exception:
            return (core.lower(), "")

    # vless / trojan / others
    try:
        p = urllib.parse.urlsplit(core)
        host = (p.hostname or "").strip().lower()
        port = int(p.port or 0)
        raw_user = urllib.parse.unquote(p.username or "").strip()
        user = raw_user.lower() if scheme == "vless" else raw_user
        ep_full = _fmt_ep(host, port)
        if ep_full:
            raw_qs = urllib.parse.parse_qs(p.query, keep_blank_values=False)
            qs = {k.lower(): v for k, v in raw_qs.items()}
            net = (qs.get("type") or ["tcp"])[0].strip().lower()
            sni = (qs.get("sni") or qs.get("host") or [""])[0].strip().lower()
            path = urllib.parse.unquote((qs.get("path") or qs.get("servicename") or [""])[0]).strip()
            pbk = (qs.get("pbk") or [""])[0].strip()
            sid = (qs.get("sid") or [""])[0].strip().lower()
            ded_ep = "" if _is_shared_cdn_host(host) else ep_full
            return (f"{scheme}|{ep_full}|{user}|{net}|{sni}|{path}|{pbk}|{sid}", ded_ep)
    except Exception:
        pass
    return (core.lower(), "")


def _prune_block_map(raw_map, now_ts: int) -> dict:
    if not isinstance(raw_map, dict):
        return {}
    clean = []
    for k, v in raw_map.items():
        ks = str(k or "").strip()
        try:
            exp = int(v)
        except Exception:
            continue
        if ks and exp > now_ts:
            clean.append((ks, exp))
    if len(clean) > MAX_BLOCKED_ENTRIES:
        clean.sort(key=lambda kv: kv[1], reverse=True)
        clean = clean[:MAX_BLOCKED_ENTRIES]
    return dict(clean)


def _gh_api(method: str, path: str, token: str, payload=None, timeout: int = 18, retries: int = 3):
    url = f"https://api.github.com/repos/{OWNER}/{REPO}{path}"
    hdrs = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "Cache-Control": "no-cache",
        "User-Agent": "MW-VipInbox/3.2",
    }
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        hdrs["Content-Type"] = "application/json"

    for att in range(1, retries + 1):
        req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                raw = r.read()
                return r.status, (json.loads(raw.decode("utf-8")) if raw else {})
        except urllib.error.HTTPError as e:
            try:
                body = e.read(300).decode("utf-8", errors="ignore")
            finally:
                try:
                    e.close()
                except Exception:
                    pass
            ra = (e.headers.get("Retry-After") or "").strip() if e.headers else ""
            if e.code in (429, 500, 502, 503, 504) and att < retries:
                time.sleep(min(float(ra) if ra.isdigit() else (1.5 * att), 10.0))
                continue
            return e.code, {"error": body}
        except Exception as ex:
            if att < retries:
                time.sleep(1.5 * att)
                continue
            return 0, {"error": str(ex)}
    return 0, {"error": "retries_exhausted"}


def _load_live_vip_keys(token: str):
    """Fetch live update.json -> ext_b64 -> vip_enc and return (strict_set, dedicated_ep_set)."""
    strict_set, ep_set = set(), set()
    if _dec_v1 is None:
        return strict_set, ep_set

    bust = int(time.time())
    upd_obj = None
    urls = [
        f"https://raw.githubusercontent.com/{OWNER}/{REPO}/main/update.json?t={bust}",
        f"https://mw-ctrl-mirror.ali259516.workers.dev/update.json?nocache=1&t={bust}",
        f"https://mw-ctrl-mirror2.syria148421.workers.dev/update.json?nocache=1&t={bust}",
    ]
    for u in urls:
        try:
            req = urllib.request.Request(u, headers={"User-Agent": "MW-VipInbox/3.2", "Cache-Control": "no-cache"})
            with urllib.request.urlopen(req, timeout=12) as r:
                obj = json.loads(r.read().decode("utf-8", errors="ignore"))
                if isinstance(obj, dict):
                    upd_obj = obj
                    break
        except Exception:
            continue

    if upd_obj is None and token:
        st, fobj = _gh_api("GET", "/contents/update.json?ref=main", token, retries=2)
        if st == 200 and isinstance(fobj, dict) and fobj.get("content"):
            try:
                upd_obj = json.loads(base64.b64decode(fobj["content"]).decode("utf-8", errors="ignore"))
            except Exception:
                upd_obj = None

    if not isinstance(upd_obj, dict):
        print("[VIP-INBOX] WARN: could not fetch live update.json; proceeding with inbox-only dedup.", flush=True)
        return strict_set, ep_set

    try:
        ext_b64 = str(upd_obj.get("ext_b64") or "").strip()
        if not ext_b64:
            return strict_set, ep_set
        ext_obj = json.loads(_b64_flex(ext_b64).decode("utf-8", errors="ignore"))
        vip_uris = []
        vip_enc = str(ext_obj.get("vip_enc") or "").strip()
        if vip_enc:
            dec = _dec_v1(vip_enc)
            arr = json.loads(dec)
            if isinstance(arr, list):
                vip_uris.extend(str(x) for x in arr if isinstance(x, str))
        if isinstance(ext_obj.get("vip"), list):
            vip_uris.extend(str(x) for x in ext_obj["vip"] if isinstance(x, str))
        for vu in vip_uris:
            fp, ep = canonical_vip_keys(vu)
            if fp:
                strict_set.add(fp)
            if ep:
                ep_set.add(ep)
    except Exception as ex:
        print(f"[VIP-INBOX] WARN: failed decoding live vip_enc: {ex}", flush=True)
    return strict_set, ep_set


def _ensure_inbox_branch(token: str) -> bool:
    st, _ = _gh_api("GET", f"/git/ref/heads/{INBOX_BRANCH}", token, retries=2)
    if st == 200:
        return True
    if st != 404:
        return False
    st_b, b_o = _gh_api("POST", "/git/blobs", token, payload={
        "content": "MW VPN VIP Auto-Inbox Branch\n",
        "encoding": "utf-8",
    }, retries=2)
    if st_b not in (200, 201) or not b_o.get("sha"):
        return False
    st_t, t_o = _gh_api("POST", "/git/trees", token, payload={
        "tree": [{"path": "README.md", "mode": "100644", "type": "blob", "sha": b_o["sha"]}],
    }, retries=2)
    if st_t not in (200, 201) or not t_o.get("sha"):
        return False
    st_c, c_o = _gh_api("POST", "/git/commits", token, payload={
        "message": "Init vip-inbox branch",
        "tree": t_o["sha"],
        "parents": [],
    }, retries=2)
    if st_c not in (200, 201) or not c_o.get("sha"):
        return False
    st_r, _ = _gh_api("POST", "/git/refs", token, payload={
        "ref": f"refs/heads/{INBOX_BRANCH}",
        "sha": c_o["sha"],
    }, retries=2)
    return st_r in (200, 201, 422)


def sync_arab_candidates(candidates: list, source_tag: str = "radar") -> dict:
    """
    candidates: list of dicts {'uri': str, 'cc': str, 'kbps': int, 'rtt': int}
    Returns dict mapping stripped uri -> Telegram badge string.
    """
    if not candidates:
        return {}
    token = (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "").strip()
    if not token:
        print("[VIP-INBOX] WARN: GITHUB_TOKEN missing; skipping VIP inbox sync.", flush=True)
        return {}
    if _enc_v1 is None or _dec_v1 is None:
        print("[VIP-INBOX] WARN: mw_feed_crypto/cryptography unavailable; skipping VIP inbox sync.", flush=True)
        return {}

    now_ts = int(time.time())
    live_fp, live_ep = _load_live_vip_keys(token)

    if not _ensure_inbox_branch(token):
        print(f"[VIP-INBOX] WARN: branch '{INBOX_BRANCH}' unavailable; skipping sync.", flush=True)
        return {}

    for cas_try in range(1, 4):
        badges = {}
        st, fobj = _gh_api("GET", f"/contents/{INBOX_PATH}?ref={INBOX_BRANCH}", token, retries=2)
        if st not in (200, 404):
            print(f"[VIP-INBOX] WARN: failed reading {INBOX_BRANCH}/{INBOX_PATH} (HTTP {st})", flush=True)
            return {}
        existing_sha = fobj.get("sha") if st == 200 and isinstance(fobj, dict) else None
        inbox_items = []
        raw_blocked = {}
        raw_blocked_ep = {}
        if st == 200 and isinstance(fobj, dict) and fobj.get("content"):
            try:
                raw_enc = base64.b64decode(fobj["content"]).decode("utf-8", errors="ignore").strip()
                if raw_enc:
                    dec_obj = json.loads(_dec_v1(raw_enc))
                    if isinstance(dec_obj, dict):
                        if isinstance(dec_obj.get("items"), list):
                            inbox_items = dec_obj["items"]
                        if isinstance(dec_obj.get("blocked"), dict):
                            raw_blocked = dec_obj["blocked"]
                        if isinstance(dec_obj.get("blocked_ep"), dict):
                            raw_blocked_ep = dec_obj["blocked_ep"]
            except Exception as ex:
                print(f"[VIP-INBOX] WARN: reset corrupted inbox ({ex})", flush=True)
                inbox_items = []

        blocked = _prune_block_map(raw_blocked, now_ts)
        blocked_ep = _prune_block_map(raw_blocked_ep, now_ts)
        dirty = (len(blocked) != len(raw_blocked)) or (len(blocked_ep) != len(raw_blocked_ep))

        # Prune expired, blocked, unsupported, or already-live items
        kept = []
        inbox_fp = {}
        inbox_ep = {}
        for it in inbox_items:
            if not isinstance(it, dict):
                dirty = True
                continue
            iu = str(it.get("uri") or "").strip()
            ts = int(it.get("ts") or 0)
            icc = str(it.get("cc") or "").strip().upper()
            ok_hyg, _, _, _, _ = _inspect_vip_hygiene(iu)
            if not iu or not is_supported_vip_uri(iu) or (now_ts - ts) > INBOX_TTL_SEC or (icc in BLOCKED_VIP_CCS) or (not ok_hyg):
                dirty = True
                continue
            fp, ep = canonical_vip_keys(iu)
            if not fp or fp in live_fp or (ep and ep in live_ep):
                dirty = True
                continue
            if fp in blocked or (ep and ep in blocked_ep):
                dirty = True
                continue
            if fp in inbox_fp or (ep and ep in inbox_ep):
                dirty = True
                continue
            inbox_fp[fp] = len(kept)
            if ep:
                inbox_ep[ep] = len(kept)
            kept.append(it)

        added_fps = {}

        for c in candidates:
            uri = str(c.get("uri") or "").strip()
            if not uri or uri in badges:
                continue
            low_u = uri.lower()
            if low_u.startswith("hy2://") or low_u.startswith("hysteria2://"):
                badges[uri] = "⏭️ Hy2 (تليجرام فقط)"
                continue
            if not is_supported_vip_uri(uri):
                continue
            c_cc = str(c.get("cc") or "").strip().upper()
            if c_cc in BLOCKED_VIP_CCS:
                badges[uri] = "🚫 دولة مستبعدة"
                continue
            ok_hyg, _, _, _, _ = _inspect_vip_hygiene(uri)
            if not ok_hyg:
                badges[uri] = "🚫 Reality/SNI تالف"
                continue
            fp, ep = canonical_vip_keys(uri)
            if not fp:
                continue
            # Live manual VIP always takes precedence over prior blocklist entries
            if fp in live_fp or (ep and ep in live_ep):
                badges[uri] = "♻️ موجود بالـ VIP"
                continue
            if fp in blocked or (ep and ep in blocked_ep):
                badges[uri] = "🚫 مستبعد من الإدارة"
                continue
            if fp in inbox_fp or (ep and ep in inbox_ep):
                idx = inbox_fp.get(fp, inbox_ep.get(ep))
                if idx is not None and 0 <= idx < len(kept):
                    old_ts = int(kept[idx].get("ts") or 0)
                    old_kbps = int(kept[idx].get("kbps") or 0)
                    new_kbps = int(c.get("kbps") or 0)
                    if (now_ts - old_ts) >= TOUCH_REFRESH_SEC or new_kbps > old_kbps + 50:
                        kept[idx]["ts"] = now_ts
                        if new_kbps > old_kbps:
                            kept[idx]["kbps"] = new_kbps
                        dirty = True
                badges[uri] = "📥 مضاف للـ VIP"
                continue

            kept.append({
                "uri": uri,
                "cc": str(c.get("cc") or "").upper(),
                "src": source_tag,
                "kbps": int(c.get("kbps") or 0),
                "rtt": int(c.get("rtt") or 0),
                "ts": now_ts,
            })
            inbox_fp[fp] = len(kept) - 1
            if ep:
                inbox_ep[ep] = len(kept) - 1
            added_fps[uri] = fp
            badges[uri] = "✅ مضاف للـ VIP"
            dirty = True

        if not dirty:
            return badges

        kept = _select_diverse_vip_items(kept, MAX_INBOX_ITEMS)
        final_fps = {canonical_vip_keys(str(x.get("uri") or ""))[0] for x in kept}
        for u_add, fp_add in added_fps.items():
            if fp_add not in final_fps:
                badges[u_add] = "⚠️ ممتلئ (تجاوز الحد)"

        added_count = sum(1 for v in badges.values() if v == "✅ مضاف للـ VIP")
        payload_json = json.dumps(
            {
                "v": 3,
                "updated_at": now_ts,
                "items": kept,
                "blocked": blocked,
                "blocked_ep": blocked_ep,
            },
            ensure_ascii=False,
            separators=(",", ":"),
        )
        enc_str = _enc_v1(payload_json)
        put_body = {
            "message": f"VIP Auto-Inbox ({source_tag}): +{added_count} new, {len(kept)} live",
            "content": base64.b64encode((enc_str + "\n").encode("utf-8")).decode("ascii"),
            "branch": INBOX_BRANCH,
        }
        if existing_sha:
            put_body["sha"] = existing_sha

        st_p, resp_p = _gh_api("PUT", f"/contents/{INBOX_PATH}", token, payload=put_body, retries=2)
        if st_p in (200, 201):
            print(
                f"[VIP-INBOX] Synced +{added_count} new VIP node(s) -> {INBOX_BRANCH}/{INBOX_PATH} (total={len(kept)}, blocked={len(blocked)})",
                flush=True,
            )
            return badges
        if st_p in (409, 422) and cas_try < 3:
            print(f"[VIP-INBOX] CAS conflict (HTTP {st_p}), retrying {cas_try + 1}/3...", flush=True)
            time.sleep(1.5 * cas_try)
            continue

        print(f"[VIP-INBOX] WARN: push failed (HTTP {st_p}): {resp_p}", flush=True)
        for k, v in list(badges.items()):
            if v == "✅ مضاف للـ VIP":
                badges[k] = "⚠️ بانتظار المزامنة"
        return badges

    return {}
