#!/usr/bin/env python3
"""
MW VPN Smart Dynamic Feeds Auto-Inbox Engine (v1.3)
- Dedicated isolated branch `feeds-inbox` -> `feeds_inbox.enc` (AES-256-GCM V1).
- Receives curated, Jaccard-deduplicated feeds from Global Dynamic Feeds Radar.
- Canonical Feed URL fingerprint unifying GitHub Raw (with/without refs/heads/)
  and jsDelivr mirrors (cdn/fastly/gcore), root-slash parity, blank-value query flags,
  with strict HTTPS, no-userinfo, RFC hostname & global-host (IPv4/IPv6/mapped) gate.
- Honors Admin Suite 7-day blocklist (`blocked`) while letting manual feeds in
  live `update.json` always take precedence.
- 36h active-tier score ranking + 5h touch refresh + CAS retry + auto mirror sync.
"""
import base64
import ipaddress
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
INBOX_BRANCH = "feeds-inbox"
INBOX_PATH = "feeds_inbox.enc"
PENALTIES_PATH = "feeds_penalties.json"  # MW_ADAPTIVE_PENALTY_V2 (survives Admin Suite rewrites)
# MW_INBOX_CAPACITY_60_V14 (matches CoreTunnelService.MAX_AUTO_FEEDS_INBOX = 60)
MAX_INBOX_FEEDS = 60
EXCLUDED_FEED_CCS = frozenset({"IL"})
MIN_COUNTRY_FEED_NODES = 12
_EXCLUDED_PATH_RE = re.compile(
    r"(?:^|[/._-])israel(?:$|[/._-])|/il(?:$|/|\.(?:txt|yaml|yml|json|sub|list|base64|b64|conf)|[_-](?:vless|vmess|trojan|ss|all|sub|nodes|configs))",
    re.I,
)
MAX_BLOCKED_ENTRIES = 500
PENALTY_TTL_DAYS = (7, 14, 30, 60)
PENALTY_MEMORY_SEC = 180 * 86400
INBOX_TTL_SEC = 72 * 3600
ACTIVE_TIER_SEC = 36 * 3600
TOUCH_REFRESH_SEC = 5 * 3600

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_JSDELIVR_HOSTS = frozenset({
    "cdn.jsdelivr.net",
    "fastly.jsdelivr.net",
    "gcore.jsdelivr.net",
    "testingcf.jsdelivr.net",
    "quantil.jsdelivr.net",
    "originfastly.jsdelivr.net",
})
_BAD_HOST_SUFFIXES = (".local", ".localhost", ".internal", ".lan", ".home", ".arpa")
_RFC_HOST_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)


def _b64_flex(s: str) -> bytes:
    s = (s or "").strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s)


def _is_global_feed_host(host: str) -> bool:
    h = (host or "").strip().lower().strip("[]").rstrip(".")
    if not h or len(h) > 253 or h == "localhost" or any(h.endswith(sfx) for sfx in _BAD_HOST_SUFFIXES):
        return False
    try:
        ip = ipaddress.ip_address(h)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if (
            not ip.is_global
            or ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            return False
        if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NET:
            return False
        return True
    except ValueError:
        if not _RFC_HOST_RE.fullmatch(h):
            return False
        tld = h.rsplit(".", 1)[-1]
        if tld.isdigit() or len(tld) < 2:
            return False
        return True


def is_supported_feed_url(url: str) -> bool:
    u = (url or "").strip()
    if not u or len(u) > 1024 or any(ch.isspace() for ch in u):
        return False
    try:
        p = urllib.parse.urlsplit(u)
        if p.scheme.lower() != "https":
            return False
        if p.username is not None or p.password is not None:
            return False
        host = (p.hostname or "").strip().lower()
        if not _is_global_feed_host(host):
            return False
        if p.port is not None and not (1 <= int(p.port) <= 65535):
            return False
        return True
    except Exception:
        return False


def canonical_feed_url(url: str) -> str:
    """
    Canonical feed key matching AdminGitHubClient.canonicalFeedUrl() in Java:
    - Unifies raw.githubusercontent.com/<o>/<r>/[refs/heads/]<b>/<path>
      and <cdn>.jsdelivr.net/gh/<o>/<r>@<b>/<path> -> ghraw://<o>/<r>/<b>/<path>
    - Strips fragment, default :443 port, redundant & trailing slashes, sorts query
      params (preserving blank-value flag params like ?v2ray / ?clash).
    """
    u = (url or "").strip()
    if not is_supported_feed_url(u):
        return ""
    try:
        p = urllib.parse.urlsplit(u.split("#", 1)[0].strip())
        host = (p.hostname or "").strip().lower().rstrip(".")
        port = p.port
        port_s = "" if (port is None or port == 443) else f":{port}"
        raw_path = urllib.parse.unquote(p.path or "")
        norm_path = re.sub(r"/{2,}", "/", raw_path).rstrip("/")

        # Unify GitHub raw and jsDelivr mirrors when no custom query alters content
        if not port_s and not p.query:
            if host == "raw.githubusercontent.com":
                segs = [s for s in norm_path.split("/") if s]
                if len(segs) >= 6 and segs[2] == "refs" and segs[3] == "heads":
                    o, r, br = segs[0].lower(), segs[1].lower(), segs[4]
                    rel = "/".join(segs[5:])
                    return f"ghraw://{o}/{r}/{br}/{rel}"
                if len(segs) >= 4:
                    o, r, br = segs[0].lower(), segs[1].lower(), segs[2]
                    rel = "/".join(segs[3:])
                    return f"ghraw://{o}/{r}/{br}/{rel}"
            elif host in _JSDELIVR_HOSTS and norm_path.startswith("/gh/"):
                segs = [s for s in norm_path.split("/") if s]
                # /gh/<owner>/<repo>@<branch>/<path...>
                if len(segs) >= 4 and segs[0] == "gh" and "@" in segs[2]:
                    o = segs[1].lower()
                    repo_p, br = segs[2].split("@", 1)
                    if repo_p and br:
                        rel = "/".join(segs[3:])
                        return f"ghraw://{o}/{repo_p.lower()}/{br}/{rel}"

        q_pairs = urllib.parse.parse_qsl(p.query, keep_blank_values=True)
        q_pairs.sort()
        q_str = urllib.parse.urlencode(q_pairs)
        host_fmt = f"[{host}]" if ":" in host else host
        base = f"https://{host_fmt}{port_s}{norm_path}"
        return f"{base}?{q_str}" if q_str else base
    except Exception:
        return ""


def _is_excluded_feed(cc: str, url: str) -> bool:
    c = (cc or "").strip().upper()
    if c in EXCLUDED_FEED_CCS:
        return True
    u = (url or "").strip()
    if not u:
        return False
    try:
        path = urllib.parse.unquote(urllib.parse.urlsplit(u).path or '')
    except Exception:
        path = u.split("?", 1)[0].split("#", 1)[0]
    return bool(_EXCLUDED_PATH_RE.search(path))


# MW_PHASE3_INBOX_EMA72_V16: 72h EMA Survival-Weighted Ranking (60% live score + 40% 72h EMA survival)
def _rank_inbox_feed(item: dict, now_ts: int) -> tuple:
    ts = _safe_int(item.get("ts"), 0)
    is_lkg = bool(item.get("lkg"))
    active_tier = 0 if is_lkg else (1 if (now_ts - ts) <= ACTIVE_TIER_SEC else 0)
    sc = _safe_float(item.get("score"), 0.0)
    ema72 = _safe_float(item.get("ema72"), 0.0) if ("ema72" in item) else 0.0
    if ema72 <= 0.0:
        ema72 = sc
    eff_sc = round((sc * 0.60) + (ema72 * 0.40), 2)
    cat = str(item.get("cat") or "global").strip().lower()
    nodes = _safe_int(item.get("nodes"), 0)
    if cat == "country" and 0 < nodes < MIN_COUNTRY_FEED_NODES:
        eff_sc -= 12.0
    return (active_tier, eff_sc, _safe_float(item.get("alive"), 0.0), nodes, ts)


def _select_balanced_inbox(items: list, now_ts: int, max_total: int) -> list:
    """Protected quotas: 18 global + 12 reality_vless + 30 unique countries (auto overflow up to 60, final rank-ordered)."""
    ranked = sorted(items, key=lambda x: _rank_inbox_feed(x, now_ts), reverse=True)
    if len(ranked) <= max_total:
        return ranked
    selected = []
    used_idx = set()
    cat_quota = {"global": 18, "reality_vless": 12, "country": 30}
    cat_cnt = {"global": 0, "reality_vless": 0, "country": 0}
    cc_cnt = {}
    for idx, it in enumerate(ranked):
        cat = str(it.get("cat") or "global").strip().lower()
        if cat not in cat_quota:
            cat = "global"
        if cat_cnt[cat] >= cat_quota[cat]:
            continue
        if cat == "country":
            cc = str(it.get("cc") or "").strip().upper()
            if cc and cc_cnt.get(cc, 0) >= 1:
                continue
            if cc:
                cc_cnt[cc] = cc_cnt.get(cc, 0) + 1
        selected.append(it)
        used_idx.add(idx)
        cat_cnt[cat] += 1
        if len(selected) >= max_total:
            break
    if len(selected) < max_total:
        for idx, it in enumerate(ranked):
            if idx in used_idx:
                continue
            cat = str(it.get("cat") or "global").strip().lower()
            if cat == "country":
                cc = str(it.get("cc") or "").strip().upper()
                if cc and cc_cnt.get(cc, 0) >= 2:
                    continue
                if cc:
                    cc_cnt[cc] = cc_cnt.get(cc, 0) + 1
            selected.append(it)
            used_idx.add(idx)
            if len(selected) >= max_total:
                break
    if len(selected) < max_total:
        for idx, it in enumerate(ranked):
            if idx in used_idx:
                continue
            selected.append(it)
            if len(selected) >= max_total:
                break
    selected.sort(key=lambda x: _rank_inbox_feed(x, now_ts), reverse=True)
    return selected


def _apply_adaptive_penalties(blocked: dict, penalties: dict, live_keys: set, now_ts: int) -> tuple:
    """
    Escalates repeated Admin deletions: strike 1 -> 7d, 2 -> 14d, 3 -> 30d, 4+ -> 60d.
    Manual re-addition in live_keys clears both strike history and stale block entry.
    Returns (updated_blocked, updated_penalties, blocked_changed, penalties_changed).
    """
    blk = dict(blocked or {})
    pen = {}
    pen_changed = False
    blk_changed = False

    # Clear stale block entries for feeds explicitly restored manually
    for ck in list(blk.keys()):
        if ck in live_keys:
            del blk[ck]
            blk_changed = True

    # Prune expired penalty history (>180d) or manually restored feeds
    for k, rec in (penalties or {}).items():
        if not isinstance(rec, dict):
            pen_changed = True
            continue
        last_ts = int(rec.get("last_ts") or 0)
        if k in live_keys or (now_ts - last_ts) > PENALTY_MEMORY_SEC:
            pen_changed = True
            continue
        pen[k] = {
            "strikes": max(1, int(rec.get("strikes") or 1)),
            "last_exp": int(rec.get("last_exp") or 0),
            "last_ts": last_ts,
        }

    # Detect newly added/renewed Admin block entries and apply progressive TTL
    for ck, exp_ts in list(blk.items()):
        rec = pen.get(ck)
        if rec is None:
            pen[ck] = {"strikes": 1, "last_exp": exp_ts, "last_ts": now_ts}
            pen_changed = True
        elif exp_ts > int(rec.get("last_exp") or 0) + 3600:
            strikes = min(10, int(rec.get("strikes") or 1) + 1)
            ttl_days = PENALTY_TTL_DAYS[min(strikes - 1, len(PENALTY_TTL_DAYS) - 1)]
            target_exp = max(exp_ts, now_ts + ttl_days * 86400)
            if target_exp > exp_ts:
                blk[ck] = target_exp
                blk_changed = True
            pen[ck] = {"strikes": strikes, "last_exp": target_exp, "last_ts": now_ts}
            pen_changed = True

    if len(pen) > MAX_BLOCKED_ENTRIES:
        top_items = sorted(pen.items(), key=lambda kv: kv[1].get("last_ts", 0), reverse=True)[:MAX_BLOCKED_ENTRIES]
        pen = dict(top_items)
        pen_changed = True

    return blk, pen, blk_changed, pen_changed


def _load_penalties(token: str) -> tuple:
    """Returns (loaded_ok, sha_or_none, strikes_dict). Never resets on transient HTTP errors."""
    st, fobj = _gh_api("GET", f"/contents/{PENALTIES_PATH}?ref={INBOX_BRANCH}", token, retries=2)
    if st == 404:
        return True, None, {}
    if st != 200 or not isinstance(fobj, dict):
        print(f"[FEEDS-INBOX] WARN: penalty ledger read failed (HTTP {st}); skipping escalation this run.", flush=True)
        return False, None, {}
    try:
        if fobj.get("content"):
            obj = json.loads(base64.b64decode(fobj["content"]).decode("utf-8", errors="ignore"))
            if isinstance(obj, dict) and isinstance(obj.get("strikes"), dict):
                return True, fobj.get("sha"), obj["strikes"]
    except Exception as ex:
        print(f"[FEEDS-INBOX] WARN: reset corrupted penalty ledger ({ex})", flush=True)
    return True, fobj.get("sha"), {}


def _save_penalties(token: str, pen: dict, existing_sha, now_ts: int) -> None:
    try:
        body = {
            "message": f"Adaptive feed penalty ledger ({len(pen)} tracked)",
            "content": base64.b64encode(
                (json.dumps({"v": 1, "updated_at": now_ts, "strikes": pen}, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
            ).decode("ascii"),
            "branch": INBOX_BRANCH,
        }
        if existing_sha:
            body["sha"] = existing_sha
        st_s, resp_s = _gh_api("PUT", f"/contents/{PENALTIES_PATH}", token, payload=body, retries=2)
        if st_s not in (200, 201):
            print(f"[FEEDS-INBOX] WARN: penalty ledger save HTTP {st_s}: {resp_s}", flush=True)
    except Exception as ex:
        print(f"[FEEDS-INBOX] WARN: penalty ledger save skipped ({ex})", flush=True)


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
        "User-Agent": "MW-FeedsInbox/1.3",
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


def _trigger_mirror_sync(token: str) -> None:
    """Best-effort dispatch of sync_ctrl_mirror.yml so M1/M2 KV refresh immediately."""
    try:
        st, _ = _gh_api(
            "POST",
            "/actions/workflows/sync_ctrl_mirror.yml/dispatches",
            token,
            payload={"ref": "main"},
            timeout=12,
            retries=1,
        )
        if st in (200, 201, 204):
            print("[FEEDS-INBOX] Dispatched sync_ctrl_mirror.yml -> M1/M2 KV.", flush=True)
    except Exception:
        pass


def _load_live_manual_feed_keys(token: str) -> set:
    """Fetch live update.json -> ext_b64 -> feeds and return set of canonical keys."""
    live_keys = set()
    bust = int(time.time())
    upd_obj = None
    urls = [
        f"https://raw.githubusercontent.com/{OWNER}/{REPO}/main/update.json?t={bust}",
        f"https://mw-ctrl-mirror.ali259516.workers.dev/update.json?nocache=1&t={bust}",
        f"https://mw-ctrl-mirror2.syria148421.workers.dev/update.json?nocache=1&t={bust}",
    ]
    for u in urls:
        try:
            req = urllib.request.Request(u, headers={"User-Agent": "MW-FeedsInbox/1.3", "Cache-Control": "no-cache"})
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
        print("[FEEDS-INBOX] WARN: could not fetch live update.json; proceeding with inbox-only dedup.", flush=True)
        return live_keys

    try:
        ext_b64 = str(upd_obj.get("ext_b64") or "").strip()
        if not ext_b64:
            return live_keys
        ext_obj = json.loads(_b64_flex(ext_b64).decode("utf-8", errors="ignore"))
        feeds_arr = ext_obj.get("feeds")
        if isinstance(feeds_arr, list):
            for fu in feeds_arr:
                if not isinstance(fu, str):
                    continue
                ck = canonical_feed_url(fu)
                if ck:
                    live_keys.add(ck)
    except Exception as ex:
        print(f"[FEEDS-INBOX] WARN: failed decoding live feeds: {ex}", flush=True)
    return live_keys


def _ensure_inbox_branch(token: str) -> bool:
    st, _ = _gh_api("GET", f"/git/ref/heads/{INBOX_BRANCH}", token, retries=2)
    if st == 200:
        return True
    if st != 404:
        return False
    st_b, b_o = _gh_api("POST", "/git/blobs", token, payload={
        "content": "MW VPN Dynamic Feeds Auto-Inbox Branch\n",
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
        "message": "Init feeds-inbox branch",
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


# MW_INBOX_SEQ_LKG_V15: Monotonic Anti-Rollback Sequence + Last-Known-Good (LKG) Outage Guard
LKG_MIN_LIVE_ITEMS = 3
LKG_RESCUE_CAP = 12
LKG_MAX_AGE_SEC = 7 * 24 * 3600


def _safe_int(val, default: int = 0) -> int:
    if isinstance(val, bool) or val is None:
        return default
    try:
        return int(val)
    except Exception:
        return default


def _safe_float(val, default: float = 0.0) -> float:
    if isinstance(val, bool) or val is None:
        return default
    try:
        f = float(val)
        return f if (f == f and abs(f) != float("inf")) else default
    except Exception:
        return default


def _next_monotonic_meta(prev_seq, prev_updated_at, now_ts: int, preserve_ts: bool = False) -> tuple:
    p_seq = max(0, _safe_int(prev_seq, 0))
    p_upd = max(0, _safe_int(prev_updated_at, 0))
    cur_ts = max(0, _safe_int(now_ts, 0))
    next_seq = p_seq + 1
    mono_ts = p_upd if (preserve_ts and p_upd > 0) else max(cur_ts, p_upd)
    return next_seq, mono_ts


def _apply_lkg_guard(kept: list, lkg_candidates: list, max_cap: int = MAX_INBOX_FEEDS, now_ts: int | None = None) -> tuple:
    """Preserve top non-blocked TTL-expired feeds (<=7d old) only during radar outage (<3 fresh items)."""
    if len(kept) >= LKG_MIN_LIVE_ITEMS or not lkg_candidates:
        return kept, False
    cur_ts = _safe_int(now_ts, int(time.time())) if now_ts is not None else int(time.time())
    have_cks = {canonical_feed_url(str(x.get('url') or '')) for x in kept if isinstance(x, dict)}
    eligible = []
    for it in lkg_candidates:
        if not isinstance(it, dict):
            continue
        iu = str(it.get('url') or '').strip()
        if not iu or not is_supported_feed_url(iu) or _is_excluded_feed(str(it.get('cc') or ''), iu):
            continue
        its = _safe_int(it.get('ts'), 0)
        if its > 0 and cur_ts > 0 and (cur_ts - its) > LKG_MAX_AGE_SEC:
            continue
        eligible.append(it)
    if not eligible:
        return kept, False
    ranked = sorted(
        eligible,
        key=lambda x: (
            _safe_float(x.get('score'), 0.0),
            _safe_float(x.get('alive'), 0.0),
            _safe_int(x.get('nodes'), 0),
            _safe_int(x.get('ts'), 0),
        ),
        reverse=True,
    )
    target = min(max_cap, max(LKG_RESCUE_CAP, LKG_MIN_LIVE_ITEMS))
    merged = list(kept)
    rescued = 0
    for it in ranked:
        if len(merged) >= target:
            break
        ck = canonical_feed_url(str(it.get('url') or ''))
        if not ck or ck in have_cks:
            continue
        have_cks.add(ck)
        copy_it = dict(it)
        copy_it['lkg'] = True
        merged.append(copy_it)
        rescued += 1
    return merged, (rescued > 0)


def sync_dynamic_feeds(candidates: list, source_tag: str = "dyn_radar") -> dict:
    """
    candidates: list of dicts {'url': str, 'cat': str, 'cc': str, 'score': float, 'alive': float, 'rtt': int, 'nodes': int}
    Returns {'synced': bool, 'added': int, 'total': int, 'blocked': int, 'badges': dict}.
    """
    empty_res = {"synced": False, "added": 0, "total": 0, "capacity": MAX_INBOX_FEEDS, "blocked": 0, "badges": {}}
    if not candidates:
        return empty_res
    token = (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "").strip()
    if not token:
        print("[FEEDS-INBOX] WARN: GITHUB_TOKEN missing; skipping feeds inbox sync.", flush=True)
        return empty_res
    if _enc_v1 is None or _dec_v1 is None:
        print("[FEEDS-INBOX] WARN: mw_feed_crypto/cryptography unavailable; skipping feeds inbox sync.", flush=True)
        return empty_res

    now_ts = int(time.time())
    live_keys = _load_live_manual_feed_keys(token)

    if not _ensure_inbox_branch(token):
        print(f"[FEEDS-INBOX] WARN: branch '{INBOX_BRANCH}' unavailable; skipping sync.", flush=True)
        return empty_res

    for cas_try in range(1, 4):
        badges = {}
        st, fobj = _gh_api("GET", f"/contents/{INBOX_PATH}?ref={INBOX_BRANCH}", token, retries=2)
        if st not in (200, 404):
            print(f"[FEEDS-INBOX] WARN: failed reading {INBOX_BRANCH}/{INBOX_PATH} (HTTP {st})", flush=True)
            return empty_res
        existing_sha = fobj.get("sha") if st == 200 and isinstance(fobj, dict) else None
        inbox_items = []
        raw_blocked = {}
        prev_seq = 0
        prev_updated_at = 0
        prev_lkg_active = False
        prev_lkg_since = 0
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
                        prev_seq = max(0, _safe_int(dec_obj.get("seq"), 0))
                        prev_updated_at = max(0, _safe_int(dec_obj.get("updated_at"), 0))
                        prev_lkg_active = bool(dec_obj.get("lkg_active"))
                        prev_lkg_since = max(0, _safe_int(dec_obj.get("lkg_since"), 0))
            except Exception as ex:
                print(f"[FEEDS-INBOX] WARN: reset corrupted inbox ({ex})", flush=True)
                inbox_items = []

        blocked = _prune_block_map(raw_blocked, now_ts)
        pen_ok, pen_sha, raw_pen = _load_penalties(token)
        if pen_ok:
            blocked, pen_next, blk_esc, pen_dirty = _apply_adaptive_penalties(blocked, raw_pen, live_keys, now_ts)
        else:
            pen_next, blk_esc, pen_dirty = {}, False, False
        dirty = (existing_sha is None) or (prev_seq <= 0) or (len(blocked) != len(raw_blocked)) or blk_esc
        prev_item_cks = {
            canonical_feed_url(str(x.get("url") or ""))
            for x in inbox_items
            if isinstance(x, dict) and str(x.get("url") or "").strip()
        }

        kept = []
        inbox_ck = {}
        lkg_candidates = []
        lkg_ck = set()
        for it in inbox_items:
            if not isinstance(it, dict):
                dirty = True
                continue
            iu = str(it.get("url") or "").strip()
            ts = _safe_int(it.get("ts"), 0)
            if not iu or not is_supported_feed_url(iu) or _is_excluded_feed(str(it.get("cc") or ""), iu):
                dirty = True
                continue
            ck = canonical_feed_url(iu)
            if not ck or ck in live_keys or ck in blocked or ck in inbox_ck:
                dirty = True
                continue
            if (now_ts - ts) > INBOX_TTL_SEC:
                dirty = True
                if ck not in lkg_ck:
                    lkg_ck.add(ck)
                    lkg_candidates.append(it)
                continue
            inbox_ck[ck] = len(kept)
            kept.append(it)

        added_cks = {}

        for c in candidates:
            url = str(c.get("url") or "").strip()
            if not url or url in badges or not is_supported_feed_url(url):
                continue
            ck = canonical_feed_url(url)
            if not ck:
                continue
            # Live manual feeds always take precedence over prior blocklist entries
            if ck in live_keys:
                badges[url] = "♻️ موجود يدوياً"
                continue
            if _is_excluded_feed(str(c.get("cc") or ""), url):
                badges[url] = "🚫 دولة مستبعدة"
                continue
            if ck in blocked:
                badges[url] = "🚫 مستبعد من الإدارة"
                continue
            if ck in inbox_ck:
                idx = inbox_ck[ck]
                if 0 <= idx < len(kept):
                    old_ts = int(kept[idx].get("ts") or 0)
                    old_sc = float(kept[idx].get("score") or 0.0)
                    new_sc = round(float(c.get("score") or 0.0), 1)
                    if (now_ts - old_ts) >= TOUCH_REFRESH_SEC or new_sc > old_sc + 3.0 or kept[idx].get("lkg"):
                        kept[idx]["ts"] = now_ts
                        kept[idx]["score"] = new_sc
                        _raw_e72 = _safe_float(c.get("ema72"), 0.0)
                        kept[idx]["ema72"] = round(_raw_e72 if _raw_e72 > 0.0 else new_sc, 1)
                        kept[idx]["alive"] = round(_safe_float(c.get("alive"), 0.0), 3)
                        kept[idx]["rtt"] = _safe_int(c.get("rtt"), 0)
                        kept[idx]["nodes"] = _safe_int(c.get("nodes"), 0)
                        kept[idx].pop("lkg", None)
                        dirty = True
                badges[url] = "📥 بالمصادر التلقائية"
                continue

            kept.append({
                "url": url,
                "cat": str(c.get("cat") or "global").strip().lower(),
                "cc": str(c.get("cc") or "").strip().upper(),
                "src": source_tag,
                "score": round(_safe_float(c.get("score"), 0.0), 1),
                "ema72": round(_safe_float(c.get("ema72"), 0.0) or _safe_float(c.get("score"), 0.0), 1),
                "alive": round(_safe_float(c.get("alive"), 0.0), 3),
                "rtt": _safe_int(c.get("rtt"), 0),
                "nodes": _safe_int(c.get("nodes"), 0),
                "ts": now_ts,
            })
            inbox_ck[ck] = len(kept) - 1
            added_cks[url] = ck
            badges[url] = "✅ مضاف للمصادر"
            dirty = True

        if not dirty:
            if pen_ok and pen_dirty:
                _save_penalties(token, pen_next, pen_sha, now_ts)
            return {
                "synced": True,
                "added": 0,
                "total": len(kept),
                "capacity": MAX_INBOX_FEEDS,
                "blocked": len(blocked),
                "badges": badges,
            }

        kept = _select_balanced_inbox(kept, now_ts, MAX_INBOX_FEEDS)
        fresh_count = len(kept)
        kept, lkg_active = _apply_lkg_guard(kept, lkg_candidates, MAX_INBOX_FEEDS, now_ts=now_ts)
        if lkg_active:
            print(f"[FEEDS-INBOX] LKG Guard active: preserved {len(kept)} fallback feed(s) (fresh={fresh_count}) during low-yield cycle.", flush=True)
        final_cks = {canonical_feed_url(str(x.get("url") or "")) for x in kept}
        for u_add, ck_add in added_cks.items():
            if ck_add not in final_cks:
                badges[u_add] = "⚠️ ممتلئ (تجاوز الحد)"

        added_count = sum(1 for v in badges.values() if v == "✅ مضاف للمصادر")
        if (
            lkg_active
            and prev_lkg_active
            and prev_seq > 0
            and added_count == 0
            and not blk_esc
            and blocked == raw_blocked
            and len(kept) == len(inbox_items)
            and final_cks == prev_item_cks
        ):
            if pen_ok and pen_dirty:
                _save_penalties(token, pen_next, pen_sha, now_ts)
            return {
                "synced": True,
                "added": 0,
                "total": len(kept),
                "capacity": MAX_INBOX_FEEDS,
                "blocked": len(blocked),
                "badges": badges,
            }

        next_seq, mono_ts = _next_monotonic_meta(
            prev_seq, prev_updated_at, now_ts, preserve_ts=(lkg_active and fresh_count == 0)
        )
        payload_obj = {
            "v": 1,
            "seq": next_seq,
            "updated_at": mono_ts,
            "items": kept,
            "blocked": blocked,
        }
        if lkg_active:
            payload_obj["lkg_active"] = True
            payload_obj["lkg_since"] = prev_lkg_since if prev_lkg_since > 0 else now_ts
        payload_json = json.dumps(
            payload_obj,
            ensure_ascii=False,
            separators=(",", ":"),
        )
        enc_str = _enc_v1(payload_json)
        put_body = {
            "message": f"Dynamic Feeds Auto-Inbox ({source_tag}) seq#{next_seq}: +{added_count} new, {len(kept)} live" + (" [LKG]" if lkg_active else ""),
            "content": base64.b64encode((enc_str + "\n").encode("utf-8")).decode("ascii"),
            "branch": INBOX_BRANCH,
        }
        if existing_sha:
            put_body["sha"] = existing_sha

        st_p, resp_p = _gh_api("PUT", f"/contents/{INBOX_PATH}", token, payload=put_body, retries=2)
        if st_p in (200, 201):
            print(
                f"[FEEDS-INBOX] Synced +{added_count} new feed(s) -> {INBOX_BRANCH}/{INBOX_PATH} (seq={next_seq}, total={len(kept)}, blocked={len(blocked)}, lkg={lkg_active})",
                flush=True,
            )
            if pen_ok and pen_dirty:
                _save_penalties(token, pen_next, pen_sha, now_ts)
            _trigger_mirror_sync(token)
            return {
                "synced": True,
                "added": added_count,
                "total": len(kept),
                "capacity": MAX_INBOX_FEEDS,
                "blocked": len(blocked),
                "badges": badges,
            }
        if st_p in (409, 422) and cas_try < 3:
            print(f"[FEEDS-INBOX] CAS conflict (HTTP {st_p}), retrying {cas_try + 1}/3...", flush=True)
            time.sleep(1.5 * cas_try)
            continue

        print(f"[FEEDS-INBOX] WARN: push failed (HTTP {st_p}): {resp_p}", flush=True)
        for k, v in list(badges.items()):
            if v == "✅ مضاف للمصادر":
                badges[k] = "⚠️ بانتظار المزامنة"
        return {
            "synced": False,
            "added": 0,
            "total": len(kept),
            "capacity": MAX_INBOX_FEEDS,
            "blocked": len(blocked),
            "badges": badges,
        }

    return empty_res
