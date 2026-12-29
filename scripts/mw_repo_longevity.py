#!/usr/bin/env python3
"""
MW VPN Multi-Year Autonomous Repo Longevity Engine (v1.1 — Pure Python 3 stdlib)
1. Atomic Single-Commit Compaction for high-churn data branches
   (`feeds-inbox`, `vip-inbox`, `feeds`, `route-pool`) when commit depth > threshold,
   preserving exact Git Tree SHA with authoritative /git/ref CAS head re-check.
2. 60-Day GitHub Actions Schedule Protection: writes a lightweight heartbeat to
   `.github/longevity_heartbeat.json` on `main` ONLY when main has been idle >= 40 days.
3. Auto-Re-Enabler for any workflow marked `disabled_inactivity`.
4. Zero-spam HTML-escaped Telegram reporting (notifies only on action or error).
"""
import base64
import datetime
import html
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

OWNER = (os.environ.get("MW_GH_OWNER") or "ali259516-sys").strip() or "ali259516-sys"
REPO = (os.environ.get("MW_GH_REPO") or "mw-vpn-updates").strip() or "mw-vpn-updates"
MAIN_BRANCH = (os.environ.get("MW_MAIN_BRANCH") or "main").strip() or "main"
DATA_BRANCHES = ("feeds-inbox", "vip-inbox", "feeds", "route-pool")


def _env_int(name: str, default: int, min_val: int) -> int:
    try:
        v = int((os.environ.get(name) or str(default)).strip())
        return max(min_val, v)
    except Exception:
        return default


# MW_LONGEVITY_V12_ETERNAL_OPS: Repo Size Guard + Date-Filtered Workflow Run Pruner
COMPACT_THRESHOLD = _env_int("MW_COMPACT_THRESHOLD", 20, 5)
HEARTBEAT_IDLE_DAYS = _env_int("MW_HEARTBEAT_IDLE_DAYS", 40, 15)
HEARTBEAT_PATH = ".github/longevity_heartbeat.json"
REPO_SIZE_WARN_MB = _env_int("MW_REPO_SIZE_WARN_MB", 150, 20)
REPO_SIZE_COMPACT_MB = _env_int("MW_REPO_SIZE_COMPACT_MB", 40, 10)
RUN_RETENTION_DAYS = _env_int("MW_RUN_RETENTION_DAYS", 45, 14)
MAX_RUN_PRUNES = _env_int("MW_MAX_RUN_PRUNES", 25, 1)


def _parse_iso_utc(dt_str: str) -> float:
    s = (dt_str or "").strip()
    if not s:
        return 0.0
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        return datetime.datetime.fromisoformat(s).timestamp()
    except Exception:
        return 0.0


def _gh_req(method: str, path: str, token: str, payload=None, timeout: int = 20, retries: int = 3):
    url = f"https://api.github.com/repos/{OWNER}/{REPO}{path}"
    hdrs = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "Authorization": f"Bearer {token}",
        "Cache-Control": "no-cache",
        "User-Agent": "MW-RepoLongevity/1.1",
    }
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        hdrs["Content-Type"] = "application/json"

    for att in range(1, retries + 1):
        req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                raw = r.read()
                obj = json.loads(raw.decode("utf-8")) if raw else {}
                return r.status, dict(r.headers.items()), obj
        except urllib.error.HTTPError as e:
            try:
                body = e.read(300).decode("utf-8", errors="ignore")
            finally:
                try:
                    e.close()
                except Exception:
                    pass
            ra = (e.headers.get("Retry-After") or "").strip() if e.headers else ""
            if (e.code in (429, 500, 502, 503, 504) or (e.code == 403 and bool(ra))) and att < retries:
                time.sleep(min(float(ra) if ra.isdigit() else (2.0 * att), 15.0))
                continue
            return e.code, {}, {"error": body}
        except Exception as ex:
            if att < retries:
                time.sleep(2.0 * att)
                continue
            return 0, {}, {"error": str(ex)}
    return 0, {}, {"error": "retries_exhausted"}


def _send_tg(msg: str) -> None:
    bot = (os.environ.get("TG_BOT_TOKEN") or "").strip()
    chat = (os.environ.get("TG_CHAT_ID") or "").strip()
    if not bot or not chat:
        return
    try:
        body = urllib.parse.urlencode({
            "chat_id": chat,
            "text": msg,
            "parse_mode": "HTML",
            "disable_web_page_preview": "true",
        }).encode("utf-8")
        req = urllib.request.Request(
            f"https://api.telegram.org/bot{bot}/sendMessage",
            data=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=15) as r:
            r.read()
    except Exception as ex:
        print(f"[LONGEVITY] TG notify skipped: {ex}", flush=True)


def _get_ref_head_sha(branch: str, token: str) -> tuple[int, str]:
    q_br = urllib.parse.quote(branch, safe="/")
    st, _, obj = _gh_req("GET", f"/git/ref/heads/{q_br}", token)
    if st != 200 or not isinstance(obj, dict):
        return st, ""
    return 200, str(((obj.get("object") or {}).get("sha")) or "").strip()


def _branch_commit_count_and_head(branch: str, token: str):
    q_br = urllib.parse.quote(branch, safe="")
    st, hdrs, arr = _gh_req("GET", f"/commits?sha={q_br}&per_page=1", token)
    if st != 200 or not isinstance(arr, list) or not arr:
        return st, 0, "", 0.0
    head_sha = str(arr[0].get("sha") or "").strip()
    dt_s = str(((arr[0].get("commit") or {}).get("committer") or {}).get("date") or "")
    head_ts = _parse_iso_utc(dt_s)
    link = ""
    for k, v in hdrs.items():
        if k.lower() == "link":
            link = v
            break
    m = re.search(r'[?&]page=(\d+)>;\s*rel="last"', link)
    count = int(m.group(1)) if m else len(arr)
    return 200, count, head_sha, head_ts


def compact_data_branch(branch: str, token: str, force: bool = False, threshold: int | None = None) -> tuple[str, str]:
    st, cnt, _, _ = _branch_commit_count_and_head(branch, token)
    if st == 404:
        return "missing", f"{branch}: not found (skipped)"
    if st != 200:
        return "error", f"{branch}: read failed (HTTP {st})"
    if cnt <= 1:
        return "ok", f"{branch}: already 1 commit (clean)"
    eff_th = COMPACT_THRESHOLD if threshold is None else max(1, int(threshold))
    if not force and cnt <= eff_th:
        return "ok", f"{branch}: {cnt} commit(s) <= {eff_th} (clean)"

    st_r, head_sha = _get_ref_head_sha(branch, token)
    if st_r != 200 or not head_sha:
        return "error", f"{branch}: ref read failed (HTTP {st_r})"

    for att in range(1, 3):
        st_c, _, c_obj = _gh_req("GET", f"/git/commits/{head_sha}", token)
        if st_c != 200 or not isinstance(c_obj, dict):
            return "error", f"{branch}: commit inspect failed (HTTP {st_c})"
        tree_sha = str(((c_obj.get("tree") or {}).get("sha")) or "").strip()
        if not tree_sha:
            return "error", f"{branch}: empty tree SHA"

        ts_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        st_nc, _, nc_obj = _gh_req("POST", "/git/commits", token, payload={
            "message": f"Longevity compact {branch} ({cnt} -> 1 commit @ {ts_utc})",
            "tree": tree_sha,
            "parents": [],
        })
        if st_nc not in (200, 201) or not nc_obj.get("sha"):
            return "error", f"{branch}: create root commit failed (HTTP {st_nc})"
        new_sha = nc_obj["sha"]

        # Authoritative ref CAS check before force-updating
        st_chk, cur_head = _get_ref_head_sha(branch, token)
        if st_chk != 200 or cur_head != head_sha:
            if att < 2 and st_chk == 200 and cur_head:
                head_sha = cur_head
                time.sleep(1.5)
                continue
            return "skipped", f"{branch}: concurrent update detected; skipped safely"

        q_br = urllib.parse.quote(branch, safe="/")
        st_p, _, resp_p = _gh_req("PATCH", f"/git/refs/heads/{q_br}", token, payload={
            "sha": new_sha,
            "force": True,
        }, retries=2)
        if st_p == 200:
            return "compacted", f"{branch}: compacted {cnt} -> 1 commit ({new_sha[:10]})"
        return "error", f"{branch}: ref update failed (HTTP {st_p}: {resp_p})"

    return "skipped", f"{branch}: retry exhausted"


def ensure_main_heartbeat(token: str, compacted_list: list, force: bool = False) -> tuple[str, str]:
    st, _, _, last_ts = _branch_commit_count_and_head(MAIN_BRANCH, token)
    if st != 200 or last_ts <= 0:
        return "error", f"{MAIN_BRANCH}: failed reading head timestamp (HTTP {st})"
    idle_days = (time.time() - last_ts) / 86400.0
    if not force and idle_days < HEARTBEAT_IDLE_DAYS:
        return "ok", f"{MAIN_BRANCH}: active ({idle_days:.1f}d idle < {HEARTBEAT_IDLE_DAYS}d)"

    st_f, _, f_obj = _gh_req("GET", f"/contents/{urllib.parse.quote(HEARTBEAT_PATH, safe='/')}?ref={MAIN_BRANCH}", token)
    existing_sha = f_obj.get("sha") if st_f == 200 and isinstance(f_obj, dict) else None
    now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    doc = {
        "v": 1,
        "heartbeat_utc": now_utc,
        "prev_idle_days": round(idle_days, 1),
        "compacted_branches": compacted_list,
    }
    raw_b = (json.dumps(doc, indent=2) + "\n").encode("utf-8")
    body = {
        "message": f"chore(longevity): keep scheduled workflows alive ({idle_days:.0f}d idle)",
        "content": base64.b64encode(raw_b).decode("ascii"),
        "branch": MAIN_BRANCH,
    }
    if existing_sha:
        body["sha"] = existing_sha
    st_p, _, resp_p = _gh_req("PUT", f"/contents/{urllib.parse.quote(HEARTBEAT_PATH, safe='/')}", token, payload=body)
    if st_p in (200, 201):
        return "heartbeat", f"{MAIN_BRANCH}: heartbeat committed ({idle_days:.1f}d idle)"
    return "error", f"{MAIN_BRANCH}: heartbeat failed (HTTP {st_p}: {resp_p})"


def reenable_inactive_workflows(token: str) -> tuple[list, list]:
    reenabled = []
    errors = []
    st, _, obj = _gh_req("GET", "/actions/workflows?per_page=100", token)
    if st != 200 or not isinstance(obj, dict):
        errors.append(f"list workflows failed (HTTP {st})")
        return reenabled, errors
    for wf in obj.get("workflows") or []:
        if wf.get("state") == "disabled_inactivity":
            wid = wf.get("id")
            wname = wf.get("name") or wf.get("path") or str(wid)
            st_e, _, _ = _gh_req("PUT", f"/actions/workflows/{wid}/enable", token)
            if st_e in (200, 201, 204):
                reenabled.append(str(wname))
            else:
                errors.append(f"re-enable {wname} failed (HTTP {st_e})")
    return reenabled, errors


def _eval_repo_size_kb(size_kb: int) -> tuple[float, bool, bool]:
    try:
        kb = max(0, int(size_kb or 0))
    except Exception:
        kb = 0
    mb = round(kb / 1024.0, 2)
    return mb, (mb >= float(REPO_SIZE_COMPACT_MB)), (mb >= float(REPO_SIZE_WARN_MB))


def check_repo_size(token: str) -> tuple[float, bool, str | None]:
    st, _, obj = _gh_req("GET", "", token)
    if st != 200 or not isinstance(obj, dict):
        return 0.0, False, None
    mb, aggr, warn = _eval_repo_size_kb(obj.get("size", 0))
    warn_msg = f"حجم المستودع وصل {mb:.1f} MB (الحد الموصى به {REPO_SIZE_WARN_MB} MB)" if warn else None
    return mb, aggr, warn_msg


def _cutoff_date_str(now_ts: float, retention_days: int = RUN_RETENTION_DAYS) -> str:
    dt = datetime.datetime.fromtimestamp(float(now_ts) - (float(retention_days) * 86400.0), tz=datetime.timezone.utc)
    return dt.strftime("%Y-%m-%d")


def _select_expired_runs(runs: list, now_ts: float, retention_days: int = RUN_RETENTION_DAYS, cap: int = MAX_RUN_PRUNES) -> list:
    cutoff = float(now_ts) - (float(retention_days) * 86400.0)
    expired = []
    for r in (runs or []):
        if not isinstance(r, dict):
            continue
        if r.get("status") != "completed":
            continue
        rid = r.get("id")
        if not rid:
            continue
        rts = _parse_iso_utc(r.get("updated_at") or r.get("created_at") or "")
        if rts > 0.0 and rts < cutoff:
            expired.append((rts, int(rid)))
    expired.sort(key=lambda x: x[0])
    return [rid for _, rid in expired[:max(0, int(cap))]]


def prune_old_workflow_runs(token: str) -> tuple[int, str]:
    now_s = time.time()
    cdate = _cutoff_date_str(now_s, RUN_RETENTION_DAYS)
    q_created = urllib.parse.quote(f"<{cdate}", safe="")
    st, _, obj = _gh_req("GET", f"/actions/runs?status=completed&created={q_created}&per_page=100", token)
    if st != 200 or not isinstance(obj, dict):
        return 0, f"skipped(HTTP {st})"
    cand_ids = _select_expired_runs(obj.get("workflow_runs") or [], now_s)
    if not cand_ids:
        return 0, f"clean(0 expired <{cdate})"
    deleted = 0
    for rid in cand_ids:
        st_d, _, _ = _gh_req("DELETE", f"/actions/runs/{rid}", token, retries=2)
        if st_d in (200, 204):
            deleted += 1
        elif st_d == 403:
            return deleted, "skipped(no actions:write scope)"
    return deleted, f"pruned {deleted}/{len(cand_ids)} run(s) <{cdate}"


def main() -> int:
    token = (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "").strip()
    if not token:
        print("[LONGEVITY] ERROR: GITHUB_TOKEN missing.", file=sys.stderr)
        return 1

    force_compact = (os.environ.get("MW_FORCE_COMPACT") or "").strip().lower() in ("1", "true", "yes")
    force_hb = (os.environ.get("MW_FORCE_HEARTBEAT") or "").strip().lower() in ("1", "true", "yes")

    compacted = []
    warnings = []
    errors = []

    repo_mb, aggr_compact, size_warn = check_repo_size(token)
    print(f"[LONGEVITY] repo_size={repo_mb:.2f} MB (compact_trigger={REPO_SIZE_COMPACT_MB}MB, warn={REPO_SIZE_WARN_MB}MB)", flush=True)
    if size_warn:
        warnings.append(size_warn)

    br_threshold = 2 if aggr_compact else COMPACT_THRESHOLD
    for br in DATA_BRANCHES:
        kind, msg = compact_data_branch(br, token, force=force_compact, threshold=br_threshold)
        print(f"[LONGEVITY] {msg}", flush=True)
        if kind == "compacted":
            compacted.append(br)
        elif kind == "error":
            errors.append(msg)

    hb_kind, hb_msg = ensure_main_heartbeat(token, compacted, force=force_hb)
    print(f"[LONGEVITY] {hb_msg}", flush=True)
    if hb_kind == "error":
        errors.append(hb_msg)

    reenabled, wf_errs = reenable_inactive_workflows(token)
    for w in reenabled:
        print(f"[LONGEVITY] Re-enabled inactive workflow: {w}", flush=True)
    errors.extend(wf_errs)

    pruned_runs, prune_msg = prune_old_workflow_runs(token)
    print(f"[LONGEVITY] runs_retention: {prune_msg}", flush=True)

    if compacted or hb_kind == "heartbeat" or reenabled or pruned_runs > 0 or warnings or errors:
        lines = [f"🛡️ <b>MW Repo Longevity v1.2 — صيانة الاستدامة الذاتية ({repo_mb:.1f} MB)</b>"]
        if pruned_runs > 0:
            lines.append(f"🧹 تنظيف سجلات Actions القديمة: <code>{pruned_runs}</code> سجل (&gt;{RUN_RETENTION_DAYS} يوم)")
        if warnings:
            lines.append("⚠️ تنبيهات:\n" + "\n".join(f"• {html.escape(str(w)[:220])}" for w in warnings[:4]))
        if compacted:
            lines.append("🗜️ تسطيح فروع: <code>" + html.escape(", ".join(compacted)) + "</code>")
        if hb_kind == "heartbeat":
            lines.append(f"💓 Heartbeat على <code>{html.escape(MAIN_BRANCH)}</code>: تم منع إيقاف الجداول الزمنية (60 يوم)")
        if reenabled:
            lines.append("♻️ إعادة تفعيل Workflows: <code>" + html.escape(", ".join(reenabled)) + "</code>")
        if errors:
            lines.append("⚠️ أخطاء:\n" + "\n".join(f"• {html.escape(str(e)[:220])}" for e in errors[:6]))
        _send_tg("\n".join(lines))

    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
