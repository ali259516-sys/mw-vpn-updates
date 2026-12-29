#!/usr/bin/env python3
"""
Safe Cloudflare Worker code-only deployer for mw-ctrl-mirror:
- Uploads ONLY script content via PUT /content with metadata={"main_module": ...}
  (preserves all KV bindings & Secrets untouched)
- Backs up live worker via GET /content/v2 (fallback GET /scripts/<name>)
- Verifies bindings before & after deploy
- Tests live /health and /adshield.bin.gz (GZIP signature + byte size)
"""
from __future__ import annotations
from pathlib import Path
import getpass
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
import uuid

CF_API_BASE = "https://api.cloudflare.com/client/v4"
WORKER_NAME = (os.environ.get("MW_WORKER_NAME") or "mw-ctrl-mirror").strip()
WORKER_FILE = Path.home() / "MW_CLOUD_WORKERS/mw-ctrl-mirror/worker.js"
MIRROR_PUBLIC = (os.environ.get("MW_MIRROR_PUBLIC") or "https://mw-ctrl-mirror.ali259516.workers.dev").strip().rstrip("/")


def cf_request(path: str, token: str, method: str = "GET", body: bytes | None = None, extra_headers: dict | None = None):
    hdrs = {
        "Authorization": f"Bearer {token}",
        "User-Agent": "MW-MirrorDeploy/1.2",
    }
    if extra_headers:
        hdrs.update(extra_headers)
    req = urllib.request.Request(CF_API_BASE + path, data=body, headers=hdrs, method=method)
    with urllib.request.urlopen(req, timeout=25) as r:
        return r.status, dict(r.headers), r.read()


def detect_account_id(token: str) -> str:
    _, _, raw = cf_request("/accounts?per_page=10", token, method="GET")
    res = json.loads(raw.decode("utf-8", "ignore"))
    accts = res.get("result") or []
    if not accts:
        return ""
    if len(accts) == 1:
        print(f"[✓] الحساب: {accts[0].get('name', '?')} ({accts[0]['id'][:8]}...)")
        return accts[0]["id"]
    print("[i] تم العثور على أكثر من حساب Cloudflare:")
    for idx, a in enumerate(accts, 1):
        print(f"  {idx}) {a.get('name', '?')} ({a['id']})")
    ch = input("اختر رقم الحساب [1]: ").strip()
    i = int(ch) - 1 if ch.isdigit() and 1 <= int(ch) <= len(accts) else 0
    return accts[i]["id"]


def probe_live(url: str, expect_gzip: bool = False):
    hdrs = {"User-Agent": "MW-MirrorDeploy/1.2"}
    if expect_gzip:
        hdrs["Range"] = "bytes=0-63"
    req = urllib.request.Request(url, headers=hdrs, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            body = r.read(128)
            hl = {k.lower(): v for k, v in r.headers.items()}
            return r.status, hl, body
    except urllib.error.HTTPError as e:
        try:
            body = e.read(128)
        except Exception:
            body = b""
        return e.code, {}, body
    except Exception as e:
        return 0, {}, str(e).encode("utf-8", "ignore")


def extract_size(hl: dict) -> str:
    cr = hl.get("content-range", "")
    if "/" in cr:
        tot = cr.rsplit("/", 1)[-1].strip()
        if tot.isdigit():
            return tot
    return hl.get("content-length", "?")


def fetch_live_backup_and_module(acct_id: str, token: str) -> str:
    main_mod = "worker.js"
    for ep in (
        f"/accounts/{acct_id}/workers/scripts/{WORKER_NAME}/content/v2",
        f"/accounts/{acct_id}/workers/scripts/{WORKER_NAME}",
    ):
        try:
            _, chdrs, live_raw = cf_request(ep, token, method="GET")
            chl = {k.lower(): v for k, v in chdrs.items()}
            hdr_mod = (chl.get("cf-worker-main-module-part") or "").strip()
            if hdr_mod and (hdr_mod.endswith(".js") or hdr_mod.endswith(".mjs")):
                main_mod = hdr_mod
            else:
                for m_cand in re.findall(rb'Content-Disposition:[^\r\n]*(?:name|filename)="([^"]+)"', live_raw, re.I):
                    cand = m_cand.decode("utf-8", "ignore").strip()
                    if cand.endswith(".js") or cand.endswith(".mjs"):
                        main_mod = cand
                        break
            live_bak = WORKER_FILE.parent / f"worker_cf_live_bak_{time.strftime('%Y%m%d_%H%M%S')}.txt"
            live_bak.write_bytes(live_raw)
            print(f"[✓] تم حفظ نسخة احتياطية من الحي ({live_bak.name}) | main_module={main_mod}")
            return main_mod
        except Exception:
            continue
    print(f"[i] متابعة باستخدام main_module={main_mod}")
    return main_mod


def main() -> int:
    if not WORKER_FILE.is_file():
        print(f"[ERROR] الملف غير موجود: {WORKER_FILE}")
        return 1

    js_bytes = WORKER_FILE.read_bytes()
    if b"adshield.bin.gz" not in js_bytes or b"export default" not in js_bytes:
        print("[ERROR] ملف worker.js المحلي غير محدّث (ينقصه adshield.bin.gz أو export default).")
        return 1

    token = (os.environ.get("CLOUDFLARE_API_TOKEN") or os.environ.get("CF_API_TOKEN") or "").strip()
    if not token:
        token = getpass.getpass("أدخل Cloudflare API Token (مخفي — Workers Scripts:Edit): ").strip()
    if not token:
        print("[!] تم الإلغاء.")
        return 1

    acct_id = (os.environ.get("CLOUDFLARE_ACCOUNT_ID") or os.environ.get("CF_ACCOUNT_ID") or "").strip()
    if not acct_id:
        try:
            acct_id = detect_account_id(token)
        except urllib.error.HTTPError as e:
            print(f"[!] تعذّر جلب الحساب تلقائياً (HTTP {e.code}): {e.read().decode('utf-8','ignore')[:180]}")
        except Exception as e:
            print(f"[!] خطأ شبكة أثناء جلب الحساب: {e}")
    if not acct_id:
        acct_id = input("أدخل Cloudflare Account ID (32 خانة Hex): ").strip()
    if not acct_id:
        print("[!] Account ID فارغ.")
        return 1

    # 1) فحص الإعدادات قبل الرفع (حفظ أسماء الـ Bindings/Secrets)
    try:
        _, _, raw_before = cf_request(f"/accounts/{acct_id}/workers/scripts/{WORKER_NAME}/settings", token)
        before_obj = json.loads(raw_before.decode("utf-8", "ignore")).get("result") or {}
        before_bindings = sorted(b.get("name", "") for b in (before_obj.get("bindings") or []))
        print(f"[✓] قبل الرفع: Bindings/Secrets سليمة ({len(before_bindings)}): {', '.join(before_bindings)}")
    except urllib.error.HTTPError as e:
        print(f"[✗] فشل قراءة settings (HTTP {e.code}): {e.read().decode('utf-8','ignore')[:220]}")
        return 1
    except Exception as e:
        print(f"[✗] خطأ شبكة أثناء قراءة settings: {e}")
        return 1

    # 2) استخراج اسم الـ main_module الفعلي وأخذ نسخة احتياطية من الكود الحي
    main_mod = fetch_live_backup_and_module(acct_id, token)

    # 3) رفع الكود فقط عبر /content مع metadata={"main_module": main_mod} (بدون المساس بالـ Bindings/Secrets)
    boundary = "----MWMirrorBoundary" + uuid.uuid4().hex
    meta_bytes = json.dumps({"main_module": main_mod}).encode("utf-8")
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="metadata"\r\n'
        f"Content-Type: application/json\r\n\r\n"
    ).encode("utf-8") + meta_bytes + (
        f"\r\n--{boundary}\r\n"
        f'Content-Disposition: form-data; name="{main_mod}"; filename="{main_mod}"\r\n'
        f"Content-Type: application/javascript+module\r\n\r\n"
    ).encode("utf-8") + js_bytes + f"\r\n--{boundary}--\r\n".encode("utf-8")

    try:
        st, _, put_raw = cf_request(
            f"/accounts/{acct_id}/workers/scripts/{WORKER_NAME}/content",
            token,
            method="PUT",
            body=body,
            extra_headers={
                "Content-Type": f"multipart/form-data; boundary={boundary}",
                "CF-WORKER-MAIN-MODULE-PART": main_mod,
            },
        )
        put_res = json.loads(put_raw.decode("utf-8", "ignore"))
        if not put_res.get("success"):
            print(f"[✗] رد غير متوقع من Cloudflare: {put_res}")
            return 1
        # MW_MIRROR_DEPLOY_ETAG_V13
        _vm = re.search(rb'WORKER_VER\s*=\s*["\']([^"\']+)["\']', js_bytes)
        _v_str = _vm.group(1).decode("ascii", "ignore") if _vm else "4.x"
        print(f"[✓] تم رفع {WORKER_NAME} v{_v_str} بنجاح (HTTP {st}, {len(js_bytes)} B)")
    except urllib.error.HTTPError as e:
        print(f"[✗] فشل الرفع (HTTP {e.code}): {e.read().decode('utf-8','ignore')[:260]}")
        return 1
    except Exception as e:
        print(f"[✗] خطأ شبكة أثناء الرفع: {e}")
        return 1

    # 4) التحقق بعد الرفع من سلامة كل الـ Bindings و Secrets
    try:
        _, _, raw_after = cf_request(f"/accounts/{acct_id}/workers/scripts/{WORKER_NAME}/settings", token)
        after_obj = json.loads(raw_after.decode("utf-8", "ignore")).get("result") or {}
        after_bindings = sorted(b.get("name", "") for b in (after_obj.get("bindings") or []))
        if after_bindings == before_bindings:
            print(f"[✓] التحقق بعد الرفع ناجح 100%: كافة الـ KV و Secrets سليمة ({len(after_bindings)} عنصر).")
        else:
            print(f"[!] تنبيه اختلاف Bindings: before={before_bindings} after={after_bindings}")
    except Exception as e:
        print(f"[!] تم الرفع لكن تعذّر فحص settings بعده: {e}")

    # 5) فحص حي بعد ثانيتين
    time.sleep(2)
    print("\n[✓] فحص حي لمرآة Cloudflare بعد الترقية:")
    st_h, _, b_h = probe_live(f"{MIRROR_PUBLIC}/health", expect_gzip=False)
    print(f"  • /health          -> HTTP {st_h} | {b_h.decode('utf-8','ignore').strip()}")
    st_g, hl_g, b_g = probe_live(f"{MIRROR_PUBLIC}/adshield.bin.gz?nocache=1", expect_gzip=True)
    ok_gz = (b_g[:2] == b"\x1f\x8b")
    print(f"  • /adshield.bin.gz -> HTTP {st_g} | Size={extract_size(hl_g)} B | Source={hl_g.get('x-mw-source','?')} | GZIP={'✓' if ok_gz else '✗'}")
    st_u, hl_u, _ = probe_live(f"{MIRROR_PUBLIC}/update.json", expect_gzip=False)
    etag_u = (hl_u.get("etag") or "").strip()
    st_304 = 0
    if st_u == 200 and etag_u:
        try:
            _req304 = urllib.request.Request(f"{MIRROR_PUBLIC}/update.json", headers={"User-Agent": "MW-MirrorDeploy/1.3", "If-None-Match": etag_u})
            with urllib.request.urlopen(_req304, timeout=15) as _r304:
                st_304 = _r304.status
        except urllib.error.HTTPError as _e304:
            st_304 = _e304.code
        except Exception:
            st_304 = 0
    print(f"  • /update.json     -> HTTP {st_u} | ETag={etag_u or '-'} | If-None-Match -> HTTP {st_304} ({'✓' if st_304 == 304 else '!'})")
    return 0 if (st_h == 200 and st_g in (200, 206) and ok_gz) else 1


if __name__ == "__main__":
    sys.exit(main())
