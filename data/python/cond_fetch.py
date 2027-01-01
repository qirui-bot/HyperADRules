#!/usr/bin/env python3
# 严格条件 GET 下载器：304 复用正文；200 下载并缓存；失败回退旧正文。
import sys, os, json, gzip, hashlib, time, random
import urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor, as_completed

STATE = "http_state.json"; CACHE = "upstream_cache"
WORKERS = 15; RETRIES = 5; TIMEOUT = 60
UA = {"User-Agent": "HyperADRules/2.0"}

def clean_body_for_hash(text):
    """清洗文本：去除动态头部注释（如 ! Last modified），只保留规则正文用于计算稳定哈希"""
    lines = text.splitlines()
    cleaned = []
    for line in lines:
        s = line.strip()
        if not s:
            continue
        # ABP 注释行 (!) 与元数据头 ([Adblock Plus 2.0])
        if s.startswith('!') or s.startswith('['):
            continue
        # hosts 注释：单独的 # 或 "# " 带空格。
        # 注意：不能泛匹配 startswith('#')，否则会误删元素隐藏规则 (##.ad / #@# / #?#)
        if s == '#' or s.startswith('# '):
            continue
        cleaned.append(s)
    return '\n'.join(cleaned)

def load_state():
    if os.path.exists(STATE):
        try: return json.load(open(STATE, encoding="utf-8"))
        except Exception: pass
    return {"fp": "", "urls": {}}

def bpath(sha): return os.path.join(CACHE, sha + ".gz")
def read_body(sha):
    p = bpath(sha)
    if sha and os.path.exists(p):
        with gzip.open(p, "rt", encoding="utf-8", errors="ignore") as f: return f.read()
    return None
def write_body(sha, text):
    os.makedirs(CACHE, exist_ok=True)
    with gzip.open(bpath(sha), "wt", encoding="utf-8") as f: f.write(text)

def _open(url, headers):
    return urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=TIMEOUT)

def fetch_one(out, url, meta):
    headers = dict(UA)
    if meta.get("etag"): headers["If-None-Match"] = meta["etag"]
    if meta.get("lm"):   headers["If-Modified-Since"] = meta["lm"]
    text = None; newmeta = dict(meta); code = "000"
    for i in range(RETRIES):
        try:
            try:
                r = _open(url, headers)
                et, lm = r.headers.get("ETag"), r.headers.get("Last-Modified")
                body = r.read().decode("utf-8", "ignore"); r.close()
                sha = hashlib.sha256(clean_body_for_hash(body).encode("utf-8", "ignore")).hexdigest()
                newmeta = {"etag": et, "lm": lm, "sha": sha}
                write_body(sha, body); text = body; code = "200"; break
            except urllib.error.HTTPError as e:
                if e.code == 304:
                    text = read_body(meta.get("sha"))
                    if text is not None: code = "200"; break
                    r = _open(url, UA)                      # 冷缓存：无条件重取
                    et, lm = r.headers.get("ETag"), r.headers.get("Last-Modified")
                    body = r.read().decode("utf-8", "ignore"); r.close()
                    sha = hashlib.sha256(clean_body_for_hash(body).encode("utf-8", "ignore")).hexdigest()
                    newmeta = {"etag": et, "lm": lm, "sha": sha}
                    write_body(sha, body); text = body; code = "200"; break
                code = str(e.code); raise
        except Exception as e:
            if i < RETRIES - 1:
                delay = 2 ** i + random.uniform(0, 1)          # 1→2→4→8s + 0~1s 抖动
                if isinstance(e, urllib.error.HTTPError) and e.code in (429, 503):
                    ra = e.headers.get("Retry-After")
                    if ra and ra.isdigit():
                        delay = max(delay, min(int(ra), 60))   # 尊重限流头，封顶 60s
                time.sleep(delay)
            else:
                sys.stderr.write(f"❌ 下载失败 {url}: {e}\n")
                text = read_body(meta.get("sha"))           # 回退旧正文
    ok = text is not None
    with open(out, "w", encoding="utf-8") as f: f.write(text or "")
    # 304 复用成功也记 200，避免 visualize_and_clean 把健康源误判为失效
    with open(out + ".status", "w") as f: f.write("200" if ok else code)
    return url, newmeta, ok

def main():
    tasks = [l.strip().split("|", 1) for l in sys.stdin if l.strip() and "|" in l]
    if not tasks:
        sys.stderr.write("❌ 无任务输入\n"); sys.exit(1)
    st = load_state(); urls = st.get("urls", {})
    os.makedirs("tmp", exist_ok=True)
    res = {}
    with ThreadPoolExecutor(WORKERS) as ex:
        futs = {ex.submit(fetch_one, "tmp/" + out, url, urls.get(url, {})): url for out, url in tasks}
        for f in as_completed(futs):
            url, meta, ok = f.result(); res[url] = (meta, ok)
    new_urls = {url: res[url][0] for _, url in tasks}
    # ===== [照妖镜版] 计算指纹并记录每个 URL/文件的独立哈希 =====
    current_details = {}
    h = hashlib.sha256()
    for _, url in tasks:
        raw_sha = new_urls[url].get("sha")
        current_details[f"URL:{url}"] = raw_sha or "MISSING"
        h.update(url.encode()); h.update(b"\x00")
        h.update((raw_sha or "").encode()); h.update(b"\x00")
    for cfg in ("data/rules/adblock.txt", "data/rules/whitelist.txt",
                "custom_rules_injector.py", "data/script/update-rules.sh"):
        if os.path.exists(cfg):
            content = open(cfg, "rb").read()
            current_details[f"CFG:{cfg}"] = hashlib.sha256(content).hexdigest()
            h.update(content)
    fp = h.hexdigest()
    keep = {m.get("sha") for m in new_urls.values() if m.get("sha")}
    if os.path.isdir(CACHE):                                # 清理无引用正文
        for fn in os.listdir(CACHE):
            if fn.endswith(".gz") and fn[:-3] not in keep:
                try: os.remove(os.path.join(CACHE, fn))
                except OSError: pass
    prev_fp = st.get("fp", "")
    prev_details = st.get("details", {})
    all_ok = all(ok for _, ok in res.values())
    st["urls"] = new_urls; st["fp"] = fp; st["details"] = current_details
    json.dump(st, open(STATE, "w", encoding="utf-8"))
    outputs_exist = all(os.path.exists(p) for p in ("rules.txt", "dns.txt", "allow.txt"))
    # ================= 诊断输出开始 =================
    print(f"\n🔍 [短路诊断] 历史指纹: {prev_fp[:12] if prev_fp else '无(首次运行)'}...")
    print(f"🔍 [短路诊断] 本轮指纹: {fp[:12]}...")
    print(f"🔍 [短路诊断] 全部下载成功(all_ok): {all_ok}")
    print(f"🔍 [短路诊断] 产物文件存在(outputs): {outputs_exist}")
    if prev_fp and fp == prev_fp and all_ok and outputs_exist:
        print("✅ 条件全部满足，准备短路退出 (exit 42)\n")
        sys.stderr.write("上游无变化，短路\n")
        sys.exit(42)
    print("🚧 放弃短路，需要全量构建。原因:")
    if not prev_fp: print("  - 首次运行，无历史指纹")
    if not all_ok: print("  - 有上游源下载失败、超时或未返回校验器")
    if not outputs_exist: print("  - 缺少 rules.txt/dns.txt/allow.txt 产物文件")
    if prev_fp and fp != prev_fp:
        print("  - 指纹变化！🔍 [指纹差异分析] 发现以下项发生了变化：")
        all_keys = set(list(prev_details.keys()) + list(current_details.keys()))
        changed_count = 0
        for k in sorted(all_keys):
            p = prev_details.get(k, "N/A")
            c = current_details.get(k, "N/A")
            if p != c:
                print(f"    ❌ 变化项: {k}")
                print(f"       上次: {p[:16]}...")
                print(f"       本次: {c[:16]}...")
                changed_count += 1
        if changed_count == 0:
            print("    ⚠️ 奇怪：明细没变，但总指纹变了")
    print("")
    # ================= 诊断输出结束 =================
    sys.exit(0)

if __name__ == "__main__":
    main()
