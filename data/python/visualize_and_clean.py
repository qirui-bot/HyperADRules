import os, re, time, gzip, json, asyncio
import dns.resolver
import dns.asyncresolver
from datetime import datetime

# ============ 0. 环境自适应 ============
IS_CI = os.getenv("GITHUB_ACTIONS") == "true"
if os.name == 'nt' and not IS_CI: os.system('')

class C:
    R, G, Y, B, CY, E = ("", "", "", "", "", "") if IS_CI else ("\033[91m", "\033[92m", "\033[93m", "\033[94m", "\033[96m", "\033[0m")
    BOLD = "" if IS_CI else "\033[1m"

log = lambda m, c=C.B: print(f"{c}{m}{C.E}", flush=True)

# ============ 1. 核心配置 ============
FILES = ["rules.txt", "dns.txt", "allow.txt"]
CACHE_FILE = "dns_cache.json.gz"
MAX_WORKERS   = 1000   # 【升级】asyncio 协程并发数（原 ThreadPool 500）
DNS_TIMEOUT   = 3.0    # 单次查询上限
HEARTBEAT_SEC = 10     # 心跳打印间隔
CACHE_ALIVE_DAYS, CACHE_DEAD_DAYS = 30, 7   # 原 7, 3；放宽 TTL 以进一步减少查询量
# 已修正正则：必须转义 ||，否则提取全失败
RE_DOMAIN = re.compile(r'^\|\|([^\^/\s*]+)')

# 新增：顶级域名通配匹配
RE_TLD_WILDCARD = re.compile(r'^\*\.[a-zA-Z]{2,6}$')
RE_IDN_TLD_WILDCARD = re.compile(r'^\*\.xn--[a-zA-Z0-9-]+$')

def is_bad_tld_wildcard(rule: str) -> bool:
    """跳过形如 *.com、*.net、*.xn--xxx 等顶级域名通配，避免大面积误杀。"""
    s = rule.split('!')[0].split('#')[0].strip()
    if not s:
        return False

    # hosts 格式：0.0.0.0 *.com / 127.0.0.1 *.com
    parts = s.split()
    if len(parts) >= 2 and parts[0] in ('0.0.0.0', '127.0.0.1', '::'):
        s = parts[1]

    # 去掉 AdGuard / ABP 前缀
    if s.startswith('@@||'):
        s = s[4:]
    elif s.startswith('||'):
        s = s[2:]
    elif s.startswith('@@'):
        s = s[2:]

    # 去掉修饰符、结尾 ^、路径、端口
    s = s.split('$')[0].strip()
    if s.endswith('^'):
        s = s[:-1]
    s = s.split('/')[0].split(':')[0].strip().lower()

    # 跳过形如 *.com、*.net 等顶级域名通配
    if RE_TLD_WILDCARD.match(s):
        return True
    # 跳过国际化顶级域名通配（如 *.xn--xxx）
    if RE_IDN_TLD_WILDCARD.match(s):
        return True
    return False

# 新增：从形如 ||*.example.com^ / 0.0.0.0 *.example.com 的规则中提取通配符域名 example.com
def extract_wildcard_domain(rule: str):
    s = rule.split('!')[0].split('#')[0].strip()
    if not s:
        return None

    # hosts 格式
    parts = s.split()
    if len(parts) >= 2 and parts[0] in ('0.0.0.0', '127.0.0.1', '::'):
        s = parts[1]

    # 去掉 AdGuard / ABP 前缀
    if s.startswith('@@||'):
        s = s[4:]
    elif s.startswith('||'):
        s = s[2:]
    elif s.startswith('@@'):
        s = s[2:]

    s = s.split('$')[0].strip()
    if s.endswith('^'):
        s = s[:-1]
    s = s.split('/')[0].split(':')[0].strip().lower().rstrip('.')

    if not s.startswith('*.'):
        return None
    wd = s[2:]
    if not wd or '.' not in wd:
        return None
    # 顶级通配（*.com 等）仍然被过滤掉，不参与吸收
    if is_bad_tld_wildcard(rule):
        return None
    return wd

# ============ 1.5 公共异步 DNS 引擎 ============
RESOLVERS = ["1.1.1.1", "8.8.8.8", "9.9.9.9", "208.67.222.222"]

def _make_resolvers():
    """为 asyncio 引擎构建多个独立 resolver，轮转使用以分散查询压力。"""
    rs = []
    for ip in RESOLVERS:
        r = dns.asyncresolver.Resolver(configure=False)
        r.nameservers = [ip]; r.timeout = DNS_TIMEOUT; r.lifetime = DNS_TIMEOUT
        rs.append(r)
    return rs

async def _check_all(domains):
    """
    asyncio 异步批量检查：NXDOMAIN → 真死；超时/SERVFAIL/无应答 → 保守保留。
    语义与原 ThreadPool 版完全一致。
    """
    q = asyncio.Queue()
    for d in domains: q.put_nowait(d)
    total, done = len(domains), 0
    dead = set()

    async def worker(r):
        nonlocal done
        while True:
            try: d = q.get_nowait()
            except asyncio.QueueEmpty: return
            try:
                await r.resolve(d, "A")
            except dns.resolver.NXDOMAIN:
                dead.add(d)     # 唯一死刑，语义与原脚本一致
            except Exception:
                pass            # 超时/SERVFAIL/无应答 → 保守保留
            done += 1

    async def heartbeat():
        while True:
            await asyncio.sleep(HEARTBEAT_SEC)
            log(f"  🔄 进度: {done}/{total} ({done/(total or 1)*100:.1f}%) | 死链: {len(dead)}", C.CY)

    rs = _make_resolvers()
    hb = asyncio.create_task(heartbeat())
    try:
        await asyncio.gather(*[worker(rs[i % len(rs)]) for i in range(MAX_WORKERS)])
    finally:
        hb.cancel()
    return dead
# =============================================

# 上游源映射 (对应 update-rules.sh，自动忽略越界产生的空文件)
UPSTREAM = [
    ("SMAdHosts", "rules001.txt", "拦截"), ("Host 10007", "rules002.txt", "拦截"), ("abclq", "rules003.txt", "拦截"),
    ("adg基础", "rules0.txt", "拦截"), ("adg移动", "rules1.txt", "拦截"), ("adg DNS", "rules2.txt", "拦截"),
    ("HyperADRules", "rules3.txt", "拦截"), ("HyperADRules恶意软件", "rules4.txt", "拦截"), ("adg中文", "rules5.txt", "拦截"),
    ("Natsuki-List", "rules6.txt", "拦截"), ("EasyPrivacy", "rules7.txt", "拦截"), ("去APP下载", "rules8.txt", "拦截"),
    ("Curated Trackers List", "rules9.txt", "拦截"), ("oisd", "rules10.txt", "拦截"), ("秋风", "rules11.txt", "拦截"),
    ("Anti-AD规则", "rules12.txt", "拦截"), ("adblockfilters", "rules13.txt", "拦截"),
    ("xyadguard", "rules14.txt", "拦截"), ("edentwCustom", "rules15.txt", "拦截"),
    ("梦回半仙", "rules16.txt", "拦截"), ("MaoLikeQvQ", "rules17.txt", "拦截"), ("AdVoid.DNS", "rules18.txt", "拦截"), 
    ("AdSuper", "rules19.txt", "拦截"), ("Cats-Team", "rules20.txt", "拦截"), ("混合规则", "rules21.txt", "拦截"), 
    ("uniartisan's Adblock", "rules22.txt", "拦截"), ("ABP Merge Rules", "rules23.txt", "拦截"), 
    ("uniartisan's Privacy", "rules24.txt", "拦截"), ("NEO DEV HOST", "rules25.txt", "拦截"), 
    ("666DNS", "rules26.txt", "拦截"), ("Ad-set-hosts", "rules27.txt", "拦截"), 
    ("CPBL Filters for ABP & uBO", "rules28.txt", "拦截"), ("My Ads Rule", "rules29.txt", "拦截"), 
    ("Privacy Essentials", "rules30.txt", "拦截"), ("DD-AD of easylist", "rules31.txt", "拦截"),
    ("茯苓黑", "rules32.txt", "拦截"), ("HG黑", "rules33.txt", "拦截"),
    ("AG中文白", "allow0.txt", "白名单"), ("AG德语白", "allow1.txt", "白名单"), ("AG土耳其白", "allow2.txt", "白名单"),
    ("AG防跟踪白", "allow3.txt", "白名单"), ("anti-ad白", "allow4.txt", "白名单"), ("Filterlist白", "allow5.txt", "白名单"),
    ("liwenjie白", "allow6.txt", "白名单"), ("ChengJi-e白", "allow7.txt", "白名单"), ("xyadguard白", "allow8.txt", "白名单"),
    ("HyperADRules白", "allow9.txt", "白名单"), ("Ealenn白", "allow10.txt", "白名单"), ("AD886白", "allow11.txt", "白名单"), 
    ("PCDN白", "allow12.txt", "白名单"), ("Curated-Allowed", "allow13.txt", "白名单"), ("茯苓白", "allow14.txt", "白名单"),
    ("HG白", "allow15.txt", "白名单"),
]

# ============ 2. 上游源状态检测 ============
def check_upstream():
    results = []
    for name, file, cat in UPSTREAM:
        path = os.path.join("tmp", file)
        status, reason, lines = "❌", "未生成/崩溃", 0
        if os.path.exists(path):
            size = os.path.getsize(path)
            # FIX(404误报): 优先读取下载阶段记录的真实 HTTP 状态码 <file>.status。
            # 之前用 `if "404" in sample` 做文本匹配，会把「文件头部注释/timestamp
            # 里恰好出现 404 数字」或「域名里含 404（如 404.safedog.cn）」的正常
            # 文件误判为 404 失效——因为 curl -f 已保证真 404 产出的是空文件，
            # 文本匹配对真 404 毫无作用，反而是唯一的误报来源。
            # 现改为：状态码 != 200 → 判失效；否则按文件大小/行数判断。
            st_file = path + ".status"
            http = ""
            if os.path.exists(st_file):
                try:
                    with open(st_file, 'r', encoding='utf-8', errors='ignore') as sf:
                        http = sf.read().strip()
                except Exception:
                    http = ""
            if http and http != "200":
                reason = f"HTTP {http}"
            elif size == 0:
                reason = "空文件(超时)"
            else:
                with open(path, 'r', encoding='utf-8', errors='ignore') as f:
                    lines = sum(1 for _ in f)
                if lines < 5:
                    reason = "内容异常"
                else:
                    status, reason = "✅", "正常抓取"
        results.append((status, cat, name, reason, lines))
    return results

# ============ 3. 域名提取 ============
def extract_domain(rule):
    rule = rule.strip()
    if not rule or rule[0] in '![@#': return None
    m = RE_DOMAIN.match(rule)
    if m and m.group(1):
        d = re.sub(r'[^a-zA-Z0-9.-]', '', m.group(1).split(':')[0])
        if '.' in d: return d
    return None

def load_cache():
    if os.path.exists(CACHE_FILE):
        try:
            with gzip.open(CACHE_FILE, 'rt', encoding='utf-8') as f: return json.load(f)
        except: pass
    return {}

# ============ 4. 主流程 ============
def main():
    t0 = time.time()
    log(f"\n{C.BOLD}{C.CY}🚀 HyperADRules 深度清洗与可视化报告{C.E}\n")

    # [1/3] 上游源状态
    log(f"{C.BOLD}📡 [1/3] 上游源抓取状态检测{C.E}")
    up_res = check_upstream()
    ok_cnt  = sum(1 for r in up_res if r[0] == "✅")
    fail_cnt = sum(1 for r in up_res if r[0] == "❌")
    md_up = ["| 状态 | 类型 | 上游源 | 结果 | 行数 |", "| :--: | :--: | --- | --- | --: |"]
    for st, cat, name, reason, lines in up_res:
        c = C.G if st == "✅" else C.R
        log(f"  {c}{st}{C.E} [{cat}] {name:<12} | {reason:<12} | {lines:>6}")
        md_up.append(f"| {st} | {cat} | {name} | {reason} | `{lines:,}` |")
    log(f"  📊 汇总: {C.G}成功 {ok_cnt}{C.E} / {C.R}失败 {fail_cnt}{C.E} (共 {len(up_res)} 个源)\n")

    # [2/3] 读取 + 提取
    log(f"{C.BOLD}🧹 [2/3] 域名提取与死链清洗{C.E}")
    all_domains, file_data = set(), {}
    for fp in FILES:
        if not os.path.exists(fp): continue
        with open(fp, 'r', encoding='utf-8') as f: lines = f.readlines()
        hdr, rules, r_map, u_doms = [], [], {}, set()
        for line in lines:
            s = line.strip()
            (hdr if not s or s[0] in '![' else rules).append(line)
        for r in rules:
            d = extract_domain(r)
            if d:
                r_map[r.strip()] = d
                u_doms.add(d)
        file_data[fp] = {'hdr': hdr, 'rules': rules, 'map': r_map, 'orig': len(rules)}
        all_domains |= u_doms
    log(f"  📖 提取完成，共 {len(all_domains)} 个唯一域名")

    # ⬇️ 新增：空输入守卫
    if not all_domains:
        log("❌ 未提取到任何域名，疑似上游全部失败；保留旧产物与缓存，终止本轮", C.R)
        raise SystemExit(1)

    cache, now, to_check = load_cache(), datetime.now(), set()

    # 【修复】裁剪缓存：只保留当前规则中仍存在的域名，防止缓存无限膨胀
    # 缓存条目数从此 ≤ 当前规则唯一域名数，有上界、不再累积；
    # 消失的域名直接丢弃，将来若再出现就重新查一次，代价极小。
    _before = len(cache)
    cache = {d: v for d, v in cache.items() if d in all_domains}
    log(f"  🧹 缓存裁剪: {_before} → {len(cache)}（清除 {_before - len(cache)} 个已不在规则中的陈旧域名）")

    for d in all_domains:
        if d in cache:
            try:
                days = (now - datetime.fromtimestamp(cache[d]['time'])).days
                if (cache[d]['alive'] and days < CACHE_ALIVE_DAYS) or \
                   (not cache[d]['alive'] and days < CACHE_DEAD_DAYS): continue
            except: pass
        to_check.add(d)
    log(f"  💾 缓存命中 {len(all_domains)-len(to_check)}，需查询 {len(to_check)}")
    if len(to_check) > 50000:
        log(f"  ⚠️ 需查询量巨大（多半是首次运行无缓存），耗时较长属正常...", C.Y)

    # DNS 并发（asyncio 异步版）
    dead_set = set()
    if to_check:
        t_dns = time.time()
        dead_set = asyncio.run(_check_all(to_check))
        for d in to_check:
            cache[d] = {'alive': d not in dead_set, 'time': now.timestamp()}
        log(f"  ✅ DNS 检查完成，耗时 {time.time()-t_dns:.0f}s，发现 {len(dead_set)} 个死链", C.G)

    # 【修复】无论本次是否有新查询，都写回裁剪后的缓存
    # （原先该保存逻辑嵌在 `if to_check:` 内部，导致无新查询时裁剪结果不会落盘）
    try:
        with gzip.open(CACHE_FILE, 'wt', encoding='utf-8') as f:
            json.dump(cache, f, separators=(',', ':'))
    except Exception as e:
        log(f"  ⚠️ 保存缓存失败: {e}", C.Y)

    # 去重 + 重写
    t_orig = t_dead = t_dup = t_wild = t_final = 0
    for fp, data in file_data.items():
        seen, clean, dead, dup, wild = set(), [], 0, 0, 0

        # 新增：收集本文件内所有通配符域名，用于子域吸收
        wildcards = set()
        for r in data['rules']:
            wd = extract_wildcard_domain(r)
            if wd:
                wildcards.add(wd)

        # 新增：判断某个域名是否被本文件内的通配符覆盖（仅覆盖子域，不覆盖裸域）
        def is_wildcard_covered(domain):
            parts = domain.split('.')
            for i in range(1, len(parts)):
                if '.'.join(parts[i:]) in wildcards:
                    return True
            return False

        for r in data['rules']:
            s = r.strip()
            # 跳过形如 *.com、*.net 等顶级域名通配（会造成大面积误杀）
            if is_bad_tld_wildcard(s):
                continue
            if s in data['map'] and data['map'][s] in dead_set:
                dead += 1; continue

            # 新增：该规则对应域名若已被本文件内通配符吸收，则跳过（白名单 @@ 例外保留）
            d = data['map'].get(s)
            if d and not s.startswith('@@') and is_wildcard_covered(d):
                wild += 1; continue

            if s not in seen:
                clean.append(r); seen.add(s)
            else:
                dup += 1
        for i, h in enumerate(data['hdr']):
            if h.startswith("! Total count:"):
                data['hdr'][i] = f"! Total count: {len(clean)}\n"; break
        with open(fp, 'w', encoding='utf-8') as f:
            f.writelines(data['hdr']); f.writelines(clean)
        t_orig += data['orig']; t_dead += dead; t_dup += dup; t_wild += wild; t_final += len(clean)

    # [3/3] 报告
    size = os.path.getsize("rules.txt") if os.path.exists("rules.txt") else 0
    size_str = f"{size/1024:.1f} KB" if size < 1048576 else f"{size/1048576:.2f} MB"
    log(f"\n{C.BOLD}📊 [3/3] 数据漏斗体检报告{C.E}")
    print(f" ├─ 原始规则总数:   {t_orig:,}", flush=True)
    print(f" ├─ 死链剔除(无效): {C.R}{t_dead:,}{C.E}", flush=True)
    print(f" ├─ 规则去重剔除:   {C.Y}{t_dup:,}{C.E}", flush=True)
    print(f" ├─ 通配符吸收子域: {C.CY}{t_wild:,}{C.E}", flush=True)
    print(f" ├─ {C.G}最终保留规则: {C.BOLD}{t_final:,}{C.E}", flush=True)
    print(f" ├─ 📦 文件大小:    {C.CY}{size_str}{C.E}", flush=True)
    print(f" └─ ⏱️  总耗时:      {C.Y}{time.time()-t0:.1f} 秒{C.E}\n", flush=True)

    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], 'a', encoding='utf-8') as f:
            f.write(f"### 📡 上游源抓取状态\n**汇总**: ✅ `{ok_cnt}` / ❌ `{fail_cnt}` (共 `{len(up_res)}`)\n\n" + "\n".join(md_up) + "\n\n")
            f.write(f"### 📊 规则清洗体检报告\n| 项目 | 数量 |\n| --- | --- |\n")
            f.write(f"| 📥 原始总数 | `{t_orig:,}` |\n| 💀 死链清除 | `{t_dead:,}` |\n| 🔄 去重剔除 | `{t_dup:,}` |\n| 🌐 通配符吸收 | `{t_wild:,}` |\n| ✅ 最终保留 | `{t_final:,}` |\n| 📦 文件大小 | `{size_str}` |\n\n")
        log(f"{C.G}✅ 已生成 GitHub Actions Summary 报告！{C.E}", C.G)

if __name__ == "__main__":
    main()
