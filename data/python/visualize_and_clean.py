import os, re, time, gzip, json, asyncio, shutil
import zlib  # 【方案E】TTL 确定性抖动
import multiprocessing  # 【新增】多进程支持
from concurrent.futures import ProcessPoolExecutor  # 【新增】进程池执行器
import dns.resolver
import dns.asyncresolver
from datetime import datetime, timezone, timedelta

# ============ 0. 环境自适应 ============
IS_CI = os.getenv("GITHUB_ACTIONS") == "true"
if os.name == 'nt' and not IS_CI:
    os.system('')


class C:
    R, G, Y, B, CY, E = (
        ("", "", "", "", "", "") if IS_CI else
        ("\033[91m", "\033[92m", "\033[93m", "\033[94m", "\033[96m", "\033[0m")
    )
    BOLD = "" if IS_CI else "\033[1m"


log = lambda m, c=C.B: print(f"{c}{m}{C.E}", flush=True)

# ============ 1. 核心配置 ============
FILES = ["rules.txt", "dns.txt", "allow.txt"]
CACHE_FILE = "dns_cache.json.gz"
README_FILE = "README.md"
HEARTBEAT_FILE = "heartbeat.txt"

MAX_WORKERS = 1000        # 【升级】asyncio 协程并发数（原 ThreadPool 500）
DNS_TIMEOUT = 3.0         # 单次查询上限
HEARTBEAT_SEC = 10        # 心跳打印间隔
CACHE_ALIVE_DAYS, CACHE_DEAD_DAYS = 7, 3   # 恢复 7, 3；收紧 TTL 以加大查询量

# 已修正正则：必须转义 ||，否则提取全失败
RE_DOMAIN = re.compile(r'^\|\|([^^/\s*]+)')

# 新增：顶级域名通配匹配
RE_TLD_WILDCARD = re.compile(r'^\*\.[a-zA-Z]{2,6}$')
RE_IDN_TLD_WILDCARD = re.compile(r'^\*\.xn--[a-zA-Z0-9\-]+$')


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


# ============ 1.5 公共异步 DNS 引擎（国际初查 + CN/国际复核，多引擎分摊） ============
# 只用无过滤公共 DNS，避免 AdGuard/Quad9 安全端点等把广告域解析成 NXDOMAIN 造成误判。
# 用 16 个国际 + 9 个 CN 引擎分摊 1000 并发的负载，而不是降并发。
INTL_RESOLVERS = [
    "1.1.1.1", "1.0.0.1",                 # Cloudflare
    "8.8.8.8", "8.8.4.4",                 # Google
    "9.9.9.10", "149.112.112.10",         # Quad9 无过滤端点
    "208.67.222.222", "208.67.220.220",   # OpenDNS
    "4.2.2.1", "4.2.2.2",                 # Level3
    "64.6.64.6", "64.6.65.6",             # Verisign
    "185.222.222.222", "45.11.45.11",     # DNS.SB
    "77.88.8.8", "77.88.8.1",             # Yandex
]

CN_RESOLVERS = [
    "223.5.5.5", "223.6.6.6",             # AliDNS
    "119.29.29.29", "119.28.28.28",       # DNSPod
    "180.76.76.76",                       # Baidu
    "114.114.114.114", "114.114.115.115", # 114DNS
    "1.2.4.8",                            # CNNIC
    "182.254.116.116",                    # DNSPod
]


def _make_resolvers(ips):
    """为 asyncio 引擎构建多个独立 resolver，轮转使用以分散查询压力。"""
    rs = []
    for ip in ips:
        r = dns.asyncresolver.Resolver(configure=False)
        r.nameservers = [ip]
        r.timeout = DNS_TIMEOUT
        r.lifetime = DNS_TIMEOUT
        rs.append(r)
    return rs


async def _query_status(r, d):
    try:
        await r.resolve(d, "A")
        return "alive"       # NOERROR 有应答
    except dns.resolver.NXDOMAIN:
        return "nx"          # 仅记嫌疑
    except dns.resolver.NoAnswer:
        return "alive"       # NOERROR 空应答 = 存活
    except Exception:
        return "unknown"     # 超时/SERVFAIL → 保守保留


async def _check_all(domains, workers=MAX_WORKERS):
    """
    asyncio 异步批量检查：
      阶段1 用国际池初查，NXDOMAIN 只记嫌疑（不立即判死）；
      阶段2 用 CN + 另一个国际引擎复核，全票 NXDOMAIN 才判死；
      超时/SERVFAIL/无应答任一"非 nx" → 保守保留（0 误杀）。
    与旧版语义完全一致（唯一死刑：两个独立引擎都确认 NXDOMAIN）。
    """
    total, done = len(domains), 0
    intl = _make_resolvers(INTL_RESOLVERS)
    cn = _make_resolvers(CN_RESOLVERS)
    suspects, suspect_src = [], {}

    # 阶段1：国际池初查，NXDOMAIN 只记嫌疑
    q = asyncio.Queue()
    for d in domains:
        q.put_nowait(d)

    async def worker(i):
        nonlocal done
        r = intl[i % len(intl)]
        while True:
            try:
                d = q.get_nowait()
            except asyncio.QueueEmpty:
                return
            if await _query_status(r, d) == "nx":
                suspects.append(d)
                suspect_src[d] = i % len(intl)
            done += 1

    async def heartbeat():
        while True:
            await asyncio.sleep(HEARTBEAT_SEC)
            log(f"  🔄 [初查] {done}/{total} ({done/(total or 1)*100:.1f}%) | 嫌疑: {len(suspects)}", C.CY)

    hb = asyncio.create_task(heartbeat())
    try:
        await asyncio.gather(*[worker(i) for i in range(workers)])   # 保持 1000
    finally:
        hb.cancel()

    # 阶段2：CN + 另一个国际复核，全票 NXDOMAIN 才判死
    dead, cdone = set(), 0
    if suspects:
        log(f"  🔍 [复核] {len(suspects)} 个嫌疑域名（CN + 另一国际）...", C.CY)
        q2 = asyncio.Queue()
        for d in suspects:
            q2.put_nowait(d)

        async def cworker(i):
            nonlocal cdone
            r_cn = cn[i % len(cn)]
            while True:
                try:
                    d = q2.get_nowait()
                except asyncio.QueueEmpty:
                    return
                r_intl = intl[(suspect_src.get(d, 0) + 1) % len(intl)]   # 换一个国际引擎
                a = await _query_status(r_cn, d)
                b = await _query_status(r_intl, d)
                if a == "nx" and b == "nx":
                    dead.add(d)                  # 任一 alive/unknown 保留
                cdone += 1

        async def cheartbeat():
            while True:
                await asyncio.sleep(HEARTBEAT_SEC)
                log(f"  🔍 [复核] {cdone}/{len(suspects)} | 判死: {len(dead)}", C.CY)

        hb2 = asyncio.create_task(cheartbeat())
        try:
            await asyncio.gather(*[cworker(i) for i in range(min(workers, len(suspects)))])
        finally:
            hb2.cancel()

    return dead


def _check_shard(args):
    """【新增】子进程 worker：独立事件循环跑一个分片，吃满多核。
    fork 子进程退出走 os._exit，不会触发 tqdm.py 影子模块注册的 atexit 深度去重钩子。"""
    shard, workers = args
    return asyncio.run(_check_all(shard, workers))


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
    ("666规则", "rules26.txt", "拦截"), ("Ad-set-hosts", "rules27.txt", "拦截"),
    ("CPBL Filters for ABP & uBO", "rules28.txt", "拦截"), ("My Ads Rule", "rules29.txt", "拦截"),
    ("Privacy Essentials", "rules30.txt", "拦截"), ("DD-AD of easylist", "rules31.txt", "拦截"),
    ("茯苓黑", "rules32.txt", "拦截"), ("HG黑", "rules33.txt", "拦截"),
    ("AG中文白", "allow0.txt", "白名单"), ("AG德语白", "allow1.txt", "白名单"), ("AG土耳其白", "allow2.txt", "白名单"),
    ("AG防跟踪白", "allow3.txt", "白名单"), ("anti-ad白", "allow4.txt", "白名单"), ("Filterlist白", "allow5.txt", "白名单"),
    ("liwenjie白", "allow6.txt", "白名单"), ("666白", "allow7.txt", "白名单"), ("xyadguard白", "allow8.txt", "白名单"),
    ("HyperADRules白", "allow9.txt", "白名单"), ("Ealenn白", "allow10.txt", "白名单"), ("Logic769白", "allow11.txt", "白名单"),
    ("PCDN白", "allow12.txt", "白名单"), ("Curated-Allowed", "allow13.txt", "白名单"), ("茯苓白", "allow14.txt", "白名单"),
    ("HG白", "allow15.txt", "白名单"), ("UltramanTigaMultiType白", "allow16.txt", "白名单"),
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
    if not rule or rule[0] in '![@#':
        return None

    m = RE_DOMAIN.match(rule)
    if m and m.group(1):
        d = re.sub(r'[^a-zA-Z0-9.-]', '', m.group(1).split(':')[0])
        if '.' in d:
            return d

    return None


def load_cache():
    if os.path.exists(CACHE_FILE):
        try:
            with gzip.open(CACHE_FILE, 'rt', encoding='utf-8') as f:
                return json.load(f)
        except Exception:
            pass
    return {}


# ============ 3.5 低内存文件扫描辅助函数 ============
def collect_file_info(fp):
    """第一遍流式扫描：只提取头部、域名映射、通配符集合和原始规则数。

    【最小化优化】
    - 不再使用 f.readlines() 保存完整规则列表。
    - 仅保留少量头部行 hdr，以及后续 DNS/去重必需的 map / wildcards。
    """
    hdr = []
    r_map = {}
    wildcards = set()
    u_doms = set()
    orig = 0

    with open(fp, 'r', encoding='utf-8') as f:
        for line in f:
            s = line.strip()

            # 头部/注释/空行：保留少量头部行用于最终重写
            if not s or s[0] in '![':
                hdr.append(line)
                continue

            # 规则行计数（等价于原 len(rules)）
            orig += 1

            # 收集通配符域名，用于后续子域吸收
            wd = extract_wildcard_domain(line)
            if wd:
                wildcards.add(wd)

            # 提取可 DNS 检查的域名
            d = extract_domain(line)
            if d:
                r_map[s] = d
                u_doms.add(d)

    return {
        'hdr': hdr,
        'map': r_map,
        'wildcards': wildcards,
        'orig': orig,
    }, u_doms


def clean_and_write_file(fp, data, dead_set):
    """第二遍流式扫描：根据 DNS 结果、通配符吸收、去重规则重写文件。

    【最小化优化】
    - 不再把 clean 规则列表全部保存在内存中。
    - 先将清理后的规则写入临时 clean 文件。
    - 再将头部 + clean 文件合并写入最终临时文件。
    - 最后 os.replace() 原子替换原文件。
    """
    clean_tmp = fp + ".clean.tmp"
    final_tmp = fp + ".tmp"

    seen = set()
    dead = 0
    dup = 0
    wild = 0
    final_count = 0

    wildcards = data['wildcards']
    r_map = data['map']

    # 判断某个域名是否被本文件内的通配符覆盖（仅覆盖子域，不覆盖裸域）
    def is_wildcard_covered(domain):
        parts = domain.split('.')
        for i in range(1, len(parts)):
            if '.'.join(parts[i:]) in wildcards:
                return True
        return False

    # 第一遍清洗：写入仅包含规则体的临时文件
    with open(fp, 'r', encoding='utf-8') as fin, \
         open(clean_tmp, 'w', encoding='utf-8') as fout:
        for line in fin:
            s = line.strip()

            # 跳过头部/注释/空行，稍后统一从 data['hdr'] 写回
            if not s or s[0] in '![':
                continue

            # 跳过形如 *.com、*.net 等顶级域名通配（会造成大面积误杀）
            if is_bad_tld_wildcard(s):
                continue

            # 死链剔除
            if s in r_map and r_map[s] in dead_set:
                dead += 1
                continue

            # 通配符吸收子域（白名单 @@ 例外保留）
            d = r_map.get(s)
            if d and not s.startswith('@@') and is_wildcard_covered(d):
                wild += 1
                continue

            # 去重
            if s not in seen:
                fout.write(line)
                seen.add(s)
                final_count += 1
            else:
                dup += 1

    # 更新头部 ! Total count（头部通常很小，可安全保存在内存中）
    hdr = data['hdr']
    for i, h in enumerate(hdr):
        if h.startswith("! Total count:"):
            hdr[i] = f"! Total count: {final_count}\n"
            break

    # 合并头部 + 清洗后的规则体，写入最终临时文件
    with open(final_tmp, 'w', encoding='utf-8') as fout:
        for h in hdr:
            fout.write(h)

        with open(clean_tmp, 'r', encoding='utf-8') as fin_clean:
            shutil.copyfileobj(fin_clean, fout)

    # 原子替换，避免中途异常导致原文件损坏
    os.replace(final_tmp, fp)

    # 清理中间临时文件
    try:
        os.remove(clean_tmp)
    except OSError:
        pass

    return dead, dup, wild, final_count


# 【新增】全局死链集合，用于 fork 子进程零开销读取（避免大对象 IPC 序列化报错）
_GLOBAL_DEAD_SET = set()


def _clean_shard(args):
    """【新增】子进程 worker：处理单个文件的清洗。
    提升为模块级函数以支持 pickle；利用 fork COW 机制直接读取全局 _GLOBAL_DEAD_SET，
    避免跨进程序列化大对象。"""
    fp, data = args
    return clean_and_write_file(fp, data, _GLOBAL_DEAD_SET)


def update_readme_and_heartbeat(final_counts):
    """替代原 data/script/clean-readme.sh。

    功能：
    1. 更新 heartbeat.txt；
    2. 更新 README.md 中的更新时间、拦截规则数量、DNS拦截规则数量、白名单规则数量。
    """
    tz_utc8 = timezone(timedelta(hours=8))

    # 1. 更新 heartbeat.txt（与 Workflow 中格式保持一致）
    heartbeat_time = datetime.now(tz_utc8).strftime("%Y-%m-%d %H:%M:%S %Z")
    try:
        with open(HEARTBEAT_FILE, 'w', encoding='utf-8') as f:
            f.write(f"Last heartbeat (Beijing Time): {heartbeat_time}\n")
        log(f"💓 已更新 {HEARTBEAT_FILE}: {heartbeat_time}", C.G)
    except Exception as e:
        log(f"⚠️ 更新 heartbeat.txt 失败: {e}", C.Y)

    # 2. 更新 README.md
    if not os.path.exists(README_FILE):
        log(f"⚠️ 未找到 {README_FILE}，跳过 README 更新。", C.Y)
        return

    num_rules = final_counts.get("rules.txt", 0)
    num_dns = final_counts.get("dns.txt", 0)
    num_allow = final_counts.get("allow.txt", 0)
    readme_time = datetime.now(tz_utc8).strftime("%Y-%m-%d %H:%M:%S")

    with open(README_FILE, 'r', encoding='utf-8') as f:
        text = f.read()

    original = text

    # 等价于原 clean-readme.sh 的 sed 行替换
    text = re.sub(
        r'^更新时间:.*$',
        f'更新时间: {readme_time} （北京时间）',
        text,
        flags=re.MULTILINE
    )
    text = re.sub(
        r'^拦截规则数量:.*$',
        f'拦截规则数量: {num_rules}',
        text,
        flags=re.MULTILINE
    )
    text = re.sub(
        r'^DNS拦截规则数量:.*$',
        f'DNS拦截规则数量: {num_dns}',
        text,
        flags=re.MULTILINE
    )
    text = re.sub(
        r'^白名单规则数量:.*$',
        f'白名单规则数量: {num_allow}',
        text,
        flags=re.MULTILINE
    )

    if text != original:
        with open(README_FILE, 'w', encoding='utf-8') as f:
            f.write(text)
        log(f"📝 已更新 {README_FILE} 规则数量：rules={num_rules:,}, dns={num_dns:,}, allow={num_allow:,}", C.G)
    else:
        log(f"⚠️ 未在 {README_FILE} 中匹配到预期统计行，跳过更新。", C.Y)


# ============ 4. 主流程 ============
def main():
    t0 = time.time()
    log(f"\n{C.BOLD}{C.CY}🚀 HyperADRules 深度清洗与可视化报告{C.E}\n")

    # [1/3] 上游源状态
    log(f"{C.BOLD}📡 [1/3] 上游源抓取状态检测{C.E}")
    up_res = check_upstream()
    ok_cnt = sum(1 for r in up_res if r[0] == "✅")
    fail_cnt = sum(1 for r in up_res if r[0] == "❌")

    md_up = ["| 状态 | 类型 | 上游源 | 结果 | 行数 |", "| :--: | :--: | --- | --- | --: |"]
    for st, cat, name, reason, lines in up_res:
        c = C.G if st == "✅" else C.R
        log(f"  {c}{st}{C.E} [{cat}] {name:<12} | {reason:<12} | {lines:>6}")
        md_up.append(f"| {st} | {cat} | {name} | {reason} | `{lines:,}` |")

    log(f"  📊 汇总: {C.G}成功 {ok_cnt}{C.E} / {C.R}失败 {fail_cnt}{C.E} (共 {len(up_res)} 个源)\n")

    # [2/3] 读取 + 提取
    log(f"{C.BOLD}🧹 [2/3] 域名提取与死链清洗{C.E}")

    all_domains = set()
    file_data = {}

    # 【最小化优化】第一遍流式扫描，不再 f.readlines() 全量载入
    for fp in FILES:
        if not os.path.exists(fp):
            continue

        info, u_doms = collect_file_info(fp)
        file_data[fp] = info
        all_domains |= u_doms

    log(f"  📖 提取完成，共 {len(all_domains)} 个唯一域名")

    # ⬇️ 新增：空输入守卫
    if not all_domains:
        log("❌ 未提取到任何域名，疑似上游全部失败；保留旧产物与缓存，终止本轮", C.R)
        raise SystemExit(1)

    cache = load_cache()
    now = datetime.now()
    to_check = set()

    # 【修复】裁剪缓存：只保留当前规则中仍存在的域名，防止缓存无限膨胀
    # 缓存条目数从此 ≤ 当前规则唯一域名数，有上界、不再累积；
    # 消失的域名直接丢弃，将来若再出现就重新查一次，代价极小。
    _before = len(cache)
    cache = {d: v for d, v in cache.items() if d in all_domains}
    log(f"  🧹 缓存裁剪: {_before} → {len(cache)}（清除 {_before - len(cache)} 个已不在规则中的陈旧域名）")

    for d in all_domains:
        if d in cache:
            try:
                # 【方案E】只提前、不延后：crc32 抖动 0~23h，摊平到期风暴
                age = (now - datetime.fromtimestamp(cache[d]['time'])).total_seconds()
                jitter = zlib.crc32(d.encode()) % 86400
                ttl = (CACHE_ALIVE_DAYS if cache[d]['alive'] else CACHE_DEAD_DAYS) * 86400 - jitter
                if age < ttl:
                    continue
            except Exception:
                pass
        to_check.add(d)

    log(f"  💾 缓存命中 {len(all_domains)-len(to_check)}，需查询 {len(to_check)}")
    if len(to_check) > 50000:
        log(f"  ⚠️ 需查询量巨大（多半是首次运行无缓存），耗时较长属正常...", C.Y)

    # DNS 并发（asyncio 异步版）
    dead_set = set()
    if to_check:
        t_dns = time.time()
        # 【修改】多进程分片吃满多核（总并发不变，两阶段复核语义不变）
        domains = list(to_check)
        n_proc = min(4, os.cpu_count() or 1)
        if n_proc <= 1 or len(domains) < 2000:
            n_proc = 1
        if n_proc == 1:
            dead_set = asyncio.run(_check_all(domains))
        else:
            per = max(1, MAX_WORKERS // n_proc)   # 每进程并发 = 总并发/进程数，总负载不变
            shards = [(domains[i::n_proc], per) for i in range(n_proc)]
            ctx = multiprocessing.get_context("fork")   # 显式 fork，避免 spawn 重导入
            with ProcessPoolExecutor(max_workers=n_proc, mp_context=ctx) as ex:
                dead_set = set().union(*ex.map(_check_shard, shards))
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

    # 【新增】将死链集合暴露给全局，供 fork 出的子进程零开销读取
    # （解决局部函数无法 pickle 的 PicklingError，并避免大对象跨进程序列化开销）
    global _GLOBAL_DEAD_SET
    _GLOBAL_DEAD_SET = dead_set

    # 去重 + 重写
    t_orig = t_dead = t_dup = t_wild = t_final = 0
    final_counts = {}

    # 【修改】多进程并行清洗文件（吃满多核，利用 fork COW 零开销共享 dead_set）
    # 任务参数只传 (fp, data)，dead_set 通过全局变量在 fork 时被子进程继承
    tasks = [(fp, data) for fp, data in file_data.items()]
    ctx = multiprocessing.get_context("fork")

    # 使用模块级的 _clean_shard，避免 PicklingError
    with ProcessPoolExecutor(max_workers=min(3, len(tasks) or 1), mp_context=ctx) as ex:
        results = list(ex.map(_clean_shard, tasks))

    for (fp, data), (dead, dup, wild, final_count) in zip(tasks, results):
        final_counts[fp] = final_count
        t_orig += data['orig']
        t_dead += dead
        t_dup += dup
        t_wild += wild
        t_final += final_count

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

    # ================= 最小化合并：替代 clean-readme.sh =================
    update_readme_and_heartbeat(final_counts)
    # ====================================================================


if __name__ == "__main__":
    main()
