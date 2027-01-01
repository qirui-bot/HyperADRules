#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
HyperADRules 规则剔除与统计更新脚本
功能：剔除指定上游规则、同步更新规则数量。
使用：配置下方链接后运行 python3 custom_rules_injector.py

【最小化优化说明】
- process_file() 改为两遍流式扫描：
  1) 第一遍只统计剔除数量和剩余有效规则数，不保存完整文件内容；
  2) 第二遍流式写入临时文件，并在遇到头部 ! Total count: 时安全更新数量。
- 使用 os.replace() 原子替换，避免中途异常导致原文件损坏。
- 不再依赖 update_total_header_inplace() 的 r+ 就地改写，避免头部长度变化导致文件错位。
- 保留原有剔除逻辑、URL 配置、README 更新逻辑不变。
"""
import requests
import os
import re
import threading
import gzip  # 【新增】剔除源正文缓存压缩
import hashlib  # 【新增】正文 sha256（缓存键）
import json  # 【新增】条件 GET 状态文件
from urllib3.util.retry import Retry   # urllib3 随 requests 自带，零新增依赖
from concurrent.futures import ThreadPoolExecutor, as_completed

# ==================== 【配置区域】 ====================
# 需要【去除】的上游源链接
EXCLUDE_SOURCES = [
    "https://filters.adtidy.org/android/filters/3_optimized.txt",
    "https://filters.adtidy.org/android/filters/17_optimized.txt",
    "https://www.fanboy.co.nz/fanboy-antifacebook.txt",
    "https://filters.adtidy.org/android/filters/6_optimized.txt",
    "https://filters.adtidy.org/android/filters/1_optimized.txt",
    "https://filters.adtidy.org/android/filters/16_optimized.txt",
    "https://filters.adtidy.org/android/filters/7_optimized.txt",
    "https://filters.adtidy.org/android/filters/13_optimized.txt",
    "https://filters.adtidy.org/android/filters/9_optimized.txt",
    "https://filters.adtidy.org/android/filters/8_optimized.txt",
    "https://filters.adtidy.org/android/filters/27_optimized.txt",
    "https://filters.adtidy.org/android/filters/23_optimized.txt",
    "https://filters.adtidy.org/android/filters/26_optimized.txt",
    "https://fanboy.co.nz/fanboy-antifonts.txt",
    "https://easylist-downloads.adblockplus.org/easylistitaly.txt",
    "https://raw.githubusercontent.com/MajkiIT/polish-ads-filter/master/adblock_social_filters/adblock_social_list.txt",
    "https://easylist-downloads.adblockplus.org/cntblock.txt",
    "https://raw.githubusercontent.com/tcptomato/ROad-Block/master/road-block-filters-light.txt",
    "https://easylist-downloads.adblockplus.org/liste_fr.txt",
    "https://easylist-downloads.adblockplus.org/easylistpolish.txt",
    "https://raw.githubusercontent.com/yous/YousList/master/youslist.txt",
    "https://raw.githubusercontent.com/gioxx/xfiles/master/filtri.txt",
    "https://easylist.to/easylistgermany/easylistgermany.txt",
    "https://www.void.gr/kargig/void-gr-filters.txt",
    "https://raw.githubusercontent.com/PolishFiltersTeam/PolishAnnoyanceFilters/master/PPB.txt",
    "https://raw.githubusercontent.com/MajkiIT/polish-ads-filter/master/cookies_filters/adblock_cookies.txt",
    "https://raw.githubusercontent.com/FiltersHeroes/KAD/master/KAD.txt",
    "https://www.zoso.ro/pages/rolist2.txt",
    "https://easylist-downloads.adblockplus.org/easylistspanish.txt",
    "https://www.zoso.ro/pages/rolist.txt",
    "https://raw.githubusercontent.com/FiltersHeroes/PolishAntiAnnoyingSpecialSupplement/master/polish_rss_filters.txt",
    "https://raw.githubusercontent.com/ABPindo/indonesianadblockrules/master/subscriptions/abpindo.txt",
    "https://raw.githubusercontent.com/brave/adblock-lists/refs/heads/master/custom/is.txt",
    "https://easylist-downloads.adblockplus.org/easylistportuguese.txt",
    "https://raw.githubusercontent.com/MajkiIT/polish-ads-filter/master/polish-adblock-filters/adblock.txt",
    "https://easylist-downloads.adblockplus.org/easylistdutch.txt",
    "https://raw.githubusercontent.com/DandelionSprout/adfilt/master/NorwegianExperimentalList%20alternate%20versions/NordicFiltersAdGuard.txt",
    "https://raw.githubusercontent.com/tomasko126/easylistczechandslovak/master/filters.txt",
    "https://raw.githubusercontent.com/realodix/AdBlockID/main/dist/adblockid.adfl.txt",
    "https://raw.githubusercontent.com/RandomAdversary/Macedonian-adBlock-Filters/master/Filters",
    "https://raw.githubusercontent.com/Latvian-List/adblock-latvian/master/lists/latvian-list.txt",
    "https://raw.githubusercontent.com/abpvn/abpvn/master/filter/abpvn_adguard.txt",
    "https://raw.githubusercontent.com/lassekongo83/Frellwits-filter-lists/master/Frellwits-Swedish-Filter.txt",
    "https://stanev.org/abp/adblock_bg.txt",
    "https://raw.githubusercontent.com/PersianBlocker/PersianBlocker/main/PersianBlocker.txt",
    "https://easylist-downloads.adblockplus.org/Liste_AR.txt",
    "https://easylist-downloads.adblockplus.org/indianlist.txt",
    "https://filters.hufilter.hu/hufilter-adguard.txt",
    "https://ubo-et.lepik.io/list.txt",
    "https://raw.githubusercontent.com/easylist/EasyListHebrew/master/EasyListHebrew.txt",
    "https://cdn.jsdelivr.net/npm/@filteringdev/filterslists-ko@latest/dist/filterslist-AdGuard-classic.txt",
    "https://raw.githubusercontent.com/DandelionSprout/adfilt/master/SerboCroatianList.txt",
    "https://raw.githubusercontent.com/easylist-thailand/easylist-thailand/master/subscription/easylist-thailand.txt",
    "https://raw.githubusercontent.com/finnish-easylist-addition/finnish-easylist-addition/gh-pages/Finland_adb.txt",
    "https://raw.githubusercontent.com/EasyList-Lithuania/easylist_lithuania/master/easylistlithuania.txt",
]

# 是否更新 README.md 和规则文件头部的数量统计
UPDATE_README = True
UPDATE_TOTAL_COUNT = True
README_FILE = "README.md"

# 下载并发线程数（可根据网络带宽调整）
MAX_WORKERS = 15

# 【新增】条件 GET 状态文件（入 git）与正文缓存目录（走 actions/cache，不入 git）
EXCLUDE_STATE_FILE = "exclude_state.json"
EXCLUDE_CACHE_DIR = "exclude_cache"
_state_old = {}      # 上一轮各 URL 的 etag/lm/sha
_state_new = {}      # 本轮各 URL 的 etag/lm/sha（线程安全写入）
_state_lock = threading.Lock()

# ==================== 核心逻辑 ====================
TARGET_FILES = ["rules.txt", "dns.txt", "allow.txt"]

# 线程局部 Session，复用连接
_thread_local = threading.local()


def get_session():
    """获取当前线程的 requests.Session（复用连接 + 最多 5 次尝试，指数退避 + 抖动）"""
    if not hasattr(_thread_local, 'session'):
        s = requests.Session()
        s.headers.update({
            'User-Agent': 'Mozilla/5.0 (compatible; HyperADRules/1.0)'
        })
        retry = Retry(
            total=4,                  # 首次 + 最多 4 次重试（共 5 次尝试）
            backoff_factor=1,         # 退避 0s → 2s → 4s → 8s
            backoff_jitter=1.0,       # 随机抖动，避免惊群（需 urllib3>=2.0，否则删此行）
            status_forcelist=(429, 500, 502, 503, 504),
            respect_retry_after_header=True,
        )
        adapter = requests.adapters.HTTPAdapter(
            pool_connections=4, pool_maxsize=4, max_retries=retry)
        s.mount('https://', adapter)
        s.mount('http://', adapter)
        _thread_local.session = s
    return _thread_local.session


def _body_path(sha):
    """【新增】正文缓存文件路径"""
    return os.path.join(EXCLUDE_CACHE_DIR, sha + ".gz")


def _read_body(sha):
    """【新增】读取缓存正文；不存在/损坏返回 None"""
    p = _body_path(sha)
    if sha and os.path.exists(p):
        try:
            with gzip.open(p, "rt", encoding="utf-8", errors="ignore") as f:
                return f.read()
        except Exception:
            return None
    return None


def _write_body(sha, text):
    """【新增】原子写入缓存正文（临时文件 + os.replace，避免多线程写坏）"""
    os.makedirs(EXCLUDE_CACHE_DIR, exist_ok=True)
    p = _body_path(sha)
    tmp = f"{p}.{threading.get_ident()}.tmp"
    with gzip.open(tmp, "wt", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, p)


def _meta_of(resp, text):
    """【新增】从响应提取 etag/lm 并计算正文 sha"""
    return {
        "etag": resp.headers.get("ETag"),
        "lm": resp.headers.get("Last-Modified"),
        "sha": hashlib.sha256(text.encode("utf-8", "ignore")).hexdigest(),
    }


def _clean_lines(text):
    """【新增】去除注释后返回规则列表（与原 fetch_rules 内联逻辑一致）"""
    return [
        line.split('!')[0].split('#')[0].strip()
        for line in text.splitlines()
        if line.split('!')[0].split('#')[0].strip()
    ]


def _save_state():
    """【新增】持久化条件 GET 状态，并裁剪无引用的缓存正文"""
    try:
        with open(EXCLUDE_STATE_FILE, 'w', encoding='utf-8') as f:
            json.dump(_state_new, f, separators=(',', ':'))
        keep = {m.get("sha") for m in _state_new.values() if m.get("sha")}
        if os.path.isdir(EXCLUDE_CACHE_DIR):
            for fn in os.listdir(EXCLUDE_CACHE_DIR):
                if fn.endswith(".gz") and fn[:-3] not in keep:
                    try:
                        os.remove(os.path.join(EXCLUDE_CACHE_DIR, fn))
                    except OSError:
                        pass
    except Exception as e:
        print(f"  ⚠️ 保存剔除状态失败: {e}")


def fetch_rules(url):
    """下载规则文件，去除注释后返回规则列表"""
    # 【修改】条件 GET：未变化(304)复用缓存正文；失败回退旧正文，返回语义与原版一致
    meta = _state_old.get(url, {})
    headers = {}
    if meta.get("etag"):
        headers["If-None-Match"] = meta["etag"]
    if meta.get("lm"):
        headers["If-Modified-Since"] = meta["lm"]
    try:
        print(f"  ⏳ 下载: {url}")
        session = get_session()
        resp = session.get(url, headers=headers, timeout=(5, 15))  # (连接超时, 读取超时)
        if resp.status_code == 304:
            text = _read_body(meta.get("sha"))
            if text is None:
                # 冷缓存：无条件重取一次正文
                resp = session.get(url, timeout=(5, 15))
                resp.raise_for_status()
                text = resp.text
                meta = _meta_of(resp, text)
                _write_body(meta["sha"], text)
            new_meta = meta
        else:
            resp.raise_for_status()
            text = resp.text
            new_meta = _meta_of(resp, text)
            _write_body(new_meta["sha"], text)
        with _state_lock:
            _state_new[url] = new_meta
        return _clean_lines(text)
    except Exception as e:
        print(f"  ❌ 下载失败: {e}")
        with _state_lock:
            _state_new[url] = meta      # 保留旧校验器，下轮继续条件请求
        text = _read_body(meta.get("sha"))   # 回退旧正文（比直接返回 [] 更稳）
        if text is None:
            return []
        return _clean_lines(text)


def fetch_all_rules(urls, max_workers=MAX_WORKERS):
    """并行下载所有上游规则源"""
    all_rules = []
    if not urls:
        return all_rules

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(fetch_rules, url): url for url in urls}
        for future in as_completed(futures):
            try:
                all_rules.extend(future.result())
            except Exception as e:
                print(f"  ❌ 并发下载异常: {e}")

    return all_rules


def extract_domain(rule):
    """从 AdGuard 规则中提取核心域名"""
    rule = rule.strip()
    if rule.startswith('@@||'):
        rule = rule[4:]
    elif rule.startswith('||'):
        rule = rule[2:]
    if '$' in rule:
        rule = rule.split('$')[0]
    if rule.endswith('^'):
        rule = rule[:-1]
    return rule.lower()


def is_rule_line(line):
    """判断是否为有效规则行（用于统计）"""
    s = line.strip()
    if not s or s.startswith('[Adblock') or s.startswith('!'):
        return False
    if s.startswith('#') and not s.startswith('##'):
        return False
    return True


def count_rules(lines):
    """统计有效规则行数"""
    return sum(1 for l in lines if is_rule_line(l))


def count_file(path):
    """统计文件中的有效规则数（流式读取，避免全量加载）"""
    if not os.path.exists(path):
        return 0

    count = 0
    with open(path, 'r', encoding='utf-8') as f:
        for line in f:
            if is_rule_line(line):
                count += 1
    return count


def update_total_header(lines):
    """更新文件头部的 ! Total count

    【说明】保留原函数以兼容可能的外部调用。
    当前 process_file() 已改为流式两遍扫描，不再依赖该函数对整文件列表做内存内修改。
    """
    if not UPDATE_TOTAL_COUNT:
        return lines

    total = count_rules(lines)
    for i, line in enumerate(lines):
        if line.strip().startswith('! Total count:'):
            lines[i] = f'! Total count: {total}\n'
            break

    return lines


def update_total_header_inplace(filename, total):
    """只扫描文件头部区域，就地更新 ! Total count（避免整文件重写）

    【说明】保留原函数以兼容可能的外部调用。
    但由于 r+ 模式下写回长度变化可能导致文件错位，当前主流程 process_file()
    已改为在流式重写临时文件时直接更新头部，不再调用此函数。
    """
    if not UPDATE_TOTAL_COUNT:
        return

    with open(filename, 'r', encoding='utf-8') as f:
        head_lines = f.readlines(4096)  # 只读前 4KB，足够覆盖头部

    for i, line in enumerate(head_lines):
        if line.strip().startswith('! Total count:'):
            head_lines[i] = f'! Total count: {total}\n'
            with open(filename, 'r+', encoding='utf-8') as f:
                f.writelines(head_lines)
            return


def update_readme(file_counts=None):
    """更新 README.md 中的规则数量"""
    if not UPDATE_README or not os.path.exists(README_FILE):
        return

    if file_counts is None:
        file_counts = {
            "rules.txt": count_file("rules.txt"),
            "dns.txt": count_file("dns.txt"),
            "allow.txt": count_file("allow.txt"),
        }

    counts = {
        "拦截规则数量": file_counts.get("rules.txt", 0),
        "DNS拦截规则数量": file_counts.get("dns.txt", 0),
        "白名单规则数量": file_counts.get("allow.txt", 0),
    }

    with open(README_FILE, 'r', encoding='utf-8') as f:
        text = f.read()

    original = text

    for label, num in counts.items():
        text = re.sub(rf'({re.escape(label)}[^0-9\n]*?)\d+', rf'\g<1>{num}', text)

    if text != original:
        with open(README_FILE, 'w', encoding='utf-8') as f:
            f.write(text)
        print("\n📝 已更新 README.md 规则数量")


def _should_remove(clean, exclude_domains, exclude_exact):
    """判断一条清理后的规则是否应被剔除。

    保持原逻辑：
    - 精确匹配剔除
    - AdGuard 域名规则剔除
    - Hosts 格式剔除
    - 裸域名剔除

    注意：main() 已保证 exclude_domains / exclude_exact 为 set，
    这里不再重复拷贝，避免额外内存开销。
    """
    if clean in exclude_exact:
        return True

    if clean.startswith(('||', '@@||')):
        return extract_domain(clean) in exclude_domains

    if clean.startswith(('0.0.0.0', '127.0.0.1')):
        parts = clean.split()
        return len(parts) > 1 and parts[1].lower() in exclude_domains

    if '/' not in clean and '.' in clean:
        return clean.lower() in exclude_domains

    return False


def process_file(filename, exclude_domains, exclude_exact):
    """处理单个规则文件：剔除 + 更新统计（流式读写，低内存）

    【最小化优化】
    - 不再使用 f.readlines() 一次性载入整个大文件。
    - 第一遍流式扫描：统计将被剔除的规则数量 removed，以及剩余有效规则数 valid_count。
    - 第二遍流式扫描：写入临时文件 .tmp，并在遇到头部 ! Total count: 时写入最新 valid_count。
    - 最后使用 os.replace() 原子替换原文件，避免中途异常导致文件损坏。
    """
    if not os.path.exists(filename):
        print(f"⚠️ 跳过 {filename}（不存在）")
        return 0

    print(f"\n⚙️ 处理: {filename}")

    # ---------- 第一遍：流式统计 ----------
    removed = 0
    valid_count = 0
    in_block = False

    with open(filename, 'r', encoding='utf-8') as fin:
        for line in fin:
            # 跳过/清理残留的自定义注入块（保证幂等，清理旧版脚本留下的痕迹）
            if '! >>>>> CUSTOM_INJECT_START <<<<<' in line:
                in_block = True
                continue
            if '! >>>>> CUSTOM_INJECT_END <<<<<' in line:
                in_block = False
                continue
            if in_block:
                continue

            clean = line.split('!')[0].split('#')[0].strip()
            if not clean:
                continue

            if _should_remove(clean, exclude_domains, exclude_exact):
                removed += 1
                continue

            if is_rule_line(line):
                valid_count += 1

    # ---------- 第二遍：流式写入临时文件并安全更新头部 ----------
    tmp_path = filename + ".tmp"
    header_updated = False
    in_block = False

    with open(filename, 'r', encoding='utf-8') as fin, \
         open(tmp_path, 'w', encoding='utf-8') as fout:
        for line in fin:
            # 跳过/清理残留的自定义注入块（保证幂等，清理旧版脚本留下的痕迹）
            if '! >>>>> CUSTOM_INJECT_START <<<<<' in line:
                in_block = True
                continue
            if '! >>>>> CUSTOM_INJECT_END <<<<<' in line:
                in_block = False
                continue
            if in_block:
                continue

            # 更新文件头部的 ! Total count
            # 只替换第一个匹配头部行，保持原 update_total_header() 语义。
            if not header_updated:
                stripped = line.strip()
                if stripped.startswith('! Total count:'):
                    fout.write(f'! Total count: {valid_count}\n')
                    header_updated = True
                    continue

            clean = line.split('!')[0].split('#')[0].strip()
            if not clean:
                fout.write(line)
                continue

            if _should_remove(clean, exclude_domains, exclude_exact):
                continue

            fout.write(line)

    # 原子替换，避免中途异常导致文件损坏
    os.replace(tmp_path, filename)

    print(f"  ✅ 完成 | 🗑️ 剔除 {removed} 条规则 | 📊 剩余 {valid_count} 条")
    return valid_count


def main():
    print("🚀 开始执行规则剔除与统计更新...")

    # 解析排除列表
    exclude_domains, exclude_exact = set(), set()
    if EXCLUDE_SOURCES:
        print("\n🔍 解析排除列表...")
        # 【新增】加载上一轮条件 GET 状态（etag/lm/sha）
        global _state_old
        if os.path.exists(EXCLUDE_STATE_FILE):
            try:
                with open(EXCLUDE_STATE_FILE, 'r', encoding='utf-8') as f:
                    _state_old = json.load(f)
            except Exception:
                _state_old = {}
        all_rules = fetch_all_rules(EXCLUDE_SOURCES)
        # 【新增】保存本轮状态并裁剪缓存正文
        _save_state()
        for rule in all_rules:
            if rule.startswith(('||', '@@||')):
                exclude_domains.add(extract_domain(rule))
            elif rule.startswith(('0.0.0.0', '127.0.0.1')):
                parts = rule.split()
                if len(parts) > 1:
                    exclude_domains.add(parts[1].lower())
            else:
                if '/' not in rule and '.' in rule:
                    exclude_domains.add(rule.lower())
                exclude_exact.add(rule)
        print(f"  📊 提取 {len(exclude_domains)} 个域名, {len(exclude_exact)} 条精确规则")
        if not exclude_domains and not exclude_exact:
            print("::error::剔除源全部失败且无缓存，本轮未执行剔除，产物可能混入区域规则！")
            raise SystemExit(1)
    else:
        print("⚠️ 未配置需要剔除的上游源 (EXCLUDE_SOURCES)")

    # 处理目标文件，并缓存每个文件的统计结果（避免重复遍历）
    file_counts = {}
    for f in TARGET_FILES:
        if os.path.exists(f):
            file_counts[f] = process_file(f, exclude_domains, exclude_exact)
        else:
            print(f"⚠️ 跳过 {f}（不存在）")
            file_counts[f] = 0

    # 更新 README（复用已统计的数量）
    update_readme(file_counts)

    print("\n🎉 完成！")


if __name__ == "__main__":
    main()
