#!/usr/bin/env python3
"""把 AdGuard / Adblock / Pi-hole 规则合并转换为 AdClose 格式。

支持的输入语法：
- AdGuard / Adblock 网络规则：||domain^、||domain^$important、@@||domain^ 等
- Pi-hole / hosts 格式：0.0.0.0 domain
- 纯域名列表：每行一个域名

用法：
    python scripts/adclose_convert.py --sources sources.txt --output AdClose.txt
"""

import argparse
import re
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

USER_AGENT = "Mozilla/5.0 (compatible; adclose-rules-converter/1.0)"
FETCH_TIMEOUT = 30
FETCH_RETRIES = 2

# 这些修饰符不改变“整域拦截”的语义，可以转换；其余（dnsrewrite、denyallow、
# csp、redirect 等）无法用 "domain, 域名" 表达，整行跳过
SAFE_MODIFIERS = {"important", "all", "third-party", "3p", "first-party", "1p"}

# 顶级标签允许 punycode（xn--...）：中文域名转码后形如 .xn--fiqs8s（.中国）
DOMAIN_RE = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:[a-z]{2,63}|xn--[a-z0-9-]{1,49})$"
)
HIDING_MARKERS = ("##", "#@#", "#$#", "#%#", "#?#", "$$")


def normalize_domain(raw):
    """校验并规范化域名，非法时返回 None。"""
    d = raw.strip().rstrip(".").lower()
    if any(ord(c) > 127 for c in d):
        try:
            d = d.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return None
    return d if DOMAIN_RE.match(d) else None


def looks_like_ip(token):
    if ":" in token:
        return True
    parts = token.split(".")
    return len(parts) == 4 and all(p.isdigit() and int(p) <= 255 for p in parts)


def split_domain(rest):
    """在域名后的第一个分隔符（^ $ * / | :）处切断，返回 (规范化域名, 尾部)。"""
    cut = len(rest)
    for i, ch in enumerate(rest):
        if ch in "^$*/|:":
            cut = i
            break
    return normalize_domain(rest[:cut]), rest[cut:]


def parse_line(line):
    """解析一行规则，返回 ('block', 域名) / ('allow', 域名)，无法表达时返回 None。"""
    line = line.strip()
    if not line or line.startswith(("!", "[", "#")):
        return None

    # 元素隐藏 / CSS 注入 / HTML 过滤规则，AdClose 的 domain 规则表达不了
    if any(m in line for m in HIDING_MARKERS):
        return None

    if line.startswith("@@"):
        rest = line[2:]
        if not rest.startswith("||"):
            return None
        rest = rest[2:]
        # 带修饰符的例外多为浏览器级规则（$document 等），不参与白名单
        if "$" in rest:
            return None
        d = normalize_domain(rest.rstrip("^"))
        return ("allow", d) if d else None

    if line.startswith("||"):
        rest = line[2:]
        d, tail = split_domain(rest)
        if not d:
            return None
        # 域名后还跟路径等 pattern 的规则属于 URL 级拦截，整域拦截会误杀
        if tail and not (tail.startswith("^") or tail.startswith("$")):
            return None
        if tail.startswith("^") and tail[1:] and not tail[1:].startswith("$"):
            return None
        mods = tail.split("$", 1)[1] if "$" in tail else ""
        if mods and not all(x in SAFE_MODIFIERS for x in mods.split(",")):
            return None
        return ("block", d)

    tokens = line.split()
    if looks_like_ip(tokens[0]):
        # hosts 格式：IP 域名（可带行内注释）
        if len(tokens) >= 2:
            d = normalize_domain(tokens[1])
            if d:
                return ("block", d)
        return None

    first = tokens[0]
    if "$" in first or any(c in first for c in "/|*^?"):
        return None
    # 纯域名列表（Pi-hole 域名源）
    d = normalize_domain(first)
    return ("block", d) if d else None


def covered_by(domain, parents):
    """domain 自身或任一父域名出现在 parents 中则返回 True。"""
    parts = domain.split(".")
    return any(".".join(parts[i:]) in parents for i in range(len(parts)))


def dedupe_subdomains(domains):
    """父域名已被拦截时丢弃其子域名（父域名按标签数从少到多先处理）。"""
    kept = set()
    for d in sorted(domains, key=lambda s: (s.count("."), s)):
        if covered_by(d, kept):
            continue
        kept.add(d)
    return kept


def decode_bytes(data):
    for enc in ("utf-8-sig", "gbk"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            pass
    return data.decode("latin-1")


def load_text(source):
    if re.match(r"^https?://", source):
        last_err = None
        for attempt in range(FETCH_RETRIES + 1):
            try:
                req = urllib.request.Request(source, headers={"User-Agent": USER_AGENT})
                with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT) as resp:
                    return decode_bytes(resp.read())
            except (urllib.error.URLError, TimeoutError, OSError) as e:
                last_err = e
                if attempt < FETCH_RETRIES:
                    time.sleep(3 * (attempt + 1))
        raise last_err
    return decode_bytes(Path(source).read_bytes())


def read_sources(path):
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            out.append(line)
    return out


def main():
    ap = argparse.ArgumentParser(description="把 AdGuard/Adblock/Pi-hole 规则转换为 AdClose 格式")
    ap.add_argument("--sources", default="sources.txt", help="订阅源列表文件，每行一个 URL 或本地路径")
    ap.add_argument("--output", default="AdClose.txt", help="输出文件路径")
    ap.add_argument("--keep-subdomains", action="store_true", help="保留已被父域名覆盖的子域名（默认折叠去重）")
    ap.add_argument("--max-rules", type=int, default=150000, help="单个输出文件的规则条数上限，超出时自动分片")
    args = ap.parse_args()
    if args.max_rules < 1:
        print("[错误] --max-rules 必须 >= 1", file=sys.stderr)
        return 1

    sources_path = Path(args.sources)
    if not sources_path.is_file():
        print(f"[错误] 订阅源文件不存在: {sources_path}", file=sys.stderr)
        return 1
    sources = read_sources(sources_path)
    if not sources:
        print(f"[错误] 订阅源列表为空: {sources_path}", file=sys.stderr)
        return 1

    blocked = set()
    allowed = set()
    failed_sources = []

    for idx, src in enumerate(sources, 1):
        label = src if len(src) <= 72 else src[:69] + "..."
        try:
            text = load_text(src)
        except Exception as e:
            print(f"[{idx}/{len(sources)}] [失败] {label}: {e}")
            failed_sources.append(src)
            continue

        added = allow = skipped = 0
        for raw in text.splitlines():
            s = raw.strip()
            if not s or s.startswith(("!", "[", "#")):
                continue
            parsed = parse_line(s)
            if parsed is None:
                skipped += 1
                continue
            kind, domain = parsed
            if kind == "allow":
                allowed.add(domain)
                allow += 1
            elif domain not in blocked:
                blocked.add(domain)
                added += 1

        print(f"[{idx}/{len(sources)}] [完成] {label}: 新增拦截 {added}，例外 {allow}，跳过 {skipped}")

    ok_cnt = len(sources) - len(failed_sources)
    if ok_cnt == 0:
        print("[错误] 所有订阅源均下载失败", file=sys.stderr)
        return 1
    if not blocked:
        print("[错误] 未提取到任何拦截域名", file=sys.stderr)
        return 1

    before = len(blocked)
    blocked = {d for d in blocked if not covered_by(d, allowed)}
    removed_by_allow = before - len(blocked)

    if not args.keep_subdomains:
        blocked = dedupe_subdomains(blocked)

    rules = sorted(blocked)
    chunks = [rules[i:i + args.max_rules] for i in range(0, len(rules), args.max_rules)]

    now = datetime.now(timezone(timedelta(hours=8)))
    time_str = now.strftime("%Y-%m-%d %H:%M:%S")
    src_line = f"# 订阅源: {ok_cnt} 成功" + (f"，{len(failed_sources)} 失败" if failed_sources else "")

    out_path = Path(args.output)
    stem, suffix = out_path.stem, out_path.suffix

    written = []
    for i, chunk in enumerate(chunks, 1):
        path = out_path if i == 1 else out_path.with_name(f"{stem}-{i}{suffix}")
        header = [
            "# AdClose 专用广告规则",
            "# 格式：domain, <域名>",
            "# 由 GitHub Actions 自动从 AdGuard/Adblock/Pi-hole 规则转换生成，请勿手动编辑",
            src_line,
            f"# 规则数量: {len(chunk)}",
        ]
        if len(chunks) > 1:
            more = f"其余部分见 {stem}-{i + 1}{suffix}" if i < len(chunks) else "此为最后一部分"
            header.append(f"# 分片: {i}/{len(chunks)}（{more}）")
        header.append(f"# 生成时间: {time_str}（北京时间）")
        path.write_text("\n".join(header + [f"domain, {d}" for d in chunk]) + "\n", encoding="utf-8")
        written.append((path, len(chunk)))

    # 删除上次运行遗留、本次不再生成的分片文件（如规则变少后多出的 AdClose-N.txt）
    part_re = re.compile(rf"^{re.escape(stem)}-(\d+){re.escape(suffix)}$")
    for old in out_path.parent.iterdir():
        if old.is_file() and all(old != p for p, _ in written) and part_re.match(old.name):
            old.unlink()
            print(f"[清理] 删除过期分片 {old.name}")

    summary = f"[汇总] 拦截域名 {len(rules)} 条（白名单剔除 {removed_by_allow}"
    if not args.keep_subdomains:
        summary += f"，子域名折叠 {before - removed_by_allow - len(rules)}"
    summary += f"），分 {len(chunks)} 个文件输出："
    print(summary)
    for p, cnt in written:
        print(f"  - {p}（{cnt} 条）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
