#!/usr/bin/env python3
"""Spring Boot API 資安自檢掃描器（防禦用途）。

掃描你自己擁有、或已獲授權檢測的 Java / Spring 專案，找出常見的
設定與程式碼層級資安問題，輸出繁體中文 Markdown 報告。

這是靜態啟發式（heuristic）檢查，不是完整的滲透測試：
每個發現都需要人工驗證，沒掃到不代表安全。

用法：
    python3 spring_security_scan.py <專案目錄> [-o 報告.md]
    python3 spring_security_scan.py --help
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2}
SEVERITY_ZH = {"High": "高", "Medium": "中", "Low": "低"}

SKIP_DIRS = {".git", "target", "build", "out", "node_modules", ".idea", ".gradle"}
JAVA_EXTS = {".java"}
CONFIG_EXTS = {".properties", ".yml", ".yaml"}


@dataclass
class Finding:
    rule: str
    severity: str
    title: str
    path: str
    line: int
    snippet: str
    explanation: str
    fix: str


@dataclass
class ScanResult:
    root: Path
    files_scanned: int = 0
    findings: list[Finding] = field(default_factory=list)


# ---------------------------------------------------------------- 工具函式

def iter_files(root: Path, include_tests: bool):
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        parts = set(p.relative_to(root).parts)
        if parts & SKIP_DIRS:
            continue
        if not include_tests and {"test", "tests"} & parts and "src" in parts:
            # 預設略過 src/test，避免測試程式碼的假陽性淹沒報告
            rel = p.relative_to(root).as_posix()
            if "/src/test/" in f"/{rel}":
                continue
        if p.suffix in JAVA_EXTS | CONFIG_EXTS:
            yield p


def read_lines(p: Path) -> list[str]:
    try:
        return p.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return []


def rel(root: Path, p: Path) -> str:
    return p.relative_to(root).as_posix()


# ---------------------------------------------------------------- 規則

RULE_INFO = {
    "SEC001": ("Security 路徑被 permitAll / 忽略",
               "被 permitAll 或 ignoring 的路徑不需要登入即可存取。若範圍過寬（例如 /**、/admin/**、/actuator/**），等於把受保護功能公開。",
               "只對真正公開的路徑（登入、公開查詢、健康檢查）放行，其餘改為 authenticated() 或 hasRole(...)；放行清單逐條確認必要性。"),
    "SEC002": ("Controller 方法缺少授權標註",
               "方法沒有 @PreAuthorize / @Secured / @RolesAllowed，授權完全依賴 Security 設定檔的路徑規則；路徑規則一改或漏寫，方法就可能被未授權存取。寫入型方法（POST/PUT/DELETE/PATCH）風險更高。",
               "在方法或類別上加 @PreAuthorize（例如 hasRole('ADMIN') 或檢查資源擁有者），讓授權跟著程式碼走，不要只靠路徑設定。"),
    "SEC003": ("疑似 IDOR：路徑 id 直接查/刪資料，未見擁有者檢查",
               "用 @PathVariable 的 id 直接 findById / deleteById，方法內未見 Principal、currentUser、owner 等擁有者檢查線索。攻擊者只要改 id，就可能讀取或刪除別人的資料（IDOR / BOLA）。",
               "查詢時把擁有者條件一起帶入（例如 findByIdAndOwnerId(id, currentUserId)），或查出後比對擁有者，不符回 403/404；刪除與更新同樣處理。"),
    "SEC004": ("疑似 Mass Assignment：Entity 直接當 @RequestBody",
               "直接用 JPA Entity 接收請求內容，攻擊者可多送欄位（例如 role、isAdmin、balance、ownerId）嘗試覆寫不該由外部設定的屬性。",
               "改用專屬 DTO / Request 物件，只宣告允許外部輸入的欄位，再手動對應到 Entity；敏感欄位永遠由伺服器端決定。"),
    "SEC005": ("敏感資料寫入 Log",
               "Log 內容疑似包含密碼、token、secret 等敏感資料。Log 常被集中收集、長期保存與多人存取，外洩範圍會被放大。",
               "Log 只記錄識別碼與狀態，不要記錄密碼/token/完整證件或卡號；必要時遮罩（mask）後再記錄，並檢查既有 log 是否需清理。"),
    "SEC006": ("疑似寫死在程式碼/設定檔的密鑰",
               "密碼、API key、secret 以明文寫在程式碼或設定檔中，進了版控就等於公開，且難以輪替。",
               "改由環境變數或密鑰管理服務注入（例如 ${DB_PASSWORD}），已進版控的密鑰視為外洩、立即輪替，並把設定檔範本改為佔位符。"),
    "SEC007": ("CORS 萬用字元來源搭配允許憑證",
               "allowedOrigins(\"*\") 同時 allowCredentials(true)，等於允許任何網站帶著使用者 cookie 跨站呼叫 API，可能繞過瀏覽器同源保護。",
               "明確列出允許的前端網域清單；需要 credentials 時絕不使用 *，改用 allowedOriginPatterns 的精確清單並逐一確認。"),
    "SEC008": ("Actuator 端點過度暴露",
               "management endpoints 暴露 * 或 env / heapdump / configprops / shutdown 等敏感端點，可能洩漏設定、環境變數甚至造成服務中斷。",
               "只暴露必要的 health / info，敏感端點關閉或加上管理員授權與獨立 port / 網路限制；生產環境預設不暴露 env、heapdump。"),
    "SEC009": ("CSRF 保護被停用",
               "csrf 被 disable。若 API 使用 cookie/session 認證，跨站請求偽造攻擊可能冒用已登入使用者身分執行操作。",
               "使用 cookie 認證時保留 CSRF 保護；若是純 Bearer token 且不使用 cookie，確認後在程式碼註解說明停用理由，避免日後誤用。"),
}

PERMITALL_RE = re.compile(r"\.permitAll\s*\(")
IGNORING_RE = re.compile(r"\.ignoring\s*\(")
REQUEST_MATCHER_RE = re.compile(r"(?:requestMatchers|antMatchers|mvcMatchers|regexMatchers)\s*\(([^)]*)\)")
AUTH_ANNOTATION_RE = re.compile(r"@(PreAuthorize|Secured|RolesAllowed|PostAuthorize)\b")
MAPPING_RE = re.compile(r"@(GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|RequestMapping)\b")
CONTROLLER_RE = re.compile(r"@(RestController|Controller)\b")
PATH_VAR_ID_RE = re.compile(r"@PathVariable[^)]*?\b(\w*[Ii]d)\b")
REPO_CALL_RE = re.compile(r"\.(findById|deleteById|getById|getOne|findOne|delete)\s*\(")
OWNERSHIP_HINT_RE = re.compile(
    r"(Principal|Authentication|currentUser|getCurrentUser|owner|Owner|userId|memberId|accountId|@PreAuthorize|SecurityContext)",
)
REQUEST_BODY_RE = re.compile(r"@RequestBody\s+(?:@\w+\s+)*([A-Z]\w*)\s+\w+")
LOG_RE = re.compile(r"\b(log|logger|LOGGER|LOG)\s*\.\s*(trace|debug|info|warn|error)\s*\(")
SENSITIVE_WORD_RE = re.compile(
    r"(password|passwd|pwd|token|secret|authorization|api[_-]?key|creditcard|cardnumber|idcard|身分證)",
    re.IGNORECASE,
)
SECRET_ASSIGN_RE = re.compile(
    r"(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?token|private[_-]?key)\b\s*[:=]\s*\"([^\"]{6,})\"",
)
AWS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----")
CORS_WILDCARD_RE = re.compile(r"allowedOrigins?\s*\(\s*\"\*\"|allowedOriginPatterns\s*\(\s*\"\*\"|setAllowedOrigins\s*\([^)]*\"\*\"")
CORS_CRED_RE = re.compile(r"allowCredentials\s*\(\s*true\s*\)|setAllowCredentials\s*\(\s*true\s*\)")
CSRF_DISABLE_RE = re.compile(r"csrf\s*\(\s*(?:csrf\s*->\s*csrf\.disable\s*\(\s*\)|AbstractHttpConfigurer::disable|.*\.disable\s*\(\s*\))")
ACTUATOR_INCLUDE_RE = re.compile(
    r"management\.endpoints\.web\.exposure\.include\s*[:=]\s*(.+)", re.IGNORECASE)
ACTUATOR_YAML_RE = re.compile(r"^\s*include\s*:\s*(.+)$")
SENSITIVE_ACTUATOR = {"*", "env", "heapdump", "configprops", "shutdown", "beans", "mappings", "threaddump"}


def redact(snippet: str) -> str:
    snippet = re.sub(r'(?i)(password|secret|api[_-]?key|token)(\s*[:=]\s*)"[^"]*"',
                     r'\1\2"***"', snippet)
    snippet = re.sub(r'(?i)(password|secret|api[_-]?key|token)(\s*[:=]\s*)\S+',
                     r'\1\2***', snippet)
    snippet = AWS_KEY_RE.sub("AKIA***", snippet)
    return snippet


def add(result, rule, severity, path, line_no, snippet):
    title, explanation, fix = RULE_INFO[rule]
    snippet = redact(snippet)
    result.findings.append(Finding(
        rule=rule, severity=severity, title=title, path=path, line=line_no,
        snippet=snippet.strip()[:160], explanation=explanation, fix=fix))


def collect_entity_names(files, root) -> set[str]:
    names = set()
    for p in files:
        if p.suffix not in JAVA_EXTS:
            continue
        text = "\n".join(read_lines(p))
        if "@Entity" in text:
            m = re.search(r"\bclass\s+(\w+)", text)
            if m:
                names.add(m.group(1))
    return names


def scan_java(result: ScanResult, root: Path, p: Path, entity_names: set[str]):
    lines = read_lines(p)
    text = "\n".join(lines)
    path = rel(root, p)
    is_controller = bool(CONTROLLER_RE.search(text))
    class_has_auth = False
    # 類別層級授權標註：出現在 class 宣告之前
    class_idx = next((i for i, l in enumerate(lines) if re.search(r"\bclass\s+\w+", l)), len(lines))
    class_has_auth = any(AUTH_ANNOTATION_RE.search(l) for l in lines[:class_idx + 1])

    # CORS：整檔判斷組合
    cors_wildcard_line = next((i + 1 for i, l in enumerate(lines) if CORS_WILDCARD_RE.search(l)), None)
    cors_cred = bool(CORS_CRED_RE.search(text))
    if cors_wildcard_line and cors_cred:
        add(result, "SEC007", "High", path, cors_wildcard_line, lines[cors_wildcard_line - 1])
    elif cors_wildcard_line:
        add(result, "SEC007", "Low", path, cors_wildcard_line, lines[cors_wildcard_line - 1])

    # 方法區塊切分（粗略）：以 mapping 標註為起點，到下一個 mapping 或檔尾
    mapping_starts = [i for i, l in enumerate(lines)
                      if MAPPING_RE.search(l) and i > class_idx]

    for i, line in enumerate(lines):
        ln = i + 1
        # SEC001 permitAll / ignoring
        if PERMITALL_RE.search(line) or IGNORING_RE.search(line):
            m = None
            for j in range(i, max(-1, i - 4), -1):
                m = REQUEST_MATCHER_RE.search(lines[j])
                if m:
                    break
            matcher = m.group(1) if m else ""
            # 精確的公開端點（登入、/actuator/health）不算過寬；
            # /**、/admin/**、/actuator/**、anyRequest().permitAll() 才算。
            broad = any(k in matcher for k in ('"/**"', '"/admin', '"/actuator/**"',
                                               '"/actuator"', '"**"')) \
                or "anyRequest()" in line or "anyExchange()" in line \
                or IGNORING_RE.search(line)
            add(result, "SEC001", "High" if broad else "Medium", path, ln, line)
        # SEC009 CSRF disable
        if CSRF_DISABLE_RE.search(line) or re.search(r"\.csrf\s*\(\s*\)\s*\.\s*disable\s*\(", line):
            add(result, "SEC009", "Medium", path, ln, line)
        # SEC005 sensitive log
        if LOG_RE.search(line) and SENSITIVE_WORD_RE.search(line):
            add(result, "SEC005", "Medium", path, ln, line)
        # SEC006 hardcoded secrets
        m = SECRET_ASSIGN_RE.search(line)
        if m and "${" not in m.group(2) and not re.search(r"(?i)(example|placeholder|changeme|your[-_]|xxx|\*\*\*)", m.group(2)):
            add(result, "SEC006", "High", path, ln, line)
        elif AWS_KEY_RE.search(line) or PRIVATE_KEY_RE.search(line):
            add(result, "SEC006", "High", path, ln, line)
        # SEC004 mass assignment
        for m in REQUEST_BODY_RE.finditer(line):
            type_name = m.group(1)
            looks_like_dto = type_name.endswith(("Dto", "DTO", "Request", "Command", "Form", "Payload", "Input"))
            if type_name in entity_names or (type_name.endswith("Entity") and not looks_like_dto):
                add(result, "SEC004", "Medium", path, ln, line)

    if not is_controller:
        return

    # SEC002 / SEC003：逐方法檢查
    for idx, start in enumerate(mapping_starts):
        end = mapping_starts[idx + 1] if idx + 1 < len(mapping_starts) else len(lines)
        # 標註區塊可能在 mapping 之前幾行（@PreAuthorize 常寫在 mapping 上方）
        ann_start = start
        while ann_start > 0 and lines[ann_start - 1].strip().startswith("@"):
            ann_start -= 1
        block = "\n".join(lines[ann_start:end])
        mapping_line = lines[start]
        write_method = bool(re.search(r"@(Post|Put|Delete|Patch)Mapping", mapping_line)) or \
            bool(re.search(r"RequestMethod\.(POST|PUT|DELETE|PATCH)", mapping_line))
        if not class_has_auth and not AUTH_ANNOTATION_RE.search(block):
            add(result, "SEC002", "Medium" if write_method else "Low", path, start + 1, mapping_line)
        # IDOR：path id + repository 直接查詢/刪除 + 無擁有者線索
        if PATH_VAR_ID_RE.search(block) and REPO_CALL_RE.search(block) and not OWNERSHIP_HINT_RE.search(block):
            destructive = bool(re.search(r"\.(deleteById|delete)\s*\(", block))
            add(result, "SEC003", "High" if destructive else "Medium", path, start + 1, mapping_line)


def scan_config(result: ScanResult, root: Path, p: Path):
    lines = read_lines(p)
    path = rel(root, p)
    in_management = False
    for i, line in enumerate(lines):
        ln = i + 1
        stripped = line.strip()
        # SEC006 設定檔明文密鑰（排除 ${ENV} 注入）
        m = re.match(r"(?i)^[\w.\-]*(password|secret|api[_-]?key|token)[\w.\-]*\s*[:=]\s*(\S+)", stripped)
        if m:
            value = m.group(2).strip("\"'")
            if "${" not in value and len(value) >= 6 and not re.search(
                    r"(?i)(example|placeholder|changeme|your[-_]|xxx)", value):
                add(result, "SEC006", "High", path, ln, line)
        if AWS_KEY_RE.search(line) or PRIVATE_KEY_RE.search(line):
            add(result, "SEC006", "High", path, ln, line)
        # SEC008 actuator（properties 形式）
        m = ACTUATOR_INCLUDE_RE.search(line)
        if m:
            exposed = {x.strip().strip("\"'") for x in re.split(r"[,\s]+", m.group(1)) if x.strip()}
            if exposed & SENSITIVE_ACTUATOR:
                add(result, "SEC008", "High" if "*" in exposed or "env" in exposed else "Medium",
                    path, ln, line)
            continue
        # SEC008 actuator（yml 巢狀形式，粗略追蹤 management: 區塊）
        if re.match(r"^management\s*:", stripped):
            in_management = True
            continue
        if in_management:
            if stripped and not line.startswith((" ", "\t")):
                in_management = False
            else:
                m = ACTUATOR_YAML_RE.match(line)
                if m and ("exposure" in "\n".join(lines[max(0, i - 4):i]) or "endpoints" in "\n".join(lines[max(0, i - 4):i])):
                    exposed = {x.strip().strip("\"'[]") for x in re.split(r"[,\s]+", m.group(1)) if x.strip()}
                    if exposed & SENSITIVE_ACTUATOR:
                        add(result, "SEC008", "High" if "*" in exposed or "env" in exposed else "Medium",
                            path, ln, line)


def scan(root: Path, include_tests: bool = False) -> ScanResult:
    result = ScanResult(root=root)
    files = list(iter_files(root, include_tests))
    entity_names = collect_entity_names(files, root)
    for p in files:
        result.files_scanned += 1
        if p.suffix in JAVA_EXTS:
            scan_java(result, root, p, entity_names)
        else:
            scan_config(result, root, p)
    result.findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.path, f.line))
    return result


def render_markdown(result: ScanResult) -> str:
    counts = {s: sum(1 for f in result.findings if f.severity == s) for s in SEVERITY_ORDER}
    out = [
        "# Spring Boot API 資安自檢報告",
        "",
        f"- 掃描目錄：`{result.root}`",
        f"- 掃描檔案數：{result.files_scanned}",
        f"- 發現總數：{len(result.findings)}"
        f"（高 {counts['High']}／中 {counts['Medium']}／低 {counts['Low']}）",
        "",
        "> 本報告由靜態啟發式掃描產生，每個發現都需人工驗證；"
        "未掃到問題不代表系統安全。僅用於檢測你自己擁有或已獲授權的程式碼。",
        "",
    ]
    if not result.findings:
        out += ["未發現符合規則的問題。建議仍以人工 code review 與授權測試複核。", ""]
        return "\n".join(out)
    out += ["## 發現清單", ""]
    for n, f in enumerate(result.findings, 1):
        out += [
            f"### {n}. [{SEVERITY_ZH[f.severity]}] {f.rule} {f.title}",
            "",
            f"- 位置：`{f.path}:{f.line}`",
            f"- 程式碼：`{f.snippet}`",
            f"- 說明：{f.explanation}",
            f"- 修復建議：{f.fix}",
            "",
        ]
    return "\n".join(out)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="spring_security_scan.py",
        description="Spring Boot API 資安自檢掃描器：掃描你自己擁有或已獲授權檢測的 "
                    "Java/Spring 專案，輸出繁體中文 Markdown 報告。"
                    "檢查項目：permitAll 過寬、Controller 缺授權標註、疑似 IDOR、"
                    "Mass Assignment、敏感資料進 Log、寫死密鑰、CORS 萬用字元、"
                    "Actuator 過度暴露、CSRF 停用。",
        epilog="範例：python3 spring_security_scan.py ./my-project -o report.md")
    parser.add_argument("path", help="要掃描的專案目錄")
    parser.add_argument("-o", "--output", help="報告輸出路徑（預設輸出到 stdout）")
    parser.add_argument("--include-tests", action="store_true",
                        help="連 src/test 一起掃（預設略過）")
    parser.add_argument("--fail-on", choices=["High", "Medium", "Low"],
                        help="發現該嚴重度（含）以上問題時以非 0 結束（供 CI 使用）")
    args = parser.parse_args(argv)

    root = Path(args.path).expanduser().resolve()
    if not root.is_dir():
        print(f"錯誤：目錄不存在：{root}", file=sys.stderr)
        return 2
    result = scan(root, include_tests=args.include_tests)
    report = render_markdown(result)
    if args.output:
        Path(args.output).expanduser().write_text(report, encoding="utf-8")
        print(f"報告已寫入 {args.output}（發現 {len(result.findings)} 項）")
    else:
        print(report)
    if args.fail_on:
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[f.severity] <= threshold for f in result.findings):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
