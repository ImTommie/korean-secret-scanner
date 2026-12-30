"""
스캐너 엔진 (표준 라이브러리만 사용 / 인터넷 불필요)
"""
from __future__ import annotations

import fnmatch
import hashlib
import math
import os
import re
import sys
import tomllib
from collections import Counter
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Callable, Iterable

from .validators import VALIDATORS

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def app_dir() -> Path:
    """실행 기준 폴더. exe로 빌드했을 때는 exe가 있는 폴더(rules/config를 옆에 둠)."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


# ------------------------------------------------------------------ 설정
@dataclass
class Config:
    exclude_dirs: set[str] = field(default_factory=set)
    exclude_exts: list[str] = field(default_factory=list)
    max_file_size_mb: float = 5
    max_line_length: int = 5000
    encodings: list[str] = field(default_factory=lambda: ["utf-8", "cp949", "latin-1"])
    placeholder_words: list[str] = field(default_factory=list)
    skip_example_values: bool = False
    example_words: list[str] = field(default_factory=list)
    inline_ignore_marker: str = "secret-scan:ignore"

    @classmethod
    def load(cls, path: Path | None = None) -> "Config":
        path = path or app_dir() / "config.toml"
        if not path.exists():
            return cls()
        data = tomllib.loads(read_text_any(path))
        cfg = cls()
        for k, v in data.items():
            if hasattr(cfg, k):
                setattr(cfg, k, set(v) if k == "exclude_dirs" else v)
        cfg.exclude_exts = [e.lower() for e in cfg.exclude_exts]
        cfg.placeholder_words = [w.lower() for w in cfg.placeholder_words]
        cfg.example_words = [w.lower() for w in cfg.example_words]
        if cfg.skip_example_values:
            cfg.placeholder_words += cfg.example_words
        return cfg


# ------------------------------------------------------------------ 규칙
@dataclass
class Rule:
    id: str
    pattern: str
    name: str = ""
    severity: str = "MEDIUM"
    category: str = "general"
    secret_group: int | None = None
    ignore_case: bool = False
    min_entropy: float | None = None
    validator: str | None = None
    files: list[str] = field(default_factory=list)
    exclude: list[str] = field(default_factory=list)     # 이 정규식과 '완전히' 일치하는 값은 무시
    unique_per_file: bool = False                         # 같은 파일 안의 같은 값은 1건으로 묶음
    target: str = "content"                               # content: 파일 내용 / path: 파일 경로(이름)
    enabled: bool = True
    description: str = ""
    source: str = ""
    regex: re.Pattern = field(init=False, repr=False)
    exclude_re: list[re.Pattern] = field(init=False, repr=False)

    def __post_init__(self):
        self.severity = self.severity.upper()
        if self.severity not in SEVERITY_ORDER:
            raise ValueError(f"[{self.id}] severity 값이 잘못됨: {self.severity}")
        if self.target not in ("content", "path"):
            raise ValueError(f"[{self.id}] target 은 content 또는 path 여야 함: {self.target}")
        if self.validator and self.validator not in VALIDATORS:
            raise ValueError(f"[{self.id}] 없는 validator: {self.validator} "
                             f"(사용 가능: {', '.join(VALIDATORS)})")
        flags = re.MULTILINE | (re.IGNORECASE if self.ignore_case else 0)
        try:
            self.regex = re.compile(self.pattern, flags)
        except re.error as e:
            raise ValueError(f"[{self.id}] 정규식 오류: {e}") from None
        try:
            self.exclude_re = [re.compile(x, re.IGNORECASE) for x in self.exclude]
        except re.error as e:
            raise ValueError(f"[{self.id}] exclude 정규식 오류: {e}") from None
        self.name = self.name or self.id

    def applies_to(self, rel_path: str) -> bool:
        if not self.files:
            return True
        name = os.path.basename(rel_path)
        return any(fnmatch.fnmatch(name, p) or fnmatch.fnmatch(rel_path, p) for p in self.files)


RULE_KEYS = set(Rule.__dataclass_fields__) - {"regex", "source", "exclude_re"}


def read_text_any(path: Path) -> str:
    """UTF-8(BOM 포함) → CP949 순으로 시도. 메모장에서 저장한 파일도 읽히게."""
    raw = path.read_bytes()
    for enc in ("utf-8-sig", "cp949"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def rules_dir_candidates(rules_dir: Path | None = None) -> list[Path]:
    c = [Path(rules_dir)] if rules_dir else []
    c += [app_dir() / "rules", Path.cwd() / "rules"]
    if hasattr(sys, "_MEIPASS"):                     # exe 내부에 포함된 기본 규칙
        c.append(Path(sys._MEIPASS) / "rules")
    return c


def resolve_rules_dir(rules_dir: Path | None = None) -> Path:
    """*.toml 이 실제로 들어있는 첫 번째 규칙 폴더를 찾음"""
    cands = rules_dir_candidates(rules_dir)
    for d in cands:
        if d.is_dir() and any(d.glob("*.toml")):
            return d
    return cands[0]


def rules_fingerprint(rules_dir: Path | None = None) -> str:
    """규칙 세트 식별값: rules/*.toml 내용의 해시 앞 8자리.
    규칙 파일을 한 글자라도 바꾸면 값이 달라짐 → 리포트가 어떤 규칙으로 만들어졌는지 추적용."""
    d = resolve_rules_dir(rules_dir)
    h = hashlib.sha256()
    for f in sorted(d.glob("*.toml")) if d.is_dir() else []:
        h.update(f.name.encode())
        h.update(f.read_bytes().replace(b"\r\n", b"\n"))   # 줄바꿈 방식(CRLF/LF) 차이는 무시
    return h.hexdigest()[:8]


def load_rules(rules_dir: Path | None = None) -> tuple[list[Rule], list[str]]:
    """rules 폴더의 *.toml 을 모두 읽음. (규칙목록, 오류목록) 반환 — 오류가 있어도 나머지는 로드."""
    rules_dir = resolve_rules_dir(rules_dir)
    rules: list[Rule] = []
    errors: list[str] = []
    seen: set[str] = set()
    files = sorted(rules_dir.glob("*.toml")) if rules_dir.is_dir() else []
    disabled = 0
    for f in files:
        try:
            data = tomllib.loads(read_text_any(f))
        except tomllib.TOMLDecodeError as e:
            errors.append(f"{f.name}: TOML 문법 오류 - {e}")
            continue
        except OSError as e:
            errors.append(f"{f.name}: 파일 읽기 실패 - {e}")
            continue
        for raw in data.get("rule", []):
            rid = raw.get("id", "?")
            unknown = set(raw) - RULE_KEYS
            if unknown:
                errors.append(f"{f.name} [{rid}]: 알 수 없는 항목 {sorted(unknown)} (무시됨)")
            try:
                r = Rule(**{k: v for k, v in raw.items() if k in RULE_KEYS}, source=f.name)
            except (TypeError, ValueError) as e:
                errors.append(f"{f.name}: {e}")
                continue
            if r.id in seen:
                errors.append(f"{f.name}: 중복된 id '{r.id}' (뒤의 것은 무시됨)")
                continue
            seen.add(r.id)
            if r.enabled:
                rules.append(r)
            else:
                disabled += 1
    if not rules:
        tried = "\n  ".join(str(d) for d in rules_dir_candidates(rules_dir))
        if not files:
            errors.append(f"규칙 파일(*.toml)을 찾지 못했습니다. 확인한 위치:\n  {tried}")
        else:
            errors.append(f"규칙 폴더: {rules_dir}\n  .toml 파일 {len(files)}개, "
                          f"비활성(enabled=false) {disabled}개, 활성 0개")
    return rules, errors


# ------------------------------------------------------------------ 예외 목록
class IgnoreList:
    """
    .secretignore 형식 (한 줄에 하나):
        tests/**            ← 경로 glob
        *.md
        fp:1a2b3c4d5e6f7a8b ← 특정 탐지건(fingerprint) 무시
        rule:kr-mobile      ← 특정 규칙 전체 무시
    """

    def __init__(self, lines: Iterable[str] = ()):
        self.paths, self.fps, self.rules = [], set(), set()
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("fp:"):
                self.fps.add(line[3:].strip())
            elif line.startswith("rule:"):
                self.rules.add(line[5:].strip())
            else:
                self.paths.append(line.replace("\\", "/"))

    @classmethod
    def load(cls, *files: Path) -> "IgnoreList":
        lines: list[str] = []
        for f in files:
            if f and f.exists():
                lines += f.read_text(encoding="utf-8", errors="ignore").splitlines()
        return cls(lines)

    def path_ignored(self, rel: str) -> bool:
        return any(fnmatch.fnmatch(rel, p) or rel.startswith(p.rstrip("/*") + "/") for p in self.paths)


# ------------------------------------------------------------------ 결과
@dataclass
class Finding:
    rule_id: str
    rule_name: str
    severity: str
    category: str
    file: str
    line: int
    column: int
    masked: str
    context: str        # 비밀값이 마스킹된 해당 줄
    fingerprint: str
    entropy: float
    count: int = 1      # unique_per_file 규칙: 같은 파일 내 반복 횟수
    # 원문 (메모리에만 존재, 리포트 파일에는 절대 저장하지 않음)
    secret: str = field(default="", repr=False)
    raw_context: str = field(default="", repr=False)

    def to_dict(self) -> dict:
        d = asdict(self)
        # fingerprint 는 원문의 해시라 주민번호·전화번호처럼 경우의 수가 적은 값은 역추적할 수 있음 → 리포트에서 제외
        for k in ("secret", "raw_context", "fingerprint"):
            d.pop(k)
        return d


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def mask(secret: str) -> str:
    n = len(secret)
    if n <= 4:
        return "*" * n
    if n <= 10:
        return secret[:2] + "*" * (n - 2)
    return secret[:4] + "*" * (n - 6) + secret[-2:]


def fingerprint(rule_id: str, rel: str, secret: str) -> str:
    return hashlib.sha256(f"{rule_id}|{rel}|{secret}".encode()).hexdigest()[:16]


# ------------------------------------------------------------------ 스캐너
class Scanner:
    def __init__(self, rules: list[Rule], config: Config | None = None,
                 ignore: IgnoreList | None = None):
        self.rules = rules
        self.cfg = config or Config()
        self.ignore = ignore or IgnoreList()
        self.max_bytes = int(self.cfg.max_file_size_mb * 1024 * 1024)
        self.stats = Counter()

    # ---- 파일 수집
    def iter_files(self, root: Path) -> Iterable[tuple[Path, str]]:
        if root.is_file():
            yield root, root.name
            return
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in self.cfg.exclude_dirs]
            for fn in filenames:
                p = Path(dirpath, fn)
                rel = p.relative_to(root).as_posix()
                low = fn.lower()
                if any(low.endswith(ext) for ext in self.cfg.exclude_exts):
                    self.stats["skipped_ext"] += 1
                    continue
                if self.ignore.path_ignored(rel):
                    self.stats["skipped_ignore"] += 1
                    continue
                yield p, rel

    def read_text(self, path: Path) -> str | None:
        try:
            if path.stat().st_size > self.max_bytes:
                self.stats["skipped_large"] += 1
                return None
            raw = path.read_bytes()
        except OSError:
            self.stats["skipped_error"] += 1
            return None
        # UTF-16/32 는 NUL 바이트가 섞여 있어 바이너리로 오인되므로 BOM 을 보고 먼저 처리
        #   예) SSMS 에서 내보낸 .sql, 일부 .reg/.ps1
        bom_enc = ("utf-32" if raw[:4] in (b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")
                   else "utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else None)
        if bom_enc:
            try:
                text = raw.decode(bom_enc)
                self.stats["decoded_utf16"] += 1
                return text
            except UnicodeDecodeError:
                pass                                   # BOM 처럼 보이는 바이너리 → 아래 판정으로
        if b"\x00" in raw[:8192]:
            self.stats["skipped_binary"] += 1
            return None
        for enc in self.cfg.encodings:
            try:
                return raw.decode(enc)
            except (UnicodeDecodeError, LookupError):
                continue
        return raw.decode("utf-8", errors="ignore")

    # ---- 한 파일 검사
    def scan_text(self, text: str, rel: str) -> list[Finding]:
        out: list[Finding] = []
        rules = [r for r in self.rules if r.target == "content"
                 and r.applies_to(rel) and r.id not in self.ignore.rules]
        if not rules:
            return out
        lines = text.splitlines()
        marker = self.cfg.inline_ignore_marker
        uniq: dict[tuple[str, str], Finding] = {}
        unique_rules = {r.id for r in rules if r.unique_per_file}
        for lineno, line in enumerate(lines, 1):
            if len(line) > self.cfg.max_line_length:
                line = line[: self.cfg.max_line_length]
            if marker and marker in line:
                continue
            hits: dict[str, Finding] = {}          # 같은 값은 가장 높은 등급 1건만
            for r in rules:
                for m in r.regex.finditer(line):
                    res = self._make_finding(r, m, line, lineno, rel)
                    if not res:
                        continue
                    secret, f = res
                    old = hits.get(secret)
                    if old is None or SEVERITY_ORDER[f.severity] < SEVERITY_ORDER[old.severity]:
                        hits[secret] = f
            if hits:
                # 한 줄에 비밀값이 여러 개면 문맥에서 전부 마스킹 (긴 값부터 치환)
                ctx = line
                for secret in sorted(hits, key=len, reverse=True):
                    ctx = ctx.replace(secret, mask(secret))
                ctx = ctx.strip()
                if len(ctx) > 300:
                    ctx = ctx[:300] + " …"
                raw = line.strip()
                if len(raw) > 300:
                    raw = raw[:300] + " …"
                for secret, f in hits.items():
                    if f.rule_id in unique_rules:
                        first = uniq.get((f.rule_id, secret))
                        if first:
                            first.count += 1
                            continue
                        uniq[(f.rule_id, secret)] = f
                    f.context, f.secret, f.raw_context = ctx, secret, raw
                    out.append(f)
        return out

    def scan_path(self, rel: str) -> list[Finding]:
        """target = "path" 규칙: 파일 경로/이름 자체로 탐지 (키스토어 등 바이너리 파일도 대상). 줄 번호는 0."""
        best: dict[str, Finding] = {}        # 같은 파일을 여러 규칙이 잡으면 최고 등급 1건
        for r in self.rules:
            if r.target != "path" or r.id in self.ignore.rules or not r.applies_to(rel):
                continue
            m = r.regex.search(rel)
            if not m:
                continue
            res = self._make_finding(r, m, rel, 0, rel)
            if res:
                secret, f = res
                f.secret, f.context, f.raw_context = secret, rel, rel
                old = best.get(secret)
                if old is None or SEVERITY_ORDER[f.severity] < SEVERITY_ORDER[old.severity]:
                    best[secret] = f
        return list(best.values())

    def _make_finding(self, r: Rule, m: re.Match, line: str, lineno: int,
                      rel: str) -> tuple[str, Finding] | None:
        g = r.secret_group if r.secret_group is not None else (m.lastindex or 0)
        try:
            secret = m.group(g)
        except IndexError:
            secret = m.group(0)
        if not secret:
            return None
        low = secret.lower()
        if any(w in low for w in self.cfg.placeholder_words):
            return None
        ent = shannon_entropy(secret)
        if r.min_entropy is not None and ent < r.min_entropy:
            return None
        if any(x.fullmatch(secret) for x in r.exclude_re):
            return None
        if r.validator and not VALIDATORS[r.validator](secret):
            return None
        fp = fingerprint(r.id, rel, secret)
        if fp in self.ignore.fps:
            return None
        start = m.start(g) if g <= (m.lastindex or 0) else m.start()
        return secret, Finding(r.id, r.name, r.severity, r.category, rel, lineno, start + 1,
                               mask(secret), "", fp, round(ent, 2))

    # ---- 전체 검사
    def scan(self, root: Path,
             progress: Callable[[int, int, str], None] | None = None,
             cancel: Callable[[], bool] | None = None) -> list[Finding]:
        """progress(현재번호, 전체파일수, 파일경로) 로 진행상황 전달"""
        root = Path(root)
        findings: list[Finding] = []
        self.stats = Counter()
        files = list(self.iter_files(root))      # 전체 개수를 먼저 세어 진행률(%) 계산
        total = len(files)
        if progress:
            progress(0, total, "")
        for i, (path, rel) in enumerate(files, 1):
            if cancel and cancel():
                break
            if progress:
                progress(i, total, rel)
            findings.extend(self.scan_path(rel))     # 파일 이름 기반 규칙 (바이너리여도 검사)
            text = self.read_text(path)
            if text is None:
                continue
            self.stats["scanned"] += 1
            findings.extend(self.scan_text(text, rel))
        findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.file, f.line))
        return findings


def build_scanner(target: Path, rules_dir: Path | None = None,
                  config_path: Path | None = None) -> tuple[Scanner, list[str]]:
    """규칙/설정/예외목록을 읽어 Scanner 생성. (scanner, 규칙 로드 오류목록)"""
    rules, errors = load_rules(rules_dir)
    cfg = Config.load(config_path)
    base = target if Path(target).is_dir() else Path(target).parent
    ignore = IgnoreList.load(app_dir() / ".secretignore", Path(base) / ".secretignore")
    return Scanner(rules, cfg, ignore), errors
