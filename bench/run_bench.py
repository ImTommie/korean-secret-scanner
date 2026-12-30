"""
탐지 성능 측정 (표준 라이브러리만 사용)

    python -X utf8 bench/run_bench.py

1) bench/generate.py 로 정답이 붙은 가상 데이터를 만들고
2) 현재 rules/ 로 검사한 뒤
3) 분류별 정밀도·재현율·F1 과 검사 속도를 계산해 bench/RESULTS.md 로 저장합니다.

채점 기준
- 정답(TP): 정답 목록과 같은 파일·같은 줄·같은 값을, 같은 분류의 규칙으로 탐지
- 오탐(FP): 채점 대상 분류의 탐지 중 정답 목록에 없는 것 (함정 값을 잡은 경우 등)
- 미탐(FN): 정답 목록에 있지만 탐지되지 않은 것
- 채점 대상이 아닌 규칙(암호 알고리즘 사용 현황, 취약 코드, 호스트명 등)의 탐지는 점수에서 제외
"""
from __future__ import annotations

import json
import platform
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

import generate  # noqa: E402
from secret_scanner import __app_name__, __version__  # noqa: E402
from secret_scanner.core import build_scanner, mask, rules_fingerprint  # noqa: E402

for s in (sys.stdout, sys.stderr):
    if hasattr(s, "reconfigure"):
        s.reconfigure(errors="replace")

CATEGORY_ORDER = [generate.RRN, generate.CARD, generate.PHONE, generate.EMAIL, generate.NAME,
                  generate.TELECOM, generate.CLOUD, generate.CRED, generate.CRYPTO, generate.IP]

# 규칙 → 평가 분류
RULE_CATEGORY = {
    "kr-rrn": generate.RRN, "credit-card": generate.CARD,
    "kr-mobile": generate.PHONE, "msisdn-intl": generate.PHONE,
    "email": generate.EMAIL, "kr-name-labeled": generate.NAME, "kr-name-surname": generate.NAME,
    "imsi": generate.TELECOM, "imei": generate.TELECOM,
    "internal-ip": generate.IP, "server-ip-port": generate.IP,
}
SOURCE_CATEGORY = {"00_cloud_tokens.toml": generate.CLOUD, "10_credentials.toml": generate.CRED,
                   "15_crypto_keys.toml": generate.CRYPTO}


def category_of(rule) -> str | None:
    return RULE_CATEGORY.get(rule.id) or SOURCE_CATEGORY.get(rule.source)


def same_value(found: str, expected: str) -> bool:
    return found == expected or expected in found or found in expected


def evaluate(findings, labels, rule_cat):
    """정답과 같은 파일·줄·값이면 탐지 성공. 어느 분류의 규칙이 잡았는지는 따로 기록(분류 불일치)."""
    by_pos = defaultdict(list)
    for f in findings:
        cat = rule_cat.get(f.rule_id)
        if cat:
            by_pos[(f.file, f.line)].append((f, cat))
    used: set[int] = set()
    tp, fn = [], []
    for lb in labels:
        cands = [(f, cat) for f, cat in by_pos.get((lb["file"], lb["line"]), [])
                 if id(f) not in used and same_value(f.secret, lb["value"])]
        # 같은 분류로 잡은 것을 우선, 없으면 다른 분류라도 탐지로 인정
        cands.sort(key=lambda x: x[1] != lb["category"])
        if cands:
            f, cat = cands[0]
            used.add(id(f))
            tp.append((lb, f, cat))
        else:
            fn.append(lb)
    fp = [(f, cat) for lst in by_pos.values() for f, cat in lst if id(f) not in used]
    return tp, fn, fp


def pct(a: int, b: int) -> str:
    return f"{a / b * 100:.1f}%" if b else "-"


def f1(p: float, r: float) -> str:
    return f"{2 * p * r / (p + r) * 100:.1f}%" if p + r else "-"


def main() -> int:
    info = generate.main()
    data = json.loads((generate.OUT / "labels.json").read_text(encoding="utf-8"))
    labels = data["labels"]

    # ---------------- 정확도
    acc_dir = generate.OUT / "accuracy"
    scanner, errors = build_scanner(acc_dir)
    if errors:
        print("[규칙오류]", *errors, sep="\n")
    rule_cat = {r.id: c for r in scanner.rules if (c := category_of(r))}
    findings = scanner.scan(acc_dir)
    out_of_scope = sum(1 for f in findings if f.rule_id not in rule_cat)
    tp, fn, fp = evaluate(findings, labels, rule_cat)

    n_lab = Counter(l["category"] for l in labels)
    n_tp = Counter(l["category"] for l, _, _ in tp)
    mismatch = [(l, f, cat) for l, f, cat in tp if cat != l["category"]]
    n_fn = Counter(l["category"] for l in fn)
    n_fp = Counter(cat for _, cat in fp)
    n_known = Counter(l["category"] for l in labels if l["known_limit"])

    rows = []
    for cat in CATEGORY_ORDER:
        t, m, p_ = n_tp[cat], n_fn[cat], n_fp[cat]
        prec = t / (t + p_) if t + p_ else 0.0
        rec = t / (t + m) if t + m else 0.0
        rows.append((cat, n_lab[cat], t, m, p_, pct(t, t + p_), pct(t, t + m), f1(prec, rec),
                     n_known[cat]))
    T, M, P = len(tp), len(fn), len(fp)
    prec_all, rec_all = T / (T + P) if T + P else 0, T / (T + M) if T + M else 0
    known_total = sum(1 for l in labels if l["known_limit"])
    known_missed = sum(1 for l in fn if l["known_limit"])
    rec_wo_known = (T - (known_total - known_missed)) / (len(labels) - known_total) if len(labels) > known_total else 0

    # ---------------- 속도 (3회 측정 중 중앙값)
    speed_dir = generate.OUT / "speed"
    sc2, _ = build_scanner(speed_dir)
    times = []
    for _ in range(3):
        t0 = time.perf_counter()
        sc2.scan(speed_dir)
        times.append(time.perf_counter() - t0)
    sec = sorted(times)[1]
    mb = info["speed_bytes"] / 1024 / 1024
    n_lines = info["speed_files"] * 150

    # ---------------- 출력
    table = ["| 분류 | 정답 수 | 탐지 | 미탐 | 오탐 | 정밀도 | 재현율 | F1 |",
             "|---|---:|---:|---:|---:|---:|---:|---:|"]
    for cat, n, t, m, p_, pr, rc, f, k in rows:
        table.append(f"| {cat} | {n} | {t} | {m}{f' (한계 {k})' if k else ''} | {p_} | {pr} | {rc} | {f} |")
    table.append(f"| **전체** | **{len(labels)}** | **{T}** | **{M}** | **{P}** | **{pct(T, T + P)}** | "
                 f"**{pct(T, T + M)}** | **{f1(prec_all, rec_all)}** |")

    def fn_line(l):
        tag = f" — 알려진 한계: {l['note']}" if l["known_limit"] else ""
        return f"- `{l['file']}:{l['line']}` {l['category']} `{mask(l['value'])}`{tag}"

    def fp_line(item):
        f, cat = item
        return f"- `{f.file}:{f.line}` {cat} / 규칙 `{f.rule_id}` 값 `{f.masked}` — `{f.context[:120]}`"

    fn_unknown = [l for l in fn if not l["known_limit"]]
    fn_known = [l for l in fn if l["known_limit"]]

    md = f"""# 탐지 성능 측정 결과

> 이 파일은 `python -X utf8 bench/run_bench.py` 실행 시 자동으로 다시 만들어집니다.

- 측정 일시: {datetime.now():%Y-%m-%d %H:%M}
- 도구: {__app_name__} v{__version__} / 규칙 세트 `{rules_fingerprint()}` (활성 규칙 {len(scanner.rules)}개)
- 환경: Python {platform.python_version()} / {platform.system()} {platform.release()}
- 데이터: `bench/generate.py` 가 시드 `{data['seed']}` 로 만든 **가상 데이터** (실제 개인정보 아님)
  - 정확도용 파일 {info['accuracy_files']}개 · 정답 {len(labels)}건 · 함정 줄 {data['traps']}개
  - 파일 형식: Java, Python, JS, YAML, properties, .env, SQL, CSV, JSON, 로그, Markdown 등

## 1. 정확도

{chr(10).join(table)}

- **정밀도** = 탐지 / (탐지 + 오탐) — 잡은 것 중 진짜 비율
- **재현율** = 탐지 / (탐지 + 미탐) — 진짜 중에 잡은 비율
- 미탐 칸의 `(한계 N)` 은 아래 '알려진 한계'로 미리 넣어 둔 사례 수입니다.
- 알려진 한계 {known_total}건을 빼고 계산한 재현율: **{rec_wo_known * 100:.1f}%**
- 채점 대상이 아닌 규칙(암호 알고리즘 사용 현황, 내부 호스트명 등)의 탐지 {out_of_scope}건은 점수에서 제외했습니다.

### 알려진 한계 (일부러 넣은 미탐 사례)
{chr(10).join(fn_line(l) for l in fn_known) or '- 없음'}

### 그 외 미탐 ({len(fn_unknown)}건)
{chr(10).join(fn_line(l) for l in fn_unknown) or '- 없음'}

### 오탐 ({len(fp)}건)
{chr(10).join(fp_line(x) for x in fp) or '- 없음'}

### 탐지는 했지만 다른 분류의 규칙이 잡은 경우 ({len(mismatch)}건, 탐지 성공으로 계산)
{chr(10).join(f"- `{l['file']}:{l['line']}` 정답 분류 {l['category']} → 규칙 `{f.rule_id}` ({cat})" for l, f, cat in mismatch) or '- 없음'}

## 2. 검사 속도

| 항목 | 값 |
|---|---|
| 파일 수 | {info['speed_files']:,}개 |
| 용량 / 줄 수 | {mb:.1f} MB / {n_lines:,}줄 |
| 소요 시간 (3회 중 중앙값) | {sec:.2f}초 |
| 처리 속도 | {info['speed_files'] / sec:,.0f} 파일/초 · {mb / sec:.2f} MB/초 |

속도는 PC 성능에 따라 달라집니다. 활성 규칙 {len(scanner.rules)}개를 모든 줄에 적용한 결과입니다.

## 3. 이 측정의 한계
- 데이터와 정답을 도구 제작자가 직접 만들었기 때문에, 실제 소스코드보다 결과가 좋게 나올 수 있습니다.
  특히 함정 값은 '알고 있는 오탐 유형'만 들어 있어 처음 보는 형식의 오탐은 측정되지 않습니다.
- 값의 형식만 보고 판단하므로, 예시용 값(010-1234-5678 등)도 실제 값과 똑같이 탐지됩니다 (의도된 정책).
"""
    (HERE / "RESULTS.md").write_text(md, encoding="utf-8")

    print("\n".join(table))
    print(f"\n알려진 한계 제외 재현율 {rec_wo_known * 100:.1f}% | 미탐 {M}건(한계 {known_missed}) | 오탐 {P}건")
    print(f"속도: {info['speed_files']}파일 {mb:.1f}MB → {sec:.2f}초 ({info['speed_files'] / sec:,.0f} 파일/초)")
    print(f"결과 저장: {HERE / 'RESULTS.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
