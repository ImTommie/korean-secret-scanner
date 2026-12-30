"""리포트 출력: JSON / CSV / HTML(외부 리소스 없는 단일 파일)"""
from __future__ import annotations

import csv
import html
import json
from collections import Counter
from datetime import datetime
from pathlib import Path

from .core import Finding, SEVERITY_ORDER

FIELDS = ["severity", "rule_id", "rule_name", "category", "file", "line", "column",
          "count", "masked", "context", "fingerprint", "entropy"]


def write_json(findings: list[Finding], path: Path, meta: dict | None = None):
    data = {"generated_at": datetime.now().isoformat(timespec="seconds"),
            "meta": meta or {},
            "summary": dict(Counter(f.severity for f in findings)),
            "findings": [f.to_dict() for f in findings]}
    Path(path).write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


# 엑셀이 수식으로 해석하는 첫 글자 (예: YAML 목록 "- password: ..." → #NAME? 오류, 수식 주입)
_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def _csv_safe(value):
    """수식으로 해석될 수 있는 문자열 앞에 ' 를 붙여 엑셀이 글자 그대로 보여주게 함"""
    if isinstance(value, str) and value.startswith(_FORMULA_START):
        return "'" + value
    return value


def write_csv(findings: list[Finding], path: Path):
    # utf-8-sig: 엑셀에서 한글 안 깨지게
    with open(path, "w", newline="", encoding="utf-8-sig") as fp:
        w = csv.DictWriter(fp, fieldnames=FIELDS)
        w.writeheader()
        for f in findings:
            w.writerow({k: _csv_safe(getattr(f, k)) for k in FIELDS})


COLORS = {"CRITICAL": "#b71c1c", "HIGH": "#e65100", "MEDIUM": "#f9a825",
          "LOW": "#1565c0", "INFO": "#607d8b"}


def write_html(findings: list[Finding], path: Path, meta: dict | None = None):
    meta = meta or {}
    cnt = Counter(f.severity for f in findings)
    e = html.escape
    cards = "".join(
        f'<div class="card" style="border-color:{COLORS[s]}"><b style="color:{COLORS[s]}">{cnt.get(s, 0)}</b><span>{s}</span></div>'
        for s in SEVERITY_ORDER)
    rows = "".join(
        f'<tr data-sev="{f.severity}"><td><span class="sev" style="background:{COLORS[f.severity]}">{f.severity}</span></td>'
        f"<td>{e(f.rule_name)}<div class=sub>{e(f.rule_id)}</div></td>"
        f"<td class=mono>{e(f.file)}:{f.line}"
        + (f"<div class=sub>같은 값 {f.count}회</div>" if f.count > 1 else "") + "</td>"
        f"<td class=mono>{e(f.masked)}</td>"
        f"<td class=mono>{e(f.context)}</td>"
        f"<td class='mono sub'>{f.fingerprint}</td></tr>"
        for f in findings)
    meta_html = " · ".join(f"{e(str(k))}: {e(str(v))}" for k, v in meta.items())
    doc = f"""<!DOCTYPE html><html lang="ko"><head><meta charset="utf-8">
<title>개인정보검출기 점검 결과</title><style>
body{{font-family:'Malgun Gothic',sans-serif;margin:24px;color:#222;background:#fafafa}}
h1{{margin:0 0 4px}} .meta{{color:#666;font-size:13px;margin-bottom:16px}}
.cards{{display:flex;gap:10px;margin-bottom:16px}}
.card{{border-left:5px solid;background:#fff;padding:8px 16px;box-shadow:0 1px 2px #0002;cursor:pointer}}
.card b{{font-size:22px;display:block}} .card span{{font-size:12px;color:#555}}
table{{border-collapse:collapse;width:100%;background:#fff;font-size:13px}}
th,td{{border-bottom:1px solid #eee;padding:6px 8px;text-align:left;vertical-align:top}}
th{{background:#333;color:#fff;position:sticky;top:0}}
.sev{{color:#fff;padding:2px 6px;border-radius:3px;font-size:11px}}
.mono{{font-family:Consolas,monospace;word-break:break-all}} .sub{{color:#888;font-size:11px}}
input{{padding:6px;width:300px;margin-bottom:10px}}
</style></head><body>
<h1>소스코드 중요정보 점검 결과</h1>
<div class="meta">생성: {datetime.now():%Y-%m-%d %H:%M:%S} · 총 {len(findings)}건 · {meta_html}</div>
<div class="cards">{cards}<div class="card" style="border-color:#999" data-all><b>{len(findings)}</b><span>ALL</span></div></div>
<input id="q" placeholder="검색 (파일명, 규칙 등)">
<table><thead><tr><th>등급</th><th>규칙</th><th>위치</th><th>값(마스킹)</th><th>내용</th><th>fingerprint</th></tr></thead>
<tbody>{rows}</tbody></table>
<script>
let sev=null;const q=document.getElementById('q');
function f(){{const t=q.value.toLowerCase();document.querySelectorAll('tbody tr').forEach(r=>{{
r.style.display=((!sev||r.dataset.sev===sev)&&r.innerText.toLowerCase().includes(t))?'':'none'}})}}
q.oninput=f;document.querySelectorAll('.card').forEach(c=>c.onclick=()=>{{
sev=c.hasAttribute('data-all')?null:c.querySelector('span').innerText;f()}});
</script></body></html>"""
    Path(path).write_text(doc, encoding="utf-8")


def write_report(findings: list[Finding], path: Path, meta: dict | None = None):
    from . import __app_name__, __version__
    meta = {"tool": f"{__app_name__} v{__version__}", **(meta or {})}   # 리포트에 버전 기록
    path = Path(path)
    ext = path.suffix.lower()
    if ext == ".json":
        write_json(findings, path, meta)
    elif ext == ".csv":
        write_csv(findings, path)
    elif ext in (".html", ".htm"):
        write_html(findings, path, meta)
    else:
        raise ValueError(f"지원하지 않는 형식: {ext} (.json/.csv/.html)")
