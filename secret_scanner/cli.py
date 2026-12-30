"""명령줄 실행:  python scan.py <대상폴더> [-o report.html] [--fail-on HIGH]"""
from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path

from . import __app_name__, __release_date__, __version__
from .core import SEVERITY_ORDER, build_scanner, load_rules, resolve_rules_dir, rules_fingerprint
from .report import write_report


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="secret-scanner", description="소스코드 중요정보 탐지 (오프라인)")
    p.add_argument("target", nargs="?", help="검사할 폴더 또는 파일")
    p.add_argument("-o", "--output", action="append", default=[],
                   help="리포트 파일 (.html/.json/.csv), 여러 번 지정 가능")
    p.add_argument("-r", "--rules", type=Path, help="규칙 폴더 (기본: ./rules)")
    p.add_argument("-c", "--config", type=Path, help="설정 파일 (기본: ./config.toml)")
    p.add_argument("--fail-on", default="HIGH", choices=list(SEVERITY_ORDER) + ["NONE"],
                   help="이 등급 이상 발견 시 종료코드 1 (CI용, 기본 HIGH)")
    p.add_argument("--list-rules", action="store_true", help="로드된 규칙 목록 출력")
    p.add_argument("-q", "--quiet", action="store_true", help="요약만 출력")
    p.add_argument("--version", action="version", version=f"{__app_name__} v{__version__} ({__release_date__})")
    a = p.parse_args(argv)
    for s in (sys.stdout, sys.stderr):   # 콘솔 인코딩 문제로 죽지 않게
        if hasattr(s, "reconfigure"):
            s.reconfigure(errors="replace")

    if a.list_rules:
        rules, errors = load_rules(a.rules)
        for r in rules:
            print(f"{r.severity:8} {r.id:28} {r.name}  ({r.source})")
        for e in errors:
            print("[규칙오류]", e, file=sys.stderr)
        print(f"\n활성 규칙 {len(rules)}개  (규칙 폴더: {resolve_rules_dir(a.rules)}, "
              f"규칙 세트 {rules_fingerprint(a.rules)}, {__app_name__} v{__version__})")
        return 0

    if not a.target:
        p.error("검사할 대상 경로를 지정하세요")
    target = Path(a.target)
    if not target.exists():
        p.error(f"경로가 없습니다: {target}")

    scanner, errors = build_scanner(target, a.rules, a.config)
    for e in errors:
        print("[규칙오류]", e, file=sys.stderr)
    if not scanner.rules:
        print("활성화된 규칙이 없어 검사를 중단합니다. -r 옵션으로 rules 폴더를 지정하세요.", file=sys.stderr)
        return 2
    print(f"{__app_name__} v{__version__} | 규칙 세트 {rules_fingerprint(a.rules)}", file=sys.stderr)
    print(f"규칙 {len(scanner.rules)}개 로드 ({resolve_rules_dir(a.rules)}), "
          f"검사 시작: {target.resolve()}", file=sys.stderr)

    findings = scanner.scan(target)

    if not a.quiet:
        for f in findings:
            print(f"[{f.severity:8}] {f.file}:{f.line}  {f.rule_name}  {f.masked}")
            print(f"           {f.context}")
    cnt = Counter(f.severity for f in findings)
    st = scanner.stats
    print(f"\n검사 파일 {st['scanned']}개 (제외: 바이너리 {st['skipped_binary']}, "
          f"대용량 {st['skipped_large']}, 확장자 {st['skipped_ext']}, 예외 {st['skipped_ignore']})")
    print("탐지 결과: " + ", ".join(f"{s} {cnt.get(s, 0)}" for s in SEVERITY_ORDER) + f"  (총 {len(findings)}건)")

    meta = {"target": str(target.resolve()), "rules": len(scanner.rules),
            "rules_set": rules_fingerprint(a.rules), "files": st["scanned"]}
    for out in a.output:
        write_report(findings, Path(out), meta)
        print(f"리포트 저장: {out}")

    if a.fail_on != "NONE":
        limit = SEVERITY_ORDER[a.fail_on]
        if any(SEVERITY_ORDER[f.severity] <= limit for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
