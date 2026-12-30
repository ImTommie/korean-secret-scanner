"""데스크톱 앱 (tkinter - 파이썬 기본 포함, 인터넷 불필요)"""
from __future__ import annotations

import os
import queue
import threading
import time
import tkinter as tk
from collections import Counter
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from . import __app_name__, __release_date__, __version__
from .core import (SEVERITY_ORDER, Finding, app_dir, build_scanner, load_rules,
                   resolve_rules_dir, rules_fingerprint)
from .report import write_report

SEV_COLORS = {"CRITICAL": "#ffcdd2", "HIGH": "#ffe0b2", "MEDIUM": "#fff9c4",
              "LOW": "#bbdefb", "INFO": "#eceff1"}


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(f"{__app_name__} v{__version__} - 소스코드 중요정보·개인정보 점검")
        self.geometry("1200x720")
        self.minsize(900, 500)
        self.findings: list[Finding] = []
        self.q: queue.Queue = queue.Queue()
        self.cancel_flag = threading.Event()
        self.worker: threading.Thread | None = None
        self.target = tk.StringVar()
        self.rules_dir = tk.StringVar(value=str(resolve_rules_dir()))
        self.sev_filter = tk.StringVar(value="ALL")
        self.search = tk.StringVar()
        self.masking = tk.BooleanVar(value=False)   # 화면 표시용 (저장 리포트는 항상 마스킹)
        self.status = tk.StringVar(value="검사할 폴더를 선택하세요.")
        self._build()
        self.search.trace_add("write", lambda *_: self.refresh_table())
        self.after(100, self.poll)

    # ------------------------------------------------------------ UI
    def _build(self):
        top = ttk.Frame(self, padding=8)
        top.pack(fill="x")
        ttk.Label(top, text="검사 대상").grid(row=0, column=0, sticky="w")
        ttk.Entry(top, textvariable=self.target).grid(row=0, column=1, sticky="ew", padx=4)
        ttk.Button(top, text="폴더 선택", command=self.pick_dir).grid(row=0, column=2)
        ttk.Button(top, text="파일 선택", command=self.pick_file).grid(row=0, column=3, padx=2)
        self.btn_scan = ttk.Button(top, text="▶ 검사 시작", command=self.start_scan)
        self.btn_scan.grid(row=0, column=4, padx=(8, 0))
        self.btn_stop = ttk.Button(top, text="■ 중지", command=self.cancel_flag.set, state="disabled")
        self.btn_stop.grid(row=0, column=5, padx=2)

        ttk.Label(top, text="규칙 폴더").grid(row=1, column=0, sticky="w", pady=(6, 0))
        ttk.Entry(top, textvariable=self.rules_dir).grid(row=1, column=1, sticky="ew", padx=4, pady=(6, 0))
        ttk.Button(top, text="변경", command=self.pick_rules).grid(row=1, column=2, pady=(6, 0))
        ttk.Button(top, text="규칙 열기", command=self.open_rules).grid(row=1, column=3, padx=2, pady=(6, 0))
        ttk.Button(top, text="규칙 점검", command=self.check_rules).grid(row=1, column=4, padx=(8, 0), pady=(6, 0))
        top.columnconfigure(1, weight=1)

        bar = ttk.Frame(self, padding=(8, 0))
        bar.pack(fill="x")
        ttk.Label(bar, text="등급").pack(side="left")
        cb = ttk.Combobox(bar, textvariable=self.sev_filter, width=10, state="readonly",
                          values=["ALL"] + list(SEVERITY_ORDER))
        cb.pack(side="left", padx=4)
        cb.bind("<<ComboboxSelected>>", lambda e: self.refresh_table())
        ttk.Label(bar, text="검색").pack(side="left", padx=(10, 0))
        ttk.Entry(bar, textvariable=self.search, width=30).pack(side="left", padx=4)
        ttk.Checkbutton(bar, text="화면 마스킹", variable=self.masking,
                        command=lambda: (self.refresh_table(), self.show_detail())
                        ).pack(side="left", padx=(10, 0))
        self.summary = ttk.Label(bar, text="")
        self.summary.pack(side="left", padx=12)
        for txt, ext in (("CSV", ".csv"), ("JSON", ".json"), ("HTML 리포트", ".html")):
            ttk.Button(bar, text=f"{txt} 저장", command=lambda x=ext: self.export(x)).pack(side="right", padx=2)

        pane = ttk.PanedWindow(self, orient="vertical")
        pane.pack(fill="both", expand=True, padx=8, pady=6)
        frame = ttk.Frame(pane)
        cols = ("severity", "rule", "file", "line", "masked")
        self.tree = ttk.Treeview(frame, columns=cols, show="headings", selectmode="browse")
        for c, t, w in zip(cols, ("등급", "규칙", "파일", "줄", "값"), (80, 200, 480, 60, 220)):
            self.tree.heading(c, text=t, command=lambda c=c: self.sort_by(c))
            self.tree.column(c, width=w, anchor="center" if c in ("severity", "line") else "w")
        for s, color in SEV_COLORS.items():
            self.tree.tag_configure(s, background=color)
        vs = ttk.Scrollbar(frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vs.set)
        self.tree.pack(side="left", fill="both", expand=True)
        vs.pack(side="right", fill="y")
        self.tree.bind("<<TreeviewSelect>>", self.show_detail)
        self.tree.bind("<Double-1>", self.open_file)
        pane.add(frame, weight=4)

        self.detail = tk.Text(pane, height=7, wrap="word", font=("Consolas", 10))
        pane.add(self.detail, weight=1)

        bottom = ttk.Frame(self, padding=(8, 0, 8, 6))
        bottom.pack(fill="x")
        self.prog = ttk.Progressbar(bottom, mode="determinate", length=200)
        self.prog.pack(side="left")
        self.ver_label = ttk.Label(bottom, foreground="#1565c0", cursor="hand2")
        self.ver_label.pack(side="right")
        self.ver_label.bind("<Button-1>", lambda e: self.show_about())
        ttk.Label(bottom, textvariable=self.status).pack(side="left", padx=8)
        self.update_version_label()

    # ------------------------------------------------------------ 버전
    def update_version_label(self):
        """오른쪽 아래: 프로그램 버전 + 현재 규칙 세트 식별값"""
        self.rules_set = rules_fingerprint(Path(self.rules_dir.get()))
        self.ver_label.config(text=f"v{__version__}  ·  규칙 세트 {self.rules_set}  ⓘ")

    def show_about(self):
        self.update_version_label()
        rules, _ = load_rules(Path(self.rules_dir.get()))
        log = app_dir() / "CHANGELOG.md"
        recent = ""
        if log.exists():
            text = log.read_text(encoding="utf-8", errors="ignore")
            parts = text.split("\n## ")[1:4]          # 최근 3개 버전
            recent = "\n\n".join("## " + p.strip() for p in parts)
        win = tk.Toplevel(self)
        win.title("버전 정보")
        win.geometry("620x460")
        txt = tk.Text(win, wrap="word", font=("Malgun Gothic", 10), padx=10, pady=10)
        txt.pack(fill="both", expand=True)
        txt.insert("end",
            f"{__app_name__}  v{__version__}  ({__release_date__})\n\n"
            f"규칙 폴더 : {self.rules_dir.get()}\n"
            f"활성 규칙 : {len(rules)}개\n"
            f"규칙 세트 : {self.rules_set}   (규칙 파일을 수정하면 값이 바뀝니다)\n\n"
            f"────────── 최근 변경 이력 (CHANGELOG.md) ──────────\n\n{recent or '(CHANGELOG.md 없음)'}")
        txt.config(state="disabled")

    # ------------------------------------------------------------ 선택
    def pick_dir(self):
        d = filedialog.askdirectory(title="검사할 폴더")
        if d:
            self.target.set(d)

    def pick_file(self):
        f = filedialog.askopenfilename(title="검사할 파일")
        if f:
            self.target.set(f)

    def pick_rules(self):
        d = filedialog.askdirectory(title="규칙 폴더", initialdir=self.rules_dir.get())
        if d:
            self.rules_dir.set(d)
            self.update_version_label()

    def open_rules(self):
        try:
            os.startfile(self.rules_dir.get())   # Windows 탐색기로 열기
        except (AttributeError, OSError) as e:
            messagebox.showerror("오류", str(e))

    def check_rules(self):
        rules, errors = load_rules(Path(self.rules_dir.get()))
        msg = f"활성 규칙 {len(rules)}개\n\n" + "\n".join(f"[{r.severity}] {r.id}" for r in rules[:40])
        if len(rules) > 40:
            msg += f"\n... 외 {len(rules) - 40}개"
        if errors:
            messagebox.showwarning("규칙 오류 있음", msg + "\n\n⚠ 오류:\n" + "\n".join(errors))
        else:
            messagebox.showinfo("규칙 점검", msg + "\n\n오류 없음 ✔")

    # ------------------------------------------------------------ 검사
    def start_scan(self):
        target = Path(self.target.get().strip())
        if not target.exists():
            messagebox.showerror("오류", "검사할 경로가 없습니다.")
            return
        scanner, errors = build_scanner(target, Path(self.rules_dir.get()))
        if not scanner.rules:
            messagebox.showerror("활성화된 규칙 없음",
                                 "검사할 규칙을 불러오지 못했습니다.\n\n" + "\n\n".join(errors)
                                 + "\n\n→ [규칙 폴더 변경]으로 rules 폴더를 직접 지정해 보세요.")
            return
        if errors:
            messagebox.showwarning("규칙 오류", "일부 규칙을 건너뜁니다:\n\n" + "\n".join(errors))
        self.findings = []
        self.refresh_table()
        self.update_version_label()        # 규칙 파일이 수정됐을 수 있으므로 갱신
        self.cancel_flag.clear()
        self.btn_scan.config(state="disabled")
        self.btn_stop.config(state="normal")
        self.prog.config(value=0, maximum=1)
        self.status.set("검사 대상 파일 목록 만드는 중...")
        self.started = time.monotonic()

        def work():
            try:
                res = scanner.scan(target,
                                   progress=lambda i, n, rel: self.q.put(("progress", i, n, rel)),
                                   cancel=self.cancel_flag.is_set)
                self.q.put(("done", res, scanner.stats))
            except Exception as e:  # noqa: BLE001
                self.q.put(("error", e))

        self.worker = threading.Thread(target=work, daemon=True)
        self.worker.start()

    def poll(self):
        last = None
        try:
            while True:
                msg = self.q.get_nowait()
                if msg[0] == "progress":
                    last = msg
                elif msg[0] == "done":
                    last = None            # 완료 문구를 '검사 중'으로 덮어쓰지 않도록
                    self.finish(msg[1], msg[2])
                elif msg[0] == "error":
                    last = None
                    self.finish([], None)
                    messagebox.showerror("검사 오류", str(msg[1]))
        except queue.Empty:
            pass
        if last:
            _, i, n, rel = last
            pct = i * 100 // n if n else 0
            self.prog.config(maximum=max(n, 1), value=i)
            self.status.set(f"검사 중... {i:,}/{n:,} 파일 ({pct}%)   {rel[-70:]}")
        self.after(100, self.poll)

    def finish(self, findings, stats):
        self.btn_scan.config(state="normal")
        self.btn_stop.config(state="disabled")
        self.findings = findings
        self.refresh_table()
        stopped = self.cancel_flag.is_set()
        if not stopped:
            self.prog.config(value=self.prog["maximum"])   # 끝나면 막대 100%
        elapsed = time.monotonic() - getattr(self, "started", time.monotonic())
        if stats is not None:
            head = "⏹ 중지됨" if stopped else "✔ 완료"
            self.status.set(f"{head} ({elapsed:.1f}초): 파일 {stats['scanned']}개 검사, {len(findings)}건 탐지 "
                            f"(제외: 바이너리 {stats['skipped_binary']}, 대용량 {stats['skipped_large']}, "
                            f"확장자 {stats['skipped_ext']}, 예외 {stats['skipped_ignore']})")

    # ------------------------------------------------------------ 표시
    def visible(self) -> list[Finding]:
        sev, q = self.sev_filter.get(), self.search.get().lower()
        return [f for f in self.findings
                if (sev == "ALL" or f.severity == sev)
                and (not q or q in f"{f.file} {f.rule_id} {f.rule_name} {self.ctx(f)}".lower())]

    def refresh_table(self):
        self.tree.delete(*self.tree.get_children())
        vis = {id(f) for f in self.visible()}
        for idx, f in enumerate(self.findings):
            if id(f) in vis:
                self.tree.insert("", "end", iid=str(idx), tags=(f.severity,),
                                 values=(f.severity, f.rule_name, f.file,
                                         "파일" if f.line == 0 else
                                         f"{f.line} (×{f.count})" if f.count > 1 else f.line,
                                         self.val(f)))
        cnt = Counter(f.severity for f in self.findings)
        self.summary.config(text="  ".join(f"{s} {cnt.get(s, 0)}" for s in SEVERITY_ORDER)
                            + f"  | 전체 {len(self.findings)}")

    def sort_by(self, col):
        key = {"severity": lambda f: SEVERITY_ORDER[f.severity], "rule": lambda f: f.rule_name,
               "file": lambda f: (f.file, f.line), "line": lambda f: f.line,
               "masked": self.val}[col]
        rev = getattr(self, "_sort", None) == col
        self.findings.sort(key=key, reverse=rev)
        self._sort = None if rev else col
        self.refresh_table()

    def val(self, f: Finding) -> str:
        return f.masked if self.masking.get() or not f.secret else f.secret

    def ctx(self, f: Finding) -> str:
        return f.context if self.masking.get() or not f.raw_context else f.raw_context

    def selected(self) -> Finding | None:
        sel = self.tree.selection()
        return self.findings[int(sel[0])] if sel else None

    def show_detail(self, _=None):
        f = self.selected()
        self.detail.delete("1.0", "end")
        if f:
            self.detail.insert("end",
                f"[{f.severity}] {f.rule_name} ({f.rule_id}) / 분류: {f.category}\n"
                f"위치: {f.file}  {f.line}행 {f.column}열"
                + (f"  (같은 값이 이 파일에 {f.count}회)" if f.count > 1 else "") + "\n"
                f"값: {self.val(f)}   엔트로피: {f.entropy}\n"
                f"내용: {self.ctx(f)}\n"
                f"예외처리하려면 .secretignore 에 추가 →  fp:{f.fingerprint}")

    def open_file(self, _=None):
        f = self.selected()
        if not f:
            return
        base = Path(self.target.get())
        path = base / f.file if base.is_dir() else base
        try:
            os.startfile(path)
        except (AttributeError, OSError) as e:
            messagebox.showerror("오류", str(e))

    def export(self, ext: str):
        if not self.findings:
            messagebox.showinfo("알림", "저장할 결과가 없습니다.")
            return
        path = filedialog.asksaveasfilename(defaultextension=ext, initialfile=f"secret_report{ext}",
                                            filetypes=[(ext.upper()[1:], f"*{ext}")])
        if not path:
            return
        meta = {"target": self.target.get(), "rules_dir": self.rules_dir.get(),
                "rules_set": self.rules_set}
        write_report(self.visible(), Path(path), meta)
        if messagebox.askyesno("저장 완료", f"저장했습니다:\n{path}\n\n열어볼까요?"):
            try:
                os.startfile(path)
            except (AttributeError, OSError):
                pass


def main():
    App().mainloop()


if __name__ == "__main__":
    main()
