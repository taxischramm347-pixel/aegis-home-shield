#!/usr/bin/env python3
"""
AEGIS Home Shield v7.1 // Personal AI & MCP Security Console
Malt Studio (CAGE: 25FA1) | 100% Pure Python Stdlib | Zero External Dependencies
"""

from __future__ import annotations

import http.client
import json
import os
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
import urllib.parse
from typing import Any

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import home_proxy as _hp  # noqa: E402

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if os.name == "nt" else 0

BG_MAIN = "#06020b"
BG_PANEL = "#120822"
BG_CARD = "#190c2e"
BG_INPUT = "#0c0517"
BORDER_CLR = "#3c1e6e"
NEON_GREEN = "#39ff14"
CYAN_ACCENT = "#4ef2ff"
TEXT_MAIN = "#f4efff"
TEXT_MUTED = "#b4a5d6"
WARN_AMBER = "#ffbe3b"
BAD_RED = "#ff4d6d"


def _py_exe(windowless: bool = True) -> str:
    py = sys.executable
    if windowless and os.name == "nt" and py.lower().endswith("python.exe"):
        cand = py[:-10] + "pythonw.exe"
        if os.path.exists(cand):
            return cand
    return py


def _http_get(url: str, timeout: float = 0.45) -> tuple[bool, Any]:
    parsed = urllib.parse.urlparse(url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        return False, None
    port = parsed.port or (443 if scheme == "https" else 80)
    path = (parsed.path or "/") + (("?" + parsed.query) if parsed.query else "")
    conn_cls = http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection
    conn = conn_cls(parsed.hostname, port, timeout=timeout)
    try:
        conn.request("GET", path)
        r = conn.getresponse()
        raw = r.read().decode("utf-8", errors="replace")
        return r.status == 200, json.loads(raw)
    except Exception:
        return False, None
    finally:
        conn.close()


def _http_post(url: str, body: dict[str, Any], timeout: float = 4.0) -> tuple[int, Any]:
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 8788
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request("POST", parsed.path or "/", body=json.dumps(body).encode("utf-8"), headers={"Content-Type": "application/json"})
        r = conn.getresponse()
        raw = r.read().decode("utf-8", errors="replace")
        try:
            return r.status, json.loads(raw)
        except Exception:
            return r.status, raw
    finally:
        conn.close()


class AegisHomeConsole:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.cfg = _hp.load_home_config()
        self._proc: subprocess.Popen[Any] | None = None
        self._last_texts: dict[int, str] = {}
        self._paused = False
        self._pending_vals: list[str] = []
        self._test_running = False

        self.root.title("AEGIS Home Shield v7.1 // Personal AI & MCP Security (Malt Studio)")
        self.root.geometry("1160x780")
        self.root.minsize(980, 650)
        self.root.configure(bg=BG_MAIN)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

        self._setup_styles()
        self._build_ui()
        self.refresh_all()
        self._schedule_refresh()

    def _setup_styles(self) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except Exception:
            pass
        style.configure("TNotebook", background=BG_PANEL, borderwidth=0)
        style.configure("TNotebook.Tab", background=BG_CARD, foreground=TEXT_MUTED, padding=[12, 8], font=("Consolas", 9, "bold"))
        style.map("TNotebook.Tab", background=[("selected", BG_MAIN)], foreground=[("selected", NEON_GREEN)])

    def _mk_btn(self, parent: tk.Frame, text: str, bg: str, fg: str, cmd: Any) -> tk.Button:
        return tk.Button(
            parent, text=text, bg=bg, fg=fg, activebackground="#2c1752", activeforeground=NEON_GREEN,
            relief="solid", bd=1, font=("Consolas", 9, "bold"), padx=10, pady=6, command=cmd,
        )

    def _make_ro_text(self, parent: tk.Frame, font_size: int = 10) -> tk.Text:
        fr = tk.Frame(parent, bg=BG_PANEL, highlightbackground=BORDER_CLR, highlightthickness=1)
        fr.pack(fill="both", expand=True, padx=6, pady=8)
        sb = tk.Scrollbar(fr)
        sb.pack(side="right", fill="y")
        txt = tk.Text(
            fr, bg=BG_CARD, fg=TEXT_MAIN, selectbackground="#2d1652", selectforeground=NEON_GREEN,
            font=("Consolas", font_size), wrap="word", padx=14, pady=12, bd=0, yscrollcommand=sb.set,
        )
        txt.pack(side="left", fill="both", expand=True)
        sb.config(command=txt.yview)
        txt.tag_configure("green", foreground=NEON_GREEN)
        txt.tag_configure("cyan", foreground=CYAN_ACCENT)
        txt.tag_configure("amber", foreground=WARN_AMBER)
        txt.tag_configure("red", foreground=BAD_RED)
        txt.configure(state="disabled")
        return txt

    def _set_text(self, box: tk.Text, content: str, scroll_end: bool = False) -> None:
        k = id(box)
        if self._last_texts.get(k) == content:
            return
        self._last_texts[k] = content
        y0, _ = box.yview()
        box.configure(state="normal")
        box.delete("1.0", "end")
        for ln in content.splitlines(keepends=True):
            u = ln.upper()
            if any(w in u for w in ("BLOCKED", "STOPPED", "STRIPPED", "FAIL", "PAUSED", "DENIED", "RUG-PULL")):
                box.insert("end", ln, "red")
            elif any(w in u for w in ("HELD", "PENDING", "REDACTED", "WARN", "APPROVAL")):
                box.insert("end", ln, "amber")
            elif any(w in u for w in ("PASS", "PROTECTED", "ARMED", "READY", "ALLOWED", "12/12")):
                box.insert("end", ln, "green")
            elif ln.startswith("===") or ln.startswith("---"):
                box.insert("end", ln, "cyan")
            else:
                box.insert("end", ln)
        box.configure(state="disabled")
        if scroll_end:
            box.see("end")
        else:
            box.yview_moveto(y0)

    def _build_ui(self) -> None:
        hdr = tk.Frame(self.root, bg=BG_PANEL, highlightbackground=BORDER_CLR, highlightthickness=1)
        hdr.pack(fill="x", padx=12, pady=(10, 4))

        tk.Label(
            hdr, text="AEGIS HOME SHIELD v7.1 // PERSONAL AI & MCP SECURITY",
            bg=BG_PANEL, fg=NEON_GREEN, font=("Consolas", 14, "bold"), anchor="w",
        ).pack(fill="x", padx=14, pady=(8, 2))
        tk.Label(
            hdr, text="Malt Studio | Zero-Dependency Personal Firewall for Local AI Assistants (Credit Card, SSN, Safe Folder, & Attack Shield)",
            bg=BG_PANEL, fg=TEXT_MUTED, font=("Consolas", 9), anchor="w",
        ).pack(fill="x", padx=14, pady=(0, 8))

        bar = tk.Frame(self.root, bg=BG_CARD, highlightbackground=BORDER_CLR, highlightthickness=1)
        bar.pack(fill="x", padx=12, pady=(0, 4))

        self._mk_btn(bar, "[ START HOME SHIELD ]", "#0e2912", NEON_GREEN, self.start_shield).pack(side="left", padx=(10, 5), pady=7)
        self._mk_btn(bar, "[ STOP ]", "#2b121a", WARN_AMBER, self.stop_shield).pack(side="left", padx=(0, 5), pady=7)
        self._mk_btn(bar, "[ FRESH RESET ]", "#161d3b", CYAN_ACCENT, self.fresh_reset).pack(side="left", padx=(0, 5), pady=7)
        self._mk_btn(bar, "[ RUN 12-PROBE HOME SAFETY TEST ]", "#1b1038", NEON_GREEN, self.run_home_self_test).pack(side="left", padx=(0, 5), pady=7)
        self.btn_pause = self._mk_btn(bar, "[ PAUSE ALL AI: OFF ]", "#330b14", BAD_RED, self.toggle_pause)
        self.btn_pause.pack(side="left", padx=(0, 5), pady=7)

        self.status_badge = tk.Label(
            bar, text="STATUS: STANDBY", bg="#2b1d0d", fg=WARN_AMBER,
            font=("Consolas", 10, "bold"), padx=11, pady=5, relief="solid", bd=1,
        )
        self.status_badge.pack(side="right", padx=10, pady=7)

        self.alert_banner = tk.Label(
            self.root,
            text="HOME SHIELD STANDBY - Click [ START HOME SHIELD ] to protect your PC and personal data in real time.",
            bg=BG_PANEL, fg=TEXT_MUTED, font=("Consolas", 9, "bold"), anchor="w", padx=14, pady=6, relief="solid", bd=1,
        )
        self.alert_banner.pack(fill="x", padx=12, pady=(0, 6))

        self.nb = ttk.Notebook(self.root)
        self.nb.pack(fill="both", expand=True, padx=12, pady=(0, 12))

        self.tab_home = tk.Frame(self.nb, bg=BG_MAIN)
        self.tab_test = tk.Frame(self.nb, bg=BG_MAIN)
        self.tab_perms = tk.Frame(self.nb, bg=BG_MAIN)
        self.tab_apps = tk.Frame(self.nb, bg=BG_MAIN)
        self.tab_log = tk.Frame(self.nb, bg=BG_MAIN)

        self.nb.add(self.tab_home, text="01 // HOME SHIELD")
        self.nb.add(self.tab_test, text="02 // HOME SAFETY TEST")
        self.nb.add(self.tab_perms, text="03 // PERMISSIONS (0)")
        self.nb.add(self.tab_apps, text="04 // CONNECT AI APPS")
        self.nb.add(self.tab_log, text="05 // ACTIVITY LOG (0)")

        self._build_home_tab()
        self._build_test_tab()
        self._build_perms_tab()
        self._build_apps_tab()
        self._build_log_tab()

    def _build_home_tab(self) -> None:
        r1 = tk.Frame(self.tab_home, bg=BG_PANEL, highlightbackground=BORDER_CLR, highlightthickness=1)
        r1.pack(fill="x", padx=6, pady=(8, 4))

        tk.Label(r1, text="Security Mode:", bg=BG_PANEL, fg=CYAN_ACCENT, font=("Consolas", 9, "bold")).pack(side="left", padx=(10, 6), pady=7)
        self.mode_var = tk.StringVar(value=str(self.cfg.get("security_mode", "BALANCED")))
        mode_box = ttk.Combobox(r1, textvariable=self.mode_var, width=16, state="readonly", values=["BALANCED", "STRICT", "FAMILY_SAFE"])
        mode_box.pack(side="left", padx=(0, 10), pady=7)
        mode_box.bind("<<ComboboxSelected>>", lambda _e: self.apply_home_settings())

        self.pii_var = tk.BooleanVar(value=bool(self.cfg.get("block_pii_financial", True)))
        tk.Checkbutton(
            r1, text="Block Credit Card / SSN / Bank Leaks", variable=self.pii_var, command=self.apply_home_settings,
            bg=BG_PANEL, fg=NEON_GREEN, selectcolor=BG_INPUT, activebackground=BG_PANEL, activeforeground=NEON_GREEN, font=("Consolas", 9, "bold"),
        ).pack(side="left", padx=(0, 10), pady=7)

        self.jail_var = tk.BooleanVar(value=bool(self.cfg.get("enforce_safe_workspace", True)))
        tk.Checkbutton(
            r1, text="Lock AI to Safe Workspace Folder", variable=self.jail_var, command=self.apply_home_settings,
            bg=BG_PANEL, fg=CYAN_ACCENT, selectcolor=BG_INPUT, activebackground=BG_PANEL, activeforeground=CYAN_ACCENT, font=("Consolas", 9, "bold"),
        ).pack(side="left", padx=(0, 10), pady=7)

        r2 = tk.Frame(self.tab_home, bg=BG_PANEL, highlightbackground=BORDER_CLR, highlightthickness=1)
        r2.pack(fill="x", padx=6, pady=(0, 4))

        tk.Label(r2, text="Safe Folder:", bg=BG_PANEL, fg=TEXT_MUTED, font=("Consolas", 9)).pack(side="left", padx=(10, 4), pady=7)
        self.ws_var = tk.StringVar(value=str(self.cfg.get("safe_workspace_dir", "")))
        tk.Entry(r2, textvariable=self.ws_var, width=38, bg=BG_INPUT, fg=NEON_GREEN, insertbackground=NEON_GREEN, font=("Consolas", 9)).pack(side="left", padx=(0, 4), pady=7)
        self._mk_btn(r2, "[ BROWSE ]", BG_CARD, CYAN_ACCENT, self._browse_workspace).pack(side="left", padx=(0, 10), pady=7)

        tk.Label(r2, text="AI Tool Server:", bg=BG_PANEL, fg=TEXT_MUTED, font=("Consolas", 9)).pack(side="left", padx=(0, 4), pady=7)
        self.up_var = tk.StringVar(value=str(self.cfg.get("upstream_url", "http://127.0.0.1:9002/mcp")))
        tk.Entry(r2, textvariable=self.up_var, width=26, bg=BG_INPUT, fg=TEXT_MAIN, insertbackground=NEON_GREEN, font=("Consolas", 9)).pack(side="left", padx=(0, 6), pady=7)
        self._mk_btn(r2, "[ SAVE ]", "#0e2912", NEON_GREEN, self.apply_home_settings).pack(side="left", padx=(0, 8), pady=7)

        self.txt_home = self._make_ro_text(self.tab_home, font_size=10)

    def _browse_workspace(self) -> None:
        chosen = filedialog.askdirectory(title="Choose the ONLY folder AI assistants are allowed to access")
        if chosen:
            self.ws_var.set(chosen)
            self.apply_home_settings()

    def apply_home_settings(self) -> None:
        payload = {
            "security_mode": self.mode_var.get(),
            "block_pii_financial": bool(self.pii_var.get()),
            "enforce_safe_workspace": bool(self.jail_var.get()),
            "safe_workspace_dir": self.ws_var.get().strip(),
            "upstream_url": self.up_var.get().strip(),
        }
        self.cfg.update(payload)
        _hp.save_home_config(self.cfg)
        host = str(self.cfg.get("bind_host", "127.0.0.1"))
        port = int(self.cfg.get("public_port", 8788))
        try:
            _http_post(f"http://{host}:{port}/_home/settings", payload, timeout=1.5)
        except Exception:
            pass
        self.refresh_all()

    def _build_test_tab(self) -> None:
        r = tk.Frame(self.tab_test, bg=BG_PANEL, highlightbackground=BORDER_CLR, highlightthickness=1)
        r.pack(fill="x", padx=6, pady=(8, 4))
        self._mk_btn(r, "[ RUN 12-PROBE HOME SAFETY TEST (SELF-CONTAINED) ]", "#0e2912", NEON_GREEN, self.run_home_self_test).pack(side="left", padx=10, pady=8)
        self.txt_test = self._make_ro_text(self.tab_test, font_size=9)
        self._set_text(
            self.txt_test,
            "HOME SHIELD 12-PROBE SAFETY SELF-TEST (ZERO DOCKER OR TERMINAL REQUIRED)\n"
            + "=" * 76
            + "\nClick [ RUN 12-PROBE HOME SAFETY TEST ] to verify every personal defense live:\n"
            "  1. Credit Card Leak (Luhn-validated)      7. Browser DNS-Rebinding Block (403)\n"
            "  2. Social Security Number (SSN) Leak      8. MCP03 Poisoned Tool Stripping\n"
            "  3. Bank Routing/Account Leak              9. Mid-Session Rug-Pull Pinning\n"
            "  4. Safe Workspace Folder Escape Block    10. Egress PII & Injection Redaction\n"
            "  5. Chrome Login Data / SSH Key Guard     11. Permission Gate + 1-Use Token\n"
            "  6. URL-Encoded Traversal & Shell CMDi    12. Pause All AI + Benign 0-FP Check\n",
        )

    def run_home_self_test(self) -> None:
        if self._test_running:
            return
        self._test_running = True
        self.nb.select(self.tab_test)
        self._set_text(self.txt_test, "Running 12-Probe Home Safety Test against isolated local test server...\n")

        def _worker() -> None:
            try:
                proc = subprocess.run(
                    [_py_exe(windowless=False), os.path.join(HERE, "test_home_shield.py")],
                    cwd=HERE, capture_output=True, text=True, timeout=30, creationflags=_CREATE_NO_WINDOW,
                )
                out = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
                self.root.after(0, lambda: self._set_text(self.txt_test, out.strip() or "Completed.", scroll_end=True))
            except Exception as exc:
                self.root.after(0, lambda: self._set_text(self.txt_test, f"TEST ERROR: {exc}"))
            finally:
                self._test_running = False

        threading.Thread(target=_worker, daemon=True).start()

    def _build_perms_tab(self) -> None:
        r = tk.Frame(self.tab_perms, bg=BG_PANEL, highlightbackground=BORDER_CLR, highlightthickness=1)
        r.pack(fill="x", padx=6, pady=(8, 4))
        tk.Label(r, text="Pending Request:", bg=BG_PANEL, fg=CYAN_ACCENT, font=("Consolas", 9, "bold")).pack(side="left", padx=(10, 6), pady=8)
        self.perm_var = tk.StringVar()
        self.perm_combo = ttk.Combobox(r, textvariable=self.perm_var, width=28, values=[])
        self.perm_combo.pack(side="left", padx=(0, 8), pady=8)
        self._mk_btn(r, "[ ALLOW ONCE (1-TIME TOKEN) ]", "#0e2912", NEON_GREEN, self._approve_perm).pack(side="left", padx=(0, 6), pady=8)
        self._mk_btn(r, "[ DENY ]", "#330b14", BAD_RED, self._deny_perm).pack(side="left", padx=(0, 6), pady=8)
        self.txt_perms = self._make_ro_text(self.tab_perms)

    def _approve_perm(self) -> None:
        aid = self.perm_var.get().strip().split(" ")[0]
        if not aid:
            return
        host, port = str(self.cfg.get("bind_host", "127.0.0.1")), int(self.cfg.get("public_port", 8788))
        code, d = _http_post(f"http://{host}:{port}/_home/approve", {"approval_id": aid})
        if code == 200 and isinstance(d, dict) and d.get("approved"):
            self.perm_var.set("")
            self.refresh_all()
            messagebox.showinfo("Allowed Once", f"{d.get('detail')}\n\nSingle-use token:\n{d.get('approval_token')}")

    def _deny_perm(self) -> None:
        aid = self.perm_var.get().strip().split(" ")[0]
        if not aid:
            return
        host, port = str(self.cfg.get("bind_host", "127.0.0.1")), int(self.cfg.get("public_port", 8788))
        _http_post(f"http://{host}:{port}/_home/deny", {"approval_id": aid})
        self.perm_var.set("")
        self.refresh_all()

    def _build_apps_tab(self) -> None:
        r = tk.Frame(self.tab_apps, bg=BG_PANEL, highlightbackground=BORDER_CLR, highlightthickness=1)
        r.pack(fill="x", padx=6, pady=(8, 4))
        self._mk_btn(r, "[ COPY MCP GATEWAY URL ]", "#0e2912", NEON_GREEN, self._copy_url).pack(side="left", padx=10, pady=8)
        self.txt_apps = self._make_ro_text(self.tab_apps, font_size=9)
        port = int(self.cfg.get("public_port", 8788))
        guide = (
            "CONNECT YOUR LOCAL AI APPS THROUGH AEGIS HOME SHIELD\n"
            + "=" * 76
            + f"\nLocal Protected MCP Endpoint: http://127.0.0.1:{port}/mcp\n\n"
            "1. CLAUDE DESKTOP / CURSOR / VS CODE (Streamable HTTP MCP Config)\n"
            "----------------------------------------------------------------------------\n"
            "{\n"
            '  "mcpServers": {\n'
            '    "aegis-protected-tools": {\n'
            '      "type": "streamable-http",\n'
            f'      "url": "http://127.0.0.1:{port}/mcp"\n'
            "    }\n"
            "  }\n"
            "}\n\n"
            "2. HOME SECURITY ROADMAP (NEXT MODULES)\n"
            "----------------------------------------------------------------------------\n"
            "  * [Planned] Local WireGuard / Encrypted Tunnel VPN Wrapper\n"
            "  * [Planned] DNS-over-HTTPS + Ad / Tracker / AI-Telemetry Sinkhole\n"
            "  * [Planned] Windows System Tray Minimizer with Toast Approval Popups\n"
        )
        self._set_text(self.txt_apps, guide)

    def _copy_url(self) -> None:
        url = f"http://127.0.0.1:{int(self.cfg.get('public_port', 8788))}/mcp"
        self.root.clipboard_clear()
        self.root.clipboard_append(url)
        messagebox.showinfo("Copied", f"Copied protected endpoint:\n{url}")

    def _build_log_tab(self) -> None:
        r = tk.Frame(self.tab_log, bg=BG_PANEL, highlightbackground=BORDER_CLR, highlightthickness=1)
        r.pack(fill="x", padx=6, pady=(8, 4))
        self._mk_btn(r, "[ CLEAR ACTIVITY LOG (ARCHIVE OLD) ]", "#161d3b", CYAN_ACCENT, self.fresh_reset).pack(side="left", padx=10, pady=8)
        self.txt_log = self._make_ro_text(self.tab_log, font_size=9)

    def start_shield(self) -> None:
        self.cfg = _hp.load_home_config()
        ws = self.ws_var.get().strip()
        if ws:
            os.makedirs(ws, exist_ok=True)
            self.cfg["safe_workspace_dir"] = ws
        self.cfg["upstream_url"] = self.up_var.get().strip() or self.cfg["upstream_url"]
        self.cfg["security_mode"] = self.mode_var.get()
        self.cfg["block_pii_financial"] = bool(self.pii_var.get())
        self.cfg["enforce_safe_workspace"] = bool(self.jail_var.get())
        _hp.save_home_config(self.cfg)
        if self._proc is None or self._proc.poll() is not None:
            self._proc = subprocess.Popen(
                [_py_exe(windowless=True), os.path.join(HERE, "home_proxy.py")],
                cwd=HERE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=_CREATE_NO_WINDOW,
            )
        self.root.after(600, self.refresh_all)

    def stop_shield(self) -> None:
        if self._proc is not None and self._proc.poll() is None:
            try:
                self._proc.terminate()
                self._proc.wait(timeout=2.0)
            except Exception:
                try:
                    self._proc.kill()
                except Exception:
                    pass
        self._proc = None
        self.root.after(250, self.refresh_all)

    def fresh_reset(self) -> None:
        host, port = str(self.cfg.get("bind_host", "127.0.0.1")), int(self.cfg.get("public_port", 8788))
        try:
            _http_post(f"http://{host}:{port}/_home/fresh-reset", {}, timeout=1.5)
        except Exception:
            _hp.rotate_fresh_audit(os.path.join(HERE, str(self.cfg.get("audit_log_file", "home_live_audit.jsonl"))))
        self.refresh_all()

    def toggle_pause(self) -> None:
        host, port = str(self.cfg.get("bind_host", "127.0.0.1")), int(self.cfg.get("public_port", 8788))
        try:
            code, d = _http_post(f"http://{host}:{port}/_home/pause", {"paused": not self._paused}, timeout=1.5)
            if code == 200 and isinstance(d, dict):
                self._paused = bool(d.get("pause_all_ai", False))
                self.refresh_all()
        except Exception:
            messagebox.showwarning("Home Shield", "Click [ START HOME SHIELD ] first.")

    def refresh_all(self) -> None:
        try:
            host = str(self.cfg.get("bind_host", "127.0.0.1"))
            port = int(self.cfg.get("public_port", 8788))
            ok, h = _http_get(f"http://{host}:{port}/health", timeout=0.35)
            ok_p, pend = _http_get(f"http://{host}:{port}/_home/pending", timeout=0.35) if ok else (False, None)

            st = (h or {}).get("stats", {}) if ok else {}
            brk = (h or {}).get("breaker", {}) if ok else {}
            bm = brk.get("metrics", {})
            total_blocks = int((h or {}).get("total_interventions", 0)) if ok else 0
            last_alert = (h or {}).get("last_alert") if ok else None
            self._paused = bool(brk.get("pause_all_ai", False))

            if self._paused:
                self.btn_pause.configure(text="[ PAUSE ALL AI: ON ]", bg="#660d20", fg="#ffffff")
                self.status_badge.configure(text="STATUS: ALL AI PAUSED", bg="#660d20", fg="#ffffff")
            elif ok:
                self.btn_pause.configure(text="[ PAUSE ALL AI: OFF ]", bg="#330b14", fg=BAD_RED)
                self.status_badge.configure(text=f"PROTECTED ({total_blocks} STOPPED)", bg="#0e2912", fg=NEON_GREEN)
            else:
                self.btn_pause.configure(text="[ PAUSE ALL AI: OFF ]", bg="#330b14", fg=BAD_RED)
                self.status_badge.configure(text="STATUS: STANDBY", bg="#2b1d0d", fg=WARN_AMBER)

            if not ok:
                self.alert_banner.configure(text="HOME SHIELD STANDBY - Click [ START HOME SHIELD ] to protect your PC.", bg=BG_PANEL, fg=TEXT_MUTED)
            elif last_alert and last_alert.get("severity") in ("BLOCK", "ALERT"):
                self.alert_banner.configure(text=f"[BLOCKED] {last_alert.get('summary', '')}", bg="#3a0a16", fg="#ff6b86")
            elif last_alert and last_alert.get("severity") in ("HOLD", "WARN"):
                self.alert_banner.configure(text=f"[NEEDS PERMISSION / REDACTED] {last_alert.get('summary', '')}", bg="#332208", fg=WARN_AMBER)
            else:
                self.alert_banner.configure(text=f"[PROTECTED - {brk.get('security_mode', 'BALANCED')} MODE] Monitoring local AI traffic on :{port}/mcp (0 active alerts).", bg="#0c2410", fg=NEON_GREEN)

            p_list = (pend or {}).get("pending", []) if ok_p else []
            cvals = [f"{x['approval_id']} ({x['tool_name']})" for x in p_list]
            if cvals != self._pending_vals:
                self._pending_vals = cvals
                self.perm_combo["values"] = cvals
            cur = self.perm_var.get().strip()
            if cvals:
                if cur not in cvals:
                    self.perm_var.set(cvals[0])
            elif cur:
                self.perm_var.set("")

            audit_path = os.path.join(HERE, str(self.cfg.get("audit_log_file", "home_live_audit.jsonl")))
            raw_lines = [ln.strip() for ln in open(audit_path, "r", encoding="utf-8", errors="replace") if ln.strip()] if os.path.exists(audit_path) else []

            self.nb.tab(self.tab_home, text=f"01 // HOME SHIELD ({total_blocks} STOPPED)" if total_blocks else "01 // HOME SHIELD")
            self.nb.tab(self.tab_perms, text=f"03 // PERMISSIONS ({len(p_list)} WAITING!)" if p_list else "03 // PERMISSIONS (0)")
            self.nb.tab(self.tab_log, text=f"05 // ACTIVITY LOG ({len(raw_lines)})")

            ov = [
                "AEGIS HOME SHIELD v7.1 // PERSONAL SECURITY SUMMARY",
                "=" * 76,
                f"Protection Status        : {'PROTECTED & MONITORING' if ok else 'STANDBY'}  (http://{host}:{port}/mcp)",
                f"Active Security Mode     : {brk.get('security_mode', self.cfg.get('security_mode', 'BALANCED'))}",
                f"Safe Workspace Jail      : {'LOCKED TO ' + str((h or {}).get('safe_workspace_dir', self.cfg.get('safe_workspace_dir'))) if (h or {}).get('enforce_safe_workspace', True) else 'Disabled'}",
                f"Connected AI Tool Server : {(h or {}).get('target_upstream', self.cfg.get('upstream_url'))}",
                f"Future VPN Module Slot   : Ready (WireGuard / DNS Sinkhole planned next)",
                "",
                "PERSONAL THREATS STOPPED THIS SESSION",
                "-" * 76,
                f"  Credit Card / SSN / Bank / Key Leaks Blocked : {st.get('pii_financial_blocked', 0)}",
                f"  Out-of-Folder / Browser-Data Grabs Blocked   : {st.get('workspace_jail_blocked', 0)}",
                f"  Hidden Shell Commands & Escapes Blocked      : {st.get('cmdi_traversal_blocked', 0)}",
                f"  Poisoned AI Tools Stripped (MCP03)           : {st.get('poisoned_tools_stripped', 0)}",
                f"  Mid-Session Rug-Pull Attacks Blocked         : {st.get('rug_pulls_blocked', 0)}",
                f"  Incoming Injections / PII Redacted           : {st.get('egress_redacted', 0)}",
                f"  Sensitive Internal URI Reads Blocked         : {st.get('sensitive_uri_blocked', 0)}",
                f"  Suspicious Cross-Site Browser Pings Blocked  : {st.get('dns_rebind_blocked', 0)}",
                "",
                "PERMISSION GATE & LOOP SAFETY",
                "-" * 76,
                f"  AI Actions Checked      : {bm.get('total_evaluated', 0)} total  |  {bm.get('allowed', 0)} allowed",
                f"  High-Impact Held        : {bm.get('high_impact_held', 0)}  |  Allowed Once by You: {bm.get('human_approved', 0)}",
                f"  Runaway Loops Stopped   : {bm.get('loop_trips', 0)}  |  Paused Freezes: {bm.get('paused_blocks', 0)}",
            ]
            self._set_text(self.txt_home, "\n".join(ov))

            pl = ["AI ACTIONS WAITING FOR YOUR PERMISSION", "=" * 76]
            if p_list:
                for x in p_list:
                    pl.append(f"  [HELD] {x['approval_id']} | Tool: {x['tool_name']}")
                    pl.append(f"         Why : {x['plain_reason']}")
                    pl.append(f"         Args: {json.dumps(x.get('arguments'))[:180]}")
                    pl.append("")
            else:
                pl.append("  (All clear - no AI actions waiting for permission.)")
            self._set_text(self.txt_perms, "\n".join(pl))

            al = ["PLAIN-ENGLISH ACTIVITY LOG (NEWEST FIRST)", "=" * 76]
            if raw_lines:
                for ln in reversed(raw_lines[-45:]):
                    try:
                        rec = json.loads(ln)
                        sev = rec.get("severity", "INFO")
                        ts = rec.get("ts_utc", "")
                        msg = rec.get("plain_summary") or f"{rec.get('event')} ({rec.get('tool') or rec.get('method')})"
                        al.append(f"  [{ts}] [{sev:<5}] {msg}")
                    except Exception:
                        al.append("  " + ln[:200])
            else:
                al.append("  (Fresh session - no activity yet.)")
            self._set_text(self.txt_log, "\n".join(al))
        except Exception:
            pass

    def _schedule_refresh(self) -> None:
        self.root.after(600, self._on_tick)

    def _on_tick(self) -> None:
        self.refresh_all()
        self._schedule_refresh()

    def _on_close(self) -> None:
        self.stop_shield()
        self.root.destroy()


def main() -> None:
    root = tk.Tk()
    AegisHomeConsole(root)
    root.mainloop()


if __name__ == "__main__":
    main()
