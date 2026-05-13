#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import queue
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import traceback
import urllib.parse
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, Iterable, List, Optional, Tuple

import tkinter as tk
from tkinter import colorchooser, filedialog, messagebox, ttk

try:
    from PIL import Image, ImageTk
except Exception:
    Image = None
    ImageTk = None

import wirehawk

THEMES: Dict[str, Dict[str, str]] = {
    "Cyber Blue": {
        "bg": "#0b1220",
        "accent": "#14b8a6",
        "accent_hover": "#0ea5a0",
        "text": "#e2e8f0",
        "muted": "#93a4bf",
        "field_bg": "#0f172a",
        "border": "#1f2a44",
        "button": "#1f2a44",
        "button_hover": "#263451",
        "accent_text": "#052a27",
    },
    "Forensics Light": {
        "bg": "#f4f7fb",
        "accent": "#0ea5a0",
        "accent_hover": "#0b8f8b",
        "text": "#0f172a",
        "muted": "#475569",
        "field_bg": "#ffffff",
        "border": "#cbd5e1",
        "button": "#e2e8f0",
        "button_hover": "#d5dde8",
        "accent_text": "#f8fafc",
    },
    "Paper Slate": {
        "bg": "#eef2f6",
        "accent": "#0f766e",
        "accent_hover": "#115e59",
        "text": "#162033",
        "muted": "#5b6b80",
        "field_bg": "#fbfdff",
        "border": "#cad5e2",
        "button": "#dde6ef",
        "button_hover": "#ced9e5",
        "accent_text": "#f8fafc",
    },
    "Graphite": {
        "bg": "#121212",
        "accent": "#f59e0b",
        "accent_hover": "#d97706",
        "text": "#f3f4f6",
        "muted": "#9ca3af",
        "field_bg": "#111827",
        "border": "#374151",
        "button": "#2b2b2b",
        "button_hover": "#3a3a3a",
        "accent_text": "#111827",
    },
}

DEFAULT_PLAINTEXT_RULES = (
    r"(flag\{.+?\}|ctfshow\{.+?\}|hgame\{.+?\}|begin\{.+?\}|ctf\{.+?\});666c6167\w+;"
    r"(Zmxh[\w+/\=]+|TVpXR0[\w+/\=]+|MZWGCZ[\w+/\=]+);&#102.+;flag\W7B.+\W7D;102 108 52 103( \d+)+;"
    r"102 49 97 103( \d+)+;10210852103(\d+)+;10210897103;1024952103;1024997103;103 97 109 101;10397109101;"
    r"107 101 121;107101121;112 97 115 115;11297115115;43 54 46;435446;46 31 34 47;46 31 41 47;46 4C 34 47;"
    r"46 4C 41 47;46313447;46314147;464C3447;464C4147;47 41 4D 45;47414D45;4B 45 59;4B4559;50 41 53 53;"
    r"50415353;63 74 66;637466;66 31 34 67;66 31 61 67;66 6C 34 67;66 6C 61 67;66313467;66316167;666C3467;"
    r"666C6167;67 61 6D 65;67616D65;6B 65 79;6B6579;70 61 73 73;70617373;99 116 102;99116102;@IH<;A2V5;"
    r"AO.MG;ASIS;CGFZC;CNFF;CTF;F#S<;F14G;F1AG;FL4G;GAME;KEY;MZWGCZ;PASS;PGS;Q0NURG;Q1RG;R0FNR;RJE0R;"
    r"RJFBR;RKW0R;RKXBR;RLX;S0VZ;S69T;S6NT;SEC;SY9T;SYNT;TNZR;U.C5EC;UEFTU;W^7?+;Y3RM;Z2FTZ;ZABAMAWA;"
    r"ZJE0Z;ZJFHZ;ZMW0Z;ZMXHZ;504b0304;select;flag"
)
DEFAULT_SQL_REGEX = r"(?:ascii\s*\(\s*(?:substr(?:ing)?|mid)\s*\(.+?\)\s*\)\s*=\s*\d+|(?:select|union|extractvalue|updatexml).{0,200}(?:flag|fl4g|ctf|password|passwd|token|secret))"
FLAG_HIT_PAT = getattr(
    wirehawk,
    "FLAG_WRAPPER_FIND_RE",
    re.compile(r"(?i)\b([A-Za-z][A-Za-z0-9_-]{1,31})\{([^{}\r\n]{1,300})\}"),
)
APP_VERSION = getattr(wirehawk, "APP_VERSION", "1.0.3")

PROTOCOL_GROUPS: List[Tuple[str, str, Tuple[str, ...]]] = [
    ("web_core", "全选", ("all",)),
    ("http", "HTTP/URL/明文", ("http", "url_analysis", "plaintext_detection", "stream_follow_plaintext", "http_sqli_decode", "webshell", "shiro_crypto", "winrm", "cobalt_strike")),
    ("dns_tls", "DNS/TLS", ("dns", "dns_tunnel_decode", "dns_qr_decode", "dns_hex_tunnel", "tls", "tls_decrypt", "rdp_tls")),
    ("tcp_udp", "TCP/UDP/提取", ("tcp_conversations", "tcp_flow_noise", "tcp_stream_reassembly", "hex_recovery", "udp_conversations", "udp_flow_noise", "udp_analysis", "udp_extract", "generic_data")),
    ("smb_rdp", "SMB/NTLM/RDP", ("smb", "smb_decrypt", "ntlm_hash", "ntlm_analysis", "smb3_materials", "smb_analysis", "rdp", "rdp_analysis")),
    ("db_remote", "数据库/远程协议", ("mysql", "redis", "ftp", "ssh", "kerberos", "telnet", "mail")),
    ("usb_wireless", "USB/BLE/WLAN", ("usb_hid", "keyboard_mouse", "usb_mouse", "bluetooth", "ble_extract", "wlan")),
    ("ics", "工控/车载", ("modbus", "modbus_semantic", "mqtt", "ics_mms", "ics_s7comm", "ics_goose", "ics_iec60870", "ics_omron", "can_uds", "can_ascii")),
    ("mobile_misc", "4G5G/其他", ("mobile_4g5g", "scsi", "ipid", "icmp", "arp", "ev3")),
]

PROTOCOL_PAGE_LABELS: List[Tuple[str, str]] = [
    ("http", "HTTP 分析"),
    ("url_analysis", "URL识别"),
    ("plaintext_detection", "明文检测"),
    ("stream_follow_plaintext", "明文检测"),
    ("webshell", "WebShell 分析"),
    ("shiro_crypto", "WebShell 分析"),
    ("winrm", "WinRM 解密"),
    ("cobalt_strike", "攻击推断"),
    ("dns", "DNS 分析"),
    ("dns_tunnel_decode", "DNS 分析"),
    ("dns_qr_decode", "DNS 分析"),
    ("dns_hex_tunnel", "DNS 分析"),
    ("tls", "TLS 分析"),
    ("tls_decrypt", "TLS 分析"),
    ("rdp_tls", "TLS 分析"),
    ("tcp_conversations", "TCP 分析"),
    ("tcp_flow_noise", "TCP 分析"),
    ("tcp_stream_reassembly", "TCP 分析"),
    ("hex_recovery", "TCP 分析"),
    ("udp_conversations", "UDP 分析"),
    ("udp_flow_noise", "UDP 分析"),
    ("udp_analysis", "UDP 分析"),
    ("udp_extract", "UDP 分析"),
    ("smb", "SMB/NTLM"),
    ("smb_decrypt", "SMB/NTLM"),
    ("ntlm_hash", "SMB/NTLM"),
    ("ntlm_analysis", "SMB/NTLM"),
    ("smb3_materials", "SMB/NTLM"),
    ("smb_analysis", "SMB/NTLM"),
    ("rdp", "RDP 分析"),
    ("rdp_analysis", "RDP 分析"),
    ("usb_hid", "键鼠分析"),
    ("keyboard_mouse", "键鼠分析"),
    ("usb_mouse", "键鼠分析"),
    ("bluetooth", "BLE 分析"),
    ("ble_extract", "BLE 分析"),
    ("wlan", "WLAN 分析"),
    ("modbus", "工控分析"),
    ("modbus_semantic", "工控分析"),
    ("mqtt", "工控分析"),
    ("ics_mms", "工控分析"),
    ("ics_s7comm", "工控分析"),
    ("ics_goose", "工控分析"),
    ("ics_iec60870", "工控分析"),
    ("ics_omron", "工控分析"),
    ("can_uds", "CAN/UDS"),
    ("can_ascii", "CAN/UDS"),
    ("mobile_4g5g", "4G/5G 分析"),
    ("mysql", "数据库分析"),
    ("redis", "数据库分析"),
    ("ftp", "数据库分析"),
    ("ssh", "数据库分析"),
    ("kerberos", "数据库分析"),
    ("telnet", "数据库分析"),
    ("mail", "数据库分析"),
    ("icmp", "总览"),
    ("arp", "总览"),
    ("ev3", "总览"),
    ("scsi", "总览"),
    ("ipid", "总览"),
    ("generic_data", "明文检测"),
]

RESULT_NAV_LABELS: List[str] = [
    "实时日志",
    "总览",
    "协议",
    "HTTP 分析",
    "DNS 分析",
    "TLS 分析",
    "URL识别",
    "明文检测",
    "TCP 分析",
    "UDP 分析",
    "BLE 分析",
    "WLAN 分析",
    "键鼠分析",
    "敏感信息",
    "数据库分析",
    "工控分析",
    "4G/5G 分析",
    "命令",
    "时间线",
    "WebShell 分析",
    "WinRM 解密",
    "攻击路径",
    "攻击推断",
    "SMB/NTLM",
    "RDP 分析",
    "CAN/UDS",
]

MAX_WEBSHELL_ROWS = 200000


def build_index_md(index: Dict[str, Any]) -> str:
    lines: List[str] = []
    lines.append("# WireHawk Batch Index")
    lines.append("")
    lines.append(f"- Started: `{index['started_at']}`")
    lines.append(f"- Finished: `{index['finished_at']}`")
    lines.append(f"- Input: `{index['input']}`")
    lines.append(f"- Output: `{index['output_root']}`")
    lines.append(f"- Files analyzed: `{len(index['files'])}`")
    lines.append(f"- Errors: `{len(index['errors'])}`")
    lines.append("")
    lines.append("## Results")
    for x in index["files"]:
        lines.append(
            f"- `{x['input_file']}` -> `{x['output_dir']}` | "
            f"secrets={x['secret_count']} commands={x['command_count']} events={x['event_count']}"
        )
    if index["errors"]:
        lines.append("")
        lines.append("## Errors")
        for x in index["errors"]:
            lines.append(f"- `{x['input_file']}`: {wirehawk.short(x['error'], 200)}")
    lines.append("")
    return "\n".join(lines)


class WireHawkGUI(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title(f"WireHawk 图形界面 {APP_VERSION}")
        self.geometry("1360x900")
        self.minsize(980, 700)
        try:
            self.state("zoomed")
        except Exception:
            pass
        self._icon_img: tk.PhotoImage | None = None

        self.msg_queue: "queue.Queue[tuple[str, Any]]" = queue.Queue()
        self.worker: threading.Thread | None = None
        self.running = False

        self.var_input = tk.StringVar()
        self.var_output = tk.StringVar(value=str(self._default_output_dir()))
        self.var_tshark = tk.StringVar(value=self._auto_detect_tshark_fast() or "")
        self.var_hashcat = tk.StringVar(value=self._auto_detect_hashcat_fast() or "")
        self.var_rockyou = tk.StringVar(value=self._auto_detect_rockyou_fast() or "")
        self.var_tls_keylog = tk.StringVar()
        self.var_tls_keys = tk.StringVar()
        self.var_ntlm_password = tk.StringVar()
        self.var_cobalt_beacon_keys = tk.StringVar()
        self.var_cobalt_minidump = tk.StringVar()
        self.var_java_path = tk.StringVar()
        self.var_rdp_private_key = tk.StringVar()
        self.var_rdp_keylog = tk.StringVar()
        self.var_antsword_rsa_public_key = tk.StringVar()
        self.var_ws_mode = tk.StringVar(value="auto")
        self.var_ws_style = tk.StringVar(value="auto")
        self.var_ws_keyword = tk.StringVar(value="")
        self.var_ws_secret = tk.StringVar(value="")
        self.var_ws_filter = tk.StringVar(value="http")
        self.var_winrm_mode = tk.StringVar(value="ntlm")
        self.var_winrm_port = tk.StringVar(value="5985")
        self.var_shiro_mode = tk.StringVar(value="auto")
        self.var_shiro_keyword = tk.StringVar(value="rememberMe")
        self.var_shiro_key = tk.StringVar(value="")
        self.var_enable_hashcat = tk.BooleanVar(value=True)
        self.var_hashcat_runtime = tk.IntVar(value=180)
        self.var_plaintext_rules = tk.StringVar(value=DEFAULT_PLAINTEXT_RULES)
        self.var_sql_regex = tk.StringVar(value=DEFAULT_SQL_REGEX)
        self.var_no_export = tk.BooleanVar(value=False)
        self.var_popup_finish = tk.BooleanVar(value=False)
        self.var_generic_limit = tk.IntVar(value=3000)
        self.var_max_blobs = tk.IntVar(value=20000)
        self.var_max_chars = tk.IntVar(value=8192)
        self.var_max_findings = tk.IntVar(value=5000)
        self.var_protocol_scope = tk.StringVar(value="smart")
        self.var_large_capture_threshold_mb = tk.IntVar(value=180)
        self.var_module_row_limit = tk.IntVar(value=0)
        self.var_follow_row_limit = tk.IntVar(value=0)
        self.var_auto_large_mode = tk.BooleanVar(value=True)
        self.var_show_advanced = tk.BooleanVar(value=False)
        self.var_show_protocol_controls = tk.BooleanVar(value=False)
        self.var_theme = tk.StringVar(value="Paper Slate")
        self.var_icon_path = tk.StringVar(value="")
        self.var_status = tk.StringVar(value="就绪")
        self.var_progress_text = tk.StringVar(value="进度: 0/0 (0%)")
        self._load_ui_settings()
        self._load_custom_config()

        self.total_files = 0
        self.current_files = 0
        self.last_result_dir: Path | None = None
        self._last_preview_payload: Dict[str, Any] = {}
        self._last_traffic_explain: Dict[str, Any] = {}
        self._webshell_row_cache: List[Dict[str, Any]] = []
        self.behavior_win: tk.Toplevel | None = None
        self.behavior_tree: ttk.Treeview | None = None
        self.behavior_status_var: tk.StringVar | None = None
        self.behavior_detail_text: tk.Text | None = None
        self._behavior_row_cache: List[Dict[str, Any]] = []
        self.detail_windows: Dict[str, tk.Toplevel] = {}
        self._detail_text_widgets: Dict[str, tk.Text] = {}
        self._tree_titles: Dict[int, str] = {}
        self._text_titles: Dict[int, str] = {}
        self._text_search_vars: Dict[int, tk.StringVar] = {}
        self._text_search_entries: Dict[int, ttk.Entry] = {}
        self._text_search_status_vars: Dict[int, tk.StringVar] = {}
        self._text_search_kw: Dict[int, str] = {}
        self._text_search_hits: Dict[int, List[str]] = {}
        self._text_search_ptr: Dict[int, int] = {}
        self._tree_search_vars: Dict[int, tk.StringVar] = {}
        self._tree_search_entries: Dict[int, ttk.Entry] = {}
        self._tree_search_status_vars: Dict[int, tk.StringVar] = {}
        self._tree_search_kw: Dict[int, str] = {}
        self._tree_search_hits: Dict[int, List[str]] = {}
        self._tree_search_ptr: Dict[int, int] = {}
        self._tree_all_rows: Dict[int, List[List[str]]] = {}
        self._tree_detail_payloads: Dict[int, List[str]] = {}
        self._flow_detail_by_text: Dict[int, Dict[str, str]] = {}
        self._flow_default_proto_by_text: Dict[int, str] = {}
        self._flow_title_by_text: Dict[int, str] = {}
        self._packet_detail_index: Dict[str, List[Dict[str, str]]] = {}
        self.km_track_canvas: tk.Canvas | None = None
        self._last_km_points: List[Any] = []
        self._last_km_track_summary: str = ""
        self.page_canvas: tk.Canvas | None = None
        self.page_outer_window: int | None = None
        self.txt_webshell_ops: tk.Text | None = None
        self.txt_winrm: tk.Text | None = None
        self.txt_winrm_detail: tk.Text | None = None
        self.tree_winrm: ttk.Treeview | None = None
        self._winrm_row_cache: List[Dict[str, Any]] = []
        self.webshell_panel_canvas: tk.Canvas | None = None
        self.protocol_list_canvas: tk.Canvas | None = None
        self.advanced_body: ttk.Frame | None = None
        self.main_split: ttk.PanedWindow | None = None
        self.result_nav_listbox: tk.Listbox | None = None
        self.tab_map: Dict[str, ttk.Frame] = {}
        self.protocol_vars: Dict[str, tk.BooleanVar] = {}
        self.protocol_label_widgets: Dict[str, ttk.Label] = {}

        self._palette = dict(THEMES[self.var_theme.get()])
        for key, _label, _mods in PROTOCOL_GROUPS:
            self.protocol_vars[key] = tk.BooleanVar(value=True)
        self._build_style(self._palette)
        self._load_default_icon()
        self._build_widgets()
        self.bind("<Control-o>", lambda _e: (self.pick_input_file(), "break")[1])
        self.bind("<Control-O>", lambda _e: (self.pick_input_file(), "break")[1])
        self.after(150, self._init_split_layout)
        self.after(120, self._poll_queue)

    def _auto_detect_tshark_fast(self) -> str:
        which = shutil.which("tshark")
        if which:
            try:
                return str(Path(which).resolve())
            except Exception:
                return which
        roots = self._runtime_base_dirs()
        cands: List[str] = []
        for r in roots:
            cands += [
                str(r / "tshark.exe"),
                str(r / "tools" / "Wireshark" / "tshark.exe"),
                str(r / "tools" / "wireshark" / "tshark.exe"),
                str(r / "plugins" / "Wireshark" / "tshark.exe"),
                str(r / "plugins" / "wireshark" / "tshark.exe"),
            ]
        for c in cands:
            p = Path(c)
            if p.exists():
                return str(p)
        for c in (
            r"C:\Program Files\Wireshark\tshark.exe",
            r"C:\Program Files (x86)\Wireshark\tshark.exe",
        ):
            p = Path(c)
            if p.exists():
                return str(p)
        return ""

    def _auto_detect_tshark_deep(self) -> str:
        fast = self._auto_detect_tshark_fast()
        if fast:
            return fast
        roots = [
            Path.cwd(),
            Path(os.environ.get("ProgramFiles", r"C:\Program Files")),
            Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")),
        ]
        for root in roots:
            if not root.exists() or not root.is_dir():
                continue
            try:
                for p in root.rglob("tshark.exe"):
                    return str(p)
            except Exception:
                continue
        return ""

    def _runtime_base_dirs(self) -> List[Path]:
        out: List[Path] = []

        def add(p: Path) -> None:
            try:
                rp = p.resolve()
            except Exception:
                rp = p
            if rp.exists() and rp.is_dir() and rp not in out:
                out.append(rp)

        add(Path.cwd())
        try:
            add(Path(__file__).resolve().parent)
        except Exception:
            pass
        if getattr(sys, "frozen", False):
            try:
                exe = Path(sys.executable).resolve()
                add(exe.parent)
                add(exe.parent.parent)
            except Exception:
                pass
        return out

    def _auto_detect_hashcat_fast(self) -> str:
        for name in ("hashcat", "hashcat.exe"):
            w = shutil.which(name)
            if w:
                try:
                    return str(Path(w).resolve())
                except Exception:
                    return w
        roots = self._runtime_base_dirs()
        cands: List[str] = []
        for r in roots:
            cands += [
                str(r / "hashcat.exe"),
                str(r / "tools" / "hashcat" / "hashcat.exe"),
                str(r / "plugins" / "hashcat" / "hashcat.exe"),
                str(r / "plugins" / "Hashcat" / "hashcat.exe"),
            ]
        for c in (
            *cands,
            r"C:\Program Files\hashcat\hashcat.exe",
            r"C:\Program Files (x86)\hashcat\hashcat.exe",
        ):
            p = Path(c)
            if p.exists():
                return str(p)
        return ""

    def _auto_detect_hashcat_deep(self) -> str:
        fast = self._auto_detect_hashcat_fast()
        if fast:
            return fast
        p = wirehawk.resolve_hashcat_path(None)
        return p or ""

    def _auto_detect_rockyou_fast(self) -> str:
        roots = self._runtime_base_dirs()
        cands: List[str] = []
        for r in roots:
            cands += [
                str(r / "rockyou.txt"),
                str(r / "wordlists" / "rockyou.txt"),
                str(r / "tools" / "wordlists" / "rockyou.txt"),
                str(r / "plugins" / "rockyou.txt"),
                str(r / "plugins" / "wordlists" / "rockyou.txt"),
            ]
        for c in (
            *cands,
        ):
            p = Path(c)
            if p.exists():
                return str(p)
        return ""

    def _auto_detect_rockyou_deep(self) -> str:
        fast = self._auto_detect_rockyou_fast()
        if fast:
            return fast
        p = wirehawk.resolve_rockyou_path(None)
        return p or ""

    def _build_style(self, p: Dict[str, str]) -> None:
        self.configure(bg=p["bg"])
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except Exception:
            pass

        style.configure(".", background=p["bg"], foreground=p["text"], fieldbackground=p["field_bg"])
        style.configure("TFrame", background=p["bg"])
        style.configure("TLabel", background=p["bg"], foreground=p["text"])
        style.configure("TLabelframe", background=p["bg"], foreground=p["text"], bordercolor=p["border"])
        style.configure("TLabelframe.Label", background=p["bg"], foreground=p["text"])
        style.configure("TEntry", fieldbackground=p["field_bg"], foreground=p["text"], insertcolor=p["text"], bordercolor=p["border"])
        style.map("TEntry", bordercolor=[("focus", p["accent"])])
        style.configure("TCheckbutton", background=p["bg"], foreground=p["text"])
        style.map("TCheckbutton", foreground=[("active", p["text"])])
        style.configure("TCombobox", fieldbackground=p["field_bg"], foreground=p["text"])

        style.configure("TButton", background=p["button"], foreground=p["text"], bordercolor=p["border"], padding=(10, 6))
        style.map("TButton", background=[("active", p["button_hover"])], foreground=[("disabled", p["muted"])])
        style.configure("Card.TLabelframe", background=p["field_bg"], foreground=p["text"], bordercolor=p["border"], relief="solid")
        style.configure("Card.TLabelframe.Label", background=p["field_bg"], foreground=p["text"], font=("Segoe UI", 10, "bold"))

        style.configure(
            "Accent.TButton",
            background=p["accent"],
            foreground=p["accent_text"],
            bordercolor=p["accent"],
            padding=(12, 7),
            font=("Segoe UI", 10, "bold"),
        )
        style.map("Accent.TButton", background=[("active", p["accent_hover"]), ("disabled", p["button"])], foreground=[("disabled", p["muted"])])

        style.configure("Horizontal.TProgressbar", troughcolor=p["field_bg"], background=p["accent"], bordercolor=p["border"], thickness=12)
        style.configure(
            "WireHawk.Horizontal.TProgressbar",
            troughcolor=p["button"],
            background=p["accent"],
            bordercolor=p["accent"],
            lightcolor=p["accent_hover"],
            darkcolor=p["accent"],
            thickness=18,
        )
        style.configure("Treeview", background=p["field_bg"], foreground=p["text"], fieldbackground=p["field_bg"])
        style.map("Treeview", background=[("selected", p["accent"])], foreground=[("selected", p["accent_text"])])
        style.configure("Treeview.Heading", background=p["button"], foreground=p["text"])
        style.configure("TNotebook", background=p["bg"], borderwidth=0)
        style.configure("TNotebook.Tab", background=p["button"], foreground=p["text"], padding=(12, 8), font=("Segoe UI", 10, "bold"))
        style.map("TNotebook.Tab", background=[("selected", p["field_bg"]), ("active", p["button_hover"])], foreground=[("selected", p["text"])])
        style.layout("HiddenTabs.TNotebook.Tab", [])
        self._palette = dict(p)

    def _load_default_icon(self) -> None:
        base = self._config_base_dir()
        candidates: List[Path] = []
        saved_path = self.var_icon_path.get().strip()
        if saved_path:
            candidates.append(Path(saved_path))
        candidates.extend(
            [
                base / "wirehawk_icon_custom.png",
                base / "wirehawk_icon_custom.ico",
                self._app_base_dir() / "wirehawk_icon_custom.png",
                self._app_base_dir() / "wirehawk_icon_custom.ico",
                self._app_base_dir() / "wirehawk_icon.png",
                self._app_base_dir() / "wirehawk_icon.ico",
                base / "wirehawk_icon.png",
                base / "wirehawk_icon.ico",
            ]
        )
        seen: set[str] = set()
        for p in candidates:
            key = str(p).lower()
            if key in seen:
                continue
            seen.add(key)
            if p.exists():
                try:
                    self._apply_icon_path(str(p))
                except Exception:
                    pass
                return

    def _app_base_dir(self) -> Path:
        if getattr(sys, "frozen", False):
            return Path(sys.executable).resolve().parent
        return Path(__file__).resolve().parent

    def _config_base_dir(self) -> Path:
        candidates: List[Path] = []
        env_root = os.environ.get("WIREHAWK_USER_HOME", "").strip()
        if env_root:
            candidates.append(Path(env_root).expanduser())
        local_appdata = os.environ.get("LOCALAPPDATA", "").strip()
        if local_appdata:
            candidates.append(Path(local_appdata) / "WireHawk")
        appdata = os.environ.get("APPDATA", "").strip()
        if appdata:
            candidates.append(Path(appdata) / "WireHawk")
        candidates.append(self._app_base_dir() / "_user_data")
        candidates.append(Path(tempfile.gettempdir()) / "WireHawk")

        seen: set[str] = set()
        for cand in candidates:
            try:
                rp = cand.resolve()
            except Exception:
                rp = cand
            key = str(rp).lower()
            if key in seen:
                continue
            seen.add(key)
            try:
                rp.mkdir(parents=True, exist_ok=True)
                if rp.exists() and rp.is_dir():
                    return rp
            except Exception:
                continue
        return self._app_base_dir()

    def _legacy_ui_settings_path(self) -> Path:
        return self._app_base_dir() / "wirehawk_gui_settings.json"

    def _legacy_custom_config_path(self) -> Path:
        return self._app_base_dir() / "wirehawk_custom_config.json"

    def _default_output_dir(self) -> Path:
        return (self._config_base_dir() / "wirehawk_output").resolve()

    def _resolve_output_dir(self, raw: str) -> Path:
        s = str(raw or "").strip()
        if not s:
            return self._default_output_dir()
        p = Path(s).expanduser()
        if not p.is_absolute():
            p = self._app_base_dir() / p
        return p.resolve()

    def _resolve_existing_local_path(self, raw: str) -> str:
        s = str(raw or "").strip()
        if not s:
            return ""
        base = self._app_base_dir()
        cfg_base = self._config_base_dir()
        text = s.replace("/", "\\")
        candidates: List[Path] = []
        try:
            p = Path(s).expanduser()
            candidates.append(p if p.is_absolute() else (base / p))
            if not p.is_absolute():
                candidates.append(cfg_base / p)
            if p.is_absolute():
                for marker in ("\\tools\\", "\\plugins\\", "\\wordlists\\"):
                    idx = text.lower().find(marker)
                    if idx >= 0:
                        tail = text[idx + 1 :]
                        candidates.append(base / Path(tail))
                candidates.append(base / p.name)
        except Exception:
            return ""
        seen: set[str] = set()
        for cand in candidates:
            try:
                rp = cand.resolve()
            except Exception:
                rp = cand
            key = str(rp).lower()
            if key in seen:
                continue
            seen.add(key)
            try:
                if rp.exists():
                    return str(rp)
            except Exception:
                continue
        return ""

    def _ui_settings_path(self) -> Path:
        return self._config_base_dir() / "wirehawk_gui_settings.json"

    def _custom_config_path(self) -> Path:
        return self._config_base_dir() / "wirehawk_custom_config.json"

    def _load_ui_settings(self) -> None:
        path = self._ui_settings_path()
        legacy = self._legacy_ui_settings_path()
        src = path if path.exists() else legacy
        if not src.exists():
            return
        try:
            data = json.loads(src.read_text(encoding="utf-8"))
        except Exception:
            return
        theme = data.get("theme")
        if isinstance(theme, str) and theme in THEMES:
            self.var_theme.set(theme)
        icon_path = data.get("icon_path")
        if isinstance(icon_path, str) and icon_path.strip():
            resolved_icon = self._resolve_existing_local_path(icon_path)
            if resolved_icon:
                self.var_icon_path.set(resolved_icon)

    def _save_ui_settings(self) -> None:
        data = {
            "theme": self.var_theme.get(),
            "icon_path": self.var_icon_path.get().strip(),
        }
        self._ui_settings_path().write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

    def _load_custom_config(self) -> None:
        path = self._custom_config_path()
        legacy = self._legacy_custom_config_path()
        src = path if path.exists() else legacy
        if not src.exists():
            return
        try:
            data = json.loads(src.read_text(encoding="utf-8"))
        except Exception:
            return
        if not isinstance(data, dict):
            return
        mapping = {
            "tls_keylog": self.var_tls_keylog,
            "tls_keys": self.var_tls_keys,
            "rockyou": self.var_rockyou,
            "hashcat": self.var_hashcat,
            "tshark": self.var_tshark,
            "cobalt_beacon_keys": self.var_cobalt_beacon_keys,
            "cobalt_minidump": self.var_cobalt_minidump,
            "java_path": self.var_java_path,
            "rdp_private_key": self.var_rdp_private_key,
            "rdp_keylog": self.var_rdp_keylog,
            "antsword_rsa_public_key": self.var_antsword_rsa_public_key,
            "ws_mode": self.var_ws_mode,
            "ws_style": self.var_ws_style,
            "ws_keyword": self.var_ws_keyword,
            "ws_filter": self.var_ws_filter,
            "winrm_mode": self.var_winrm_mode,
            "winrm_port": self.var_winrm_port,
            "shiro_mode": self.var_shiro_mode,
            "shiro_keyword": self.var_shiro_keyword,
        }
        for k, var in mapping.items():
            v = data.get(k)
            if isinstance(v, str):
                if k in {"tls_keylog", "rockyou", "hashcat", "tshark", "cobalt_beacon_keys", "cobalt_minidump", "java_path", "rdp_private_key", "rdp_keylog", "antsword_rsa_public_key"}:
                    resolved = self._resolve_existing_local_path(v)
                    if resolved:
                        var.set(resolved)
                else:
                    var.set(v)

    def _save_custom_config(self) -> None:
        data = {
            "tls_keylog": self.var_tls_keylog.get().strip(),
            "tls_keys": self.var_tls_keys.get().strip(),
            "rockyou": self.var_rockyou.get().strip(),
            "hashcat": self.var_hashcat.get().strip(),
            "tshark": self.var_tshark.get().strip(),
            "cobalt_beacon_keys": self.var_cobalt_beacon_keys.get().strip(),
            "cobalt_minidump": self.var_cobalt_minidump.get().strip(),
            "java_path": self.var_java_path.get().strip(),
            "rdp_private_key": self.var_rdp_private_key.get().strip(),
            "rdp_keylog": self.var_rdp_keylog.get().strip(),
            "antsword_rsa_public_key": self.var_antsword_rsa_public_key.get().strip(),
            "ws_mode": self.var_ws_mode.get().strip(),
            "ws_style": self.var_ws_style.get().strip(),
            "ws_keyword": self.var_ws_keyword.get().strip(),
            "ws_filter": self.var_ws_filter.get().strip(),
            "winrm_mode": self.var_winrm_mode.get().strip(),
            "winrm_port": self.var_winrm_port.get().strip(),
            "shiro_mode": self.var_shiro_mode.get().strip(),
            "shiro_keyword": self.var_shiro_keyword.get().strip(),
        }
        self._custom_config_path().write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

    def _raster_icon_to_photoimage(self, path: Path) -> tk.PhotoImage:
        suffix = path.suffix.lower()
        if suffix in {".png", ".gif"}:
            return tk.PhotoImage(file=str(path))
        if Image is None or ImageTk is None:
            raise ValueError("当前环境缺少 Pillow，非 PNG/GIF 图标无法直接加载。")
        img = Image.open(path).convert("RGBA")
        img.thumbnail((256, 256), Image.LANCZOS)
        return ImageTk.PhotoImage(img)

    def _write_icon_bundle(self, source: Path) -> tuple[Path, Path]:
        if Image is None:
            raise ValueError("当前环境缺少 Pillow，无法保存默认图标。")
        base = self._config_base_dir()
        png_path = base / "wirehawk_icon_custom.png"
        ico_path = base / "wirehawk_icon_custom.ico"
        img = Image.open(source).convert("RGBA")
        img.thumbnail((256, 256), Image.LANCZOS)
        canvas = Image.new("RGBA", (256, 256), (0, 0, 0, 0))
        x = (256 - img.width) // 2
        y = (256 - img.height) // 2
        canvas.paste(img, (x, y), img)
        canvas.save(png_path, format="PNG")
        canvas.save(ico_path, format="ICO", sizes=[(256, 256), (128, 128), (64, 64), (48, 48), (32, 32), (16, 16)])
        return png_path, ico_path

    def _apply_icon_path(self, path: str) -> None:
        p = Path(path)
        if not p.exists():
            raise FileNotFoundError(f"图标不存在: {p}")
        if p.suffix.lower() == ".ico":
            self.iconbitmap(str(p))
            try:
                self._icon_img = self._raster_icon_to_photoimage(p)
                self.iconphoto(True, self._icon_img)
            except Exception:
                self._icon_img = None
        else:
            self._icon_img = self._raster_icon_to_photoimage(p)
            self.iconphoto(True, self._icon_img)
        self.var_icon_path.set(str(p))
        self._save_ui_settings()

    def _pick_icon(self) -> None:
        p = filedialog.askopenfilename(
            title="选择图标",
            filetypes=[
                ("图标/图片", "*.ico *.png *.jpg *.jpeg *.bmp *.gif *.webp"),
                ("所有文件", "*.*"),
            ],
        )
        if p:
            self.var_icon_path.set(p)

    def _apply_icon(self) -> None:
        path = self.var_icon_path.get().strip()
        if not path:
            return
        try:
            self._apply_icon_path(path)
            self._log(f"已应用图标: {path}")
        except Exception as e:
            messagebox.showerror("图标错误", str(e))

    def _save_icon_as_default(self) -> None:
        path = self.var_icon_path.get().strip()
        if not path:
            messagebox.showwarning("图标", "请先选择图标。")
            return
        try:
            png_path, _ico_path = self._write_icon_bundle(Path(path))
            self._apply_icon_path(str(png_path))
            self._log(f"已保存默认图标: {png_path}")
            messagebox.showinfo("图标", f"默认图标已保存，下次启动会自动加载。\n{png_path}")
        except Exception as e:
            messagebox.showerror("图标错误", str(e))

    def _apply_theme(self) -> None:
        name = self.var_theme.get()
        if name not in THEMES:
            return
        self._build_style(THEMES[name])
        self._refresh_colors()
        self._save_ui_settings()

    def _pick_bg_color(self) -> None:
        c = colorchooser.askcolor(title="选择背景色", parent=self)[1]
        if not c:
            return
        p = dict(self._palette)
        p["bg"] = c
        self._build_style(p)
        self._refresh_colors()

    def _pick_accent_color(self) -> None:
        c = colorchooser.askcolor(title="选择强调色", parent=self)[1]
        if not c:
            return
        p = dict(self._palette)
        p["accent"] = c
        p["accent_hover"] = c
        self._build_style(p)
        self._refresh_colors()

    def _build_widgets(self) -> None:
        self._build_menu_bar()
        root_host = ttk.Frame(self)
        root_host.pack(fill=tk.BOTH, expand=True)
        root_host.grid_rowconfigure(0, weight=1)
        root_host.grid_columnconfigure(0, weight=1)
        outer = ttk.Frame(root_host, padding=10)
        outer.grid(row=0, column=0, sticky="nsew")
        outer.grid_rowconfigure(1, weight=1)
        outer.grid_columnconfigure(0, weight=1)
        self.page_canvas = None
        self.page_outer_window = None

        toolbar = ttk.LabelFrame(outer, text="任务", padding=8, style="Card.TLabelframe")
        toolbar.grid(row=0, column=0, sticky="ew", pady=(0, 8))

        row1 = ttk.Frame(toolbar)
        row1.pack(fill=tk.X, pady=(0, 6))
        ttk.Label(row1, text="分析文件", width=8).pack(side=tk.LEFT)
        input_entry = ttk.Entry(row1, textvariable=self.var_input)
        input_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=6)
        input_entry.bind("<Double-1>", lambda _e: self.pick_input_file())
        ttk.Button(row1, text="选择分析文件", command=self.pick_input_file, style="Accent.TButton").pack(side=tk.LEFT, padx=(0, 4))
        ttk.Button(row1, text="选择目录", command=self.pick_input_dir).pack(side=tk.LEFT, padx=(0, 8))
        self.btn_start = ttk.Button(row1, text="开始分析", command=self.start_analysis, style="Accent.TButton")
        self.btn_start.pack(side=tk.LEFT, padx=(0, 4))
        ttk.Button(row1, text="加载结果", command=self.load_last_result).pack(side=tk.LEFT)

        row2 = ttk.Frame(toolbar)
        row2.pack(fill=tk.X)
        ttk.Label(row2, text="输出", width=6).pack(side=tk.LEFT)
        ttk.Entry(row2, textvariable=self.var_output).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=6)
        ttk.Button(row2, text="选择", command=self.pick_output_dir).pack(side=tk.LEFT, padx=(0, 8))
        ttk.Button(row2, text="输出目录", command=self.open_output).pack(side=tk.LEFT, padx=(0, 4))
        ttk.Button(row2, text="提取目录", command=self.open_extract_dir).pack(side=tk.LEFT, padx=(0, 8))
        ttk.Label(row2, textvariable=self.var_status, foreground=self._palette["muted"]).pack(side=tk.RIGHT)
        ttk.Label(toolbar, text="双击输入框或按 Ctrl+O 也可直接选择分析文件", foreground=self._palette["muted"]).pack(anchor=tk.W, pady=(4, 0))

        content_split = ttk.PanedWindow(outer, orient=tk.HORIZONTAL)
        content_split.grid(row=1, column=0, sticky="nsew")
        self.main_split = content_split

        protocol_card = ttk.LabelFrame(content_split, text="导航与分析", padding=8, style="Card.TLabelframe")
        self._build_protocol_sidebar(protocol_card)

        main_panel = ttk.Frame(content_split)
        main_panel.grid_rowconfigure(4, weight=1)
        main_panel.grid_columnconfigure(0, weight=1)
        content_split.add(protocol_card, weight=1)
        content_split.add(main_panel, weight=5)

        opts = ttk.LabelFrame(main_panel, text="高级选项", padding=8)
        opts.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        head = ttk.Frame(opts)
        head.pack(fill=tk.X)
        ttk.Checkbutton(head, text="展开高级选项", variable=self.var_show_advanced, command=self._toggle_advanced_options).pack(side=tk.LEFT)

        body = ttk.Frame(opts)
        body.pack(fill=tk.X, pady=(6, 0))
        self.advanced_body = body

        dep1 = ttk.Frame(body)
        dep1.pack(fill=tk.X, pady=(0, 6))
        ttk.Label(dep1, text="tshark", width=10).pack(side=tk.LEFT)
        ttk.Entry(dep1, textvariable=self.var_tshark).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=6)
        ttk.Button(dep1, text="选择", command=self.pick_tshark).pack(side=tk.LEFT, padx=(0, 4))
        ttk.Button(dep1, text="自动", command=self.auto_find_tshark).pack(side=tk.LEFT)

        dep2 = ttk.Frame(body)
        dep2.pack(fill=tk.X, pady=(0, 6))
        ttk.Label(dep2, text="hashcat", width=10).pack(side=tk.LEFT)
        ttk.Entry(dep2, textvariable=self.var_hashcat).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=6)
        ttk.Button(dep2, text="选择", command=self.pick_hashcat).pack(side=tk.LEFT, padx=(0, 4))
        ttk.Button(dep2, text="自动", command=self.auto_find_hashcat).pack(side=tk.LEFT)

        dep3 = ttk.Frame(body)
        dep3.pack(fill=tk.X, pady=(0, 6))
        ttk.Label(dep3, text="rockyou", width=10).pack(side=tk.LEFT)
        ttk.Entry(dep3, textvariable=self.var_rockyou).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=6)
        ttk.Button(dep3, text="选择", command=self.pick_rockyou).pack(side=tk.LEFT, padx=(0, 4))
        ttk.Button(dep3, text="自动", command=self.auto_find_rockyou).pack(side=tk.LEFT)

        dep4 = ttk.Frame(body)
        dep4.pack(fill=tk.X, pady=(0, 6))
        ttk.Label(dep4, text="TLS keylog", width=10).pack(side=tk.LEFT)
        ttk.Entry(dep4, textvariable=self.var_tls_keylog).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=6)
        ttk.Button(dep4, text="选择", command=self.pick_tls_keylog).pack(side=tk.LEFT)

        dep5 = ttk.Frame(body)
        dep5.pack(fill=tk.X, pady=(0, 6))
        ttk.Label(dep5, text="TLS keys", width=10).pack(side=tk.LEFT)
        ttk.Entry(dep5, textvariable=self.var_tls_keys).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=6)

        dep6 = ttk.Frame(body)
        dep6.pack(fill=tk.X, pady=(0, 6))
        ttk.Label(dep6, text="NTLM 密码", width=10).pack(side=tk.LEFT)
        ttk.Entry(dep6, textvariable=self.var_ntlm_password, show="*").pack(side=tk.LEFT, fill=tk.X, expand=True, padx=6)
        ttk.Checkbutton(dep6, text="启用 hashcat", variable=self.var_enable_hashcat).pack(side=tk.LEFT, padx=(8, 8))
        ttk.Label(dep6, text="秒数").pack(side=tk.LEFT)
        ttk.Entry(dep6, textvariable=self.var_hashcat_runtime, width=8).pack(side=tk.LEFT, padx=(4, 0))

        rule1 = ttk.Frame(body)
        rule1.pack(fill=tk.X, pady=(0, 6))
        ttk.Label(rule1, text="明文规则", width=10).pack(side=tk.LEFT)
        ttk.Entry(rule1, textvariable=self.var_plaintext_rules).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=6)

        rule2 = ttk.Frame(body)
        rule2.pack(fill=tk.X, pady=(0, 6))
        ttk.Label(rule2, text="SQL 正则", width=10).pack(side=tk.LEFT)
        ttk.Entry(rule2, textvariable=self.var_sql_regex).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=6)

        o1 = ttk.Frame(body)
        o1.pack(fill=tk.X, pady=(0, 6))
        ttk.Checkbutton(o1, text="禁用对象导出", variable=self.var_no_export).pack(side=tk.LEFT, padx=(0, 10))
        ttk.Checkbutton(o1, text="完成后弹窗", variable=self.var_popup_finish).pack(side=tk.LEFT, padx=(0, 10))
        ttk.Label(o1, text="generic 限制").pack(side=tk.LEFT)
        ttk.Entry(o1, textvariable=self.var_generic_limit, width=8).pack(side=tk.LEFT, padx=(4, 12))
        ttk.Label(o1, text="最大 blobs").pack(side=tk.LEFT)
        ttk.Entry(o1, textvariable=self.var_max_blobs, width=8).pack(side=tk.LEFT, padx=(4, 12))
        ttk.Label(o1, text="最大字符数").pack(side=tk.LEFT)
        ttk.Entry(o1, textvariable=self.var_max_chars, width=8).pack(side=tk.LEFT, padx=(4, 12))
        ttk.Label(o1, text="最大发现数").pack(side=tk.LEFT)
        ttk.Entry(o1, textvariable=self.var_max_findings, width=8).pack(side=tk.LEFT, padx=(4, 0))

        o2 = ttk.Frame(body)
        o2.pack(fill=tk.X)
        ttk.Label(o2, text="主题").pack(side=tk.LEFT)
        cb = ttk.Combobox(o2, textvariable=self.var_theme, values=list(THEMES.keys()), state="readonly", width=16)
        cb.pack(side=tk.LEFT, padx=(4, 10))
        cb.bind("<<ComboboxSelected>>", lambda _e: self._apply_theme())
        ttk.Button(o2, text="背景色", command=self._pick_bg_color).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(o2, text="强调色", command=self._pick_accent_color).pack(side=tk.LEFT, padx=(0, 12))
        ttk.Label(o2, text="图标").pack(side=tk.LEFT)
        ttk.Entry(o2, textvariable=self.var_icon_path, width=46).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(4, 4))
        ttk.Button(o2, text="选择", command=self._pick_icon).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(o2, text="应用", command=self._apply_icon).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(o2, text="设为默认", command=self._save_icon_as_default).pack(side=tk.LEFT)
        self._toggle_advanced_options()

        shortcut = ttk.LabelFrame(main_panel, text="快捷功能", padding=6, style="Card.TLabelframe")
        shortcut.grid(row=1, column=0, sticky="ew", pady=(0, 6))
        ttk.Button(shortcut, text="一键导出所有文件", command=self.quick_export_all_files).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(shortcut, text="一键分离所有文件", command=self.quick_separate_all_files).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(shortcut, text="一键修复流量包", command=self.quick_repair_capture).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(shortcut, text="一键转PCAPNG", command=self.quick_convert_to_pcapng).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(shortcut, text="识别HTTP登录账号密码", command=self.show_http_login_success).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(shortcut, text="WebShell详情", command=self.open_behavior_window).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Label(shortcut, text="点击按钮直接执行或切到对应页面", foreground=self._palette["muted"]).pack(side=tk.RIGHT)

        self.progress = ttk.Progressbar(main_panel, mode="determinate", style="WireHawk.Horizontal.TProgressbar")
        self.progress.grid(row=2, column=0, sticky="ew", pady=(0, 6))
        ttk.Label(main_panel, textvariable=self.var_progress_text).grid(row=3, column=0, sticky="w", pady=(0, 6))

        self.notebook = ttk.Notebook(main_panel, style="HiddenTabs.TNotebook")
        self.notebook.grid(row=4, column=0, sticky="nsew")

        tab_log = ttk.Frame(self.notebook)
        tab_over = ttk.Frame(self.notebook)
        tab_proto = ttk.Frame(self.notebook)
        tab_http = ttk.Frame(self.notebook)
        tab_dns = ttk.Frame(self.notebook)
        tab_tls = ttk.Frame(self.notebook)
        tab_url = ttk.Frame(self.notebook)
        tab_plain = ttk.Frame(self.notebook)
        tab_tcp = ttk.Frame(self.notebook)
        tab_udp = ttk.Frame(self.notebook)
        tab_ble = ttk.Frame(self.notebook)
        tab_wlan = ttk.Frame(self.notebook)
        tab_km = ttk.Frame(self.notebook)
        tab_sec = ttk.Frame(self.notebook)
        tab_db = ttk.Frame(self.notebook)
        tab_ics = ttk.Frame(self.notebook)
        tab_mobile = ttk.Frame(self.notebook)
        tab_cmd = ttk.Frame(self.notebook)
        tab_timeline = ttk.Frame(self.notebook)
        tab_explain = ttk.Frame(self.notebook)
        tab_winrm = ttk.Frame(self.notebook)
        tab_paths = ttk.Frame(self.notebook)
        tab_infer = ttk.Frame(self.notebook)
        tab_smb = ttk.Frame(self.notebook)
        tab_rdp = ttk.Frame(self.notebook)
        tab_canuds = ttk.Frame(self.notebook)
        self.tab_ble = tab_ble
        self.tab_canuds = tab_canuds
        self.tab_url = tab_url
        self.tab_dns = tab_dns
        self.tab_tls = tab_tls
        self.tab_wlan = tab_wlan
        self.tab_db = tab_db
        self.tab_ics = tab_ics
        self.tab_mobile = tab_mobile
        self.tab_km = tab_km
        self.tab_infer = tab_infer
        self.tab_explain = tab_explain

        self.notebook.add(tab_log, text="实时日志")
        self.notebook.add(tab_over, text="总览")
        self.notebook.add(tab_proto, text="协议")
        self.notebook.add(tab_http, text="HTTP 分析")
        self.notebook.add(tab_dns, text="DNS 分析")
        self.notebook.add(tab_tls, text="TLS 分析")
        self.notebook.add(tab_url, text="URL识别")
        self.notebook.add(tab_plain, text="明文检测")
        self.notebook.add(tab_tcp, text="TCP 分析")
        self.notebook.add(tab_udp, text="UDP 分析")
        self.notebook.add(tab_ble, text="BLE 分析")
        self.notebook.add(tab_wlan, text="WLAN 分析")
        self.notebook.add(tab_km, text="键鼠分析")
        self.notebook.add(tab_sec, text="敏感信息")
        self.notebook.add(tab_db, text="数据库分析")
        self.notebook.add(tab_ics, text="工控分析")
        self.notebook.add(tab_mobile, text="4G/5G 分析")
        self.notebook.add(tab_cmd, text="命令")
        self.notebook.add(tab_timeline, text="时间线")
        self.notebook.add(tab_explain, text="WebShell 分析")
        self.notebook.add(tab_winrm, text="WinRM 解密")
        self.notebook.add(tab_paths, text="攻击路径")
        self.notebook.add(tab_infer, text="攻击推断")
        self.notebook.add(tab_smb, text="SMB/NTLM")
        self.notebook.add(tab_rdp, text="RDP 分析")
        self.notebook.add(tab_canuds, text="CAN/UDS")

        self.txt_log = self._text_widget(tab_log)
        self.txt_overview = self._text_widget(tab_over)

        self.tree_protocols = self._table(tab_proto, ["协议", "数量"], [420, 120])
        self.tree_secrets = self._table(tab_sec, ["类型", "值", "源IP", "目标IP", "帧号", "时间"], [120, 500, 140, 140, 80, 180])
        self.tree_commands = self._table(tab_cmd, ["命令", "源IP", "目标IP", "流", "帧号", "时间"], [560, 130, 130, 80, 80, 180])
        self.tree_timeline = self._table(tab_timeline, ["包序号", "时间", "严重级别", "协议", "类别", "源IP", "目标IP", "摘要"], [90, 180, 90, 100, 180, 130, 130, 600])
        self.tree_urls = self._table(tab_url, ["包序号", "时间", "协议", "源IP", "目标IP", "方法", "原始URL", "解码URL"], [90, 180, 80, 130, 130, 80, 520, 620])
        self.tree_protocols.column("c0", stretch=True)
        self.tree_timeline.column("c7", stretch=True)
        self.tree_urls.column("c7", stretch=True)
        explain_split = ttk.PanedWindow(tab_explain, orient=tk.HORIZONTAL)
        explain_split.pack(fill=tk.BOTH, expand=True)
        explain_left = ttk.Frame(explain_split)
        explain_right = ttk.Frame(explain_split)
        explain_split.add(explain_left, weight=2)
        explain_split.add(explain_right, weight=5)
        self._build_webshell_panel(explain_left)
        explain_toolbar = ttk.Frame(explain_right)
        explain_toolbar.pack(fill=tk.X, pady=(0, 6))
        ttk.Label(
            explain_toolbar,
            text="WebShell 行为概览（攻击者做了什么 / 用什么命令 / 得到了什么 / 返回什么）",
            foreground=self._palette["muted"],
        ).pack(side=tk.LEFT)
        ttk.Button(explain_toolbar, text="单独窗口查看", command=self.open_behavior_window).pack(side=tk.RIGHT)
        explain_vsplit = ttk.PanedWindow(explain_right, orient=tk.VERTICAL)
        explain_vsplit.pack(fill=tk.BOTH, expand=True)
        explain_summary = ttk.LabelFrame(explain_vsplit, text="风险摘要", padding=6, style="Card.TLabelframe")
        explain_table_box = ttk.LabelFrame(explain_vsplit, text="行为列表", padding=6, style="Card.TLabelframe")
        explain_ops = ttk.LabelFrame(explain_vsplit, text="攻击者行为 / 命令 / 结果 / 返回", padding=6, style="Card.TLabelframe")
        explain_vsplit.add(explain_summary, weight=2)
        explain_vsplit.add(explain_table_box, weight=4)
        explain_vsplit.add(explain_ops, weight=3)
        self.txt_explain = self._text_widget(explain_summary)
        self.tree_webshell = self._table(
            explain_table_box,
            ["包序号", "时间", "类型", "攻击者IP", "受害目标IP", "来源推断", "攻击者动作/命令结果"],
            [90, 150, 130, 130, 130, 220, 580],
        )
        self.tree_webshell.bind("<<TreeviewSelect>>", self._on_webshell_select)
        self.txt_webshell_ops = self._text_widget(explain_ops)
        winrm_split = ttk.PanedWindow(tab_winrm, orient=tk.VERTICAL)
        winrm_split.pack(fill=tk.BOTH, expand=True)
        winrm_summary_box = ttk.LabelFrame(winrm_split, text="解密摘要", padding=6, style="Card.TLabelframe")
        winrm_table_box = ttk.LabelFrame(winrm_split, text="证据链", padding=6, style="Card.TLabelframe")
        winrm_detail_box = ttk.LabelFrame(winrm_split, text="当前命中详情", padding=6, style="Card.TLabelframe")
        winrm_split.add(winrm_summary_box, weight=2)
        winrm_split.add(winrm_table_box, weight=4)
        winrm_split.add(winrm_detail_box, weight=3)
        self.txt_winrm = self._text_widget(winrm_summary_box)
        self.tree_winrm = self._table(
            winrm_table_box,
            ["包序号", "流", "步骤", "源IP", "目标IP", "命令/动作", "Key来源", "结果摘要"],
            [90, 80, 110, 130, 130, 280, 240, 520],
        )
        self.tree_winrm.bind("<<TreeviewSelect>>", self._on_winrm_chain_select)
        self.tree_winrm.column("c7", stretch=True)
        self.txt_winrm_detail = self._text_widget(winrm_detail_box)
        self.tree_paths = self._table(tab_paths, ["源IP", "目标IP", "事件数", "命令数", "首次出现", "最后出现", "高频命令"], [180, 180, 80, 90, 170, 170, 500])
        self.txt_http = self._text_widget(tab_http)
        self.txt_dns = self._text_widget(tab_dns)
        self.txt_tls = self._text_widget(tab_tls)
        self.txt_plaintext = self._text_widget(tab_plain)
        self.txt_tcp = self._text_widget(tab_tcp)
        self.txt_udp = self._text_widget(tab_udp)
        self.txt_ble = self._text_widget(tab_ble)
        self.txt_wlan = self._text_widget(tab_wlan)
        km_split = ttk.PanedWindow(tab_km, orient=tk.HORIZONTAL)
        km_split.pack(fill=tk.BOTH, expand=True)
        km_left = ttk.Frame(km_split)
        km_right = ttk.Frame(km_split)
        km_split.add(km_left, weight=3)
        km_split.add(km_right, weight=2)
        self.txt_km = self._text_widget(km_left)
        self.km_track_canvas = tk.Canvas(km_right, bg=self._palette["field_bg"], highlightthickness=0)
        self.km_track_canvas.pack(fill=tk.BOTH, expand=True)
        self.km_track_canvas.bind("<Configure>", lambda _e: self._render_km_track_canvas())
        self.txt_attack_infer = self._text_widget(tab_infer)
        self.txt_smb = self._text_widget(tab_smb)
        self.txt_rdp = self._text_widget(tab_rdp)
        self.txt_canuds = self._text_widget(tab_canuds)
        self.txt_db = self._text_widget(tab_db)
        self.txt_ics = self._text_widget(tab_ics)
        self.txt_mobile = self._text_widget(tab_mobile)
        self.tab_map = {
            "实时日志": tab_log,
            "总览": tab_over,
            "协议": tab_proto,
            "HTTP 分析": tab_http,
            "DNS 分析": tab_dns,
            "TLS 分析": tab_tls,
            "URL识别": tab_url,
            "明文检测": tab_plain,
            "TCP 分析": tab_tcp,
            "UDP 分析": tab_udp,
            "BLE 分析": tab_ble,
            "WLAN 分析": tab_wlan,
            "键鼠分析": tab_km,
            "敏感信息": tab_sec,
            "数据库分析": tab_db,
            "工控分析": tab_ics,
            "4G/5G 分析": tab_mobile,
            "命令": tab_cmd,
            "时间线": tab_timeline,
            "WebShell 分析": tab_explain,
            "WinRM 解密": tab_winrm,
            "攻击路径": tab_paths,
            "攻击推断": tab_infer,
            "SMB/NTLM": tab_smb,
            "RDP 分析": tab_rdp,
            "CAN/UDS": tab_canuds,
        }
        self.notebook.bind("<<NotebookTabChanged>>", self._sync_result_nav_from_tab)
        self._apply_special_text_styles()

    def _build_menu_bar(self) -> None:
        menu = tk.Menu(self)

        file_menu = tk.Menu(menu, tearoff=0)
        file_menu.add_command(label="选择流量包文件", command=self.pick_input_file)
        file_menu.add_command(label="选择流量包目录", command=self.pick_input_dir)
        file_menu.add_command(label="选择输出目录", command=self.pick_output_dir)
        file_menu.add_separator()
        file_menu.add_command(label="一键导出所有文件", command=self.quick_export_all_files)
        file_menu.add_command(label="一键分离所有文件", command=self.quick_separate_all_files)
        file_menu.add_command(label="一键修复流量包", command=self.quick_repair_capture)
        file_menu.add_command(label="一键转PCAPNG", command=self.quick_convert_to_pcapng)
        file_menu.add_separator()
        file_menu.add_command(label="加载上次结果", command=self.load_last_result)
        file_menu.add_command(label="打开输出目录", command=self.open_output)
        file_menu.add_command(label="打开提取文件夹", command=self.open_extract_dir)
        file_menu.add_separator()
        file_menu.add_command(label="退出", command=self.destroy)
        menu.add_cascade(label="文件", menu=file_menu)

        stats_menu = tk.Menu(menu, tearoff=0)
        stats_menu.add_command(label="统计 端口扫描（开放端口）", command=self.show_port_scan_stats)
        stats_menu.add_command(label="统计 HTTP URI", command=self.show_http_uri_stats)
        stats_menu.add_command(label="统计 IP会话信息", command=self.show_ip_session_stats)
        stats_menu.add_command(label="ICMP流量分析", command=self.show_icmp_analysis)
        menu.add_cascade(label="统计", menu=stats_menu)

        settings_menu = tk.Menu(menu, tearoff=0)
        settings_menu.add_command(label="设置TLS.keylog_file路径", command=self.set_tls_keylog_path)
        settings_menu.add_command(label="设置.cobaltstrike.beacon_keys和minidump路径", command=self.set_cobalt_paths)
        settings_menu.add_command(label="设置暴力破解字典", command=self.set_bruteforce_dictionary)
        settings_menu.add_command(label="设置java环境变量或者完整路径", command=self.set_java_path)
        settings_menu.add_command(label="设置RDP Private key或Key log", command=self.set_rdp_key_material)
        settings_menu.add_command(label="设置Antsword RSA public key", command=self.set_antsword_rsa_public_key)
        settings_menu.add_separator()
        settings_menu.add_command(label="保存自定义配置", command=self.save_custom_config_via_menu)
        settings_menu.add_command(label="重新加载配置", command=self.reload_custom_config_via_menu)
        settings_menu.add_separator()
        settings_menu.add_command(label="切换主题颜色", command=self.cycle_theme_color)
        settings_menu.add_command(label="选择背景色", command=self._pick_bg_color)
        settings_menu.add_command(label="选择强调色", command=self._pick_accent_color)
        menu.add_cascade(label="设置", menu=settings_menu)

        tools_menu = tk.Menu(menu, tearoff=0)
        tools_menu.add_command(label="自动查找 tshark", command=self.auto_find_tshark)
        tools_menu.add_command(label="自动查找 hashcat", command=self.auto_find_hashcat)
        tools_menu.add_command(label="自动查找 rockyou", command=self.auto_find_rockyou)
        tools_menu.add_separator()
        tools_menu.add_command(label="URL识别", command=lambda: self.notebook.select(self.tab_url))
        tools_menu.add_command(label="DNS 分析", command=lambda: self.notebook.select(self.tab_dns))
        tools_menu.add_command(label="TLS 分析", command=lambda: self.notebook.select(self.tab_tls))
        tools_menu.add_command(label="TCP 分析", command=lambda: self.notebook.select(self.tab_map["TCP 分析"]))
        tools_menu.add_command(label="UDP 分析", command=lambda: self.notebook.select(self.tab_map["UDP 分析"]))
        tools_menu.add_command(label="WLAN 分析", command=lambda: self.notebook.select(self.tab_wlan))
        tools_menu.add_command(label="键鼠分析", command=lambda: self.notebook.select(self.tab_km))
        menu.add_cascade(label="工具", menu=tools_menu)

        special_menu = tk.Menu(menu, tearoff=0)
        special_menu.add_command(label="WebShell 分析", command=lambda: self.notebook.select(self.tab_explain))
        special_menu.add_command(label="打开 WebShell 详情窗口", command=self.open_behavior_window)
        special_menu.add_command(label="攻击推断", command=lambda: self.notebook.select(self.tab_infer))
        special_menu.add_command(label="SMB/NTLM", command=lambda: self.notebook.select(self.tab_map["SMB/NTLM"]))
        special_menu.add_command(label="RDP 分析", command=lambda: self.notebook.select(self.tab_map["RDP 分析"]))
        special_menu.add_command(label="数据库分析", command=lambda: self.notebook.select(self.tab_db))
        special_menu.add_command(label="工控分析", command=lambda: self.notebook.select(self.tab_ics))
        special_menu.add_command(label="4G/5G 分析", command=lambda: self.notebook.select(self.tab_mobile))
        special_menu.add_command(label="CAN/UDS", command=lambda: self.notebook.select(self.tab_canuds))
        special_menu.add_separator()
        image_menu = tk.Menu(special_menu, tearoff=0)
        image_menu.add_command(label="识别HTTP登录成功的账号密码", command=self.show_http_login_success)
        special_menu.add_cascade(label="图片", menu=image_menu)
        menu.add_cascade(label="专项功能", menu=special_menu)

        help_menu = tk.Menu(menu, tearoff=0)
        help_menu.add_command(
            label="关于",
            command=lambda: messagebox.showinfo("关于 WireHawk", "WireHawk\n本地流量取证 / WebShell / 键鼠分析工具"),
        )
        menu.add_cascade(label="帮助", menu=help_menu)
        menu.add_command(
            label="授权信息: Pro for WireHawk",
            command=lambda: messagebox.showinfo("授权信息", "当前版本: Pro for WireHawk"),
        )

        self.configure(menu=menu)

    def _text_widget(
        self,
        parent: ttk.Frame,
        wrap: str = tk.WORD,
        horizontal: bool = True,
        title: str = "分析详情",
    ) -> tk.Text:
        frame = ttk.Frame(parent)
        frame.pack(fill=tk.BOTH, expand=True)
        search_bar = ttk.Frame(frame)
        search_bar.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 4))
        ttk.Label(search_bar, text="搜索").pack(side=tk.LEFT)
        search_var = tk.StringVar(value="")
        search_entry = ttk.Entry(search_bar, textvariable=search_var, width=24)
        search_entry.pack(side=tk.LEFT, padx=(6, 4), fill=tk.X, expand=True)
        search_status_var = tk.StringVar(value="待搜索")
        txt = tk.Text(
            frame,
            wrap=wrap,
            bg=self._palette["field_bg"],
            fg=self._palette["text"],
            insertbackground=self._palette["text"],
            relief=tk.FLAT,
            borderwidth=1,
        )
        txt.grid(row=1, column=0, sticky="nsew")
        frame.grid_rowconfigure(1, weight=1)
        frame.grid_columnconfigure(0, weight=1)
        y_sc = ttk.Scrollbar(frame, orient=tk.VERTICAL, command=txt.yview)
        y_sc.grid(row=1, column=1, sticky="ns")
        x_sc = None
        if horizontal and wrap == tk.NONE:
            x_sc = ttk.Scrollbar(frame, orient=tk.HORIZONTAL, command=txt.xview)
            x_sc.grid(row=2, column=0, sticky="ew")
        txt.configure(
            yscrollcommand=y_sc.set,
            xscrollcommand=(x_sc.set if x_sc is not None else ""),
            state=tk.DISABLED,
        )
        self._bind_mousewheel_scroll(
            txt,
            y_scroll=txt.yview_scroll,
            x_scroll=(txt.xview_scroll if x_sc is not None else None),
        )
        txt.bind("<Control-c>", lambda e, t=txt: self._on_copy_text(t))
        txt.bind("<Control-C>", lambda e, t=txt: self._on_copy_text(t))
        txt.bind("<Control-f>", lambda _e, t=txt: self._focus_text_search(t))
        txt.bind("<Control-F>", lambda _e, t=txt: self._focus_text_search(t))
        txt.bind("<Double-1>", lambda e, t=txt: self._on_text_double_click(e, t))
        self._text_search_vars[id(txt)] = search_var
        self._text_search_entries[id(txt)] = search_entry
        self._text_search_status_vars[id(txt)] = search_status_var
        search_entry.bind("<Return>", lambda _e, t=txt: self._search_text(t, backward=False))
        search_entry.bind("<Shift-Return>", lambda _e, t=txt: self._search_text(t, backward=True))
        ttk.Button(search_bar, text="搜索", command=lambda t=txt: self._search_text(t, backward=False)).pack(side=tk.LEFT, padx=(0, 4))
        ttk.Button(search_bar, text="下一个", command=lambda t=txt: self._search_text(t, backward=False)).pack(side=tk.LEFT, padx=(0, 4))
        ttk.Button(search_bar, text="上一个", command=lambda t=txt: self._search_text(t, backward=True)).pack(side=tk.LEFT, padx=(0, 4))
        ttk.Button(search_bar, text="清空", command=lambda t=txt: self._clear_text_search(t)).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Label(search_bar, textvariable=search_status_var, foreground=self._palette["muted"]).pack(side=tk.LEFT)
        self._configure_text_tags(txt)
        self._text_titles[id(txt)] = title
        return txt

    def _table(self, parent: ttk.Frame, columns: List[str], widths: List[int], title: str = "分析详情") -> ttk.Treeview:
        frame = ttk.Frame(parent)
        frame.pack(fill=tk.BOTH, expand=True)
        top = ttk.Frame(frame)
        top.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 4))
        ttk.Label(top, text="搜索").pack(side=tk.LEFT)
        search_var = tk.StringVar(value="")
        search_entry = ttk.Entry(top, textvariable=search_var, width=24)
        search_entry.pack(side=tk.LEFT, padx=(6, 4), fill=tk.X, expand=True)
        search_status_var = tk.StringVar(value="待搜索")
        ids = [f"c{i}" for i in range(len(columns))]
        tree = ttk.Treeview(frame, columns=ids, show="headings")
        for i, title in enumerate(columns):
            tree.heading(ids[i], text=title)
            # Keep columns non-stretching so horizontal scrollbar always behaves predictably.
            tree.column(ids[i], width=widths[i], anchor=tk.W, stretch=False)
        y = ttk.Scrollbar(frame, orient=tk.VERTICAL, command=tree.yview)
        x = ttk.Scrollbar(frame, orient=tk.HORIZONTAL, command=tree.xview)
        tree.configure(yscrollcommand=y.set, xscrollcommand=x.set)
        tree.grid(row=1, column=0, sticky="nsew")
        y.grid(row=1, column=1, sticky="ns")
        x.grid(row=2, column=0, sticky="ew")
        frame.grid_rowconfigure(1, weight=1)
        frame.grid_columnconfigure(0, weight=1)
        self._bind_mousewheel_scroll(tree, y_scroll=tree.yview_scroll, x_scroll=tree.xview_scroll)
        tree.bind("<Control-c>", lambda e, t=tree: self._on_copy_tree(t))
        tree.bind("<Control-C>", lambda e, t=tree: self._on_copy_tree(t))
        tree.bind("<Control-f>", lambda _e, t=tree: self._focus_tree_search(t))
        tree.bind("<Control-F>", lambda _e, t=tree: self._focus_tree_search(t))
        tree.bind("<Double-1>", lambda _e, t=tree: self._open_tree_row_detail(t))
        tree.bind("<Button-3>", lambda e, t=tree: self._show_tree_context_menu(e, t))
        ttk.Button(top, text="搜索", command=lambda t=tree: self._search_tree(t, backward=False)).pack(side=tk.LEFT, padx=(0, 4))
        ttk.Button(top, text="下一个", command=lambda t=tree: self._search_tree(t, backward=False)).pack(side=tk.LEFT, padx=(0, 4))
        ttk.Button(top, text="上一个", command=lambda t=tree: self._search_tree(t, backward=True)).pack(side=tk.LEFT, padx=(0, 4))
        ttk.Button(top, text="清空", command=lambda t=tree: self._clear_tree_search(t)).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Label(top, textvariable=search_status_var, foreground=self._palette["muted"]).pack(side=tk.LEFT)
        self._tree_search_vars[id(tree)] = search_var
        self._tree_search_entries[id(tree)] = search_entry
        self._tree_search_status_vars[id(tree)] = search_status_var
        search_entry.bind("<Return>", lambda _e, t=tree: self._search_tree(t, backward=False))
        search_entry.bind("<Shift-Return>", lambda _e, t=tree: self._search_tree(t, backward=True))
        self._configure_tree_tags(tree)
        self._tree_titles[id(tree)] = title
        return tree

    def _configure_text_tags(self, txt: tk.Text) -> None:
        light = self.var_theme.get() == "Forensics Light"
        flag_fg = "#b42318" if light else "#ff7875"
        search_bg = "#fde68a" if light else "#334155"
        search_fg = "#1f2937" if light else "#f8fafc"
        txt.tag_configure("flag_hit", foreground=flag_fg, font=("Consolas", 10, "bold"))
        txt.tag_configure("search_hit", background=search_bg, foreground=search_fg)

    def _configure_tree_tags(self, tree: ttk.Treeview) -> None:
        light = self.var_theme.get() == "Forensics Light"
        flag_fg = "#b42318" if light else "#ffd666"
        flag_bg = "#fff1f0" if light else "#2b1a1a"
        search_hit_fg = "#0c4a6e" if light else "#e2e8f0"
        search_hit_bg = "#e0f2fe" if light else "#1e3a5f"
        search_cur_fg = "#f8fafc" if light else "#ecfeff"
        search_cur_bg = "#0f766e" if light else "#0f766e"
        tree.tag_configure("flag_hit_row", foreground=flag_fg, background=flag_bg)
        tree.tag_configure("search_hit_row", foreground=search_hit_fg, background=search_hit_bg)
        tree.tag_configure("search_current_row", foreground=search_cur_fg, background=search_cur_bg)

    def _apply_tree_search_highlight(self, tree: ttk.Treeview, hits: List[str], current: str | None = None) -> None:
        hit_set = {str(x) for x in hits}
        cur = str(current) if current is not None else ""
        for iid in tree.get_children():
            tags = [str(t) for t in tree.item(iid, "tags") if str(t) not in ("search_hit_row", "search_current_row")]
            sid = str(iid)
            if sid in hit_set:
                tags.append("search_hit_row")
            if cur and sid == cur:
                tags.append("search_current_row")
            tree.item(iid, tags=tuple(tags))

    def _has_flag_hit(self, text: Any) -> bool:
        return wirehawk.contains_flag_wrapper(str(text or ""))

    def _highlight_flag_hits_in_text(self, txt: tk.Text) -> None:
        try:
            body = txt.get("1.0", tk.END)
        except Exception:
            return
        txt.tag_remove("flag_hit", "1.0", tk.END)
        if not body:
            return
        search_from = 0
        for wrapped in wirehawk.find_flag_wrappers(body):
            start = body.find(wrapped, search_from)
            if start < 0:
                start = body.find(wrapped)
            if start < 0:
                continue
            search_from = start + len(wrapped)
            st = f"1.0+{start}c"
            ed = f"1.0+{start + len(wrapped)}c"
            txt.tag_add("flag_hit", st, ed)
        txt.tag_raise("flag_hit")

    def _focus_text_search(self, txt: tk.Text) -> str:
        ent = self._text_search_entries.get(id(txt))
        if ent is not None:
            ent.focus_set()
            try:
                ent.selection_range(0, tk.END)
            except Exception:
                pass
        return "break"

    def _set_text_search_status(self, txt: tk.Text, msg: str) -> None:
        var = self._text_search_status_vars.get(id(txt))
        if var is not None:
            var.set(str(msg or ""))

    def _set_tree_search_status(self, tree: ttk.Treeview, msg: str) -> None:
        var = self._tree_search_status_vars.get(id(tree))
        if var is not None:
            var.set(str(msg or ""))

    def _reset_text_search_state(self, txt: tk.Text, clear_keyword: bool = False) -> None:
        tid = id(txt)
        self._text_search_hits.pop(tid, None)
        self._text_search_ptr.pop(tid, None)
        if clear_keyword:
            self._text_search_kw.pop(tid, None)
        self._set_text_search_status(txt, "待搜索")

    def _reset_tree_search_state(self, tree: ttk.Treeview, clear_keyword: bool = False) -> None:
        tid = id(tree)
        self._tree_search_hits.pop(tid, None)
        self._tree_search_ptr.pop(tid, None)
        if clear_keyword:
            self._tree_search_kw.pop(tid, None)
        self._apply_tree_search_highlight(tree, [], None)
        self._set_tree_search_status(tree, "待搜索")

    def _collect_text_search_hits(self, txt: tk.Text, kw: str) -> List[str]:
        hits: List[str] = []
        if not kw:
            return hits
        pos = "1.0"
        step = max(1, len(kw))
        for _ in range(50000):
            idx = txt.search(kw, pos, stopindex=tk.END, nocase=True)
            if not idx:
                break
            hits.append(str(idx))
            pos = f"{idx}+{step}c"
        return hits

    def _collect_tree_search_hits(self, tree: ttk.Treeview, kw_lower: str) -> List[str]:
        hits: List[str] = []
        if not kw_lower:
            return hits
        detail_payloads = self._tree_detail_payloads.get(id(tree), [])
        for idx, iid in enumerate(tree.get_children()):
            vals = [str(v) for v in tree.item(iid, "values")]
            if vals and vals[0].startswith("[仅显示前"):
                continue
            row_text = " | ".join(vals)
            detail_text = ""
            if isinstance(detail_payloads, list):
                if 0 <= idx < len(detail_payloads):
                    detail_text = str(detail_payloads[idx] or "")
            haystack = row_text if not detail_text else f"{row_text}\n{detail_text}"
            if kw_lower in haystack.lower():
                hits.append(str(iid))
        return hits

    def _search_text(self, txt: tk.Text, backward: bool = False) -> str:
        tid = id(txt)
        var = self._text_search_vars.get(id(txt))
        kw = wirehawk.clean_text(var.get() if var is not None else "").strip()
        if not kw:
            self._set_text_search_status(txt, "请输入关键词")
            self.var_status.set("请输入关键词")
            return "break"
        self._configure_text_tags(txt)
        txt.tag_remove("search_hit", "1.0", tk.END)
        last_kw = self._text_search_kw.get(tid, "")
        if kw != last_kw or tid not in self._text_search_hits:
            self._text_search_hits[tid] = self._collect_text_search_hits(txt, kw)
            self._text_search_kw[tid] = kw
            self._text_search_ptr[tid] = -1
        hits = self._text_search_hits.get(tid, [])
        if not hits:
            self._set_text_search_status(txt, "未找到")
            self.var_status.set(f"未找到: {kw}")
            return "break"
        ptr = self._text_search_ptr.get(tid, -1)
        if ptr < 0:
            ptr = (len(hits) - 1) if backward else 0
        else:
            ptr = (ptr - 1) if backward else (ptr + 1)
            if ptr < 0:
                ptr = len(hits) - 1
            if ptr >= len(hits):
                ptr = 0
        self._text_search_ptr[tid] = ptr
        idx = hits[ptr]
        ed = f"{idx}+{max(1, len(kw))}c"
        txt.tag_add("search_hit", idx, ed)
        txt.tag_raise("search_hit")
        txt.mark_set("insert", ed if not backward else idx)
        txt.see(idx)
        msg = f"命中 {ptr + 1}/{len(hits)}: {kw}"
        self._set_text_search_status(txt, f"{ptr + 1}/{len(hits)}")
        self.var_status.set(msg)
        return "break"

    def _clear_text_search(self, txt: tk.Text) -> str:
        tid = id(txt)
        var = self._text_search_vars.get(id(txt))
        if var is not None:
            var.set("")
        txt.tag_remove("search_hit", "1.0", tk.END)
        self._text_search_kw.pop(tid, None)
        self._reset_text_search_state(txt)
        return "break"

    def _focus_tree_search(self, tree: ttk.Treeview) -> str:
        ent = self._tree_search_entries.get(id(tree))
        if ent is not None:
            ent.focus_set()
            try:
                ent.selection_range(0, tk.END)
            except Exception:
                pass
        return "break"

    def _search_tree(self, tree: ttk.Treeview, backward: bool = False) -> str:
        tid = id(tree)
        var = self._tree_search_vars.get(id(tree))
        kw = wirehawk.clean_text(var.get() if var is not None else "").strip().lower()
        if not kw:
            self._apply_tree_search_highlight(tree, [], None)
            self._set_tree_search_status(tree, "请输入关键词")
            self.var_status.set("请输入关键词")
            return "break"
        hits = self._collect_tree_search_hits(tree, kw)
        if not hits:
            self._tree_search_hits[tid] = []
            self._tree_search_ptr[tid] = -1
            self._tree_search_kw[tid] = kw
            self._apply_tree_search_highlight(tree, [], None)
            self._set_tree_search_status(tree, f"未找到: {kw}")
            self.var_status.set(f"未找到: {kw}")
            return "break"
        self._tree_search_hits[tid] = hits
        last_kw = self._tree_search_kw.get(tid, "")
        ptr = self._tree_search_ptr.get(tid, -1)
        if kw != last_kw or ptr < 0:
            ptr = (len(hits) - 1) if backward else 0
        else:
            ptr = (ptr - 1) if backward else (ptr + 1)
            if ptr < 0:
                ptr = len(hits) - 1
            if ptr >= len(hits):
                ptr = 0
        self._tree_search_kw[tid] = kw
        self._tree_search_ptr[tid] = ptr
        iid = hits[ptr]
        self._apply_tree_search_highlight(tree, hits, iid)
        tree.selection_set(iid)
        tree.focus(iid)
        tree.see(iid)
        msg = f"命中 {ptr + 1}/{len(hits)}: {kw}"
        self._set_tree_search_status(tree, f"{ptr + 1}/{len(hits)}: {kw}")
        self.var_status.set(msg)
        return "break"

    def _clear_tree_search(self, tree: ttk.Treeview) -> str:
        tid = id(tree)
        var = self._tree_search_vars.get(id(tree))
        if var is not None:
            var.set("")
        self._tree_search_kw.pop(tid, None)
        self._reset_tree_search_state(tree)
        return "break"

    def _extract_frame_numbers_from_line(self, line: str) -> List[str]:
        out: List[str] = []
        s = str(line or "")
        for pat in (
            r"(?i)\bframe\s*[=:]\s*(\d{1,9})\b",
            r"(?i)\bframe\s+(\d{1,9})\b",
            r"(?i)\b帧(?:号)?\s*[：:\s]\s*(\d{1,9})\b",
        ):
            for m in re.finditer(pat, s):
                out.append(str(m.group(1)))
        uniq: List[str] = []
        seen = set()
        for x in out:
            if x and x not in seen:
                seen.add(x)
                uniq.append(x)
        return uniq

    def _append_packet_detail_entry(
        self,
        index: Dict[str, List[Dict[str, str]]],
        seen: set[Tuple[str, str, str, str, str, str, str]],
        frame: Any,
        source: str,
        protocol: str,
        src: str,
        dst: str,
        stream: str,
        summary: str,
    ) -> None:
        fr = str(frame or "").strip()
        if not fr or not fr.isdigit():
            return
        src_s = str(src or "").strip()
        dst_s = str(dst or "").strip()
        stream_s = str(stream or "").strip()
        proto_s = str(protocol or "").strip()
        src_name = str(source or "").strip()
        smy = wirehawk.clean_text(str(summary or "")).strip()
        if len(smy) > 1400:
            smy = smy[:1400]
        sig = (fr, src_name, proto_s, src_s, dst_s, stream_s, smy)
        if sig in seen:
            return
        seen.add(sig)
        arr = index.setdefault(fr, [])
        if len(arr) >= 120:
            return
        arr.append(
            {
                "source": src_name,
                "protocol": proto_s,
                "src": src_s,
                "dst": dst_s,
                "stream": stream_s,
                "summary": smy,
            }
        )

    def _build_packet_detail_index(self, payload: Dict[str, Any]) -> Dict[str, List[Dict[str, str]]]:
        out: Dict[str, List[Dict[str, str]]] = {}
        seen: set[Tuple[str, str, str, str, str, str, str]] = set()
        if not isinstance(payload, dict):
            return out
        events = payload.get("events", [])
        if isinstance(events, list):
            for x in events[:5000]:
                if not isinstance(x, dict):
                    continue
                self._append_packet_detail_entry(
                    out,
                    seen,
                    x.get("frame", ""),
                    source="events",
                    protocol=str(x.get("protocol", "") or ""),
                    src=str(x.get("src", "") or ""),
                    dst=str(x.get("dst", "") or ""),
                    stream=str(x.get("stream", "") or ""),
                    summary=str(x.get("summary", "") or ""),
                )
        commands = payload.get("commands", [])
        if isinstance(commands, list):
            for x in commands[:4000]:
                if not isinstance(x, dict):
                    continue
                self._append_packet_detail_entry(
                    out,
                    seen,
                    x.get("frame", ""),
                    source="commands",
                    protocol="command",
                    src=str(x.get("src", "") or ""),
                    dst=str(x.get("dst", "") or ""),
                    stream=str(x.get("stream", "") or ""),
                    summary=str(x.get("command", "") or ""),
                )
        secrets = payload.get("secrets", [])
        if isinstance(secrets, list):
            for x in secrets[:5000]:
                if not isinstance(x, dict):
                    continue
                self._append_packet_detail_entry(
                    out,
                    seen,
                    x.get("frame", ""),
                    source=f"secrets:{x.get('type', '')}",
                    protocol="secret",
                    src=str(x.get("src", "") or ""),
                    dst=str(x.get("dst", "") or ""),
                    stream=str(x.get("stream", "") or ""),
                    summary=str(x.get("value", "") or ""),
                )

        modules = payload.get("modules", {})
        if isinstance(modules, dict):
            value_keys = (
                "summary",
                "context",
                "value",
                "command_hint",
                "url_decoded",
                "url",
                "decoded_text",
                "text_preview",
                "match",
                "indicator",
                "note",
                "path",
                "what_happened",
            )
            for mod_name, mod in modules.items():
                if not isinstance(mod, dict):
                    continue
                for list_name, arr in mod.items():
                    if not isinstance(arr, list):
                        continue
                    for x in arr[:240]:
                        if not isinstance(x, dict):
                            continue
                        frame = x.get("frame", "") or x.get("first_frame", "")
                        if not frame:
                            continue
                        val = ""
                        for k in value_keys:
                            cur = str(x.get(k, "") or "").strip()
                            if cur:
                                val = cur
                                break
                        self._append_packet_detail_entry(
                            out,
                            seen,
                            frame=frame,
                            source=f"module:{mod_name}.{list_name}",
                            protocol=str(x.get("protocol", "") or mod_name),
                            src=str(x.get("src", "") or ""),
                            dst=str(x.get("dst", "") or ""),
                            stream=str(x.get("stream", "") or ""),
                            summary=val,
                        )

        for fr, arr in out.items():
            arr.sort(key=lambda x: (x.get("source", ""), x.get("protocol", ""), x.get("src", ""), x.get("dst", "")))
        return out

    def _packet_detail_text(self, frame: str, trigger_line: str = "", include_title: bool = True) -> str:
        fr = str(frame or "").strip()
        rows = self._packet_detail_index.get(fr, [])
        lines: List[str] = []
        if include_title:
            lines += ["对应流量包详情", ""]
        lines.append(f"frame={fr}")
        if trigger_line:
            lines.append(f"触发行: {wirehawk.clean_text(trigger_line)}")
        lines.append(f"关联记录: {len(rows)}")
        lines.append("")
        if not rows:
            lines.append("当前结果中未找到该帧的关联记录。")
            return "\n".join(lines).strip()
        for i, row in enumerate(rows[:120], 1):
            lines.append(
                "{i}. source={src_name} protocol={proto} stream={stream} {src}->{dst}".format(
                    i=i,
                    src_name=row.get("source", ""),
                    proto=row.get("protocol", ""),
                    stream=row.get("stream", ""),
                    src=row.get("src", ""),
                    dst=row.get("dst", ""),
                )
            )
            smy = str(row.get("summary", "") or "")
            if smy:
                lines.append(f"   数据: {smy}")
        return "\n".join(lines).strip()

    def _append_packet_details_to_body(self, body: str, max_frames: int = 3) -> str:
        src = str(body or "").strip()
        if not src:
            return src
        frames = self._extract_frame_numbers_from_line(src)
        if not frames:
            return src
        blocks: List[str] = []
        for fr in frames[: max(1, int(max_frames))]:
            blocks.append(self._packet_detail_text(fr, include_title=False))
        if not blocks:
            return src
        return src + "\n\n对应流量包:\n\n" + "\n\n".join(blocks)

    def _open_packet_detail_window(self, frame: str, trigger_line: str = "") -> bool:
        fr = str(frame or "").strip()
        if not fr:
            return False
        body = self._packet_detail_text(fr, trigger_line=trigger_line, include_title=True)
        self._open_text_window(f"流量包详情 frame={fr}", body, key=f"packet:{fr}")
        return True

    def _radio_line(self, parent: ttk.Frame, var: tk.StringVar, value: str, text: str) -> ttk.Radiobutton:
        rb = ttk.Radiobutton(parent, text=text, variable=var, value=value)
        rb.pack(anchor=tk.W, pady=2)
        return rb

    def _build_protocol_sidebar(self, parent: ttk.Frame) -> None:
        parent.grid_rowconfigure(0, weight=5)
        parent.grid_rowconfigure(1, weight=4)
        parent.grid_columnconfigure(0, weight=1)

        nav_box = ttk.LabelFrame(parent, text="页面导航", padding=6, style="Card.TLabelframe")
        nav_box.grid(row=0, column=0, sticky="nsew", pady=(0, 8))
        nav_box.grid_rowconfigure(0, weight=1)
        nav_box.grid_columnconfigure(0, weight=1)
        nav_list = tk.Listbox(
            nav_box,
            activestyle="none",
            exportselection=False,
            bg=self._palette["field_bg"],
            fg=self._palette["text"],
            selectbackground=self._palette["accent"],
            selectforeground=self._palette["accent_text"],
            relief=tk.FLAT,
            height=18,
        )
        nav_list.grid(row=0, column=0, sticky="nsew")
        self.result_nav_listbox = nav_list
        nav_scroll = ttk.Scrollbar(nav_box, orient=tk.VERTICAL, command=nav_list.yview)
        nav_scroll.grid(row=0, column=1, sticky="ns")
        nav_list.configure(yscrollcommand=nav_scroll.set)
        for label in RESULT_NAV_LABELS:
            nav_list.insert(tk.END, label)
        nav_list.bind("<<ListboxSelect>>", self._on_result_nav_select)
        nav_list.bind("<Double-1>", self._open_current_page_detail)

        lower = ttk.Notebook(parent)
        lower.grid(row=1, column=0, sticky="nsew")

        control_tab = ttk.Frame(lower, padding=6)
        protocol_tab = ttk.Frame(lower, padding=6)
        lower.add(control_tab, text="分析设置")
        lower.add(protocol_tab, text="协议选择")

        mode_box = ttk.LabelFrame(control_tab, text="分析策略", padding=6, style="Card.TLabelframe")
        mode_box.pack(fill=tk.X, pady=(0, 8))
        ttk.Radiobutton(mode_box, text="智能按需", variable=self.var_protocol_scope, value="smart").pack(anchor=tk.W)
        ttk.Radiobutton(mode_box, text="勾选协议", variable=self.var_protocol_scope, value="selected").pack(anchor=tk.W, pady=(2, 0))
        ttk.Radiobutton(mode_box, text="全部协议", variable=self.var_protocol_scope, value="all").pack(anchor=tk.W, pady=(2, 0))

        perf = ttk.LabelFrame(control_tab, text="大包优化", padding=6, style="Card.TLabelframe")
        perf.pack(fill=tk.X)
        ttk.Checkbutton(perf, text="自动大包模式", variable=self.var_auto_large_mode).pack(anchor=tk.W)
        row1 = ttk.Frame(perf)
        row1.pack(fill=tk.X, pady=(4, 0))
        ttk.Label(row1, text="阈值MB", width=8).pack(side=tk.LEFT)
        ttk.Entry(row1, textvariable=self.var_large_capture_threshold_mb, width=8).pack(side=tk.LEFT)
        ttk.Label(row1, text="模块限制", width=8).pack(side=tk.LEFT, padx=(10, 0))
        ttk.Entry(row1, textvariable=self.var_module_row_limit, width=8).pack(side=tk.LEFT)
        row2 = ttk.Frame(perf)
        row2.pack(fill=tk.X, pady=(4, 0))
        ttk.Label(row2, text="跟随限制", width=8).pack(side=tk.LEFT)
        ttk.Entry(row2, textvariable=self.var_follow_row_limit, width=8).pack(side=tk.LEFT)

        quick = ttk.Frame(protocol_tab)
        quick.pack(fill=tk.X, pady=(0, 8))
        ttk.Button(quick, text="全选", command=self._select_all_protocol_groups).pack(side=tk.LEFT)
        ttk.Button(quick, text="高频", command=self._select_common_protocol_groups).pack(side=tk.LEFT, padx=(6, 0))
        ttk.Button(quick, text="精简", command=self._select_light_protocol_groups).pack(side=tk.LEFT, padx=(6, 0))

        list_box = ttk.LabelFrame(protocol_tab, text="协议分析选择", padding=6, style="Card.TLabelframe")
        list_box.pack(fill=tk.BOTH, expand=True)
        list_box.grid_rowconfigure(0, weight=1)
        list_box.grid_columnconfigure(0, weight=1)
        canvas = tk.Canvas(list_box, bg=self._palette["field_bg"], highlightthickness=0, bd=0)
        canvas.grid(row=0, column=0, sticky="nsew")
        self.protocol_list_canvas = canvas
        y_scroll = ttk.Scrollbar(list_box, orient=tk.VERTICAL, command=canvas.yview)
        y_scroll.grid(row=0, column=1, sticky="ns")
        canvas.configure(yscrollcommand=y_scroll.set)
        inner = ttk.Frame(canvas)
        win = canvas.create_window((0, 0), window=inner, anchor="nw")

        def _sync_protocol_list(_event: Any = None) -> None:
            try:
                canvas.itemconfigure(win, width=max(canvas.winfo_width(), inner.winfo_reqwidth()))
                canvas.configure(scrollregion=canvas.bbox("all"))
            except Exception:
                pass

        inner.bind("<Configure>", _sync_protocol_list)
        canvas.bind("<Configure>", _sync_protocol_list)
        self._bind_mousewheel_scroll(canvas, y_scroll=canvas.yview_scroll)
        for key, label, _mods in PROTOCOL_GROUPS:
            row = ttk.Frame(inner)
            row.pack(fill=tk.X, pady=2)
            ttk.Checkbutton(row, text=label, variable=self.protocol_vars[key]).pack(side=tk.LEFT)
            stat = ttk.Label(row, text="待分析", foreground=self._palette["muted"], width=10, anchor="e")
            stat.pack(side=tk.RIGHT)
            self.protocol_label_widgets[key] = stat

    def _select_all_protocol_groups(self) -> None:
        for key, var in self.protocol_vars.items():
            if key != "web_core":
                var.set(True)

    def _select_common_protocol_groups(self) -> None:
        wanted = {"http", "dns_tls", "tcp_udp", "smb_rdp", "usb_wireless", "ics"}
        for key, var in self.protocol_vars.items():
            if key != "web_core":
                var.set(key in wanted)

    def _select_light_protocol_groups(self) -> None:
        wanted = {"http", "tcp_udp"}
        for key, var in self.protocol_vars.items():
            if key != "web_core":
                var.set(key in wanted)

    def _selected_protocol_modules(self) -> List[str]:
        modules: List[str] = []
        if self.var_protocol_scope.get() == "all":
            return ["all"]
        for key, _label, mods in PROTOCOL_GROUPS:
            if key == "web_core":
                continue
            if self.protocol_vars.get(key) and self.protocol_vars[key].get():
                modules.extend(list(mods))
        dedup: List[str] = []
        seen = set()
        for m in modules:
            if m not in seen:
                seen.add(m)
                dedup.append(m)
        return dedup

    def _update_protocol_group_stats(self, modules: Dict[str, Any]) -> None:
        label_to_count: Dict[str, int] = {}
        for _module_key, page_label in PROTOCOL_PAGE_LABELS:
            label_to_count.setdefault(page_label, 0)
        for key, _label, mod_names in PROTOCOL_GROUPS:
            if key == "web_core":
                continue
            count = 0
            for name in mod_names:
                mod = modules.get(name, {})
                if isinstance(mod, dict):
                    if any(int(mod.get(x, 0) or 0) > 0 for x in ("total_rows", "count", "hits", "file_count", "stream_count", "suspect_count", "extracted_count", "auth_count", "total")):
                        count += 1
                    elif mod.get("samples") or mod.get("top_clusters") or mod.get("top_messages") or mod.get("artifacts") or mod.get("text_hits"):
                        count += 1
            lbl = self.protocol_label_widgets.get(key)
            if lbl is not None:
                lbl.configure(text=f"{count}项命中" if count else "无命中")

    def _select_tab_by_module(self, module_name: str) -> None:
        for mod, page_label in PROTOCOL_PAGE_LABELS:
            if mod == module_name and page_label in self.tab_map:
                self.notebook.select(self.tab_map[page_label])
                return

    def _on_result_nav_select(self, _event: Any = None) -> None:
        if self.result_nav_listbox is None:
            return
        sels = self.result_nav_listbox.curselection()
        if not sels:
            return
        label = str(self.result_nav_listbox.get(sels[0]))
        tab = self.tab_map.get(label)
        if tab is not None:
            self.notebook.select(tab)

    def _open_current_page_detail(self, _event: Any = None) -> str:
        if self.result_nav_listbox is None:
            return "break"
        sels = self.result_nav_listbox.curselection()
        if not sels:
            return "break"
        label = str(self.result_nav_listbox.get(sels[0]))
        tab = self.tab_map.get(label)
        if tab is None:
            return "break"
        self.notebook.select(tab)
        for child in tab.winfo_children():
            if isinstance(child, ttk.Frame):
                for grand in child.winfo_children():
                    if isinstance(grand, tk.Text):
                        body = grand.get("1.0", tk.END).strip()
                        if body:
                            self._open_text_window(label, body, key=f"text:{label}")
                        return "break"
                    if isinstance(grand, ttk.Treeview):
                        return self._open_tree_table_window(grand, label)
            if isinstance(child, tk.Text):
                body = child.get("1.0", tk.END).strip()
                if body:
                    self._open_text_window(label, body, key=f"text:{label}")
                return "break"
            if isinstance(child, ttk.Treeview):
                return self._open_tree_table_window(child, label)
        return "break"

    def _sync_result_nav_from_tab(self, _event: Any = None) -> None:
        if self.result_nav_listbox is None:
            return
        try:
            current = self.notebook.select()
        except Exception:
            return
        for idx, label in enumerate(RESULT_NAV_LABELS):
            tab = self.tab_map.get(label)
            if tab is None:
                continue
            if str(tab) == str(current):
                self.result_nav_listbox.selection_clear(0, tk.END)
                self.result_nav_listbox.selection_set(idx)
                self.result_nav_listbox.activate(idx)
                self.result_nav_listbox.see(idx)
                break

    def _toggle_advanced_options(self) -> None:
        if self.advanced_body is None:
            return
        if self.var_show_advanced.get():
            if not self.advanced_body.winfo_manager():
                self.advanced_body.pack(fill=tk.X, pady=(6, 0))
        else:
            if self.advanced_body.winfo_manager():
                self.advanced_body.pack_forget()

    def _init_split_layout(self) -> None:
        if self.main_split is None:
            return
        try:
            total = max(self.winfo_width(), 1200)
            left = max(250, min(320, int(total * 0.18)))
            self.main_split.sashpos(0, left)
        except Exception:
            pass
        self._sync_result_nav_from_tab()

    def _build_webshell_panel(self, parent: ttk.Frame) -> None:
        host = ttk.Frame(parent)
        host.pack(fill=tk.BOTH, expand=True, padx=(0, 8))
        note = ttk.Notebook(host)
        note.pack(fill=tk.BOTH, expand=True)

        web_tab = ttk.Frame(note, padding=8)
        winrm_tab = ttk.Frame(note, padding=8)
        shiro_tab = ttk.Frame(note, padding=8)
        note.add(web_tab, text="WebShell")
        note.add(winrm_tab, text="WINRM")
        note.add(shiro_tab, text="Shiro")

        sec1 = ttk.LabelFrame(web_tab, text="流量解密选择", padding=8, style="Card.TLabelframe")
        sec1.pack(fill=tk.X, pady=(0, 8))
        self._radio_line(sec1, self.var_ws_style, "auto", "自动识别 WebShell 样式")
        self._radio_line(sec1, self.var_ws_style, "godzilla", "哥斯拉")
        self._radio_line(sec1, self.var_ws_style, "behinder", "冰蝎")
        self._radio_line(sec1, self.var_ws_style, "antsword", "蚁剑")
        self._radio_line(sec1, self.var_ws_style, "caidao", "菜刀")
        self._radio_line(sec1, self.var_ws_style, "tianxie", "天蝎")

        sec2 = ttk.LabelFrame(web_tab, text="解密设置", padding=8, style="Card.TLabelframe")
        sec2.pack(fill=tk.X)
        self._radio_line(sec2, self.var_ws_mode, "auto", "自动识别类型及密钥")
        self._radio_line(sec2, self.var_ws_mode, "manual", "手动设置类型及密钥")
        ttk.Label(sec2, text="密钥").pack(anchor=tk.W, pady=(6, 2))
        ttk.Entry(sec2, textvariable=self.var_ws_secret).pack(fill=tk.X)
        ttk.Label(sec2, text="显示过滤器").pack(anchor=tk.W, pady=(8, 2))
        ttk.Entry(sec2, textvariable=self.var_ws_filter).pack(fill=tk.X)
        ttk.Label(sec2, text="关键词").pack(anchor=tk.W, pady=(8, 2))
        ttk.Entry(sec2, textvariable=self.var_ws_keyword).pack(fill=tk.X)

        sec3 = ttk.LabelFrame(winrm_tab, text="WINRM 解密设置", padding=8, style="Card.TLabelframe")
        sec3.pack(fill=tk.X)
        self._radio_line(sec3, self.var_winrm_mode, "ntlm", "使用 NTLM HASH 解密")
        ttk.Entry(sec3, textvariable=self.var_ntlm_password, show="*").pack(fill=tk.X, pady=(2, 6))
        self._radio_line(sec3, self.var_winrm_mode, "password", "使用 password 解密")
        ttk.Entry(sec3, textvariable=self.var_ws_secret, show="*").pack(fill=tk.X, pady=(2, 6))
        ttk.Label(sec3, text="端口").pack(anchor=tk.W, pady=(2, 2))
        ttk.Entry(sec3, textvariable=self.var_winrm_port).pack(fill=tk.X)

        sec4 = ttk.LabelFrame(shiro_tab, text="Shiro 流量解密设置", padding=8, style="Card.TLabelframe")
        sec4.pack(fill=tk.X)
        self._radio_line(sec4, self.var_shiro_mode, "auto", "自动识别类型及密钥")
        self._radio_line(sec4, self.var_shiro_mode, "manual", "手动设置类型及密钥")
        ttk.Label(sec4, text="关键字").pack(anchor=tk.W, pady=(6, 2))
        ttk.Entry(sec4, textvariable=self.var_shiro_keyword).pack(fill=tk.X)
        ttk.Label(sec4, text="密钥").pack(anchor=tk.W, pady=(8, 2))
        ttk.Entry(sec4, textvariable=self.var_shiro_key).pack(fill=tk.X)

    def _wheel_units(self, delta: int) -> int:
        if delta == 0:
            return 0
        units = int(abs(delta) / 120)
        if units <= 0:
            units = 1
        return -units if delta > 0 else units

    def _bind_mousewheel_scroll(
        self,
        widget: tk.Widget,
        y_scroll: Any = None,
        x_scroll: Any = None,
    ) -> None:
        # Make wheel scrolling work by hover, not only by prior focus.
        widget.bind("<Enter>", lambda _e, w=widget: w.focus_set(), add="+")
        if y_scroll is not None:
            widget.bind(
                "<MouseWheel>",
                lambda e, f=y_scroll: (f(self._wheel_units(int(getattr(e, "delta", 0))), "units"), "break")[1],
            )
            widget.bind("<Button-4>", lambda _e, f=y_scroll: (f(-1, "units"), "break")[1])
            widget.bind("<Button-5>", lambda _e, f=y_scroll: (f(1, "units"), "break")[1])
        if x_scroll is not None:
            widget.bind(
                "<Shift-MouseWheel>",
                lambda e, f=x_scroll: (f(self._wheel_units(int(getattr(e, "delta", 0))), "units"), "break")[1],
            )
            widget.bind("<Shift-Button-4>", lambda _e, f=x_scroll: (f(-1, "units"), "break")[1])
            widget.bind("<Shift-Button-5>", lambda _e, f=x_scroll: (f(1, "units"), "break")[1])

    def _copy_to_clipboard(self, text: str) -> None:
        if not text:
            return
        self.clipboard_clear()
        self.clipboard_append(text)
        self.update_idletasks()

    def _on_copy_text(self, txt: tk.Text) -> str:
        try:
            selected = txt.get("sel.first", "sel.last")
        except tk.TclError:
            selected = ""
        if not selected:
            return "break"
        self._copy_to_clipboard(selected)
        self.var_status.set(f"已复制 {len(selected)} 字符")
        return "break"

    def _on_copy_tree(self, tree: ttk.Treeview) -> str:
        self._copy_tree_rows(tree)
        return "break"

    def _copy_tree_rows(self, tree: ttk.Treeview) -> str:
        sels = list(tree.selection())
        if not sels:
            return "break"
        lines: List[str] = []
        for iid in sels:
            vals = tree.item(iid, "values")
            lines.append("\t".join(str(v) for v in vals))
        payload = "\n".join(lines).strip()
        if not payload:
            return "break"
        self._copy_to_clipboard(payload)
        self.var_status.set(f"已复制 {len(sels)} 行")
        return "break"

    def _tree_columns(self, tree: ttk.Treeview) -> List[str]:
        cols: List[str] = []
        for col in list(tree["columns"]):
            try:
                cols.append(str(tree.heading(col, "text") or col))
            except Exception:
                cols.append(str(col))
        return cols

    def _tree_row_payload(self, tree: ttk.Treeview, iid: str) -> str:
        payloads = self._tree_detail_payloads.get(id(tree), [])
        try:
            idx = int(iid)
        except Exception:
            try:
                idx = int(tree.index(iid))
            except Exception:
                idx = -1
        if 0 <= idx < len(payloads):
            body = str(payloads[idx] or "").strip()
            if body:
                return body
        cols = self._tree_columns(tree)
        vals = [str(v) for v in tree.item(iid, "values")]
        lines: List[str] = []
        for idx, val in enumerate(vals):
            label = cols[idx] if idx < len(cols) else f"列{idx + 1}"
            lines.append(f"{label}: {val}")
        return "\n".join(lines).strip()

    def _copy_all_text(self, txt: tk.Text) -> str:
        body = txt.get("1.0", tk.END).strip()
        if not body:
            return "break"
        self._copy_to_clipboard(body)
        self.var_status.set(f"已复制 {len(body)} 字符")
        return "break"

    def _open_text_window(self, title: str, body: str, key: str | None = None) -> None:
        win_key = key or title
        win = self.detail_windows.get(win_key)
        txt = self._detail_text_widgets.get(win_key)
        if win is None or not win.winfo_exists() or txt is None:
            win = tk.Toplevel(self)
            win.title(title)
            win.geometry("1320x840")
            win.minsize(900, 620)
            bar = ttk.Frame(win, padding=8)
            bar.pack(fill=tk.X)
            ttk.Label(bar, text=title).pack(side=tk.LEFT)
            txt = self._text_widget(win, wrap=tk.WORD, horizontal=False, title=title)
            ttk.Button(bar, text="复制全部", command=lambda t=txt: self._copy_all_text(t)).pack(side=tk.RIGHT)
            self.detail_windows[win_key] = win
            self._detail_text_widgets[win_key] = txt

            def _on_close() -> None:
                try:
                    win.destroy()
                finally:
                    if txt is not None:
                        tid = id(txt)
                        self._text_search_vars.pop(tid, None)
                        self._text_search_entries.pop(tid, None)
                        self._text_search_status_vars.pop(tid, None)
                        self._text_search_kw.pop(tid, None)
                        self._text_search_hits.pop(tid, None)
                        self._text_search_ptr.pop(tid, None)
                    self.detail_windows.pop(win_key, None)
                    self._detail_text_widgets.pop(win_key, None)

            win.protocol("WM_DELETE_WINDOW", _on_close)
        self._set_text(txt, body)
        try:
            win.deiconify()
            win.lift()
            win.focus_force()
        except Exception:
            pass

    def _open_text_detail(self, txt: tk.Text) -> str:
        title = self._text_titles.get(id(txt), "分析详情")
        body = txt.get("1.0", tk.END).strip()
        if not body:
            return "break"
        self._open_text_window(title, body, key=f"text:{id(txt)}")
        return "break"

    def _normalize_stream_key(self, value: Any, default_proto: str = "") -> str:
        s = str(value or "").strip().lower()
        if not s:
            return ""
        m = re.search(r"\b(tcp|udp)\s*:\s*(\d+)\b", s)
        if m:
            return f"{m.group(1)}:{m.group(2)}"
        m = re.search(r"\bstream\s*=\s*(\d+)\b", s)
        if m and default_proto:
            return f"{default_proto}:{m.group(1)}"
        if s.isdigit() and default_proto:
            return f"{default_proto}:{s}"
        return s

    def _extract_stream_keys_from_line(self, line: str, default_proto: str = "") -> List[str]:
        out: List[str] = []
        s = str(line or "")
        for m in re.finditer(r"\b(tcp|udp)\s*:\s*(\d+)\b", s, flags=re.IGNORECASE):
            out.append(f"{m.group(1).lower()}:{m.group(2)}")
        for m in re.finditer(r"\bstream\s*=\s*(?:\s*(tcp|udp)\s*:\s*)?(\d+)\b", s, flags=re.IGNORECASE):
            proto = (m.group(1) or default_proto or "").lower()
            if proto:
                out.append(f"{proto}:{m.group(2)}")
        if default_proto:
            m = re.search(r"^\s*-\s*(\d+)\b", s)
            if m:
                out.append(f"{default_proto}:{m.group(1)}")
        uniq: List[str] = []
        seen = set()
        for k in out:
            if k and k not in seen:
                seen.add(k)
                uniq.append(k)
        return uniq

    def _on_text_double_click(self, event: tk.Event, txt: tk.Text) -> str:
        tid = id(txt)
        line = ""
        try:
            idx = txt.index(f"@{event.x},{event.y}")
            line_no = int(float(str(idx).split(".", 1)[0]))
            line = txt.get(f"{line_no}.0", f"{line_no}.end")
        except Exception:
            line = ""
        flow_map = self._flow_detail_by_text.get(tid, {})
        if flow_map:
            default_proto = self._flow_default_proto_by_text.get(tid, "")
            for key in self._extract_stream_keys_from_line(line, default_proto=default_proto):
                body = flow_map.get(key)
                if not body:
                    continue
                title_prefix = self._flow_title_by_text.get(tid, "流量详情")
                self._open_text_window(f"{title_prefix} {key}", body, key=f"flow:{tid}:{key}")
                return "break"
        for frame in self._extract_frame_numbers_from_line(line):
            if self._open_packet_detail_window(frame, trigger_line=line):
                return "break"
        return self._open_text_detail(txt)

    def _set_flow_detail_index(self, txt: tk.Text, flow_map: Dict[str, str], default_proto: str, title_prefix: str) -> None:
        tid = id(txt)
        self._flow_detail_by_text[tid] = flow_map
        self._flow_default_proto_by_text[tid] = default_proto
        self._flow_title_by_text[tid] = title_prefix

    def _build_udp_flow_detail_map(self, udp_analysis: Dict[str, Any], udp_extract: Dict[str, Any]) -> Dict[str, str]:
        cache: Dict[str, List[str]] = {}

        def ensure(key: str) -> List[str]:
            if key not in cache:
                cache[key] = [f"流标识: {key}"]
            return cache[key]

        for x in (udp_analysis.get("payload_samples", []) if isinstance(udp_analysis, dict) else []):
            key = self._normalize_stream_key(x.get("stream", ""), default_proto="udp")
            if not key:
                continue
            lines = ensure(key)
            if len(lines) == 1:
                lines += [
                    "类型: UDP 明文样例",
                    "通信: {src}:{sport} -> {dst}:{dport}".format(
                        src=x.get("src", ""),
                        sport=x.get("src_port", ""),
                        dst=x.get("dst", ""),
                        dport=x.get("dst_port", ""),
                    ),
                ]
            lines += [
                "",
                "- frame={frame} time={time} len={ln}".format(
                    frame=x.get("frame", ""),
                    time=x.get("time", ""),
                    ln=x.get("length", 0),
                ),
                "text:",
                str(x.get("text_preview", "") or ""),
            ]

        for x in (udp_extract.get("files", []) if isinstance(udp_extract, dict) else []):
            key = self._normalize_stream_key(x.get("stream", ""), default_proto="udp")
            if not key:
                continue
            lines = ensure(key)
            lines += [
                "",
                "提取文件:",
                "- frame={frame} bytes={bytes} packets={pkts} ext={ext} method={method} chunks={cp}/{ct}".format(
                    frame=x.get("first_frame", ""),
                    bytes=x.get("bytes", 0),
                    pkts=x.get("packet_count", 0),
                    ext=x.get("detected_ext", ""),
                    method=x.get("reassembly_method", ""),
                    cp=x.get("chunk_present", 0),
                    ct=x.get("chunk_total", 0),
                ),
                f"- file={x.get('path', '')}",
            ]

        return {k: "\n".join(v).strip() for k, v in cache.items()}

    def _build_tcp_flow_detail_map(self, tcp_reassembly: Dict[str, Any], hex_recovery: Dict[str, Any]) -> Dict[str, str]:
        cache: Dict[str, List[str]] = {}

        def ensure(key: str) -> List[str]:
            if key not in cache:
                cache[key] = [f"流标识: {key}"]
            return cache[key]

        for x in (tcp_reassembly.get("top_streams", []) if isinstance(tcp_reassembly, dict) else []):
            key = self._normalize_stream_key(x.get("stream", ""), default_proto="tcp")
            if not key:
                continue
            cache[key] = [
                f"流标识: {key}",
                "通信: {src}:{sport} -> {dst}:{dport}".format(
                    src=x.get("src", ""),
                    sport=x.get("src_port", ""),
                    dst=x.get("dst", ""),
                    dport=x.get("dst_port", ""),
                ),
                "frame范围: {f1} -> {f2}".format(f1=x.get("first_frame", ""), f2=x.get("last_frame", "")),
                "字节/包: bytes={bytes} pkts={pkts}".format(bytes=x.get("total_bytes", 0), pkts=x.get("packet_count", 0)),
                "特征: entropy={ent} printable={pr} kind={kind} artifacts={ac}".format(
                    ent=x.get("entropy", 0),
                    pr=x.get("printable_ratio", 0),
                    kind=x.get("flow_kind", ""),
                    ac=x.get("artifact_count", 0),
                ),
            ]
            preview = str(x.get("preview", "") or "")
            if preview:
                cache[key] += ["", "preview:", preview]
            for mh in x.get("magic_hits", [])[:8]:
                cache[key].append(
                    "magic: sig={sig} ext={ext} offset={off}".format(
                        sig=mh.get("signature", ""),
                        ext=mh.get("ext", ""),
                        off=mh.get("offset", 0),
                    )
                )
            for xh in x.get("xor_magic_hits", [])[:8]:
                cache[key].append(
                    "xor-magic: sig={sig} ext={ext} offset={off} key=0x{key:02x}".format(
                        sig=xh.get("signature", ""),
                        ext=xh.get("ext", ""),
                        off=xh.get("offset", 0),
                        key=int(xh.get("xor_key", 0) or 0),
                    )
                )

        for x in (tcp_reassembly.get("artifacts", []) if isinstance(tcp_reassembly, dict) else []):
            key = self._normalize_stream_key(x.get("stream", ""), default_proto="tcp")
            if not key:
                continue
            lines = ensure(key)
            key_val = x.get("xor_key", None)
            key_s = f" xor=0x{int(key_val):02x}" if isinstance(key_val, int) else ""
            lines.append(
                "artifact: type={typ} transform={tr} sig={sig} bytes={bytes} file={fp}{xor}".format(
                    typ=x.get("artifact_type", ""),
                    tr=x.get("transform", ""),
                    sig=x.get("signature", ""),
                    bytes=x.get("bytes", 0),
                    fp=x.get("path", ""),
                    xor=key_s,
                )
            )

        for x in (hex_recovery.get("samples", []) if isinstance(hex_recovery, dict) else []):
            key = self._normalize_stream_key(x.get("stream", ""), default_proto="tcp")
            if not key:
                continue
            lines = ensure(key)
            lines.append(
                "hex-recover: sig={sig} transform={tr} bytes={bytes} file={fp}".format(
                    sig=x.get("signature", ""),
                    tr=x.get("transform", ""),
                    bytes=x.get("bytes", 0),
                    fp=x.get("path", ""),
                )
            )

        return {k: "\n".join(v).strip() for k, v in cache.items()}

    def _open_tree_row_detail(self, tree: ttk.Treeview) -> str:
        sels = list(tree.selection())
        if not sels:
            return "break"
        iid = sels[0]
        title = self._tree_titles.get(id(tree), "分析详情")
        body = self._tree_row_payload(tree, iid)
        if not body:
            return "break"
        body = self._append_packet_details_to_body(body, max_frames=3)
        self._open_text_window(title, body, key=f"tree:{id(tree)}:{iid}")
        return "break"

    def _open_tree_table_window(self, tree: ttk.Treeview, title: str | None = None) -> str:
        win_key = f"table:{id(tree)}"
        title_s = title or self._tree_titles.get(id(tree), "分析详情")
        win = self.detail_windows.get(win_key)
        detail_tree: ttk.Treeview | None = None
        if win is None or not win.winfo_exists():
            win = tk.Toplevel(self)
            win.title(title_s)
            win.geometry("1480x860")
            win.minsize(1100, 680)
            frame = ttk.Frame(win, padding=8)
            frame.pack(fill=tk.BOTH, expand=True)
            frame.grid_rowconfigure(1, weight=1)
            frame.grid_columnconfigure(0, weight=1)
            top = ttk.Frame(frame)
            top.grid(row=0, column=0, sticky="ew", pady=(0, 6))
            ttk.Label(top, text=title_s).pack(side=tk.LEFT)
            ttk.Button(top, text="复制选中行", command=lambda: self._copy_tree_rows(detail_tree)).pack(side=tk.RIGHT)
            search_var = tk.StringVar(value="")
            search_status_var = tk.StringVar(value="待搜索")
            search_box = ttk.Frame(top)
            search_box.pack(side=tk.RIGHT, padx=(0, 8))
            ttk.Label(search_box, text="搜索").pack(side=tk.LEFT)
            search_entry = ttk.Entry(search_box, textvariable=search_var, width=22)
            search_entry.pack(side=tk.LEFT, padx=(4, 4))
            ttk.Button(search_box, text="搜索", command=lambda: self._search_tree(detail_tree, backward=False)).pack(side=tk.LEFT, padx=(0, 4))
            ttk.Button(search_box, text="下一个", command=lambda: self._search_tree(detail_tree, backward=False)).pack(side=tk.LEFT, padx=(0, 4))
            ttk.Button(search_box, text="上一个", command=lambda: self._search_tree(detail_tree, backward=True)).pack(side=tk.LEFT, padx=(0, 4))
            ttk.Button(search_box, text="清空", command=lambda: self._clear_tree_search(detail_tree)).pack(side=tk.LEFT, padx=(0, 4))
            ttk.Label(search_box, textvariable=search_status_var, foreground=self._palette["muted"]).pack(side=tk.LEFT)
            cols = list(tree["columns"])
            detail_tree = ttk.Treeview(frame, columns=cols, show="headings")
            for col in cols:
                detail_tree.heading(col, text=str(tree.heading(col, "text") or col))
                conf = tree.column(col)
                detail_tree.column(
                    col,
                    width=int(conf.get("width", 120) or 120),
                    anchor=str(conf.get("anchor", tk.W) or tk.W),
                    stretch=True,
                )
            detail_tree.grid(row=1, column=0, sticky="nsew")
            y = ttk.Scrollbar(frame, orient=tk.VERTICAL, command=detail_tree.yview)
            x = ttk.Scrollbar(frame, orient=tk.HORIZONTAL, command=detail_tree.xview)
            detail_tree.configure(yscrollcommand=y.set, xscrollcommand=x.set)
            y.grid(row=1, column=1, sticky="ns")
            x.grid(row=2, column=0, sticky="ew")
            self._bind_mousewheel_scroll(detail_tree, y_scroll=detail_tree.yview_scroll, x_scroll=detail_tree.xview_scroll)
            detail_tree.bind("<Control-c>", lambda e, t=detail_tree: self._on_copy_tree(t))
            detail_tree.bind("<Control-C>", lambda e, t=detail_tree: self._on_copy_tree(t))
            detail_tree.bind("<Control-f>", lambda _e, t=detail_tree: self._focus_tree_search(t))
            detail_tree.bind("<Control-F>", lambda _e, t=detail_tree: self._focus_tree_search(t))
            detail_tree.bind("<Double-1>", lambda _e, t=detail_tree: self._open_tree_row_detail(t))
            detail_tree.bind("<Button-3>", lambda e, t=detail_tree: self._show_tree_context_menu(e, t))
            self._tree_search_vars[id(detail_tree)] = search_var
            self._tree_search_entries[id(detail_tree)] = search_entry
            self._tree_search_status_vars[id(detail_tree)] = search_status_var
            search_entry.bind("<Return>", lambda _e, t=detail_tree: self._search_tree(t, backward=False))
            search_entry.bind("<Shift-Return>", lambda _e, t=detail_tree: self._search_tree(t, backward=True))
            self._configure_tree_tags(detail_tree)
            self._tree_titles[id(detail_tree)] = title_s
            self.detail_windows[win_key] = win
            self._detail_text_widgets.pop(win_key, None)
            win._detail_tree = detail_tree

            def _on_close() -> None:
                try:
                    win.destroy()
                finally:
                    self.detail_windows.pop(win_key, None)
                    if detail_tree is not None:
                        dtid = id(detail_tree)
                        self._tree_search_vars.pop(dtid, None)
                        self._tree_search_entries.pop(dtid, None)
                        self._tree_search_status_vars.pop(dtid, None)
                        self._tree_search_kw.pop(dtid, None)
                        self._tree_search_hits.pop(dtid, None)
                        self._tree_search_ptr.pop(dtid, None)

            win.protocol("WM_DELETE_WINDOW", _on_close)
        else:
            detail_tree = getattr(win, "_detail_tree", None)
        if detail_tree is None:
            return "break"
        self._clear_tree(detail_tree)
        rows = self._tree_all_rows.get(id(tree), [])
        for row in rows:
            tags: Tuple[str, ...] = ()
            if self._has_flag_hit(" | ".join([str(x) for x in row])):
                tags = ("flag_hit_row",)
            detail_tree.insert("", tk.END, values=row, tags=tags)
        try:
            win.deiconify()
            win.lift()
            win.focus_force()
        except Exception:
            pass
        return "break"

    def _copy_tree_cell(self, tree: ttk.Treeview, row_id: str, column_id: str) -> str:
        vals = list(tree.item(row_id, "values"))
        if not vals:
            return "break"
        try:
            idx = int(str(column_id).replace("#", "")) - 1
        except Exception:
            idx = -1
        if idx < 0 or idx >= len(vals):
            return "break"
        text = str(vals[idx] or "")
        if not text:
            return "break"
        self._copy_to_clipboard(text)
        self.var_status.set(f"已复制单元格 {len(text)} 字符")
        return "break"

    def _show_tree_context_menu(self, event: tk.Event, tree: ttk.Treeview) -> str:
        row_id = tree.identify_row(event.y)
        col_id = tree.identify_column(event.x)
        if row_id:
            tree.selection_set(row_id)
            tree.focus(row_id)
        menu = tk.Menu(tree, tearoff=0)
        menu.add_command(label="打开详情窗口", command=lambda t=tree: self._open_tree_row_detail(t))
        menu.add_command(label="复制选中行", command=lambda t=tree: self._copy_tree_rows(t))
        if row_id and col_id:
            menu.add_command(label="复制当前单元格", command=lambda t=tree, r=row_id, c=col_id: self._copy_tree_cell(t, r, c))
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()
        return "break"

    def _refresh_colors(self) -> None:
        for w in (
            self.txt_log,
            self.txt_overview,
            self.txt_http,
            self.txt_dns,
            self.txt_tls,
            self.txt_plaintext,
            self.txt_tcp,
            self.txt_udp,
            self.txt_ble,
            self.txt_wlan,
            self.txt_km,
            self.txt_explain,
            self.txt_attack_infer,
            self.txt_smb,
            self.txt_rdp,
            self.txt_canuds,
            self.txt_db,
            self.txt_ics,
            self.txt_mobile,
        ):
            w.configure(bg=self._palette["field_bg"], fg=self._palette["text"], insertbackground=self._palette["text"])
            self._configure_text_tags(w)
            self._highlight_flag_hits_in_text(w)
        for w in list(self._detail_text_widgets.values()):
            try:
                if w is not None and w.winfo_exists():
                    w.configure(bg=self._palette["field_bg"], fg=self._palette["text"], insertbackground=self._palette["text"])
                    self._configure_text_tags(w)
                    self._highlight_flag_hits_in_text(w)
            except Exception:
                continue
        if self.km_track_canvas is not None:
            self.km_track_canvas.configure(bg=self._palette["field_bg"])
            self._render_km_track_canvas()
        if self.page_canvas is not None:
            self.page_canvas.configure(bg=self._palette["bg"])
        if self.protocol_list_canvas is not None:
            self.protocol_list_canvas.configure(bg=self._palette["field_bg"])
        if self.result_nav_listbox is not None:
            self.result_nav_listbox.configure(
                bg=self._palette["field_bg"],
                fg=self._palette["text"],
                selectbackground=self._palette["accent"],
                selectforeground=self._palette["accent_text"],
            )
        if self.webshell_panel_canvas is not None:
            self.webshell_panel_canvas.configure(bg=self._palette["bg"])
        if self.txt_webshell_ops is not None:
            self.txt_webshell_ops.configure(bg=self._palette["field_bg"], fg=self._palette["text"], insertbackground=self._palette["text"])
        if self.txt_winrm is not None:
            self.txt_winrm.configure(bg=self._palette["field_bg"], fg=self._palette["text"], insertbackground=self._palette["text"])
            self._configure_text_tags(self.txt_winrm)
            self._highlight_flag_hits_in_text(self.txt_winrm)
        if self.txt_winrm_detail is not None:
            self.txt_winrm_detail.configure(bg=self._palette["field_bg"], fg=self._palette["text"], insertbackground=self._palette["text"])
            self._configure_text_tags(self.txt_winrm_detail)
            self._highlight_flag_hits_in_text(self.txt_winrm_detail)
        if self.behavior_detail_text is not None:
            self.behavior_detail_text.configure(bg=self._palette["field_bg"], fg=self._palette["text"], insertbackground=self._palette["text"])
            self._configure_text_tags(self.behavior_detail_text)
            self._highlight_flag_hits_in_text(self.behavior_detail_text)
        for t in (
            self.tree_protocols,
            self.tree_secrets,
            self.tree_commands,
            self.tree_timeline,
            self.tree_urls,
            self.tree_webshell,
            self.tree_winrm,
            self.tree_paths,
        ):
            if t is not None:
                self._configure_tree_tags(t)
        if self.behavior_tree is not None:
            self._configure_tree_tags(self.behavior_tree)
        for win in list(self.detail_windows.values()):
            try:
                if win is None or not win.winfo_exists():
                    continue
                detail_tree = getattr(win, "_detail_tree", None)
                if isinstance(detail_tree, ttk.Treeview):
                    self._configure_tree_tags(detail_tree)
            except Exception:
                continue
        self._apply_special_text_styles()

    def _apply_special_text_styles(self) -> None:
        # Give plaintext detection and inference panes their own readable color style.
        light = self.var_theme.get() == "Forensics Light"
        if light:
            plain_bg, plain_fg = "#fff7da", "#1f2937"
            infer_bg, infer_fg = "#edf7ff", "#102a43"
            hit_high = "#b42318"
            hit_medium = "#b54708"
            hit_low = "#0f4c81"
            section_hi = "#7a271a"
            context_fg = "#475467"
            stage_fg = "#0c8599"
        else:
            plain_bg, plain_fg = "#0d2238", "#d8f3ff"
            infer_bg, infer_fg = "#102031", "#dbeafe"
            hit_high = "#ff7875"
            hit_medium = "#ffd666"
            hit_low = "#69c0ff"
            section_hi = "#ff9c6e"
            context_fg = "#9fb3c8"
            stage_fg = "#36cfc9"
        self.txt_plaintext.configure(bg=plain_bg, fg=plain_fg, insertbackground=plain_fg)
        self.txt_attack_infer.configure(bg=infer_bg, fg=infer_fg, insertbackground=infer_fg)
        self.txt_plaintext.tag_configure("pt_hit_high", foreground=hit_high)
        self.txt_plaintext.tag_configure("pt_hit_medium", foreground=hit_medium)
        self.txt_plaintext.tag_configure("pt_hit_low", foreground=hit_low)
        self.txt_plaintext.tag_configure("pt_section_hi", foreground=section_hi)
        self.txt_plaintext.tag_configure("pt_context", foreground=context_fg)
        self.txt_plaintext.tag_configure("pt_stage", foreground=stage_fg)
        self.txt_plaintext.tag_configure("pt_dim", foreground=context_fg)

    def _set_text(self, w: tk.Text, text: str) -> None:
        w.configure(state=tk.NORMAL)
        w.delete("1.0", tk.END)
        w.insert(tk.END, text)
        self._configure_text_tags(w)
        self._highlight_flag_hits_in_text(w)
        w.tag_remove("search_hit", "1.0", tk.END)
        self._reset_text_search_state(w)
        try:
            w.mark_set("insert", "1.0")
            w.see("1.0")
            w.xview_moveto(0.0)
            w.yview_moveto(0.0)
        except Exception:
            pass
        w.configure(state=tk.DISABLED)

    def _render_km_track_canvas(self) -> None:
        if self.km_track_canvas is None:
            return
        cv = self.km_track_canvas
        cv.delete("all")
        w = max(cv.winfo_width(), 240)
        h = max(cv.winfo_height(), 180)
        fg = self._palette["text"]
        muted = self._palette["muted"]
        accent = self._palette["accent"]
        cv.create_text(12, 12, anchor="nw", fill=fg, font=("Segoe UI", 11, "bold"), text="鼠标轨迹")
        summary = self._last_km_track_summary.strip() or "当前结果没有可绘制的鼠标轨迹。"
        cv.create_text(12, 34, anchor="nw", fill=muted, width=max(w - 24, 120), text=summary)
        pts = self._last_km_points if isinstance(self._last_km_points, list) else []
        if len(pts) < 2:
            cv.create_text(w // 2, h // 2, anchor="center", fill=muted, text="无轨迹点")
            return
        norm_pts = []
        for p in pts:
            try:
                x, y = p
                norm_pts.append((float(x), float(y)))
            except Exception:
                continue
        if len(norm_pts) < 2:
            cv.create_text(w // 2, h // 2, anchor="center", fill=muted, text="无有效轨迹点")
            return
        xs = [p[0] for p in norm_pts]
        ys = [p[1] for p in norm_pts]
        min_x, max_x = min(xs), max(xs)
        min_y, max_y = min(ys), max(ys)
        pad = 18
        top = 76
        draw_w = max(w - pad * 2, 80)
        draw_h = max(h - top - pad, 80)
        span_x = max(max_x - min_x, 1.0)
        span_y = max(max_y - min_y, 1.0)
        scaled = []
        for x, y in norm_pts:
            sx = pad + ((x - min_x) / span_x) * draw_w
            sy = top + ((y - min_y) / span_y) * draw_h
            scaled.append((sx, sy))
        flat = []
        for sx, sy in scaled:
            flat.extend([sx, sy])
        cv.create_rectangle(pad, top, pad + draw_w, top + draw_h, outline=self._palette["border"])
        cv.create_line(*flat, fill=accent, width=2, smooth=True)
        sx, sy = scaled[0]
        ex, ey = scaled[-1]
        cv.create_oval(sx - 4, sy - 4, sx + 4, sy + 4, fill="#16a34a", outline="")
        cv.create_oval(ex - 4, ey - 4, ex + 4, ey + 4, fill="#dc2626", outline="")
        cv.create_text(sx + 8, sy, anchor="w", fill="#16a34a", text="Start")
        cv.create_text(ex + 8, ey, anchor="w", fill="#dc2626", text="End")

    def _brief(self, text: Any, limit: int = 180) -> str:
        # Preserve full text in the UI and avoid adding synthetic "..." truncation.
        _ = limit
        return wirehawk.compact_preview_text(str(text or ""))

    def _segment_text_blocks(self, text: Any, width: int = 100) -> str:
        src = str(text or "")
        if not src:
            return ""
        out: List[str] = []
        for raw_line in src.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
            line = str(raw_line)
            if not line:
                out.append("")
                continue
            while len(line) > width:
                cut = line.rfind(" ", 0, width + 1)
                if cut < max(10, width // 3):
                    cut = width
                out.append(line[:cut])
                line = line[cut:].lstrip()
            out.append(line)
        return "\n".join(out)

    def _url_decode_variants(self, text: Any, limit: int = 3) -> List[str]:
        src = wirehawk.clean_text(str(text or "")).strip()
        if not src:
            return []
        cands: List[str] = []
        seen_cand = set()

        def add_cand(v: str) -> None:
            s = str(v or "").strip().strip(",;")
            if not s or len(s) > 4096:
                return
            if s in seen_cand:
                return
            seen_cand.add(s)
            cands.append(s)

        if "%" in src or "+" in src or "?" in src or "http" in src.lower():
            add_cand(src)
        for m in re.finditer(r"(?i)\bhttps?://[^\s'\"<>]+", src):
            add_cand(m.group(0))
        for m in re.finditer(r"(?i)\b[^\s'\"<>?]{1,260}\?[^\s'\"<>]{1,1400}", src):
            add_cand(m.group(0))
        for m in re.finditer(r"(?i)(?:^|[?&])[^=&\s]{1,80}=([^&\s]{3,1400})", src):
            add_cand(m.group(1))

        out: List[str] = []
        seen_dec = set()
        for cand in cands:
            dec = cand
            for _ in range(2):
                try:
                    nxt = urllib.parse.unquote_plus(dec)
                except Exception:
                    break
                if nxt == dec:
                    break
                dec = nxt
            dec_clean = wirehawk.clean_text(dec).strip()
            cand_clean = wirehawk.clean_text(cand).strip()
            if not dec_clean or dec_clean == cand_clean:
                continue
            k = dec_clean.lower()
            if k in seen_dec:
                continue
            seen_dec.add(k)
            out.append(dec_clean)
            if len(out) >= max(1, int(limit)):
                break
        return out

    def open_behavior_window(self) -> None:
        self._ensure_behavior_window()
        self._render_behavior_window(self._last_traffic_explain if isinstance(self._last_traffic_explain, dict) else {})
        if self.behavior_win is not None and self.behavior_win.winfo_exists():
            try:
                self.behavior_win.deiconify()
                self.behavior_win.lift()
                self.behavior_win.focus_force()
            except Exception:
                pass

    def _format_behavior_time(self, raw_time: Any) -> str:
        s = str(raw_time or "").strip()
        if not s:
            return ""
        try:
            ts = float(s)
            if ts > 0:
                return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
        except Exception:
            pass
        return self._brief(s, 24)

    def _behavior_type(self, item: Dict[str, Any]) -> str:
        b = str(item.get("behavior", "") or "").strip()
        if b:
            return self._brief(b, 24)
        c = str(item.get("category", "") or "").strip().replace("_", " ")
        return self._brief(c, 24)

    def _source_inference_text(self, src: str, dst: str) -> str:
        src = (src or "").strip()
        dst = (dst or "").strip()
        if not src and not dst:
            return "来源待确认"
        if src == dst and src:
            return "本机回环或本机自发流量"
        src_pri = wirehawk.ip_is_private(src) if src else False
        dst_pri = wirehawk.ip_is_private(dst) if dst else False
        if src_pri and dst_pri:
            return "内网远程攻击受害主机"
        if src_pri and not dst_pri:
            return "内网主机访问外网或C2"
        if not src_pri and dst_pri:
            return "外部来源攻击内网目标"
        return "跨网段访问，需结合上下文判定"

    def _behavior_kind_label(self, item: Dict[str, Any]) -> str:
        behavior = str(item.get("behavior", "") or "").strip()
        category = str(item.get("category", "") or "").strip().lower()
        summary = str(item.get("summary", "") or "").strip().lower()
        behavior_low = behavior.lower()
        if category == "webshell_decoded_traffic":
            status = str(item.get("status", "") or "").strip()
            method = str(item.get("method", "") or "").strip().upper()
            cmd = str(item.get("command_hint", "") or "").strip()
            if cmd:
                return "WebShell/命令执行"
            if status:
                return "WebShell/回显结果"
            if method:
                return "WebShell/请求下发"
            return "WebShell/逐条通信"
        if "sql" in behavior_low or "sql" in category:
            return "SQL注入/盲注探测"
        if any(tok in summary for tok in ("/.git", "phpmyadmin", "php://filter", "/upload", "webshell")):
            return "WebShell/漏洞探测"
        if "command" in behavior_low or "webshell" in behavior_low:
            return "WebShell/命令执行"
        if "scan" in behavior_low or "probe" in behavior_low:
            return "扫描器/侦察探测"
        return self._brief(behavior or category.replace("_", " "), 24)

    def _behavior_feature_text(self, item: Dict[str, Any]) -> str:
        indicator = str(item.get("indicator", "") or "").strip()
        summary = str(item.get("summary", "") or "").strip()
        what = str(item.get("what_happened", "") or "").strip()
        return indicator or what or summary

    def _resolve_behavior_frame(self, item: Dict[str, Any]) -> str:
        if not isinstance(item, dict):
            return ""
        frame = str(item.get("frame", "") or item.get("first_frame", "") or "").strip()
        if frame:
            return frame
        for key in ("summary", "indicator", "what_happened", "behavior"):
            frames = self._extract_frame_numbers_from_line(str(item.get(key, "") or ""))
            if frames:
                return frames[0]
        return ""

    def _build_webshell_event_rows(self, modules: Dict[str, Any], limit: int = MAX_WEBSHELL_ROWS) -> List[Dict[str, Any]]:
        if not isinstance(modules, dict):
            return []
        ws_mod = modules.get("webshell", {})
        samples = ws_mod.get("samples", []) if isinstance(ws_mod, dict) else []
        if not isinstance(samples, list):
            return []
        out: List[Dict[str, Any]] = []
        for s in samples[:limit]:
            if not isinstance(s, dict):
                continue
            method = str(s.get("method", "") or "").strip().upper()
            status = str(s.get("status", "") or "").strip()
            uri = str(s.get("uri", "") or "").strip()
            cmd = str(s.get("command_hint", "") or "").strip()
            style = str(s.get("style", "") or "webshell-like")
            if cmd:
                what = f"{style} 命令执行: {wirehawk.short(cmd, 180)}"
            elif method:
                what = f"{style} 请求: HTTP {method} {wirehawk.short(uri, 180)}"
            elif status:
                what = f"{style} 回显: HTTP {status} {wirehawk.short(uri, 180)}"
            else:
                what = f"{style} 可疑通信: {wirehawk.short(uri, 180)}"
            decoded = s.get("decoded_samples", [])
            if not isinstance(decoded, list):
                decoded = []
            indicator = uri or wirehawk.short(" | ".join([str(x) for x in decoded[:2]]), 220)
            out.append(
                {
                    "frame": str(s.get("frame", "") or ""),
                    "time": str(s.get("time", "") or ""),
                    "src": str(s.get("src", "") or ""),
                    "dst": str(s.get("dst", "") or ""),
                    "category": "webshell_decoded_traffic",
                    "behavior": f"WebShell/{style}",
                    "risk_level": "high",
                    "what_happened": what,
                    "likely_intent": "通过 WebShell 执行命令并回传结果。",
                    "indicator": indicator,
                    "summary": f"{what}; uri={uri}; frame={s.get('frame', '')}",
                    "style": style,
                    "method": method,
                    "status": status,
                    "stream": str(s.get("stream", "") or ""),
                    "uri": uri,
                    "decoded_samples": decoded[:8],
                    "command_hint": cmd,
                }
            )
        return out

    def _pair_related(self, src_a: str, dst_a: str, src_b: str, dst_b: str) -> bool:
        def _norm(v: str) -> str:
            s = (v or "").strip()
            if s.lower() in {"", "unknown", "-", "none"}:
                return ""
            return s

        a1 = _norm(src_a)
        a2 = _norm(dst_a)
        b1 = _norm(src_b)
        b2 = _norm(dst_b)
        if not a1 and not a2:
            return True
        if a1 and a2:
            return (a1 == b1 and a2 == b2) or (a1 == b2 and a2 == b1)
        if a1:
            return a1 in {b1, b2}
        return a2 in {b1, b2}

    def _append_unique_text(self, out: List[str], seen: set[str], value: str, limit: int = 12) -> None:
        v = wirehawk.clean_text(str(value or "")).strip()
        if not v:
            return
        if v in seen:
            return
        if len(out) >= limit:
            return
        seen.add(v)
        out.append(v)

    def _extract_commands_from_text(self, text: str, limit: int = 8) -> List[str]:
        src = wirehawk.clean_text(str(text or ""))
        if not src:
            return []
        out: List[str] = []
        seen: set[str] = set()
        cmd_patterns = [
            re.compile(r"(?i)\bpowershell(?:\.exe)?\b[^\r\n]{0,220}"),
            re.compile(r"(?i)\bcmd(?:\.exe)?\s*/c\s+[^\r\n]{1,220}"),
            re.compile(r"(?i)\b(?:whoami|ipconfig|ifconfig|net user|wmic|certutil|mimikatz|psexec)\b[^\r\n]{0,220}"),
            re.compile(r"(?i)(?:[?&](?:cmd|exec|command|run|payload)=)([^&\s]{2,300})"),
        ]
        for pat in cmd_patterns:
            for m in pat.finditer(src):
                cmd = m.group(1) if m.lastindex and m.lastindex >= 1 else m.group(0)
                try:
                    cmd = urllib.parse.unquote_plus(cmd)
                except Exception:
                    pass
                self._append_unique_text(out, seen, wirehawk.short(cmd, 260), limit=limit)
                if len(out) >= limit:
                    return out
        return out

    def _extract_loot_from_text(self, text: str, limit: int = 8) -> List[str]:
        src = wirehawk.clean_text(str(text or ""))
        if not src:
            return []
        out: List[str] = []
        seen: set[str] = set()
        loot_patterns = [
            FLAG_HIT_PAT,
            re.compile(r"(?i)\b(?:password|passwd|pwd|token|secret|api[_-]?key)\b\s*[:=]\s*([^\s'\"<>{},;]{2,200})"),
            re.compile(r"(?i)\b[A-Za-z0-9_.\-]{2,64}\\[A-Za-z0-9_.\-]{1,64}\b"),
            re.compile(r"(?i)\buid=\d+\([^)]+\)\b"),
        ]
        for pat in loot_patterns:
            for m in pat.finditer(src):
                val = m.group(1) if m.lastindex and m.lastindex >= 1 else m.group(0)
                self._append_unique_text(out, seen, wirehawk.short(val, 220), limit=limit)
                if len(out) >= limit:
                    return out
        return out

    def _extract_response_from_text(self, text: str, limit: int = 8) -> List[str]:
        src = wirehawk.clean_text(str(text or ""))
        if not src:
            return []
        out: List[str] = []
        seen: set[str] = set()
        for ln in src.splitlines():
            s = " ".join(ln.strip().split())
            if not s:
                continue
            low = s.lower()
            if len(s) > 260:
                s = s[:260]
            if (
                "success" in low
                or "failed" in low
                or "error" in low
                or "exception" in low
                or "result" in low
                or "output" in low
                or "status" in low
                or "whoami" in low
                or "uid=" in low
                or "windows" in low
            ):
                self._append_unique_text(out, seen, s, limit=limit)
                if len(out) >= limit:
                    return out
        return out

    def _collect_related_plain_commands(self, item: Dict[str, Any], limit: int = 12) -> List[str]:
        out: List[str] = []
        seen: set[str] = set()
        src = str(item.get("src", "") or "")
        dst = str(item.get("dst", "") or "")
        payload = self._last_preview_payload if isinstance(self._last_preview_payload, dict) else {}
        cmds = payload.get("commands", [])
        if isinstance(cmds, list):
            for x in cmds:
                sx = str(x.get("src", "") or "")
                dx = str(x.get("dst", "") or "")
                if not self._pair_related(src, dst, sx, dx):
                    continue
                self._append_unique_text(out, seen, wirehawk.short(str(x.get("command", "") or ""), 260), limit=limit)
                if len(out) >= limit:
                    break
        if len(out) < limit:
            for cmd in self._extract_commands_from_text(
                f"{item.get('indicator', '')}\n{item.get('summary', '')}",
                limit=max(2, limit - len(out)),
            ):
                self._append_unique_text(out, seen, cmd, limit=limit)
                if len(out) >= limit:
                    break
        return out

    def _collect_related_secret_values(self, item: Dict[str, Any], limit: int = 8) -> List[str]:
        out: List[str] = []
        seen: set[str] = set()
        src = str(item.get("src", "") or "")
        dst = str(item.get("dst", "") or "")
        payload = self._last_preview_payload if isinstance(self._last_preview_payload, dict) else {}
        sec = payload.get("secrets", [])
        if not isinstance(sec, list):
            return out
        for x in sec:
            sx = str(x.get("src", "") or "")
            dx = str(x.get("dst", "") or "")
            if not self._pair_related(src, dst, sx, dx):
                continue
            st = str(x.get("type", "") or "")
            val = wirehawk.short(str(x.get("value", "") or ""), 200)
            self._append_unique_text(out, seen, f"{st}: {val}" if st else val, limit=limit)
            if len(out) >= limit:
                break
        return out

    def _collect_related_decrypt_evidence(self, item: Dict[str, Any], limit: int = 8) -> List[Dict[str, Any]]:
        payload = self._last_preview_payload if isinstance(self._last_preview_payload, dict) else {}
        modules = payload.get("modules", {})
        if not isinstance(modules, dict):
            return []
        src = str(item.get("src", "") or "")
        dst = str(item.get("dst", "") or "")
        indicator = str(item.get("indicator", "") or "").strip().lower()
        out: List[Dict[str, Any]] = []
        for mod_name in ("webshell", "winrm"):
            mod = modules.get(mod_name, {})
            samples = mod.get("samples", []) if isinstance(mod, dict) else []
            if not isinstance(samples, list):
                continue
            for x in samples:
                sx = str(x.get("src", "") or "")
                dx = str(x.get("dst", "") or "")
                uri = str(x.get("uri", "") or "")
                uri_low = uri.lower()
                pair_match = self._pair_related(src, dst, sx, dx)
                uri_match = bool(indicator and indicator in uri_low)
                if (not pair_match) and (not uri_match):
                    continue
                decoded_samples = x.get("decoded_samples", [])
                if not isinstance(decoded_samples, list):
                    decoded_samples = []
                commands: List[str] = []
                loot: List[str] = []
                responses: List[str] = []
                cmd_hint = str(x.get("command_hint", "") or "")
                if cmd_hint.strip():
                    commands.append(wirehawk.short(cmd_hint.strip(), 260))
                for d in decoded_samples[:4]:
                    for c in self._extract_commands_from_text(d, limit=4):
                        if c not in commands and len(commands) < 8:
                            commands.append(c)
                    for got in self._extract_loot_from_text(d, limit=4):
                        if got not in loot and len(loot) < 8:
                            loot.append(got)
                    for r in self._extract_response_from_text(d, limit=4):
                        if r not in responses and len(responses) < 8:
                            responses.append(r)
                item_out = {
                    "source": mod_name,
                    "style": str(x.get("style", "") or mod_name),
                    "uri": wirehawk.short(uri, 220),
                    "src": sx,
                    "dst": dx,
                    "commands": commands[:8],
                    "loot": loot[:8],
                    "responses": responses[:8],
                    "decoded_samples": [wirehawk.short(str(z), 260) for z in decoded_samples[:4]],
                }
                out.append(item_out)
                if len(out) >= limit:
                    return out
        return out

    def _collect_related_http_status(self, item: Dict[str, Any], limit: int = 8) -> List[str]:
        payload = self._last_preview_payload if isinstance(self._last_preview_payload, dict) else {}
        modules = payload.get("modules", {})
        if not isinstance(modules, dict):
            return []
        http_mod = modules.get("http", {})
        samples = http_mod.get("packet_samples", []) if isinstance(http_mod, dict) else []
        if not isinstance(samples, list):
            return []
        src = str(item.get("src", "") or "")
        dst = str(item.get("dst", "") or "")
        indicator = str(item.get("indicator", "") or "").strip().lower()
        out: List[str] = []
        seen: set[str] = set()
        for x in samples:
            sx = str(x.get("src", "") or "")
            dx = str(x.get("dst", "") or "")
            if not self._pair_related(src, dst, sx, dx):
                continue
            uri = str(x.get("uri_decoded", "") or x.get("uri", "") or "")
            if indicator and indicator not in uri.lower():
                continue
            status = str(x.get("status", "") or "").strip()
            method = str(x.get("method", "") or "").strip()
            if not status:
                continue
            text = f"{method} {wirehawk.short(uri, 120)} -> HTTP {status}".strip()
            self._append_unique_text(out, seen, text, limit=limit)
            if len(out) >= limit:
                break
        return out

    def _behavior_action_summary(self, item: Dict[str, Any]) -> str:
        action = str(item.get("what_happened", "") or "").strip() or self._behavior_feature_text(item)
        cmds = self._collect_related_plain_commands(item, limit=2)
        decrypt = self._collect_related_decrypt_evidence(item, limit=1)
        result = ""
        if decrypt:
            got = decrypt[0].get("loot", [])
            resp = decrypt[0].get("responses", [])
            if got:
                result = str(got[0])
            elif resp:
                result = str(resp[0])
        parts = [self._brief(action, 86)]
        if cmds:
            parts.append("命令:" + self._brief(cmds[0], 52))
        if result:
            parts.append("结果:" + self._brief(result, 52))
        return " | ".join([p for p in parts if p])

    def _ensure_behavior_window(self) -> None:
        if self.behavior_win is not None and self.behavior_win.winfo_exists():
            return

        win = tk.Toplevel(self)
        win.title("WebShell 分析详情")
        win.geometry("1500x860")
        win.minsize(1180, 700)

        top = ttk.Frame(win, padding=8)
        top.pack(fill=tk.X)
        self.behavior_status_var = tk.StringVar(value="暂无 WebShell/攻击行为分析数据。")
        ttk.Label(top, textvariable=self.behavior_status_var).pack(side=tk.LEFT)
        ttk.Button(top, text="复制当前详情", command=self._copy_behavior_detail).pack(side=tk.RIGHT)

        split = ttk.PanedWindow(win, orient=tk.VERTICAL)
        split.pack(fill=tk.BOTH, expand=True, padx=8, pady=(0, 8))

        body = ttk.Frame(split, padding=(0, 0, 0, 0))
        body.grid_rowconfigure(0, weight=1)
        body.grid_columnconfigure(0, weight=1)

        cols = ("frame", "time", "type", "attacker", "victim", "source", "feature")
        tree = ttk.Treeview(body, columns=cols, show="headings")
        tree.heading("frame", text="包序号")
        tree.heading("time", text="时间")
        tree.heading("type", text="类型")
        tree.heading("attacker", text="攻击者IP")
        tree.heading("victim", text="受害目标IP")
        tree.heading("source", text="来源推断")
        tree.heading("feature", text="攻击者动作/命令结果")
        tree.column("frame", width=90, anchor=tk.W, stretch=False)
        tree.column("time", width=160, anchor=tk.W, stretch=False)
        tree.column("type", width=130, anchor=tk.W, stretch=False)
        tree.column("attacker", width=130, anchor=tk.W, stretch=False)
        tree.column("victim", width=130, anchor=tk.W, stretch=False)
        tree.column("source", width=220, anchor=tk.W, stretch=False)
        tree.column("feature", width=760, anchor=tk.W, stretch=False)

        y = ttk.Scrollbar(body, orient=tk.VERTICAL, command=tree.yview)
        x = ttk.Scrollbar(body, orient=tk.HORIZONTAL, command=tree.xview)
        tree.configure(yscrollcommand=y.set, xscrollcommand=x.set)
        tree.grid(row=0, column=0, sticky="nsew")
        y.grid(row=0, column=1, sticky="ns")
        x.grid(row=1, column=0, sticky="ew")
        tree.bind("<<TreeviewSelect>>", self._on_behavior_select)
        tree.bind("<Control-c>", lambda e, t=tree: self._on_copy_tree(t))
        tree.bind("<Control-C>", lambda e, t=tree: self._on_copy_tree(t))
        tree.bind("<Control-f>", lambda _e, t=tree: self._focus_tree_search(t))
        tree.bind("<Control-F>", lambda _e, t=tree: self._focus_tree_search(t))
        self._bind_mousewheel_scroll(tree, y_scroll=tree.yview_scroll, x_scroll=tree.xview_scroll)
        search_var = tk.StringVar(value="")
        search_status_var = tk.StringVar(value="待搜索")
        search_box = ttk.Frame(top)
        search_box.pack(side=tk.RIGHT)
        ttk.Label(search_box, text="搜索").pack(side=tk.LEFT)
        search_entry = ttk.Entry(search_box, textvariable=search_var, width=18)
        search_entry.pack(side=tk.LEFT, padx=(4, 4))
        ttk.Button(search_box, text="搜索", command=lambda t=tree: self._search_tree(t, backward=False)).pack(side=tk.LEFT, padx=(0, 4))
        ttk.Button(search_box, text="下一个", command=lambda t=tree: self._search_tree(t, backward=False)).pack(side=tk.LEFT, padx=(0, 4))
        ttk.Button(search_box, text="上一个", command=lambda t=tree: self._search_tree(t, backward=True)).pack(side=tk.LEFT, padx=(0, 4))
        ttk.Button(search_box, text="清空", command=lambda t=tree: self._clear_tree_search(t)).pack(side=tk.LEFT, padx=(0, 4))
        ttk.Label(search_box, textvariable=search_status_var, foreground=self._palette["muted"]).pack(side=tk.LEFT)
        self._tree_search_vars[id(tree)] = search_var
        self._tree_search_entries[id(tree)] = search_entry
        self._tree_search_status_vars[id(tree)] = search_status_var
        search_entry.bind("<Return>", lambda _e, t=tree: self._search_tree(t, backward=False))
        search_entry.bind("<Shift-Return>", lambda _e, t=tree: self._search_tree(t, backward=True))
        self._configure_tree_tags(tree)

        detail_box = ttk.LabelFrame(split, text="攻击者行为 / 命令 / 结果 / 返回", padding=6, style="Card.TLabelframe")
        detail_text = self._text_widget(detail_box)

        split.add(body, weight=4)
        split.add(detail_box, weight=3)

        self.behavior_win = win
        self.behavior_tree = tree
        self.behavior_detail_text = detail_text
        self._behavior_row_cache = []

        def _on_close() -> None:
            try:
                win.destroy()
            finally:
                tid = id(tree)
                self._tree_search_vars.pop(tid, None)
                self._tree_search_entries.pop(tid, None)
                self._tree_search_status_vars.pop(tid, None)
                self._tree_search_kw.pop(tid, None)
                self._tree_search_hits.pop(tid, None)
                self._tree_search_ptr.pop(tid, None)
                self.behavior_win = None
                self.behavior_tree = None
                self.behavior_status_var = None
                self.behavior_detail_text = None
                self._behavior_row_cache = []

        win.protocol("WM_DELETE_WINDOW", _on_close)

    def _render_behavior_window(self, traffic_explain_mod: Dict[str, Any]) -> None:
        if (
            self.behavior_win is None
            or not self.behavior_win.winfo_exists()
            or self.behavior_tree is None
        ):
            return
        mod = traffic_explain_mod if isinstance(traffic_explain_mod, dict) else {}
        self._clear_tree(self.behavior_tree)
        rows: List[Dict[str, Any]] = []
        # Keep the standalone window data source identical to the main WebShell page.
        if isinstance(self._webshell_row_cache, list) and self._webshell_row_cache:
            rows = self._webshell_row_cache[:MAX_WEBSHELL_ROWS]
        else:
            payload = self._last_preview_payload if isinstance(self._last_preview_payload, dict) else {}
            modules = payload.get("modules", {}) if isinstance(payload, dict) else {}
            ws_rows = self._build_webshell_event_rows(modules, limit=MAX_WEBSHELL_ROWS) if isinstance(modules, dict) else []
            if ws_rows:
                rows = ws_rows
            else:
                event_rows = mod.get("event_explanations", [])
                if isinstance(event_rows, list):
                    rows = event_rows[:MAX_WEBSHELL_ROWS]
        self._behavior_row_cache = rows[:MAX_WEBSHELL_ROWS]
        overview = str(mod.get("overview", "") or "").strip()
        if self._behavior_row_cache:
            overview = f"WebShell 逐条行为记录: {len(self._behavior_row_cache)} 条"
        if self.behavior_status_var is not None:
            self.behavior_status_var.set(overview or "暂无 WebShell/攻击行为分析数据。")

        for idx, x in enumerate(self._behavior_row_cache):
            src = str(x.get("src", "") or "")
            dst = str(x.get("dst", "") or "")
            frame = self._resolve_behavior_frame(x)
            action_text = self._behavior_action_summary(x)
            flag_tags: Tuple[str, ...] = ()
            if self._has_flag_hit("{a}\n{b}\n{c}".format(a=action_text, b=str(x.get("summary", "") or ""), c=str(x.get("indicator", "") or ""))):
                flag_tags = ("flag_hit_row",)
            self.behavior_tree.insert(
                "",
                tk.END,
                iid=str(idx),
                values=[
                    frame,
                    self._format_behavior_time(x.get("time", "")),
                    self._behavior_kind_label(x),
                    src,
                    dst,
                    self._source_inference_text(src, dst),
                    self._brief(action_text, 260),
                ],
                tags=flag_tags,
            )

        if not self._behavior_row_cache:
            if self.behavior_status_var is not None:
                self.behavior_status_var.set("暂无 WebShell 分析结果。请先运行分析，或确认 summary 中包含 traffic_explanation.event_explanations。")
            if self.behavior_detail_text is not None:
                self._set_text(self.behavior_detail_text, "暂无详情。")
            return

        first = "0"
        self.behavior_tree.selection_set(first)
        self.behavior_tree.focus(first)
        self._on_behavior_select()

    def _on_behavior_select(self, _event: Any = None) -> None:
        if self.behavior_tree is None:
            return
        sels = list(self.behavior_tree.selection())
        if not sels:
            return
        iid = sels[0]
        try:
            idx = int(iid)
        except Exception:
            try:
                idx = int(self.behavior_tree.index(iid))
            except Exception:
                idx = -1
        if idx < 0 or idx >= len(self._behavior_row_cache):
            return

        x = self._behavior_row_cache[idx]
        if self.behavior_status_var is not None:
            self.behavior_status_var.set(
                "[{risk}] {behavior} | {src}->{dst} | {summary}".format(
                    risk=str(x.get("risk_level", "medium")).upper(),
                    behavior=self._behavior_type(x),
                    src=str(x.get("src", "") or ""),
                    dst=str(x.get("dst", "") or ""),
                    summary=self._brief(x.get("summary", ""), 180),
                )
            )
        if self.behavior_detail_text is not None:
            self._set_text(self.behavior_detail_text, self._build_webshell_operation_text(x))

    def _copy_behavior_detail(self) -> None:
        if self.behavior_detail_text is None:
            return
        txt = self.behavior_detail_text.get("1.0", tk.END).strip()
        if not txt:
            return
        self._copy_to_clipboard(txt)
        self.var_status.set(f"已复制 {len(txt)} 字符")

    def _extract_operation_lines(self, item: Dict[str, Any]) -> List[str]:
        summary = str(item.get("summary", "") or "")
        indicator = str(item.get("indicator", "") or "")
        source = f"{indicator}\n{summary}"
        out: List[str] = []
        for m in re.finditer(r"(?i)\b(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\s+([^\s]+)", source):
            out.append(f"HTTP {m.group(1).upper()} {m.group(2)}")
        for m in re.finditer(r"(?i)(?:ascii\s*\(\s*(?:substr(?:ing)?|mid)\s*\(.+?\)\s*\)\s*(?:=|>|<)\s*\d+)", source):
            out.append(wirehawk.short(m.group(0), 200))
        for m in re.finditer(r"(?i)\b(?:cmd(?:\.exe)?\s*/c|powershell(?:\.exe)?[^\r\n]{0,160}|xp_cmdshell\s*\([^)]+\))", source):
            out.append(wirehawk.short(m.group(0), 200))
        if indicator and indicator not in out:
            out.append(wirehawk.short(indicator, 220))
        return out[:10]

    def _build_webshell_operation_text(self, item: Dict[str, Any]) -> str:
        src = str(item.get("src", "") or "")
        dst = str(item.get("dst", "") or "")
        frame = self._resolve_behavior_frame(item)
        behavior = self._behavior_kind_label(item)
        action = str(item.get("what_happened", "") or "").strip()
        intent = str(item.get("likely_intent", "") or "").strip()
        feature = self._behavior_feature_text(item)
        plain_cmds = self._collect_related_plain_commands(item, limit=14)
        plain_loot = self._collect_related_secret_values(item, limit=10)
        decrypted = self._collect_related_decrypt_evidence(item, limit=8)
        status_hints = self._collect_related_http_status(item, limit=8)
        merged_cmds: List[str] = []
        merged_loot: List[str] = []
        merged_resp: List[str] = []
        for e in decrypted:
            for c in e.get("commands", []):
                if c not in merged_cmds and len(merged_cmds) < 16:
                    merged_cmds.append(c)
            for x in e.get("loot", []):
                if x not in merged_loot and len(merged_loot) < 16:
                    merged_loot.append(x)
            for r in e.get("responses", []):
                if r not in merged_resp and len(merged_resp) < 16:
                    merged_resp.append(r)
        for c in plain_cmds:
            if c not in merged_cmds and len(merged_cmds) < 16:
                merged_cmds.append(c)
        for s in plain_loot:
            if s not in merged_loot and len(merged_loot) < 16:
                merged_loot.append(s)
        for s in status_hints:
            if s not in merged_resp and len(merged_resp) < 16:
                merged_resp.append(s)

        lines = [
            f"时间: {self._format_behavior_time(item.get('time', ''))}",
            f"帧号: {frame}",
            f"类型: {behavior}",
            f"来源推断: {self._source_inference_text(src, dst)}",
            f"通信双方: {src} -> {dst}",
            "",
            "攻击者干了什么:",
        ]
        lines.append(f"1. {self._brief(action or feature or '未提取到明确攻击动作。', 280)}")
        if intent:
            lines.append(f"2. 可能意图: {self._brief(intent, 260)}")
        ops = self._extract_operation_lines(item)
        if ops:
            lines.append(f"3. 行为特征: {self._brief(' | '.join(ops[:4]), 260)}")
        lines.extend(["", "用了什么命令:"])
        if merged_cmds:
            for idx, cmd in enumerate(merged_cmds[:16], 1):
                lines.append(f"{idx}. {cmd}")
        else:
            lines.append("1. 未提取到明确命令。")
        lines.extend(["", "得到了什么:"])
        if merged_loot:
            for idx, got in enumerate(merged_loot[:16], 1):
                lines.append(f"{idx}. {got}")
        else:
            lines.append("1. 暂无直接可见结果（可能需要更多流量或服务器日志交叉确认）。")
        lines.extend(["", "返回了什么:"])
        if merged_resp:
            for idx, rep in enumerate(merged_resp[:16], 1):
                lines.append(f"{idx}. {rep}")
        else:
            lines.append("1. 暂未提取到稳定回显文本。")
        lines.extend(["", "WebShell流量解密后证据:"])
        if decrypted:
            for idx, e in enumerate(decrypted[:8], 1):
                lines.append(
                    "{idx}. [{src}] style={style} uri={uri} pair={a}->{b}".format(
                        idx=idx,
                        src=e.get("source", ""),
                        style=e.get("style", ""),
                        uri=e.get("uri", ""),
                        a=e.get("src", ""),
                        b=e.get("dst", ""),
                    )
                )
                cmds = e.get("commands", [])
                if cmds:
                    lines.append("   命令: " + " | ".join([self._brief(str(x), 120) for x in cmds[:3]]))
                loots = e.get("loot", [])
                if loots:
                    lines.append("   获得: " + " | ".join([self._brief(str(x), 120) for x in loots[:3]]))
                reps = e.get("responses", [])
                if reps:
                    lines.append("   返回: " + " | ".join([self._brief(str(x), 120) for x in reps[:3]]))
                ds = e.get("decoded_samples", [])
                if ds:
                    lines.append("   解密样本: " + " | ".join([self._brief(str(x), 120) for x in ds[:2]]))
        else:
            lines.append("1. 未命中可关联的解密样本（webshell/winrm decoded）。")
        lines.extend(
            [
                "",
                f"攻击特征: {self._brief(feature, 320)}",
                "",
                "原始摘要:",
                self._brief(item.get("summary", ""), 1800),
            ]
        )
        return "\n".join(lines).strip()

    def _on_webshell_select(self, _event: Any = None) -> None:
        sels = list(self.tree_webshell.selection())
        if not sels or not self._webshell_row_cache:
            if self.txt_webshell_ops is not None:
                self._set_text(self.txt_webshell_ops, "请选择一条 WebShell / 攻击行为记录。")
            return
        iid = sels[0]
        try:
            idx = int(iid)
        except Exception:
            try:
                idx = int(self.tree_webshell.index(iid))
            except Exception:
                idx = -1
        if idx < 0 or idx >= len(self._webshell_row_cache):
            return
        if self.txt_webshell_ops is not None:
            self._set_text(self.txt_webshell_ops, self._build_webshell_operation_text(self._webshell_row_cache[idx]))

    def _winrm_step_label(self, raw_step: Any) -> str:
        step = str(raw_step or "").strip().lower()
        mapping = {
            "spnego_xml": "SPNEGO解密",
            "base64_hex": "Base64转Hex",
            "aes_decrypt": "AES命中",
            "fallback_aes": "回退AES",
        }
        if step in mapping:
            return mapping[step]
        return self._brief(step.replace("_", " "), 24) or "WinRM"

    def _build_winrm_chain_detail(self, item: Dict[str, Any]) -> str:
        step = self._winrm_step_label(item.get("step", ""))
        lines: List[str] = [
            "WinRM 解密链详情",
            "",
            f"步骤: {step}",
            f"包序号: {item.get('frame', '')}",
            f"流: {item.get('stream', '')}",
            f"源IP: {item.get('src', '')}",
            f"目标IP: {item.get('dst', '')}",
            f"URI: {item.get('uri', '')}",
        ]
        summary = str(item.get("summary", "") or "").strip()
        if summary:
            lines.append(f"摘要: {summary}")
        command = str(item.get("command", "") or "").strip()
        if command:
            lines.append(f"命令/动作: {command}")
        dec_src = str(item.get("decrypt_source", "") or "").strip()
        if dec_src:
            lines.append(f"WinRM解密来源: {dec_src}")
        key_src = str(item.get("key_source", "") or "").strip()
        if key_src:
            lines.append(f"AES Key来源: {key_src}")
        aes_mode = str(item.get("aes_mode", "") or "").strip()
        padding = str(item.get("padding", "") or "").strip()
        if aes_mode or padding:
            lines.append(f"AES模式: {aes_mode or '-'} / padding={padding or '-'}")
        flag_candidate = str(item.get("flag_candidate", "") or "").strip()
        if flag_candidate:
            lines.extend(["", "命中结果:", flag_candidate])
        base64_tokens = item.get("base64_tokens", [])
        if isinstance(base64_tokens, list) and base64_tokens:
            lines.extend(["", "Base64片段:"])
            for idx, token in enumerate(base64_tokens[:8], 1):
                lines.append(f"{idx}. {token}")
        hex_parts = item.get("hex_parts", [])
        if isinstance(hex_parts, list) and hex_parts:
            lines.extend(["", "Hex片段:"])
            for idx, token in enumerate(hex_parts[:8], 1):
                lines.append(f"{idx}. {token}")
        ciphertext_hex = str(item.get("ciphertext_hex", "") or "").strip()
        if ciphertext_hex:
            lines.extend(["", "AES密文(hex):", ciphertext_hex])
        decoded_text = str(item.get("decoded_text", "") or "").strip()
        if decoded_text:
            lines.extend(["", "解密结果:", decoded_text])
        return "\n".join(lines).strip()

    def _on_winrm_chain_select(self, _event: Any = None) -> None:
        if self.tree_winrm is None:
            return
        sels = list(self.tree_winrm.selection())
        if not sels or not self._winrm_row_cache:
            if self.txt_winrm_detail is not None:
                self._set_text(self.txt_winrm_detail, "请选择一条 WinRM 解密证据。")
            return
        iid = sels[0]
        try:
            idx = int(iid)
        except Exception:
            try:
                idx = int(self.tree_winrm.index(iid))
            except Exception:
                idx = -1
        if idx < 0 or idx >= len(self._winrm_row_cache):
            return
        if self.txt_winrm_detail is not None:
            self._set_text(self.txt_winrm_detail, self._build_winrm_chain_detail(self._winrm_row_cache[idx]))

    def _set_plaintext_text(self, lines: List[str]) -> None:
        w = self.txt_plaintext
        w.configure(state=tk.NORMAL)
        w.delete("1.0", tk.END)
        self._configure_text_tags(w)
        for line in lines:
            tag = ""
            ll = line.lower()
            if line.startswith("[high]"):
                tag = "pt_hit_high"
            elif line.startswith("[medium]"):
                tag = "pt_hit_medium"
            elif line.startswith("[low]"):
                tag = "pt_hit_low"
            elif line.startswith("  context:"):
                tag = "pt_context"
            elif line.startswith("  url解码:"):
                tag = "pt_context"
            elif "高置信明文命中" in line:
                tag = "pt_section_hi"
            elif line.startswith("[*]") or line.startswith("规则:") or line.startswith("命中:"):
                tag = "pt_stage"
            elif line.startswith("[-]") or "未命中" in line:
                tag = "pt_dim"
            elif line.startswith("- [") and "rule=" in line and "match=" in ll:
                tag = "pt_section_hi"
            if tag:
                w.insert(tk.END, line + "\n", tag)
            else:
                w.insert(tk.END, line + "\n")
        self._highlight_flag_hits_in_text(w)
        w.tag_remove("search_hit", "1.0", tk.END)
        self._reset_text_search_state(w)
        w.configure(state=tk.DISABLED)

    def _log(self, msg: str) -> None:
        self.txt_log.configure(state=tk.NORMAL)
        self.txt_log.insert(tk.END, msg + "\n")
        self.txt_log.see(tk.END)
        self.txt_log.configure(state=tk.DISABLED)

    def _set_progress_bar(
        self,
        current: int,
        total: int,
        mode: str = "determinate",
        running: bool = False,
        detail: str = "",
        display_value: float | None = None,
    ) -> None:
        total_i = max(0, int(total))
        current_i = max(0, int(current))
        if total_i > 0:
            current_i = min(current_i, total_i)
        self.current_files = current_i
        self.total_files = total_i

        if mode == "indeterminate":
            self.progress.configure(mode="indeterminate", maximum=100, value=0)
            if running:
                self.progress.start(10)
            else:
                self.progress.stop()
        else:
            self.progress.stop()
            max_v = float(max(1, total_i))
            show_v = float(min(current_i, int(max_v)))
            if display_value is not None:
                try:
                    show_v = float(display_value)
                except Exception:
                    show_v = float(min(current_i, int(max_v)))
                if show_v < 0:
                    show_v = 0.0
                if show_v > max_v:
                    show_v = max_v
            self.progress.configure(mode="determinate", maximum=max_v, value=show_v)

        pct = int(round((show_v / max_v) * 100)) if mode != "indeterminate" and total_i > 0 else 0
        txt = f"进度: {current_i}/{total_i} ({pct}%)"
        if detail:
            txt += f" | {detail}"
        self.var_progress_text.set(txt)

    def _set_running(self, running: bool) -> None:
        self.running = running
        if running:
            self.btn_start.configure(state=tk.DISABLED)
            self.var_status.set("运行中...")
        else:
            self.btn_start.configure(state=tk.NORMAL)
            self.var_status.set("就绪")
            self.progress.stop()

    def _clear_tree(self, tree: ttk.Treeview) -> None:
        self._reset_tree_search_state(tree)
        for i in tree.get_children():
            tree.delete(i)

    def _fill_tree(self, tree: ttk.Treeview, rows: Iterable[Iterable[Any]]) -> None:
        self._clear_tree(tree)
        all_rows = [[str(x) for x in r] for r in rows]
        self._tree_all_rows[id(tree)] = all_rows
        self._tree_detail_payloads[id(tree)] = []
        max_rows = 1500
        shown = 0
        truncated = False
        for idx, r in enumerate(all_rows):
            if idx >= max_rows:
                truncated = True
                break
            tags: Tuple[str, ...] = ()
            if self._has_flag_hit(" | ".join(r)):
                tags = ("flag_hit_row",)
            tree.insert("", tk.END, values=r, tags=tags)
            shown += 1
        if truncated:
            cols = list(tree["columns"])
            if cols:
                msg = ["" for _ in cols]
                msg[0] = f"[仅显示前 {shown} 条，完整数据请查看输出 JSON]"
                tree.insert("", tk.END, values=msg)

    def pick_input_file(self) -> None:
        p = filedialog.askopenfilename(
            title="选择抓包文件或压缩包",
            filetypes=[("抓包/压缩包", "*.pcap *.pcapng *.cap *.zip"), ("所有文件", "*.*")],
        )
        if p:
            self.var_input.set(p)

    def pick_input_dir(self) -> None:
        p = filedialog.askdirectory(title="选择抓包目录")
        if p:
            self.var_input.set(p)

    def pick_output_dir(self) -> None:
        p = filedialog.askdirectory(title="选择输出目录")
        if p:
            self.var_output.set(p)

    def pick_tshark(self) -> None:
        p = filedialog.askopenfilename(title="选择 tshark 可执行文件", filetypes=[("可执行文件", "*.exe"), ("所有文件", "*.*")])
        if p:
            self.var_tshark.set(p)

    def pick_hashcat(self) -> None:
        p = filedialog.askopenfilename(title="选择 hashcat 可执行文件", filetypes=[("可执行文件", "*.exe"), ("所有文件", "*.*")])
        if p:
            self.var_hashcat.set(p)

    def pick_rockyou(self) -> None:
        p = filedialog.askopenfilename(title="选择 rockyou.txt", filetypes=[("文本文件", "*.txt"), ("所有文件", "*.*")])
        if p:
            self.var_rockyou.set(p)

    def pick_tls_keylog(self) -> None:
        p = filedialog.askopenfilename(title="选择 TLS keylog", filetypes=[("所有文件", "*.*")])
        if p:
            self.var_tls_keylog.set(p)

    def auto_find_tshark(self) -> None:
        self._log("[*] 正在查找 tshark ...")
        p = self._auto_detect_tshark_deep()
        if p:
            self.var_tshark.set(p)
            self._log(f"[+] 已找到 tshark: {p}")
        else:
            self._log("[!] 未找到 tshark")
            messagebox.showwarning("tshark", "未自动找到 tshark，请手动选择。")

    def auto_find_hashcat(self) -> None:
        self._log("[*] 正在查找 hashcat ...")
        p = self._auto_detect_hashcat_deep()
        if p:
            self.var_hashcat.set(p)
            self._log(f"[+] 已找到 hashcat: {p}")
        else:
            self._log("[!] 未找到 hashcat")
            messagebox.showwarning("hashcat", "未自动找到 hashcat，请手动选择。")

    def auto_find_rockyou(self) -> None:
        self._log("[*] 正在查找 rockyou.txt ...")
        p = self._auto_detect_rockyou_deep()
        if p:
            self.var_rockyou.set(p)
            self._log(f"[+] 已找到 rockyou.txt: {p}")
        else:
            self._log("[!] 未找到 rockyou.txt")
            messagebox.showwarning("rockyou", "未自动找到 rockyou.txt，请手动选择。")

    def open_output(self) -> None:
        out = self.var_output.get().strip()
        if not out:
            return
        p = self._resolve_output_dir(out)
        if not p.exists():
            messagebox.showwarning("输出目录", f"路径不存在: {p}")
            return
        try:
            __import__("os").startfile(str(p))
        except Exception as e:
            messagebox.showerror("打开输出目录失败", str(e))

    def open_extract_dir(self) -> None:
        cands: List[Path] = []
        if self.last_result_dir and self.last_result_dir.exists():
            cands.extend(
                [
                    self.last_result_dir / "stream_payloads",
                    self.last_result_dir / "objects",
                    self.last_result_dir / "smb_payloads",
                    self.last_result_dir / "hashcat",
                    self.last_result_dir,
                ]
            )
        out = self.var_output.get().strip()
        if out:
            out_p = Path(out)
            if out_p.exists():
                cands.append(out_p)

        target: Path | None = None
        for p in cands:
            if p.exists() and p.is_dir():
                target = p
                break
        if not target:
            messagebox.showwarning("提取目录", "未找到可打开的提取目录，请先运行分析或加载结果。")
            return
        try:
            __import__("os").startfile(str(target))
        except Exception as e:
            messagebox.showerror("打开提取目录失败", str(e))

    def _load_latest_preview_payload(self, render: bool = False) -> Dict[str, Any]:
        out = self.var_output.get().strip()
        if not out:
            return {}
        out_root = self._resolve_output_dir(out)
        idx = out_root / "index.json"
        if not idx.exists():
            return {}
        try:
            index = json.loads(idx.read_text(encoding="utf-8"))
        except Exception:
            return {}
        files = index.get("files", [])
        if not isinstance(files, list) or not files:
            return {}
        latest = files[-1]
        out_dir = Path(latest.get("output_dir", ""))
        summary_file = out_dir / "summary.json"
        if not summary_file.exists():
            return {}
        try:
            summary = json.loads(summary_file.read_text(encoding="utf-8"))
        except Exception:
            return {}
        payload = self._preview_payload(summary, latest.get("input_file", ""), out_dir)
        if render:
            self._render_preview(payload)
        else:
            self._last_preview_payload = payload
            self.last_result_dir = out_dir
        return payload

    def _ensure_preview_payload(self) -> Dict[str, Any]:
        if self._last_preview_payload:
            return self._last_preview_payload
        payload = self._load_latest_preview_payload(render=True)
        return payload if isinstance(payload, dict) else {}

    def save_custom_config_via_menu(self) -> None:
        try:
            self._save_custom_config()
            self.var_status.set("已保存自定义配置")
            self._log(f"[+] 已保存自定义配置: {self._custom_config_path()}")
            messagebox.showinfo("配置", f"已保存自定义配置:\n{self._custom_config_path()}")
        except Exception as e:
            messagebox.showerror("保存配置失败", str(e))

    def reload_custom_config_via_menu(self) -> None:
        self._load_custom_config()
        self.var_status.set("已重新加载配置")
        self._log(f"[*] 已重新加载配置: {self._custom_config_path()}")
        messagebox.showinfo("配置", f"已重新加载配置:\n{self._custom_config_path()}")

    def cycle_theme_color(self) -> None:
        names = list(THEMES.keys())
        if not names:
            return
        cur = self.var_theme.get()
        if cur not in names:
            self.var_theme.set(names[0])
            self._apply_theme()
            return
        idx = (names.index(cur) + 1) % len(names)
        self.var_theme.set(names[idx])
        self._apply_theme()
        self.var_status.set(f"主题已切换: {names[idx]}")

    def set_tls_keylog_path(self) -> None:
        p = filedialog.askopenfilename(title="选择 TLS keylog 文件", filetypes=[("文本文件", "*.log *.txt"), ("所有文件", "*.*")])
        if not p:
            return
        self.var_tls_keylog.set(p)
        self._log(f"[*] TLS keylog 已设置: {p}")

    def set_cobalt_paths(self) -> None:
        beacon = filedialog.askopenfilename(title="选择 cobaltstrike beacon_keys 文件", filetypes=[("所有文件", "*.*")])
        if beacon:
            self.var_cobalt_beacon_keys.set(beacon)
            self._log(f"[*] beacon_keys 已设置: {beacon}")
        mini = filedialog.askopenfilename(title="选择 minidump 文件", filetypes=[("dmp文件", "*.dmp"), ("所有文件", "*.*")])
        if mini:
            self.var_cobalt_minidump.set(mini)
            self._log(f"[*] minidump 已设置: {mini}")

    def set_bruteforce_dictionary(self) -> None:
        p = filedialog.askopenfilename(title="选择暴力破解字典", filetypes=[("文本文件", "*.txt *.lst *.dic"), ("所有文件", "*.*")])
        if not p:
            return
        self.var_rockyou.set(p)
        self._log(f"[*] 暴力破解字典已设置: {p}")

    def set_java_path(self) -> None:
        p = filedialog.askopenfilename(title="选择 java 可执行文件或完整路径", filetypes=[("可执行文件", "*.exe"), ("所有文件", "*.*")])
        if not p:
            p = filedialog.askdirectory(title="选择 Java 目录")
        if not p:
            return
        self.var_java_path.set(p)
        self._log(f"[*] Java 路径已设置: {p}")

    def set_rdp_key_material(self) -> None:
        pri = filedialog.askopenfilename(
            title="选择 RDP Private key",
            filetypes=[("Key文件", "*.key *.pem *.ppk"), ("所有文件", "*.*")],
        )
        if pri:
            self.var_rdp_private_key.set(pri)
            self._log(f"[*] RDP Private key 已设置: {pri}")
        keylog = filedialog.askopenfilename(title="选择 RDP Key log 文件", filetypes=[("文本文件", "*.log *.txt"), ("所有文件", "*.*")])
        if keylog:
            self.var_rdp_keylog.set(keylog)
            self._log(f"[*] RDP Key log 已设置: {keylog}")

    def set_antsword_rsa_public_key(self) -> None:
        p = filedialog.askopenfilename(
            title="选择 AntSword RSA public key",
            filetypes=[("Key文件", "*.pem *.pub *.txt"), ("所有文件", "*.*")],
        )
        if not p:
            return
        self.var_antsword_rsa_public_key.set(p)
        self._log(f"[*] AntSword RSA public key 已设置: {p}")

    def _resolve_capture_input(self) -> Path | None:
        inp = self.var_input.get().strip()
        if not inp:
            messagebox.showwarning("输入", "请先选择流量包文件或目录。")
            return None
        src = Path(inp).expanduser()
        if src.exists() and src.is_file():
            return src.resolve()
        out = self.var_output.get().strip()
        extract_root = self._resolve_output_dir(out) / "_capture_extract_quick"
        try:
            cands = wirehawk.collect_inputs(src.resolve(), extract_root=extract_root)
        except Exception as e:
            messagebox.showerror("输入解析失败", str(e))
            return None
        if not cands:
            messagebox.showwarning("输入", f"没有找到可处理流量包: {src}")
            return None
        picked = Path(cands[0].path)
        self._log(f"[*] 已选择首个可处理流量包: {cands[0].display_path}")
        return picked

    def _ensure_tshark_for_quick(self) -> str | None:
        p = self.var_tshark.get().strip() or self._auto_detect_tshark_fast()
        if p and Path(p).exists():
            self.var_tshark.set(p)
            return p
        messagebox.showwarning("tshark", "未找到 tshark，请先在设置中配置或自动查找。")
        return None

    def _convert_capture_to_pcapng(self, src: Path, tag: str) -> Path | None:
        tshark_path = self._ensure_tshark_for_quick()
        if not tshark_path:
            return None
        out_root_raw = self.var_output.get().strip()
        out_root = self._resolve_output_dir(out_root_raw)
        wirehawk.ensure_dir(out_root)
        conv_dir = out_root / tag
        wirehawk.ensure_dir(conv_dir)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        out_file = conv_dir / f"{src.stem}_{tag}_{ts}.pcapng"
        cmd = [tshark_path, "-r", str(src), "-F", "pcapng", "-w", str(out_file)]
        try:
            run_kwargs: Dict[str, Any] = {
                "stdout": subprocess.PIPE,
                "stderr": subprocess.PIPE,
                "text": True,
                "encoding": "utf-8",
                "errors": "ignore",
                "timeout": 1800,
            }
            if os.name == "nt":
                si = subprocess.STARTUPINFO()
                si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
                si.wShowWindow = 0
                run_kwargs["startupinfo"] = si
                run_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            p = subprocess.run(
                cmd,
                **run_kwargs,
            )
        except Exception as e:
            messagebox.showerror("转换失败", f"执行失败:\n{e}")
            return None
        if p.returncode != 0 or (not out_file.exists()):
            err = (p.stderr or p.stdout or "tshark 转换失败").strip()
            messagebox.showerror("转换失败", wirehawk.short(err, 500))
            return None
        self._log(f"[+] {tag} 完成: {src} -> {out_file}")
        return out_file

    def quick_convert_to_pcapng(self) -> None:
        src = self._resolve_capture_input()
        if src is None:
            return
        out_file = self._convert_capture_to_pcapng(src, "converted")
        if out_file is None:
            return
        self.var_status.set(f"已转换: {out_file.name}")
        messagebox.showinfo("转换完成", f"已转换为 PCAPNG:\n{out_file}")

    def quick_repair_capture(self) -> None:
        src = self._resolve_capture_input()
        if src is None:
            return
        out_file = self._convert_capture_to_pcapng(src, "repaired")
        if out_file is None:
            return
        self.var_input.set(str(out_file))
        self.var_status.set(f"已修复: {out_file.name}")
        messagebox.showinfo("修复完成", f"已生成修复后的流量包:\n{out_file}\n\n输入已切换到该文件。")

    def quick_separate_all_files(self) -> None:
        if self.running:
            messagebox.showwarning("运行中", "当前有任务正在运行，请等待完成后再执行。")
            return
        if not self.var_input.get().strip():
            messagebox.showwarning("输入", "请先选择流量包文件或目录。")
            return
        self.var_protocol_scope.set("all")
        self.var_no_export.set(False)
        for v in self.protocol_vars.values():
            v.set(True)
        self._log("[*] 一键分离所有文件: 已启用全协议 + 对象导出，并开始分析")
        self.start_analysis()

    def quick_export_all_files(self) -> None:
        payload = self._ensure_preview_payload()
        if not payload:
            messagebox.showwarning("导出", "未找到可导出的分析结果，请先运行分析或加载结果。")
            return
        src = self.last_result_dir
        if src is None or (not src.exists()):
            messagebox.showwarning("导出", "未找到结果目录。")
            return
        out_root_raw = self.var_output.get().strip()
        out_root = self._resolve_output_dir(out_root_raw) if out_root_raw else src.parent
        export_root = out_root / "all_files_export"
        wirehawk.ensure_dir(export_root)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        dst = export_root / f"{src.name}_{ts}"
        try:
            shutil.copytree(src, dst)
        except Exception as e:
            messagebox.showerror("导出失败", str(e))
            return
        self._log(f"[+] 一键导出所有文件完成: {dst}")
        self.var_status.set(f"已导出到: {dst}")
        try:
            os.startfile(str(dst))
        except Exception:
            pass

    def _top_http_status_by_pair(self, modules: Dict[str, Any], src: str, dst: str, limit: int = 6) -> List[str]:
        http_mod = modules.get("http", {}) if isinstance(modules, dict) else {}
        samples = http_mod.get("packet_samples", []) if isinstance(http_mod, dict) else []
        c: Dict[str, int] = {}
        for x in samples if isinstance(samples, list) else []:
            sx = str(x.get("src", "") or "")
            dx = str(x.get("dst", "") or "")
            st = str(x.get("status", "") or "").strip()
            if not st:
                continue
            if (sx == src and dx == dst) or (sx == dst and dx == src):
                c[st] = c.get(st, 0) + 1
        rows = sorted(c.items(), key=lambda kv: kv[1], reverse=True)
        return [f"{k}({v})" for k, v in rows[:limit]]

    def show_port_scan_stats(self) -> None:
        payload = self._ensure_preview_payload()
        if not payload:
            messagebox.showwarning("统计", "暂无可用结果。")
            return
        events = payload.get("events", []) if isinstance(payload.get("events", []), list) else []
        modules = payload.get("modules", {}) if isinstance(payload.get("modules", {}), dict) else {}
        scanner_rows = [
            x
            for x in events
            if str(x.get("category", "")).lower() in {"scanner_fingerprint", "git_repo_probe", "admin_surface_probe"}
            or any(tok in str(x.get("summary", "")).lower() for tok in ("nmap", "masscan", "sqlmap", "dirsearch", "gobuster"))
        ]
        port_counter: Dict[str, int] = {}
        endpoint_counter: Dict[str, int] = {}
        conv_pat = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3}):(\d+)\s+<->\s+(\d{1,3}(?:\.\d{1,3}){3}):(\d+)")
        for key in ("tcp_conversations", "udp_conversations"):
            mod = modules.get(key, {})
            samples = mod.get("samples", []) if isinstance(mod, dict) else []
            if not isinstance(samples, list):
                continue
            for line in samples:
                s = str(line or "")
                m = conv_pat.search(s)
                if not m:
                    continue
                a_ip, a_port, b_ip, b_port = m.groups()
                port_counter[a_port] = port_counter.get(a_port, 0) + 1
                port_counter[b_port] = port_counter.get(b_port, 0) + 1
                endpoint_counter[f"{a_ip}:{a_port}"] = endpoint_counter.get(f"{a_ip}:{a_port}", 0) + 1
                endpoint_counter[f"{b_ip}:{b_port}"] = endpoint_counter.get(f"{b_ip}:{b_port}", 0) + 1

        lines = ["端口扫描（开放端口）统计", ""]
        lines.append(f"- 扫描/探测事件: {len(scanner_rows)}")
        if scanner_rows:
            by_src: Dict[str, int] = {}
            for x in scanner_rows:
                src = str(x.get("src", "") or "unknown")
                by_src[src] = by_src.get(src, 0) + 1
            top_src = sorted(by_src.items(), key=lambda kv: kv[1], reverse=True)[:12]
            lines.append("- 高风险来源IP: " + ", ".join([f"{ip}({cnt})" for ip, cnt in top_src]))
        if port_counter:
            top_ports = sorted(port_counter.items(), key=lambda kv: kv[1], reverse=True)[:20]
            lines.append("- 高频端口: " + ", ".join([f"{port}({cnt})" for port, cnt in top_ports]))
        if endpoint_counter:
            top_eps = sorted(endpoint_counter.items(), key=lambda kv: kv[1], reverse=True)[:20]
            lines += ["", "活跃端点 Top 20:"]
            for ep, cnt in top_eps:
                lines.append(f"- {ep} ({cnt})")
        if len(lines) <= 3:
            lines.append("未发现可统计的端口扫描/会话端口信息。")
        self._open_text_window("统计 端口扫描（开放端口）", "\n".join(lines), key="stats_port_scan")

    def show_http_uri_stats(self) -> None:
        payload = self._ensure_preview_payload()
        if not payload:
            messagebox.showwarning("统计", "暂无可用结果。")
            return
        modules = payload.get("modules", {}) if isinstance(payload.get("modules", {}), dict) else {}
        url_mod = modules.get("url_analysis", {}) if isinstance(modules.get("url_analysis", {}), dict) else {}
        samples = url_mod.get("samples", []) if isinstance(url_mod.get("samples", []), list) else []
        host_counter: Dict[str, int] = {}
        path_counter: Dict[str, int] = {}
        method_counter: Dict[str, int] = {}
        for x in samples[:5000]:
            raw = str(x.get("url_decoded", "") or x.get("url", "") or "")
            method = str(x.get("method", "") or "HTTP")
            method_counter[method] = method_counter.get(method, 0) + 1
            try:
                pu = urllib.parse.urlsplit(raw)
                host = pu.netloc or "unknown"
                path = pu.path or "/"
            except Exception:
                host = "unknown"
                path = raw or "/"
            host_counter[host] = host_counter.get(host, 0) + 1
            path_counter[path] = path_counter.get(path, 0) + 1
        lines = ["HTTP URI 统计", ""]
        lines.append(f"- URI样本总数: {len(samples)}")
        if method_counter:
            methods = sorted(method_counter.items(), key=lambda kv: kv[1], reverse=True)[:12]
            lines.append("- 方法分布: " + ", ".join([f"{m}({c})" for m, c in methods]))
        if host_counter:
            top_hosts = sorted(host_counter.items(), key=lambda kv: kv[1], reverse=True)[:15]
            lines += ["", "Host Top 15:"]
            for host, cnt in top_hosts:
                lines.append(f"- {host} ({cnt})")
        if path_counter:
            top_paths = sorted(path_counter.items(), key=lambda kv: kv[1], reverse=True)[:25]
            lines += ["", "URI Path Top 25:"]
            for path, cnt in top_paths:
                lines.append(f"- {path} ({cnt})")
        if len(lines) <= 2:
            lines.append("未找到 URL 分析样本。")
        self._open_text_window("统计 HTTP URI", "\n".join(lines), key="stats_http_uri")

    def show_ip_session_stats(self) -> None:
        payload = self._ensure_preview_payload()
        if not payload:
            messagebox.showwarning("统计", "暂无可用结果。")
            return
        attack_paths = payload.get("attack_paths", []) if isinstance(payload.get("attack_paths", []), list) else []
        modules = payload.get("modules", {}) if isinstance(payload.get("modules", {}), dict) else {}
        tcp_conv = modules.get("tcp_conversations", {}) if isinstance(modules.get("tcp_conversations", {}), dict) else {}
        udp_conv = modules.get("udp_conversations", {}) if isinstance(modules.get("udp_conversations", {}), dict) else {}
        lines = ["IP会话信息统计", ""]
        lines.append(f"- 攻击路径会话数: {len(attack_paths)}")
        lines.append(f"- TCP会话行: {tcp_conv.get('count', 0)}")
        lines.append(f"- UDP会话行: {udp_conv.get('count', 0)}")
        if attack_paths:
            lines += ["", "攻击路径 Top 20（按事件+命令）:"]
            top_paths = sorted(
                attack_paths,
                key=lambda x: int(x.get("event_count", 0) or 0) + int(x.get("command_count", 0) or 0),
                reverse=True,
            )[:20]
            for x in top_paths:
                lines.append(
                    "- {src} -> {dst} | events={ev} commands={cmd} first={f} last={l}".format(
                        src=x.get("src", ""),
                        dst=x.get("dst", ""),
                        ev=x.get("event_count", 0),
                        cmd=x.get("command_count", 0),
                        f=x.get("first_seen", ""),
                        l=x.get("last_seen", ""),
                    )
                )
        else:
            lines.append("未找到攻击路径会话。")
        self._open_text_window("统计 IP会话信息", "\n".join(lines), key="stats_ip_session")

    def show_icmp_analysis(self) -> None:
        payload = self._ensure_preview_payload()
        if not payload:
            messagebox.showwarning("统计", "暂无可用结果。")
            return
        modules = payload.get("modules", {}) if isinstance(payload.get("modules", {}), dict) else {}
        icmp_mod = modules.get("icmp", {}) if isinstance(modules.get("icmp", {}), dict) else {}
        events = payload.get("events", []) if isinstance(payload.get("events", []), list) else []
        icmp_events = [x for x in events if str(x.get("category", "")).lower().startswith("icmp")]
        lines = ["ICMP流量分析", ""]
        lines.append(f"- ICMP总行数: {icmp_mod.get('total_rows', 0)}")
        lines.append(f"- 可疑ICMP载荷: {icmp_mod.get('suspicious_payload_count', 0)}")
        lines.append(f"- ICMP事件数: {len(icmp_events)}")
        if icmp_events:
            lines += ["", "ICMP可疑事件 Top 20:"]
            for x in icmp_events[:20]:
                lines.append(
                    "- frame={f} {src}->{dst} {cat} | {sum}".format(
                        f=x.get("frame", ""),
                        src=x.get("src", ""),
                        dst=x.get("dst", ""),
                        cat=x.get("category", ""),
                        sum=wirehawk.short(str(x.get("summary", "")), 160),
                    )
                )
        self._open_text_window("ICMP流量分析", "\n".join(lines), key="stats_icmp")

    def show_http_login_success(self) -> None:
        payload = self._ensure_preview_payload()
        if not payload:
            messagebox.showwarning("专项功能", "暂无可用结果。")
            return
        modules = payload.get("modules", {}) if isinstance(payload.get("modules", {}), dict) else {}
        cred_mod = modules.get("http_credentials", {}) if isinstance(modules.get("http_credentials", {}), dict) else {}
        creds = cred_mod.get("samples", []) if isinstance(cred_mod.get("samples", []), list) else []
        http_mod = modules.get("http", {}) if isinstance(modules.get("http", {}), dict) else {}
        packet_samples = http_mod.get("packet_samples", []) if isinstance(http_mod.get("packet_samples", []), list) else []

        status_map: Dict[Tuple[str, str], List[str]] = {}
        for x in packet_samples:
            src = str(x.get("src", "") or "")
            dst = str(x.get("dst", "") or "")
            st = str(x.get("status", "") or "").strip()
            if not st:
                continue
            key = (src, dst)
            if key not in status_map:
                status_map[key] = []
            if st not in status_map[key]:
                status_map[key].append(st)

        lines = ["识别HTTP登录成功的账号密码", ""]
        lines.append(f"- 抽取到HTTP账号密码: {len(creds)}")
        if not creds:
            lines.append("未抽取到账号密码参数。")
            self._open_text_window("识别HTTP登录成功的账号密码", "\n".join(lines), key="feature_http_login")
            return
        success_rows = 0
        for idx, x in enumerate(creds[:120], 1):
            src = str(x.get("src", "") or "")
            dst = str(x.get("dst", "") or "")
            user = str(x.get("username", "") or "")
            pwd = str(x.get("password", "") or "")
            status_candidates = status_map.get((dst, src), []) + status_map.get((src, dst), [])
            status_candidates = list(dict.fromkeys(status_candidates))
            success = any(s in {"200", "301", "302", "303"} for s in status_candidates)
            if success:
                success_rows += 1
            lines.append(
                "{idx}. frame={frame} {src}->{dst} user={user} pass={pwd} status={st} 判定={ok}".format(
                    idx=idx,
                    frame=x.get("frame", ""),
                    src=src,
                    dst=dst,
                    user=wirehawk.short(user, 80),
                    pwd=wirehawk.short(pwd, 80),
                    st=",".join(status_candidates) if status_candidates else "-",
                    ok="疑似成功" if success else "待确认",
                )
            )
        lines.insert(2, f"- 疑似成功账号密码: {success_rows}")
        self.notebook.select(self.tab_map["敏感信息"])
        self._open_text_window("识别HTTP登录成功的账号密码", "\n".join(lines), key="feature_http_login")

    def _poll_queue(self) -> None:
        try:
            while True:
                try:
                    typ, payload = self.msg_queue.get_nowait()
                except queue.Empty:
                    break
                try:
                    if typ == "log":
                        self._log(str(payload))
                    elif typ == "progress":
                        self.current_files = int(payload.get("current", 0))
                        self.total_files = int(payload.get("total", 0))
                        phase = str(payload.get("phase", "") or "").strip().lower()
                        detail = str(payload.get("detail", "") or "").strip()
                        if phase in {"analyzing", "per_file"}:
                            display_value = float(self.current_files)
                            sub = payload.get("sub")
                            if sub is not None:
                                try:
                                    sv = float(sub)
                                    if sv < 0:
                                        sv = 0.0
                                    if sv > 0.99:
                                        sv = 0.99
                                    display_value = float(self.current_files) + sv
                                except Exception:
                                    display_value = float(self.current_files)
                            self._set_progress_bar(
                                self.current_files,
                                self.total_files,
                                mode="determinate",
                                running=False,
                                detail=detail or "正在分析当前文件",
                                display_value=display_value,
                            )
                        elif phase in {"collecting", "prepare", "init"}:
                            self._set_progress_bar(
                                self.current_files,
                                self.total_files,
                                mode="determinate",
                                running=False,
                                detail=detail or "准备输入文件列表",
                            )
                        else:
                            self._set_progress_bar(
                                self.current_files,
                                self.total_files,
                                mode="determinate",
                                running=False,
                                detail=detail,
                            )
                        self.var_status.set(f"运行中... ({self.current_files}/{self.total_files})")
                    elif typ == "preview":
                        self._render_preview(payload)
                    elif typ == "done":
                        self._set_running(False)
                        self._set_progress_bar(self.total_files, self.total_files, mode="determinate", running=False, detail="已完成")
                        if payload.get("index"):
                            self._log(f"批量索引: {payload['index']}")
                            try:
                                self.load_last_result()
                            except Exception as e:
                                self._log(f"[!] 自动加载结果失败: {e}")
                        errors = int(payload.get("errors", 0))
                        if self.var_popup_finish.get():
                            if errors:
                                messagebox.showwarning("完成", f"分析完成，但有 {errors} 个错误。")
                            else:
                                messagebox.showinfo("完成", "分析已成功完成。")
                except Exception as e:
                    self._log(f"[!] 队列消息处理失败 type={typ}: {e}")
                    self._log(traceback.format_exc(limit=2))
        finally:
            self.after(120, self._poll_queue)

    def _path_key(self, value: Any) -> str:
        s = str(value or "").strip()
        if not s:
            return ""
        try:
            return str(Path(s).expanduser().resolve()).replace("/", "\\").lower()
        except Exception:
            return s.replace("/", "\\").lower()

    def _load_answer_mapping_item(self, out_dir: Path, input_file: str) -> Dict[str, Any]:
        cand_roots = [out_dir.parent, out_dir]
        map_file: Path | None = None
        for root in cand_roots:
            p = root / "challenge_answer_mapping.json"
            if p.exists():
                map_file = p
                break
        if map_file is None:
            return {}
        try:
            mapping = json.loads(map_file.read_text(encoding="utf-8"))
        except Exception:
            return {}
        items = mapping.get("items", [])
        if not isinstance(items, list) or not items:
            return {}
        out_key = self._path_key(out_dir)
        in_key = self._path_key(input_file)
        best: Dict[str, Any] = {}
        for row in items:
            if not isinstance(row, dict):
                continue
            row_out = self._path_key(row.get("output_dir", ""))
            row_in = self._path_key(row.get("input_file", ""))
            if out_key and row_out == out_key:
                return row
            if in_key and row_in == in_key:
                best = row
        return best

    def _preview_payload(self, summary: Dict[str, Any], input_file: str, out_dir: Path) -> Dict[str, Any]:
        answer_item = self._load_answer_mapping_item(out_dir, input_file)
        return {
            "input_file": input_file,
            "analysis_file": summary.get("analysis_file", ""),
            "out_dir": str(out_dir),
            "secret_count": summary.get("secret_count", 0),
            "command_count": summary.get("command_count", 0),
            "event_count": summary.get("event_count", 0),
            "protocols": summary.get("protocol_overview", {}).get("top_frame_protocols", [])[:300],
            "secrets": summary.get("secrets", [])[:500],
            "commands": summary.get("commands", [])[:500],
            "events": summary.get("events", [])[:900],
            "attack_paths": summary.get("attack_paths", [])[:240],
            "exports": summary.get("object_exports", []),
            "modules": summary.get("modules", {}),
            "smb_analysis": summary.get("modules", {}).get("smb_analysis", {}),
            "ntlm_analysis": summary.get("modules", {}).get("ntlm_analysis", {}),
            "rdp_analysis": summary.get("modules", {}).get("rdp_analysis", {}),
            "hashcat": summary.get("modules", {}).get("hashcat", {}),
            "answer": summary.get("answer", {}),
            "answer_mapping_item": answer_item,
        }

    def _render_preview(self, p: Dict[str, Any]) -> None:
        self._last_preview_payload = p if isinstance(p, dict) else {}
        self._packet_detail_index = self._build_packet_detail_index(self._last_preview_payload)
        modules = p.get("modules", {}) if isinstance(p.get("modules", {}), dict) else {}
        webshell_mod = modules.get("webshell", {}) if isinstance(modules.get("webshell", {}), dict) else {}
        winrm_mod = modules.get("winrm", {}) if isinstance(modules.get("winrm", {}), dict) else {}
        decrypt_diag_mod = modules.get("decrypt_diagnostics", {}) if isinstance(modules.get("decrypt_diagnostics", {}), dict) else {}
        out_dir = (p.get("out_dir") or "").strip()
        if out_dir:
            try:
                self.last_result_dir = Path(out_dir).expanduser().resolve()
            except Exception:
                self.last_result_dir = Path(out_dir)

        self._fill_tree(self.tree_protocols, [(x.get("protocol", ""), x.get("count", 0)) for x in p.get("protocols", [])])
        self._tree_detail_payloads[id(self.tree_protocols)] = [
            "协议: {protocol}\n数量: {count}".format(
                protocol=x.get("protocol", ""),
                count=x.get("count", 0),
            ).strip()
            for x in p.get("protocols", [])
        ]

        sec_rows = []
        sec_details = []
        for x in p.get("secrets", []):
            sec_rows.append((x.get("type", ""), wirehawk.compact_preview_text(str(x.get("value", "") or "")), x.get("src", ""), x.get("dst", ""), x.get("frame", ""), x.get("time", "")))
            sec_details.append(
                "\n".join(
                    [
                        f"类型: {x.get('type', '')}",
                        f"值: {x.get('value', '')}",
                        f"源IP: {x.get('src', '')}",
                        f"目标IP: {x.get('dst', '')}",
                        f"帧号: {x.get('frame', '')}",
                        f"时间: {x.get('time', '')}",
                    ]
                ).strip()
            )
        self._fill_tree(self.tree_secrets, sec_rows)
        self._tree_detail_payloads[id(self.tree_secrets)] = sec_details

        cmd_rows = []
        cmd_details = []
        for x in p.get("commands", []):
            cmd_rows.append((wirehawk.compact_preview_text(str(x.get("command", "") or "")), x.get("src", ""), x.get("dst", ""), x.get("stream", ""), x.get("frame", ""), x.get("time", "")))
            cmd_details.append(
                "\n".join(
                    [
                        f"命令: {x.get('command', '')}",
                        f"源IP: {x.get('src', '')}",
                        f"目标IP: {x.get('dst', '')}",
                        f"流: {x.get('stream', '')}",
                        f"帧号: {x.get('frame', '')}",
                        f"时间: {x.get('time', '')}",
                    ]
                ).strip()
            )
        self._fill_tree(self.tree_commands, cmd_rows)
        self._tree_detail_payloads[id(self.tree_commands)] = cmd_details

        ev_rows = []
        ev_details = []
        for x in p.get("events", []):
            ev_rows.append(
                (
                    x.get("frame", ""),
                    x.get("time", ""),
                    x.get("severity", ""),
                    x.get("protocol", ""),
                    x.get("category", ""),
                    x.get("src", ""),
                    x.get("dst", ""),
                    self._brief(x.get("summary", ""), 260),
                )
            )
            ev_details.append(
                "\n".join(
                    [
                        f"包序号: {x.get('frame', '')}",
                        f"时间: {x.get('time', '')}",
                        f"严重级别: {x.get('severity', '')}",
                        f"协议: {x.get('protocol', '')}",
                        f"类别: {x.get('category', '')}",
                        f"源IP: {x.get('src', '')}",
                        f"目标IP: {x.get('dst', '')}",
                        f"摘要: {x.get('summary', '')}",
                    ]
                ).strip()
            )
        self._fill_tree(self.tree_timeline, ev_rows)
        self._tree_detail_payloads[id(self.tree_timeline)] = ev_details

        url_rows = []
        url_details = []
        url_mod = (p.get("modules") or {}).get("url_analysis", {})
        if isinstance(url_mod, dict):
            for x in url_mod.get("samples", []):
                url_rows.append(
                    (
                        x.get("frame", ""),
                        x.get("time", ""),
                        x.get("protocol", ""),
                        x.get("src", ""),
                        x.get("dst", ""),
                        x.get("method", ""),
                        wirehawk.compact_preview_text(str(x.get("url", "") or "")),
                        wirehawk.compact_preview_text(str(x.get("url_decoded", "") or "")),
                    )
                )
                url_details.append(
                    "\n".join(
                        [
                            f"包序号: {x.get('frame', '')}",
                            f"时间: {x.get('time', '')}",
                            f"协议: {x.get('protocol', '')}",
                            f"源IP: {x.get('src', '')}",
                            f"目标IP: {x.get('dst', '')}",
                            f"方法: {x.get('method', '')}",
                            f"原始URL: {x.get('url', '')}",
                            f"解码URL: {x.get('url_decoded', '')}",
                        ]
                    ).strip()
                )
        self._fill_tree(self.tree_urls, url_rows)
        self._tree_detail_payloads[id(self.tree_urls)] = url_details

        path_rows = []
        path_details = []
        for x in p.get("attack_paths", []):
            tc = "; ".join([f"{k}({v})" for k, v in x.get("top_commands", [])[:4]])
            path_rows.append((x.get("src", ""), x.get("dst", ""), x.get("event_count", 0), x.get("command_count", 0), x.get("first_seen", ""), x.get("last_seen", ""), wirehawk.compact_preview_text(tc)))
            path_details.append(
                "\n".join(
                    [
                        f"源IP: {x.get('src', '')}",
                        f"目标IP: {x.get('dst', '')}",
                        f"事件数: {x.get('event_count', 0)}",
                        f"命令数: {x.get('command_count', 0)}",
                        f"首次出现: {x.get('first_seen', '')}",
                        f"最后出现: {x.get('last_seen', '')}",
                        "高频命令: " + "; ".join([f"{k}({v})" for k, v in x.get("top_commands", [])]),
                    ]
                ).strip()
            )
        self._fill_tree(self.tree_paths, path_rows)
        self._tree_detail_payloads[id(self.tree_paths)] = path_details

        export_ok = ", ".join([f"{x.get('protocol')}:{x.get('exported_count', 0)}" for x in p.get("exports", []) if x.get("status") == "ok"])
        if not export_ok:
            export_ok = "无"
        ov = [
            f"输入: {p.get('input_file', '')}",
            f"分析文件: {p.get('analysis_file', '')}",
            f"输出: {p.get('out_dir', '')}",
            f"敏感信息: {p.get('secret_count', 0)}",
            f"命令: {p.get('command_count', 0)}",
            f"事件: {p.get('event_count', 0)}",
            f"帧索引: {len(self._packet_detail_index)}",
            f"导出对象: {export_ok}",
            "提示: 双击含 frame 的行可打开对应流量包详情；Ctrl+F 可搜索当前界面。",
            "",
            "模块概览:",
        ]
        direct_flags: List[str] = []
        for sec in p.get("secrets", []):
            val = str((sec or {}).get("value", "") or "")
            for f in wirehawk.find_flag_wrappers(val):
                if f not in direct_flags:
                    direct_flags.append(f)

        answer_item = p.get("answer_mapping_item", {}) if isinstance(p.get("answer_mapping_item", {}), dict) else {}
        answer_preview = p.get("answer", {}) if isinstance(p.get("answer", {}), dict) else {}
        best_answer = ""
        best_source = ""
        best_conf = ""
        status = ""
        if answer_item:
            best_answer = str(answer_item.get("best_answer", "") or "").strip()
            status = str(answer_item.get("status", "") or "").strip()
            best_source = str(answer_item.get("best_source", "") or "").strip()
            best_conf = str(answer_item.get("best_confidence", "") or "").strip()
        elif answer_preview:
            best_answer = str(answer_preview.get("best_answer", "") or "").strip()
            best_source = str(answer_preview.get("best_source", "") or "").strip()
            best_conf = str(answer_preview.get("best_confidence", "") or "").strip()
            status = "summary"

        if direct_flags and best_answer and not wirehawk.contains_flag_wrapper(best_answer):
            best_answer = direct_flags[0]
            best_source = "secret:flag"
            if not best_conf:
                best_conf = "high"

        if best_answer:
            ov += [
                "",
                "最终答案:",
                f"- status={status or 'unknown'} source={best_source or '-'} confidence={best_conf or '-'}",
                f"- best_answer={best_answer}",
            ]
            if wirehawk.contains_flag_wrapper(best_answer):
                ov.append(f"- flag命中: {best_answer}")

        if (not best_answer) and direct_flags:
            ov += ["", "最终答案(直接命中):", f"- best_answer={direct_flags[0]}"]
        for k in sorted((p.get("modules") or {}).keys()):
            item = p["modules"].get(k) or {}
            if isinstance(item, dict) and "total_rows" in item:
                ov.append(f"- {k}: rows={item.get('total_rows')}")
        perf_mod = (p.get("modules") or {}).get("performance_mode", {})
        if isinstance(perf_mod, dict) and perf_mod:
            ov.append("")
            ov.append("性能模式:")
            ov.append(
                "- large_capture_mode={lm} threshold_mb={th} module_row_limit={ml} follow_row_limit={fl}".format(
                    lm=perf_mod.get("large_capture_mode", False),
                    th=perf_mod.get("large_capture_threshold_mb", 0),
                    ml=perf_mod.get("module_row_limit", 0),
                    fl=perf_mod.get("follow_row_limit", 0),
                )
            )
            ov.append(
                "- effective: generic_limit={gl} max_text_blobs={tb} max_text_chars={tc} max_findings={mf} export_objects={eo}".format(
                    gl=perf_mod.get("effective_generic_limit", 0),
                    tb=perf_mod.get("effective_max_text_blobs", 0),
                    tc=perf_mod.get("effective_max_text_chars", 0),
                    mf=perf_mod.get("effective_max_findings", 0),
                    eo=perf_mod.get("export_objects_enabled", True),
                )
            )
        smb_dec = (p.get("modules") or {}).get("smb_decrypt", {})
        if isinstance(smb_dec, dict):
            hint = smb_dec.get("decrypt_hint", "")
            if hint:
                ov.append("")
                ov.append("SMB 解密提示:")
                ov.append(f"- {hint}")
        smb3_mod = (p.get("modules") or {}).get("smb3_materials", {})
        if isinstance(smb3_mod, dict) and smb3_mod:
            ov.append("")
            ov.append("SMB3 解密材料:")
            ov.append(
                "- status={st} encrypted_rows={enc} streams={sc} plaintext_rows={pl}".format(
                    st=smb3_mod.get("status", ""),
                    enc=smb3_mod.get("encrypted_rows", 0),
                    sc=smb3_mod.get("encrypted_stream_count", 0),
                    pl=smb3_mod.get("plaintext_payload_rows", 0),
                )
            )
            avail = ", ".join([str(x) for x in smb3_mod.get("available_materials", []) if str(x).strip()]) or "无"
            missing = ", ".join([str(x) for x in smb3_mod.get("missing_materials", []) if str(x).strip()]) or "无"
            ov.append(f"- 可用: {avail}")
            ov.append(f"- 缺失: {missing}")
            for g in smb3_mod.get("guidance", [])[:3]:
                ov.append(f"- 建议: {g}")
        hc = (p.get("modules") or {}).get("hashcat", {})
        if isinstance(hc, dict):
            ov.append("")
            ov.append("Hashcat:")
            ov.append(
                f"- status={hc.get('status', '')} input_hashes={hc.get('input_hashes', 0)} cracked={hc.get('cracked_count', 0)}"
            )
            if hc.get("hint"):
                ov.append(f"- 提示: {hc.get('hint')}")
        sql_rule = (p.get("modules") or {}).get("sql_regex", {})
        if isinstance(sql_rule, dict):
            ov.append("")
            ov.append("SQL 正则:")
            ov.append(f"- configured={sql_rule.get('configured', False)} using_default={sql_rule.get('using_default', True)} valid={sql_rule.get('valid', True)}")
            if sql_rule.get("auto_fixed"):
                ov.append("- auto_fixed=True")
            ov.append(f"- pattern={wirehawk.short(str(sql_rule.get('pattern', '')), 220)}")
            if sql_rule.get("error"):
                ov.append(f"- error={sql_rule.get('error')}")
        pt = (p.get("modules") or {}).get("plaintext_detection", {})
        if isinstance(pt, dict):
            ov.append("")
            ov.append("明文检测:")
            ov.append(
                f"- configured={pt.get('configured_count', 0)} regex={pt.get('regex_rules', 0)} literal={pt.get('literal_rules', 0)} hits={pt.get('hits', 0)}"
            )
            ov.append(
                f"- high_confidence_hits={pt.get('high_confidence_hits', 0)} unique_streams={pt.get('unique_stream_count', 0)}"
            )
        udp_mod = (p.get("modules") or {}).get("udp_analysis", {})
        if isinstance(udp_mod, dict) and udp_mod:
            ov.append("")
            ov.append("UDP 分析:")
            ov.append(
                "- rows={rows} streams={sc} text_hits={th} suspicious_hits={sh}".format(
                    rows=udp_mod.get("total_rows", 0),
                    sc=udp_mod.get("stream_count", 0),
                    th=udp_mod.get("text_hit_count", 0),
                    sh=udp_mod.get("suspicious_text_hits", 0),
                )
            )
        udp_extract_mod = (p.get("modules") or {}).get("udp_extract", {})
        if isinstance(udp_extract_mod, dict) and udp_extract_mod:
            ov.append("")
            ov.append("UDP 数据提取:")
            ov.append(
                "- streams={sc} files={fc} total_bytes={tb}".format(
                    sc=udp_extract_mod.get("stream_count", 0),
                    fc=udp_extract_mod.get("file_count", 0),
                    tb=udp_extract_mod.get("total_bytes", 0),
                )
            )
            if udp_extract_mod.get("payload_dir"):
                ov.append(f"- payload_dir: {udp_extract_mod.get('payload_dir')}")
        ble_extract_mod = (p.get("modules") or {}).get("ble_extract", {})
        if isinstance(ble_extract_mod, dict) and ble_extract_mod:
            ov.append("")
            ov.append("BLE 数据提取:")
            ov.append(
                "- streams={sc} files={fc} total_bytes={tb}".format(
                    sc=ble_extract_mod.get("stream_count", 0),
                    fc=ble_extract_mod.get("file_count", 0),
                    tb=ble_extract_mod.get("total_bytes", 0),
                )
            )
            if ble_extract_mod.get("payload_dir"):
                ov.append(f"- payload_dir: {ble_extract_mod.get('payload_dir')}")
        infer = (p.get("modules") or {}).get("attack_inference", {})
        if isinstance(infer, dict):
            ov.append("")
            ov.append("攻击推断:")
            ov.append(f"- {infer.get('summary', '')}")
        traffic_exp = (p.get("modules") or {}).get("traffic_explanation", {})
        if isinstance(traffic_exp, dict):
            self._last_traffic_explain = traffic_exp
            if self.behavior_win is not None and self.behavior_win.winfo_exists():
                self._render_behavior_window(traffic_exp)
        else:
            self._last_traffic_explain = {}
            if self.behavior_win is not None and self.behavior_win.winfo_exists():
                self._render_behavior_window({})
        if isinstance(traffic_exp, dict) and traffic_exp:
            ov.append("")
            ov.append("WebShell 分析:")
            ov.append(
                "- explained={ex}/{tot} ({ratio}%) findings={fc} high_risk={hr}".format(
                    ex=traffic_exp.get("explained_events", 0),
                    tot=traffic_exp.get("total_events", 0),
                    ratio=traffic_exp.get("explained_ratio", 0),
                    fc=traffic_exp.get("finding_count", 0),
                    hr=traffic_exp.get("high_risk_findings", 0),
                )
            )
        if webshell_mod or winrm_mod:
            ov.append("")
            ov.append("WebShell/WinRM 解密诊断:")
            if webshell_mod:
                ov.append(
                    "- webshell: suspects={sc} behinder_unified={bu} coverage={cv}".format(
                        sc=webshell_mod.get("suspect_count", 0),
                        bu=webshell_mod.get("behinder_unified", False),
                        cv=self._brief(json.dumps(webshell_mod.get("behinder_coverage", {}), ensure_ascii=False), 120),
                    )
                )
            if winrm_mod:
                ov.append(
                    "- winrm: messages={m} encrypted={e} decrypted={d}".format(
                        m=winrm_mod.get("messages", 0),
                        e=winrm_mod.get("encrypted_frames", 0),
                        d=winrm_mod.get("decrypted_frames", 0),
                    )
                )
                hint = str(winrm_mod.get("decrypt_hint", "") or "").strip()
                if hint:
                    ov.append(f"  hint: {self._brief(hint, 220)}")
                winrm_diag = winrm_mod.get("decrypt_diagnosis", {}) if isinstance(winrm_mod.get("decrypt_diagnosis", {}), dict) else {}
                rc = winrm_diag.get("root_causes", []) if isinstance(winrm_diag.get("root_causes", []), list) else []
                for cause in rc[:3]:
                    ov.append(f"  cause: {self._brief(str(cause or ''), 220)}")
            if decrypt_diag_mod:
                ov.append(f"  decrypt_diagnostics.version={decrypt_diag_mod.get('version', '')}")
        sqli_dec_mod = (p.get("modules") or {}).get("http_sqli_decode", {})
        if isinstance(sqli_dec_mod, dict) and int(sqli_dec_mod.get("hits", 0) or 0) > 0:
            eq_hits = int(sqli_dec_mod.get("exact_eq_hits", sqli_dec_mod.get("hits", 0)) or 0)
            range_hits = int(sqli_dec_mod.get("range_probe_hits", 0) or 0)
            ov.append("")
            ov.append("HTTP SQL盲注解码:")
            ov.append(
                "- hits={hits} eq={eq} range={rng} positions={pos} prefix={prefix}".format(
                    hits=sqli_dec_mod.get("hits", 0),
                    eq=eq_hits,
                    rng=range_hits,
                    pos=sqli_dec_mod.get("positions_decoded", 0),
                    prefix=self._brief(sqli_dec_mod.get("reconstructed_prefix", ""), 80),
                )
            )
        smb = p.get("smb_analysis", {}) if isinstance(p.get("smb_analysis", {}), dict) else {}
        ntlm = p.get("ntlm_analysis", {}) if isinstance(p.get("ntlm_analysis", {}), dict) else {}
        smb_lines: List[str] = ["SMB / NTLM 分析", ""]
        if smb:
            dec = smb.get("decrypt", {}) if isinstance(smb.get("decrypt", {}), dict) else {}
            smb3 = smb.get("smb3_materials", {}) if isinstance(smb.get("smb3_materials", {}), dict) else {}
            smb_lines.append(f"SMB 行数: {smb.get('total_rows', 0)}")
            smb_lines.append(
                f"解密: encrypted_rows={dec.get('encrypted_rows', 0)} plaintext_rows={dec.get('plaintext_payload_rows', 0)} carved={dec.get('carved_payload_count', 0)}"
            )
            if smb3:
                smb_lines.append(
                    "SMB3材料: status={st} encrypted_streams={sc} session_keys={sk} kerberos_rows={kr} ntlm_hash={nh} cracked={cr}".format(
                        st=smb3.get("status", ""),
                        sc=smb3.get("encrypted_stream_count", 0),
                        sk=smb3.get("session_key_material_count", 0),
                        kr=smb3.get("kerberos_rows", 0),
                        nh=smb3.get("ntlm_hash_count", 0),
                        cr=smb3.get("hashcat_cracked_count", 0),
                    )
                )
                avail = ", ".join([str(x) for x in smb3.get("available_materials", []) if str(x).strip()])
                missing = ", ".join([str(x) for x in smb3.get("missing_materials", []) if str(x).strip()])
                if avail:
                    smb_lines.append(f"- 可用材料: {avail}")
                if missing:
                    smb_lines.append(f"- 缺失材料: {missing}")
                for g in smb3.get("guidance", [])[:4]:
                    smb_lines.append(f"- 建议: {g}")
            smb_lines.append(f"NTLM: auth={smb.get('ntlm', {}).get('auth_count', 0)} hash_candidates={smb.get('ntlm', {}).get('hash_candidates', 0)} cracked={smb.get('ntlm', {}).get('cracked_count', 0)}")
            msg_types = smb.get("ntlm_message_types", [])
            if msg_types:
                smb_lines.append("- NTLM 消息类型计数: " + ", ".join([f"type{t}({c})" for t, c in msg_types[:6]]))
            if dec.get("hint"):
                smb_lines += ["", "解密提示:", f"- {dec.get('hint')}"]
            sens = smb.get("sensitive_filenames", [])
            if sens:
                smb_lines += ["", "敏感文件名:"]
                for x in sens[:20]:
                    smb_lines.append(f"- {x}")
            server_ch = smb.get("server_challenges", [])
            if server_ch:
                smb_lines += ["", "Server Challenge 样例:"]
                for x in server_ch[:12]:
                    smb_lines.append(
                        f"- frame={x.get('frame', '')} stream={x.get('stream', '')} {x.get('src', '')}->{x.get('dst', '')} challenge={x.get('challenge', '')}"
                    )
            t3 = smb.get("type3_details", [])
            if t3:
                smb_lines += ["", "Type3 认证细节(含偏移):"]
                for x in t3[:12]:
                    smb_lines.append(
                        "- frame={frame} user={domain}\\{username} host={host} NT(len/off)={nt_len}/{nt_off} domain(len/off)={d_len}/{d_off} user(len/off)={u_len}/{u_off} challenge={challenge} ntproof={ntproof}".format(
                            frame=x.get("frame", ""),
                            domain=x.get("domain", ""),
                            username=x.get("username", ""),
                            host=x.get("hostname", ""),
                            nt_len=x.get("ntlm_length", 0),
                            nt_off=x.get("ntlm_offset", 0),
                            d_len=x.get("domain_length", 0),
                            d_off=x.get("domain_offset", 0),
                            u_len=x.get("username_length", 0),
                            u_off=x.get("username_offset", 0),
                            challenge=x.get("challenge", ""),
                            ntproof=x.get("ntproofstr", ""),
                        )
                    )
            dom_hints = smb.get("domain_hints", [])
            if dom_hints:
                smb_lines += ["", "识别域名/主机线索:"]
                for x, c in dom_hints[:20]:
                    smb_lines.append(f"- {x} ({c})")
            kw_hits = smb.get("keyword_hits", [])
            if kw_hits:
                smb_lines += ["", "SMB 关键词命中:"]
                for x in kw_hits[:20]:
                    smb_lines.append(
                        f"- frame={x.get('frame', '')} kw={x.get('keyword', '')} {x.get('src', '')}->{x.get('dst', '')} | {wirehawk.short(x.get('context', ''), 180)}"
                    )
            if smb.get("trace_file"):
                smb_lines += ["", f"详细追踪文件: {smb.get('trace_file')}"]
        else:
            smb_lines.append("summary 中未包含 smb_analysis 模块。")

        if ntlm:
            smb_lines += [
                "",
                "NTLM 详情:",
                f"- auth_count={ntlm.get('auth_count', 0)}",
                f"- hash_candidates={ntlm.get('hash_candidates', 0)}",
                f"- cracked_count={ntlm.get('cracked_count', 0)}",
            ]
            if ntlm.get("hint"):
                smb_lines.append(f"- 提示={ntlm.get('hint')}")
            cracked = ntlm.get("cracked_samples", [])
            if cracked:
                smb_lines += ["", "已破解凭据:"]
                for x in cracked[:15]:
                    smb_lines.append(f"- {x.get('user', '')} : {x.get('password', '')} (frame={x.get('frame', '')})")
            hash_samples = ntlm.get("hash_samples", [])
            if hash_samples:
                smb_lines += ["", "SMB/NTLM 解密候选明细:"]
                for x in hash_samples[:8]:
                    smb_lines += [
                        "-" * 80,
                        f"frame={x.get('frame', '')} stream={x.get('stream', '')} {x.get('src', '')} -> {x.get('dst', '')}",
                        f"user/domain: {x.get('username', '')} / {x.get('domain', '')}",
                        f"server challenge: {x.get('challenge', '')}",
                    ]
                    resp = x.get("response", "")
                    if resp:
                        smb_lines.append(f"ntproofstr: {resp[:32]}")
                    sess = x.get("session_key", "")
                    if sess:
                        smb_lines.append(f"encrypted session key: {sess}")
                    hc_line = x.get("hashcat_ntlmv2_5600", "") or x.get("hashcat_ntlmv2", "")
                    smb_lines.append(f"hashcat: {hc_line}")
                smb_lines.append("-" * 80)
        self._set_text(self.txt_smb, "\n".join(smb_lines))

        modules = p.get("modules", {}) if isinstance(p.get("modules", {}), dict) else {}
        self._update_protocol_group_stats(modules)
        http_mod = modules.get("http", {}) if isinstance(modules.get("http", {}), dict) else {}
        http_sqli_decode = modules.get("http_sqli_decode", {}) if isinstance(modules.get("http_sqli_decode", {}), dict) else {}
        http_creds = modules.get("http_credentials", {}) if isinstance(modules.get("http_credentials", {}), dict) else {}
        sqli_http = modules.get("sqli_http", {}) if isinstance(modules.get("sqli_http", {}), dict) else {}
        http_clusters = modules.get("http_suspicious_clusters", {}) if isinstance(modules.get("http_suspicious_clusters", {}), dict) else {}
        dns_mod = modules.get("dns", {}) if isinstance(modules.get("dns", {}), dict) else {}
        dns_tunnel_mod = modules.get("dns_tunnel_decode", {}) if isinstance(modules.get("dns_tunnel_decode", {}), dict) else {}
        dns_qr_mod = modules.get("dns_qr_decode", {}) if isinstance(modules.get("dns_qr_decode", {}), dict) else {}
        dns_hex_mod = modules.get("dns_hex_tunnel", {}) if isinstance(modules.get("dns_hex_tunnel", {}), dict) else {}
        tls_mod = modules.get("tls", {}) if isinstance(modules.get("tls", {}), dict) else {}
        tls_dec_mod = modules.get("tls_decrypt", {}) if isinstance(modules.get("tls_decrypt", {}), dict) else {}
        rdp_tls_mod = modules.get("rdp_tls", {}) if isinstance(modules.get("rdp_tls", {}), dict) else {}
        tcp_conv = modules.get("tcp_conversations", {}) if isinstance(modules.get("tcp_conversations", {}), dict) else {}
        tcp_noise = modules.get("tcp_flow_noise", {}) if isinstance(modules.get("tcp_flow_noise", {}), dict) else {}
        tcp_reassembly = modules.get("tcp_stream_reassembly", {}) if isinstance(modules.get("tcp_stream_reassembly", {}), dict) else {}
        udp_conv = modules.get("udp_conversations", {}) if isinstance(modules.get("udp_conversations", {}), dict) else {}
        udp_noise = modules.get("udp_flow_noise", {}) if isinstance(modules.get("udp_flow_noise", {}), dict) else {}
        udp_analysis = modules.get("udp_analysis", {}) if isinstance(modules.get("udp_analysis", {}), dict) else {}
        udp_extract = modules.get("udp_extract", {}) if isinstance(modules.get("udp_extract", {}), dict) else {}
        ble_extract = modules.get("ble_extract", {}) if isinstance(modules.get("ble_extract", {}), dict) else {}
        hex_recovery = modules.get("hex_recovery", {}) if isinstance(modules.get("hex_recovery", {}), dict) else {}
        dns_tunnel = modules.get("dns_tunnel_decode", {}) if isinstance(modules.get("dns_tunnel_decode", {}), dict) else {}
        modbus_semantic = modules.get("modbus_semantic", {}) if isinstance(modules.get("modbus_semantic", {}), dict) else {}
        plaintext_mod = modules.get("plaintext_detection", {}) if isinstance(modules.get("plaintext_detection", {}), dict) else {}
        sql_rule_mod = modules.get("sql_regex", {}) if isinstance(modules.get("sql_regex", {}), dict) else {}
        attack_infer_mod = modules.get("attack_inference", {}) if isinstance(modules.get("attack_inference", {}), dict) else {}
        traffic_explain_mod = modules.get("traffic_explanation", {}) if isinstance(modules.get("traffic_explanation", {}), dict) else {}
        can_uds_mod = modules.get("can_uds", {}) if isinstance(modules.get("can_uds", {}), dict) else {}
        can_ascii_mod = modules.get("can_ascii", {}) if isinstance(modules.get("can_ascii", {}), dict) else {}
        bt_mod = modules.get("bluetooth", {}) if isinstance(modules.get("bluetooth", {}), dict) else {}
        wlan_mod = modules.get("wlan", {}) if isinstance(modules.get("wlan", {}), dict) else {}
        km_mod = modules.get("keyboard_mouse", {}) if isinstance(modules.get("keyboard_mouse", {}), dict) else {}
        ftp_mod = modules.get("ftp", {}) if isinstance(modules.get("ftp", {}), dict) else {}
        ssh_mod = modules.get("ssh", {}) if isinstance(modules.get("ssh", {}), dict) else {}
        kerberos_mod = modules.get("kerberos", {}) if isinstance(modules.get("kerberos", {}), dict) else {}
        telnet_mod = modules.get("telnet", {}) if isinstance(modules.get("telnet", {}), dict) else {}
        mail_mod = modules.get("mail", {}) if isinstance(modules.get("mail", {}), dict) else {}
        redis_mod = modules.get("redis", {}) if isinstance(modules.get("redis", {}), dict) else {}
        mysql_mod = modules.get("mysql", {}) if isinstance(modules.get("mysql", {}), dict) else {}
        mqtt_mod = modules.get("mqtt", {}) if isinstance(modules.get("mqtt", {}), dict) else {}
        mms_mod = modules.get("ics_mms", {}) if isinstance(modules.get("ics_mms", {}), dict) else {}
        s7_mod = modules.get("ics_s7comm", {}) if isinstance(modules.get("ics_s7comm", {}), dict) else {}
        goose_mod = modules.get("ics_goose", {}) if isinstance(modules.get("ics_goose", {}), dict) else {}
        iec_mod = modules.get("ics_iec60870", {}) if isinstance(modules.get("ics_iec60870", {}), dict) else {}
        omron_mod = modules.get("ics_omron", {}) if isinstance(modules.get("ics_omron", {}), dict) else {}
        mobile_mod = modules.get("mobile_4g5g", {}) if isinstance(modules.get("mobile_4g5g", {}), dict) else {}
        arp_mod = modules.get("arp", {}) if isinstance(modules.get("arp", {}), dict) else {}
        icmp_mod = modules.get("icmp", {}) if isinstance(modules.get("icmp", {}), dict) else {}
        scsi_mod = modules.get("scsi", {}) if isinstance(modules.get("scsi", {}), dict) else {}
        ipid_mod = modules.get("ipid", {}) if isinstance(modules.get("ipid", {}), dict) else {}
        flag_quality_mod = modules.get("flag_quality_filter", {}) if isinstance(modules.get("flag_quality_filter", {}), dict) else {}

        ov.append("")
        ov.append("核心分析汇总:")
        if http_mod:
            ov.append(
                "- HTTP: rows={rows} methods={mc} suspicious_clusters={sc} creds={creds}".format(
                    rows=http_mod.get("total_rows", 0),
                    mc=len(http_mod.get("methods", [])),
                    sc=http_clusters.get("cluster_count", 0),
                    creds=http_creds.get("extracted_count", 0),
                )
            )
        if dns_mod or dns_tunnel_mod or dns_qr_mod or dns_hex_mod:
            ov.append(
                "- DNS: rows={rows} tunnel_decoded={td} qr_decoded={qd} hex_streams={hs} carved={hc} flag_candidates={hf}".format(
                    rows=dns_mod.get("total_rows", 0),
                    td=dns_tunnel_mod.get("decoded_candidate_count", 0),
                    qd=dns_qr_mod.get("decoded_candidate_count", 0),
                    hs=dns_hex_mod.get("stream_count", 0),
                    hc=dns_hex_mod.get("carved_file_count", 0),
                    hf=dns_hex_mod.get("flag_candidate_count", 0),
                )
            )
        if tls_mod or tls_dec_mod:
            ov.append(
                "- TLS: rows={rows} sni={sni} decrypted_apps={apps}".format(
                    rows=tls_mod.get("total_rows", 0),
                    sni=len(tls_mod.get("top_sni", [])),
                    apps=len(tls_dec_mod.get("decrypted_app_protocols", [])),
                )
            )
        if tcp_noise or tcp_reassembly:
            ov.append(
                "- TCP: rows={rows} noisy_streams={ns} artifacts={ac}".format(
                    rows=tcp_noise.get("total_rows", 0),
                    ns=len(tcp_noise.get("top_noisy_streams", [])),
                    ac=tcp_reassembly.get("artifact_count", 0),
                )
            )
        if udp_analysis or udp_extract:
            ov.append(
                "- UDP: rows={rows} text_hits={th} extracted_files={fc}".format(
                    rows=udp_analysis.get("total_rows", 0),
                    th=udp_analysis.get("text_hit_count", 0),
                    fc=udp_extract.get("file_count", 0),
                )
            )
        if bt_mod or ble_extract:
            ov.append(
                "- BLE: rows={rows} text_hits={th} extracted_files={fc}".format(
                    rows=bt_mod.get("total_rows", 0),
                    th=len(bt_mod.get("text_hits", [])),
                    fc=ble_extract.get("file_count", 0),
                )
            )
        if wlan_mod:
            ov.append(f"- WLAN: rows={wlan_mod.get('total_rows', 0)} handshake_candidate={wlan_mod.get('handshake_candidate', False)}")
        rdp_overview = p.get("rdp_analysis", {}) if isinstance(p.get("rdp_analysis", {}), dict) else {}
        if smb or ntlm:
            ov.append(
                "- SMB/NTLM: smb_rows={sr} auth={auth} hashes={hc} cracked={cr}".format(
                    sr=smb.get("total_rows", 0),
                    auth=ntlm.get("auth_count", 0),
                    hc=ntlm.get("hash_candidates", 0),
                    cr=ntlm.get("cracked_count", 0),
                )
            )
        if rdp_overview:
            ov.append(
                "- RDP: rows={rows} typed_keys={tk} password_candidates={pc}".format(
                    rows=rdp_overview.get("total_rows", 0),
                    tk=rdp_overview.get("typed_key_count", 0),
                    pc=len(rdp_overview.get("password_candidates", [])),
                )
            )
        if can_uds_mod:
            ov.append(
                "- CAN/UDS: messages={mc} req={req} resp={resp}".format(
                    mc=can_uds_mod.get("session_message_count", 0),
                    req=can_uds_mod.get("request_id", ""),
                    resp=can_uds_mod.get("response_id", ""),
                )
            )
        if mysql_mod or redis_mod or ftp_mod or ssh_mod or kerberos_mod or telnet_mod or mail_mod:
            ov.append(
                "- 数据库/远程协议: mysql={my} redis={redis} ftp={ftp} ssh={ssh} kerberos={krb} telnet={tel} mail={mail}".format(
                    my=mysql_mod.get("total_rows", 0),
                    redis=redis_mod.get("total_rows", 0),
                    ftp=ftp_mod.get("total_rows", 0),
                    ssh=ssh_mod.get("total_rows", 0),
                    krb=kerberos_mod.get("total_rows", 0),
                    tel=telnet_mod.get("total_rows", 0),
                    mail=mail_mod.get("smtp_total_rows", 0) + mail_mod.get("pop_total_rows", 0) + mail_mod.get("imap_total_rows", 0),
                )
            )
        if modbus_semantic or mqtt_mod or mms_mod or s7_mod or goose_mod or iec_mod or omron_mod:
            ov.append(
                "- 工控: modbus_write={mw} mqtt={mqtt} mms={mms} s7={s7} goose={goose} iec60870={iec} omron={om}".format(
                    mw=modbus_semantic.get("write_request_count", 0),
                    mqtt=mqtt_mod.get("total_rows", 0),
                    mms=mms_mod.get("total_rows", 0),
                    s7=s7_mod.get("total_rows", 0),
                    goose=goose_mod.get("total_rows", 0),
                    iec=iec_mod.get("total_rows", 0),
                    om=omron_mod.get("total_rows", 0),
                )
            )
        if mobile_mod or arp_mod or icmp_mod or scsi_mod or ipid_mod:
            ov.append(
                "- 4G5G/其他: mobile={mob} arp_spoof={arp} icmp_sus={icmp} scsi={scsi} ipid_predictable={ipid}".format(
                    mob=mobile_mod.get("total_rows", 0),
                    arp=len(arp_mod.get("spoof_candidates", [])),
                    icmp=icmp_mod.get("suspicious_payload_count", 0),
                    scsi=scsi_mod.get("total_rows", 0),
                    ipid=len(ipid_mod.get("predictable_sources", [])),
                )
            )
        if int(flag_quality_mod.get("filtered_count", 0) or 0) > 0:
            ov.append(
                "- Flag质量过滤: filtered_css_like_flags={fc}".format(
                    fc=flag_quality_mod.get("filtered_count", 0),
                )
            )
        if traffic_exp:
            ov.append("")
            ov.append("高风险摘要:")
            for x in traffic_exp.get("findings", [])[:8]:
                ov.append(
                    "- [{risk}] {behavior} {src}->{dst} indicators={ind}".format(
                        risk=str(x.get("risk_level", "")).upper(),
                        behavior=self._behavior_kind_label(x),
                        src=x.get("src", ""),
                        dst=x.get("dst", ""),
                        ind=x.get("unique_indicator_count", 0),
                    )
                )
        self._set_text(self.txt_overview, "\n".join(ov))

        can_lines: List[str] = ["CAN/UDS 协议分析", ""]
        if can_uds_mod:
            can_lines.append("UDS 会话概览:")
            can_lines.append(
                "- request_id={req} response_id={resp} messages={mc} isotp_frames={ic}".format(
                    req=can_uds_mod.get("request_id", ""),
                    resp=can_uds_mod.get("response_id", ""),
                    mc=can_uds_mod.get("session_message_count", 0),
                    ic=can_uds_mod.get("isotp_frames", 0),
                )
            )
            can_lines.append(
                "- start={st} end={ed} negative_response_count={nr}".format(
                    st=can_uds_mod.get("session_start", ""),
                    ed=can_uds_mod.get("session_end", ""),
                    nr=can_uds_mod.get("negative_response_count", 0),
                )
            )
            did = str(can_uds_mod.get("did_f190_ascii", "") or "").strip()
            if did:
                can_lines.append(f"- DID F190: {did}")
            seed = str(can_uds_mod.get("security_seed", "") or "").strip()
            if seed:
                can_lines.append(f"- Security Seed: {seed}")
            key = str(can_uds_mod.get("security_key", "") or "").strip()
            if key:
                can_lines.append(f"- Security Key: {key}")
            dtc = int(can_uds_mod.get("dtc_count", -1) or -1)
            if dtc >= 0:
                can_lines.append(f"- DTC count: {dtc}")
            did_samples = can_uds_mod.get("did_samples", [])
            if did_samples:
                can_lines += ["", "DID 样例:"]
                for x in did_samples[:20]:
                    can_lines.append(
                        "- [{time}] frame={frame} did={did} ascii={asc} hex={hx}".format(
                            time=x.get("time", ""),
                            frame=x.get("frame", ""),
                            did=x.get("did", ""),
                            asc=wirehawk.short(str(x.get("ascii", "")), 120),
                            hx=wirehawk.short(str(x.get("data_hex", "")), 140),
                        )
                    )
            sess = can_uds_mod.get("session_messages", [])
            if sess:
                can_lines += ["", "会话消息样例:"]
                for x in sess[:40]:
                    can_lines.append(
                        "- [{time}] frame={frame} id={cid} {svc} {summary}".format(
                            time=x.get("time", ""),
                            frame=x.get("frame", ""),
                            cid=x.get("can_id", ""),
                            svc=x.get("service", ""),
                            summary=wirehawk.short(str(x.get("summary", "")), 180),
                        )
                    )
        else:
            can_lines.append("summary 中未包含 can_uds 模块。")
            if bt_mod and int(bt_mod.get("total_rows", 0) or 0) > 0:
                can_lines.append("当前输入属于 BLE 抓包（检测到 bluetooth/btle 数据），并非 CAN/UDS 诊断日志。")
                can_lines.append("如需 UDS 诊断结果，请选择 can.asc（或包含 CAN 帧的抓包）。")
        if can_ascii_mod:
            can_lines += ["", "CAN ASCII 提示:"]
            merged_hint = str(can_ascii_mod.get("merged_hint", "") or "").strip()
            if merged_hint:
                can_lines.append(f"- merged_hint: {merged_hint}")
            top_ids = can_ascii_mod.get("top_ids", [])
            if top_ids:
                can_lines.append("- top_ids: " + ", ".join([f"{cid}({cnt})" for cid, cnt in top_ids[:12]]))
            ascii_samples = can_ascii_mod.get("ascii_samples", [])
            if ascii_samples:
                can_lines.append("- ASCII 样例:")
                for x in ascii_samples[:20]:
                    can_lines.append(
                        "- [{time}] frame={frame} id={cid} text={txt}".format(
                            time=x.get("time", ""),
                            frame=x.get("frame", ""),
                            cid=x.get("can_id", ""),
                            txt=wirehawk.short(str(x.get("text", "")), 120),
                        )
                    )
        self._set_text(self.txt_canuds, "\n".join(can_lines))

        km_lines: List[str] = ["键鼠流量分析", ""]
        if km_mod:
            km_lines.append(f"- mode={km_mod.get('mode_label', km_mod.get('mode', ''))}")
            km_lines.append(f"- raw_line_count={km_mod.get('raw_line_count', 0)} event_count={km_mod.get('event_count', 0)}")
            stats = km_mod.get("stats", {})
            if isinstance(stats, dict) and stats:
                stat_parts = [f"{k}={v}" for k, v in stats.items()]
                km_lines.append("- stats: " + ", ".join(stat_parts[:12]))
            analysis_text = str(km_mod.get("analysis_text", "") or "").strip()
            if analysis_text:
                km_lines = [self._segment_text_blocks(analysis_text, width=100)]
            rebuilt = str(km_mod.get("rebuilt_text", "") or "").strip()
            track_summary = str(km_mod.get("track_summary", "") or "").strip()
            if track_summary:
                self._last_km_track_summary = track_summary
            else:
                self._last_km_track_summary = ""
            points = km_mod.get("track_points", [])
            if isinstance(points, list) and points:
                self._last_km_points = points[:1000]
            else:
                self._last_km_points = []
            events = km_mod.get("events", [])
            if not analysis_text and isinstance(events, list) and events:
                km_lines += ["", "事件样例:"]
                for x in events[:80]:
                    km_lines.append(f"- {self._segment_text_blocks(str(x), width=96)}")
            if not analysis_text and rebuilt:
                km_lines += ["", "重建文本:", self._segment_text_blocks(rebuilt, width=100)]
        else:
            km_lines.append("summary 中未包含 keyboard_mouse 模块。")
            self._last_km_points = []
            self._last_km_track_summary = ""
        self._set_text(self.txt_km, "\n".join(km_lines))
        self._render_km_track_canvas()

        ble_lines: List[str] = ["BLE 协议分析", ""]
        if bt_mod and int(bt_mod.get("total_rows", 0) or 0) > 0:
            ble_lines.append("BLE 概览:")
            ble_lines.append(f"- total_rows={bt_mod.get('total_rows', 0)}")
            l2cap_cid = bt_mod.get("l2cap_cid", [])
            if l2cap_cid:
                ble_lines.append("- L2CAP CID: " + ", ".join([f"{cid}({cnt})" for cid, cnt in l2cap_cid[:12]]))
            l2cap_psm = bt_mod.get("l2cap_psm", [])
            if l2cap_psm:
                ble_lines.append("- L2CAP PSM: " + ", ".join([f"{psm}({cnt})" for psm, cnt in l2cap_psm[:12]]))
            att_opcode = bt_mod.get("att_opcode", [])
            if att_opcode:
                ble_lines.append("- ATT opcode: " + ", ".join([f"{op}({cnt})" for op, cnt in att_opcode[:16]]))
            att_handles = bt_mod.get("att_handles", [])
            if att_handles:
                ble_lines.append("- ATT handle: " + ", ".join([f"{h}({cnt})" for h, cnt in att_handles[:16]]))
            service_uuid16 = bt_mod.get("service_uuid16", [])
            if service_uuid16:
                ble_lines.append("- Service UUID16: " + ", ".join([f"{u}({cnt})" for u, cnt in service_uuid16[:12]]))
            char_uuid16 = bt_mod.get("characteristic_uuid16", [])
            if char_uuid16:
                ble_lines.append("- Char UUID16: " + ", ".join([f"{u}({cnt})" for u, cnt in char_uuid16[:12]]))
            text_hits = bt_mod.get("text_hits", [])
            if text_hits:
                ble_lines += ["", "可疑文本命中:"]
                for x in text_hits[:25]:
                    ble_lines.append(
                        "- [{time}] frame={frame} cid={cid} opcode={op} handle={handle} text={txt}".format(
                            time=x.get("time", ""),
                            frame=x.get("frame", ""),
                            cid=x.get("cid", ""),
                            op=x.get("opcode", ""),
                            handle=x.get("handle", ""),
                            txt=wirehawk.short(str(x.get("text", "")), 180),
                        )
                    )
            att_samples = bt_mod.get("att_samples", [])
            if att_samples:
                ble_lines += ["", "ATT 样例:"]
                for x in att_samples[:30]:
                    ble_lines.append(
                        "- [{time}] frame={frame} cid={cid} op={op} method={m} handle={h} svc={svc} chr={chr} uuid={uuid} len={ln} text={txt}".format(
                            time=x.get("time", ""),
                            frame=x.get("frame", ""),
                            cid=x.get("cid", ""),
                            op=x.get("opcode", ""),
                            m=x.get("method", ""),
                            h=x.get("handle", ""),
                            svc=x.get("service_uuid16", ""),
                            chr=x.get("characteristic_uuid16", ""),
                            uuid=x.get("uuid16", ""),
                            ln=x.get("value_len", 0),
                            txt=wirehawk.short(str(x.get("text_preview", "")), 120),
                        )
                    )
            ble_lines += ["", "BLE 数据提取:"]
            ble_lines.append(
                "- streams={sc} files={fc} total_bytes={tb}".format(
                    sc=ble_extract.get("stream_count", 0),
                    fc=ble_extract.get("file_count", 0),
                    tb=ble_extract.get("total_bytes", 0),
                )
            )
            if ble_extract.get("payload_dir"):
                ble_lines.append(f"- payload_dir: {ble_extract.get('payload_dir')}")
            ble_files = ble_extract.get("files", [])
            if ble_files:
                ble_lines.append("- 提取文件样例:")
                for x in ble_files[:25]:
                    ble_lines.append(
                        "- frame={frame} cid={cid} handle={hdl} op={op} svc={svc} chr={chr} bytes={bytes} ext={ext} method={method} file={fp}".format(
                            frame=x.get("first_frame", ""),
                            cid=x.get("cid", ""),
                            hdl=x.get("handle", ""),
                            op=x.get("opcode", ""),
                            svc=x.get("service_uuid16", ""),
                            chr=x.get("characteristic_uuid16", ""),
                            bytes=x.get("bytes", 0),
                            ext=x.get("detected_ext", ""),
                            method=x.get("reassembly_method", ""),
                            fp=wirehawk.short(str(x.get("path", "")), 180),
                        )
                    )
            else:
                ble_lines.append("- 未提取到有效负载文件（可能当前 ATT Value 为空或长度过短）。")
        else:
            ble_lines.append("summary 中未包含 bluetooth 模块，或当前抓包不含 BLE 协议数据。")
        self._set_text(self.txt_ble, "\n".join(ble_lines))

        http_lines: List[str] = ["HTTP 协议分析", ""]
        if http_mod:
            http_lines.append("HTTP 概览:")
            http_lines.append(f"- total_rows={http_mod.get('total_rows', 0)}")
            methods = http_mod.get("methods", [])
            if methods:
                method_line = ", ".join([f"{m}({c})" for m, c in methods[:12]])
                http_lines.append(f"- methods: {method_line}")
            status_codes = http_mod.get("status_codes", [])
            if status_codes:
                status_line = ", ".join([f"{code}({cnt})" for code, cnt in status_codes[:12]])
                http_lines.append(f"- status_codes: {status_line}")
            packet_samples = http_mod.get("packet_samples", [])
            if packet_samples:
                http_lines.append("- 包顺序号(frame.number)样例:")
                for x in packet_samples[:20]:
                    uri_raw = str(x.get("uri", "") or "")
                    uri_dec = str(x.get("uri_decoded", "") or "")
                    if not uri_dec and uri_raw:
                        try:
                            uri_dec = urllib.parse.unquote_plus(uri_raw)
                        except Exception:
                            uri_dec = uri_raw
                    uri_show = self._brief(uri_raw, 160)
                    uri_dec_show = self._brief(uri_dec, 180)
                    http_lines.append(
                        "- frame={frame} stream={stream} {src}->{dst} {method} {status} {uri}".format(
                            frame=x.get("frame", ""),
                            stream=x.get("stream", ""),
                            src=x.get("src", ""),
                            dst=x.get("dst", ""),
                            method=x.get("method", ""),
                            status=x.get("status", ""),
                            uri=uri_show,
                        )
                    )
                    if uri_dec_show and uri_dec_show != uri_show:
                        http_lines.append(f"  解码URI: {uri_dec_show}")
        else:
            http_lines.append("HTTP 概览: summary 中未包含 http 模块。")

        if http_sqli_decode and int(http_sqli_decode.get("hits", 0) or 0) > 0:
            eq_hits = int(http_sqli_decode.get("exact_eq_hits", http_sqli_decode.get("hits", 0)) or 0)
            range_hits = int(http_sqli_decode.get("range_probe_hits", 0) or 0)
            http_lines += ["", "HTTP SQL盲注语句解码:"]
            http_lines.append(
                "- hits={hits} eq={eq} range={rng} positions_decoded={pos} table={table} expr={expr}".format(
                    hits=http_sqli_decode.get("hits", 0),
                    eq=eq_hits,
                    rng=range_hits,
                    pos=http_sqli_decode.get("positions_decoded", 0),
                    table=self._brief(http_sqli_decode.get("table", ""), 80),
                    expr=self._brief(http_sqli_decode.get("select_expr", ""), 100),
                )
            )
            prefix = str(http_sqli_decode.get("reconstructed_prefix", "") or "").strip()
            if prefix:
                http_lines.append(f"- 重建前缀: {self._brief(prefix, 180)}")
            pos_rows = http_sqli_decode.get("position_samples", [])
            if pos_rows:
                http_lines.append("- 位置解码(前20):")
                for x in pos_rows[:20]:
                    http_lines.append(
                        "  - pos={pos} ascii={asc} char={ch} votes={v} frame={f}".format(
                            pos=x.get("position", 0),
                            asc=x.get("ascii", 0),
                            ch=x.get("char", ""),
                            v=x.get("votes", 0),
                            f=x.get("frame", ""),
                        )
                    )
            elif range_hits > 0:
                http_lines.append("- 当前命中主要为范围探测(>,<,>=,<=)，未形成可直接重建的字符位。")
            op_rows = http_sqli_decode.get("operator_breakdown", [])
            if op_rows:
                brief_ops = ", ".join([f"{op}:{cnt}" for op, cnt in op_rows[:6]])
                if brief_ops:
                    http_lines.append(f"- 比较符分布: {brief_ops}")
            samples = http_sqli_decode.get("samples", [])
            if samples:
                http_lines.append("- 解码请求样例(前12):")
                for x in samples[:12]:
                    http_lines.append(
                        "  - frame={frame} stream={stream} pos={pos} ascii{op}{asc}({ch}) {src}->{dst}".format(
                            frame=x.get("frame", ""),
                            stream=x.get("stream", ""),
                            pos=x.get("position", 0),
                            op=x.get("operator", "="),
                            asc=x.get("ascii", 0),
                            ch=x.get("char", ""),
                            src=x.get("src", ""),
                            dst=x.get("dst", ""),
                        )
                    )
                    http_lines.append(f"    原始URI: {self._brief(x.get('uri', ''), 160)}")
                    http_lines.append(f"    解码URI: {self._brief(x.get('uri_decoded', ''), 180)}")

        if sqli_http:
            http_lines.append(f"- SQLi suspicious_count={sqli_http.get('suspicious_count', 0)}")
            samples = sqli_http.get("samples", [])
            if samples:
                http_lines.append("SQLi 样例:")
                for x in samples[:8]:
                    http_lines.append(
                        f"- frame={x.get('frame', '')} {x.get('src', '')}->{x.get('dst', '')} | {wirehawk.short(x.get('sample', ''), 180)}"
                    )
        if sql_rule_mod:
            http_lines.append(
                f"- SQL regex configured={sql_rule_mod.get('configured', False)} using_default={sql_rule_mod.get('using_default', True)} valid={sql_rule_mod.get('valid', True)}"
            )
            if sql_rule_mod.get("auto_fixed"):
                http_lines.append("- SQL regex auto_fixed=True")
            http_lines.append(f"- SQL regex pattern: {wirehawk.short(str(sql_rule_mod.get('pattern', '')), 200)}")
            if sql_rule_mod.get("error"):
                http_lines.append(f"- SQL regex error: {sql_rule_mod.get('error')}")

        if http_creds:
            http_lines.append(f"- credential_hits={http_creds.get('extracted_count', 0)}")
            creds = http_creds.get("samples", [])
            if creds:
                http_lines.append("HTTP 凭据样例:")
                for x in creds[:8]:
                    http_lines.append(
                        f"- frame={x.get('frame', '')} {x.get('src', '')}->{x.get('dst', '')} | {x.get('username', '')}:{x.get('password', '')}"
                    )
        if http_clusters:
            http_lines.append(f"- 可疑HTTP聚类数={http_clusters.get('cluster_count', 0)}")
            crows = http_clusters.get("top_clusters", [])
            if crows:
                http_lines.append("可疑HTTP聚类(去重后):")
                for x in crows[:15]:
                    http_lines.append(
                        "- x{count} frame={first}->{last} {src}->{dst} {method} {uri} body_len={mn}..{mx}".format(
                            count=x.get("count", 0),
                            first=x.get("first_frame", ""),
                            last=x.get("last_frame", ""),
                            src=x.get("src", ""),
                            dst=x.get("dst", ""),
                            method=x.get("method", ""),
                            uri=wirehawk.short(x.get("uri", ""), 120),
                            mn=x.get("body_len_min", 0),
                            mx=x.get("body_len_max", 0),
                        )
                    )
                    if x.get("sample_payload"):
                        http_lines.append(f"  payload: {wirehawk.short(str(x.get('sample_payload', '')), 180)}")

        if webshell_mod or winrm_mod or decrypt_diag_mod:
            http_lines += ["", "WebShell/WinRM 解密诊断:"]
            if webshell_mod:
                http_lines.append(
                    "- webshell suspects={sc} behinder_unified={bu}".format(
                        sc=webshell_mod.get("suspect_count", 0),
                        bu=webshell_mod.get("behinder_unified", False),
                    )
                )
                beh_coverage = webshell_mod.get("behinder_coverage", {}) if isinstance(webshell_mod.get("behinder_coverage", {}), dict) else {}
                if beh_coverage:
                    http_lines.append(
                        "  behinder_coverage: v3={v3} v4={v4} modified={mod} generic={gen} total={tot}".format(
                            v3=beh_coverage.get("v3", 0),
                            v4=beh_coverage.get("v4", 0),
                            mod=beh_coverage.get("modified", 0),
                            gen=beh_coverage.get("generic", 0),
                            tot=beh_coverage.get("total", 0),
                        )
                    )
                beh_vars = webshell_mod.get("behinder_variants", []) if isinstance(webshell_mod.get("behinder_variants", []), list) else []
                if beh_vars:
                    http_lines.append("  behinder_variants: " + ", ".join([f"{k}({v})" for k, v in beh_vars[:8]]))
            if winrm_mod:
                http_lines.append(
                    "- winrm messages={m} encrypted={e} decrypted={d}".format(
                        m=winrm_mod.get("messages", 0),
                        e=winrm_mod.get("encrypted_frames", 0),
                        d=winrm_mod.get("decrypted_frames", 0),
                    )
                )
                hint = str(winrm_mod.get("decrypt_hint", "") or "").strip()
                if hint:
                    http_lines.append(f"  decrypt_hint: {self._brief(hint, 240)}")
                wd = winrm_mod.get("decrypt_diagnosis", {}) if isinstance(winrm_mod.get("decrypt_diagnosis", {}), dict) else {}
                if wd:
                    http_lines.append(
                        "  diagnosis: ntlm_hash={nh} cracked(hashcat/python)={hc}/{pc} decrypted_ctx={dc} decrypted_frames={df}".format(
                            nh=wd.get("ntlm_hash_candidates", 0),
                            hc=wd.get("hashcat_cracked_count", 0),
                            pc=wd.get("python_ntlm_cracked_count", 0),
                            dc=wd.get("decrypt_context_count", 0),
                            df=wd.get("decrypted_frames", 0),
                        )
                    )
                    rc = wd.get("root_causes", []) if isinstance(wd.get("root_causes", []), list) else []
                    if rc:
                        http_lines.append("  root_causes:")
                        for cause in rc[:6]:
                            http_lines.append(f"    - {self._brief(str(cause or ''), 220)}")
            if decrypt_diag_mod:
                http_lines.append(f"- decrypt_diagnostics.version={decrypt_diag_mod.get('version', '')}")
        self._set_text(self.txt_http, "\n".join(http_lines))

        winrm_lines: List[str] = ["WinRM 解密分析", ""]
        winrm_chain_rows_raw = winrm_mod.get("decrypt_chain", []) if isinstance(winrm_mod.get("decrypt_chain", []), list) else []
        if winrm_mod:
            winrm_lines.append(
                "概览: messages={m} encrypted={e} decrypted={d}".format(
                    m=winrm_mod.get("messages", 0),
                    e=winrm_mod.get("encrypted_frames", 0),
                    d=winrm_mod.get("decrypted_frames", 0),
                )
            )
            hint = str(winrm_mod.get("decrypt_hint", "") or "").strip()
            if hint:
                winrm_lines.append(f"提示: {self._brief(hint, 260)}")
            engine = str(winrm_mod.get("decrypt_engine", "") or "").strip()
            if engine:
                winrm_lines.append(f"解密引擎: {engine}")
            key_sources = winrm_mod.get("decrypt_key_sources", []) if isinstance(winrm_mod.get("decrypt_key_sources", []), list) else []
            if key_sources:
                winrm_lines.append("Key来源:")
                for src_name, cnt in key_sources[:8]:
                    winrm_lines.append(f"- {src_name}: {cnt}")
            winrm_diag = winrm_mod.get("decrypt_diagnosis", {}) if isinstance(winrm_mod.get("decrypt_diagnosis", {}), dict) else {}
            if winrm_diag:
                winrm_lines.extend(
                    [
                        "诊断:",
                        "- ntlm_hash={nh} session_key={sk} decrypted_ctx={dc} aes_keys={ak} chain_rows={cr} aes_hits={ah}".format(
                            nh=winrm_diag.get("ntlm_hash_candidates", 0),
                            sk=winrm_diag.get("ntlm_decrypted_session_keys", 0),
                            dc=winrm_diag.get("decrypt_context_count", 0),
                            ak=winrm_diag.get("aes_key_candidates", 0),
                            cr=winrm_diag.get("decrypt_chain_rows", 0),
                            ah=winrm_diag.get("aes_chain_hits", 0),
                        ),
                    ]
                )
                rc = winrm_diag.get("root_causes", []) if isinstance(winrm_diag.get("root_causes", []), list) else []
                if rc:
                    winrm_lines.append("阻塞原因:")
                    for cause in rc[:6]:
                        winrm_lines.append(f"- {self._brief(str(cause or ''), 220)}")
            if winrm_chain_rows_raw:
                step_counts: Dict[str, int] = {}
                for row in winrm_chain_rows_raw:
                    step_name = self._winrm_step_label(row.get("step", ""))
                    step_counts[step_name] = step_counts.get(step_name, 0) + 1
                winrm_lines.append("证据链步骤统计:")
                for step_name, cnt in step_counts.items():
                    winrm_lines.append(f"- {step_name}: {cnt}")
            flag_rows = winrm_mod.get("flag_candidates", []) if isinstance(winrm_mod.get("flag_candidates", []), list) else []
            if flag_rows:
                winrm_lines.append("命中结果:")
                for row in flag_rows[:12]:
                    winrm_lines.append(
                        "- frame={frame} stream={stream} note={note} value={value}".format(
                            frame=row.get("frame", ""),
                            stream=row.get("stream", ""),
                            note=row.get("note", ""),
                            value=self._brief(str(row.get("value", "") or ""), 220),
                        )
                    )
        else:
            winrm_lines.append("summary 中未包含 winrm 模块。")
        if self.txt_winrm is not None:
            self._set_text(self.txt_winrm, "\n".join(winrm_lines))

        winrm_rows: List[Tuple[str, ...]] = []
        winrm_details: List[str] = []
        self._winrm_row_cache = []
        if isinstance(winrm_chain_rows_raw, list):
            for row in winrm_chain_rows_raw[:MAX_WEBSHELL_ROWS]:
                if not isinstance(row, dict):
                    continue
                self._winrm_row_cache.append(row)
                result_preview = str(row.get("flag_candidate", "") or row.get("decoded_text", "") or row.get("summary", "") or "")
                command_preview = str(row.get("command", "") or row.get("summary", "") or "")
                key_preview = str(row.get("key_source", "") or row.get("decrypt_source", "") or "-")
                winrm_rows.append(
                    (
                        str(row.get("frame", "") or ""),
                        str(row.get("stream", "") or ""),
                        self._winrm_step_label(row.get("step", "")),
                        str(row.get("src", "") or ""),
                        str(row.get("dst", "") or ""),
                        self._brief(command_preview, 260),
                        self._brief(key_preview, 220),
                        self._brief(result_preview, 320),
                    )
                )
                winrm_details.append(self._build_winrm_chain_detail(row))
        if self.tree_winrm is not None:
            self._fill_tree(self.tree_winrm, winrm_rows)
            self._tree_detail_payloads[id(self.tree_winrm)] = winrm_details
        if self._winrm_row_cache and self.tree_winrm is not None:
            children = self.tree_winrm.get_children()
            if children:
                first = children[0]
                self.tree_winrm.selection_set(first)
                self.tree_winrm.focus(first)
                self._on_winrm_chain_select()
        elif self.txt_winrm_detail is not None:
            self._set_text(self.txt_winrm_detail, "当前结果未包含可展示的 WinRM 解密证据。")

        plaintext_lines: List[str] = ["明文检测分析", ""]
        if plaintext_mod:
            plaintext_lines.append(
                "规则: configured={c} regex={r} literal={l}".format(
                    c=plaintext_mod.get("configured_count", 0),
                    r=plaintext_mod.get("regex_rules", 0),
                    l=plaintext_mod.get("literal_rules", 0),
                )
            )
            plaintext_lines.append(
                "命中: total={h} high={hh} unique_streams={us}".format(
                    h=plaintext_mod.get("hits", 0),
                    hh=plaintext_mod.get("high_confidence_hits", 0),
                    us=plaintext_mod.get("unique_stream_count", 0),
                )
            )

            top_rules = plaintext_mod.get("top_rules", [])
            if top_rules:
                plaintext_lines += ["", "Top 规则命中:"]
                for rule, cnt in top_rules[:12]:
                    plaintext_lines.append(f"- x{cnt} {wirehawk.short(str(rule), 120)}")

            top_sources = plaintext_mod.get("top_sources", [])
            if top_sources:
                plaintext_lines += ["", "Top 数据来源:"]
                plaintext_lines.append("- " + ", ".join([f"{src}({cnt})" for src, cnt in top_sources[:10]]))

            hi_samples = plaintext_mod.get("high_confidence_samples", [])
            if hi_samples:
                plaintext_lines += ["", "高置信明文命中:"]
                for x in hi_samples[:20]:
                    rule_text = wirehawk.compact_preview_text(str(x.get("rule", "") or ""))
                    match_text = wirehawk.compact_preview_text(str(x.get("match", "") or ""))
                    plaintext_lines.append(
                        "- [{time}] frame={frame} stream={stream} {src}->{dst} rule={rule} match={match}".format(
                            time=x.get("time", ""),
                            frame=x.get("frame", ""),
                            stream=x.get("stream", ""),
                            src=x.get("src", ""),
                            dst=x.get("dst", ""),
                            rule=rule_text,
                            match=match_text,
                        )
                    )
                    if x.get("context"):
                        ctx_text = wirehawk.compact_preview_text(str(x.get("context", "") or ""))
                        plaintext_lines.append(f"  context: {ctx_text}")
                    dec_input = "{m} {c}".format(m=str(x.get("match", "") or ""), c=str(x.get("context", "") or ""))
                    for dec in self._url_decode_variants(dec_input, limit=2):
                        plaintext_lines.append(f"  url解码: {dec}")

            samples = plaintext_mod.get("samples", [])
            if samples:
                plaintext_lines += ["", "全部命中样例:"]
                for x in samples:
                    kw = wirehawk.clean_text(str(x.get("match", "")).strip())
                    if not kw:
                        kw = wirehawk.clean_text(str(x.get("rule", "")).strip()) or "HIT"
                    kw = wirehawk.compact_preview_text(kw)
                    seg = wirehawk.clean_text(str(x.get("context", "")).strip())
                    if not seg:
                        seg = kw
                    seg = wirehawk.compact_preview_text(re.sub(r"\s+", " ", seg).strip())
                    frame = str(x.get("frame", ""))
                    stream = str(x.get("stream", ""))
                    conf = str(x.get("confidence", "low"))
                    plaintext_lines.append(
                        "[{conf}] frame={frame} stream={stream} 命中={kw} | 片段: {seg}".format(
                            conf=conf,
                            frame=frame,
                            stream=stream,
                            kw=kw,
                            seg=seg,
                        )
                    )
                    dec_input = "{m} {c}".format(m=str(x.get("match", "") or ""), c=str(x.get("context", "") or ""))
                    for dec in self._url_decode_variants(dec_input, limit=1):
                        plaintext_lines.append(f"  url解码: {dec}")
            else:
                plaintext_lines += ["", "[-] 未命中。"]
        else:
            plaintext_lines.append("summary 中未包含 plaintext_detection 模块。")
        self._set_plaintext_text(plaintext_lines)

        infer_lines: List[str] = ["攻击者IP与攻击手法推断", ""]
        if attack_infer_mod:
            infer_lines.append(f"结论: {attack_infer_mod.get('summary', '')}")
            top_ip = attack_infer_mod.get("top_attacker_ip", "")
            if top_ip:
                infer_lines.append(f"最可能攻击者IP: {top_ip}")
            infer_lines.append("")
            infer_lines.append("攻击者IP候选:")
            cands = attack_infer_mod.get("attacker_candidates", [])
            if cands:
                for x in cands:
                    infer_lines.append(
                        "- ip={ip} score={score} confidence={conf} events={ev} high_events={hev} commands={cmd}".format(
                            ip=x.get("ip", ""),
                            score=x.get("score", 0),
                            conf=x.get("confidence", ""),
                            ev=x.get("event_count", 0),
                            hev=x.get("high_event_count", 0),
                            cmd=x.get("command_count", 0),
                        )
                    )
                    tops = x.get("top_targets", [])
                    if tops:
                        infer_lines.append("  targets: " + ", ".join([f"{ip}({cnt})" for ip, cnt in tops]))
                    cats = x.get("top_categories", [])
                    if cats:
                        infer_lines.append("  categories: " + ", ".join([f"{cat}({cnt})" for cat, cnt in cats[:8]]))
                    for ev in x.get("evidence", []):
                        infer_lines.append(
                            "  evidence: [{time}] {cat} -> {dst} | {summary}".format(
                                time=ev.get("time", ""),
                                cat=ev.get("category", ""),
                                dst=ev.get("dst", ""),
                                summary=wirehawk.compact_preview_text(str(ev.get("summary", ""))),
                            )
                        )
            else:
                infer_lines.append("- 无候选。")

            infer_lines.append("")
            infer_lines.append("攻击手法推断:")
            methods = attack_infer_mod.get("likely_attack_methods", [])
            if methods:
                for m in methods:
                    infer_lines.append(
                        "- {name} score={score} confidence={conf} mitre={mitre}".format(
                            name=m.get("name", ""),
                            score=m.get("score", 0),
                            conf=m.get("confidence", ""),
                            mitre=m.get("mitre_tactic", ""),
                        )
                    )
                    for ev in m.get("evidence", []):
                        infer_lines.append(f"  evidence: {wirehawk.compact_preview_text(str(ev))}")
            else:
                infer_lines.append("- 未识别到明显攻击手法。")

            if dns_tunnel:
                infer_lines.append("")
                infer_lines.append("DNS 隧道解码辅助:")
                infer_lines.append(
                    "- binary_query_count={bq} sequence_count={sq} decoded_candidates={dc}".format(
                        bq=dns_tunnel.get("binary_query_count", 0),
                        sq=dns_tunnel.get("sequence_count", 0),
                        dc=dns_tunnel.get("decoded_candidate_count", 0),
                    )
                )
                for x in dns_tunnel.get("decoded_candidates", [])[:8]:
                    infer_lines.append(
                        "- {src}->{dst} {domain} bits={bits} {chunk}/{order} ratio={ratio} text={txt}".format(
                            src=x.get("src", ""),
                            dst=x.get("dst", ""),
                            domain=wirehawk.compact_preview_text(str(x.get("domain", ""))),
                            bits=x.get("bit_len", 0),
                            chunk=x.get("chunk_bits", 0),
                            order=x.get("bit_order", ""),
                            ratio=x.get("printable_ratio", 0),
                            txt=wirehawk.compact_preview_text(str(x.get("decoded_text", ""))),
                        )
                    )

            if modbus_semantic:
                infer_lines.append("")
                infer_lines.append("Modbus 语义分析:")
                infer_lines.append(
                    "- write_request_count={w} write_burst_alerts={b} changed_registers={c}".format(
                        w=modbus_semantic.get("write_request_count", 0),
                        b=modbus_semantic.get("write_burst_alerts", 0),
                        c=modbus_semantic.get("changed_registers", 0),
                    )
                )
                for x in modbus_semantic.get("write_burst_samples", [])[:8]:
                    infer_lines.append(
                        "- burst {src}->{dst} count={count} frame={first}->{last}".format(
                            src=x.get("src", ""),
                            dst=x.get("dst", ""),
                            count=x.get("count", 0),
                            first=x.get("first_frame", ""),
                            last=x.get("last_frame", ""),
                        )
                    )

            if tcp_reassembly:
                infer_lines.append("")
                infer_lines.append("原始流提取/还原:")
                infer_lines.append(
                    "- artifact_count={ac} magic_hits={mh} xor_magic_hits={xh} decompress_hits={dh}".format(
                        ac=tcp_reassembly.get("artifact_count", 0),
                        mh=tcp_reassembly.get("magic_hit_count", 0),
                        xh=tcp_reassembly.get("xor_magic_hit_count", 0),
                        dh=tcp_reassembly.get("decompress_hit_count", 0),
                    )
                )
                if tcp_reassembly.get("payload_dir"):
                    infer_lines.append(f"- payload_dir: {tcp_reassembly.get('payload_dir')}")
                for x in tcp_reassembly.get("artifacts", [])[:10]:
                    key = x.get("xor_key", None)
                    key_s = f" xor=0x{int(key):02x}" if isinstance(key, int) else ""
                    infer_lines.append(
                        "- {stream} {src}:{sport}->{dst}:{dport} type={typ} transform={tr} sig={sig} bytes={bytes} frame={frame} file={fp}{xor}".format(
                            stream=x.get("stream", ""),
                            src=x.get("src", ""),
                            sport=x.get("src_port", ""),
                            dst=x.get("dst", ""),
                            dport=x.get("dst_port", ""),
                            typ=x.get("artifact_type", ""),
                            tr=x.get("transform", ""),
                            sig=x.get("signature", ""),
                            bytes=x.get("bytes", 0),
                            frame=x.get("first_frame", ""),
                            fp=str(x.get("path", "") or ""),
                            xor=key_s,
                        )
                    )
            if hex_recovery:
                infer_lines.append("")
                infer_lines.append("HEX 逆序/修复恢复:")
                infer_lines.append(
                    "- hex_tokens={tok} streams_with_hex={sc} recovered={ac}".format(
                        tok=hex_recovery.get("hex_token_count", 0),
                        sc=hex_recovery.get("streams_with_hex_tokens", 0),
                        ac=hex_recovery.get("artifact_count", 0),
                    )
                )
                for x in hex_recovery.get("samples", [])[:10]:
                    infer_lines.append(
                        "- {stream} {src}:{sport}->{dst}:{dport} sig={sig} transform={tr} bytes={bytes} file={fp}".format(
                            stream=x.get("stream", ""),
                            src=x.get("src", ""),
                            sport=x.get("src_port", ""),
                            dst=x.get("dst", ""),
                            dport=x.get("dst_port", ""),
                            sig=x.get("signature", ""),
                            tr=x.get("transform", ""),
                            bytes=x.get("bytes", 0),
                            fp=str(x.get("path", "") or ""),
                        )
                    )
            if udp_extract:
                infer_lines.append("")
                infer_lines.append("UDP 数据提取:")
                infer_lines.append(
                    "- stream_count={sc} file_count={fc} total_bytes={tb}".format(
                        sc=udp_extract.get("stream_count", 0),
                        fc=udp_extract.get("file_count", 0),
                        tb=udp_extract.get("total_bytes", 0),
                    )
                )
                if udp_extract.get("payload_dir"):
                    infer_lines.append(f"- payload_dir: {udp_extract.get('payload_dir')}")
                for x in udp_extract.get("files", [])[:8]:
                    infer_lines.append(
                        "- {stream} {src}:{sport}->{dst}:{dport} bytes={bytes} packets={pkts} frame={frame} ext={ext} method={method} chunks={cp}/{ct} file={fp}".format(
                            stream=x.get("stream", ""),
                            src=x.get("src", ""),
                            sport=x.get("src_port", ""),
                            dst=x.get("dst", ""),
                            dport=x.get("dst_port", ""),
                            bytes=x.get("bytes", 0),
                            pkts=x.get("packet_count", 0),
                            frame=x.get("first_frame", ""),
                            ext=x.get("detected_ext", ""),
                            method=x.get("reassembly_method", ""),
                            cp=x.get("chunk_present", 0),
                            ct=x.get("chunk_total", 0),
                            fp=str(x.get("path", "") or ""),
                        )
                    )
        else:
            infer_lines.append("summary 中未包含 attack_inference 模块。")
        self._set_text(self.txt_attack_infer, "\n".join(infer_lines))

        explain_lines: List[str] = ["WebShell 分析", ""]
        if traffic_explain_mod:
            explain_lines.append(self._brief(traffic_explain_mod.get("overview", ""), 260))
            explain_lines.append("")
            explain_lines.append("统计:")
            explain_lines.append(
                "- explained={ex}/{tot} ({ratio}%) findings={fc} high_risk={hr}".format(
                    ex=traffic_explain_mod.get("explained_events", 0),
                    tot=traffic_explain_mod.get("total_events", 0),
                    ratio=traffic_explain_mod.get("explained_ratio", 0),
                    fc=traffic_explain_mod.get("finding_count", 0),
                    hr=traffic_explain_mod.get("high_risk_findings", 0),
                )
            )
            top_sources = traffic_explain_mod.get("top_sources", [])
            if top_sources:
                explain_lines.append("- top_sources: " + ", ".join([f"{ip}({cnt})" for ip, cnt in top_sources[:12]]))
            top_pairs = traffic_explain_mod.get("top_pairs", [])
            if top_pairs:
                explain_lines.append("- top_pairs: " + ", ".join([f"{x.get('src', '')}->{x.get('dst', '')}({x.get('count', 0)})" for x in top_pairs[:8]]))

            findings = traffic_explain_mod.get("findings", [])
            if findings:
                explain_lines += ["", "关键攻击行为（Top 12）:"]
                for idx, x in enumerate(findings[:12], 1):
                    explain_lines.append(
                        "{idx}. [{risk}] {behavior} | {src}->{dst} | events={ev} indicators={ind}".format(
                            idx=idx,
                            risk=str(x.get("risk_level", "")).upper(),
                            behavior=self._behavior_kind_label(x),
                            src=x.get("src", ""),
                            dst=x.get("dst", ""),
                            ev=x.get("event_count", 0),
                            ind=x.get("unique_indicator_count", 0),
                        )
                    )
                    explain_lines.append(f"   在做什么: {self._brief(x.get('what_happened', ''), 110)}")
                    explain_lines.append(f"   可能意图: {self._brief(x.get('likely_intent', ''), 110)}")
                    indicators = x.get("top_indicators", [])
                    if indicators:
                        explain_lines.append(
                            "   攻击特征: " + ", ".join([self._brief(v, 60) for v in indicators[:4]])
                        )
                    explain_lines.append(f"   处置建议: {self._brief(x.get('recommendation', ''), 110)}")
            else:
                explain_lines.append("")
                explain_lines.append("未命中内置 WebShell/攻击解释规则，请补充新的行为模式。")
        else:
            explain_lines.append("summary 中未包含 traffic_explanation 模块。")
        self._set_text(self.txt_explain, "\n".join(explain_lines))
        if hasattr(self, "tree_webshell"):
            self._clear_tree(self.tree_webshell)
            ws_rows = self._build_webshell_event_rows(modules, limit=MAX_WEBSHELL_ROWS) if isinstance(modules, dict) else []
            rows = ws_rows if ws_rows else (traffic_explain_mod.get("event_explanations", []) if isinstance(traffic_explain_mod, dict) else [])
            self._webshell_row_cache = rows[:MAX_WEBSHELL_ROWS] if isinstance(rows, list) else []
            if isinstance(rows, list):
                for idx, x in enumerate(rows[:MAX_WEBSHELL_ROWS]):
                    src = str(x.get("src", "") or "")
                    dst = str(x.get("dst", "") or "")
                    frame = self._resolve_behavior_frame(x)
                    self.tree_webshell.insert(
                        "",
                        tk.END,
                        iid=str(idx),
                        values=[
                            frame,
                            self._format_behavior_time(x.get("time", "")),
                            self._behavior_kind_label(x),
                            src,
                            dst,
                            self._source_inference_text(src, dst),
                            self._brief(self._behavior_action_summary(x), 260),
                        ],
                    )
            if self.txt_webshell_ops is not None:
                if self._webshell_row_cache:
                    self.tree_webshell.selection_set("0")
                    self.tree_webshell.focus("0")
                    self._on_webshell_select()
                else:
                    self._set_text(self.txt_webshell_ops, "当前结果未包含可展示的 WebShell / 攻击行为记录。")
            if self.behavior_win is not None and self.behavior_win.winfo_exists():
                self._render_behavior_window(traffic_explain_mod if isinstance(traffic_explain_mod, dict) else {})

        udp_lines: List[str] = ["UDP 协议分析", "", "UDP 概览:"]
        if udp_conv:
            udp_lines.append(f"- conversations={udp_conv.get('count', 0)}")
            conv_samples = udp_conv.get("samples", [])
            if conv_samples:
                udp_lines.append("- conversation samples:")
                for line in conv_samples[:12]:
                    udp_lines.append(wirehawk.compact_preview_text(str(line)))
        else:
            udp_lines.append("- summary 中未包含 udp_conversations 模块。")

        if udp_noise:
            udp_lines.append(f"- udp_rows={udp_noise.get('total_rows', 0)}")
            stream_bytes = udp_noise.get("top_stream_bytes", [])
            if stream_bytes:
                udp_lines.append("- top stream bytes:")
                for x in stream_bytes[:12]:
                    udp_lines.append(f"- stream={x.get('stream', '')} bytes={x.get('bytes', 0)}")
        else:
            udp_lines.append("- summary 中未包含 udp_flow_noise 模块。")

        if udp_analysis:
            udp_lines.append("")
            udp_lines.append("UDP 深度分析:")
            udp_lines.append(
                "- streams={sc} streams_with_text={st} text_hits={th} suspicious_hits={sh}".format(
                    sc=udp_analysis.get("stream_count", 0),
                    st=udp_analysis.get("streams_with_text", 0),
                    th=udp_analysis.get("text_hit_count", 0),
                    sh=udp_analysis.get("suspicious_text_hits", 0),
                )
            )
            top_dst = udp_analysis.get("top_dest_ports", [])
            if top_dst:
                udp_lines.append("- top dst ports: " + ", ".join([f"{p}({c})" for p, c in top_dst[:12]]))
            top_src = udp_analysis.get("top_source_ports", [])
            if top_src:
                udp_lines.append("- top src ports: " + ", ".join([f"{p}({c})" for p, c in top_src[:12]]))
            top_pairs = udp_analysis.get("top_port_pairs", [])
            if top_pairs:
                udp_lines.append("- top port pairs: " + ", ".join([f"{pair}({cnt})" for pair, cnt in top_pairs[:10]]))
            payload_samples = udp_analysis.get("payload_samples", [])
            if payload_samples:
                udp_lines += ["", "UDP 明文样例:"]
                for x in payload_samples[:25]:
                    udp_lines.append(
                        "- [{time}] frame={frame} stream={stream} {src}:{sport}->{dst}:{dport} len={ln} text={txt}".format(
                            time=x.get("time", ""),
                            frame=x.get("frame", ""),
                            stream=x.get("stream", ""),
                            src=x.get("src", ""),
                            sport=x.get("src_port", ""),
                            dst=x.get("dst", ""),
                            dport=x.get("dst_port", ""),
                            ln=x.get("length", 0),
                            txt=wirehawk.compact_preview_text(str(x.get("text_preview", ""))),
                        )
                    )
        if udp_extract:
            udp_lines.append("")
            udp_lines.append("UDP 数据提取:")
            udp_lines.append(
                "- stream_count={sc} file_count={fc} total_bytes={tb}".format(
                    sc=udp_extract.get("stream_count", 0),
                    fc=udp_extract.get("file_count", 0),
                    tb=udp_extract.get("total_bytes", 0),
                )
            )
            if udp_extract.get("payload_dir"):
                udp_lines.append(f"- payload_dir: {udp_extract.get('payload_dir')}")
            files = udp_extract.get("files", [])
            if files:
                udp_lines.append("- 提取文件样例:")
                for x in files[:25]:
                    udp_lines.append(
                        "- frame={frame} stream={stream} {src}:{sport}->{dst}:{dport} bytes={bytes} packets={pkts} ext={ext} method={method} chunks={cp}/{ct} file={fp}".format(
                            frame=x.get("first_frame", ""),
                            stream=x.get("stream", ""),
                            src=x.get("src", ""),
                            sport=x.get("src_port", ""),
                            dst=x.get("dst", ""),
                            dport=x.get("dst_port", ""),
                            bytes=x.get("bytes", 0),
                            pkts=x.get("packet_count", 0),
                            ext=x.get("detected_ext", ""),
                            method=x.get("reassembly_method", ""),
                            cp=x.get("chunk_present", 0),
                            ct=x.get("chunk_total", 0),
                            fp=str(x.get("path", "") or ""),
                        )
                    )
        self._set_flow_detail_index(
            self.txt_udp,
            self._build_udp_flow_detail_map(udp_analysis if isinstance(udp_analysis, dict) else {}, udp_extract if isinstance(udp_extract, dict) else {}),
            default_proto="udp",
            title_prefix="UDP 流量详情",
        )
        self._set_text(self.txt_udp, "\n".join(udp_lines))

        tcp_lines: List[str] = ["TCP 协议分析", "", "TCP 概览:"]
        if tcp_conv:
            tcp_lines.append(f"- conversations={tcp_conv.get('count', 0)}")
            conv_samples = tcp_conv.get("samples", [])
            if conv_samples:
                tcp_lines.append("- conversation samples:")
                for line in conv_samples[:12]:
                    tcp_lines.append(wirehawk.compact_preview_text(str(line)))
        else:
            tcp_lines.append("- summary 中未包含 tcp_conversations 模块。")

        if tcp_noise:
            tcp_lines.append(f"- tcp_rows={tcp_noise.get('total_rows', 0)}")
            noisy = tcp_noise.get("top_noisy_streams", [])
            if noisy:
                tcp_lines.append("- top noisy streams:")
                for x in noisy[:12]:
                    tcp_lines.append(
                        "- stream={stream} noise={noise} retrans={retrans} ooo={ooo} lost={lost} dup_ack={dup_ack} packets={packets}".format(
                            stream=x.get("stream", ""),
                            noise=x.get("noise", 0),
                            retrans=x.get("retrans", 0),
                            ooo=x.get("ooo", 0),
                            lost=x.get("lost", 0),
                            dup_ack=x.get("dup_ack", 0),
                            packets=x.get("packets", 0),
                        )
                    )
            packet_samples = tcp_noise.get("packet_samples", [])
            if packet_samples:
                tcp_lines.append("- 包顺序号(frame.number)样例:")
                for x in packet_samples[:25]:
                    flags = []
                    if x.get("retrans"):
                        flags.append("retrans")
                    if x.get("ooo"):
                        flags.append("ooo")
                    if x.get("lost"):
                        flags.append("lost")
                    if x.get("dup_ack"):
                        flags.append("dup_ack")
                    tcp_lines.append(
                        "- frame={frame} stream={stream} len={length} {src}->{dst} flags={flags}".format(
                            frame=x.get("frame", ""),
                            stream=x.get("stream", ""),
                            length=x.get("len", ""),
                            src=x.get("src", ""),
                            dst=x.get("dst", ""),
                            flags=",".join(flags) if flags else "none",
                        )
                    )
        else:
            tcp_lines.append("- summary 中未包含 tcp_flow_noise 模块。")
        if tcp_reassembly:
            tcp_lines.append("")
            tcp_lines.append("TCP 原始流重组:")
            tcp_lines.append(
                "- streams={s} suspicious_streams={ss}".format(
                    s=tcp_reassembly.get("stream_count", 0),
                    ss=tcp_reassembly.get("suspicious_streams", 0),
                )
            )
            tcp_lines.append(
                "- artifacts={ac} magic_hits={mh} xor_magic_hits={xh} decompress_hits={dh}".format(
                    ac=tcp_reassembly.get("artifact_count", 0),
                    mh=tcp_reassembly.get("magic_hit_count", 0),
                    xh=tcp_reassembly.get("xor_magic_hit_count", 0),
                    dh=tcp_reassembly.get("decompress_hit_count", 0),
                )
            )
            if tcp_reassembly.get("payload_dir"):
                tcp_lines.append(f"- payload_dir: {tcp_reassembly.get('payload_dir')}")
            for x in tcp_reassembly.get("top_streams", [])[:20]:
                tcp_lines.append(
                    "- {stream} {src}:{sport}->{dst}:{dport} bytes={bytes} pkts={pkts} entropy={ent} printable={pr} kind={kind} artifacts={ac} frame={f1}->{f2}".format(
                        stream=x.get("stream", ""),
                        src=x.get("src", ""),
                        sport=x.get("src_port", ""),
                        dst=x.get("dst", ""),
                        dport=x.get("dst_port", ""),
                        bytes=x.get("total_bytes", 0),
                        pkts=x.get("packet_count", 0),
                        ent=x.get("entropy", 0),
                        pr=x.get("printable_ratio", 0),
                        kind=x.get("flow_kind", ""),
                        ac=x.get("artifact_count", 0),
                        f1=x.get("first_frame", ""),
                        f2=x.get("last_frame", ""),
                    )
                )
                if x.get("preview"):
                    tcp_lines.append("  preview: " + wirehawk.compact_preview_text(str(x.get("preview", ""))))
                for mh in x.get("magic_hits", [])[:2]:
                    tcp_lines.append(
                        "  magic: sig={sig} ext={ext} offset={off}".format(
                            sig=mh.get("signature", ""),
                            ext=mh.get("ext", ""),
                            off=mh.get("offset", 0),
                        )
                    )
                for xh in x.get("xor_magic_hits", [])[:2]:
                    tcp_lines.append(
                        "  xor-magic: sig={sig} ext={ext} offset={off} key=0x{key:02x}".format(
                            sig=xh.get("signature", ""),
                            ext=xh.get("ext", ""),
                            off=xh.get("offset", 0),
                            key=int(xh.get("xor_key", 0) or 0),
                        )
                    )
            artifacts = tcp_reassembly.get("artifacts", [])
            if artifacts:
                tcp_lines.append("")
                tcp_lines.append("提取的原始流文件:")
                for x in artifacts[:20]:
                    key = x.get("xor_key", None)
                    key_s = f" xor=0x{int(key):02x}" if isinstance(key, int) else ""
                    tcp_lines.append(
                        "- {stream} {src}:{sport}->{dst}:{dport} type={typ} transform={tr} sig={sig} bytes={bytes} file={fp}{xor}".format(
                            stream=x.get("stream", ""),
                            src=x.get("src", ""),
                            sport=x.get("src_port", ""),
                            dst=x.get("dst", ""),
                            dport=x.get("dst_port", ""),
                            typ=x.get("artifact_type", ""),
                            tr=x.get("transform", ""),
                            sig=x.get("signature", ""),
                            bytes=x.get("bytes", 0),
                            fp=str(x.get("path", "") or ""),
                            xor=key_s,
                        )
                    )
        if hex_recovery:
            tcp_lines.append("")
            tcp_lines.append("HEX 逆序恢复:")
            tcp_lines.append(
                "- hex_tokens={tok} streams_with_hex={sc} recovered={ac}".format(
                    tok=hex_recovery.get("hex_token_count", 0),
                    sc=hex_recovery.get("streams_with_hex_tokens", 0),
                    ac=hex_recovery.get("artifact_count", 0),
                )
            )
            if hex_recovery.get("payload_dir"):
                tcp_lines.append(f"- payload_dir: {hex_recovery.get('payload_dir')}")
            for x in hex_recovery.get("samples", [])[:20]:
                tcp_lines.append(
                    "- {stream} {src}:{sport}->{dst}:{dport} sig={sig} transform={tr} bytes={bytes} file={fp}".format(
                        stream=x.get("stream", ""),
                        src=x.get("src", ""),
                        sport=x.get("src_port", ""),
                        dst=x.get("dst", ""),
                        dport=x.get("dst_port", ""),
                        sig=x.get("signature", ""),
                        tr=x.get("transform", ""),
                        bytes=x.get("bytes", 0),
                        fp=str(x.get("path", "") or ""),
                    )
                )
        self._set_flow_detail_index(
            self.txt_tcp,
            self._build_tcp_flow_detail_map(tcp_reassembly if isinstance(tcp_reassembly, dict) else {}, hex_recovery if isinstance(hex_recovery, dict) else {}),
            default_proto="tcp",
            title_prefix="TCP 流量详情",
        )
        self._set_text(self.txt_tcp, "\n".join(tcp_lines))

        dns_lines: List[str] = ["DNS 协议分析", ""]
        if dns_mod:
            dns_lines.append(f"DNS 行数: {dns_mod.get('total_rows', 0)}")
            top_queries = dns_mod.get("top_queries", [])
            if top_queries:
                dns_lines.append("高频查询:")
                for q, c in top_queries[:25]:
                    dns_lines.append(f"- {q} ({c})")
        if dns_tunnel_mod:
            dns_lines += ["", "DNS 隧道解码:"]
            dns_lines.append(
                "- binary_queries={bq} sequences={sq} decoded={dc}".format(
                    bq=dns_tunnel_mod.get("binary_query_count", 0),
                    sq=dns_tunnel_mod.get("sequence_count", 0),
                    dc=dns_tunnel_mod.get("decoded_candidate_count", 0),
                )
            )
            for x in dns_tunnel_mod.get("decoded_candidates", [])[:20]:
                dns_lines.append(
                    "- {src}->{dst} domain={dom} bits={bits} {chunk}/{order} text={txt}".format(
                        src=x.get("src", ""),
                        dst=x.get("dst", ""),
                        dom=x.get("domain", ""),
                        bits=x.get("bit_len", 0),
                        chunk=x.get("chunk_bits", 0),
                        order=x.get("bit_order", ""),
                        txt=wirehawk.compact_preview_text(str(x.get("decoded_text", ""))),
                    )
                )
        if dns_qr_mod:
            dns_lines += ["", "DNS 二维码解码:"]
            dns_lines.append(f"- decoded_candidates={dns_qr_mod.get('decoded_candidate_count', 0)}")
            for x in dns_qr_mod.get("decoded_candidates", [])[:12]:
                dns_lines.append(
                    "- {src}->{dst} domain={dom} text={txt}".format(
                        src=x.get("src", ""),
                        dst=x.get("dst", ""),
                        dom=x.get("domain", ""),
                        txt=wirehawk.compact_preview_text(str(x.get("decoded_text", ""))),
                    )
                )
        if dns_hex_mod:
            dns_lines += ["", "DNS HEX 隧道重组(从开始顺序):"]
            dns_lines.append(
                "- fdf5_packets={pk} streams={sc} carved_files={cf} ocr_candidates={oc} flag_candidates={fc}".format(
                    pk=dns_hex_mod.get("fdf5_packet_count", 0),
                    sc=dns_hex_mod.get("stream_count", 0),
                    cf=dns_hex_mod.get("carved_file_count", 0),
                    oc=dns_hex_mod.get("ocr_candidate_count", 0),
                    fc=dns_hex_mod.get("flag_candidate_count", 0),
                )
            )
            payload_dir = str(dns_hex_mod.get("payload_dir", "") or "").strip()
            if payload_dir:
                dns_lines.append(f"- payload_dir={payload_dir}")
            for s in dns_hex_mod.get("streams", [])[:20]:
                if not isinstance(s, dict):
                    continue
                dns_lines.append(
                    "- {src}->{dst} op=0x{op:02x} ch=0x{ch:02x} field={field} packets={pk} segments={sg} bytes={b1}/{b2} dropped_small={ds} dropped_dup={dd} frame={f0}->{f1}".format(
                        src=s.get("src", ""),
                        dst=s.get("dst", ""),
                        op=int(s.get("op", 0) or 0),
                        ch=int(s.get("channel", 0) or 0),
                        field=s.get("field", ""),
                        pk=s.get("packet_count", 0),
                        sg=s.get("segment_count", 0),
                        b1=s.get("stream_bytes_strip95", 0),
                        b2=s.get("stream_bytes_strip95_drop2", 0),
                        ds=s.get("dropped_small_payload_count", 0),
                        dd=s.get("dropped_duplicate_count", 0),
                        f0=(s.get("frame_range", ["", ""])[0] if isinstance(s.get("frame_range", []), list) and s.get("frame_range") else ""),
                        f1=(s.get("frame_range", ["", ""])[1] if isinstance(s.get("frame_range", []), list) and len(s.get("frame_range", [])) > 1 else ""),
                    )
                )
                for ph in s.get("printable_hits", [])[:3]:
                    dns_lines.append(f"  printable: {wirehawk.compact_preview_text(str(ph))}")
                for cf in s.get("carved_files", [])[:2]:
                    if not isinstance(cf, dict):
                        continue
                    dns_lines.append(
                        "  carved: {name} size={size} sha1={sha} offset={off} variant={var}".format(
                            name=Path(str(cf.get("file", "") or "")).name,
                            size=cf.get("size", 0),
                            sha=str(cf.get("sha1", "") or "")[:16],
                            off=cf.get("offset", 0),
                            var=cf.get("variant", ""),
                        )
                    )
            for x in dns_hex_mod.get("flag_candidates", [])[:20]:
                if not isinstance(x, dict):
                    continue
                dns_lines.append(
                    "- FLAG候选: {val} conf={conf} file={name} ocr={ov}".format(
                        val=wirehawk.compact_preview_text(str(x.get("value", "") or "")),
                        conf=x.get("confidence", ""),
                        name=Path(str(x.get("file", "") or "")).name,
                        ov=x.get("ocr_variant", ""),
                    )
                )
        self._set_text(self.txt_dns, "\n".join(dns_lines))

        tls_lines: List[str] = ["TLS 协议分析", ""]
        if tls_mod:
            tls_lines.append(f"TLS 行数: {tls_mod.get('total_rows', 0)}")
            if tls_mod.get("top_sni"):
                tls_lines.append("SNI:")
                for x, c in tls_mod.get("top_sni", [])[:20]:
                    tls_lines.append(f"- {x} ({c})")
            if tls_mod.get("app_data_proto"):
                tls_lines.append("应用协议:")
                for x, c in tls_mod.get("app_data_proto", [])[:20]:
                    tls_lines.append(f"- {x} ({c})")
            for x in tls_mod.get("decrypted_samples", [])[:20]:
                tls_lines.append(
                    "- frame={frame} stream={stream} {src}->{dst} proto={proto} text={txt}".format(
                        frame=x.get("frame", ""),
                        stream=x.get("stream", ""),
                        src=x.get("src", ""),
                        dst=x.get("dst", ""),
                        proto=x.get("app_proto", ""),
                        txt=wirehawk.compact_preview_text(str(x.get("sample", ""))),
                    )
                )
        if tls_dec_mod:
            tls_lines += ["", "TLS 解密应用映射:"]
            for x, c in tls_dec_mod.get("decrypted_app_protocols", [])[:20]:
                tls_lines.append(f"- {x} ({c})")
        if rdp_tls_mod and int(rdp_tls_mod.get("tls_frames", 0) or 0) > 0:
            tls_lines += ["", "RDP over TLS:"]
            tls_lines.append(f"- summary: {rdp_tls_mod.get('summary', '')}")
            tls_lines.append(f"- plain_rdp_frames={rdp_tls_mod.get('plain_rdp_frames', 0)} tls_frames={rdp_tls_mod.get('tls_frames', 0)}")
            tls_lines.append(f"- can_attempt_tls_decrypt={rdp_tls_mod.get('can_attempt_tls_decrypt', False)}")
            blocker = str(rdp_tls_mod.get("decryption_blocker", "") or "").strip()
            if blocker:
                tls_lines.append(f"- blocker: {blocker}")
            certs = rdp_tls_mod.get("certificate_files", [])
            if certs:
                tls_lines.append("- handshake certificates:")
                for x in certs[:10]:
                    tls_lines.append(
                        "- frame={frame} sha256={sha256} file={fp} hex={hexp}".format(
                            frame=x.get("frame", ""),
                            sha256=x.get("sha256", ""),
                            fp=str(x.get("path", "") or ""),
                            hexp=x.get("der_hex_prefix", ""),
                        )
                    )
        self._set_text(self.txt_tls, "\n".join(tls_lines))

        wlan_lines: List[str] = ["WLAN 协议分析", ""]
        if wlan_mod:
            wlan_lines.append(f"WLAN 行数: {wlan_mod.get('total_rows', 0)}")
            ssids = wlan_mod.get("ssids", [])
            if ssids:
                wlan_lines.append("SSID:")
                for x, c in ssids[:20]:
                    wlan_lines.append(f"- {x} ({c})")
            eapol = wlan_mod.get("eapol_messages", [])
            if eapol:
                wlan_lines.append("EAPOL:")
                for x, c in eapol[:10]:
                    wlan_lines.append(f"- 消息{x} ({c})")
            wlan_lines.append(f"握手候选: {wlan_mod.get('handshake_candidate', False)}")
        self._set_text(self.txt_wlan, "\n".join(wlan_lines))

        db_lines: List[str] = ["数据库 / 远程协议分析", ""]
        if mysql_mod:
            db_lines.append(f"MySQL 行数: {mysql_mod.get('total_rows', 0)}")
            for x, c in mysql_mod.get("commands", [])[:15]:
                db_lines.append(f"- MySQL {x} ({c})")
        if redis_mod:
            db_lines.append(f"Redis 行数: {redis_mod.get('total_rows', 0)}")
            for x, c in redis_mod.get("top_commands", [])[:20]:
                db_lines.append(f"- Redis {x} ({c})")
            redis_err = redis_mod.get("error_samples", [])
            if redis_err:
                db_lines.append("- Redis error 样例:")
                for x, c in redis_err[:10]:
                    db_lines.append(f"  {x} ({c})")
            redis_hits = redis_mod.get("credential_hits", [])
            if redis_hits:
                db_lines.append("- Redis 敏感命令命中:")
                for x in redis_hits[:12]:
                    db_lines.append(
                        "  frame={frame} stream={stream} {src}->{dst} text={txt}".format(
                            frame=x.get("frame", ""),
                            stream=x.get("stream", ""),
                            src=x.get("src", ""),
                            dst=x.get("dst", ""),
                            txt=wirehawk.short(str(x.get("text", "")), 120),
                        )
                    )
        if ftp_mod:
            db_lines.append(f"FTP 行数: {ftp_mod.get('total_rows', 0)}")
            for x, c in ftp_mod.get("top_commands", [])[:15]:
                db_lines.append(f"- FTP {x} ({c})")
        if ssh_mod:
            db_lines.append(f"SSH 行数: {ssh_mod.get('total_rows', 0)}")
        if kerberos_mod:
            db_lines.append(f"Kerberos 行数: {kerberos_mod.get('total_rows', 0)}")
        if telnet_mod:
            db_lines.append(f"Telnet 行数: {telnet_mod.get('total_rows', 0)}")
        if mail_mod:
            db_lines.append(
                "邮件协议: SMTP={smtp} POP3={pop} IMAP={imap}".format(
                    smtp=mail_mod.get("smtp_total_rows", 0),
                    pop=mail_mod.get("pop_total_rows", 0),
                    imap=mail_mod.get("imap_total_rows", 0),
                )
            )
        self._set_text(self.txt_db, "\n".join(db_lines))

        ics_lines: List[str] = ["工控协议分析", ""]
        if modbus_semantic:
            ics_lines.append(
                "Modbus 语义: write_request_count={w} write_burst_alerts={b} changed_registers={c}".format(
                    w=modbus_semantic.get("write_request_count", 0),
                    b=modbus_semantic.get("write_burst_alerts", 0),
                    c=modbus_semantic.get("changed_registers", 0),
                )
            )
        if mqtt_mod:
            ics_lines.append(f"MQTT 行数: {mqtt_mod.get('total_rows', 0)}")
            topics = mqtt_mod.get("top_topics", [])
            for x, c in topics[:15]:
                ics_lines.append(f"- Topic {x} ({c})")
        ics_lines.append(f"MMS: {mms_mod.get('total_rows', 0)}")
        ics_lines.append(f"S7Comm: {s7_mod.get('total_rows', 0)}")
        ics_lines.append(f"GOOSE: {goose_mod.get('total_rows', 0)}")
        ics_lines.append(f"IEC60870: {iec_mod.get('total_rows', 0)}")
        ics_lines.append(f"Omron/FINS: {omron_mod.get('total_rows', 0)}")
        self._set_text(self.txt_ics, "\n".join(ics_lines))

        mobile_lines: List[str] = ["4G/5G 与其他协议分析", ""]
        if mobile_mod:
            mobile_lines.append(f"4G/5G 行数: {mobile_mod.get('total_rows', 0)}")
            for x, c in mobile_mod.get("top_messages", [])[:25]:
                mobile_lines.append(f"- {x} ({c})")
        if arp_mod:
            mobile_lines += ["", f"ARP 行数: {arp_mod.get('total_rows', 0)}"]
            for x in arp_mod.get("spoof_candidates", [])[:10]:
                mobile_lines.append(f"- ARP 欺骗嫌疑: {x.get('ip', '')} macs={','.join(x.get('macs', []))}")
        if icmp_mod:
            mobile_lines.append(f"ICMP 可疑载荷: {icmp_mod.get('suspicious_payload_count', 0)}")
        if scsi_mod:
            mobile_lines.append(f"SCSI 行数: {scsi_mod.get('total_rows', 0)}")
        if ipid_mod:
            mobile_lines.append(f"IPID 行数: {ipid_mod.get('total_rows', 0)}")
            for x in ipid_mod.get("predictable_sources", [])[:12]:
                mobile_lines.append(f"- predictable_ipid: {x.get('src', '')} ratio={x.get('small_step_ratio', 0)}")
        self._set_text(self.txt_mobile, "\n".join(mobile_lines))

        rdp = p.get("rdp_analysis", {}) if isinstance(p.get("rdp_analysis", {}), dict) else {}
        rdp_lines: List[str] = ["RDP 流量分析", ""]
        if rdp:
            rdp_lines.append(f"RDP 行数: {rdp.get('total_rows', 0)}")
            rdp_lines.append(f"键入按键数量: {rdp.get('typed_key_count', 0)}")
            rdp_lines.append(f"流数量: {', '.join([f'{s}({c})' for s, c in rdp.get('top_streams', [])[:8]]) or '无'}")
            users = rdp.get("top_users", [])
            if users:
                rdp_lines += ["", "高频用户:"]
                for u, c in users[:15]:
                    rdp_lines.append(f"- {u} ({c})")
            clients = rdp.get("top_clients", [])
            if clients:
                rdp_lines += ["", "高频客户端:"]
                for u, c in clients[:15]:
                    rdp_lines.append(f"- {u} ({c})")
            servers = rdp.get("top_servers", [])
            if servers:
                rdp_lines += ["", "高频服务端:"]
                for u, c in servers[:15]:
                    rdp_lines.append(f"- {u} ({c})")
            toks = rdp.get("credential_like_tokens", [])
            if toks:
                rdp_lines += ["", "疑似凭据键入片段:"]
                for x in toks[:20]:
                    rdp_lines.append(f"- {x}")
            pw = rdp.get("password_candidates", [])
            if pw:
                rdp_lines += ["", "密码候选:"]
                for x in pw[:25]:
                    rdp_lines.append(f"- {x}")
            apw = rdp.get("archive_password_candidates", [])
            if apw:
                rdp_lines += ["", "压缩包密码候选:"]
                for x in apw[:20]:
                    rdp_lines.append(f"- {x}")
            cookie_samples = rdp.get("cookie_samples", [])
            if cookie_samples:
                rdp_lines += ["", "RDP Cookie 样例:"]
                for x in cookie_samples[:15]:
                    rdp_lines.append(
                        "- frame={frame} stream={stream} {src}->{dst} cookie={cookie}".format(
                            frame=x.get("frame", ""),
                            stream=x.get("stream", ""),
                            src=x.get("src", ""),
                            dst=x.get("dst", ""),
                            cookie=wirehawk.short(str(x.get("cookie", "")), 180),
                        )
                    )
            typed_tokens = rdp.get("typed_tokens", [])
            if typed_tokens:
                rdp_lines += ["", "键入 token 样例:"]
                for x in typed_tokens[:30]:
                    rdp_lines.append(f"- {x}")
            dedup_text = (rdp.get("decoded_text_dedup", "") or "").strip()
            if dedup_text:
                rdp_lines += ["", "解码文本(去重):", wirehawk.short(dedup_text, 1200)]
            unshifted = (rdp.get("decoded_text_unshifted_dedup", "") or "").strip()
            if unshifted:
                rdp_lines += ["", "解码文本(未Shift去重):", wirehawk.short(unshifted, 1200)]
            keyline = (rdp.get("dedup_key_line", "") or "").strip()
            if keyline:
                rdp_lines += ["", "去重按键名:", wirehawk.short(keyline, 1200)]
            preview = (rdp.get("typed_preview", "") or "").strip()
            if preview:
                rdp_lines += ["", "键入预览:", wirehawk.short(preview, 800)]
            if not preview and not dedup_text and not unshifted and not pw and not apw and not typed_tokens:
                rdp_lines += ["", "当前 RDP 页有解析结果，但当前样本没有可直接展示的文本内容。"]
            if rdp_tls_mod and int(rdp_tls_mod.get("tls_frames", 0) or 0) > 0:
                rdp_lines += [
                    "",
                    "RDP over TLS 说明:",
                    f"- {rdp_tls_mod.get('summary', '')}",
                    f"- can_attempt_tls_decrypt={rdp_tls_mod.get('can_attempt_tls_decrypt', False)}",
                ]
                blocker = str(rdp_tls_mod.get("decryption_blocker", "") or "").strip()
                if blocker:
                    rdp_lines.append(f"- blocker: {blocker}")
                if rdp_tls_mod.get("certificate_files", []):
                    rdp_lines.append(
                        "- exported cert sha256: "
                        + ", ".join([str(x.get("sha256", "")) for x in rdp_tls_mod.get("certificate_files", [])[:4]])
                    )
        else:
            rdp_lines.append("summary 中未包含 rdp_analysis 模块。")
        self._set_text(self.txt_rdp, "\n".join(rdp_lines))
        if rdp and int(rdp.get("typed_key_count", 0) or 0) > 0 and self.result_nav_listbox is not None:
            try:
                idx = RESULT_NAV_LABELS.index("RDP 分析")
                self.result_nav_listbox.selection_clear(0, tk.END)
                self.result_nav_listbox.selection_set(idx)
                self.result_nav_listbox.activate(idx)
                self.result_nav_listbox.see(idx)
            except Exception:
                pass
        if bt_mod and int(bt_mod.get("total_rows", 0) or 0) > 0:
            self.notebook.select(self.tab_ble)
        elif can_uds_mod and int(can_uds_mod.get("total_rows", 0) or 0) > 0:
            self.notebook.select(self.tab_canuds)
        else:
            self.notebook.select(1)

    def start_analysis(self) -> None:
        if self.running:
            return
        inp = self.var_input.get().strip()
        out = self.var_output.get().strip()
        self.notebook.select(self.tab_map["实时日志"])
        self.var_status.set("准备开始分析...")
        self._log("[*] 收到开始分析请求")
        if not inp:
            self._log("[!] 未选择输入文件或目录")
            messagebox.showwarning("需要输入", "请选择输入文件或目录。")
            return
        if not out:
            self._log("[!] 未选择输出目录")
            messagebox.showwarning("需要输出目录", "请选择输出目录。")
            return

        self.total_files = 0
        self.current_files = 0
        self._set_progress_bar(0, 0, mode="determinate", running=False, detail="等待开始")
        self._log("=" * 68)
        self._log(f"开始时间: {wirehawk.now_iso()}")
        self._log(f"输入路径: {inp}")
        self._log(f"输出路径: {out}")
        self._set_running(True)

        self.worker = threading.Thread(target=self._worker_run, daemon=True)
        self.worker.start()

    def _worker_run(self) -> None:
        try:
            self.msg_queue.put(("log", "[*] 分析线程已启动"))
            inp = Path(self.var_input.get().strip()).expanduser().resolve()
            out_root = self._resolve_output_dir(self.var_output.get().strip())
            wirehawk.ensure_dir(out_root)

            tshark_path = self.var_tshark.get().strip() or None
            hashcat_path = self.var_hashcat.get().strip() or None
            rockyou_path = self.var_rockyou.get().strip() or None
            tls_keylog = self.var_tls_keylog.get().strip() or None
            tls_keys = [x.strip() for x in self.var_tls_keys.get().split(";") if x.strip()]
            ntlm_password = self.var_ntlm_password.get().strip() or None
            ws_mode = self.var_ws_mode.get().strip() or "auto"
            ws_style = self.var_ws_style.get().strip() or "auto"
            ws_keyword = self.var_ws_keyword.get().strip() or None
            ws_secret = self.var_ws_secret.get().strip() or None
            ws_filter = self.var_ws_filter.get().strip() or None
            winrm_mode = self.var_winrm_mode.get().strip() or "ntlm"
            winrm_port = self.var_winrm_port.get().strip() or None
            shiro_mode = self.var_shiro_mode.get().strip() or "auto"
            shiro_keyword = self.var_shiro_keyword.get().strip() or "rememberMe"
            shiro_key = self.var_shiro_key.get().strip() or None
            enable_hashcat = bool(self.var_enable_hashcat.get())
            hashcat_runtime = max(0, int(self.var_hashcat_runtime.get()))

            args = SimpleNamespace(
                no_export_objects=bool(self.var_no_export.get()),
                generic_limit=int(self.var_generic_limit.get()),
                max_text_blobs=int(self.var_max_blobs.get()),
                max_text_chars=int(self.var_max_chars.get()),
                max_findings=int(self.var_max_findings.get()),
                module_row_limit=int(self.var_module_row_limit.get()),
                follow_row_limit=int(self.var_follow_row_limit.get()),
                large_capture_threshold_mb=int(self.var_large_capture_threshold_mb.get()),
                no_auto_large_mode=(not bool(self.var_auto_large_mode.get())),
                keep_export_objects_on_large=False,
                protocol_scope=self.var_protocol_scope.get().strip() or "smart",
                selected_modules=self._selected_protocol_modules(),
                keywords=None,
                plaintext_rules=self.var_plaintext_rules.get().strip() or None,
                sql_regex=self.var_sql_regex.get().strip() or None,
                ntlm_password=ntlm_password,
                hashcat=hashcat_path,
                rockyou=rockyou_path,
                disable_hashcat=(not enable_hashcat),
                hashcat_runtime=hashcat_runtime,
                cobalt_beacon_keys=(self.var_cobalt_beacon_keys.get().strip() or None),
                cobalt_minidump=(self.var_cobalt_minidump.get().strip() or None),
                java_path=(self.var_java_path.get().strip() or None),
                rdp_private_key=(self.var_rdp_private_key.get().strip() or None),
                rdp_keylog=(self.var_rdp_keylog.get().strip() or None),
                antsword_rsa_public_key=(self.var_antsword_rsa_public_key.get().strip() or None),
                ws_mode=ws_mode,
                ws_style=ws_style,
                ws_keyword=ws_keyword,
                ws_secret=ws_secret,
                ws_filter=ws_filter,
                winrm_mode=winrm_mode,
                winrm_port=winrm_port,
                shiro_mode=shiro_mode,
                shiro_keyword=shiro_keyword,
                shiro_key=shiro_key,
            )

            if enable_hashcat:
                self.msg_queue.put(("log", f"Hashcat 破解: 已启用 (runtime={hashcat_runtime}s)"))
                if hashcat_path:
                    self.msg_queue.put(("log", f"Hashcat 路径提示: {hashcat_path}"))
                if rockyou_path:
                    self.msg_queue.put(("log", f"rockyou 路径提示: {rockyou_path}"))
            else:
                self.msg_queue.put(("log", "Hashcat 破解: 已禁用"))
            self.msg_queue.put(
                (
                    "log",
                    "WebShell设置: mode={mode} style={style} keyword={kw} filter={flt} WinRM={wmode}/{wport} Shiro={smode}/{skw} 协议策略={scope}".format(
                        mode=ws_mode,
                        style=ws_style,
                        kw=ws_keyword or "-",
                        flt=ws_filter or "-",
                        wmode=winrm_mode,
                        wport=winrm_port or "-",
                        smode=shiro_mode,
                        skw=shiro_keyword or "-",
                        scope=args.protocol_scope,
                    ),
                )
            )
            extract_root = out_root / "_capture_extract"
            files = wirehawk.collect_inputs(inp, extract_root=extract_root)
            if not files:
                raise RuntimeError(f"输入中未找到抓包或zip文件: {inp}")

            index: Dict[str, Any] = {
                "tool": "WireHawk",
                "version": APP_VERSION,
                "started_at": wirehawk.now_iso(),
                "input": str(inp),
                "output_root": str(out_root),
                "files": [],
                "errors": [],
            }

            self.msg_queue.put(("progress", {"current": 0, "total": 0, "phase": "collecting", "detail": "收集输入文件中"}))
            total = len(files)
            self.msg_queue.put(("progress", {"current": 0, "total": total, "phase": "prepare", "detail": "开始批量分析"}))
            self.msg_queue.put(("log", f"待分析文件数: {total}"))
            self.msg_queue.put(("log", "[*] 已进入实际分析阶段"))
            ts: Optional[wirehawk.TShark] = None

            for i, cap in enumerate(files, 1):
                safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", cap.stem) + f"_{i:03d}"
                out_dir = out_root / safe_name
                wirehawk.ensure_dir(out_dir)
                preview_payload: Dict[str, Any] | None = None
                self.msg_queue.put(
                    (
                        "progress",
                        {
                            "current": i - 1,
                            "total": total,
                            "phase": "analyzing",
                            "sub": 0.35,
                            "detail": f"[{i}/{total}] {wirehawk.short(cap.display_path, 90)}",
                        },
                    )
                )
                self.msg_queue.put(("log", f"[{i}/{total}] 正在分析 {cap.display_path}"))
                if cap.note:
                    self.msg_queue.put(("log", f"[提示] {cap.note}"))

                try:
                    if cap.analysis_path.suffix.lower() in wirehawk.CAN_ASC_SUFFIX:
                        summary = wirehawk.analyze_can_asc(cap.analysis_path, out_dir, args, input_label=cap.display_path)
                    else:
                        if ts is None:
                            ts = wirehawk.TShark(tshark_path, tls_keylog, tls_keys, ntlm_password)
                            self.msg_queue.put(("log", f"使用 tshark: {ts.path}"))
                        def _progress_cb(done: int, total_steps: int, detail: str = "") -> None:
                            try:
                                total_steps_i = max(1, int(total_steps))
                                done_i = max(0, min(int(done), total_steps_i))
                                sub = done_i / total_steps_i
                            except Exception:
                                sub = 0.0
                            self.msg_queue.put(
                                (
                                    "progress",
                                    {
                                        "current": i - 1,
                                        "total": total,
                                        "phase": "per_file",
                                        "sub": sub,
                                        "detail": f"[{i}/{total}] {detail or wirehawk.short(cap.display_path, 90)}",
                                    },
                                )
                            )

                        args.progress_callback = _progress_cb
                        summary = wirehawk.analyze_pcap(ts, cap.analysis_path, out_dir, args, input_label=cap.display_path)
                    index["files"].append(
                        {
                            "input_file": cap.display_path,
                            "output_dir": str(out_dir),
                            "secret_count": summary["secret_count"],
                            "command_count": summary["command_count"],
                            "event_count": summary["event_count"],
                        }
                    )
                    self.msg_queue.put(("log", f"[OK] {cap.stem} | secrets={summary['secret_count']} commands={summary['command_count']} events={summary['event_count']}"))
                    preview_payload = self._preview_payload(summary, cap.display_path, out_dir)
                except Exception as e:
                    index["errors"].append(
                        {
                            "input_file": cap.display_path,
                            "error": str(e),
                            "traceback": traceback.format_exc(limit=2),
                        }
                    )
                    self.msg_queue.put(("log", f"[错误] {cap.display_path}: {e}"))

                self.msg_queue.put(
                    (
                        "progress",
                        {
                            "current": i,
                            "total": total,
                            "phase": "done_file",
                            "detail": f"已完成 {i}/{total}",
                        },
                    )
                )
                if preview_payload is not None:
                    self.msg_queue.put(("preview", preview_payload))

            index["finished_at"] = wirehawk.now_iso()
            idx = out_root / "index.json"
            idx.write_text(json.dumps(index, ensure_ascii=False, indent=2), encoding="utf-8")
            (out_root / "index.md").write_text(build_index_md(index), encoding="utf-8")
            try:
                mapping = wirehawk.build_challenge_answer_mapping(index, out_root)
                index["answer_mapping"] = {
                    "json": str(out_root / "challenge_answer_mapping.json"),
                    "markdown": str(out_root / "challenge_answer_mapping.md"),
                    "resolved": int(mapping.get("resolved", 0) or 0),
                    "candidate_only": int(mapping.get("candidate_only", 0) or 0),
                    "unresolved": int(mapping.get("unresolved", 0) or 0),
                }
                idx.write_text(json.dumps(index, ensure_ascii=False, indent=2), encoding="utf-8")
                self.msg_queue.put(
                    (
                        "log",
                        "[*] answer mapping: {path} (resolved={r} candidate_only={c} unresolved={u})".format(
                            path=str(out_root / "challenge_answer_mapping.json"),
                            r=index["answer_mapping"]["resolved"],
                            c=index["answer_mapping"]["candidate_only"],
                            u=index["answer_mapping"]["unresolved"],
                        ),
                    )
                )
            except Exception as e:
                self.msg_queue.put(("log", f"[!] answer mapping failed: {e}"))
            self.msg_queue.put(("done", {"errors": len(index["errors"]), "index": str(idx)}))
        except Exception as e:
            self.msg_queue.put(("log", f"[致命错误] {e}"))
            self.msg_queue.put(("log", traceback.format_exc(limit=5)))
            self.msg_queue.put(("done", {"errors": 1}))
    def load_last_result(self) -> None:
        out = self.var_output.get().strip()
        if not out:
            messagebox.showwarning("输出目录", "请先选择输出目录。")
            return
        out_root = self._resolve_output_dir(out)
        idx = out_root / "index.json"
        if not idx.exists():
            messagebox.showwarning("输出目录", f"未找到 index.json: {idx}")
            return

        try:
            index = json.loads(idx.read_text(encoding="utf-8"))
        except Exception as e:
            messagebox.showerror("加载错误", f"解析 index.json 失败:\n{e}")
            return

        files = index.get("files", [])
        if not files:
            errs = index.get("errors", [])
            if errs:
                self._log(f"[!] index.json 中有 {len(errs)} 个错误，且无成功文件。")
                self._log(f"[!] 示例错误: {wirehawk.short(str(errs[0].get('error', '')), 260)}")
            messagebox.showwarning("输出目录", "index.json 中没有成功结果。")
            return

        latest = files[-1]
        out_dir = Path(latest.get("output_dir", ""))
        summary_file = out_dir / "summary.json"
        if not summary_file.exists():
            messagebox.showerror("加载错误", f"未找到 summary.json:\n{summary_file}")
            return

        try:
            summary = json.loads(summary_file.read_text(encoding="utf-8"))
        except Exception as e:
            messagebox.showerror("加载错误", f"解析 summary.json 失败:\n{e}")
            return

        payload = self._preview_payload(summary, latest.get("input_file", ""), out_dir)
        self._render_preview(payload)
        self._log(f"已加载结果: {summary_file}")


def main() -> int:
    app = WireHawkGUI()
    app.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
