#!/usr/bin/env python3
from __future__ import annotations

import argparse
import base64
import bz2
import csv
import datetime as dt
import gzip
import html
import hashlib
import hmac
import ipaddress
import io
import json
import lzma
import math
import os
import re
import shutil
import struct
import subprocess
import sys
import traceback
import urllib.parse
import zipfile
import zlib
from collections import Counter, defaultdict
from dataclasses import dataclass
import importlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

PCAP_SUFFIX = (".pcap", ".pcapng", ".cap")
CAN_ASC_SUFFIX = (".asc",)
ZIP_SUFFIX = (".zip",)
EXPORT_OBJECTS = ("dicom", "ftp-data", "http", "imf", "smb", "tftp")
DEFAULT_ZIP_PASSWORDS = ("infected", "malware", "password")
APP_VERSION = "1.0.3"
SKIP_SCAN_DIRS = {
    ".git",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".wirehawk_extract",
    "_capture_extract",
    ".pyinstaller",
    ".pyinstaller_local",
    "build",
    "dist",
    "dist_v26",
}

RAW_MAGIC_SIGNATURES: List[Tuple[str, bytes, str]] = [
    ("png", b"\x89PNG\r\n\x1a\n", "png"),
    ("jpg", b"\xFF\xD8\xFF", "jpg"),
    ("ole", b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1", "doc"),
    ("gif87", b"GIF87a", "gif"),
    ("gif89", b"GIF89a", "gif"),
    ("zip", b"PK\x03\x04", "zip"),
    ("gzip", b"\x1f\x8b\x08", "gz"),
    ("pdf", b"%PDF-", "pdf"),
    ("7z", b"7z\xBC\xAF\x27\x1C", "7z"),
    ("rar4", b"Rar!\x1A\x07\x00", "rar"),
    ("rar5", b"Rar!\x1A\x07\x01\x00", "rar"),
    ("elf", b"\x7fELF", "elf"),
    ("pe", b"MZ", "exe"),
    ("riff", b"RIFF", "wav"),
    ("ogg", b"OggS", "ogg"),
]

RAW_XOR_MAGIC_SIGNATURES: List[Tuple[str, bytes, str]] = [
    ("png", b"\x89PNG\r\n\x1a\n", "png"),
    ("ole", b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1", "doc"),
    ("gif87", b"GIF87a", "gif"),
    ("gif89", b"GIF89a", "gif"),
    ("zip", b"PK\x03\x04", "zip"),
    ("pdf", b"%PDF-", "pdf"),
    ("7z", b"7z\xBC\xAF\x27\x1C", "7z"),
    ("rar4", b"Rar!\x1A\x07\x00", "rar"),
    ("rar5", b"Rar!\x1A\x07\x01\x00", "rar"),
    ("elf", b"\x7fELF", "elf"),
    ("riff", b"RIFF", "wav"),
    ("ogg", b"OggS", "ogg"),
]

CAN_ASC_LINE_PAT = re.compile(
    r"^\s*(?P<ts>\d+(?:\.\d+)?)\s+\d+\s+(?P<canid>[0-9A-Fa-f]+)\s+"
    r"(?P<direction>Rx|Tx)\s+\S+\s+(?P<dlc>\d+)\s*(?P<data>.*)$"
)

UDS_SERVICE_NAMES: Dict[int, str] = {
    0x10: "DiagnosticSessionControl",
    0x11: "ECUReset",
    0x19: "ReadDTCInformation",
    0x22: "ReadDataByIdentifier",
    0x23: "ReadMemoryByAddress",
    0x27: "SecurityAccess",
    0x2E: "WriteDataByIdentifier",
    0x31: "RoutineControl",
    0x34: "RequestDownload",
    0x35: "RequestUpload",
    0x36: "TransferData",
    0x37: "RequestTransferExit",
    0x3E: "TesterPresent",
    0x85: "ControlDTCSetting",
}


@dataclass
class CaptureInput:
    analysis_path: Path
    display_path: str
    stem: str
    source_kind: str
    archive_member: str = ""
    note: str = ""


def _raise_csv_field_limit() -> None:
    # Avoid "_csv.Error: field larger than field limit (131072)" on big payload fields.
    limit = sys.maxsize
    while True:
        try:
            csv.field_size_limit(limit)
            return
        except OverflowError:
            limit //= 10


_raise_csv_field_limit()


def now_iso() -> str:
    return dt.datetime.utcnow().replace(microsecond=0).isoformat() + "Z"


def clean_text(s: str) -> str:
    if not s:
        return ""
    x = "".join(ch if (ch.isprintable() or ch in "\r\n\t") else " " for ch in s)
    return x.strip()


def short(s: str, n: int = 180) -> str:
    s = clean_text(s)
    return s if len(s) <= n else s[: n - 3] + "..."


def compact_preview_text(text: str) -> str:
    x = str(text or "")
    if not x:
        return ""
    try:
        x = html.unescape(x)
    except Exception:
        pass
    x = re.sub(r"(?is)<script.*?</script>", " ", x)
    x = re.sub(r"(?is)<style.*?</style>", " ", x)
    x = re.sub(r"(?is)<[^>]+>", " ", x)
    x = "".join(ch if ch.isprintable() else " " for ch in x)
    x = re.sub(r"\s+", " ", x).strip()
    return x


def ip_is_private(value: str) -> bool:
    s = str(value or "").strip()
    if not s:
        return False
    try:
        return ipaddress.ip_address(s).is_private
    except ValueError:
        return False


def looks_like_der_cert_hex(value: str) -> bool:
    s = re.sub(r"\s+", "", str(value or ""))
    if not s or len(s) < 16:
        return False
    if not re.fullmatch(r"[0-9A-Fa-f]+", s):
        return False
    return s.startswith("3082")


def extract_match_snippet(text: str, needle: str, radius: int = 120, max_len: int = 320) -> str:
    src = compact_preview_text(text or "")
    nd = compact_preview_text(needle or "")
    if not src:
        return ""
    if not nd:
        return short(src, max(80, min(max_len, radius * 2)))
    src_l = src.lower()
    nd_l = nd.lower()
    idx = src_l.find(nd_l)
    if idx < 0:
        return short(src, max(80, min(max_len, radius * 2)))
    st = max(0, idx - radius)
    ed = min(len(src), idx + len(nd) + radius)
    seg = src[st:ed]
    if st > 0:
        seg = "..." + seg
    if ed < len(src):
        seg = seg + "..."
    return short(seg, max(120, min(max_len, radius * 2 + len(nd) + 12)))


def extract_span_snippet(text: str, start: int, end: int, radius: int = 96, max_len: int = 320) -> str:
    src = str(text or "")
    if not src:
        return ""
    n = len(src)
    st = max(0, min(n, int(start) - radius))
    ed = max(st, min(n, int(end) + radius))
    seg = src[st:ed]
    seg = "".join(ch if (ch.isprintable() or ch in "\r\n\t") else " " for ch in seg)
    seg = re.sub(r"\s+", " ", seg).strip()
    if not seg:
        return ""
    if st > 0:
        seg = "..." + seg
    if ed < n:
        seg = seg + "..."
    return short(seg, max(120, min(max_len, radius * 2 + 80)))


def find_plaintext_rule_matches(
    text: str,
    text_lower: str,
    rule: Dict[str, Any],
    max_matches: int = 24,
) -> List[Tuple[int, int, str]]:
    out: List[Tuple[int, int, str]] = []
    if not text:
        return out
    kind = str(rule.get("kind", "literal"))
    if kind == "regex":
        rgx = rule.get("regex")
        if rgx is None:
            return out
        try:
            for m in rgx.finditer(text):
                st = int(m.start())
                ed = int(m.end())
                if ed <= st:
                    continue
                mv = clean_text(m.group(0))
                if not mv:
                    continue
                out.append((st, ed, mv))
                if len(out) >= max_matches:
                    break
        except Exception:
            return []
        return out

    needle = str(rule.get("needle", "")).strip().lower()
    if not needle:
        return out
    pos = 0
    n = len(needle)
    while pos < len(text_lower):
        idx = text_lower.find(needle, pos)
        if idx < 0:
            break
        seg = clean_text(text[idx : idx + n])
        if not seg:
            seg = clean_text(str(rule.get("raw", needle)))
        out.append((idx, idx + n, seg))
        if len(out) >= max_matches:
            break
        pos = idx + max(1, n)
    return out


def extract_printable_runs(data: bytes, min_len: int = 4, max_items: int = 12) -> List[str]:
    if not data:
        return []
    out: List[str] = []
    for m in re.finditer(rb"[ -~]{4,512}", data):
        s = clean_text(m.group(0).decode("utf-8", errors="ignore"))
        if not s or len(s) < min_len:
            continue
        out.append(s)
        if len(out) >= max_items:
            break
    return out


def is_hex_dump_like_text(text: str, min_chars: int = 24) -> bool:
    t = str(text or "").strip()
    if not t:
        return False
    compact = re.sub(r"[\s:\-_,|]+", "", t)
    if len(compact) < min_chars:
        return False
    if re.fullmatch(r"[0-9a-fA-F]+", compact):
        return True
    hex_chars = sum(1 for ch in compact if ch in "0123456789abcdefABCDEF")
    ratio = float(hex_chars) / float(max(1, len(compact)))
    return ratio >= 0.96


def safe_console_text(s: Any, stream: Optional[Any] = None) -> str:
    text = str(s or "")
    out_stream = stream if stream is not None else sys.stdout
    enc = getattr(out_stream, "encoding", None) or "utf-8"
    try:
        text.encode(enc, errors="strict")
        return text
    except Exception:
        try:
            return text.encode(enc, errors="backslashreplace").decode(enc, errors="ignore")
        except Exception:
            return text.encode("utf-8", errors="backslashreplace").decode("utf-8", errors="ignore")


def split_agg(v: str) -> List[str]:
    if not v:
        return []
    return [x for x in v.split("||") if x]


def first_agg(v: str) -> str:
    xs = split_agg(v)
    return xs[0] if xs else ""


def as_float(v: str) -> Optional[float]:
    try:
        return float(v)
    except Exception:
        return None


def render_time(epoch: Optional[float]) -> str:
    if epoch is None:
        return ""
    try:
        return dt.datetime.utcfromtimestamp(epoch).isoformat() + "Z"
    except Exception:
        return ""


def is_hex(s: str) -> bool:
    s = s.strip()
    return len(s) >= 2 and len(s) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", s) is not None


def parse_int_tokens(raw: str) -> List[int]:
    if not raw:
        return []
    out: List[int] = []
    for t in re.findall(r"0x[0-9a-fA-F]+|\d+", raw):
        try:
            if t.lower().startswith("0x"):
                out.append(int(t, 16))
            else:
                out.append(int(t, 10))
        except Exception:
            continue
    return out


def parse_ntlm_msg_type(raw: str) -> Optional[int]:
    vals = parse_int_tokens(raw)
    if not vals:
        return None
    v = int(vals[0])
    return v if v > 0 else None


def build_hashcat_ntlmv2_5600(username: str, domain: str, challenge_hex: str, response_hex: str) -> str:
    usr = (username or "").strip()
    dom = (domain or "").strip()
    ch = (challenge_hex or "").strip()
    resp = (response_hex or "").strip()
    if not usr or not is_hex(ch) or len(ch) != 16 or not is_hex(resp) or len(resp) < 34:
        return ""
    ntproof = resp[:32]
    blob = resp[32:]
    if not is_hex(ntproof) or not is_hex(blob):
        return ""
    return f"{usr}::{dom}:{ch}:{ntproof}:{blob}"


def normalize_hashcat_ntlmv2_5600(raw: str) -> str:
    s = (raw or "").strip()
    if not s:
        return ""
    m_std = re.fullmatch(r"([^:]+)::([^:]*):([0-9a-fA-F]{16}):([0-9a-fA-F]{32}):([0-9a-fA-F]+)", s)
    if m_std:
        return f"{m_std.group(1)}::{m_std.group(2)}:{m_std.group(3)}:{m_std.group(4)}:{m_std.group(5)}"
    m_old = re.fullmatch(r"([^:]+)::([^:]*):([0-9a-fA-F]{16}):([0-9a-fA-F]+)", s)
    if m_old:
        usr = m_old.group(1)
        dom = m_old.group(2)
        ch = m_old.group(3)
        resp = m_old.group(4)
        return build_hashcat_ntlmv2_5600(usr, dom, ch, resp)
    return ""


def hashcat_5600_from_item(item: Dict[str, Any]) -> str:
    v = normalize_hashcat_ntlmv2_5600((item.get("hashcat_ntlmv2") or "").strip())
    if v:
        return v
    v2 = normalize_hashcat_ntlmv2_5600((item.get("hashcat_ntlmv2_raw") or "").strip())
    if v2:
        return v2
    return build_hashcat_ntlmv2_5600(
        username=(item.get("username") or ""),
        domain=(item.get("domain") or ""),
        challenge_hex=(item.get("challenge") or ""),
        response_hex=(item.get("response") or ""),
    )


def _rotl32(v: int, n: int) -> int:
    return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF


def _md4_digest(msg: bytes) -> bytes:
    # Fallback for environments where OpenSSL does not provide MD4.
    def f(x: int, y: int, z: int) -> int:
        return ((x & y) | (~x & z)) & 0xFFFFFFFF

    def g(x: int, y: int, z: int) -> int:
        return ((x & y) | (x & z) | (y & z)) & 0xFFFFFFFF

    def h(x: int, y: int, z: int) -> int:
        return (x ^ y ^ z) & 0xFFFFFFFF

    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    length = len(msg)
    pad = msg + b"\x80" + (b"\x00" * ((56 - (length + 1) % 64) % 64)) + struct.pack("<Q", length * 8)
    for i in range(0, len(pad), 64):
        x = list(struct.unpack("<16I", pad[i : i + 64]))
        aa, bb, cc, dd = a, b, c, d

        s1 = (3, 7, 11, 19)
        for j in range(16):
            k = j
            s = s1[j % 4]
            if j % 4 == 0:
                a = _rotl32((a + f(b, c, d) + x[k]) & 0xFFFFFFFF, s)
            elif j % 4 == 1:
                d = _rotl32((d + f(a, b, c) + x[k]) & 0xFFFFFFFF, s)
            elif j % 4 == 2:
                c = _rotl32((c + f(d, a, b) + x[k]) & 0xFFFFFFFF, s)
            else:
                b = _rotl32((b + f(c, d, a) + x[k]) & 0xFFFFFFFF, s)

        s2 = (3, 5, 9, 13)
        order2 = (0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15)
        for j, k in enumerate(order2):
            s = s2[j % 4]
            if j % 4 == 0:
                a = _rotl32((a + g(b, c, d) + x[k] + 0x5A827999) & 0xFFFFFFFF, s)
            elif j % 4 == 1:
                d = _rotl32((d + g(a, b, c) + x[k] + 0x5A827999) & 0xFFFFFFFF, s)
            elif j % 4 == 2:
                c = _rotl32((c + g(d, a, b) + x[k] + 0x5A827999) & 0xFFFFFFFF, s)
            else:
                b = _rotl32((b + g(c, d, a) + x[k] + 0x5A827999) & 0xFFFFFFFF, s)

        s3 = (3, 9, 11, 15)
        order3 = (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)
        for j, k in enumerate(order3):
            s = s3[j % 4]
            if j % 4 == 0:
                a = _rotl32((a + h(b, c, d) + x[k] + 0x6ED9EBA1) & 0xFFFFFFFF, s)
            elif j % 4 == 1:
                d = _rotl32((d + h(a, b, c) + x[k] + 0x6ED9EBA1) & 0xFFFFFFFF, s)
            elif j % 4 == 2:
                c = _rotl32((c + h(d, a, b) + x[k] + 0x6ED9EBA1) & 0xFFFFFFFF, s)
            else:
                b = _rotl32((b + h(c, d, a) + x[k] + 0x6ED9EBA1) & 0xFFFFFFFF, s)

        a = (a + aa) & 0xFFFFFFFF
        b = (b + bb) & 0xFFFFFFFF
        c = (c + cc) & 0xFFFFFFFF
        d = (d + dd) & 0xFFFFFFFF
    return struct.pack("<4I", a, b, c, d)


def _nt_hash(password: str) -> bytes:
    raw = password.encode("utf-16le", errors="ignore")
    try:
        h = hashlib.new("md4")
        h.update(raw)
        return h.digest()
    except Exception:
        return _md4_digest(raw)


def _hmac_md5(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.md5).digest()


def _rc4_crypt(key: bytes, data: bytes) -> bytes:
    if not key:
        return b""
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    i = 0
    j = 0
    out = bytearray()
    for b in data:
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        k = s[(s[i] + s[j]) & 0xFF]
        out.append(b ^ k)
    return bytes(out)


def _endpoint_key(src: str, dst: str) -> Tuple[str, str]:
    a = (src or "").strip()
    b = (dst or "").strip()
    return (a, b) if a <= b else (b, a)


def _derive_ntlmv2_session_keys(
    username: str,
    domain: str,
    password: str,
    challenge_hex: str,
    response_hex: str,
    encrypted_session_key_hex: str,
) -> Optional[Dict[str, str]]:
    usr = (username or "").strip()
    pwd = password or ""
    ch = (challenge_hex or "").strip()
    resp = (response_hex or "").strip()
    if not usr or not pwd or not is_hex(ch) or len(ch) != 16 or not is_hex(resp) or len(resp) < 32:
        return None
    try:
        ch_b = bytes.fromhex(ch)
        resp_b = bytes.fromhex(resp)
    except Exception:
        return None
    ntproof = resp_b[:16]
    blob = resp_b[16:]
    if not blob:
        return None

    dom0 = (domain or "").strip()
    dom_cands = [dom0]
    if dom0 == ".":
        dom_cands.append("")
    if dom0 and dom0.upper() != dom0:
        dom_cands.append(dom0.upper())
    if dom0 and dom0.lower() != dom0:
        dom_cands.append(dom0.lower())

    enc = (encrypted_session_key_hex or "").strip()
    enc_b = b""
    if enc and is_hex(enc) and len(enc) == 32:
        try:
            enc_b = bytes.fromhex(enc)
        except Exception:
            enc_b = b""

    nt = _nt_hash(pwd)
    seen = set()
    for dom_try in dom_cands:
        if dom_try in seen:
            continue
        seen.add(dom_try)
        user_dom = (usr.upper() + dom_try).encode("utf-16le", errors="ignore")
        ntlmv2_hash = _hmac_md5(nt, user_dom)
        expected_ntproof = _hmac_md5(ntlmv2_hash, ch_b + blob)
        if expected_ntproof != ntproof:
            continue
        session_base_key = _hmac_md5(ntlmv2_hash, ntproof)
        exported_session_key = _rc4_crypt(session_base_key, enc_b) if enc_b else session_base_key
        return {
            "nt_hash": nt.hex(),
            "domain_used": dom_try,
            "session_base_key": session_base_key.hex(),
            "encrypted_session_key": enc_b.hex() if enc_b else "",
            "exported_session_key": exported_session_key.hex(),
        }
    return None


def _derive_ntlmv2_session_keys_from_nt_hash(
    username: str,
    domain: str,
    nt_hash_hex: str,
    challenge_hex: str,
    response_hex: str,
    encrypted_session_key_hex: str,
) -> Optional[Dict[str, str]]:
    usr = (username or "").strip()
    nt_hash = (nt_hash_hex or "").strip()
    ch = (challenge_hex or "").strip()
    resp = (response_hex or "").strip()
    if not usr or not is_hex(nt_hash) or len(nt_hash) != 32 or not is_hex(ch) or len(ch) != 16 or not is_hex(resp) or len(resp) < 32:
        return None
    try:
        nt = bytes.fromhex(nt_hash)
        ch_b = bytes.fromhex(ch)
        resp_b = bytes.fromhex(resp)
    except Exception:
        return None
    ntproof = resp_b[:16]
    blob = resp_b[16:]
    if not blob:
        return None

    dom0 = (domain or "").strip()
    dom_cands = [dom0]
    if dom0 == ".":
        dom_cands.append("")
    if dom0 and dom0.upper() != dom0:
        dom_cands.append(dom0.upper())
    if dom0 and dom0.lower() != dom0:
        dom_cands.append(dom0.lower())

    enc = (encrypted_session_key_hex or "").strip()
    enc_b = b""
    if enc and is_hex(enc) and len(enc) == 32:
        try:
            enc_b = bytes.fromhex(enc)
        except Exception:
            enc_b = b""

    seen = set()
    for dom_try in dom_cands:
        if dom_try in seen:
            continue
        seen.add(dom_try)
        user_dom = (usr.upper() + dom_try).encode("utf-16le", errors="ignore")
        ntlmv2_hash = _hmac_md5(nt, user_dom)
        expected_ntproof = _hmac_md5(ntlmv2_hash, ch_b + blob)
        if expected_ntproof != ntproof:
            continue
        session_base_key = _hmac_md5(ntlmv2_hash, ntproof)
        exported_session_key = _rc4_crypt(session_base_key, enc_b) if enc_b else session_base_key
        return {
            "nt_hash": nt.hex(),
            "domain_used": dom_try,
            "session_base_key": session_base_key.hex(),
            "encrypted_session_key": enc_b.hex() if enc_b else "",
            "exported_session_key": exported_session_key.hex(),
        }
    return None


def _normalize_hex_ascii(value: str) -> str:
    return re.sub(r"[^0-9A-Fa-f]+", "", str(value or ""))


def _extract_winrm_command_text(text: str) -> str:
    raw = str(text or "")
    if not raw:
        return ""
    m_xml = WINRM_XML_CMD_PAT.search(raw)
    if m_xml:
        cmd_xml = clean_text(html.unescape(m_xml.group(1)))
        cmd_xml = re.sub(r"\s+", " ", cmd_xml).strip()
        if cmd_xml:
            return cmd_xml
    m = WINRM_CMD_PAT.search(raw)
    if not m:
        return ""
    cmd = clean_text(m.group(0))
    cmd = re.sub(r"\s+", " ", cmd).strip()
    return cmd


def _looks_like_winrm_flag_read_command(cmd: str) -> bool:
    c = clean_text(str(cmd or "")).strip()
    if not c:
        return False
    if WINRM_FLAG_READ_CMD_PAT.search(c):
        return True
    low = c.lower()
    if "flag" in low and ".txt" in low and ("type " in low or "cat " in low or "more " in low):
        return True
    return False


def _extract_winrm_flag_candidates_from_text(text: str, join_hex_lines: bool = True) -> List[str]:
    out: List[str] = []
    seen = set()

    def add(v: str) -> None:
        s = clean_text(str(v or "")).strip()
        if not s or len(s) > 300:
            return
        key = s.lower()
        if key in seen:
            return
        seen.add(key)
        out.append(s)

    raw = str(text or "")
    if not raw:
        return out
    for m in WINRM_FLAG_PAT.finditer(raw):
        add(m.group(0))

    hex_lines: List[str] = []
    for m in WINRM_HEX_LINE_PAT.finditer(raw):
        hx = (m.group(1) or "").strip().lower()
        if not hx:
            continue
        hex_lines.append(hx)
        if len(hx) >= 24:
            add(hx)

    if join_hex_lines and len(hex_lines) >= 2:
        joined = "".join(hex_lines).strip().lower()
        if joined and len(joined) % 2 == 0 and 16 <= len(joined) <= 300:
            add(joined)

    return out[:20]


def _extract_hex_cipher_candidates_from_text(text: str, join_hex_lines: bool = True) -> List[str]:
    out: List[str] = []
    seen = set()

    def add(v: str) -> None:
        hx = _normalize_hex_ascii(v).lower()
        if not hx or len(hx) < 16 or len(hx) % 2 != 0:
            return
        if len(hx) > 4096:
            return
        if hx in seen:
            return
        seen.add(hx)
        out.append(hx)

    raw = str(text or "")
    if not raw:
        return out

    hex_lines: List[str] = []
    for m in WINRM_HEX_LINE_PAT.finditer(raw):
        hx = (m.group(1) or "").strip().lower()
        if not hx:
            continue
        hex_lines.append(hx)
        add(hx)

    if join_hex_lines and len(hex_lines) >= 2:
        add("".join(hex_lines))

    for m in re.finditer(r"(?i)\b[0-9a-f]{32,2048}\b", raw):
        add(m.group(0))
    return out[:120]


def _ntlm_sealkey_fallback(flags: int, session_key: bytes, mode: str = "Client") -> bytes:
    key = bytes(session_key or b"")
    if not key:
        return b""
    m = str(mode or "Client").strip().lower()
    is_client = m.startswith("c")

    if flags & NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY:
        if flags & NTLMSSP_NEGOTIATE_128:
            seal_key = key[:16]
        elif flags & NTLMSSP_NEGOTIATE_56:
            seal_key = key[:7]
        else:
            seal_key = key[:5]
        magic = (
            b"session key to client-to-server sealing key magic constant\x00"
            if is_client
            else b"session key to server-to-client sealing key magic constant\x00"
        )
        return hashlib.md5(seal_key + magic).digest()

    if flags & NTLMSSP_NEGOTIATE_LM_KEY:
        if flags & NTLMSSP_NEGOTIATE_56:
            return key[:7] + b"\xa0"
        return key[:5] + b"\xe5\x38\xb0"
    return key


def _find_winrm_octet_stream_payload_offset(blob: bytes) -> Tuple[int, int]:
    if not blob:
        return -1, 0
    try:
        txt = blob.decode("latin-1", errors="ignore")
    except Exception:
        txt = ""
    if not txt:
        return -1, 0
    m = re.search(
        r"(?is)content-type\s*:\s*application/octet-stream\s*[\r\n]+",
        txt,
    )
    if not m:
        return -1, 0
    return int(m.start()), int(m.end())


def _parse_winrm_spnego_payload_from_http_file_data(file_data_raw: str, with_diag: bool = False) -> Optional[Dict[str, Any]]:
    reason_counter = Counter()
    non_empty_tokens = 0
    for p in split_agg(file_data_raw):
        tok = p.strip()
        if not tok:
            continue
        non_empty_tokens += 1
        if not is_hex(tok):
            reason_counter["non_hex_token"] += 1
            continue
        try:
            blob = bytes.fromhex(tok)
        except Exception:
            reason_counter["hex_decode_error"] += 1
            continue
        blob_low = blob.lower()
        if b"http-spnego-session-encrypted" not in blob_low and b"encrypted boundary" not in blob_low:
            reason_counter["missing_spnego_marker"] += 1
            continue
        idx, payload_off = _find_winrm_octet_stream_payload_offset(blob)
        if idx < 0 or payload_off <= idx:
            reason_counter["missing_octet_stream_marker"] += 1
            continue
        payload = blob[payload_off:]
        if payload.startswith(b"\r\n"):
            payload = payload[2:]
        elif payload.startswith(b"\n"):
            payload = payload[1:]

        # Preserve ciphertext bytes exactly. Only trim the MIME boundary prefix,
        # never generic trailing whitespace, because RC4 ciphertext can validly
        # end with 0x09/0x0a/0x0d/0x20 and stripping it desynchronizes later frames.
        end = -1
        for marker in (
            b"\r\n--Encrypted Boundary--",
            b"\n--Encrypted Boundary--",
            b"\r\n--encrypted boundary--",
            b"\n--encrypted boundary--",
            b"--Encrypted Boundary--",
            b"--encrypted boundary--",
        ):
            cand = payload.find(marker)
            if cand >= 0 and (end < 0 or cand < end):
                end = cand
        if end >= 0:
            payload = payload[:end]
        if len(payload) < 20:
            reason_counter["payload_too_short"] += 1
            continue
        sig_len = int.from_bytes(payload[:4], "little", signed=False)
        if sig_len <= 0 or sig_len > 64 or (4 + sig_len) >= len(payload):
            reason_counter["invalid_signature_len"] += 1
            continue
        sig = payload[4 : 4 + sig_len]
        cipher = payload[4 + sig_len :]
        if len(cipher) < 16:
            reason_counter["ciphertext_too_short"] += 1
            continue
        seq = int.from_bytes(sig[12:16], "little", signed=False) if len(sig) >= 16 else 0
        ver = int.from_bytes(sig[:4], "little", signed=False) if len(sig) >= 4 else 0
        hdr = clean_text(blob[:idx].decode("utf-8", errors="ignore"))
        orig_type = ""
        orig_len = 0
        m = re.search(r"(?is)OriginalContent:\s*type=([^\r\n]+?)\s*;\s*Length\s*=\s*(\d+)", hdr)
        if m:
            orig_type = clean_text(str(m.group(1) or "")).strip()
            try:
                orig_len = int(m.group(2))
            except Exception:
                orig_len = 0
        else:
            m_len = re.search(r"(?is)OriginalContent:[^\r\n]*?\bLength\s*=\s*(\d+)", hdr)
            if m_len:
                try:
                    orig_len = int(m_len.group(1))
                except Exception:
                    orig_len = 0
            m_type = re.search(r"(?is)OriginalContent:\s*type=([^\r\n]+)", hdr)
            if m_type:
                raw_type = clean_text(str(m_type.group(1) or "")).strip()
                raw_type = re.sub(r"(?is)\s*;\s*Length\s*=\s*\d+\s*$", "", raw_type).strip()
                orig_type = raw_type
        out = {
            "ciphertext": cipher,
            "ciphertext_len": len(cipher),
            "signature_len": sig_len,
            "signature_hex": sig.hex(),
            "signature_seq": seq,
            "signature_version": ver,
            "original_type": orig_type,
            "original_length": orig_len,
            "parse_reason": "ok",
            "parse_ok": True,
        }
        if with_diag:
            out["parse_diag"] = {
                "token_count": int(non_empty_tokens),
                "reason_counter": dict(reason_counter),
            }
        return out
    if not with_diag:
        return None
    top_reason = "no_payload_tokens"
    if reason_counter:
        top_reason = reason_counter.most_common(1)[0][0]
    return {
        "parse_ok": False,
        "parse_reason": top_reason,
        "parse_diag": {
            "token_count": int(non_empty_tokens),
            "reason_counter": dict(reason_counter),
        },
    }


def _candidate_aes_keys_from_secret(label: str, secret: str) -> List[Tuple[str, bytes]]:
    out: List[Tuple[str, bytes]] = []
    raw = (secret or "").strip()
    if not raw:
        return out
    hx = _normalize_hex_ascii(raw)
    raw_is_hex = bool(re.fullmatch(r"[0-9A-Fa-f]+", raw))
    if hx and len(hx) % 2 == 0:
        for n in (16, 24, 32):
            if len(hx) == n * 2:
                try:
                    out.append((f"{label}:hex{n * 8}", bytes.fromhex(hx)))
                except Exception:
                    pass
    raw_b = raw.encode("utf-8", errors="ignore")
    if raw_b:
        for n in (16, 24, 32):
            if len(raw_b) == n:
                key_label = f"{label}:utf8{n * 8}"
                if raw_is_hex:
                    key_label = f"{label}:ascii_hex{len(raw)}"
                out.append((key_label, raw_b))
        out.append((f"{label}:md5", hashlib.md5(raw_b).digest()))
        out.append((f"{label}:sha256", hashlib.sha256(raw_b).digest()))
    return out


def _try_aes_decrypt_payload(ciphertext: bytes, key_candidates: Sequence[Tuple[str, bytes]], max_results: int = 4) -> List[Dict[str, str]]:
    if not ciphertext or len(ciphertext) < 16 or len(ciphertext) % 16 != 0:
        return []
    try:
        aes_mod = importlib.import_module("Crypto.Cipher.AES")
    except Exception:
        return []

    def _trim(data: bytes) -> List[Tuple[str, bytes]]:
        out = [("raw", data), ("zero", data.rstrip(b"\x00"))]
        if data:
            n = data[-1]
            if 1 <= n <= 16 and data.endswith(bytes([n]) * n):
                out.append(("pkcs7", data[:-n]))
        return out

    results: List[Dict[str, str]] = []
    seen = set()
    key_seen = set()
    for source, key in key_candidates:
        if not key or len(key) not in {16, 24, 32}:
            continue
        ksig = (source, key)
        if ksig in key_seen:
            continue
        key_seen.add(ksig)
        modes = [("ECB", aes_mod.MODE_ECB, None), ("CBC0", aes_mod.MODE_CBC, b"\x00" * 16)]
        for mode_name, mode_id, iv in modes:
            try:
                cipher = aes_mod.new(key, mode_id, iv=iv) if iv is not None else aes_mod.new(key, mode_id)
                plain = cipher.decrypt(ciphertext)
            except Exception:
                continue
            for pad_name, cand in _trim(plain):
                if not cand:
                    continue
                txt = clean_text(cand.decode("utf-8", errors="ignore"))
                if not txt:
                    continue
                score = printable_ratio_bytes(cand)
                if score < 0.7 and not re.search(r"(?i)(flag|password|secret|token|cmd|powershell|mimikatz|[0-9a-f]{16,})", txt):
                    continue
                sig = (txt, source, mode_name, pad_name)
                if sig in seen:
                    continue
                seen.add(sig)
                results.append(
                    {
                        "source": source,
                        "mode": mode_name,
                        "padding": pad_name,
                        "text": short(txt, 360),
                    }
                )
                if len(results) >= max_results:
                    return results
    return results


def decode_payload(value: str) -> List[str]:
    out: List[str] = []
    for p in split_agg(value):
        p = p.strip()
        if not p:
            continue
        if is_hex(p):
            try:
                out.append(clean_text(bytes.fromhex(p).decode("utf-8", errors="ignore")))
            except Exception:
                pass
        else:
            out.append(clean_text(p))
    return [x for x in out if x]


def _detect_behinder_variant(blob_text: str, body_text: str, decoded_parts: Sequence[str], param_map: Dict[str, str]) -> str:
    blob = clean_text(str(blob_text or ""))
    body = clean_text(str(body_text or ""))
    blob_low = blob.lower()
    score_v3 = 0
    score_v4 = 0
    score_mod = 0

    if BEHINDER_V4_PAT.search(blob):
        score_v4 += 3
    if "mgcv4:" in blob_low:
        score_v4 += 3
    if "mgcv4:" in body.lower():
        score_v4 += 2

    if BEHINDER_V3_PAT.search(blob):
        score_v3 += 2
    pass_val = clean_text(str(param_map.get("pass", "") or "")).strip()
    if pass_val and len(pass_val) >= 8:
        score_v3 += 1
    g_val = clean_text(str(param_map.get("_g", "") or "")).strip()
    if g_val and len(g_val) >= 16:
        score_v3 += 2

    if BEHINDER_MOD_PAT.search(blob):
        score_mod += 2
    if g_val and len(g_val) >= 20 and not g_val.lower().startswith("mgcv4"):
        score_mod += 1

    for dec in list(decoded_parts)[:6]:
        low = str(dec or "").lower()
        if "mgcv4" in low:
            score_v4 += 2
        if re.search(r"(?i)\b(assert|base64_decode|error_reporting|openssl_encrypt)\b", low):
            score_v3 += 1
        if re.search(r"(?i)\b(custom|variant|modified|x-shell|x-behinder)\b", low):
            score_mod += 1

    if score_v4 >= max(score_v3, score_mod) and score_v4 >= 2:
        return "behinder_v4"
    if score_mod >= max(score_v3, score_v4) and score_mod >= 2:
        return "behinder_modified"
    if score_v3 > 0:
        return "behinder_v3"
    return "behinder_generic"


def _decode_webshell_b64_candidates(token: str, max_items: int = 6) -> List[str]:
    src = clean_text(str(token or "")).strip()
    if not src:
        return []
    out: List[str] = []
    seen = set()

    def add(text: str) -> None:
        t = clean_text(str(text or "")).strip().strip("\x00")
        if not t:
            return
        key = t[:400].lower()
        if key in seen:
            return
        seen.add(key)
        out.append(short(t, 360))

    queue: List[str] = [src]
    if src.lower().startswith("mgcv4:"):
        queue.append(src.split(":", 1)[1])
    if src.lower().startswith("ok|") and src.lower().endswith("|end"):
        queue.append(src[3:-4])

    for cur in queue:
        candidate = re.sub(r"\s+", "", cur.strip())
        if len(candidate) < 8:
            continue
        variants = [candidate]
        if "-" in candidate or "_" in candidate:
            variants.append(candidate.replace("-", "+").replace("_", "/"))
        for v in variants:
            pad = v + ("=" * ((4 - len(v) % 4) % 4))
            try:
                raw = base64.b64decode(pad, validate=False)
            except Exception:
                continue
            if not raw or len(raw) > 65536:
                continue
            for txt, _ in _decode_bytes_text_candidates(raw, max_items=2):
                low = txt.lower()
                if (
                    "flag{" in low
                    or "status" in low
                    or "stdout" in low
                    or "stderr" in low
                    or "cmd" in low
                    or "powershell" in low
                    or "whoami" in low
                    or "uid=" in low
                    or "windows" in low
                ):
                    add(txt)
            for txt, _ in _decode_xor_flag_text_candidates(raw, max_items=2):
                add(txt)
            xored = xor_bytes(raw, 0x3A)
            for txt, _ in _decode_bytes_text_candidates(xored, max_items=2):
                low = txt.lower()
                if (
                    "flag{" in low
                    or "status" in low
                    or "stdout" in low
                    or "stderr" in low
                    or "cmd" in low
                    or "powershell" in low
                    or "whoami" in low
                    or "uid=" in low
                    or "windows" in low
                    or "result" in low
                ):
                    add(txt)
            if len(out) >= max_items:
                return out[:max_items]
    return out[:max_items]


def extract_embedded_hex_flag_candidates(text: str, max_items: int = 12) -> List[Dict[str, str]]:
    src = clean_text(str(text or "")).strip()
    if not src:
        return []
    out: List[Dict[str, str]] = []
    seen = set()

    spans: List[str] = [x for x in re.findall(r"[0-9A-Fa-f]{16,}", src) if len(x) >= 16]
    joined_hex = re.sub(r"[^0-9A-Fa-f]", "", src)
    if len(joined_hex) >= 16:
        spans.insert(0, joined_hex)

    for raw in spans[: max_items * 3]:
        hx = str(raw or "").strip()
        if len(hx) % 2 == 1:
            hx = hx[:-1]
        if len(hx) < 16:
            continue
        if len(hx) > 4096:
            hx = hx[:4096]
            if len(hx) % 2 == 1:
                hx = hx[:-1]
        if len(hx) < 16:
            continue
        key = hx.lower()
        if key in seen:
            continue
        seen.add(key)
        try:
            raw_b = bytes.fromhex(hx)
        except Exception:
            continue

        for enc in ("utf-8", "utf-16-le", "utf-16-be", "latin-1"):
            try:
                dec = clean_text(raw_b.decode(enc, errors="ignore")).strip().strip("\x00")
            except Exception:
                continue
            if len(dec) < 4:
                continue
            for val in find_flag_wrappers(dec):
                if not val:
                    continue
                sig = (val.lower(), key, enc)
                if sig in seen:
                    continue
                seen.add(sig)
                out.append(
                    {
                        "value": val,
                        "hex": key,
                        "encoding": enc,
                        "note": f"embedded_hex_decode enc={enc} hex_len={len(key)}",
                    }
                )
                if len(out) >= max_items:
                    return out
    return out


def _decode_bytes_text_candidates(data: bytes, max_items: int = 8) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    seen = set()
    if not data:
        return out

    def add(text: str, source: str) -> None:
        t = clean_text(str(text or "")).strip().strip("\x00")
        if not t:
            return
        key = (source, t[:400].lower())
        if key in seen:
            return
        seen.add(key)
        out.append((t, source))

    for enc in ("utf-8", "utf-16-le", "utf-16-be", "latin-1"):
        try:
            dec = data.decode(enc, errors="ignore")
        except Exception:
            continue
        if not dec:
            continue
        add(dec[:120000], f"bytes:{enc}")
        if len(out) >= max_items:
            return out[:max_items]

    for run in extract_printable_runs(data, min_len=10, max_items=24):
        add(run, "bytes:printable_run")
        if len(out) >= max_items:
            return out[:max_items]

    return out[:max_items]


def _decode_compressed_text_candidates(data: bytes, max_items: int = 8) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    seen = set()
    if not data or len(data) < 8 or len(data) > 2 * 1024 * 1024:
        return out

    def add(blob: bytes, tag: str) -> None:
        if not blob or len(blob) < 4 or len(blob) > 2 * 1024 * 1024:
            return
        key = (tag, len(blob), hashlib.sha1(blob[:4096]).hexdigest())
        if key in seen:
            return
        seen.add(key)
        for txt, src in _decode_bytes_text_candidates(blob, max_items=4):
            out.append((txt, f"{tag}:{src}"))
            if len(out) >= max_items:
                return

    try:
        if data[:2] == b"\x1f\x8b":
            add(gzip.decompress(data), "gzip")
    except Exception:
        pass

    for wbits, tag in ((zlib.MAX_WBITS, "zlib"), (-zlib.MAX_WBITS, "zlib_raw"), (zlib.MAX_WBITS | 16, "zlib_gzip")):
        try:
            add(zlib.decompress(data, wbits), tag)
            if len(out) >= max_items:
                return out[:max_items]
        except Exception:
            continue

    try:
        if data.startswith(b"BZh"):
            add(bz2.decompress(data), "bz2")
    except Exception:
        pass

    try:
        if data.startswith(b"\xfd7zXZ\x00"):
            add(lzma.decompress(data), "lzma")
    except Exception:
        pass
    return out[:max_items]


def _decode_xor_flag_text_candidates(data: bytes, max_items: int = 6) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    seen = set()
    if not data:
        return out
    payload = data[:4096]
    if len(payload) < 8:
        return out
    for key in range(1, 256):
        dec = bytes(b ^ key for b in payload)
        if b"{" not in dec or b"}" not in dec:
            continue
        for txt, src in _decode_bytes_text_candidates(dec, max_items=2):
            t = clean_text(str(txt or "")).strip()
            if not t or not contains_flag_wrapper(t):
                continue
            sig = (t[:300].lower(), key)
            if sig in seen:
                continue
            seen.add(sig)
            out.append((t, f"xor:key=0x{key:02x}:{src}"))
            if len(out) >= max_items:
                return out[:max_items]
    return out[:max_items]


def extract_encoded_flag_candidates(text: str, max_items: int = 20, max_variants: int = 40) -> List[Dict[str, str]]:
    src = clean_text(str(text or "")).strip()
    if not src:
        return []

    out: List[Dict[str, str]] = []
    out_seen = set()
    var_seen = set()
    queue: List[Tuple[str, str]] = [("raw", src)]
    steps = 0

    def add_flag(value: str, source: str, confidence: str, note: str) -> None:
        v = clean_text(str(value or "")).strip()
        if not v:
            return
        k = (v.lower(), source.lower())
        if k in out_seen:
            return
        out_seen.add(k)
        out.append(
            {
                "value": v,
                "source": source,
                "confidence": confidence,
                "note": short(note, 220),
            }
        )

    while queue and len(out) < max_items and steps < 400:
        steps += 1
        stage, cur = queue.pop(0)
        cur = clean_text(str(cur or "")).strip()
        if not cur:
            continue
        if len(cur) > 160000:
            cur = cur[:160000]
        vk = cur[:4000].lower()
        if vk in var_seen:
            continue
        var_seen.add(vk)
        if len(var_seen) > max_variants:
            break

        for wrapped in find_flag_wrappers(cur):
            add_flag(wrapped, stage, "high", "direct flag wrapper")
            if len(out) >= max_items:
                break
        if len(out) >= max_items:
            break

        for row in extract_embedded_hex_flag_candidates(cur, max_items=6):
            add_flag(
                str(row.get("value", "") or ""),
                f"{stage}:embedded_hex",
                "high",
                str(row.get("note", "") or ""),
            )
            if len(out) >= max_items:
                break
        if len(out) >= max_items:
            break

        for decoded, tag in (
            (urllib.parse.unquote(cur), "url_unquote"),
            (urllib.parse.unquote_plus(cur), "url_unquote_plus"),
            (html.unescape(cur), "html_unescape"),
        ):
            d = clean_text(str(decoded or "")).strip()
            if d and d != cur and len(d) <= 160000:
                queue.append((f"{stage}>{tag}", d))

        compact = re.sub(r"[^0-9A-Fa-f]", "", cur)
        if (
            len(compact) >= 16
            and len(compact) % 2 == 0
            and len(compact) <= 4096
            and len(compact) >= int(max(12, len(re.sub(r"\s+", "", cur)) * 0.75))
        ):
            try:
                raw = bytes.fromhex(compact)
            except Exception:
                raw = b""
            if raw:
                for dec_text, dec_src in _decode_bytes_text_candidates(raw, max_items=4):
                    queue.append((f"{stage}>hex:{dec_src}", dec_text))
                for dec_text, dec_src in _decode_compressed_text_candidates(raw, max_items=4):
                    queue.append((f"{stage}>hex:{dec_src}", dec_text))
                for dec_text, dec_src in _decode_xor_flag_text_candidates(raw, max_items=3):
                    queue.append((f"{stage}>hex:{dec_src}", dec_text))

        b64_tokens: List[str] = []
        if re.fullmatch(r"[A-Za-z0-9+/=_\-]{16,4096}", cur):
            b64_tokens.append(cur)
        for m in re.finditer(r"[A-Za-z0-9+/=_\-]{24,512}", cur):
            b64_tokens.append(m.group(0))
            if len(b64_tokens) >= 32:
                break
        seen_tok = set()
        for tok in b64_tokens:
            t = str(tok or "").strip()
            if not t:
                continue
            tk = t.lower()
            if tk in seen_tok:
                continue
            seen_tok.add(tk)
            padded = t + ("=" * ((4 - len(t) % 4) % 4))
            for cand in [padded, padded.replace("-", "+").replace("_", "/")]:
                try:
                    raw = base64.b64decode(cand, validate=False)
                except Exception:
                    continue
                if len(raw) < 4 or len(raw) > 2 * 1024 * 1024:
                    continue
                for dec_text, dec_src in _decode_bytes_text_candidates(raw, max_items=4):
                    queue.append((f"{stage}>b64:{dec_src}", dec_text))
                for dec_text, dec_src in _decode_compressed_text_candidates(raw, max_items=4):
                    queue.append((f"{stage}>b64:{dec_src}", dec_text))
                for dec_text, dec_src in _decode_xor_flag_text_candidates(raw, max_items=3):
                    queue.append((f"{stage}>b64:{dec_src}", dec_text))

    out.sort(key=lambda x: (_confidence_rank(str(x.get("confidence", "low"))), len(str(x.get("value", "")))), reverse=True)
    return out[:max_items]


def _generic_scan_password_candidates(passwords: Sequence[str]) -> List[str]:
    out: List[str] = []
    seen = set()
    defaults = [
        "flag",
        "ctf",
        "nssctf",
        "wdflag",
        "password",
        "passw0rd",
        "p@ssw0rd",
        "123456",
        "12345678",
        "123456789",
        "admin",
        "root",
        "qwerty",
        "infected",
        "malware",
    ]

    def add(raw: str) -> None:
        s = clean_text(str(raw or "")).strip().strip("\"'")
        if len(s) < 1 or len(s) > 120:
            return
        k = s.lower()
        if k in seen:
            return
        seen.add(k)
        out.append(s)

    for x in list(passwords or []) + defaults:
        add(str(x or ""))

    base_tokens = list(out[:120])
    suffixes = ["!", "@", "@123", "123", "123456", "2024", "2025", "2026"]
    for token in base_tokens:
        t = str(token or "").strip()
        if len(t) < 3 or len(t) > 40:
            continue
        if not re.fullmatch(r"[A-Za-z0-9._@#!\-]+", t):
            continue
        for suf in suffixes:
            add(t + suf)
        if re.fullmatch(r"[A-Za-z0-9]{4,24}", t):
            add(t.lower())
            add(t.upper())
            add(t.capitalize())
        if len(out) >= 360:
            break
    return out[:360]


def scan_generic_object_files_for_flags(
    out_dir: Path,
    passwords: Sequence[str],
    extra_roots: Optional[Sequence[Path]] = None,
    filename_hints: Optional[Sequence[str]] = None,
    max_files: int = 220,
    max_total_bytes: int = 48 * 1024 * 1024,
    max_hits: int = 120,
) -> Dict[str, Any]:
    base_roots = _unique_existing_dirs([out_dir / "objects", out_dir / "stream_payloads", out_dir / "km_hex_artifacts"])
    hint_names: List[str] = []
    for raw_name in filename_hints or []:
        name = clean_text(str(raw_name or "")).strip()
        if not name:
            continue
        hint_names.append(Path(name).name)

    context_roots: List[Path] = []
    if hint_names:
        context_roots = _unique_existing_dirs([Path(x) for x in (extra_roots or [])])

    roots: List[Path] = list(base_roots)
    known = {str(x).lower() for x in roots}
    for root in context_roots:
        k = str(root).lower()
        if k in known:
            continue
        known.add(k)
        roots.append(root)
    files: List[Path] = []
    for root in roots:
        if not root.exists() or not root.is_dir():
            continue
        for p in root.rglob("*"):
            if p.is_file():
                files.append(p)
            if len(files) >= 12000:
                break
        if len(files) >= 12000:
            break

    if not files:
        return {
            "root_count": len([x for x in roots if x.exists()]),
            "scan_roots": [str(x) for x in roots[:12]],
            "file_count": 0,
            "scanned_file_count": 0,
            "scanned_total_bytes": 0,
            "password_candidate_count": 0,
            "seven_zip_available": False,
            "flag_hit_count": 0,
            "flag_hits": [],
            "archive_scanned_count": 0,
            "archive_extracted_count": 0,
            "encrypted_archive_count": 0,
            "truncated_archive_count": 0,
            "archive_diagnostics": [],
            "ocr_scanned_count": 0,
        }

    text_exts = {
        ".txt",
        ".log",
        ".csv",
        ".json",
        ".xml",
        ".html",
        ".htm",
        ".js",
        ".php",
        ".jsp",
        ".asp",
        ".aspx",
        ".sql",
        ".ini",
        ".conf",
        ".cfg",
        ".yaml",
        ".yml",
        ".md",
        ".ps1",
        ".bat",
        ".sh",
    }
    archive_exts = {".zip", ".rar", ".7z"}
    image_exts = {".png", ".jpg", ".jpeg", ".bmp", ".gif", ".tif", ".tiff"}
    hot_name = re.compile(r"(?i)(flag|ctf|nssctf|wdflag|pass|secret|token|key|hint|readme|note|shell|webshell|sql)")
    hint_name_set = {str(Path(x).name).lower() for x in hint_names if str(x).strip()}
    hint_token_set = set()
    for name in hint_name_set:
        for tok in re.split(r"[^a-z0-9]+", Path(name).stem.lower()):
            if len(tok) >= 4:
                hint_token_set.add(tok)
        if "flag" in name:
            hint_token_set.add("flag")
        if "secret" in name:
            hint_token_set.add("secret")
        if "pass" in name:
            hint_token_set.add("pass")
        if "ctf" in name:
            hint_token_set.add("ctf")

    def _under_any_root(file_path: Path, dir_roots: Sequence[Path]) -> bool:
        for r in dir_roots:
            try:
                file_path.relative_to(r)
                return True
            except Exception:
                continue
        return False

    def _allow_context_file(file_path: Path, fsize: int) -> bool:
        if not hint_name_set:
            return False
        if fsize <= 0 or fsize > 8 * 1024 * 1024:
            return False
        low_name = file_path.name.lower()
        low_stem = file_path.stem.lower()
        if low_name in hint_name_set or low_stem in hint_token_set:
            return True
        for tok in hint_token_set:
            if len(tok) >= 4 and tok in low_name:
                return True
        if re.search(r"(?i)(flag|wdflag|nssctf|ctf)", low_name) and ("flag" in hint_token_set or "ctf" in hint_token_set or "secret" in hint_token_set):
            return True
        return False

    def rank_file(p: Path) -> Tuple[int, int, str]:
        suf = p.suffix.lower()
        name = p.name
        try:
            sz = int(p.stat().st_size)
        except Exception:
            sz = 0
        if hot_name.search(name):
            pri = 0
        elif suf in archive_exts:
            pri = 1
        elif suf in text_exts:
            pri = 2
        elif suf in image_exts:
            pri = 3
        else:
            pri = 4
        return (pri, sz, name.lower())

    files.sort(key=rank_file)
    pw_list = _generic_scan_password_candidates(passwords)
    seven_zip_bin = None
    for cand in [shutil.which("7z"), shutil.which("7za"), shutil.which("7zr")]:
        if cand and Path(str(cand)).exists():
            seven_zip_bin = str(cand)
            break

    scan_total = 0
    scanned_files = 0
    archive_scanned = 0
    archive_extracted = 0
    encrypted_archive = 0
    truncated_archive = 0
    ocr_scanned = 0
    hits: List[Dict[str, Any]] = []
    seen_hits = set()
    archive_diagnostics: List[Dict[str, str]] = []
    unpack_root = out_dir / "generic_object_unpack"
    ocr_tmp = out_dir / "generic_object_ocr_tmp"
    ensure_dir(unpack_root)
    ensure_dir(ocr_tmp)

    def add_hit(value: str, source: str, file_path: Path, confidence: str, note: str) -> None:
        v = clean_text(str(value or "")).strip()
        if not v:
            return
        key = (v.lower(), str(source or "").lower(), str(file_path).lower())
        if key in seen_hits:
            return
        seen_hits.add(key)
        hits.append(
            {
                "value": v,
                "source": str(source or ""),
                "file": str(file_path),
                "confidence": str(confidence or "medium"),
                "note": short(note, 260),
            }
        )

    def scan_text(text: str, source: str, file_path: Path, limit: int = 10) -> None:
        for row in extract_encoded_flag_candidates(text, max_items=limit):
            add_hit(
                str(row.get("value", "") or ""),
                f"{source}:{row.get('source', '')}",
                file_path,
                str(row.get("confidence", "high") or "high"),
                str(row.get("note", "") or ""),
            )

    def scan_artifact_file(file_path: Path, source: str, text_limit: int = 6) -> None:
        nonlocal ocr_scanned
        if len(hits) >= max_hits:
            return
        try:
            fsize = int(file_path.stat().st_size)
        except Exception:
            return
        if fsize <= 0:
            return
        read_size = min(fsize, 2 * 1024 * 1024)
        try:
            blob = file_path.read_bytes() if fsize <= read_size else file_path.open("rb").read(read_size)
        except Exception:
            return
        if not blob:
            return
        for txt, src in _decode_bytes_text_candidates(blob, max_items=5):
            scan_text(txt, f"{source}:{src}", file_path, limit=text_limit)
            if len(hits) >= max_hits:
                return
        for txt, src in _decode_compressed_text_candidates(blob, max_items=4):
            scan_text(txt, f"{source}:{src}", file_path, limit=text_limit)
            if len(hits) >= max_hits:
                return
        for txt, src in _decode_xor_flag_text_candidates(blob, max_items=3):
            scan_text(txt, f"{source}:{src}", file_path, limit=text_limit)
            if len(hits) >= max_hits:
                return
        ext2 = file_path.suffix.lower().strip()
        hdr2 = infer_extension_from_header(blob, "bin")
        if (ext2 == ".png" or hdr2 == "png") and ocr_scanned < 8 and fsize <= 8 * 1024 * 1024:
            ocr_scanned += 1
            try:
                ocr_rows = ocr_flag_candidates_from_png(file_path, ocr_tmp)
            except Exception:
                ocr_rows = []
            for row in ocr_rows[:20]:
                val = clean_text(str(row.get("value", "") or "").strip())
                if not val:
                    continue
                conf = str(row.get("confidence", "medium") or "medium")
                note = str(row.get("note", "") or "")
                add_hit(val, "ocr_image", file_path, conf, note)
                if len(hits) >= max_hits:
                    return

    def add_archive_diag(archive_path: Path, kind: str, detail: str, pw_count: int) -> None:
        if len(archive_diagnostics) >= 120:
            return
        raw_detail = clean_text(str(detail or "")).strip()
        if len(raw_detail) > 360:
            raw_detail = raw_detail[-360:]
        archive_diagnostics.append(
            {
                "file": str(archive_path),
                "kind": str(kind or ""),
                "detail": short(raw_detail, 320),
                "password_candidate_count": str(int(pw_count)),
            }
        )

    for p in files:
        if scanned_files >= max_files or scan_total >= max_total_bytes or len(hits) >= max_hits:
            break
        try:
            size = int(p.stat().st_size)
        except Exception:
            continue
        if size <= 0:
            continue
        if _under_any_root(p, context_roots) and not _allow_context_file(p, size):
            continue
        scanned_files += 1
        read_size = min(size, 2 * 1024 * 1024)
        try:
            data = p.read_bytes() if size <= read_size else p.open("rb").read(read_size)
        except Exception:
            continue
        if not data:
            continue
        scan_total += len(data)

        ext = p.suffix.lower().strip()
        header_ext = infer_extension_from_header(data, "bin")
        if (ext == ".rar" or header_ext == "rar") and size < 512:
            truncated_archive += 1

        for text, src in _decode_bytes_text_candidates(data, max_items=6):
            scan_text(text, f"object_text:{src}", p, limit=8)
            if len(hits) >= max_hits:
                break
        if len(hits) >= max_hits:
            break
        for text, src in _decode_compressed_text_candidates(data, max_items=4):
            scan_text(text, f"object_text:{src}", p, limit=8)
            if len(hits) >= max_hits:
                break
        if len(hits) >= max_hits:
            break
        for text, src in _decode_xor_flag_text_candidates(data, max_items=3):
            scan_text(text, f"object_text:{src}", p, limit=8)
            if len(hits) >= max_hits:
                break
        if len(hits) >= max_hits:
            break

        if (ext == ".zip" or header_ext == "zip") and archive_scanned < 20 and size <= 64 * 1024 * 1024:
            archive_scanned += 1
            extracted_ok = 0
            failed_members = 0
            try:
                with zipfile.ZipFile(p, "r") as zf:
                    members = [zi for zi in zf.infolist() if not zi.is_dir()][:40]
                    for zi in members:
                        if int(zi.file_size) <= 0 or int(zi.file_size) > 2 * 1024 * 1024:
                            continue
                        out_file = unpack_root / _sanitize_token(f"{p.stem}_{zi.filename}", "obj_member")
                        if out_file.suffix == "":
                            out_file = out_file.with_suffix(Path(zi.filename).suffix or ".bin")
                        ok = _extract_zip_member(zf, zi, out_file, pw_list)
                        if not ok:
                            ok = _extract_zip_member_with_pyzipper(p, zi.filename, out_file, pw_list)
                        if not ok:
                            ok = _extract_zip_member_with_tar(p, zi.filename, out_file, pw_list)
                        if not ok:
                            failed_members += 1
                            continue
                        archive_extracted += 1
                        extracted_ok += 1
                        scan_artifact_file(out_file, "zip_member", text_limit=6)
                        if len(hits) >= max_hits:
                            break
                    if len(hits) >= max_hits:
                        break
            except Exception:
                failed_members += 1

            if extracted_ok <= 0 and failed_members > 0 and seven_zip_bin:
                arc_key = hashlib.sha1(str(p).encode("utf-8", errors="ignore")).hexdigest()[:12]
                arc_root = unpack_root / _sanitize_token(f"{p.stem}_{arc_key}_zip7z", "zip7z")
                fb = _extract_archive_with_7z(p, arc_root, str(seven_zip_bin), pw_list, timeout=180, max_attempts=120)
                if bool(fb.get("ok")):
                    archive_extracted += 1
                    ex_path = Path(str(fb.get("path", "") or ""))
                    if ex_path.exists():
                        sub_files = [x for x in ex_path.rglob("*") if x.is_file()][:120]
                        for fp in sub_files:
                            scan_artifact_file(fp, "zip_7z_member", text_limit=6)
                            if len(hits) >= max_hits:
                                break
                    used_pw = clean_text(str(fb.get("password", "") or "")).strip()
                    if used_pw:
                        scan_text(used_pw, "zip_7z_password", p, limit=2)
                else:
                    kind = "zip_fallback_failed"
                    if bool(fb.get("truncated")):
                        kind = "zip_fallback_failed_truncated"
                    elif bool(fb.get("encrypted")):
                        kind = "zip_fallback_failed_encrypted"
                    add_archive_diag(p, kind, str(fb.get("message", "") or ""), len(pw_list))
                    if bool(fb.get("truncated")):
                        truncated_archive += 1
                    if bool(fb.get("encrypted")):
                        encrypted_archive += 1
                    if not bool(fb.get("truncated")) and not bool(fb.get("encrypted")):
                        encrypted_archive += 1
            elif extracted_ok <= 0 and failed_members > 0:
                encrypted_archive += 1

        if (ext in {".rar", ".7z"} or header_ext in {"rar", "7z"}) and archive_scanned < 20 and size <= 64 * 1024 * 1024 and seven_zip_bin:
            archive_scanned += 1
            listing_truncated = False
            listing_encrypted = False
            try:
                list_res = _run_hidden([seven_zip_bin, "l", "-slt", str(p)], timeout=120, cwd=out_dir)
                listing = "\n".join([str(list_res.stdout or ""), str(list_res.stderr or "")]).strip()
                if "Blocks = 0" in listing or "No files to process" in listing:
                    listing_truncated = True
                if re.search(r"(?i)(can not open encrypted archive|wrong password|data error in encrypted file)", listing):
                    listing_encrypted = True
                scan_text(listing[:12000], "archive_listing", p, limit=4)
            except Exception:
                pass
            arc_key = hashlib.sha1(str(p).encode("utf-8", errors="ignore")).hexdigest()[:12]
            arc_root = unpack_root / _sanitize_token(f"{p.stem}_{arc_key}_arc7z", "arc7z")
            fb = _extract_archive_with_7z(p, arc_root, str(seven_zip_bin), pw_list, timeout=180, max_attempts=120)
            if bool(fb.get("ok")):
                archive_extracted += 1
                ex_path = Path(str(fb.get("path", "") or ""))
                if ex_path.exists():
                    sub_files = [x for x in ex_path.rglob("*") if x.is_file()][:120]
                    for fp in sub_files:
                        scan_artifact_file(fp, "archive_7z_member", text_limit=6)
                        if len(hits) >= max_hits:
                            break
                used_pw = clean_text(str(fb.get("password", "") or "")).strip()
                if used_pw:
                    scan_text(used_pw, "archive_7z_password", p, limit=2)
            else:
                kind = "archive_7z_failed"
                if bool(fb.get("truncated")):
                    kind = "archive_7z_failed_truncated"
                elif bool(fb.get("encrypted")):
                    kind = "archive_7z_failed_encrypted"
                add_archive_diag(p, kind, str(fb.get("message", "") or ""), len(pw_list))
                if bool(fb.get("truncated")) or listing_truncated:
                    truncated_archive += 1
                if bool(fb.get("encrypted")) or listing_encrypted:
                    encrypted_archive += 1
                if not (bool(fb.get("truncated")) or listing_truncated or bool(fb.get("encrypted")) or listing_encrypted):
                    encrypted_archive += 1

        if (ext == ".png" or header_ext == "png") and ocr_scanned < 8 and size <= 8 * 1024 * 1024:
            ocr_scanned += 1
            try:
                ocr_rows = ocr_flag_candidates_from_png(p, ocr_tmp)
            except Exception:
                ocr_rows = []
            for row in ocr_rows[:20]:
                val = clean_text(str(row.get("value", "") or "").strip())
                if not val:
                    continue
                conf = str(row.get("confidence", "medium") or "medium")
                note = str(row.get("note", "") or "")
                add_hit(val, "ocr_image", p, conf, note)
                if len(hits) >= max_hits:
                    break

    hits.sort(key=lambda x: (_confidence_rank(str(x.get("confidence", "low"))), len(str(x.get("value", "")))), reverse=True)
    return {
        "root_count": len([x for x in roots if x.exists()]),
        "scan_roots": [str(x) for x in roots[:12]],
        "file_count": len(files),
        "scanned_file_count": scanned_files,
        "scanned_total_bytes": scan_total,
        "password_candidate_count": len(pw_list),
        "seven_zip_available": bool(seven_zip_bin),
        "flag_hit_count": len(hits),
        "flag_hits": hits[:max_hits],
        "archive_scanned_count": archive_scanned,
        "archive_extracted_count": archive_extracted,
        "encrypted_archive_count": encrypted_archive,
        "truncated_archive_count": truncated_archive,
        "archive_diagnostics": archive_diagnostics[:80],
        "ocr_scanned_count": ocr_scanned,
    }


def extract_dns_query_hex(name: str) -> str:
    src = clean_text(str(name or "")).strip().lower().rstrip(".")
    if not src:
        return ""
    labels: List[str] = []
    for part in src.split("."):
        p = part.strip()
        if not p:
            continue
        if re.fullmatch(r"[0-9a-f]+", p):
            labels.append(p)
            continue
        # Allow mostly-hex labels, but stop once regular domain labels begin.
        hh = "".join(ch for ch in p if ch in "0123456789abcdef")
        if hh and len(hh) >= 4 and len(hh) >= int(len(p) * 0.8):
            labels.append(hh)
            continue
        break
    joined = "".join(labels)
    if len(joined) % 2 == 1:
        joined = joined[:-1]
    return joined


def extract_dns_hex_field_values(value: str) -> List[str]:
    out: List[str] = []
    for part in split_agg(value):
        token = clean_text(str(part or "")).strip().strip("\"'")
        if not token:
            continue
        if re.fullmatch(r"(?i)[0-9a-f]{8,}", token):
            if len(token) % 2 == 1:
                token = token[:-1]
            out.append(token.lower())
    return out


def carve_png_candidates_from_stream(data: bytes, max_hits: int = 8) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not data:
        return out
    seen = set()
    sig = b"\x89PNG\r\n\x1a\n"
    pos = 0
    while pos < len(data):
        idx = data.find(sig, pos)
        if idx < 0:
            break
        iend = data.find(b"IEND", idx + len(sig))
        if iend > 0 and iend + 8 <= len(data):
            blob = data[idx : iend + 8]
            if validate_magic_payload("png", blob):
                sha = hashlib.sha1(blob).hexdigest()
                if sha not in seen:
                    seen.add(sha)
                    out.append({"offset": idx, "ext": "png", "signature": "png", "data": blob, "sha1": sha})
                    if len(out) >= max_hits:
                        break
        pos = idx + 1
    return out


def _resolve_powershell_path() -> str:
    for cand in (
        shutil.which("powershell"),
        shutil.which("powershell.exe"),
        r"C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe",
    ):
        if cand and Path(cand).exists():
            return str(cand)
    return ""


def run_windows_ocr_text(image_path: Path, timeout_sec: int = 45) -> str:
    if os.name != "nt":
        return ""
    pwsh = _resolve_powershell_path()
    if not pwsh:
        return ""
    p = Path(image_path)
    if not p.exists() or not p.is_file():
        return ""
    escaped = str(p.resolve()).replace("'", "''")
    script = f"""
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$null = [Windows.Storage.StorageFile, Windows.Storage, ContentType = WindowsRuntime]
$null = [Windows.Graphics.Imaging.BitmapDecoder, Windows.Graphics.Imaging, ContentType = WindowsRuntime]
$null = [Windows.Media.Ocr.OcrEngine, Windows.Media.Ocr, ContentType = WindowsRuntime]
$asTaskOp = [System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {{
  $_.Name -eq 'AsTask' -and $_.IsGenericMethod -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
}} | Select-Object -First 1
function AwaitOp($op, [Type]$resultType) {{
  $m = $asTaskOp.MakeGenericMethod($resultType)
  $t = $m.Invoke($null, @($op))
  $t.Wait(-1) | Out-Null
  return $t.Result
}}
$path = '{escaped}'
$file = AwaitOp ([Windows.Storage.StorageFile]::GetFileFromPathAsync($path)) ([Windows.Storage.StorageFile])
$stream = AwaitOp ($file.OpenAsync([Windows.Storage.FileAccessMode]::Read)) ([Windows.Storage.Streams.IRandomAccessStream])
$decoder = AwaitOp ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)) ([Windows.Graphics.Imaging.BitmapDecoder])
$bitmap = AwaitOp ($decoder.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
$ocr = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
if ($null -eq $ocr) {{
  $lang = New-Object Windows.Globalization.Language('en-US')
  $ocr = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage($lang)
}}
if ($null -eq $ocr) {{
  ''
  exit 0
}}
$res = AwaitOp ($ocr.RecognizeAsync($bitmap)) ([Windows.Media.Ocr.OcrResult])
$res.Text
"""
    try:
        run = _run_hidden(
            [pwsh, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
            timeout=max(10, int(timeout_sec)),
        )
        text = clean_text((run.stdout or "").strip())
        if text:
            return text
    except Exception:
        return ""
    return ""


def derive_flag_candidates_from_ocr_text(raw_text: str) -> List[Dict[str, str]]:
    src = clean_text(str(raw_text or ""))
    if not src:
        return []

    def _hexish_norm(s: str) -> str:
        # Normalize common OCR mistakes before filtering as hex-like tokens.
        mapping = {
            "o": "0",
            "O": "0",
            "i": "1",
            "I": "1",
            "l": "1",
            "L": "1",
            "|": "1",
            "s": "5",
            "S": "5",
            "k": "c",
            "K": "c",
            "B": "8",
            "g": "9",
            "q": "9",
            "z": "2",
            "Z": "2",
            ",": "",
            ".": "",
        }
        out = []
        for ch in s:
            out.append(mapping.get(ch, ch))
        h = "".join(out)
        h = "".join(x for x in h if x in "0123456789abcdefABCDEF")
        return h.lower()

    variants: List[str] = []
    base = src.replace("`", "'")
    variants.append(base)
    variants.append(re.sub(r"\s+", "", base))
    variants.append(re.sub(r"(?i)\bLAG\b", "FLAG", re.sub(r"\s+", "", base)))
    variants.append(re.sub(r"(?i)\bFL_AG\b", "FLAG", re.sub(r"\s+", "", base)))

    out: List[Dict[str, str]] = []
    seen = set()

    def add_candidate(val: str, conf: str, note: str) -> None:
        v = clean_text(val).strip()
        if not v:
            return
        k = v.lower()
        if k in seen:
            return
        seen.add(k)
        out.append({"value": v, "confidence": conf, "note": note})

    for text in variants:
        t = clean_text(text or "")
        if not t:
            continue
        compact = re.sub(r"\s+", "", t)
        for m in re.finditer(r"(?i)(?:flag|lag)[:=_'`-]*([0-9a-fA-FoOilLsSkKBbgqZz]{8,64})", compact):
            hex_raw = m.group(1)
            hex_norm = _hexish_norm(hex_raw)
            if len(hex_norm) < 8:
                continue
            add_candidate(f"FLAG:{hex_norm}", "high" if len(hex_norm) == len(hex_raw) else "medium", "windows_ocr_flag_prefix")
            if 8 <= len(hex_norm) <= 120:
                add_candidate(f"flag{{{hex_norm}}}", "medium", "windows_ocr_wrapped_flag")
        for m in re.finditer(r"(?i)\b([0-9a-fA-FoOilLsSkKBbgqZz]{8,64})\b", compact):
            hex_norm = _hexish_norm(m.group(1))
            if len(hex_norm) < 8:
                continue
            add_candidate(f"FLAG:{hex_norm}", "medium", "windows_ocr_hex_token")
    out.sort(key=lambda x: (_confidence_rank(str(x.get("confidence", ""))), len(str(x.get("value", "")))), reverse=True)
    return out[:30]


def ocr_flag_candidates_from_png(image_path: Path, tmp_dir: Path) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    seen = set()
    if os.name != "nt":
        return out
    try:
        raw = Path(image_path).read_bytes()
        arr = importlib.import_module("numpy").frombuffer(raw, dtype=importlib.import_module("numpy").uint8)
        cv2 = importlib.import_module("cv2")
        img = cv2.imdecode(arr, cv2.IMREAD_GRAYSCALE)
        if img is None or img.size == 0:
            return out
    except Exception:
        return out

    ensure_dir(tmp_dir)
    base_tag = hashlib.sha1(Path(image_path).name.encode("utf-8", errors="ignore") + raw[:4096]).hexdigest()[:12]
    kernel = importlib.import_module("numpy").array([[0, -1, 0], [-1, 5, -1], [0, -1, 0]], dtype=importlib.import_module("numpy").float32)
    variants: List[Tuple[str, Any]] = [("orig", img)]
    try:
        up2 = cv2.resize(img, None, fx=2.0, fy=2.0, interpolation=cv2.INTER_CUBIC)
        up3 = cv2.resize(img, None, fx=3.0, fy=3.0, interpolation=cv2.INTER_CUBIC)
        variants.extend(
            [
                ("up2", up2),
                ("up2_sharp", cv2.filter2D(up2, -1, kernel)),
                ("up3", up3),
                ("up3_sharp", cv2.filter2D(up3, -1, kernel)),
            ]
        )
    except Exception:
        pass

    for name, mat in variants[:8]:
        try:
            out_path = tmp_dir / f"ocr_{base_tag}_{name}.png"
            ok, buf = cv2.imencode(".png", mat)
            if not ok:
                continue
            out_path.write_bytes(bytes(buf))
            text = run_windows_ocr_text(out_path, timeout_sec=45)
            if not text:
                continue
            for cand in derive_flag_candidates_from_ocr_text(text):
                val = str(cand.get("value", "") or "").strip()
                if not val:
                    continue
                key = val.lower()
                if key in seen:
                    continue
                seen.add(key)
                out.append(
                    {
                        "value": val,
                        "confidence": str(cand.get("confidence", "medium") or "medium"),
                        "note": str(cand.get("note", "") or ""),
                        "ocr_variant": name,
                        "ocr_text": short(text, 320),
                    }
                )
        except Exception:
            continue
    out.sort(key=lambda x: (_confidence_rank(str(x.get("confidence", ""))), len(str(x.get("value", "")))), reverse=True)
    return out[:40]


def parse_number_list(raw: str) -> List[int]:
    out: List[int] = []
    if not raw:
        return out
    for tok in re.findall(r"-?\d+", raw):
        try:
            out.append(int(tok))
        except Exception:
            continue
    return out


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    c = Counter(data)
    n = float(len(data))
    e = 0.0
    for cnt in c.values():
        p = cnt / n
        if p > 0:
            e -= p * math.log2(p)
    return e


def printable_ratio_bytes(data: bytes) -> float:
    if not data:
        return 0.0
    good = 0
    for b in data:
        if 32 <= b <= 126 or b in (9, 10, 13):
            good += 1
    return float(good) / float(len(data))


def _bits_to_bytes(bits: str, width: int = 8, reverse_each: bool = False) -> bytes:
    if not bits or width <= 0:
        return b""
    n = len(bits) // width
    if n <= 0:
        return b""
    out = bytearray()
    for i in range(n):
        chunk = bits[i * width : (i + 1) * width]
        if reverse_each:
            chunk = chunk[::-1]
        try:
            out.append(int(chunk, 2))
        except Exception:
            return b""
    return bytes(out)


def decode_binary_bitstream_candidates(bits: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    seen = set()
    for width, mode in [(8, "msb"), (8, "lsb"), (7, "msb"), (7, "lsb")]:
        raw = _bits_to_bytes(bits, width=width, reverse_each=(mode == "lsb"))
        if not raw:
            continue
        txt = clean_text(raw.decode("utf-8", errors="ignore"))
        if len(txt) < 4:
            continue
        score = printable_ratio_bytes(raw)
        sig = (width, mode, txt)
        if sig in seen:
            continue
        seen.add(sig)
        out.append(
            {
                "chunk_bits": width,
                "bit_order": mode,
                "byte_len": len(raw),
                "printable_ratio": round(score, 4),
                "decoded_text": short(txt, 600),
            }
        )
    out.sort(key=lambda x: (x["printable_ratio"], len(x["decoded_text"])), reverse=True)
    return out[:10]


def decode_dns_binary_matrix_qr_candidates(labels: Sequence[str], debug_out: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    if debug_out is not None:
        debug_out.clear()
    rows: List[str] = []
    for x in labels:
        v = str(x or "").strip()
        if not v or re.fullmatch(r"[01]+", v) is None:
            continue
        rows.append(v)
    if debug_out is not None:
        debug_out["raw_row_count"] = len(rows)
    if len(rows) < 9:
        if debug_out is not None:
            debug_out["status"] = "skip"
            debug_out["reason"] = "not_enough_rows"
        return []
    width = len(rows[0])
    if debug_out is not None:
        debug_out["raw_col_count"] = width
    if width < 9:
        if debug_out is not None:
            debug_out["status"] = "skip"
            debug_out["reason"] = "not_enough_cols"
        return []
    if len(rows) != width:
        if debug_out is not None:
            debug_out["status"] = "skip"
            debug_out["reason"] = "not_square"
        return []
    if width > 177:
        if debug_out is not None:
            debug_out["status"] = "skip"
            debug_out["reason"] = "matrix_too_large"
        return []
    if any(len(x) != width for x in rows):
        if debug_out is not None:
            debug_out["status"] = "skip"
            debug_out["reason"] = "row_width_mismatch"
        return []

    try:
        cv2 = importlib.import_module("cv2")
        np = importlib.import_module("numpy")
    except Exception as e:
        if debug_out is not None:
            debug_out["status"] = "error"
            debug_out["reason"] = "import_failed"
            debug_out["error"] = f"{type(e).__name__}: {e}"
        return []

    try:
        base = np.array([[1 if ch == "1" else 0 for ch in row] for row in rows], dtype=np.uint8)
    except Exception as e:
        if debug_out is not None:
            debug_out["status"] = "error"
            debug_out["reason"] = "matrix_build_failed"
            debug_out["error"] = f"{type(e).__name__}: {e}"
        return []

    transforms: List[Tuple[str, Any]] = [
        ("raw", lambda a: a),
        ("rot90", lambda a: np.rot90(a, 1)),
        ("rot180", lambda a: np.rot90(a, 2)),
        ("rot270", lambda a: np.rot90(a, 3)),
        ("flip_lr", lambda a: np.fliplr(a)),
        ("flip_ud", lambda a: np.flipud(a)),
        ("transpose", lambda a: np.transpose(a)),
        ("transpose_rot90", lambda a: np.rot90(np.transpose(a), 1)),
    ]

    variants: List[Tuple[str, Any]] = []
    seen_matrix = set()
    for name, fn in transforms:
        try:
            m = fn(base).astype(np.uint8)
        except Exception:
            continue
        if m.shape[0] != m.shape[1]:
            continue
        sig = hashlib.sha1(m.tobytes()).hexdigest()
        if sig in seen_matrix:
            continue
        seen_matrix.add(sig)
        variants.append((name, m))

    if not variants:
        if debug_out is not None:
            debug_out["status"] = "error"
            debug_out["reason"] = "no_variants"
        return []

    if debug_out is not None:
        debug_out["variant_count"] = len(variants)
    detector = cv2.QRCodeDetector()
    out: List[Dict[str, Any]] = []
    seen_text = set()
    for t_name, mat in variants:
        for invert in (False, True):
            m2 = (1 - mat) if invert else mat
            for border in (0, 1, 2):
                for border_value in (0, 1):
                    try:
                        if border > 0:
                            m3 = np.pad(m2, pad_width=border, mode="constant", constant_values=border_value)
                        else:
                            m3 = m2
                    except Exception:
                        continue
                    for black_for_one in (True, False):
                        try:
                            if black_for_one:
                                img = (255 - (m3 * 255)).astype(np.uint8)
                            else:
                                img = (m3 * 255).astype(np.uint8)
                        except Exception:
                            continue
                        for scale in (6, 10):
                            try:
                                if scale > 1:
                                    img2 = cv2.resize(
                                        img,
                                        (int(img.shape[1] * scale), int(img.shape[0] * scale)),
                                        interpolation=cv2.INTER_NEAREST,
                                    )
                                else:
                                    img2 = img
                            except Exception:
                                continue

                            try:
                                txt, _, _ = detector.detectAndDecode(img2)
                            except Exception:
                                txt = ""
                            cand = clean_text(str(txt or ""))
                            if cand:
                                sig = (cand, t_name, invert, border, border_value, black_for_one, scale)
                                if sig not in seen_text:
                                    seen_text.add(sig)
                                    out.append(
                                        {
                                            "decoded_text": short(cand, 500),
                                            "transform": t_name,
                                            "invert": invert,
                                            "border_modules": border,
                                            "border_value": border_value,
                                            "black_for_one": black_for_one,
                                            "scale": scale,
                                        }
                                    )

                            try:
                                ok, infos, _, _ = detector.detectAndDecodeMulti(img2)
                            except Exception:
                                ok = False
                                infos = []
                            if ok and infos:
                                for x in infos:
                                    cand2 = clean_text(str(x or ""))
                                    if not cand2:
                                        continue
                                    sig2 = (cand2, t_name, invert, border, border_value, black_for_one, scale, "multi")
                                    if sig2 in seen_text:
                                        continue
                                    seen_text.add(sig2)
                                    out.append(
                                        {
                                            "decoded_text": short(cand2, 500),
                                            "transform": t_name,
                                            "invert": invert,
                                            "border_modules": border,
                                            "border_value": border_value,
                                            "black_for_one": black_for_one,
                                            "scale": scale,
                                        }
                                    )

    out.sort(key=lambda x: len(str(x.get("decoded_text", ""))), reverse=True)
    if debug_out is not None:
        debug_out["status"] = "ok"
        debug_out["decoded_count"] = len(out)
        debug_out["reason"] = "decoded" if out else "no_qr_detected"
    return out[:40]


def derive_dns_qr_flag_candidates(text: str) -> List[Dict[str, str]]:
    src = clean_text(str(text or "")).strip().strip("'\"")
    if not src:
        return []
    out: List[Dict[str, str]] = []
    seen = set()
    def add_candidate(value: str, confidence: str, note: str) -> None:
        v = clean_text(str(value or "")).strip()
        if not v:
            return
        key = v.lower()
        if key in seen:
            return
        seen.add(key)
        out.append({"value": v, "confidence": confidence, "note": note})

    variants: List[str] = [src]
    cur = src
    for _ in range(2):
        try:
            nxt = urllib.parse.unquote_plus(cur)
        except Exception:
            break
        nxt = clean_text(nxt).strip().strip("'\"")
        if not nxt or nxt == cur:
            break
        variants.append(nxt)
        cur = nxt

    for v in variants:
        if not v:
            continue
        for wrapped in find_flag_wrappers(v):
            add_candidate(wrapped, "high", "direct_flag_pattern")

        if re.fullmatch(r"(?i)[0-9a-f]{8,128}", v):
            hexv = v.lower()
            wrap_conf = "high" if len(hexv) <= 64 else "medium"
            add_candidate(f"flag{{{hexv}}}", wrap_conf, "wrapped_hex_token")
            if len(hexv) % 2 == 0 and len(hexv) <= 512:
                try:
                    raw = bytes.fromhex(hexv)
                except Exception:
                    raw = b""
                if raw:
                    for enc in ("utf-8", "latin-1"):
                        dec = clean_text(raw.decode(enc, errors="ignore")).strip().strip("\x00")
                        if len(dec) < 4 or dec.lower() == hexv:
                            continue
                        for m in flag_pat.finditer(dec):
                            add_candidate(m.group(0), "high", f"hex_decode_{enc}")

        if re.fullmatch(r"[A-Za-z0-9+/_=-]{12,512}", v):
            pad = v + ("=" * ((4 - len(v) % 4) % 4))
            b64_inputs = [pad]
            if "-" in pad or "_" in pad:
                b64_inputs.append(pad.replace("-", "+").replace("_", "/"))
            for cand in b64_inputs:
                try:
                    raw = base64.b64decode(cand, validate=False)
                except Exception:
                    continue
                dec = clean_text(raw.decode("utf-8", errors="ignore")).strip().strip("\x00")
                if len(dec) < 4:
                    continue
                for m in flag_pat.finditer(dec):
                    add_candidate(m.group(0), "high", "base64_decode")

    out.sort(key=lambda x: (_confidence_rank(x.get("confidence", "low")), len(x.get("value", ""))), reverse=True)
    return out[:20]


def detect_file_magic_candidates(data: bytes, max_offset: int = 8192) -> List[Dict[str, Any]]:
    if not data:
        return []
    scan_max = min(len(data), max_offset + 64)
    buf = data[:scan_max]
    hits: List[Dict[str, Any]] = []
    seen = set()
    for name, sig, ext in RAW_MAGIC_SIGNATURES:
        idx = buf.find(sig)
        if idx < 0:
            continue
        key = (name, idx)
        if key in seen:
            continue
        seen.add(key)
        hits.append(
            {
                "signature": name,
                "ext": ext,
                "offset": idx,
                "length": len(sig),
            }
        )
    hits.sort(key=lambda x: (x.get("offset", 0), -x.get("length", 0)))
    return hits


def detect_xor_file_magic_candidates(data: bytes, max_offset: int = 320) -> List[Dict[str, Any]]:
    if not data:
        return []
    max_off = min(max_offset, max(0, len(data) - 1))
    out: List[Dict[str, Any]] = []
    seen = set()
    for off in range(max_off + 1):
        b0 = data[off]
        for name, sig, ext in RAW_XOR_MAGIC_SIGNATURES:
            n = len(sig)
            if n <= 0 or off + n > len(data):
                continue
            key = b0 ^ sig[0]
            ok = True
            for i in range(n):
                if (data[off + i] ^ key) != sig[i]:
                    ok = False
                    break
            if not ok:
                continue
            sig_key = (name, off, key)
            if sig_key in seen:
                continue
            seen.add(sig_key)
            out.append(
                {
                    "signature": name,
                    "ext": ext,
                    "offset": off,
                    "xor_key": key,
                    "length": n,
                }
            )
    out.sort(key=lambda x: (x.get("offset", 0), x.get("xor_key", 0), -x.get("length", 0)))
    return out[:20]


def validate_magic_payload(signature: str, data: bytes) -> bool:
    sig = (signature or "").strip().lower()
    if not data or len(data) < 6:
        return False
    if sig == "png":
        return data.startswith(b"\x89PNG\r\n\x1a\n") and (b"IHDR" in data[:64]) and (b"IEND" in data[-8192:])
    if sig in {"jpg", "jpeg"}:
        return data.startswith(b"\xFF\xD8\xFF") and (b"\xFF\xD9" in data[-8192:])
    if sig == "ole":
        return data.startswith(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1") and len(data) >= 512
    if sig in {"gif87", "gif89"}:
        return (data.startswith(b"GIF87a") or data.startswith(b"GIF89a")) and b"\x3b" in data[-8:]
    if sig == "zip":
        head = data[: min(len(data), 2 * 1024 * 1024)]
        tail = data[max(0, len(data) - 131072) :]
        return b"PK\x01\x02" in head or b"PK\x05\x06" in tail or b"PK\x06\x06" in tail
    if sig == "pdf":
        return data.startswith(b"%PDF-") and (b"%%EOF" in data[-8192:])
    if sig == "7z":
        return data.startswith(b"7z\xBC\xAF\x27\x1C")
    if sig == "rar4":
        return data.startswith(b"Rar!\x1A\x07\x00")
    if sig == "rar5":
        return data.startswith(b"Rar!\x1A\x07\x01\x00")
    if sig == "elf":
        return data.startswith(b"\x7fELF") and len(data) > 20 and data[4] in (1, 2)
    if sig == "pe":
        if len(data) < 0x40 or not data.startswith(b"MZ"):
            return False
        pe_off = int.from_bytes(data[0x3C:0x40], byteorder="little", signed=False)
        return 0 <= pe_off <= len(data) - 4 and data[pe_off : pe_off + 4] == b"PE\x00\x00"
    if sig == "riff":
        return data.startswith(b"RIFF") and len(data) >= 12 and data[8:12] in {b"WAVE", b"AVI ", b"WEBP"}
    if sig == "ogg":
        return data.startswith(b"OggS")
    if sig == "gzip":
        try:
            gzip.decompress(data)
            return True
        except Exception:
            return False
    return True


def infer_extension_from_header(data: bytes, default_ext: str = "bin") -> str:
    fallback = (default_ext or "bin").strip().lower() or "bin"
    if not data:
        return fallback
    try:
        hits = detect_file_magic_candidates(data, max_offset=min(32768, max(1024, len(data))))
    except Exception:
        return fallback
    if not hits:
        return fallback
    best_ext = ""
    best_score = -1
    for h in hits:
        off = int(h.get("offset", 0) or 0)
        if off < 0 or off >= len(data):
            continue
        sig = str(h.get("signature", "")).strip().lower()
        ext = str(h.get("ext", "")).strip().lower()
        if not sig or not ext:
            continue
        try:
            if not validate_magic_payload(sig, data[off:]):
                continue
        except Exception:
            continue
        score = 0
        if off == 0:
            score += 1000
        elif off <= 16:
            score += 400
        elif off <= 256:
            score += 160
        else:
            score += max(0, 80 - min(off, 4096) // 64)
        score += min(64, int(h.get("length", 0) or 0))
        if score > best_score:
            best_score = score
            best_ext = ext
    return best_ext or fallback


def xor_bytes(data: bytes, key: int) -> bytes:
    if not data:
        return b""
    k = key & 0xFF
    return bytes((b ^ k) for b in data)


def reverse_chunk_order(data: bytes, chunk_size: int) -> bytes:
    if not data:
        return b""
    n = max(1, int(chunk_size))
    chunks = [data[i : i + n] for i in range(0, len(data), n)]
    chunks.reverse()
    return b"".join(chunks)


def extract_hex_tokens_from_bytes(
    data: bytes,
    min_hex_chars: int = 80,
    max_tokens: int = 40,
    max_scan_bytes: int = 384 * 1024,
    max_hex_chars: int = 768 * 1024,
) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not data:
        return out
    scan = data[: max(0, int(max_scan_bytes))]
    if not scan:
        return out
    seen = set()
    pat = rb"[0-9A-Fa-f]{%d,}" % max(2, int(min_hex_chars))
    for m in re.finditer(pat, scan):
        raw = m.group(0)
        if len(raw) % 2 == 1:
            raw = raw[:-1]
        if len(raw) < min_hex_chars:
            continue
        if len(raw) > max_hex_chars:
            raw = raw[: max_hex_chars - (max_hex_chars % 2)]
        try:
            hb = raw.decode("ascii", errors="ignore")
            data_b = bytes.fromhex(hb)
        except Exception:
            continue
        if len(data_b) < 12:
            continue
        sig = (len(data_b), hashlib.sha1(data_b[:2048]).hexdigest())
        if sig in seen:
            continue
        seen.add(sig)
        out.append(
            {
                "offset": int(m.start()),
                "hex_len": len(hb),
                "hex": hb,
                "bytes": data_b,
            }
        )
        if len(out) >= max_tokens:
            break
    return out


def repair_missing_file_header_candidates(data: bytes) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not data or len(data) < 24:
        return out

    def add(signature: str, ext: str, transform: str, blob: bytes) -> None:
        if not blob or len(blob) < 16:
            return
        out.append(
            {
                "signature": signature,
                "ext": ext,
                "transform": transform,
                "offset": 0,
                "data": blob,
            }
        )

    low_head = data[: max(0, min(len(data), 2 * 1024 * 1024))]
    low_tail = data[max(0, len(data) - 262144) :]

    if not data.startswith(b"PK\x03\x04") and (b"PK\x01\x02" in low_head or b"PK\x05\x06" in low_tail or b"PK\x06\x06" in low_tail):
        add("zip", "zip", "repair_zip_pk0304", b"PK\x03\x04" + data)

    if not data.startswith(b"%PDF-") and (b"%%EOF" in low_tail):
        add("pdf", "pdf", "repair_pdf_header", b"%PDF-1.7\n" + data)

    if not data.startswith(b"\x89PNG\r\n\x1a\n") and (b"IEND" in low_tail):
        add("png", "png", "repair_png_header", b"\x89PNG\r\n\x1a\n" + data)

    if not data.startswith(b"\xFF\xD8\xFF") and data.endswith(b"\xFF\xD9"):
        add("jpg", "jpg", "repair_jpg_header", b"\xFF\xD8\xFF\xE0\x00\x10JFIF\x00\x01\x01\x01\x00\x60\x00\x60\x00\x00" + data)

    return out


def detect_hex_recovery_candidates(data: bytes, max_results: int = 8) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not data or len(data) < 16:
        return out
    variants: List[Tuple[str, bytes]] = [
        ("hex_raw", data),
        ("hex_rev_bytes", data[::-1]),
        ("hex_rev_chunks2", reverse_chunk_order(data, 2)),
        ("hex_rev_chunks4", reverse_chunk_order(data, 4)),
        ("hex_rev_chunks8", reverse_chunk_order(data, 8)),
    ]
    seen_variant = set()
    seen_payload = set()
    for tr, buf in variants:
        if not buf or len(buf) < 16:
            continue
        k = (len(buf), hashlib.sha1(buf[:4096]).hexdigest())
        if k in seen_variant:
            continue
        seen_variant.add(k)

        magic_hits = detect_file_magic_candidates(buf, max_offset=4096)
        if not magic_hits:
            magic_hits = detect_file_magic_candidates(buf, max_offset=min(len(buf), 32768))
        for mh in magic_hits[:4]:
            off = int(mh.get("offset", 0) or 0)
            if off < 0 or off >= len(buf):
                continue
            candidate = buf[off:]
            sig = str(mh.get("signature", ""))
            if len(candidate) < 16 or not validate_magic_payload(sig, candidate):
                continue
            payload_key = (sig, len(candidate), hashlib.sha1(candidate[:4096]).hexdigest())
            if payload_key in seen_payload:
                continue
            seen_payload.add(payload_key)
            out.append(
                {
                    "kind": "hex_recovery",
                    "transform": tr,
                    "signature": sig,
                    "ext": str(mh.get("ext", "bin")),
                    "offset": off,
                    "xor_key": None,
                    "data": candidate,
                }
            )
            if len(out) >= max_results:
                return out

        for repaired in repair_missing_file_header_candidates(buf):
            sig = str(repaired.get("signature", ""))
            candidate = bytes(repaired.get("data", b""))
            if len(candidate) < 16 or not validate_magic_payload(sig, candidate):
                continue
            payload_key = (sig, len(candidate), hashlib.sha1(candidate[:4096]).hexdigest())
            if payload_key in seen_payload:
                continue
            seen_payload.add(payload_key)
            out.append(
                {
                    "kind": "hex_recovery",
                    "transform": f"{tr}+{repaired.get('transform', 'repair')}",
                    "signature": sig,
                    "ext": str(repaired.get("ext", "bin")),
                    "offset": int(repaired.get("offset", 0) or 0),
                    "xor_key": None,
                    "data": candidate,
                }
            )
            if len(out) >= max_results:
                return out
    return out


def decompress_stream_candidates(data: bytes) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not data:
        return out

    def add_hit(name: str, raw: bytes) -> None:
        if not raw:
            return
        for x in out:
            if x.get("name") == name and x.get("size") == len(raw):
                return
        out.append(
            {
                "name": name,
                "size": len(raw),
                "data": raw,
            }
        )

    if len(data) >= 3 and data[:3] == b"\x1f\x8b\x08":
        try:
            add_hit("gzip", gzip.decompress(data))
        except Exception:
            pass
    try:
        add_hit("zlib", zlib.decompress(data))
    except Exception:
        pass
    try:
        add_hit("deflate_raw", zlib.decompress(data, -15))
    except Exception:
        pass
    if len(data) >= 3 and data[:3] == b"BZh":
        try:
            add_hit("bz2", bz2.decompress(data))
        except Exception:
            pass
    if len(data) >= 6 and data[:6] == b"\xfd7zXZ\x00":
        try:
            add_hit("xz", lzma.decompress(data))
        except Exception:
            pass
    return out[:8]


def normalize_http_signature(method: str, uri: str, body: str) -> str:
    m = (method or "").strip().upper()
    u = urllib.parse.unquote_plus((uri or "").strip()).lower()
    b = urllib.parse.unquote_plus((body or "").strip()).lower()
    for ref in ("http://", "https://"):
        if u.startswith(ref):
            u = u[len(ref) :]
            break
    u = re.sub(r"\d+", "{n}", u)
    u = re.sub(r"[0-9a-f]{24,}", "{hex}", u)
    b = re.sub(r"\d+", "{n}", b)
    b = re.sub(r"[0-9a-f]{24,}", "{hex}", b)
    b = re.sub(r"\s+", " ", b)
    return f"{m}|{short(u, 260)}|{short(b, 260)}"


def ensure_dir(p: Path) -> None:
    p.mkdir(parents=True, exist_ok=True)


def _runtime_base_dirs() -> List[Path]:
    out: List[Path] = []

    def add(p: Optional[Path]) -> None:
        if not p:
            return
        try:
            rp = p.resolve()
        except Exception:
            rp = p
        if rp not in out and rp.exists() and rp.is_dir():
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
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        add(Path(meipass))

    wirehawk_home = os.environ.get("WIREHAWK_HOME")
    if wirehawk_home:
        add(Path(wirehawk_home))
    return out


def _popen_kwargs(timeout: int) -> Dict[str, Any]:
    kwargs: Dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "encoding": "utf-8",
        "errors": "ignore",
        "timeout": timeout,
    }
    if os.name == "nt":
        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        si.wShowWindow = 0
        kwargs["startupinfo"] = si
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return kwargs


def _run_hidden(cmd: Sequence[str], timeout: int = 1200, cwd: Optional[Path] = None) -> subprocess.CompletedProcess:
    kwargs = _popen_kwargs(timeout)
    if cwd is not None:
        kwargs["cwd"] = str(cwd)
    return subprocess.run(list(cmd), **kwargs)


def _append_candidate(cands: List[str], val: Optional[str], exe_name: Optional[str] = None) -> None:
    if not val:
        return
    x = val.strip().strip('"')
    if not x:
        return
    cands.append(x)
    if exe_name:
        p = Path(x)
        if p.exists() and p.is_dir():
            cands.append(str(p / exe_name))


def resolve_hashcat_path(explicit: Optional[str]) -> Optional[str]:
    cands: List[str] = []
    _append_candidate(cands, explicit, "hashcat.exe")
    _append_candidate(cands, os.environ.get("HASHCAT_PATH"), "hashcat.exe")
    _append_candidate(cands, os.environ.get("WIREHAWK_HASHCAT"), "hashcat.exe")
    for which_name in ("hashcat", "hashcat.exe"):
        w = shutil.which(which_name)
        if w:
            cands.append(w)

    for root in _runtime_base_dirs():
        cands += [
            str(root / "hashcat.exe"),
            str(root / "tools" / "hashcat" / "hashcat.exe"),
            str(root / "plugins" / "hashcat" / "hashcat.exe"),
            str(root / "plugins" / "Hashcat" / "hashcat.exe"),
        ]

    cands += [
        "hashcat",
        r"C:\Program Files\hashcat\hashcat.exe",
        r"C:\Program Files (x86)\hashcat\hashcat.exe",
        str(Path.cwd() / "hashcat.exe"),
        str(Path.cwd() / "tools" / "hashcat" / "hashcat.exe"),
    ]

    seen = set()
    for c in cands:
        c = (c or "").strip().strip('"')
        if not c or c in seen:
            continue
        seen.add(c)
        if c.lower() == "hashcat":
            try:
                p = _run_hidden([c, "--version"], timeout=8)
                if p.returncode == 0 or p.stdout.strip() or p.stderr.strip():
                    return c
            except Exception:
                continue
            continue
        cp = Path(c)
        if cp.exists() and cp.is_file():
            return str(cp)

    scan_roots = _runtime_base_dirs() + [Path.cwd()]
    seen_roots = set()
    for root in scan_roots:
        if root in seen_roots:
            continue
        seen_roots.add(root)
        if not root.exists() or not root.is_dir():
            continue
        try:
            for p in root.rglob("hashcat.exe"):
                return str(p)
        except Exception:
            continue
    return None


def resolve_rockyou_path(explicit: Optional[str]) -> Optional[str]:
    cands: List[str] = []
    _append_candidate(cands, explicit, "rockyou.txt")
    _append_candidate(cands, os.environ.get("ROCKYOU_PATH"), "rockyou.txt")
    _append_candidate(cands, os.environ.get("WIREHAWK_ROCKYOU"), "rockyou.txt")

    for root in _runtime_base_dirs():
        cands += [
            str(root / "rockyou.txt"),
            str(root / "wordlists" / "rockyou.txt"),
            str(root / "tools" / "wordlists" / "rockyou.txt"),
            str(root / "plugins" / "rockyou.txt"),
            str(root / "plugins" / "wordlists" / "rockyou.txt"),
        ]

    cands += [
        str(Path.cwd() / "rockyou.txt"),
        str(Path.cwd() / "wordlists" / "rockyou.txt"),
        str(Path.cwd() / "tools" / "wordlists" / "rockyou.txt"),
        str(Path.cwd() / "plugins" / "rockyou.txt"),
    ]

    seen = set()
    for c in cands:
        c = (c or "").strip().strip('"')
        if not c or c in seen:
            continue
        seen.add(c)
        p = Path(c)
        if p.exists() and p.is_file():
            return str(p)

    scan_roots = _runtime_base_dirs() + [Path.cwd()]
    seen_roots = set()
    for root in scan_roots:
        if root in seen_roots:
            continue
        seen_roots.add(root)
        if not root.exists() or not root.is_dir():
            continue
        try:
            for p in root.rglob("rockyou*.txt"):
                if p.is_file():
                    return str(p)
        except Exception:
            continue
    return None


def crack_ntlmv2_with_hashcat(
    ntlm_hashes: List[Dict[str, Any]],
    out_dir: Path,
    hashcat_path_hint: Optional[str],
    rockyou_path_hint: Optional[str],
    enabled: bool,
    runtime_sec: int,
) -> Dict[str, Any]:
    module: Dict[str, Any] = {
        "enabled": bool(enabled),
        "hash_mode": 5600,
        "input_hashes": 0,
        "cracked_count": 0,
        "hashcat_path": "",
        "wordlist_path": "",
        "status": "disabled" if not enabled else "pending",
        "hint": "",
        "samples": [],
    }
    if not enabled:
        return module

    uniq: List[str] = []
    seen = set()
    for item in ntlm_hashes:
        hv = hashcat_5600_from_item(item)
        if not hv or hv in seen:
            continue
        seen.add(hv)
        uniq.append(hv)
    module["input_hashes"] = len(uniq)
    if not uniq:
        module["status"] = "no_hashes"
        module["hint"] = "No NTLMv2 hashes extracted from current capture."
        return module

    hashcat_path = resolve_hashcat_path(hashcat_path_hint)
    if hashcat_path:
        try:
            hashcat_path = str(Path(hashcat_path).resolve())
        except Exception:
            hashcat_path = str(Path(hashcat_path))
    module["hashcat_path"] = hashcat_path or ""
    if not hashcat_path:
        module["status"] = "hashcat_not_found"
        module["hint"] = "hashcat not found. Set --hashcat or place hashcat.exe in common paths."
        return module

    rockyou_path = resolve_rockyou_path(rockyou_path_hint)
    if rockyou_path:
        try:
            rockyou_path = str(Path(rockyou_path).resolve())
        except Exception:
            rockyou_path = str(Path(rockyou_path))
    module["wordlist_path"] = rockyou_path or ""
    if not rockyou_path:
        module["status"] = "wordlist_not_found"
        module["hint"] = "rockyou.txt not found. Set --rockyou or place rockyou.txt in common paths."
        return module

    hc_dir = out_dir / "hashcat"
    ensure_dir(hc_dir)
    hash_file = hc_dir / "ntlmv2_hashes.txt"
    crack_file = hc_dir / "hashcat_cracked.txt"
    run_log = hc_dir / "hashcat_run.log"
    hash_file.write_text("\n".join(uniq) + "\n", encoding="utf-8")
    runtime_dir: Path = hc_dir
    try:
        hc_bin_dir = Path(hashcat_path).resolve().parent
    except Exception:
        hc_bin_dir = Path(hashcat_path).parent
    for cand in [hc_bin_dir / "wirehawk_runtime", hc_dir]:
        try:
            ensure_dir(cand)
            t = cand / ".wirehawk_write_test"
            t.write_text("ok", encoding="utf-8")
            t.unlink(missing_ok=True)
            runtime_dir = cand
            break
        except Exception:
            continue

    runtime_hash_file = runtime_dir / "ntlmv2_hashes_runtime.txt"
    runtime_crack_file = runtime_dir / "hashcat_cracked_runtime.txt"
    runtime_hash_file.write_text("\n".join(uniq) + "\n", encoding="utf-8")
    if runtime_crack_file.exists():
        try:
            runtime_crack_file.unlink()
        except Exception:
            pass

    run_cmd = [
        hashcat_path,
        "-m",
        "5600",
        "-a",
        "0",
        str(runtime_hash_file),
        str(rockyou_path),
        "--potfile-disable",
        "--outfile",
        str(runtime_crack_file),
        "--outfile-format",
        "1,2",
        "--separator",
        "\t",
        "--quiet",
    ]
    if runtime_sec > 0:
        run_cmd += ["--runtime", str(runtime_sec)]

    run_timeout = max(120, runtime_sec + 120) if runtime_sec > 0 else 1800
    run = _run_hidden(run_cmd, timeout=run_timeout, cwd=hc_bin_dir)
    run_log.write_text(
        "\n".join(
            [
                f"cmd: {' '.join(run_cmd)}",
                f"returncode: {run.returncode}",
                "stdout:",
                run.stdout or "",
                "",
                "stderr:",
                run.stderr or "",
            ]
        ),
        encoding="utf-8",
    )

    by_hash: Dict[str, Dict[str, Any]] = {}
    for x in ntlm_hashes:
        hv = hashcat_5600_from_item(x)
        hkn = hv.lower()
        if hv and hkn not in by_hash:
            by_hash[hkn] = x
    cracked: List[Dict[str, Any]] = []
    cracked_seen = set()
    cracked_raw = ""
    if runtime_crack_file.exists():
        try:
            cracked_raw = runtime_crack_file.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            cracked_raw = ""
    if cracked_raw:
        try:
            crack_file.write_text(cracked_raw, encoding="utf-8")
        except Exception:
            pass
    for ln in cracked_raw.splitlines():
        s = ln.strip()
        if not s or "\t" not in s:
            continue
        hv, pwd = s.split("\t", 1)
        hv = hv.strip()
        pwd = pwd.strip()
        if not hv or hv in cracked_seen:
            continue
        cracked_seen.add(hv)
        meta = by_hash.get(hv.lower(), {})
        cracked.append(
            {
                "hash": hv,
                "hash_normalized": hv.lower(),
                "password": pwd,
                "password_hex": "",
                "username": meta.get("username", ""),
                "domain": meta.get("domain", ""),
                "frame": meta.get("frame", ""),
                "src": meta.get("src", ""),
                "dst": meta.get("dst", ""),
            }
        )

    module["cracked_count"] = len(cracked)
    module["samples"] = cracked[:120]
    module["run_returncode"] = run.returncode
    module["show_returncode"] = 0
    module["run_stderr"] = short(run.stderr or "", 600)
    module["show_stderr"] = ""
    module["hash_file"] = str(hash_file)
    module["pot_file"] = ""
    module["show_file"] = str(crack_file if crack_file.exists() else runtime_crack_file)
    if cracked:
        module["status"] = "ok"
    elif run.returncode != 0:
        err_msg = (run.stderr or run.stdout or "").strip()
        low_err = err_msg.lower()
        if "opencl" in low_err and ("no such file or directory" in low_err or "not found" in low_err):
            module["status"] = "hashcat_opencl_missing"
            module["hint"] = (
                "Hashcat OpenCL runtime not available in current environment. "
                "Install OpenCL runtime/driver, or run with --disable-hashcat and provide NTLM password directly for SMB decrypt."
            )
        else:
            module["status"] = "hashcat_error"
            module["hint"] = short(err_msg or "hashcat command failed", 240)
    else:
        module["status"] = "no_crack"
        module["hint"] = "No password cracked by current wordlist/runtime."
    return module


def _nt_hash_from_password(password: str) -> bytes:
    raw = str(password or "").encode("utf-16-le", errors="ignore")
    if not raw:
        return b""
    try:
        md4_mod = importlib.import_module("Crypto.Hash.MD4")
        h = md4_mod.new()
        h.update(raw)
        digest = h.digest()
        if isinstance(digest, (bytes, bytearray)) and len(digest) == 16:
            return bytes(digest)
    except Exception:
        pass
    try:
        h2 = hashlib.new("md4")
        h2.update(raw)
        digest2 = h2.digest()
        if isinstance(digest2, (bytes, bytearray)) and len(digest2) == 16:
            return bytes(digest2)
    except Exception:
        pass
    return b""


def _ntlmv2_identity_candidates(username: str, domain: str) -> List[bytes]:
    user = clean_text(str(username or "")).strip()
    dom = clean_text(str(domain or "")).strip()
    if not user:
        return []
    out: List[bytes] = []
    seen = set()
    dom_blank_alias = dom.lower() in {"", "null", "(null)", "none", "-"}
    dom_variants = [dom, dom.upper()]
    if dom_blank_alias or "" not in dom_variants:
        dom_variants.append("")
    user_variants = [user.upper(), user]
    for uu in user_variants:
        for dd in dom_variants:
            ident_txt = f"{uu}{dd}"
            sig = ident_txt.lower()
            if not ident_txt or sig in seen:
                continue
            seen.add(sig)
            out.append(ident_txt.encode("utf-16-le", errors="ignore"))
    return out[:8]


def _prepare_ntlmv2_crack_targets(ntlm_hashes: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    targets: List[Dict[str, Any]] = []
    seen_hash = set()
    for item in ntlm_hashes:
        hv = hashcat_5600_from_item(item)
        if not hv:
            continue
        hkn = hv.lower()
        if hkn in seen_hash:
            continue
        seen_hash.add(hkn)
        challenge = clean_text(str(item.get("challenge", "") or "")).strip().lower()
        response = clean_text(str(item.get("response", "") or "")).strip().lower()
        if not (is_hex(challenge) and len(challenge) == 16 and is_hex(response) and len(response) >= 34):
            continue
        try:
            challenge_b = bytes.fromhex(challenge)
            resp_b = bytes.fromhex(response)
        except Exception:
            continue
        if len(resp_b) < 17:
            continue
        ntproof = resp_b[:16]
        blob = resp_b[16:]
        identities = _ntlmv2_identity_candidates(
            str(item.get("username", "") or ""),
            str(item.get("domain", "") or ""),
        )
        if not identities:
            continue
        targets.append(
            {
                "hash": hv,
                "hash_normalized": hkn,
                "username": str(item.get("username", "") or ""),
                "domain": str(item.get("domain", "") or ""),
                "frame": str(item.get("frame", "") or ""),
                "src": str(item.get("src", "") or ""),
                "dst": str(item.get("dst", "") or ""),
                "challenge_bytes": challenge_b,
                "ntproof": ntproof,
                "blob": blob,
                "identities": identities,
            }
        )
    return targets


def _match_ntlmv2_target_with_nt_hash(target: Dict[str, Any], nt_hash: bytes) -> bool:
    if not nt_hash or len(nt_hash) != 16:
        return False
    challenge_b = target.get("challenge_bytes", b"")
    ntproof = target.get("ntproof", b"")
    blob = target.get("blob", b"")
    identities = target.get("identities", [])
    if not isinstance(challenge_b, (bytes, bytearray)) or len(challenge_b) != 8:
        return False
    if not isinstance(ntproof, (bytes, bytearray)) or len(ntproof) != 16:
        return False
    if not isinstance(blob, (bytes, bytearray)) or not blob:
        return False
    if not isinstance(identities, list) or not identities:
        return False
    msg = bytes(challenge_b) + bytes(blob)
    for ident in identities[:8]:
        if not isinstance(ident, (bytes, bytearray)) or not ident:
            continue
        ntlmv2_hash = hmac.new(nt_hash, bytes(ident), hashlib.md5).digest()
        calc = hmac.new(ntlmv2_hash, msg, hashlib.md5).digest()
        if hmac.compare_digest(calc, bytes(ntproof)):
            return True
    return False


def _iter_wordlist_candidates(wordlist_path: str) -> Any:
    try:
        with open(wordlist_path, "rb") as fh:
            for raw in fh:
                line = bytes(raw).rstrip(b"\r\n")
                if not line:
                    continue
                try:
                    cand = line.decode("utf-8")
                except Exception:
                    cand = line.decode("latin-1", errors="ignore")
                cand = cand.strip("\x00").strip()
                if not cand or len(cand) > 128:
                    continue
                yield cand
    except Exception:
        return


def crack_ntlmv2_with_python(
    ntlm_hashes: List[Dict[str, Any]],
    out_dir: Path,
    rockyou_path_hint: Optional[str],
    enabled: bool,
    max_candidates: int,
) -> Dict[str, Any]:
    module: Dict[str, Any] = {
        "enabled": bool(enabled),
        "input_hashes": 0,
        "target_hashes": 0,
        "cracked_count": 0,
        "status": "disabled" if not enabled else "pending",
        "hint": "",
        "wordlist_path": "",
        "max_candidates": int(max(0, max_candidates)),
        "tested_candidates": 0,
        "samples": [],
    }
    if not enabled:
        return module
    targets = _prepare_ntlmv2_crack_targets(ntlm_hashes)
    module["input_hashes"] = len({hashcat_5600_from_item(x).lower() for x in ntlm_hashes if hashcat_5600_from_item(x)})
    module["target_hashes"] = len(targets)
    if not targets:
        module["status"] = "no_hashes"
        module["hint"] = "No valid NTLMv2 targets for built-in cracking."
        return module

    rockyou_path = resolve_rockyou_path(rockyou_path_hint)
    if rockyou_path:
        try:
            rockyou_path = str(Path(rockyou_path).resolve())
        except Exception:
            rockyou_path = str(Path(rockyou_path))
    module["wordlist_path"] = rockyou_path or ""
    if not rockyou_path:
        module["status"] = "wordlist_not_found"
        module["hint"] = "rockyou.txt not found for built-in NTLMv2 cracking."
        return module

    tested = 0
    cracked: Dict[str, str] = {}
    target_by_hash = {str(t.get("hash_normalized", "") or ""): t for t in targets}
    pending = dict(target_by_hash)

    pre_candidates: List[str] = []
    for t in targets:
        uu = str(t.get("username", "") or "").strip()
        if uu:
            pre_candidates.extend([uu, uu.lower(), uu.upper()])
        dd = str(t.get("domain", "") or "").strip()
        if uu and dd and dd.lower() not in {"null", "(null)", "none", "-"}:
            pre_candidates.extend([f"{uu}@{dd}", f"{uu}.{dd}", f"{uu}{dd}"])
    seed_seen = set()
    seeded = []
    for v in pre_candidates:
        s = clean_text(str(v or "")).strip()
        if not s or len(s) > 128:
            continue
        lk = s.lower()
        if lk in seed_seen:
            continue
        seed_seen.add(lk)
        seeded.append(s)

    def try_candidate(candidate: str) -> None:
        nonlocal tested
        if not pending:
            return
        if module["max_candidates"] > 0 and tested >= module["max_candidates"]:
            return
        pw = clean_text(str(candidate or "")).strip()
        if not pw or len(pw) > 128:
            return
        tested += 1
        nt_hash = _nt_hash_from_password(pw)
        if not nt_hash:
            return
        solved: List[str] = []
        for hkn, target in list(pending.items()):
            if _match_ntlmv2_target_with_nt_hash(target, nt_hash):
                cracked[hkn] = pw
                solved.append(hkn)
        for hkn in solved:
            pending.pop(hkn, None)

    for cand in seeded[:200]:
        try_candidate(cand)
        if not pending:
            break
        if module["max_candidates"] > 0 and tested >= module["max_candidates"]:
            break

    if pending and (module["max_candidates"] <= 0 or tested < module["max_candidates"]):
        for cand in _iter_wordlist_candidates(rockyou_path):
            try_candidate(cand)
            if not pending:
                break
            if module["max_candidates"] > 0 and tested >= module["max_candidates"]:
                break

    cracked_samples: List[Dict[str, Any]] = []
    for hkn, pwd in cracked.items():
        target = target_by_hash.get(hkn, {})
        cracked_samples.append(
            {
                "hash": str(target.get("hash", "") or ""),
                "hash_normalized": hkn,
                "password": pwd,
                "password_hex": "",
                "username": str(target.get("username", "") or ""),
                "domain": str(target.get("domain", "") or ""),
                "frame": str(target.get("frame", "") or ""),
                "src": str(target.get("src", "") or ""),
                "dst": str(target.get("dst", "") or ""),
                "source": "python_ntlmv2",
            }
        )
    module["tested_candidates"] = int(tested)
    module["cracked_count"] = len(cracked_samples)
    module["samples"] = cracked_samples[:120]

    py_dir = out_dir / "hashcat"
    ensure_dir(py_dir)
    py_log = py_dir / "python_ntlmv2_crack.log"
    py_out = py_dir / "python_ntlmv2_cracked.txt"
    try:
        py_log.write_text(
            "\n".join(
                [
                    f"wordlist: {rockyou_path}",
                    f"targets: {len(targets)}",
                    f"tested_candidates: {tested}",
                    f"max_candidates: {module['max_candidates']}",
                    f"cracked: {len(cracked_samples)}",
                ]
            ),
            encoding="utf-8",
        )
    except Exception:
        pass
    if cracked_samples:
        try:
            py_out.write_text(
                "\n".join(
                    [
                        "{h}\t{p}".format(
                            h=str(x.get("hash", "") or ""),
                            p=str(x.get("password", "") or ""),
                        )
                        for x in cracked_samples
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
        except Exception:
            pass

    if cracked_samples:
        module["status"] = "ok"
        module["hint"] = "Built-in NTLMv2 cracker recovered password(s) without hashcat."
    elif module["max_candidates"] > 0 and tested >= module["max_candidates"]:
        module["status"] = "candidate_limit_reached"
        module["hint"] = "Built-in NTLMv2 cracking reached candidate limit without success."
    else:
        module["status"] = "no_crack"
        module["hint"] = "Built-in NTLMv2 cracking did not recover password from current wordlist."
    return module


def parse_conv_lines(text: str, max_lines: int = 120) -> List[str]:
    out: List[str] = []
    for ln in text.splitlines():
        s = " ".join(ln.strip().split())
        if not s or "<->" not in s:
            continue
        out.append(s)
        if len(out) >= max_lines:
            break
    return out


class TShark:
    def __init__(
        self,
        path: Optional[str],
        tls_keylog: Optional[str],
        tls_keys: List[str],
        ntlm_password: Optional[str] = None,
    ) -> None:
        self.path = self._resolve(path)
        self.fields_cache: Optional[set] = None
        self.tls_prefs: List[str] = []
        if tls_keylog:
            self.tls_prefs += ["-o", f"tls.keylog_file:{tls_keylog}"]
        if tls_keys:
            self.tls_prefs += ["-o", f"tls.keys_list:{';'.join(tls_keys)}"]
        if ntlm_password:
            self.tls_prefs += ["-o", f"ntlmssp.nt_password:{ntlm_password}"]

    def _resolve(self, explicit: Optional[str]) -> str:
        cands: List[str] = []
        if explicit:
            cands.append(explicit)
            exp = Path(explicit)
            if exp.is_dir():
                cands.append(str(exp / "tshark.exe"))
        if os.environ.get("TSHARK_PATH"):
            cands.append(os.environ["TSHARK_PATH"])

        which = shutil.which("tshark")
        if which:
            cands.append(which)

        for root in _runtime_base_dirs():
            cands += [
                str(root / "tshark.exe"),
                str(root / "tools" / "Wireshark" / "tshark.exe"),
                str(root / "tools" / "wireshark" / "tshark.exe"),
                str(root / "plugins" / "Wireshark" / "tshark.exe"),
                str(root / "plugins" / "wireshark" / "tshark.exe"),
            ]

        cands += [
            "tshark",
            r"C:\Program Files\Wireshark\tshark.exe",
            r"C:\Program Files (x86)\Wireshark\tshark.exe",
        ]

        pf = os.environ.get("ProgramFiles")
        pfx86 = os.environ.get("ProgramFiles(x86)")
        if pf:
            cands.append(str(Path(pf) / "Wireshark" / "tshark.exe"))
        if pfx86:
            cands.append(str(Path(pfx86) / "Wireshark" / "tshark.exe"))

        seen = set()
        for c in cands:
            c = (c or "").strip().strip('"')
            if not c or c in seen:
                continue
            seen.add(c)
            if c.lower() == "tshark":
                try:
                    _run_hidden([c, "-v"], timeout=5)
                    return c
                except Exception:
                    continue
            p = Path(c)
            if p.exists() and p.is_file():
                return str(p)

        # Last-resort scan on common roots. Keep bounded to avoid slow startup.
        scan_roots = [
            Path.cwd(),
        ]
        for root in scan_roots:
            if not root.exists() or not root.is_dir():
                continue
            try:
                for p in root.rglob("tshark.exe"):
                    return str(p)
            except Exception:
                continue
        raise RuntimeError("tshark not found. Use --tshark.")

    def run(self, args: Sequence[str], check: bool = True, timeout: int = 1200) -> subprocess.CompletedProcess:
        cmd = [self.path] + list(args)
        popen_kwargs: Dict[str, Any] = {
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": True,
            "encoding": "utf-8",
            "errors": "ignore",
            "timeout": timeout,
        }
        # Hide child console windows on Windows GUI launches.
        if os.name == "nt":
            si = subprocess.STARTUPINFO()
            si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            si.wShowWindow = 0
            popen_kwargs["startupinfo"] = si
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        p = subprocess.run(
            cmd,
            **popen_kwargs,
        )
        if check and p.returncode != 0:
            raise RuntimeError(f"Command failed: {' '.join(cmd)}\n{short(p.stderr, 600)}")
        return p

    def fields(self) -> set:
        if self.fields_cache is not None:
            return self.fields_cache
        p = self.run(["-G", "fields"], check=True, timeout=180)
        s = set()
        for ln in p.stdout.splitlines():
            xs = ln.split("\t")
            if len(xs) >= 3 and xs[0] == "F":
                s.add(xs[2])
        self.fields_cache = s
        return s

    def run_fields(
        self,
        pcap: Path,
        fields: Sequence[str],
        display_filter: Optional[str],
        packet_limit: Optional[int] = None,
    ) -> Tuple[List[Dict[str, str]], List[str]]:
        exists = self.fields()
        ok = [f for f in fields if f in exists]
        miss = [f for f in fields if f not in exists]
        if not ok:
            return [], miss

        args: List[str] = ["-r", str(pcap), "-n"] + self.tls_prefs
        if packet_limit and packet_limit > 0:
            args += ["-c", str(packet_limit)]
        args += [
            "-T",
            "fields",
            "-E",
            "separator=\t",
            "-E",
            "quote=d",
            "-E",
            "header=y",
            "-E",
            "occurrence=a",
            "-E",
            "aggregator=||",
        ]
        if display_filter:
            args += ["-Y", display_filter]
        for f in ok:
            args += ["-e", f]
        p = self.run(args, check=False, timeout=1800)
        if p.returncode != 0 and not p.stdout.strip():
            raise RuntimeError(f"field extraction failed ({display_filter}): {short(p.stderr, 500)}")
        if not p.stdout.strip():
            return [], miss
        reader = csv.DictReader(io.StringIO(p.stdout), delimiter="\t", quotechar='"')
        rows: List[Dict[str, str]] = []
        for r in reader:
            rows.append({(k or "").strip(): (v or "").strip() for k, v in r.items()})
        return rows, miss

    def protocol_counts(self, pcap: Path) -> Dict[str, Any]:
        rows, _ = self.run_fields(pcap, ["frame.protocols"], None, None)
        packet_count = len(rows)
        c = Counter()
        for r in rows:
            chain = r.get("frame.protocols", "")
            if not chain:
                continue
            for p in set([x.strip() for x in chain.split(":") if x.strip()]):
                c[p] += 1
        # Extra hierarchy text from tshark io,phs.
        phs = self.run(["-r", str(pcap), "-q", "-z", "io,phs"], check=False, timeout=1200)
        hier: List[Dict[str, Any]] = []
        for ln in (phs.stdout + "\n" + phs.stderr).splitlines():
            m = re.match(r"^\s*(\d+(?:\.\d+)?)%\s+(\d+)\s+(.+?)\s*$", ln)
            if not m:
                continue
            hier.append({"protocol": m.group(3).strip(), "packets": int(m.group(2)), "percent": float(m.group(1))})
        hier.sort(key=lambda x: x["packets"], reverse=True)
        return {
            "packet_count": packet_count,
            "distinct_protocols": len(c),
            "top_frame_protocols": [{"protocol": k, "count": v} for k, v in c.most_common(150)],
            "hierarchy": hier[:120],
        }

    def export_objects(self, pcap: Path, out_dir: Path) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        ensure_dir(out_dir)
        for proto in EXPORT_OBJECTS:
            target = out_dir / proto
            ensure_dir(target)
            args = ["-r", str(pcap)] + self.tls_prefs + ["--export-objects", f"{proto},{target}"]
            p = self.run(args, check=False, timeout=1800)
            n = len([x for x in target.iterdir() if x.is_file()])
            out.append(
                {
                    "protocol": proto,
                    "path": str(target),
                    "exported_count": n,
                    "status": "ok" if p.returncode == 0 else "error",
                    "stderr": short(p.stderr, 200),
                }
            )
        return out


FLAG_WRAPPER_PREFIX_RE = r"[A-Za-z][A-Za-z0-9_-]{1,31}"
FLAG_WRAPPER_BODY_RE = r"[^{}\r\n]{1,300}"
FLAG_WRAPPER_FIND_RE = re.compile(rf"(?i)\b({FLAG_WRAPPER_PREFIX_RE})\{{({FLAG_WRAPPER_BODY_RE})\}}")
FLAG_WRAPPER_FULL_RE = re.compile(rf"(?i)({FLAG_WRAPPER_PREFIX_RE})\{{({FLAG_WRAPPER_BODY_RE})\}}")
NON_FLAG_WRAPPER_PREFIXES = {
    "api",
    "apikey",
    "bash",
    "body",
    "border",
    "class",
    "cmd",
    "color",
    "cookie",
    "delete",
    "display",
    "div",
    "font",
    "head",
    "height",
    "html",
    "http",
    "https",
    "id",
    "insert",
    "json",
    "key",
    "margin",
    "padding",
    "password",
    "passwd",
    "script",
    "secret",
    "select",
    "session",
    "sh",
    "span",
    "sql",
    "style",
    "title",
    "token",
    "update",
    "value",
    "width",
    "xml",
}
KNOWN_FLAG_WRAPPER_PREFIXES = {
    "begin",
    "ctf",
    "ctfshow",
    "flag",
    "geekgame",
    "hgame",
    "hxp",
    "nssctf",
    "qwb",
    "wdflag",
}


def _is_likely_flag_prefix(prefix: str) -> bool:
    p = clean_text(str(prefix or "")).strip()
    if not p:
        return False
    low = p.lower()
    if low in NON_FLAG_WRAPPER_PREFIXES:
        return False
    if low in KNOWN_FLAG_WRAPPER_PREFIXES:
        return True
    if low.endswith("flag") or "ctf" in low:
        return True
    if low.endswith("game") and len(low) >= 4:
        return True
    return False


def _flag_wrapper_parts(value: str) -> Tuple[str, str]:
    v = clean_text(str(value or "")).strip()
    if not v:
        return "", ""
    m = FLAG_WRAPPER_FULL_RE.fullmatch(v)
    if not m:
        return "", ""
    prefix = clean_text(m.group(1)).strip()
    inner = clean_text(m.group(2)).strip()
    if not prefix or not inner:
        return "", ""
    if not _is_likely_flag_prefix(prefix):
        return "", ""
    if re.search(r"\s", inner):
        return "", ""
    return prefix, inner


def is_flag_wrapper_value(value: str) -> bool:
    prefix, inner = _flag_wrapper_parts(value)
    return bool(prefix and inner)


def find_flag_wrappers(text: str) -> List[str]:
    out: List[str] = []
    seen = set()
    for m in FLAG_WRAPPER_FIND_RE.finditer(str(text or "")):
        candidate = clean_text(m.group(0)).strip()
        if not candidate or not is_flag_wrapper_value(candidate):
            continue
        key = candidate.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(candidate)
    return out


def contains_flag_wrapper(text: str) -> bool:
    return bool(find_flag_wrappers(text))


SECRET_PATTERNS = [
    ("flag", FLAG_WRAPPER_FIND_RE),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-\.]{8,}\.[A-Za-z0-9_\-\.]{8,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("password_assignment", re.compile(r"(?i)\b(?:password|passwd|pwd|secret|token|api[_-]?key)\b\s*[:=]\s*['\"]?([^\s'\"&]{3,200})")),
    ("ntlm_hash", re.compile(r"\b[0-9a-fA-F]{32}:[0-9a-fA-F]{32}\b")),
]

KM_AUTO_MODES = [
    "auto",
    "usb_keyboard_8",
    "usb_mouse_4",
    "usb_mouse_8",
    "ps2_keyboard_set1",
    "ps2_keyboard_set2",
    "ps2_mouse_3",
]

ZIP_PASSWORD_PATTERNS = [
    re.compile(r"(?i)\bpass(?:word)?\b\s*(?:is|=|:)\s*([A-Za-z0-9._!@#$%^&*+\-=\[\]{}()]{4,100})"),
    re.compile(r"(?i)\b(?:7z|zip|rar)\b.*?\bpass(?:word)?\b\s*(?:is|=|:)\s*([A-Za-z0-9._!@#$%^&*+\-=\[\]{}()]{4,100})"),
    re.compile(r"(?i)\bunzip\s+-P\s+([^\s\"']{3,100})"),
    re.compile(r"(?i)\bPASS\s+([^\s\"']{3,100})"),
    re.compile(r"(?i)(?:^|\s)-(?:p|pass|password)\s*[:=]?\s*([^\s\"']{3,100})"),
]

CMD_PATTERNS = [
    ("powershell", re.compile(r"(?i)\bpowershell(?:\.exe)?\b[^\r\n]{0,260}")),
    ("cmd", re.compile(r"(?i)\bcmd(?:\.exe)?\s*/c\s+[^\r\n]{1,260}")),
    ("bash", re.compile(r"(?i)\bbash\s+-c\s+[^\r\n]{1,260}")),
    ("sh", re.compile(r"(?i)\bsh\s+-c\s+[^\r\n]{1,260}")),
    ("admin_cmd", re.compile(r"(?i)\b(?:whoami|ipconfig|ifconfig|net user|wmic|certutil|mimikatz|psexec)\b[^\r\n]{0,260}")),
    ("uri_cmd", re.compile(r"(?i)(?:[?&](?:cmd|exec|command|run|payload)=)([^&\s]{3,500})")),
]

SUS_HTTP = re.compile(
    r"(?i)(cmd=|exec=|webshell|/shell|/upload|/cgi-bin|/phpmyadmin|union\s+select|xp_cmdshell|powershell|base64)"
)

B64_CAND = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}\b")
SQLI_PAT = re.compile(
    r"(?i)(\bunion\b\s+\bselect\b|\bor\b\s+1=1|sleep\s*\(|benchmark\s*\(|information_schema|xp_cmdshell|into\s+outfile|load_file\s*\()"
)
HTTP_CRED_PAT = re.compile(
    r"(?i)(?:user(?:name)?|login|account)\s*=\s*([^&\s]{1,100}).{0,120}?(?:pass(?:word)?|pwd)\s*=\s*([^&\s]{1,120})"
)
SQLI_ASCII_SUBSTR_PAT = re.compile(
    r"(?is)ascii\s*\(\s*(?:substr(?:ing)?|mid)\s*\(\s*\(\s*(?:select\s+(?P<select_expr>.+?)\s+from\s+(?P<table>[A-Za-z0-9_.$`]+)(?:[^)]*?)|(?P<inner_expr>.+?))\s*\)\s*,\s*(?P<position>\d{1,4})\s*,\s*1\s*\)\s*\)\s*(?P<operator><=|>=|<>|!=|=|<|>)\s*(?P<ascii>\d{1,3})"
)
WEAK_SSH_ALGO = re.compile(r"(?i)(diffie-hellman-group1-sha1|3des-cbc|arcfour|cbc)")
COBALT_HTTP_PAT = re.compile(
    r"(?i)(/submit\.php|/jquery-\d+\.\d+\.\d+\.min\.js|/__utm\.gif|beacon|/aaa9|/get32|/post/)"
)
COBALT_UA_PAT = re.compile(r"(?i)(compatible;\s*MSIE|Windows NT 6\.1; WOW64|Java/\d)")
WINRM_CMD_PAT = re.compile(r"(?i)(?:CommandLine|powershell(?:\.exe)?|cmd(?:\.exe)?\s*/c)[^<\r\n]{1,320}")
WINRM_XML_CMD_PAT = re.compile(r"(?is)<rsp:(?:Command|CommandLine)[^>]*>(.*?)</rsp:(?:Command|CommandLine)>")
WINRM_FLAG_READ_CMD_PAT = re.compile(r"(?i)\b(?:type|cat|more)\b[^\r\n<>]{0,260}\bflag[^\r\n<>]{0,260}")
WINRM_FLAG_PAT = FLAG_WRAPPER_FULL_RE
WINRM_HEX_LINE_PAT = re.compile(r"(?im)^\s*([0-9a-f]{8,256})\s*$")
WINRM_STREAM_B64_PAT = re.compile(r"(?is)<rsp:Stream[^>]*>([^<]{8,})</rsp:Stream>")
NTLMSSP_NEGOTIATE_SIGN = 0x00000010
NTLMSSP_NEGOTIATE_SEAL = 0x00000020
NTLMSSP_NEGOTIATE_LM_KEY = 0x00000080
NTLMSSP_NEGOTIATE_NTLM = 0x00000200
NTLMSSP_NEGOTIATE_UNICODE = 0x00000001
NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY = 0x00080000
NTLMSSP_NEGOTIATE_128 = 0x20000000
NTLMSSP_NEGOTIATE_KEY_EXCH = 0x40000000
NTLMSSP_NEGOTIATE_56 = 0x80000000
WEBSHELL_KEY_PAT = re.compile(r"\b[a-fA-F0-9]{16}\b")
BEHINDER_CODE_PAT = re.compile(r"(?i)(error_reporting\s*\(0\)|function\s+main\s*\(|openssl_encrypt\s*\(|base64_encode\s*\()")
BEHINDER_V3_PAT = re.compile(
    r"(?i)(?:error_reporting\s*\(0\)|assert\(|@eval\(|base64_decode\(|\bpass=[^&\s]{8,}|(?:^|[?&])_g=[^&\s]{16,})"
)
BEHINDER_V4_PAT = re.compile(
    r"(?i)(?:\bmgcv4:|\bbehinder[\s_-]*4\b|x-behinder-version\s*:\s*4)"
)
BEHINDER_MOD_PAT = re.compile(
    r"(?i)(?:x-behinder|x-shell-id|x-session-id|custom[-_ ]?behinder|mgc[a-z0-9]{2,})"
)
DEFAULT_KEYWORDS = [
    "flag",
    "password",
    "secret",
    "token",
    "key",
    "cmd",
    "powershell",
    "mimikatz",
    "sql",
    "union",
    "select",
    "winrm",
    "kerberos",
    "ntlm",
    "cobalt",
    "beacon",
    "rememberme",
]

MODBUS_FC_NAME = {
    1: "read_coils",
    2: "read_discrete_inputs",
    3: "read_holding_registers",
    4: "read_input_registers",
    5: "write_single_coil",
    6: "write_single_register",
    15: "write_multiple_coils",
    16: "write_multiple_registers",
    22: "mask_write_register",
    23: "read_write_multiple_registers",
}
MODBUS_WRITE_FC = {5, 6, 15, 16, 22, 23}

USB_KEYCODE_MAP = {
    **{i: chr(ord("a") + i - 0x04) for i in range(0x04, 0x1E)},
    0x1E: "1",
    0x1F: "2",
    0x20: "3",
    0x21: "4",
    0x22: "5",
    0x23: "6",
    0x24: "7",
    0x25: "8",
    0x26: "9",
    0x27: "0",
    0x28: "\n",
    0x2A: "[BKSP]",
    0x2B: "\t",
    0x2C: " ",
    0x2D: "-",
    0x2E: "=",
    0x2F: "[",
    0x30: "]",
    0x31: "\\",
    0x33: ";",
    0x34: "'",
    0x35: "`",
    0x36: ",",
    0x37: ".",
    0x38: "/",
}

SHIFT_TRANS = {
    "1": "!",
    "2": "@",
    "3": "#",
    "4": "$",
    "5": "%",
    "6": "^",
    "7": "&",
    "8": "*",
    "9": "(",
    "0": ")",
    "-": "_",
    "=": "+",
    "[": "{",
    "]": "}",
    "\\": "|",
    ";": ":",
    "'": '"',
    "`": "~",
    ",": "<",
    ".": ">",
    "/": "?",
}

USB_KB_BASE_MAP = {
    0x04: "a", 0x05: "b", 0x06: "c", 0x07: "d", 0x08: "e", 0x09: "f", 0x0A: "g",
    0x0B: "h", 0x0C: "i", 0x0D: "j", 0x0E: "k", 0x0F: "l", 0x10: "m", 0x11: "n",
    0x12: "o", 0x13: "p", 0x14: "q", 0x15: "r", 0x16: "s", 0x17: "t", 0x18: "u",
    0x19: "v", 0x1A: "w", 0x1B: "x", 0x1C: "y", 0x1D: "z", 0x1E: "1", 0x1F: "2",
    0x20: "3", 0x21: "4", 0x22: "5", 0x23: "6", 0x24: "7", 0x25: "8", 0x26: "9",
    0x27: "0", 0x28: "<ENTER>", 0x29: "<ESC>", 0x2A: "<BACKSPACE>", 0x2B: "<TAB>",
    0x2C: " ", 0x2D: "-", 0x2E: "=", 0x2F: "[", 0x30: "]", 0x31: "\\", 0x33: ";",
    0x34: "'", 0x35: "`", 0x36: ",", 0x37: ".", 0x38: "/", 0x39: "<CAPSLOCK>",
}

USB_KB_SHIFT_MAP = {
    "1": "!", "2": "@", "3": "#", "4": "$", "5": "%", "6": "^", "7": "&", "8": "*",
    "9": "(", "0": ")", "-": "_", "=": "+", "[": "{", "]": "}", "\\": "|",
    ";": ":", "'": "\"", "`": "~", ",": "<", ".": ">", "/": "?",
}

PS2_SET1_BASE_MAP = {
    0x02: "1", 0x03: "2", 0x04: "3", 0x05: "4", 0x06: "5", 0x07: "6", 0x08: "7",
    0x09: "8", 0x0A: "9", 0x0B: "0", 0x0C: "-", 0x0D: "=", 0x0E: "<BACKSPACE>",
    0x0F: "<TAB>", 0x10: "q", 0x11: "w", 0x12: "e", 0x13: "r", 0x14: "t", 0x15: "y",
    0x16: "u", 0x17: "i", 0x18: "o", 0x19: "p", 0x1A: "[", 0x1B: "]", 0x1C: "<ENTER>",
    0x1E: "a", 0x1F: "s", 0x20: "d", 0x21: "f", 0x22: "g", 0x23: "h", 0x24: "j",
    0x25: "k", 0x26: "l", 0x27: ";", 0x28: "'", 0x29: "`", 0x2B: "\\", 0x2C: "z",
    0x2D: "x", 0x2E: "c", 0x2F: "v", 0x30: "b", 0x31: "n", 0x32: "m", 0x33: ",",
    0x34: ".", 0x35: "/", 0x39: " ", 0x3A: "<CAPSLOCK>",
}

PS2_SET2_BASE_MAP = {
    0x16: "1", 0x1E: "2", 0x26: "3", 0x25: "4", 0x2E: "5", 0x36: "6", 0x3D: "7",
    0x3E: "8", 0x46: "9", 0x45: "0", 0x4E: "-", 0x55: "=", 0x66: "<BACKSPACE>",
    0x0D: "<TAB>", 0x15: "q", 0x1D: "w", 0x24: "e", 0x2D: "r", 0x2C: "t", 0x35: "y",
    0x3C: "u", 0x43: "i", 0x44: "o", 0x4D: "p", 0x54: "[", 0x5B: "]", 0x5A: "<ENTER>",
    0x1C: "a", 0x1B: "s", 0x23: "d", 0x2B: "f", 0x34: "g", 0x33: "h", 0x3B: "j",
    0x42: "k", 0x4B: "l", 0x4C: ";", 0x52: "'", 0x0E: "`", 0x5D: "\\", 0x1A: "z",
    0x22: "x", 0x21: "c", 0x2A: "v", 0x32: "b", 0x31: "n", 0x3A: "m", 0x41: ",",
    0x49: ".", 0x4A: "/", 0x29: " ", 0x58: "<CAPSLOCK>",
}

PS2_EXT_SET1_MAP = {0x48: "<UP>", 0x50: "<DOWN>", 0x4B: "<LEFT>", 0x4D: "<RIGHT>", 0x1C: "<NUM_ENTER>"}
PS2_EXT_SET2_MAP = {0x75: "<UP>", 0x72: "<DOWN>", 0x6B: "<LEFT>", 0x74: "<RIGHT>", 0x5A: "<NUM_ENTER>"}
KM_MOUSE_BUTTONS = [(0x01, "Left"), (0x02, "Right"), (0x04, "Middle"), (0x08, "Button4"), (0x10, "Button5")]

RDP_SCANCODE_CHAR = {
    0x02: "1",
    0x03: "2",
    0x04: "3",
    0x05: "4",
    0x06: "5",
    0x07: "6",
    0x08: "7",
    0x09: "8",
    0x0A: "9",
    0x0B: "0",
    0x0C: "-",
    0x0D: "=",
    0x10: "q",
    0x11: "w",
    0x12: "e",
    0x13: "r",
    0x14: "t",
    0x15: "y",
    0x16: "u",
    0x17: "i",
    0x18: "o",
    0x19: "p",
    0x1A: "[",
    0x1B: "]",
    0x1E: "a",
    0x1F: "s",
    0x20: "d",
    0x21: "f",
    0x22: "g",
    0x23: "h",
    0x24: "j",
    0x25: "k",
    0x26: "l",
    0x27: ";",
    0x28: "'",
    0x29: "`",
    0x2B: "\\",
    0x2C: "z",
    0x2D: "x",
    0x2E: "c",
    0x2F: "v",
    0x30: "b",
    0x31: "n",
    0x32: "m",
    0x33: ",",
    0x34: ".",
    0x35: "/",
    0x39: " ",
}

RDP_SCANCODE_SPECIAL = {
    0x01: "[ESC]",
    0x0E: "[BACKSPACE]",
    0x0F: "[TAB]",
    0x1C: "[ENTER]",
    0x1D: "[CTRL]",
    0x2A: "[LSHIFT]",
    0x36: "[RSHIFT]",
    0x38: "[ALT]",
    0x3A: "[CAPSLOCK]",
    0x5B: "[LWIN]",
    0x5C: "[RWIN]",
}


def parse_scancode_ints(raw: str) -> List[int]:
    if not raw:
        return []
    out: List[int] = []
    hex_toks = re.findall(r"0x[0-9a-fA-F]{1,2}", raw)
    if hex_toks:
        for t in hex_toks:
            try:
                out.append(int(t, 16) & 0xFF)
            except Exception:
                pass
        return out
    for t in re.split(r"[,\s;|]+", raw.strip()):
        if not t:
            continue
        try:
            if t.lower().startswith("0x"):
                v = int(t, 16)
            elif re.fullmatch(r"[0-9a-fA-F]{1,2}", t):
                v = int(t, 16)
            else:
                v = int(t, 10)
            out.append(v & 0xFF)
        except Exception:
            continue
    return out


def parse_boolish_list(raw: str) -> List[bool]:
    if not raw:
        return []
    out: List[bool] = []
    for t in re.split(r"[,\s;|]+", raw.strip()):
        if not t:
            continue
        low = t.lower()
        if low in {"1", "true", "yes", "y"}:
            out.append(True)
        elif low in {"0", "false", "no", "n"}:
            out.append(False)
    return out


def expand_rdp_scancode_events(
    keycode_field: str,
    release_field: str,
    extended_field: str,
) -> List[Dict[str, Any]]:
    key_parts = split_agg(keycode_field)
    rel_parts = split_agg(release_field)
    ext_parts = split_agg(extended_field)
    n = max(len(key_parts), len(rel_parts), len(ext_parts), 1)
    out: List[Dict[str, Any]] = []
    for i in range(n):
        key_raw = key_parts[i] if i < len(key_parts) else ""
        rel_raw = rel_parts[i] if i < len(rel_parts) else ""
        ext_raw = ext_parts[i] if i < len(ext_parts) else ""
        codes = parse_scancode_ints(key_raw)
        if not codes:
            continue
        rels = parse_boolish_list(rel_raw)
        exts = parse_boolish_list(ext_raw)
        if not rels:
            rels = [False] * len(codes)
        elif len(rels) == 1 and len(codes) > 1:
            rels = rels * len(codes)
        elif len(rels) < len(codes):
            rels = rels + [rels[-1]] * (len(codes) - len(rels))
        else:
            rels = rels[: len(codes)]
        if not exts:
            exts = [False] * len(codes)
        elif len(exts) == 1 and len(codes) > 1:
            exts = exts * len(codes)
        elif len(exts) < len(codes):
            exts = exts + [exts[-1]] * (len(codes) - len(exts))
        else:
            exts = exts[: len(codes)]
        for j, code in enumerate(codes):
            out.append({"code": int(code), "release": bool(rels[j]), "extended": bool(exts[j])})
    return out


def rdp_scancode_key_name(code: int) -> str:
    if code in RDP_SCANCODE_SPECIAL:
        return RDP_SCANCODE_SPECIAL[code]
    ch = RDP_SCANCODE_CHAR.get(code)
    if ch is not None:
        return ch
    return f"[SC_{code:02x}]"


def decode_rdp_scancode_events(events: List[Dict[str, Any]]) -> Tuple[str, List[str]]:
    shift_down = False
    ctrl_down = False
    alt_down = False
    caps_lock = False
    typed: List[str] = []
    tokens: List[str] = []
    for ev in events:
        code = int(ev.get("code", 0)) & 0xFF
        is_release = bool(ev.get("release", False))
        if code in {0x2A, 0x36}:
            shift_down = not is_release
            tokens.append("[SHIFT_UP]" if is_release else "[SHIFT_DOWN]")
            continue
        if code == 0x1D:
            ctrl_down = not is_release
            tokens.append("[CTRL_UP]" if is_release else "[CTRL_DOWN]")
            continue
        if code == 0x38:
            alt_down = not is_release
            tokens.append("[ALT_UP]" if is_release else "[ALT_DOWN]")
            continue
        if is_release:
            continue
        if code == 0x3A:
            caps_lock = not caps_lock
            tokens.append("[CAPSLOCK]")
            continue
        if code == 0x0E:
            if typed:
                typed.pop()
            tokens.append("[BACKSPACE]")
            continue
        if code == 0x1C:
            typed.append("\n")
            tokens.append("[ENTER]")
            continue
        if code == 0x0F:
            typed.append("\t")
            tokens.append("[TAB]")
            continue
        if code == 0x39:
            typed.append(" ")
            tokens.append("[SPACE]")
            continue
        if code == 0x01:
            tokens.append("[ESC]")
            continue
        base = RDP_SCANCODE_CHAR.get(code)
        if base is None:
            tokens.append(rdp_scancode_key_name(code))
            continue
        out = base
        if base.isalpha():
            out = base.upper() if (shift_down ^ caps_lock) else base
        elif shift_down:
            out = SHIFT_TRANS.get(base, base)
        typed.append(out)
        if ctrl_down or alt_down:
            tokens.append(f"[{'+'.join([x for x, on in [('CTRL', ctrl_down), ('ALT', alt_down)] if on])}+{out}]")
        else:
            tokens.append(out)
    return "".join(typed), tokens


def extract_password_like_candidates(text: str, limit: int = 120) -> List[str]:
    if not text:
        return []
    out: List[str] = []
    seen = set()
    pat = re.compile(r"[A-Za-z0-9][A-Za-z0-9._!@#$%^&*+\-=\[\]{}()]{5,80}")
    for m in pat.finditer(text):
        s = m.group(0).strip().strip("\"'()[]{}<>")
        if len(s) < 6:
            continue
        alnum = sum(1 for ch in s if ch.isalnum())
        if alnum < max(4, len(s) // 3):
            continue
        k = s.lower()
        if k in seen:
            continue
        seen.add(k)
        out.append(s)
        if len(out) >= limit:
            break
    return out


def decode_rdp_scancodes_unshifted(codes: List[int]) -> str:
    out: List[str] = []
    for code in codes:
        c = int(code) & 0xFF
        if c == 0x0E:
            if out:
                out.pop()
            continue
        if c == 0x1C:
            out.append("\n")
            continue
        if c == 0x0F:
            out.append("\t")
            continue
        if c == 0x39:
            out.append(" ")
            continue
        ch = RDP_SCANCODE_CHAR.get(c)
        if ch is not None:
            out.append(ch)
    return "".join(out)


def extract_context_password_candidates(text: str, limit: int = 40) -> List[str]:
    if not text:
        return []
    out: List[str] = []
    seen = set()
    pats = [
        re.compile(r"(?i)\bpass(?:word)?\b\s*(?:is|=|:)\s*([A-Za-z0-9._!@#$%^&*+\-=\[\]{}()]{4,100})"),
        re.compile(r"(?i)\b(?:7z|zip|rar)\b.*?\bpass(?:word)?\b\s*(?:is|=|:)\s*([A-Za-z0-9._!@#$%^&*+\-=\[\]{}()]{4,100})"),
    ]
    for pat in pats:
        for m in pat.finditer(text):
            x = m.group(1).strip().strip("\"'()[]{}<>")
            if len(x) < 4:
                continue
            k = x.lower()
            if k in seen:
                continue
            seen.add(k)
            out.append(x)
            if len(out) >= limit:
                return out
    return out


def parse_keywords(raw: Optional[str]) -> List[str]:
    if raw is None:
        return list(DEFAULT_KEYWORDS)
    items = [x.strip() for x in re.split(r"[,;\r\n]+", raw) if x.strip()]
    return items if items else list(DEFAULT_KEYWORDS)


def parse_plaintext_rules(raw: Optional[str]) -> List[Dict[str, Any]]:
    if raw is None:
        return []
    out: List[Dict[str, Any]] = []
    for tok in [x.strip() for x in re.split(r"[;\r\n]+", raw) if x.strip()]:
        item: Dict[str, Any] = {"raw": tok, "kind": "literal", "needle": tok.lower()}
        rgx: Optional[re.Pattern[str]] = None
        try:
            if len(tok) >= 3 and tok.startswith("/") and tok.rfind("/") > 0:
                j = tok.rfind("/")
                body = tok[1:j]
                flag_s = tok[j + 1 :]
                flags = re.IGNORECASE if "i" in flag_s.lower() else 0
                rgx = re.compile(body, flags)
            elif re.search(r"[\\\[\]\(\)\{\}\|\?\+\*]", tok):
                rgx = re.compile(tok, re.IGNORECASE)
        except Exception:
            rgx = None
        if rgx is not None:
            item = {"raw": tok, "kind": "regex", "regex": rgx}
        out.append(item)
    return out


def auto_fix_unbalanced_parens_regex(raw: str) -> str:
    if not raw:
        return raw
    opens = len(re.findall(r"(?<!\\)\(", raw))
    closes = len(re.findall(r"(?<!\\)\)", raw))
    if opens > closes:
        return raw + (")" * (opens - closes))
    return raw


TRAFFIC_EXPLAIN_REQUEST_LINE_PAT = re.compile(
    r"(?i)\b(GET|POST|HEAD|PUT|DELETE|OPTIONS|TRACE|CONNECT|PATCH)\s+(\S+)\s+HTTP/\d(?:\.\d+)?"
)

TRAFFIC_EXPLAIN_PROBE_RULES: List[Tuple[str, str, str, str, str, Tuple[str, ...]]] = [
    (
        "git_repo_probe",
        "Git repository probe",
        "Requested sensitive Git metadata path.",
        "Reconnaissance for source leakage.",
        "high",
        ("/.git/", "/.git/config"),
    ),
    (
        "svn_repo_probe",
        "SVN repository probe",
        "Requested SVN metadata path.",
        "Reconnaissance for source leakage.",
        "high",
        ("/.svn/", "/.svn/entries"),
    ),
    (
        "vcs_repo_probe",
        "VCS metadata probe",
        "Requested HG/BZR metadata path.",
        "Reconnaissance for source leakage.",
        "high",
        ("/.hg/", "/.bzr/"),
    ),
    (
        "java_config_probe",
        "Java config probe",
        "Requested Java app configuration path.",
        "Search for deployment secrets or config leakage.",
        "high",
        ("/web-inf/", "/meta-inf/", "web.xml"),
    ),
    (
        "admin_surface_probe",
        "Admin surface probe",
        "Requested sensitive admin endpoint.",
        "Service discovery and privilege escalation attempt.",
        "medium",
        (
            "/admin",
            "/manager",
            "/phpmyadmin",
            "/actuator",
            "/console",
            "/jmx-console",
            "/server-status",
            "/wp-admin",
            "/cgi-bin",
        ),
    ),
]

TRAFFIC_EXPLAIN_BACKUP_EXT_RE = re.compile(
    r"(?i)(?:\.bak|\.backup|\.old|\.orig|\.swp|\.tmp|\.zip|\.rar|\.7z|\.tar|\.gz|\.sql|~)(?:$|[?#/&])"
)

TRAFFIC_EXPLAIN_SCANNER_TOKENS = (
    "sqlmap",
    "nikto",
    "dirsearch",
    "gobuster",
    "whatweb",
    "acunetix",
    "nmap",
    "masscan",
)


def _traffic_extract_uri_path(raw_uri: str) -> str:
    uri = str(raw_uri or "").strip()
    if not uri:
        return ""
    try:
        parsed = urllib.parse.urlsplit(uri)
        if parsed.scheme or parsed.netloc:
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            return path
    except Exception:
        pass
    return uri


def _traffic_normalize_uri_path(raw_uri: str) -> str:
    path = _traffic_extract_uri_path(raw_uri)
    if not path:
        return ""
    q = path.find("?")
    if q >= 0:
        path = path[:q]
    return path or "/"


def _traffic_explain_web_probe(path: str) -> Dict[str, str]:
    low_path = _traffic_normalize_uri_path(path).lower()
    if not low_path:
        return {}

    for key, title, what, intent, risk, needles in TRAFFIC_EXPLAIN_PROBE_RULES:
        if any(n in low_path for n in needles):
            return {
                "behavior_key": key,
                "behavior": title,
                "what_happened": what,
                "likely_intent": intent,
                "risk_level": risk,
                "indicator": low_path,
                "recommendation": "Restrict access, verify exposure, and audit related credentials/secrets.",
            }

    if TRAFFIC_EXPLAIN_BACKUP_EXT_RE.search(low_path):
        return {
            "behavior_key": "backup_file_probe",
            "behavior": "Backup file probe",
            "what_happened": "Requested backup/archive-like file path.",
            "likely_intent": "Attempt to download leaked backup or database files.",
            "risk_level": "high",
            "indicator": low_path,
            "recommendation": "Block direct download, remove exposed backups, rotate any leaked secrets.",
        }

    return {}


def build_traffic_explanation(events_sorted: List[Dict[str, Any]]) -> Dict[str, Any]:
    if not events_sorted:
        return {
            "overview": "No attack-explanation events available.",
            "total_events": 0,
            "explained_events": 0,
            "explained_ratio": 0.0,
            "finding_count": 0,
            "high_risk_findings": 0,
            "top_sources": [],
            "top_pairs": [],
            "findings": [],
            "event_explanations": [],
        }

    risk_weight = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    groups: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    explained_events: List[Dict[str, Any]] = []
    src_counter: Counter = Counter()
    pair_counter: Counter = Counter()

    def upsert_group(
        behavior_key: str,
        behavior: str,
        what_happened: str,
        likely_intent: str,
        risk_level: str,
        recommendation: str,
        src: str,
        dst: str,
        indicator: str,
        category: str,
        event_item: Dict[str, Any],
    ) -> None:
        gk = (behavior_key, src, dst)
        bucket = groups.get(gk)
        if bucket is None:
            bucket = {
                "behavior_key": behavior_key,
                "behavior": behavior,
                "what_happened": what_happened,
                "likely_intent": likely_intent,
                "risk_level": risk_level,
                "recommendation": recommendation,
                "src": src,
                "dst": dst,
                "event_count": 0,
                "categories": Counter(),
                "indicators": Counter(),
                "samples": [],
            }
            groups[gk] = bucket

        bucket["event_count"] += 1
        bucket["categories"][category] += 1
        if indicator:
            bucket["indicators"][indicator] += 1
        if len(bucket["samples"]) < 12:
            bucket["samples"].append(event_item)

    for e in events_sorted:
        category = str(e.get("category", "") or "").strip().lower()
        summary = clean_text(str(e.get("summary", "") or ""))
        if not summary:
            continue

        src = str(e.get("src", "") or "unknown")
        dst = str(e.get("dst", "") or "unknown")
        summary_low = summary.lower()
        frame = e.get("frame", "")
        time_s = e.get("time", "")

        behavior_key = ""
        behavior = ""
        what_happened = ""
        likely_intent = ""
        risk_level = "low"
        recommendation = ""
        indicator = ""

        req_match = TRAFFIC_EXPLAIN_REQUEST_LINE_PAT.search(summary)
        if req_match:
            method = req_match.group(1).upper()
            uri = req_match.group(2)
            indicator = _traffic_normalize_uri_path(uri)
            web_probe = _traffic_explain_web_probe(uri)
            if web_probe:
                behavior_key = str(web_probe.get("behavior_key", "web_probe"))
                behavior = str(web_probe.get("behavior", "Web probe"))
                what_happened = str(web_probe.get("what_happened", "Web probe request detected."))
                likely_intent = str(web_probe.get("likely_intent", "Reconnaissance against web service."))
                risk_level = str(web_probe.get("risk_level", "medium"))
                recommendation = str(web_probe.get("recommendation", "Review logs and lock down exposed endpoints."))
            elif method in {"PUT", "DELETE", "TRACE", "CONNECT", "PATCH"}:
                behavior_key = "unsafe_http_method_probe"
                behavior = "Unsafe HTTP method usage"
                what_happened = f"Observed uncommon HTTP method {method}."
                likely_intent = "Method abuse or endpoint capability probing."
                risk_level = "medium"
                recommendation = "Verify endpoint method policy; block unsupported methods at gateway/WAF."
            elif category == "raw_tcp_payload_text":
                behavior_key = "http_plaintext_probe"
                behavior = "HTTP plaintext probe"
                what_happened = "Detected direct HTTP request text in raw payload."
                likely_intent = "Service fingerprinting or endpoint brute-force probing."
                risk_level = "medium"
                recommendation = "Correlate with source IP behavior and enforce access controls."

        if not behavior_key and category in {"sql_injection_suspect", "mysql_sqli_pattern"}:
            behavior_key = "sql_injection_probe"
            behavior = "SQL injection probe"
            what_happened = "Detected SQLi-style query payload features."
            likely_intent = "Extract database schema/data or bypass authentication."
            risk_level = "high"
            recommendation = "Parameterize queries, enable WAF SQLi rules, and review affected requests."

        if not behavior_key and category == "http_sqli_ascii_probe":
            behavior_key = "blind_sqli_char_probe"
            behavior = "Blind SQLi character extraction"
            what_happened = "Observed ASCII/SUBSTR style blind SQLi probing pattern."
            likely_intent = "Character-by-character exfiltration of sensitive data."
            risk_level = "high"
            recommendation = "Block source, inspect targeted SQL endpoint, and rotate potentially exposed credentials."

        if not behavior_key and category == "command_execution_trace":
            behavior_key = "command_execution_activity"
            behavior = "Command execution trace"
            what_happened = "Captured command execution related payload content."
            likely_intent = "Remote command execution and post-exploitation activity."
            risk_level = "high"
            recommendation = "Isolate target host immediately and perform command/forensic timeline review."

        if not behavior_key and category == "raw_tcp_high_entropy":
            behavior_key = "high_entropy_stream_activity"
            behavior = "High entropy stream"
            what_happened = "Detected high-entropy payload stream segment."
            likely_intent = "Encrypted or packed C2/exfiltration channel."
            risk_level = "medium"
            recommendation = "Correlate with endpoint process/network telemetry and inspect decrypted context if available."

        if not behavior_key and any(tok in summary_low for tok in TRAFFIC_EXPLAIN_SCANNER_TOKENS):
            behavior_key = "scanner_fingerprint"
            behavior = "Scanner fingerprint"
            what_happened = "Detected scanner/tool fingerprint in traffic content."
            likely_intent = "Automated vulnerability scanning or directory enumeration."
            risk_level = "medium"
            recommendation = "Rate-limit/block source and verify whether probing reached sensitive routes."

        if not behavior_key:
            continue

        ev_item = {
            "frame": frame,
            "time": time_s,
            "src": src,
            "dst": dst,
            "category": category,
            "summary": summary,
            "behavior": behavior,
            "risk_level": risk_level,
            "what_happened": what_happened,
            "likely_intent": likely_intent,
            "indicator": indicator,
        }
        explained_events.append(ev_item)
        src_counter[src] += 1
        pair_counter[(src, dst)] += 1

        upsert_group(
            behavior_key=behavior_key,
            behavior=behavior,
            what_happened=what_happened,
            likely_intent=likely_intent,
            risk_level=risk_level,
            recommendation=recommendation,
            src=src,
            dst=dst,
            indicator=indicator,
            category=category,
            event_item=ev_item,
        )

    findings: List[Dict[str, Any]] = []
    for bucket in groups.values():
        cat_counter = Counter(bucket.get("categories", Counter()))
        ind_counter = Counter(bucket.get("indicators", Counter()))
        findings.append(
            {
                "behavior_key": bucket.get("behavior_key", ""),
                "behavior": bucket.get("behavior", ""),
                "what_happened": bucket.get("what_happened", ""),
                "likely_intent": bucket.get("likely_intent", ""),
                "risk_level": bucket.get("risk_level", "medium"),
                "recommendation": bucket.get("recommendation", ""),
                "src": bucket.get("src", ""),
                "dst": bucket.get("dst", ""),
                "event_count": int(bucket.get("event_count", 0) or 0),
                "category_count": int(len(cat_counter)),
                "categories": cat_counter.most_common(8),
                "unique_indicator_count": int(len(ind_counter)),
                "top_indicators": [k for k, _ in ind_counter.most_common(8)],
                "samples": list(bucket.get("samples", []))[:12],
            }
        )

    findings.sort(
        key=lambda x: (
            -risk_weight.get(str(x.get("risk_level", "low")).lower(), 1),
            -int(x.get("event_count", 0) or 0),
            -int(x.get("unique_indicator_count", 0) or 0),
        )
    )

    explained_count = len(explained_events)
    total_count = len(events_sorted)
    high_risk = len([x for x in findings if str(x.get("risk_level", "low")).lower() in {"high", "critical"}])
    ratio = round((explained_count * 100.0 / total_count), 2) if total_count > 0 else 0.0
    if findings:
        overview = (
            f"Explained {explained_count}/{total_count} events ({ratio}%). "
            f"Generated {len(findings)} grouped findings, high risk {high_risk}."
        )
    else:
        overview = "No built-in traffic explanation rules matched current events."

    top_pairs = [{"src": src, "dst": dst, "count": cnt} for (src, dst), cnt in pair_counter.most_common(12)]
    return {
        "overview": overview,
        "total_events": total_count,
        "explained_events": explained_count,
        "explained_ratio": ratio,
        "finding_count": len(findings),
        "high_risk_findings": high_risk,
        "top_sources": src_counter.most_common(12),
        "top_pairs": top_pairs,
        "findings": findings[:160],
        "event_explanations": explained_events[:900],
    }


def infer_attacker_ip_and_methods(
    events_sorted: List[Dict[str, Any]],
    cmds: List[Dict[str, Any]],
    attack_paths: List[Dict[str, Any]],
    modules: Dict[str, Any],
) -> Dict[str, Any]:
    sev_weight = {"critical": 8, "high": 5, "medium": 3, "low": 1}
    src_score: Dict[str, Dict[str, Any]] = {}
    cat_counter = Counter()

    def src_bucket(ip: str) -> Dict[str, Any]:
        b = src_score.get(ip)
        if b is None:
            b = {
                "score": 0,
                "event_count": 0,
                "high_count": 0,
                "command_count": 0,
                "targets": Counter(),
                "categories": Counter(),
                "evidence": [],
            }
            src_score[ip] = b
        return b

    for e in events_sorted:
        src = (e.get("src") or "").strip()
        dst = (e.get("dst") or "").strip() or "unknown"
        if not src or src == "unknown":
            continue
        sev = (e.get("severity") or "medium").lower()
        cat = (e.get("category") or "unknown").strip()
        w = sev_weight.get(sev, 2)
        if cat in {
            "sql_injection_suspect",
            "mysql_sqli_pattern",
            "command_execution_trace",
            "http_credentials",
            "password_cracked",
            "possible_dns_tunnel",
            "suspicious_http_activity",
            "suspicious_http_activity_cluster",
            "http_sqli_ascii_probe",
            "dns_tunnel_binary_query",
            "dns_tunnel_decoded",
            "dns_tunnel_qr_decoded",
            "modbus_write_action",
            "modbus_write_burst",
            "modbus_setpoint_change",
            "raw_tcp_payload_text",
            "raw_tcp_high_entropy",
            "raw_tcp_stream_artifact",
            "raw_tcp_magic_detected",
            "raw_tcp_xor_magic_detected",
            "raw_tcp_decompress_hit",
        }:
            w += 2
        b = src_bucket(src)
        b["score"] += w
        b["event_count"] += 1
        if sev in {"high", "critical"}:
            b["high_count"] += 1
        b["targets"][dst] += 1
        b["categories"][cat] += 1
        cat_counter[cat] += 1
        if len(b["evidence"]) < 10:
            b["evidence"].append(
                {
                    "time": e.get("time", ""),
                    "category": cat,
                    "summary": clean_text(str(e.get("summary", "") or "")),
                    "dst": dst,
                }
            )

    for c in cmds:
        src = (c.get("src") or "").strip()
        dst = (c.get("dst") or "").strip() or "unknown"
        if not src or src == "unknown":
            continue
        b = src_bucket(src)
        b["score"] += 4
        b["command_count"] += 1
        b["targets"][dst] += 1
        b["categories"]["command_execution_trace"] += 1
        if len(b["evidence"]) < 10:
            b["evidence"].append(
                {
                    "time": c.get("time", ""),
                    "category": "command_execution_trace",
                    "summary": clean_text(str(c.get("command", "") or "")),
                    "dst": dst,
                }
            )

    for ap in attack_paths:
        src = (ap.get("src") or "").strip()
        if not src or src == "unknown":
            continue
        evn = int(ap.get("event_count", 0))
        cmdn = int(ap.get("command_count", 0))
        b = src_bucket(src)
        b["score"] += min(20, evn // 2 + cmdn * 2)

    candidates: List[Dict[str, Any]] = []
    for ip, b in src_score.items():
        score = int(b["score"])
        if score <= 0:
            continue
        if score >= 70 or (b["high_count"] >= 6 and b["command_count"] >= 2):
            conf = "high"
        elif score >= 30:
            conf = "medium"
        else:
            conf = "low"
        candidates.append(
            {
                "ip": ip,
                "score": score,
                "confidence": conf,
                "event_count": int(b["event_count"]),
                "high_event_count": int(b["high_count"]),
                "command_count": int(b["command_count"]),
                "top_targets": b["targets"].most_common(6),
                "top_categories": b["categories"].most_common(10),
                "evidence": b["evidence"][:10],
            }
        )
    candidates.sort(
        key=lambda x: (
            0 if x["confidence"] == "high" else (1 if x["confidence"] == "medium" else 2),
            -x["score"],
            -x["event_count"],
        )
    )

    def conf_by_score(v: int) -> str:
        if v >= 20:
            return "high"
        if v >= 8:
            return "medium"
        return "low"

    techniques: List[Dict[str, Any]] = []

    def add_tech(name: str, score: int, evidence: List[str], mitre: str) -> None:
        if score <= 0:
            return
        techniques.append(
            {
                "name": name,
                "score": int(score),
                "confidence": conf_by_score(score),
                "mitre_tactic": mitre,
                "evidence": evidence[:8],
            }
        )

    sqli_mod = modules.get("sqli_http", {}) if isinstance(modules.get("sqli_http", {}), dict) else {}
    sql_score = cat_counter.get("sql_injection_suspect", 0) * 4 + cat_counter.get("mysql_sqli_pattern", 0) * 4 + int(sqli_mod.get("suspicious_count", 0)) * 2
    sql_evidence: List[str] = []
    for x in sqli_mod.get("samples", [])[:5]:
        sql_evidence.append(
            f"frame={x.get('frame', '')} {x.get('src', '')}->{x.get('dst', '')} {clean_text(str(x.get('sample', '') or ''))}"
        )
    add_tech("SQL injection", sql_score, sql_evidence, "Initial Access")

    webshell_mod = modules.get("webshell", {}) if isinstance(modules.get("webshell", {}), dict) else {}
    webshell_score = int(webshell_mod.get("suspect_count", 0)) * 2 + cat_counter.get("suspicious_http_activity", 0) * 2 + cat_counter.get("command_execution_trace", 0)
    webshell_evidence = [clean_text(str(x.get("uri", "") or x.get("decoded", ""))) for x in webshell_mod.get("samples", [])[:5]]
    add_tech("WebShell activity", webshell_score, webshell_evidence, "Execution")

    http_cred_mod = modules.get("http_credentials", {}) if isinstance(modules.get("http_credentials", {}), dict) else {}
    ntlm_mod = modules.get("ntlm_analysis", {}) if isinstance(modules.get("ntlm_analysis", {}), dict) else {}
    hashcat_mod = modules.get("hashcat", {}) if isinstance(modules.get("hashcat", {}), dict) else {}
    cred_score = int(http_cred_mod.get("extracted_count", 0)) * 3 + int(ntlm_mod.get("hash_candidates", 0)) * 2 + int(hashcat_mod.get("cracked_count", 0)) * 5 + cat_counter.get("password_cracked", 0) * 5
    cred_evidence = [
        f"http_credentials={http_cred_mod.get('extracted_count', 0)}",
        f"ntlm_hash_candidates={ntlm_mod.get('hash_candidates', 0)}",
        f"hashcat_cracked={hashcat_mod.get('cracked_count', 0)}",
    ]
    add_tech("Credential access", cred_score, cred_evidence, "Credential Access")

    smb_mod = modules.get("smb_analysis", {}) if isinstance(modules.get("smb_analysis", {}), dict) else {}
    smb_ntlm = smb_mod.get("ntlm", {}) if isinstance(smb_mod.get("ntlm", {}), dict) else {}
    smb_score = int(smb_ntlm.get("auth_count", 0)) + int(smb_ntlm.get("hash_candidates", 0)) * 2 + int(smb_mod.get("total_rows", 0) // 80)
    smb_evidence = [
        f"smb_rows={smb_mod.get('total_rows', 0)}",
        f"ntlm_auth={smb_ntlm.get('auth_count', 0)}",
        f"ntlm_hash_candidates={smb_ntlm.get('hash_candidates', 0)}",
    ]
    add_tech("SMB lateral movement", smb_score, smb_evidence, "Lateral Movement")

    rdp_mod = modules.get("rdp_analysis", {}) if isinstance(modules.get("rdp_analysis", {}), dict) else {}
    rdp_score = int(rdp_mod.get("typed_key_count", 0) // 6) + len(rdp_mod.get("password_candidates", []) or []) * 2
    rdp_evidence = [
        f"typed_key_count={rdp_mod.get('typed_key_count', 0)}",
        f"password_candidates={len(rdp_mod.get('password_candidates', []) or [])}",
    ]
    add_tech("RDP interactive activity", rdp_score, rdp_evidence, "Lateral Movement / Collection")

    dns_mod = modules.get("dns_tunnel_decode", {}) if isinstance(modules.get("dns_tunnel_decode", {}), dict) else {}
    dns_qr_mod = modules.get("dns_qr_decode", {}) if isinstance(modules.get("dns_qr_decode", {}), dict) else {}
    dns_hex_mod = modules.get("dns_hex_tunnel", {}) if isinstance(modules.get("dns_hex_tunnel", {}), dict) else {}
    dns_score = (
        cat_counter.get("possible_dns_tunnel", 0) * 4
        + cat_counter.get("dns_tunnel_binary_query", 0) * 5
        + cat_counter.get("dns_tunnel_decoded", 0) * 6
        + cat_counter.get("dns_tunnel_qr_decoded", 0) * 7
        + int(dns_mod.get("decoded_candidate_count", 0)) * 2
        + int(dns_qr_mod.get("decoded_candidate_count", 0)) * 6
        + int(dns_hex_mod.get("carved_file_count", 0)) * 4
        + int(dns_hex_mod.get("flag_candidate_count", 0)) * 8
    )
    dns_evidence = [
        f"possible_dns_tunnel_events={cat_counter.get('possible_dns_tunnel', 0)}",
        f"binary_label_queries={dns_mod.get('binary_query_count', 0)}",
        f"decoded_candidates={dns_mod.get('decoded_candidate_count', 0)}",
        f"qr_decoded_candidates={dns_qr_mod.get('decoded_candidate_count', 0)}",
        f"hex_streams={dns_hex_mod.get('stream_count', 0)} carved_files={dns_hex_mod.get('carved_file_count', 0)} flag_candidates={dns_hex_mod.get('flag_candidate_count', 0)}",
    ]
    for x in dns_mod.get("decoded_candidates", [])[:3]:
        dns_evidence.append(
            f"bits={x.get('bit_len', 0)} order={x.get('bit_order', '')}/{x.get('chunk_bits', 0)}b text={clean_text(str(x.get('decoded_text', '') or ''))}"
        )
    for x in dns_qr_mod.get("decoded_candidates", [])[:3]:
        dns_evidence.append(
            f"qr_text={clean_text(str(x.get('decoded_text', '') or ''))} transform={x.get('transform', '')} invert={x.get('invert', False)}"
        )
    for x in dns_hex_mod.get("flag_candidates", [])[:2]:
        dns_evidence.append(f"hex_flag={clean_text(str(x.get('value', '') or ''))} file={clean_text(str(Path(str(x.get('file', '') or '')).name))}")
    add_tech("DNS tunnel or C2", dns_score, dns_evidence, "Command and Control / Exfiltration")

    http_cluster_mod = modules.get("http_suspicious_clusters", {}) if isinstance(modules.get("http_suspicious_clusters", {}), dict) else {}
    http_chain_score = cat_counter.get("suspicious_http_activity_cluster", 0) * 3 + int(http_cluster_mod.get("cluster_count", 0))
    http_chain_evidence = []
    for x in http_cluster_mod.get("top_clusters", [])[:4]:
        http_chain_evidence.append(
            f"count={x.get('count', 0)} {x.get('src', '')}->{x.get('dst', '')} {clean_text(str(x.get('method', '') or ''))} {clean_text(str(x.get('uri', '') or ''))}"
        )
    add_tech("HTTP suspicious chain", http_chain_score, http_chain_evidence, "Initial Access / Execution")

    modbus_mod = modules.get("modbus_semantic", {}) if isinstance(modules.get("modbus_semantic", {}), dict) else {}
    modbus_score = (
        cat_counter.get("modbus_write_action", 0) * 4
        + cat_counter.get("modbus_write_burst", 0) * 6
        + cat_counter.get("modbus_setpoint_change", 0) * 5
        + int(modbus_mod.get("write_request_count", 0))
    )
    modbus_evidence = [
        f"write_request_count={modbus_mod.get('write_request_count', 0)}",
        f"write_burst_alerts={modbus_mod.get('write_burst_alerts', 0)}",
        f"changed_registers={modbus_mod.get('changed_registers', 0)}",
    ]
    add_tech("Modbus write activity", modbus_score, modbus_evidence, "Impact / Lateral Movement")

    raw_tcp_mod = modules.get("tcp_stream_reassembly", {}) if isinstance(modules.get("tcp_stream_reassembly", {}), dict) else {}
    hex_recovery_mod = modules.get("hex_recovery", {}) if isinstance(modules.get("hex_recovery", {}), dict) else {}
    raw_tcp_score = (
        cat_counter.get("raw_tcp_payload_text", 0) * 3
        + cat_counter.get("raw_tcp_high_entropy", 0) * 2
        + cat_counter.get("raw_tcp_stream_artifact", 0) * 4
        + cat_counter.get("raw_tcp_magic_detected", 0) * 5
        + cat_counter.get("raw_tcp_xor_magic_detected", 0) * 6
        + cat_counter.get("raw_tcp_decompress_hit", 0) * 4
        + cat_counter.get("raw_tcp_hex_recovery", 0) * 6
        + int(raw_tcp_mod.get("suspicious_streams", 0)) * 2
        + int(raw_tcp_mod.get("artifact_count", 0))
        + int(raw_tcp_mod.get("magic_hit_count", 0)) * 2
        + int(raw_tcp_mod.get("xor_magic_hit_count", 0)) * 2
        + int(raw_tcp_mod.get("decompress_hit_count", 0)) * 2
        + int(hex_recovery_mod.get("artifact_count", 0)) * 2
    )
    raw_tcp_evidence = []
    for x in raw_tcp_mod.get("top_streams", [])[:4]:
        raw_tcp_evidence.append(
            f"stream={x.get('stream', '')} bytes={x.get('total_bytes', 0)} entropy={x.get('entropy', 0)} printable={x.get('printable_ratio', 0)}"
        )
    if int(hex_recovery_mod.get("artifact_count", 0)) > 0:
        raw_tcp_evidence.append(
            f"hex_tokens={hex_recovery_mod.get('hex_token_count', 0)} recovered={hex_recovery_mod.get('artifact_count', 0)}"
        )
    for x in hex_recovery_mod.get("samples", [])[:3]:
        raw_tcp_evidence.append(
            "hex-recover stream={stream} sig={sig} transform={tr} file={fp}".format(
                stream=x.get("stream", ""),
                sig=x.get("signature", ""),
                tr=x.get("transform", ""),
                fp=clean_text(str(x.get("path", "") or "")),
            )
        )
    for x in raw_tcp_mod.get("artifacts", [])[:4]:
        raw_tcp_evidence.append(
            f"artifact stream={x.get('stream', '')} type={x.get('artifact_type', '')} transform={x.get('transform', '')} file={clean_text(str(x.get('path', '') or ''))}"
        )
    add_tech("Raw TCP suspicious stream", raw_tcp_score, raw_tcp_evidence, "Command and Control / Exfiltration")

    udp_mod = modules.get("udp_analysis", {}) if isinstance(modules.get("udp_analysis", {}), dict) else {}
    udp_score = (
        cat_counter.get("udp_payload_suspect", 0) * 4
        + int(udp_mod.get("suspicious_text_hits", 0)) * 2
        + int(udp_mod.get("streams_with_text", 0))
    )
    udp_evidence = [
        f"udp_rows={udp_mod.get('total_rows', 0)}",
        f"streams_with_text={udp_mod.get('streams_with_text', 0)}",
        f"suspicious_text_hits={udp_mod.get('suspicious_text_hits', 0)}",
    ]
    for x in udp_mod.get("payload_samples", [])[:3]:
        udp_evidence.append(
            "stream={stream} {src}:{sport}->{dst}:{dport} text={txt}".format(
                stream=x.get("stream", ""),
                src=x.get("src", ""),
                sport=x.get("src_port", ""),
                dst=x.get("dst", ""),
                dport=x.get("dst_port", ""),
                txt=clean_text(str(x.get("text_preview", "") or "")),
            )
        )
    add_tech("UDP suspicious activity", udp_score, udp_evidence, "Command and Control / Exfiltration")

    winrm_score = cat_counter.get("winrm_activity", 0) * 4
    add_tech("WinRM execution activity", winrm_score, [f"winrm_activity_events={cat_counter.get('winrm_activity', 0)}"], "Lateral Movement / Execution")

    secret_score = cat_counter.get("secret_exposed", 0) * 3
    add_tech("Secret exposure", secret_score, [f"secret_exposed_events={cat_counter.get('secret_exposed', 0)}"], "Collection / Exfiltration")

    techniques.sort(key=lambda x: (-x["score"], x["name"]))

    top_ip = candidates[0]["ip"] if candidates else ""
    top_conf = candidates[0]["confidence"] if candidates else "low"
    if top_ip:
        summary = f"Most likely attacker source IP: {top_ip} (confidence={top_conf})"
    else:
        summary = "No high-confidence attacker source IP identified from current evidence."

    return {
        "summary": summary,
        "top_attacker_ip": top_ip,
        "attacker_confidence": top_conf,
        "attacker_candidates": candidates[:20],
        "likely_attack_methods": techniques[:20],
        "event_category_counts": cat_counter.most_common(40),
    }


def decode_usb_keyboard_report(hex_blob: str) -> str:
    s = re.sub(r"[^0-9a-fA-F]", "", hex_blob or "")
    if len(s) != 16:
        return ""
    try:
        report = list(bytes.fromhex(s))
    except Exception:
        return ""
    if not _km_is_plausible_usb_keyboard_report(report):
        return ""
    modifier = report[0]
    keycode = report[2]
    if keycode == 0:
        return ""
    ch = USB_KEYCODE_MAP.get(keycode, "")
    if not ch:
        return ""
    shift = bool(modifier & 0x22)
    if len(ch) == 1 and ch.isalpha():
        return ch.upper() if shift else ch
    if shift:
        return SHIFT_TRANS.get(ch, ch)
    return ch


def km_extract_hex_tokens(line: str) -> List[int]:
    return [int(t, 16) for t in re.findall(r"(?i)\b(?:0x)?([0-9a-f]{2})\b", str(line or ""))]


def _km_is_plausible_usb_keyboard_report(report: Sequence[int]) -> bool:
    if len(report) != 8:
        return False
    modifier = int(report[0])
    reserved = int(report[1])
    if reserved != 0 or modifier < 0 or modifier > 0xE7:
        return False
    seen = set()
    for raw_key in report[2:]:
        key = int(raw_key)
        if key == 0:
            continue
        if key in {0x01, 0x02, 0x03} or key > 0x73:
            return False
        if key in seen:
            return False
        seen.add(key)
    return True


def km_extract_usb_keyboard_reports(lines: List[str]) -> Tuple[List[List[int]], Dict[str, Any]]:
    exact_reports: List[List[int]] = []
    tail_reports: List[List[int]] = []
    for line in lines:
        toks = km_extract_hex_tokens(line)
        if len(toks) == 8:
            if _km_is_plausible_usb_keyboard_report(toks):
                exact_reports.append(toks)
            continue
        if len(toks) < 8:
            continue
        tail = toks[-8:]
        if _km_is_plausible_usb_keyboard_report(tail):
            tail_reports.append(tail)

    if exact_reports and (len(exact_reports) >= 4 or not tail_reports):
        return exact_reports, {
            "report_source": "exact8",
            "exact_report_count": len(exact_reports),
            "tail_candidate_count": len(tail_reports),
        }
    if tail_reports:
        return tail_reports, {
            "report_source": "tail8_filtered",
            "exact_report_count": len(exact_reports),
            "tail_candidate_count": len(tail_reports),
        }
    fallback = km_normalize_reports(lines, 8)
    return fallback, {
        "report_source": "tail8_unfiltered",
        "exact_report_count": len(exact_reports),
        "tail_candidate_count": len(tail_reports),
    }


def km_normalize_reports(lines: List[str], width: int) -> List[List[int]]:
    reports: List[List[int]] = []
    for line in lines:
        toks = km_extract_hex_tokens(line)
        if len(toks) < width:
            continue
        reports.append(toks[-width:] if len(toks) > width else toks)
    return reports


def km_flatten_stream(lines: List[str]) -> List[int]:
    out: List[int] = []
    for line in lines:
        out.extend(km_extract_hex_tokens(line))
    return out


def km_apply_shift_caps(ch: str, shift: bool, caps_lock: bool) -> str:
    if len(ch) == 1 and "a" <= ch <= "z":
        return ch.upper() if shift ^ caps_lock else ch
    if shift and ch in USB_KB_SHIFT_MAP:
        return USB_KB_SHIFT_MAP[ch]
    return ch


def _km_signed8(v: int) -> int:
    return v - 256 if v > 127 else v


def _km_signed16_le(lo: int, hi: int) -> int:
    val = (int(hi) << 8) | int(lo)
    return val - 65536 if val >= 32768 else val


def _extract_printable_modbus_string(values: Sequence[int]) -> str:
    chars: List[str] = []
    for v in values:
        try:
            n = int(v)
        except Exception:
            continue
        if 32 <= n <= 126:
            chars.append(chr(n))
        elif n in {9, 10, 13}:
            chars.append(chr(n))
    return "".join(chars)


def _extract_assignment_value(v: str) -> str:
    s = clean_text(str(v or "")).strip()
    if not s:
        return ""
    m = re.search(r"(?i)\b(?:password|passwd|pwd|secret(?:key)?|token|api[_-]?key)\b\s*[:=]\s*['\"]?([^\s'\"&;,]{3,200})", s)
    return clean_text(m.group(1)) if m else ""


def km_decode_usb_keyboard(lines: List[str]) -> Dict[str, Any]:
    reports, report_meta = km_extract_usb_keyboard_reports(lines)
    events: List[str] = []
    output: List[str] = []
    caps_lock = False
    prev_keys = set()
    decoded_count = 0

    for idx, rpt in enumerate(reports, start=1):
        modifier = rpt[0]
        shift = bool(modifier & 0x22)
        keys = {k for k in rpt[2:] if k != 0}
        new_keys = [k for k in rpt[2:] if k != 0 and k not in prev_keys]
        for key in new_keys:
            decoded_count += 1
            label = USB_KB_BASE_MAP.get(key, f"<UNK:0x{key:02X}>")
            if label == "<CAPSLOCK>":
                caps_lock = not caps_lock
                events.append(f"[{idx}] CAPSLOCK -> {'ON' if caps_lock else 'OFF'}")
                continue
            if label == "<BACKSPACE>":
                if output:
                    output.pop()
                events.append(f"[{idx}] BACKSPACE")
                continue
            if label == "<ENTER>":
                output.append("\n")
                events.append(f"[{idx}] ENTER")
                continue
            if label == "<TAB>":
                output.append("\t")
                events.append(f"[{idx}] TAB")
                continue
            if len(label) == 1 or label == " ":
                actual = km_apply_shift_caps(label, shift, caps_lock)
                output.append(actual)
                events.append(f"[{idx}] KEY 0x{key:02X} -> {actual!r} (shift={int(shift)}, caps={int(caps_lock)})")
            else:
                events.append(f"[{idx}] SPECIAL {label}")
        prev_keys = keys

    rebuilt = "".join(output)
    return {
        "mode": "usb_keyboard_8",
        "mode_label": "USB 闂佹鍠氬ú?8閻庢稒顨夋俊?",
        "rebuilt_text": rebuilt,
        "events": events,
        "stats": {
            "report_count": len(reports),
            "decoded_count": decoded_count,
            "rebuilt_length": len(rebuilt),
            **report_meta,
        },
    }


def km_decode_usb_mouse(lines: List[str]) -> Dict[str, Any]:
    reports = km_normalize_reports(lines, 4)
    events: List[str] = []
    pos_x = 0
    pos_y = 0
    prev_buttons = 0
    move_count = 0
    wheel_count = 0
    button_count = 0
    points: List[Tuple[int, int]] = [(0, 0)]

    for idx, rpt in enumerate(reports, start=1):
        btn = rpt[0]
        dx = _km_signed8(rpt[1])
        dy = _km_signed8(rpt[2])
        wheel = _km_signed8(rpt[3])
        if dx or dy:
            pos_x += dx
            pos_y += dy
            points.append((pos_x, pos_y))
            move_count += 1
            events.append(f"[{idx}] MOVE dx={dx} dy={dy} => pos=({pos_x},{pos_y})")
        if wheel:
            wheel_count += 1
            events.append(f"[{idx}] WHEEL {wheel:+d}")
        changed = btn ^ prev_buttons
        if changed:
            for mask, name in KM_MOUSE_BUTTONS:
                if changed & mask:
                    state = "DOWN" if (btn & mask) else "UP"
                    button_count += 1
                    events.append(f"[{idx}] {name} {state}")
        prev_buttons = btn

    return {
        "mode": "usb_mouse_4",
        "mode_label": "USB 濮捬呭У閻?4閻庢稒顨夋俊?",
        "rebuilt_text": "",
        "events": events,
        "track_points": points[:4000],
        "track_summary": f"USB 濮捬呭У閻栵絾娼妸銊﹀: 闁硅翰鍎遍幉?{len(reports)} 濞达絽绉朵簺濞存粌顑勫▎?{move_count} 闁绘劘顫夐弳?{len(points)} 缂備礁鐗忛崑?({pos_x},{pos_y})",
        "stats": {
            "report_count": len(reports),
            "move_count": move_count,
            "wheel_count": wheel_count,
            "button_count": button_count,
            "final_x": pos_x,
            "final_y": pos_y,
        },
    }


def _km_decode_usb_mouse8_pattern(reports: List[List[int]], pattern_id: int) -> Dict[str, Any]:
    events: List[str] = []
    pos_x = 0
    pos_y = 0
    prev_buttons = 0
    move_count = 0
    wheel_count = 0
    button_count = 0
    spike_penalty = 0
    points: List[Tuple[int, int]] = [(0, 0)]

    for idx, rpt in enumerate(reports, start=1):
        btn = rpt[0]
        if pattern_id == 1:
            dx = _km_signed16_le(rpt[2], rpt[3])
            dy = _km_signed16_le(rpt[4], rpt[5])
        else:
            dx = _km_signed16_le(rpt[4], rpt[5])
            dy = _km_signed16_le(rpt[2], rpt[3])
        wheel = _km_signed8(rpt[6]) if len(rpt) > 6 else 0
        if abs(dx) > 4096 or abs(dy) > 4096:
            spike_penalty += 3
        elif abs(dx) > 2048 or abs(dy) > 2048:
            spike_penalty += 1
        if dx or dy:
            pos_x += dx
            pos_y += dy
            points.append((pos_x, pos_y))
            move_count += 1
            events.append(f"[{idx}] MOVE dx={dx} dy={dy} => pos=({pos_x},{pos_y})")
        if wheel:
            wheel_count += 1
            events.append(f"[{idx}] WHEEL {wheel:+d}")
        changed = btn ^ prev_buttons
        if changed:
            for mask, name in KM_MOUSE_BUTTONS:
                if changed & mask:
                    state = "DOWN" if (btn & mask) else "UP"
                    button_count += 1
                    events.append(f"[{idx}] {name} {state}")
        prev_buttons = btn

    return {
        "pattern_name": "P1" if pattern_id == 1 else "P2",
        "events": events,
        "track_points": points[:4000],
        "stats": {
            "report_count": len(reports),
            "move_count": move_count,
            "wheel_count": wheel_count,
            "button_count": button_count,
            "final_x": pos_x,
            "final_y": pos_y,
            "score": move_count * 4 + button_count + wheel_count - spike_penalty,
        },
    }


def km_decode_usb_mouse_8(lines: List[str]) -> Dict[str, Any]:
    reports = km_normalize_reports(lines, 8)
    if not reports:
        return {
            "mode": "usb_mouse_8",
            "mode_label": "USB 濮捬呭У閻?8閻庢稒顨夋俊顓㈠矗濡湱绉?",
            "rebuilt_text": "",
            "events": [],
            "track_points": [],
            "track_summary": "",
            "stats": {"report_count": 0},
        }
    p1 = _km_decode_usb_mouse8_pattern(reports, 1)
    p2 = _km_decode_usb_mouse8_pattern(reports, 2)
    best = p1 if int(p1["stats"].get("score", 0)) >= int(p2["stats"].get("score", 0)) else p2
    stats = dict(best["stats"])
    stats["selected_pattern"] = best["pattern_name"]
    return {
        "mode": "usb_mouse_8",
        "mode_label": "USB 濮捬呭У閻?8閻庢稒顨夋俊顓㈠矗濡湱绉?",
        "rebuilt_text": "",
        "events": best["events"],
        "track_points": best["track_points"],
        "track_summary": (
            f"USB 濮捬呭У閻?閻庢稒顨夋俊顓熸姜閵娿劍濮?{best['pattern_name']}): 闁硅翰鍎遍幉?{stats.get('report_count', 0)} "
            f"濞达絽绉朵簺濞存粌顑勫▎?{stats.get('move_count', 0)} 闁绘劘顫夐弳?{len(best['track_points'])} "
            f"缂備礁鐗忛崑?({stats.get('final_x', 0)},{stats.get('final_y', 0)})"
        ),
        "stats": stats,
    }


def km_decode_ps2_keyboard_set1(lines: List[str]) -> Dict[str, Any]:
    stream = km_flatten_stream(lines)
    output: List[str] = []
    events: List[str] = []
    pressed = set()
    caps_lock = False
    ext = False
    event_count = 0

    for idx, byte in enumerate(stream, start=1):
        if byte == 0xE0:
            ext = True
            continue
        released = bool(byte & 0x80)
        code = byte & 0x7F
        key_id = (ext, code)
        if code in (0x2A, 0x36):
            if released:
                pressed.discard((False, code))
            else:
                pressed.add((False, code))
            ext = False
            continue
        if released:
            pressed.discard(key_id)
            ext = False
            continue
        if key_id in pressed:
            ext = False
            continue
        pressed.add(key_id)
        if ext:
            label = PS2_EXT_SET1_MAP.get(code, f"<EXT1:0x{code:02X}>")
            events.append(f"[{idx}] {label}")
            event_count += 1
            ext = False
            continue
        label = PS2_SET1_BASE_MAP.get(code, f"<UNK1:0x{code:02X}>")
        shift = (False, 0x2A) in pressed or (False, 0x36) in pressed
        if label == "<CAPSLOCK>":
            caps_lock = not caps_lock
            events.append(f"[{idx}] CAPSLOCK -> {'ON' if caps_lock else 'OFF'}")
            event_count += 1
        elif label == "<BACKSPACE>":
            if output:
                output.pop()
            events.append(f"[{idx}] BACKSPACE")
            event_count += 1
        elif label == "<ENTER>":
            output.append("\n")
            events.append(f"[{idx}] ENTER")
            event_count += 1
        elif label == "<TAB>":
            output.append("\t")
            events.append(f"[{idx}] TAB")
            event_count += 1
        elif len(label) == 1 or label == " ":
            actual = km_apply_shift_caps(label, shift, caps_lock)
            output.append(actual)
            events.append(f"[{idx}] 0x{code:02X} -> {actual!r} (shift={int(shift)}, caps={int(caps_lock)})")
            event_count += 1
        else:
            events.append(f"[{idx}] {label}")
            event_count += 1
        ext = False

    rebuilt = "".join(output)
    return {
        "mode": "ps2_keyboard_set1",
        "mode_label": "PS/2 闂佹鍠氬ú?Set1",
        "rebuilt_text": rebuilt,
        "events": events,
        "stats": {"byte_count": len(stream), "event_count": event_count, "rebuilt_length": len(rebuilt)},
    }


def km_decode_ps2_keyboard_set2(lines: List[str]) -> Dict[str, Any]:
    stream = km_flatten_stream(lines)
    output: List[str] = []
    events: List[str] = []
    caps_lock = False
    shift_pressed = False
    ext = False
    break_next = False
    event_count = 0

    for idx, byte in enumerate(stream, start=1):
        if byte == 0xE0:
            ext = True
            continue
        if byte == 0xF0:
            break_next = True
            continue
        code = byte
        if ext:
            label = PS2_EXT_SET2_MAP.get(code, f"<EXT2:0x{code:02X}>")
            events.append(f"[{idx}] {label} {'UP' if break_next else 'DOWN'}")
            event_count += 1
            ext = False
            break_next = False
            continue
        if code in (0x12, 0x59):
            shift_pressed = not break_next
            events.append(f"[{idx}] SHIFT {'DOWN' if shift_pressed else 'UP'}")
            event_count += 1
            break_next = False
            continue
        if break_next:
            break_next = False
            continue
        label = PS2_SET2_BASE_MAP.get(code, f"<UNK2:0x{code:02X}>")
        if label == "<CAPSLOCK>":
            caps_lock = not caps_lock
            events.append(f"[{idx}] CAPSLOCK -> {'ON' if caps_lock else 'OFF'}")
            event_count += 1
        elif label == "<BACKSPACE>":
            if output:
                output.pop()
            events.append(f"[{idx}] BACKSPACE")
            event_count += 1
        elif label == "<ENTER>":
            output.append("\n")
            events.append(f"[{idx}] ENTER")
            event_count += 1
        elif label == "<TAB>":
            output.append("\t")
            events.append(f"[{idx}] TAB")
            event_count += 1
        elif len(label) == 1 or label == " ":
            actual = km_apply_shift_caps(label, shift_pressed, caps_lock)
            output.append(actual)
            events.append(f"[{idx}] 0x{code:02X} -> {actual!r} (shift={int(shift_pressed)}, caps={int(caps_lock)})")
            event_count += 1
        else:
            events.append(f"[{idx}] {label}")
            event_count += 1

    rebuilt = "".join(output)
    return {
        "mode": "ps2_keyboard_set2",
        "mode_label": "PS/2 闂佹鍠氬ú?Set2",
        "rebuilt_text": rebuilt,
        "events": events,
        "stats": {"byte_count": len(stream), "event_count": event_count, "rebuilt_length": len(rebuilt)},
    }


def km_decode_ps2_mouse(lines: List[str]) -> Dict[str, Any]:
    stream = km_flatten_stream(lines)
    packets: List[List[int]] = []
    idx = 0
    while idx + 2 < len(stream):
        b0 = stream[idx]
        if not (b0 & 0x08):
            idx += 1
            continue
        packets.append(stream[idx: idx + 3])
        idx += 3

    pos_x = 0
    pos_y = 0
    prev_btn = 0
    move_count = 0
    button_count = 0
    events: List[str] = []
    points: List[Tuple[int, int]] = [(0, 0)]
    for i, pkt in enumerate(packets, start=1):
        b0, b1, b2 = pkt
        btn = (1 if (b0 & 0x01) else 0) | (2 if (b0 & 0x02) else 0) | (4 if (b0 & 0x04) else 0)
        dx = b1 - 256 if (b0 & 0x10) else b1
        dy = b2 - 256 if (b0 & 0x20) else b2
        if dx or dy:
            pos_x += dx
            pos_y += dy
            points.append((pos_x, pos_y))
            move_count += 1
            events.append(f"[{i}] MOVE dx={dx} dy={dy} => pos=({pos_x},{pos_y})")
        changed = btn ^ prev_btn
        if changed:
            for mask, name in KM_MOUSE_BUTTONS[:3]:
                if changed & mask:
                    state = "DOWN" if (btn & mask) else "UP"
                    button_count += 1
                    events.append(f"[{i}] {name} {state}")
        prev_btn = btn

    return {
        "mode": "ps2_mouse_3",
        "mode_label": "PS/2 濮捬呭У閻?3閻庢稒顨夋俊?",
        "rebuilt_text": "",
        "events": events,
        "track_points": points[:4000],
        "track_summary": f"PS/2 濮捬呭У閻栵絾娼妸銊﹀: 闁?{len(packets)} 濞达絽绉朵簺濞存粌顑勫▎?{move_count} 闁绘劘顫夐弳?{len(points)} 缂備礁鐗忛崑?({pos_x},{pos_y})",
        "stats": {"byte_count": len(stream), "packet_count": len(packets), "move_count": move_count, "button_count": button_count, "final_x": pos_x, "final_y": pos_y},
    }


def km_guess_usb_mode(all_reports: List[List[int]]) -> str:
    exact_keyboard_count = sum(1 for x in all_reports if len(x) == 8 and _km_is_plausible_usb_keyboard_report(x))
    if exact_keyboard_count >= 4:
        return "usb_keyboard_8"
    count8 = sum(1 for x in all_reports if len(x) >= 8)
    count4 = sum(1 for x in all_reports if len(x) == 4)
    if count8:
        kb_like = 0
        mouse4_like = 0
        for rpt in [x[-8:] for x in all_reports if len(x) >= 8][:400]:
            keycodes = [k for k in rpt[2:] if k != 0]
            if all(0 <= k <= 0x65 for k in keycodes) and len(keycodes) <= 6:
                kb_like += 1
            dx = _km_signed8(rpt[1])
            dy = _km_signed8(rpt[2])
            if abs(dx) <= 127 and abs(dy) <= 127:
                mouse4_like += 1
        if kb_like >= max(8, int(count8 * 0.18)):
            return "usb_keyboard_8"
        if mouse4_like >= max(8, int(count8 * 0.12)):
            return "usb_mouse_4"
        return "usb_mouse_8"
    if count4 >= 8:
        return "usb_mouse_4"
    return "auto"


def km_auto_detect_mode(lines: List[str]) -> str:
    all_reports = [km_extract_hex_tokens(x) for x in lines if km_extract_hex_tokens(x)]
    if not all_reports:
        return "usb_keyboard_8"
    flat = [b for arr in all_reports for b in arr]
    if flat.count(0xF0) > 2 or (flat.count(0xE0) > 4 and sum(1 for x in all_reports if len(x) >= 8) < max(5, len(all_reports) // 4)):
        return "ps2_keyboard_set2"
    usb_guess = km_guess_usb_mode(all_reports)
    if usb_guess != "auto":
        return usb_guess
    if sum(len(x) for x in all_reports) > 20:
        return "ps2_keyboard_set1"
    return "usb_keyboard_8"


def analyze_keyboard_mouse_reports(lines: List[str], preferred_mode: str = "auto") -> Dict[str, Any]:
    mode = preferred_mode if preferred_mode in KM_AUTO_MODES else "auto"
    if mode == "auto":
        mode = km_auto_detect_mode(lines)
    if mode == "usb_keyboard_8":
        result = km_decode_usb_keyboard(lines)
    elif mode == "usb_mouse_4":
        result = km_decode_usb_mouse(lines)
    elif mode == "usb_mouse_8":
        result = km_decode_usb_mouse_8(lines)
    elif mode == "ps2_keyboard_set1":
        result = km_decode_ps2_keyboard_set1(lines)
    elif mode == "ps2_keyboard_set2":
        result = km_decode_ps2_keyboard_set2(lines)
    elif mode == "ps2_mouse_3":
        result = km_decode_ps2_mouse(lines)
    else:
        result = km_decode_usb_keyboard(lines)

    rebuilt = clean_text(str(result.get("rebuilt_text", "") or ""))
    events = [clean_text(str(x)) for x in (result.get("events", []) or []) if clean_text(str(x))]
    stats = result.get("stats", {}) if isinstance(result.get("stats", {}), dict) else {}
    points = result.get("track_points", []) if isinstance(result.get("track_points", []), list) else []
    summary = str(result.get("track_summary", "") or "").strip()
    return {
        "mode": result.get("mode", mode),
        "mode_label": result.get("mode_label", mode),
        "rebuilt_text": rebuilt[:12000],
        "events": events[:1200],
        "stats": stats,
        "track_points": points[:4000],
        "track_summary": summary[:1000],
    }


def _km_visible_char(ch: str) -> str:
    if ch == " ":
        return "<SPACE>"
    if ch == "\n":
        return "<LF>"
    if ch == "\t":
        return "<TAB>"
    return ch


def build_keyboard_mouse_analysis(rebuilt_text: str, events: List[str], mode_label: str, stats: Dict[str, Any], track_summary: str) -> str:
    rebuilt = clean_text(str(rebuilt_text or ""))
    event_lines = [clean_text(str(x or "")) for x in (events or []) if clean_text(str(x or ""))]
    event_blob = "\n".join(event_lines)
    has_keyboard_signal = bool(rebuilt) or any(tok in event_blob for tok in ("KEY 0x", "ENTER", "BACKSPACE", "TAB", "CAPSLOCK", "SHIFT"))
    has_mouse_signal = bool(track_summary) or any(tok in event_blob for tok in ("MOVE", "WHEEL", "Left", "Right", "Middle", "Button"))

    lines_out: List[str] = ["Keyboard/Mouse Analysis", f"mode: {mode_label or 'unknown'}"]
    if isinstance(stats, dict) and stats:
        stat_parts = [f"{k}={v}" for k, v in stats.items()]
        lines_out.append("stats: " + ", ".join(stat_parts[:16]))

    if has_keyboard_signal:
        printable_counts: Dict[str, int] = {}
        for ch in rebuilt:
            printable_counts[ch] = printable_counts.get(ch, 0) + 1

        special_keys = ["ENTER", "BACKSPACE", "TAB", "CAPSLOCK", "SHIFT", "ESC", "UP", "DOWN", "LEFT", "RIGHT"]
        special_counts: Dict[str, int] = {}
        for line in event_lines:
            for key in special_keys:
                if f"] {key}" in line or f" {key} " in line:
                    special_counts[key] = special_counts.get(key, 0) + 1
                    break

        unknown_count = sum(1 for line in event_lines if "<UNK" in line)
        total_printable = sum(printable_counts.values())
        unique_printable = len(printable_counts)
        top_items = sorted(printable_counts.items(), key=lambda x: (-x[1], x[0]))[:20]

        lines_out += [
            "",
            "Keyboard summary:",
            f"- rebuilt_length: {len(rebuilt)}",
            f"- printable_total: {total_printable}",
            f"- printable_unique: {unique_printable}",
            f"- unknown_key_events: {unknown_count}",
            "- Top characters:",
        ]
        if top_items:
            for ch, cnt in top_items:
                lines_out.append(f"  {_km_visible_char(ch)}: {cnt}")
        else:
            lines_out.append("  (none)")

        lines_out.append("- Special key counts:")
        if special_counts:
            for key, cnt in sorted(special_counts.items(), key=lambda x: (-x[1], x[0])):
                lines_out.append(f"  {key}: {cnt}")
        else:
            lines_out.append("  (none)")

        if rebuilt:
            lines_out += ["", "Rebuilt text:", rebuilt[:6000]]

    if has_mouse_signal:
        lines_out += ["", "Mouse summary:"]
        if track_summary:
            lines_out.append(track_summary)
        move_count = int((stats or {}).get("move_count", 0) or 0)
        button_count = int((stats or {}).get("button_count", 0) or 0)
        wheel_count = int((stats or {}).get("wheel_count", 0) or 0)
        if move_count or button_count or wheel_count:
            lines_out.append(f"- move_count: {move_count}")
            lines_out.append(f"- button_count: {button_count}")
            lines_out.append(f"- wheel_count: {wheel_count}")

    if event_lines:
        lines_out += ["", "Event samples:"]
        for x in event_lines[:120]:
            lines_out.append(f"- {x}")

    if len(lines_out) <= 2:
        lines_out.append("No actionable keyboard/mouse signal was extracted from current payloads.")
    return "\n".join(lines_out[:8000])


def _harvest_zip_passwords_from_summary(summary: Dict[str, Any]) -> List[str]:
    out: List[str] = []
    seen = set()

    def add(val: str) -> None:
        s = clean_text(str(val or "")).strip().strip("\"'")
        if len(s) < 3:
            return
        low = s.lower()
        if low in seen:
            return
        seen.add(low)
        out.append(s)

    for src in (summary.get("secrets", []) or []):
        if not isinstance(src, dict):
            continue
        typ = str(src.get("type", "") or "")
        val = str(src.get("value", "") or "")
        if typ in {"password_assignment", "ntlmv2_cracked_password", "password"} or "password" in typ.lower():
            assignment = _extract_assignment_value(val)
            if assignment:
                add(assignment)
            add(val)
        elif typ in {"token", "secret", "api_key"}:
            add(val)
    for src in (summary.get("commands", []) or []):
        if not isinstance(src, dict):
            continue
        cmd = str(src.get("command", "") or "")
        for rgx in ZIP_PASSWORD_PATTERNS:
            for m in rgx.finditer(cmd):
                for g in m.groups():
                    if g:
                        add(g)
    for src in (summary.get("events", []) or []):
        if not isinstance(src, dict):
            continue
        text = str(src.get("summary", "") or "")
        for rgx in ZIP_PASSWORD_PATTERNS:
            for m in rgx.finditer(text):
                for g in m.groups():
                    if g:
                        add(g)
        for m in re.finditer(r"(?i)\b(?:pass(?:word)?|pwd|token|secret(?:key)?|key)\s*=\s*([^&#\s]{3,120})", text):
            add(urllib.parse.unquote_plus(m.group(1)))
    rdp = summary.get("modules", {}).get("rdp_analysis", {}) if isinstance(summary.get("modules", {}), dict) else {}
    if isinstance(rdp, dict):
        for cand in rdp.get("archive_password_candidates", []) or []:
            add(str(cand))
    modules = summary.get("modules", {}) if isinstance(summary.get("modules", {}), dict) else {}
    url_mod = modules.get("url_analysis", {}) if isinstance(modules.get("url_analysis", {}), dict) else {}
    for item in (url_mod.get("samples", []) or [])[:200]:
        if not isinstance(item, dict):
            continue
        for field in ("url", "url_decoded"):
            text = str(item.get(field, "") or "")
            if not text:
                continue
            for m in re.finditer(r"(?i)\b(?:pass(?:word)?|pwd|token|secret(?:key)?|key)=([^&#\s]{3,120})", text):
                add(urllib.parse.unquote_plus(m.group(1)))
            for m in re.finditer(r"(?i)\b(?:/|_)([A-Za-z0-9._@!#$%-]{4,40})(?:\.zip|\.rar|\.7z)\b", text):
                add(m.group(1))

    for field in ("input_file", "analysis_file"):
        raw_path = str(summary.get(field, "") or "")
        for tok in re.findall(r"[A-Za-z0-9._@!#$%-]{4,40}", raw_path):
            if tok.lower() in {"pcap", "pcapng", "stream", "capture", "traffic"}:
                continue
            add(tok)
    return out[:180]


def _extract_zip_artifact_texts(summary: Dict[str, Any], summary_path: Path) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    seen = set()
    modules = summary.get("modules", {}) if isinstance(summary.get("modules", {}), dict) else {}
    tcp_mod = modules.get("tcp_stream_reassembly", {}) if isinstance(modules.get("tcp_stream_reassembly", {}), dict) else {}
    artifacts = tcp_mod.get("artifacts", []) if isinstance(tcp_mod.get("artifacts", []), list) else []
    out_root = summary_path.parent
    extract_root = out_root / "artifact_unpacked"
    ensure_dir(extract_root)
    passwords = _harvest_zip_passwords_from_summary(summary)

    for art in artifacts[:400]:
        if not isinstance(art, dict):
            continue
        p = Path(str(art.get("path", "") or ""))
        if not p.exists() or not p.is_file() or p.suffix.lower() != ".zip":
            continue
        try:
            with zipfile.ZipFile(p, "r") as zf:
                members = [zi for zi in zf.infolist() if not zi.is_dir()]
                for zi in members[:40]:
                    out_file = extract_root / _sanitize_token(f"{p.stem}_{zi.filename}", "artifact_member")
                    if out_file.suffix == "":
                        out_file = out_file.with_suffix(Path(zi.filename).suffix or ".bin")
                    ok = _extract_zip_member(zf, zi, out_file, passwords)
                    if not ok:
                        ok = _extract_zip_member_with_pyzipper(p, zi.filename, out_file, passwords)
                    if not ok:
                        ok = _extract_zip_member_with_tar(p, zi.filename, out_file, passwords)
                    if not ok or not out_file.exists():
                        continue
                    text = clean_text(out_file.read_bytes().decode("utf-8", errors="ignore"))
                    if not text:
                        continue
                    key = (str(p).lower(), zi.filename.lower(), text[:200].lower())
                    if key in seen:
                        continue
                    seen.add(key)
                    out.append({"zip_path": str(p), "member": zi.filename, "text": text[:12000], "passwords": passwords[:10], "extracted_path": str(out_file)})
        except Exception:
            continue
    return out[:120]


def _extract_keyboard_hex_artifacts(summary: Dict[str, Any], summary_path: Path) -> List[Dict[str, Any]]:
    modules = summary.get("modules", {}) if isinstance(summary.get("modules", {}), dict) else {}
    km_mod = modules.get("keyboard_mouse", {}) if isinstance(modules.get("keyboard_mouse", {}), dict) else {}
    rebuilt = str(km_mod.get("rebuilt_text", "") or "")
    if not rebuilt:
        return []
    out_dir = summary_path.parent / "km_hex_artifacts"
    ensure_dir(out_dir)
    out: List[Dict[str, Any]] = []
    passwords = _harvest_zip_passwords_from_summary(summary)
    hex_spans = [x for x in re.findall(r"[0-9A-Fa-f]{24,}", rebuilt) if len(x) >= 24]
    joined_blob = re.sub(r"[^0-9A-Fa-f]", "", rebuilt)
    if len(joined_blob) >= 32:
        hex_spans.insert(0, joined_blob)

    seen_spans = set()
    span_candidates: List[str] = []
    for span in hex_spans:
        norm = span.strip()
        if len(norm) % 2 == 1:
            norm = norm[:-1]
        if len(norm) < 32:
            continue
        key = norm.lower()
        if key in seen_spans:
            continue
        seen_spans.add(key)
        span_candidates.append(norm)
    if not span_candidates:
        return []

    def add_archive_tool_text(kind: str, path_obj: Path, text: str, note: str) -> None:
        txt = clean_text(text)
        if not txt:
            return
        out.append(
            {
                "type": kind,
                "path": str(path_obj),
                "text": txt[:12000],
                "note": note[:300],
            }
        )

    seven_zip_bin = None
    for cand in [shutil.which("7z"), shutil.which("7za"), shutil.which("7zr")]:
        if cand and Path(str(cand)).exists():
            seven_zip_bin = str(cand)
            break

    for idx, hex_blob in enumerate(span_candidates[:20], start=1):
        try:
            data = bytes.fromhex(hex_blob)
        except Exception:
            continue
        if len(data) < 16:
            continue

        ext = infer_extension_from_header(data, "bin")
        bin_path = out_dir / f"keyboard_hex_{idx:04d}.{ext}"
        try:
            bin_path.write_bytes(data)
        except Exception:
            continue

        ascii_text = clean_text(data.decode("utf-8", errors="ignore"))
        note = f"detected_ext={ext} bytes={len(data)} hex_len={len(hex_blob)}"
        if ascii_text:
            out.append(
                {
                    "type": "keyboard_hex_ascii",
                    "path": str(bin_path),
                    "text": ascii_text[:12000],
                    "note": note,
                }
            )

        if ext == "zip":
            try:
                with zipfile.ZipFile(bin_path, "r") as zf:
                    for zi in zf.infolist()[:20]:
                        if zi.is_dir():
                            continue
                        extract_path = out_dir / _sanitize_token(f"{bin_path.stem}_{zi.filename}", "member")
                        if extract_path.suffix == "":
                            extract_path = extract_path.with_suffix(Path(zi.filename).suffix or ".bin")
                        ok = _extract_zip_member(zf, zi, extract_path, passwords)
                        if not ok or not extract_path.exists():
                            continue
                        txt = clean_text(extract_path.read_bytes().decode("utf-8", errors="ignore"))
                        if txt:
                            out.append(
                                {
                                    "type": "keyboard_hex_zip_member",
                                    "path": str(extract_path),
                                    "text": txt[:12000],
                                    "note": zi.filename,
                                }
                            )
            except Exception:
                pass

        if ext in {"rar", "7z"} and seven_zip_bin:
            list_res = _run_hidden([seven_zip_bin, "l", str(bin_path)], timeout=120, cwd=out_dir)
            combined = "\n".join([str(list_res.stdout or ""), str(list_res.stderr or "")]).strip()
            if combined and ("Type =" in combined or "Listing archive:" in combined):
                add_archive_tool_text("keyboard_hex_archive_listing", bin_path, combined, note)
            if re.search(r"(?mi)^\d{4}-\d{2}-\d{2}.*\s+([^\r\n]+)$", combined):
                extract_dir = out_dir / f"{bin_path.stem}_unpacked"
                ensure_dir(extract_dir)
                _run_hidden([seven_zip_bin, "x", "-y", f"-o{extract_dir}", str(bin_path)], timeout=120, cwd=out_dir)
                for extracted in list(extract_dir.rglob("*"))[:40]:
                    if not extracted.is_file():
                        continue
                    try:
                        txt = clean_text(extracted.read_bytes().decode("utf-8", errors="ignore"))
                    except Exception:
                        txt = ""
                    if txt:
                        out.append(
                            {
                                "type": "keyboard_hex_archive_member",
                                "path": str(extracted),
                                "text": txt[:12000],
                                "note": f"{bin_path.name}:{extracted.name}",
                            }
                        )

    return out[:60]


def _hex_can_id(v: int) -> str:
    try:
        return f"0x{int(v):03X}"
    except Exception:
        return "0x000"


def _fmt_can_time(ts: Any) -> str:
    try:
        return f"{float(ts):.6f}s"
    except Exception:
        return ""


def _parse_can_asc_line(line: str, line_no: int) -> Optional[Dict[str, Any]]:
    s = (line or "").strip()
    if not s:
        return None
    low = s.lower()
    if low.startswith("//") or low.startswith("date ") or low.startswith("base "):
        return None
    m = CAN_ASC_LINE_PAT.match(s)
    if not m:
        return None
    try:
        ts = float(m.group("ts"))
    except Exception:
        return None
    id_raw = m.group("canid") or ""
    if not re.fullmatch(r"[0-9A-Fa-f]+", id_raw):
        return None
    try:
        can_id = int(id_raw, 16)
    except Exception:
        return None
    try:
        dlc = int(m.group("dlc"))
    except Exception:
        dlc = 0
    dlc = max(0, min(64, dlc))
    data_raw = (m.group("data") or "").strip()
    data: List[int] = []
    if data_raw:
        for tok in data_raw.split():
            if len(data) >= dlc:
                break
            if not re.fullmatch(r"[0-9A-Fa-f]{1,2}", tok):
                continue
            try:
                data.append(int(tok, 16))
            except Exception:
                continue
    if len(data) > dlc:
        data = data[:dlc]
    return {
        "line_no": int(line_no),
        "time": ts,
        "can_id": can_id,
        "can_id_hex": _hex_can_id(can_id),
        "direction": m.group("direction"),
        "dlc": dlc,
        "data": data,
    }


def _decode_isotp_messages(can_rows: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    states: Dict[int, Dict[str, Any]] = {}
    msgs: List[Dict[str, Any]] = []
    frames: List[Dict[str, Any]] = []

    def add_msg(row: Dict[str, Any], payload: bytes, isotp_type: str) -> None:
        if not payload and isotp_type != "flow_control":
            return
        msgs.append(
            {
                "line_no": int(row.get("line_no", 0) or 0),
                "time": float(row.get("time", 0.0) or 0.0),
                "can_id": int(row.get("can_id", 0) or 0),
                "can_id_hex": str(row.get("can_id_hex", _hex_can_id(int(row.get("can_id", 0) or 0)))),
                "direction": str(row.get("direction", "")),
                "isotp_type": isotp_type,
                "payload": payload,
                "payload_hex": payload.hex(),
            }
        )

    for row in can_rows:
        data = row.get("data", []) or []
        if not data:
            continue
        pci = int(data[0]) & 0xFF
        ftype = (pci >> 4) & 0x0F
        frames.append(
            {
                "line_no": int(row.get("line_no", 0) or 0),
                "time": float(row.get("time", 0.0) or 0.0),
                "can_id": int(row.get("can_id", 0) or 0),
                "can_id_hex": str(row.get("can_id_hex", "")),
                "direction": str(row.get("direction", "")),
                "isotp_frame_type": ftype,
                "data_hex": "".join([f"{int(x) & 0xFF:02x}" for x in data]),
            }
        )
        cid = int(row.get("can_id", 0) or 0)
        if ftype == 0x0:
            plen = min(pci & 0x0F, max(0, len(data) - 1))
            add_msg(row, bytes(data[1 : 1 + plen]), "single")
            continue
        if ftype == 0x1 and len(data) >= 2:
            total = ((pci & 0x0F) << 8) | (int(data[1]) & 0xFF)
            buf = bytearray(data[2:])
            states[cid] = {
                "total": int(total),
                "buf": buf,
                "start_row": row,
                "next_seq": 1,
            }
            if len(buf) >= total and total > 0:
                add_msg(row, bytes(buf[:total]), "first_frame_complete")
                states.pop(cid, None)
            continue
        if ftype == 0x2:
            st = states.get(cid)
            if not st:
                continue
            st["buf"].extend(data[1:])
            st["next_seq"] = ((int(st.get("next_seq", 1)) + 1) & 0x0F) or 1
            total = int(st.get("total", 0) or 0)
            if total > 0 and len(st["buf"]) >= total:
                start_row = st.get("start_row", row)
                merged_row = dict(start_row)
                merged_row["line_no"] = row.get("line_no", start_row.get("line_no", 0))
                merged_row["time"] = start_row.get("time", row.get("time", 0.0))
                add_msg(merged_row, bytes(st["buf"][:total]), "multi")
                states.pop(cid, None)
            continue
        if ftype == 0x3:
            add_msg(row, bytes(data[1:]), "flow_control")
            continue

    return msgs, frames


def _select_uds_id_pair(uds_msgs: List[Dict[str, Any]]) -> Tuple[Optional[int], Optional[int]]:
    ids = sorted(set([int(x.get("can_id", 0) or 0) for x in uds_msgs]))
    if not ids:
        return None, None
    if 0x7E0 in ids and 0x7E8 in ids:
        return 0x7E0, 0x7E8
    score_rows: List[Tuple[int, int, int, int]] = []
    msg_by_id = Counter([int(x.get("can_id", 0) or 0) for x in uds_msgs if str(x.get("isotp_type", "")) != "flow_control"])
    for req in ids:
        resp = req + 0x8
        if resp not in msg_by_id:
            continue
        req_n = int(msg_by_id.get(req, 0))
        resp_n = int(msg_by_id.get(resp, 0))
        if req_n <= 0 or resp_n <= 0:
            continue
        score = req_n * 2 + resp_n
        score_rows.append((score, req_n, resp_n, req))
    if not score_rows:
        return None, None
    score_rows.sort(key=lambda x: (x[0], x[1], x[2]), reverse=True)
    best_req = int(score_rows[0][3])
    return best_req, best_req + 0x8


def _uds_service_label(service_id: int, is_response: bool) -> str:
    sid = int(service_id) & 0xFF
    if sid == 0x7F:
        return "NegativeResponse"
    if is_response and sid >= 0x40:
        req_sid = sid - 0x40
        base = UDS_SERVICE_NAMES.get(req_sid, f"Service_0x{req_sid:02X}")
        return f"PositiveResponse({base})"
    return UDS_SERVICE_NAMES.get(sid, f"Service_0x{sid:02X}")


def analyze_can_asc(
    asc_path: Path,
    out_dir: Path,
    args: argparse.Namespace,
    input_label: Optional[str] = None,
) -> Dict[str, Any]:
    ensure_dir(out_dir)
    started = now_iso()
    display_input = input_label or str(asc_path)
    try:
        file_size = int(asc_path.stat().st_size)
    except Exception:
        file_size = -1

    can_rows: List[Dict[str, Any]] = []
    with asc_path.open("r", encoding="utf-8", errors="ignore") as f:
        for i, line in enumerate(f, 1):
            row = _parse_can_asc_line(line, i)
            if row is not None:
                can_rows.append(row)
    can_rows.sort(key=lambda x: (float(x.get("time", 0.0) or 0.0), int(x.get("line_no", 0) or 0)))

    uds_msgs, isotp_frames = _decode_isotp_messages(can_rows)
    req_id, resp_id = _select_uds_id_pair(uds_msgs)
    req_hex = _hex_can_id(req_id) if req_id is not None else ""
    resp_hex = _hex_can_id(resp_id) if resp_id is not None else ""

    events: List[Dict[str, Any]] = []
    secrets: List[Dict[str, Any]] = []
    cmds: List[Dict[str, Any]] = []
    routes: List[Dict[str, Any]] = []
    secret_seen = set()
    did_samples: List[Dict[str, Any]] = []
    session_msgs: List[Dict[str, Any]] = []
    dtc_count: Optional[int] = None
    seed_hex = ""
    key_hex = ""
    did_f190_ascii = ""
    negative_response_count = 0

    def add_event_can(
        t: float,
        frame: int,
        src: str,
        dst: str,
        proto: str,
        cat: str,
        summary: str,
        severity: str = "medium",
        tactic: str = "",
    ) -> None:
        events.append(
            {
                "frame": str(frame),
                "time_epoch": float(t),
                "time": _fmt_can_time(t),
                "src": src,
                "dst": dst,
                "protocol": proto,
                "category": cat,
                "severity": severity,
                "mitre_tactic": tactic,
                "summary": clean_text(summary),
            }
        )

    for m in uds_msgs:
        cid = int(m.get("can_id", 0) or 0)
        if req_id is None or resp_id is None or cid not in {req_id, resp_id}:
            continue
        payload = bytes(m.get("payload", b""))
        if not payload and str(m.get("isotp_type", "")) != "flow_control":
            continue
        t = float(m.get("time", 0.0) or 0.0)
        frame = int(m.get("line_no", 0) or 0)
        src = req_hex if cid == req_id else resp_hex
        dst = resp_hex if cid == req_id else req_hex
        is_resp = cid == resp_id
        isotp_type = str(m.get("isotp_type", ""))
        if isotp_type == "flow_control":
            session_msgs.append(
                {
                    "time": _fmt_can_time(t),
                    "frame": frame,
                    "can_id": src,
                    "isotp_type": isotp_type,
                    "service": "FlowControl",
                    "payload_hex": payload.hex(),
                    "summary": "ISO-TP FlowControl",
                }
            )
            continue
        sid = int(payload[0]) & 0xFF
        service_name = _uds_service_label(sid, is_resp)
        summary = f"{service_name} payload={payload.hex()}"

        if not is_resp and sid == 0x27 and len(payload) >= 2:
            sub = int(payload[1]) & 0xFF
            if sub == 0x02 and len(payload) > 2:
                key_hex = payload[2:].hex()
            summary = f"SecurityAccess request sub=0x{sub:02X} payload={payload.hex()}"
        elif is_resp and sid == 0x67 and len(payload) >= 2:
            sub = int(payload[1]) & 0xFF
            if sub == 0x01 and len(payload) > 2:
                seed_hex = payload[2:].hex()
            summary = f"SecurityAccess response sub=0x{sub:02X} payload={payload.hex()}"
        elif not is_resp and sid == 0x22 and len(payload) >= 3:
            did = (int(payload[1]) << 8) | int(payload[2])
            summary = f"ReadDID request DID=0x{did:04X}"
        elif is_resp and sid == 0x62 and len(payload) >= 3:
            did = (int(payload[1]) << 8) | int(payload[2])
            did_data = bytes(payload[3:])
            ascii_data = clean_text(did_data.decode("utf-8", errors="ignore"))
            did_item = {
                "did": f"0x{did:04X}",
                "data_hex": did_data.hex(),
                "ascii": ascii_data,
                "frame": frame,
                "time": _fmt_can_time(t),
            }
            did_samples.append(did_item)
            summary = f"ReadDID response DID=0x{did:04X} data={did_data.hex()}"
            if ascii_data:
                summary += f" ascii={short(ascii_data, 80)}"
            if did == 0xF190 and ascii_data:
                did_f190_ascii = ascii_data
                sk = ("uds_did_f190_ascii", ascii_data)
                if sk not in secret_seen:
                    secret_seen.add(sk)
                    secrets.append(
                        {
                            "type": "uds_did_f190_ascii",
                            "value": ascii_data,
                            "source": "can_uds",
                            "frame": str(frame),
                            "time": _fmt_can_time(t),
                            "src": src,
                            "dst": dst,
                            "context": "DID 0xF190",
                        }
                    )
        elif is_resp and sid == 0x59 and len(payload) >= 6 and int(payload[1]) == 0x01:
            dtc_count = ((int(payload[4]) & 0xFF) << 8) | (int(payload[5]) & 0xFF)
            summary = f"ReadDTCInformation response dtc_count={dtc_count} payload={payload.hex()}"
        elif is_resp and sid == 0x7F:
            negative_response_count += 1
            nrc = int(payload[2]) if len(payload) >= 3 else -1
            summary = f"NegativeResponse nrc=0x{nrc:02X} payload={payload.hex()}" if nrc >= 0 else f"NegativeResponse payload={payload.hex()}"

        session_msgs.append(
            {
                "time": _fmt_can_time(t),
                "frame": frame,
                "can_id": src,
                "isotp_type": isotp_type,
                "service": service_name,
                "payload_hex": payload.hex(),
                "summary": summary,
            }
        )
        cat = "uds_request" if not is_resp else "uds_response"
        sev = "high" if sid in {0x27, 0x67, 0x7F} or (sid == 0x62 and len(payload) >= 3 and payload[1] == 0xF1 and payload[2] == 0x90) else "medium"
        add_event_can(t, frame, src, dst, "uds", cat, summary, sev, "Discovery / Credential Access")

    # Periodic CAN printable payload hints (e.g., 0x473 + 0x47D)
    can_ascii_rows: List[Dict[str, Any]] = []
    can_id_counter = Counter()
    for r in can_rows:
        cid = int(r.get("can_id", 0) or 0)
        can_id_counter[cid] += 1
        data = bytes(r.get("data", []) or [])
        txt = clean_text("".join([chr(b) if 32 <= b <= 126 else " " for b in data]).strip())
        if len(txt) >= 3:
            can_ascii_rows.append(
                {
                    "time": _fmt_can_time(r.get("time", 0.0)),
                    "frame": int(r.get("line_no", 0) or 0),
                    "can_id": _hex_can_id(cid),
                    "text": txt,
                }
            )
    merged_ascii = ""
    id473 = [x.get("text", "") for x in can_ascii_rows if x.get("can_id") == "0x473"]
    id47d = [x.get("text", "") for x in can_ascii_rows if x.get("can_id") == "0x47D"]
    if id473 and id47d:
        merged_ascii = (id473[0] + id47d[0]).strip()
        if merged_ascii:
            sk = ("can_ascii_merge", merged_ascii)
            if sk not in secret_seen:
                secret_seen.add(sk)
                secrets.append(
                    {
                        "type": "can_ascii_merge",
                        "value": merged_ascii,
                        "source": "can_ascii",
                        "frame": "",
                        "time": "",
                        "src": "0x473",
                        "dst": "0x47D",
                        "context": "merged periodic CAN ASCII",
                    }
                )

    events_sorted = sorted(events, key=lambda e: (e["time_epoch"], e["frame"]))
    attack_paths: List[Dict[str, Any]] = []
    ap_map: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for e in events_sorted:
        key = (e.get("src", "unknown"), e.get("dst", "unknown"))
        b = ap_map.get(key)
        if b is None:
            b = {
                "src": key[0],
                "dst": key[1],
                "event_count": 0,
                "command_count": 0,
                "first_seen": e.get("time", ""),
                "last_seen": e.get("time", ""),
                "categories": Counter(),
                "top_commands": Counter(),
                "steps": [],
            }
            ap_map[key] = b
        b["event_count"] += 1
        b["last_seen"] = e.get("time", "")
        b["categories"][e.get("category", "")] += 1
        if len(b["steps"]) < 60:
            b["steps"].append(
                {
                    "time": e.get("time", ""),
                    "category": e.get("category", ""),
                    "severity": e.get("severity", ""),
                    "summary": e.get("summary", ""),
                }
            )
    for x in ap_map.values():
        x["categories"] = x["categories"].most_common(8)
        x["top_commands"] = x["top_commands"].most_common(8)
        attack_paths.append(x)
    attack_paths.sort(key=lambda x: x.get("event_count", 0), reverse=True)

    pair_count = len([x for x in session_msgs if str(x.get("can_id", "")) in {req_hex, resp_hex}])
    attack_inference = {
        "summary": (
            f"Detected UDS request/response pair {req_hex}->{resp_hex}, messages={pair_count}"
            if req_hex and resp_hex
            else "No dominant UDS request/response CAN-ID pair identified."
        ),
        "top_attacker_ip": req_hex if req_hex else "",
        "attacker_confidence": "high" if req_hex and resp_hex else "low",
        "attacker_candidates": (
            [
                {
                    "ip": req_hex,
                    "score": max(1, pair_count),
                    "confidence": "high",
                    "event_count": len(events_sorted),
                    "high_event_count": len([e for e in events_sorted if e.get("severity") in {"high", "critical"}]),
                    "command_count": 0,
                    "top_targets": [(resp_hex, pair_count)] if resp_hex else [],
                    "top_categories": Counter([e.get("category", "") for e in events_sorted]).most_common(8),
                    "evidence": [
                        {
                            "time": e.get("time", ""),
                            "category": e.get("category", ""),
                            "summary": clean_text(str(e.get("summary", "") or "")),
                            "dst": e.get("dst", ""),
                        }
                        for e in events_sorted[:10]
                    ],
                }
            ]
            if req_hex
            else []
        ),
        "likely_attack_methods": (
            [
                {
                    "name": "UDS security access interaction",
                    "score": max(1, pair_count // 2 + (8 if seed_hex else 0) + (8 if key_hex else 0)),
                    "confidence": "high" if seed_hex or key_hex else "medium",
                    "mitre_tactic": "Discovery / Credential Access",
                    "evidence": [x.get("summary", "") for x in session_msgs[:8]],
                }
            ]
            if req_hex
            else []
        ),
        "event_category_counts": Counter([e.get("category", "") for e in events_sorted]).most_common(20),
    }

    modules: Dict[str, Any] = {
        "capture_input": {
            "display_input": display_input,
            "analysis_file": str(asc_path),
            "file_size_bytes": file_size,
            "packet_count": len(can_rows),
            "empty_capture": len(can_rows) == 0,
        },
        "can_uds": {
            "total_rows": len(can_rows),
            "isotp_frames": len(isotp_frames),
            "uds_message_count": len(uds_msgs),
            "request_id": req_hex,
            "response_id": resp_hex,
            "session_message_count": pair_count,
            "session_start": session_msgs[0]["time"] if session_msgs else "",
            "session_end": session_msgs[-1]["time"] if session_msgs else "",
            "did_f190_ascii": did_f190_ascii,
            "security_seed": seed_hex,
            "security_key": key_hex,
            "dtc_count": dtc_count if dtc_count is not None else -1,
            "negative_response_count": negative_response_count,
            "did_samples": did_samples[:80],
            "session_messages": session_msgs[:240],
        },
        "can_ascii": {
            "total_rows": len(can_ascii_rows),
            "top_ids": [(_hex_can_id(k), v) for k, v in can_id_counter.most_common(30)],
            "ascii_samples": can_ascii_rows[:160],
            "merged_hint": merged_ascii,
        },
        "attack_inference": attack_inference,
    }

    proto_overview = {
        "packet_count": len(can_rows),
        "distinct_protocols": 2 if uds_msgs else 1,
        "top_frame_protocols": [
            {"protocol": "can", "count": len(can_rows)},
            {"protocol": "uds", "count": len(uds_msgs)},
        ],
        "hierarchy": [],
    }

    summary = {
        "tool": "WireHawk",
        "version": APP_VERSION,
        "input_file": display_input,
        "analysis_file": str(asc_path),
        "started_at": started,
        "finished_at": now_iso(),
        "protocol_overview": proto_overview,
        "modules": modules,
        "secret_count": len(secrets),
        "command_count": len(cmds),
        "event_count": len(events_sorted),
        "secrets": secrets[: int(getattr(args, "max_findings", 5000) or 5000)],
        "commands": cmds,
        "events": events_sorted[: int(getattr(args, "max_findings", 5000) or 5000)],
        "command_routes": routes,
        "attack_paths": attack_paths[: int(getattr(args, "max_findings", 5000) or 5000)],
        "object_exports": [],
    }

    (out_dir / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    (out_dir / "secrets.json").write_text(json.dumps(secrets, ensure_ascii=False, indent=2), encoding="utf-8")
    (out_dir / "commands.json").write_text(json.dumps(cmds, ensure_ascii=False, indent=2), encoding="utf-8")
    (out_dir / "events.json").write_text(json.dumps(events_sorted, ensure_ascii=False, indent=2), encoding="utf-8")
    (out_dir / "smb_analysis.json").write_text(json.dumps({}, ensure_ascii=False, indent=2), encoding="utf-8")
    (out_dir / "rdp_analysis.json").write_text(json.dumps({}, ensure_ascii=False, indent=2), encoding="utf-8")
    (out_dir / "ntlm_analysis.json").write_text(json.dumps({}, ensure_ascii=False, indent=2), encoding="utf-8")
    (out_dir / "can_uds_analysis.json").write_text(json.dumps(modules["can_uds"], ensure_ascii=False, indent=2), encoding="utf-8")

    with (out_dir / "timeline.csv").open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["time", "frame", "src", "dst", "protocol", "category", "severity", "mitre_tactic", "summary"])
        for e in events_sorted:
            w.writerow([e["time"], e["frame"], e["src"], e["dst"], e["protocol"], e["category"], e["severity"], e["mitre_tactic"], e["summary"]])

    with (out_dir / "command_route.csv").open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["src", "dst", "count", "top_types", "top_commands"])
        for r in routes:
            w.writerow([r.get("src", ""), r.get("dst", ""), r.get("count", 0), "", ""])

    rep: List[str] = [
        "# WireHawk CAN/UDS Report",
        "",
        f"- Input: `{display_input}`",
        f"- Analysis file: `{asc_path}`",
        f"- Started: `{started}`",
        f"- Finished: `{summary['finished_at']}`",
        f"- CAN rows: `{len(can_rows)}`",
        f"- UDS messages: `{len(uds_msgs)}`",
        f"- UDS pair: `{req_hex or '?'} -> {resp_hex or '?'}`",
    ]
    if did_f190_ascii:
        rep.append(f"- DID F190: `{did_f190_ascii}`")
    if dtc_count is not None:
        rep.append(f"- DTC count: `{dtc_count}`")
    if seed_hex:
        rep.append(f"- Security seed: `{seed_hex}`")
    if key_hex:
        rep.append(f"- Security key: `{key_hex}`")
    if merged_ascii:
        rep.append(f"- Periodic ASCII merge: `{merged_ascii}`")
    rep += ["", "## Session Messages"]
    for x in session_msgs[:120]:
        rep.append(f"- [{x.get('time','')}] frame={x.get('frame','')} {x.get('can_id','')} {x.get('summary','')}")
    (out_dir / "report.md").write_text("\n".join(rep) + "\n", encoding="utf-8")
    return summary


def analyze_pcap(
    ts: TShark,
    pcap: Path,
    out_dir: Path,
    args: argparse.Namespace,
    input_label: Optional[str] = None,
) -> Dict[str, Any]:
    ensure_dir(out_dir)
    text_blobs: List[Dict[str, Any]] = []
    events: List[Dict[str, Any]] = []
    secrets: List[Dict[str, Any]] = []
    secret_seen = set()
    module_default_limit = 0
    progress_callback = getattr(args, "progress_callback", None)

    def update_progress(step: int, total_steps: int, detail: str) -> None:
        if not callable(progress_callback):
            return
        try:
            progress_callback(step, total_steps, detail)
        except Exception:
            pass

    progress_steps = 11
    module_protocol_aliases: Dict[str, set[str]] = {
        "http": {"http"},
        "dns": {"dns"},
        "tls": {"tls", "ssl"},
        "tls_cert": {"tls", "ssl", "x509ce", "x509sat"},
        "tls_chain": {"tls", "ssl", "http", "http2", "websocket", "smtp", "imap", "pop", "mysql", "ftp", "ldap", "mqtt", "smb", "smb2", "dcerpc"},
        "rdp_tls": {"rdp", "tpkt", "cotp", "tls", "ssl"},
        "ftp": {"ftp", "ftp-data"},
        "smb": {"smb", "smb2", "ntlmssp"},
        "smb_decrypt": {"smb", "smb2"},
        "mqtt": {"mqtt"},
        "modbus": {"modbus"},
        "rdp": {"rdp", "tpkt", "t125"},
        "ssh": {"ssh"},
        "kerberos": {"kerberos"},
        "telnet": {"telnet"},
        "smtp": {"smtp"},
        "pop": {"pop", "pop3"},
        "imap": {"imap"},
        "icmp": {"icmp", "icmpv6"},
        "usb": {"usb", "usbhid"},
        "usb_mouse": {"usb", "usbhid"},
        "arp": {"arp"},
        "tcp_noise": {"tcp"},
        "udp_noise": {"udp"},
        "mysql": {"mysql"},
        "redis": {"resp", "redis"},
        "bluetooth": {"bluetooth", "btatt", "btl2cap", "bthci_evt", "bthci_cmd", "btle"},
        "wlan": {"wlan", "eapol"},
        "mms": {"mms"},
        "s7comm": {"s7comm", "s7commplus"},
        "goose": {"goose"},
        "iec60870": {"iec60870_104", "iec104"},
        "omron": {"omron", "fins"},
        "mobile_4g5g": {"gtp", "gtpv2", "ngap", "nas-eps", "nas-5gs", "s1ap", "pfcp", "diameter"},
        "scsi": {"scsi"},
        "ipid": {"ip"},
        "raw": {"data", "data-text-lines", "frame"},
        "follow": {"tcp", "udp", "data", "data-text-lines"},
    }

    def add_text(src: str, row: Dict[str, str], text: str, force: bool = False, max_chars: Optional[int] = None) -> None:
        if (not force) and len(text_blobs) >= args.max_text_blobs:
            return
        t = clean_text(text)
        if not t:
            return
        limit_chars = int(max_chars) if isinstance(max_chars, int) and max_chars > 0 else int(args.max_text_chars)
        if len(t) > limit_chars:
            t = t[:limit_chars]
        text_blobs.append(
            {
                "source": src,
                "frame": first_agg(row.get("frame.number", "")),
                "time_epoch": as_float(first_agg(row.get("frame.time_epoch", ""))),
                "src": first_agg(row.get("ip.src", "")),
                "dst": first_agg(row.get("ip.dst", "")),
                "stream": first_agg(row.get("tcp.stream", "")) or first_agg(row.get("udp.stream", "")),
                "text": t,
            }
        )

    def add_event(row: Dict[str, str], proto: str, cat: str, summary: str, sev: str = "medium", tactic: str = "") -> None:
        events.append(
            {
                "frame": first_agg(row.get("frame.number", "")),
                "time_epoch": as_float(first_agg(row.get("frame.time_epoch", ""))),
                "time": render_time(as_float(first_agg(row.get("frame.time_epoch", "")))),
                "src": first_agg(row.get("ip.src", "")),
                "dst": first_agg(row.get("ip.dst", "")),
                "protocol": proto,
                "category": cat,
                "severity": sev,
                "mitre_tactic": tactic,
                "summary": clean_text(summary),
            }
        )

    def add_secret_record(
        secret_type: str,
        value: str,
        source: str,
        row: Dict[str, str],
        context: str = "",
        confidence: str = "",
        note: str = "",
    ) -> bool:
        val = clean_text(str(value or "")).strip()
        if not val:
            return False
        src_ip = first_agg(row.get("ip.src", ""))
        dst_ip = first_agg(row.get("ip.dst", ""))
        key = (str(secret_type or ""), val, src_ip, dst_ip)
        if key in secret_seen:
            return False
        secret_seen.add(key)
        item = {
            "type": str(secret_type or ""),
            "value": val,
            "source": str(source or ""),
            "frame": first_agg(row.get("frame.number", "")),
            "time": render_time(as_float(first_agg(row.get("frame.time_epoch", "")))),
            "src": src_ip,
            "dst": dst_ip,
            "context": short(context, 260) if context else "",
        }
        if confidence:
            item["confidence"] = str(confidence)
        if note:
            item["note"] = str(note)
        secrets.append(item)
        return True

    def scan_module(name: str, filt: Optional[str], fields: List[str], limit: Optional[int] = None) -> Dict[str, Any]:
        aliases = set(module_protocol_aliases.get(name, {name}))
        if should_skip_module(name, aliases):
            return {"rows": [], "missing_fields": list(fields), "error": "", "module": name, "skipped": True}
        try:
            effective_limit = limit
            if effective_limit is None and module_default_limit > 0:
                effective_limit = int(module_default_limit)
            rows, miss = ts.run_fields(pcap, fields, filt, effective_limit)
            return {"rows": rows, "missing_fields": miss, "error": "", "skipped": False}
        except Exception as e:
            return {"rows": [], "missing_fields": list(fields), "error": str(e), "module": name, "skipped": False}

    started = now_iso()
    proto = ts.protocol_counts(pcap)
    seen_protocols = {
        str(x.get("protocol", "")).strip().lower()
        for x in proto.get("top_frame_protocols", [])
        if str(x.get("protocol", "")).strip()
    }
    selected_modules_raw = [str(x).strip().lower() for x in (getattr(args, "selected_modules", None) or []) if str(x).strip()]
    selected_modules = set(selected_modules_raw)
    protocol_scope = str(getattr(args, "protocol_scope", "smart") or "smart").strip().lower()

    def should_skip_module(name: str, aliases: set[str]) -> bool:
        if "all" in selected_modules or protocol_scope == "all":
            return False
        if protocol_scope == "selected":
            return not bool(aliases & selected_modules or name.lower() in selected_modules)
        if protocol_scope == "smart":
            if aliases & seen_protocols:
                return False
            if selected_modules and (aliases & selected_modules or name.lower() in selected_modules):
                return False
            return True
        return False

    display_input = input_label or str(pcap)
    file_size = -1
    try:
        file_size = int(pcap.stat().st_size)
    except Exception:
        file_size = -1
    # Per-file args copy so large-file tuning does not leak across batch items.
    args = argparse.Namespace(**vars(args))
    large_threshold_mb = max(16, int(getattr(args, "large_capture_threshold_mb", 180) or 180))
    auto_large_mode = not bool(getattr(args, "no_auto_large_mode", False))
    large_capture_mode = bool(auto_large_mode and file_size > 0 and file_size >= large_threshold_mb * 1024 * 1024)
    if large_capture_mode:
        args.max_text_blobs = min(max(500, int(getattr(args, "max_text_blobs", 20000))), 6000)
        args.max_text_chars = min(max(512, int(getattr(args, "max_text_chars", 8192))), 4096)
        args.max_findings = min(max(200, int(getattr(args, "max_findings", 5000))), 1800)
        args.generic_limit = min(max(300, int(getattr(args, "generic_limit", 3000))), 2000)
        if not bool(getattr(args, "keep_export_objects_on_large", False)):
            args.no_export_objects = True

    module_default_limit = int(getattr(args, "module_row_limit", 0) or 0)
    if large_capture_mode and module_default_limit <= 0:
        module_default_limit = 120000
    follow_row_limit = int(getattr(args, "follow_row_limit", 0) or 0)
    if large_capture_mode and follow_row_limit <= 0:
        follow_row_limit = min(240000, max(100000, module_default_limit * 2 if module_default_limit > 0 else 160000))
    args.follow_row_limit = int(follow_row_limit)

    modules: Dict[str, Any] = {}
    modules["capture_input"] = {
        "display_input": display_input,
        "analysis_file": str(pcap),
        "file_size_bytes": file_size,
        "packet_count": int(proto.get("packet_count", 0) or 0),
        "empty_capture": bool(file_size == 0 or int(proto.get("packet_count", 0) or 0) == 0),
    }
    modules["performance_mode"] = {
        "auto_large_mode": bool(auto_large_mode),
        "large_capture_mode": bool(large_capture_mode),
        "large_capture_threshold_mb": int(large_threshold_mb),
        "module_row_limit": int(module_default_limit),
        "follow_row_limit": int(args.follow_row_limit),
        "effective_generic_limit": int(getattr(args, "generic_limit", 3000)),
        "effective_max_text_blobs": int(getattr(args, "max_text_blobs", 20000)),
        "effective_max_text_chars": int(getattr(args, "max_text_chars", 8192)),
        "effective_max_findings": int(getattr(args, "max_findings", 5000)),
        "export_objects_enabled": not bool(getattr(args, "no_export_objects", False)),
        "protocol_scope": protocol_scope,
        "selected_modules": sorted(selected_modules),
        "seen_protocol_count": len(seen_protocols),
    }
    keywords = parse_keywords(getattr(args, "keywords", None))
    plaintext_rules = parse_plaintext_rules(getattr(args, "plaintext_rules", None))
    sqli_pat: re.Pattern[str] = SQLI_PAT
    sql_regex_raw = (getattr(args, "sql_regex", None) or "").strip()
    sql_regex_info: Dict[str, Any] = {
        "configured": bool(sql_regex_raw),
        "pattern": sql_regex_raw or SQLI_PAT.pattern,
        "using_default": not bool(sql_regex_raw),
        "valid": True,
        "auto_fixed": False,
        "error": "",
    }
    if sql_regex_raw:
        try:
            sqli_pat = re.compile(sql_regex_raw, re.IGNORECASE)
            sql_regex_info["using_default"] = False
            sql_regex_info["pattern"] = sql_regex_raw
        except Exception as e:
            fixed = auto_fix_unbalanced_parens_regex(sql_regex_raw)
            if fixed != sql_regex_raw:
                try:
                    sqli_pat = re.compile(fixed, re.IGNORECASE)
                    sql_regex_info["using_default"] = False
                    sql_regex_info["pattern"] = fixed
                    sql_regex_info["auto_fixed"] = True
                    sql_regex_info["error"] = f"auto-fixed from invalid regex: {type(e).__name__}: {e}"
                except Exception as e2:
                    sql_regex_info["using_default"] = True
                    sql_regex_info["valid"] = False
                    sql_regex_info["error"] = f"{type(e2).__name__}: {e2}"
                    sql_regex_info["pattern"] = SQLI_PAT.pattern
            else:
                sql_regex_info["using_default"] = True
                sql_regex_info["valid"] = False
                sql_regex_info["error"] = f"{type(e).__name__}: {e}"
                sql_regex_info["pattern"] = SQLI_PAT.pattern
    modules["sql_regex"] = sql_regex_info

    update_progress(1, progress_steps, "Scanning HTTP/WebShell/WinRM")
    # HTTP / WinRM
    http = scan_module(
        "http",
        "http",
        [
            "frame.number",
            "frame.time_epoch",
            "ip.src",
            "ip.dst",
            "tcp.stream",
            "http.request.method",
            "http.request.full_uri",
            "http.request.uri",
            "http.host",
            "http.user_agent",
            "http.authorization",
            "http.cookie",
            "http.file_data",
            "http.response.code",
        ],
    )
    method_c = Counter()
    status_c = Counter()
    sqli_samples: List[Dict[str, str]] = []
    sqli_ascii_hits: List[Dict[str, Any]] = []
    sqli_stream_req: Dict[str, Dict[str, Any]] = {}
    sqli_stream_resp: Dict[str, Dict[str, Any]] = {}
    url_samples: List[Dict[str, Any]] = []
    url_seen = set()
    http_creds: List[Dict[str, str]] = []
    shiro_hits: List[Dict[str, str]] = []
    http_packet_samples: List[Dict[str, str]] = []
    http_suspicious_clusters: Dict[str, Dict[str, Any]] = {}
    sqli_cluster_seen = set()
    for r in http["rows"]:
        frame = first_agg(r.get("frame.number", ""))
        stream = first_agg(r.get("tcp.stream", ""))
        src = first_agg(r.get("ip.src", ""))
        dst = first_agg(r.get("ip.dst", ""))
        method = first_agg(r.get("http.request.method", ""))
        host = first_agg(r.get("http.host", ""))
        uri = first_agg(r.get("http.request.full_uri", "")) or first_agg(r.get("http.request.uri", ""))
        decoded_uri = ""
        if uri:
            try:
                decoded_uri = urllib.parse.unquote_plus(uri)
            except Exception:
                decoded_uri = uri
        st = first_agg(r.get("http.response.code", ""))
        if len(http_packet_samples) < 120 and (method or uri or st):
            http_packet_samples.append(
                {
                    "frame": frame,
                    "time": first_agg(r.get("frame.time_epoch", "")),
                    "src": src,
                    "dst": dst,
                    "stream": stream,
                    "method": method,
                    "uri": short(uri, 240),
                    "uri_decoded": short(decoded_uri, 240),
                    "status": st,
                }
            )
        if method:
            method_c[method] += 1
        if st:
            status_c[st] += 1
        if uri:
            display_url = uri
            if host and not re.match(r"(?i)^[a-z][a-z0-9+\-.]*://", display_url):
                if display_url.startswith("/"):
                    display_url = f"http://{host}{display_url}"
                else:
                    display_url = f"http://{host}/{display_url}"
            try:
                decoded_display_url = urllib.parse.unquote_plus(display_url)
            except Exception:
                decoded_display_url = display_url
            url_key = (method or "HTTP", src, dst, decoded_display_url)
            if url_key not in url_seen:
                url_seen.add(url_key)
                url_samples.append(
                    {
                        "frame": frame,
                        "time": first_agg(r.get("frame.time_epoch", "")),
                        "src": src,
                        "dst": dst,
                        "stream": stream,
                        "protocol": "http",
                        "method": method or "HTTP",
                        "status": st,
                        "url": short(display_url, 600),
                        "url_decoded": short(decoded_display_url, 600),
                    }
                )
        if uri:
            add_text("http_uri", r, urllib.parse.unquote_plus(uri))
        if decoded_uri:
            m_ascii = SQLI_ASCII_SUBSTR_PAT.search(decoded_uri)
            if m_ascii:
                expr = short(clean_text(m_ascii.group("select_expr") or m_ascii.group("inner_expr") or ""), 100)
                table = short(clean_text(m_ascii.group("table") or ""), 64)
                pos = int(m_ascii.group("position") or 0)
                op = str(m_ascii.group("operator") or "=").strip()
                ascii_num = int(m_ascii.group("ascii") or 0)
                if op == "=" and 0 <= ascii_num <= 255:
                    ch = chr(ascii_num) if 32 <= ascii_num < 127 else f"\\x{ascii_num:02x}"
                else:
                    ch = "?"
                item = {
                    "frame": frame,
                    "time": first_agg(r.get("frame.time_epoch", "")),
                    "src": src,
                    "dst": dst,
                    "stream": stream,
                    "method": method or "GET",
                    "uri": short(uri, 260),
                    "uri_decoded": short(decoded_uri, 260),
                    "select_expr": expr,
                    "table": table,
                    "position": pos,
                    "operator": op,
                    "ascii": ascii_num,
                    "char": ch,
                }
                sqli_ascii_hits.append(item)
                if stream:
                    sqli_stream_req[stream] = item
                if len(sqli_ascii_hits) <= 60:
                    add_event(
                        r,
                        "http",
                        "http_sqli_ascii_probe",
                        f"Blind SQLi probe decoded: pos={pos} ascii{op}{ascii_num} char={short(ch, 8)} table={table}",
                        "high",
                        "Initial Access / Collection",
                    )
        for t in decode_payload(r.get("http.authorization", "")):
            add_text("http_auth", r, t)
        for t in decode_payload(r.get("http.cookie", "")):
            add_text("http_cookie", r, t)
        body = " ".join(decode_payload(r.get("http.file_data", "")))
        if body:
            add_text("http_body", r, body)
            if stream:
                sqli_stream_resp[stream] = {
                    "body_len": len(body),
                    "body_preview": short(body, 160),
                    "status": st,
                }
        chk = f"{uri} {body}"
        if chk and SUS_HTTP.search(chk):
            sig = normalize_http_signature(method, uri, body)
            bucket = http_suspicious_clusters.get(sig)
            if bucket is None:
                bucket = {
                    "signature": sig,
                    "count": 0,
                    "first_frame": frame,
                    "last_frame": frame,
                    "first_time": first_agg(r.get("frame.time_epoch", "")),
                    "last_time": first_agg(r.get("frame.time_epoch", "")),
                    "src": src,
                    "dst": dst,
                    "stream": stream,
                    "method": method,
                    "uri": short(uri, 320),
                    "body_len_min": len(body),
                    "body_len_max": len(body),
                    "sample_payload": short(body, 320),
                    "has_php_filter_chain": False,
                }
                http_suspicious_clusters[sig] = bucket
            bucket["count"] = int(bucket.get("count", 0)) + 1
            bucket["last_frame"] = frame
            bucket["last_time"] = first_agg(r.get("frame.time_epoch", "")) or bucket.get("last_time", "")
            bucket["body_len_min"] = min(int(bucket.get("body_len_min", len(body))), len(body))
            bucket["body_len_max"] = max(int(bucket.get("body_len_max", len(body))), len(body))
            if body and (not bucket.get("sample_payload")):
                bucket["sample_payload"] = short(body, 320)
            if re.search(r"(?i)php://filter", chk):
                bucket["has_php_filter_chain"] = True
            if int(bucket["count"]) <= 2:
                add_event(r, "http", "suspicious_http_activity", f"{method or 'HTTP'} {clean_text(uri or chk)}", "high", "Initial Access / Execution")
        if chk and sqli_pat.search(chk):
            sqli_key = (src, dst, short(uri or "", 180))
            if sqli_key not in sqli_cluster_seen:
                sqli_cluster_seen.add(sqli_key)
                add_event(r, "http", "sql_injection_suspect", f"Possible SQLi pattern: {clean_text(uri or chk)}", "high", "Initial Access")
            if len(sqli_samples) < 30:
                sqli_samples.append(
                    {
                        "frame": frame,
                        "src": src,
                        "dst": dst,
                        "sample": short(uri or body, 220),
                    }
                )
        mcred = HTTP_CRED_PAT.search(chk)
        if mcred:
            user = urllib.parse.unquote_plus(mcred.group(1))
            pwd = urllib.parse.unquote_plus(mcred.group(2))
            if len(http_creds) < 80:
                http_creds.append(
                    {
                        "frame": frame,
                        "src": src,
                        "dst": dst,
                        "username": short(user, 80),
                        "password": short(pwd, 80),
                    }
                )
            add_event(r, "http", "http_credentials", f"HTTP credentials detected: {clean_text(user)} / {clean_text(pwd)}", "high", "Credential Access")
        cookie_low = first_agg(r.get("http.cookie", "")).lower()
        if "rememberme=" in cookie_low:
            if len(shiro_hits) < 50:
                shiro_hits.append(
                    {
                        "frame": frame,
                        "src": src,
                        "dst": dst,
                        "cookie": short(first_agg(r.get("http.cookie", "")), 180),
                    }
                )
            add_event(r, "http", "shiro_rememberme_seen", "Shiro rememberMe cookie detected", "high", "Initial Access / Persistence")
        if "wsman" in (uri or "").lower() or "winrm" in (uri or "").lower():
            add_event(r, "winrm", "winrm_activity", f"WinRM endpoint seen: {clean_text(uri)}", "high", "Lateral Movement")

    top_http_clusters = sorted(http_suspicious_clusters.values(), key=lambda x: int(x.get("count", 0)), reverse=True)
    for c in top_http_clusters[:120]:
        if int(c.get("count", 0)) <= 2:
            continue
        agg_row = {
            "frame.number": str(c.get("first_frame", "")),
            "frame.time_epoch": str(c.get("first_time", "")),
            "ip.src": str(c.get("src", "")),
            "ip.dst": str(c.get("dst", "")),
        }
        add_event(
            agg_row,
            "http",
            "suspicious_http_activity_cluster",
            (
                f"Repeated suspicious HTTP chain x{c.get('count', 0)}: "
                f"{short(c.get('method', ''), 16)} {short(c.get('uri', ''), 160)} "
                f"(body_len={c.get('body_len_min', 0)}..{c.get('body_len_max', 0)})"
            ),
            "high",
            "Initial Access / Execution",
        )
        if c.get("has_php_filter_chain"):
            add_event(
                agg_row,
                "http",
                "http_php_filter_chain",
                f"PHP filter chain probe seen: {short(c.get('uri', ''), 180)}",
                "high",
                "Initial Access / Collection",
            )

    modules["http"] = {
        "total_rows": len(http["rows"]),
        "missing_fields": http["missing_fields"],
        "methods": method_c.most_common(20),
        "status_codes": status_c.most_common(20),
        "packet_samples": http_packet_samples,
    }
    modules["url_analysis"] = {
        "count": len(url_samples),
        "decoded_count": len([x for x in url_samples if str(x.get("url_decoded", "")) != str(x.get("url", ""))]),
        "samples": url_samples[:500],
    }
    modules["http_suspicious_clusters"] = {
        "cluster_count": len(top_http_clusters),
        "top_clusters": top_http_clusters[:120],
    }
    modules["sqli_http"] = {"total_rows": len(http["rows"]), "suspicious_count": len(sqli_samples), "samples": sqli_samples}
    modules["http_credentials"] = {"extracted_count": len(http_creds), "samples": http_creds[:60]}
    modules["shiro"] = {"rememberme_hits": len(shiro_hits), "samples": shiro_hits[:60]}
    ascii_pos_counter: Dict[int, Counter] = defaultdict(Counter)
    ascii_pos_frames: Dict[int, str] = {}
    ascii_pos_uri: Dict[int, str] = {}
    ascii_expr_by_pos: Dict[int, str] = {}
    ascii_table_by_pos: Dict[int, str] = {}
    ascii_operator_counter: Counter = Counter()
    ascii_eq_hits = 0
    ascii_range_hits = 0
    ascii_expr = ""
    ascii_table = ""
    for x in sqli_ascii_hits:
        pos = int(x.get("position", 0) or 0)
        op = str(x.get("operator", "=") or "=").strip()
        asc = int(x.get("ascii", -1) or -1)
        ascii_operator_counter[op] += 1
        if op != "=":
            ascii_range_hits += 1
            continue
        ascii_eq_hits += 1
        if pos <= 0 or asc < 0:
            continue
        ascii_pos_counter[pos][asc] += 1
        if pos not in ascii_pos_frames:
            ascii_pos_frames[pos] = str(x.get("frame", ""))
            ascii_pos_uri[pos] = str(x.get("uri_decoded", ""))
            ascii_expr_by_pos[pos] = str(x.get("select_expr", "") or "")
            ascii_table_by_pos[pos] = str(x.get("table", "") or "")
        if not ascii_expr:
            ascii_expr = str(x.get("select_expr", ""))
        if not ascii_table:
            ascii_table = str(x.get("table", ""))
    ascii_pos_rows: List[Dict[str, Any]] = []
    ascii_chars: List[str] = []
    ascii_pos_fingerprint_counter: Dict[int, Counter] = defaultdict(Counter)
    ascii_pos_fingerprint_ascii: Dict[int, Dict[str, List[int]]] = defaultdict(lambda: defaultdict(list))
    ascii_pos_fingerprint_preview: Dict[int, Dict[str, str]] = defaultdict(dict)
    ascii_pos_fingerprint_status: Dict[int, Dict[str, str]] = defaultdict(dict)
    range_groups: Dict[Tuple[str, str, int, str], List[Dict[str, Any]]] = defaultdict(list)
    for x in sqli_ascii_hits:
        stream = str(x.get("stream", "") or "")
        pos = int(x.get("position", 0) or 0)
        op = str(x.get("operator", "=") or "=").strip()
        asc = int(x.get("ascii", -1) or -1)
        if not stream or pos <= 0 or asc < 0 or op != "=":
            if stream and pos > 0 and asc >= 0 and op in {">", ">=", "<", "<="}:
                resp = sqli_stream_resp.get(stream)
                if isinstance(resp, dict):
                    fp = f"len:{int(resp.get('body_len', 0) or 0)}|status:{resp.get('status', '')}"
                    range_groups[
                        (
                            str(x.get("select_expr", "") or ""),
                            str(x.get("table", "") or ""),
                            pos,
                            op,
                        )
                    ].append(
                        {
                            "ascii": asc,
                            "stream": stream,
                            "fingerprint": fp,
                            "frame": str(x.get("frame", "") or ""),
                            "uri_decoded": str(x.get("uri_decoded", "") or ""),
                            "response_preview": str(resp.get("body_preview", "") or ""),
                            "response_body_len": int(resp.get("body_len", 0) or 0),
                        }
                    )
            continue
        resp = sqli_stream_resp.get(stream)
        if not isinstance(resp, dict):
            continue
        fp = f"len:{int(resp.get('body_len', 0) or 0)}|status:{resp.get('status', '')}"
        ascii_pos_fingerprint_counter[pos][fp] += 1
        ascii_pos_fingerprint_ascii[pos][fp].append(asc)
        ascii_pos_fingerprint_preview[pos][fp] = str(resp.get("body_preview", "") or "")
        ascii_pos_fingerprint_status[pos][fp] = str(resp.get("status", "") or "")
    for pos in sorted(ascii_pos_counter.keys()):
        asc = None
        cnt = 0
        resp_fingerprint = ""
        body_len = 0
        fp_counter = ascii_pos_fingerprint_counter.get(pos, Counter())
        if fp_counter:
            fp, fp_count = sorted(fp_counter.items(), key=lambda kv: (kv[1], kv[0]))[0]
            ascii_list = ascii_pos_fingerprint_ascii.get(pos, {}).get(fp, [])
            if ascii_list:
                asc = int(ascii_list[0])
                cnt = int(fp_count)
                resp_fingerprint = fp
                m_len = re.search(r"len:(\d+)", fp)
                if m_len:
                    body_len = int(m_len.group(1))
        if asc is None:
            top = ascii_pos_counter[pos].most_common(1)
            if not top:
                continue
            asc, cnt = top[0]
        if 32 <= int(asc) < 127:
            ch = chr(int(asc))
        elif 0 <= int(asc) <= 255:
            ch = f"\\x{int(asc):02x}"
        else:
            ch = "?"
        ascii_pos_rows.append(
            {
                "position": int(pos),
                "ascii": int(asc),
                "char": ch,
                "votes": int(cnt),
                "frame": ascii_pos_frames.get(pos, ""),
                "uri_decoded": short(ascii_pos_uri.get(pos, ""), 260),
                "response_fingerprint": resp_fingerprint,
                "response_body_len": body_len,
                "response_preview": ascii_pos_fingerprint_preview.get(pos, {}).get(resp_fingerprint, ""),
            }
        )
        ascii_chars.append(ch if len(ch) == 1 else "?")

    range_pos_rows: List[Dict[str, Any]] = []
    range_chars_by_expr: Dict[Tuple[str, str], Dict[int, str]] = defaultdict(dict)
    range_rows_by_expr: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
    for (expr_key, table_key, pos, op), probes in range_groups.items():
        threshold_to_fp: Dict[int, str] = {}
        threshold_meta: Dict[int, Dict[str, Any]] = {}
        fp_counter: Counter = Counter()
        for probe in probes:
            th = int(probe.get("ascii", -1) or -1)
            fp = str(probe.get("fingerprint", "") or "")
            if th < 0 or not fp:
                continue
            threshold_to_fp[th] = fp
            threshold_meta[th] = probe
            fp_counter[fp] += 1
        if len(threshold_to_fp) < 2 or len(fp_counter) < 2:
            continue
        thresholds = sorted(threshold_to_fp.keys())
        first_fp = threshold_to_fp[thresholds[0]]
        last_fp = threshold_to_fp[thresholds[-1]]
        true_fp = ""
        if op in {">", ">="}:
            true_fp = first_fp
        elif op in {"<", "<="}:
            true_fp = last_fp
        if not true_fp:
            continue
        true_ts = [t for t in thresholds if threshold_to_fp.get(t) == true_fp]
        false_ts = [t for t in thresholds if threshold_to_fp.get(t) != true_fp]
        lower = 0
        upper = 255
        if op == ">":
            if true_ts:
                lower = max(true_ts) + 1
            if false_ts:
                upper = min(false_ts)
        elif op == ">=":
            if true_ts:
                lower = max(true_ts)
            if false_ts:
                upper = min(false_ts) - 1
        elif op == "<":
            if false_ts:
                lower = max(false_ts)
            if true_ts:
                upper = min(true_ts) - 1
        elif op == "<=":
            if false_ts:
                lower = max(false_ts) + 1
            if true_ts:
                upper = min(true_ts)
        if lower != upper or not (0 <= lower <= 255):
            continue
        asc = int(lower)
        ch = chr(asc) if 32 <= asc < 127 else (f"\\x{asc:02x}" if 0 <= asc <= 255 else "?")
        sample_meta = threshold_meta.get(thresholds[0], {})
        row = {
            "position": int(pos),
            "ascii": asc,
            "char": ch,
            "votes": len(probes),
            "frame": str(sample_meta.get("frame", "") or ""),
            "uri_decoded": short(str(sample_meta.get("uri_decoded", "") or ""), 260),
            "response_fingerprint": true_fp,
            "response_body_len": int(sample_meta.get("response_body_len", 0) or 0),
            "response_preview": str(sample_meta.get("response_preview", "") or ""),
            "derived_from_range": True,
            "operator": op,
            "select_expr": expr_key,
            "table": table_key,
        }
        range_pos_rows.append(row)
        if len(ch) == 1:
            range_chars_by_expr[(expr_key, table_key)][int(pos)] = ch
        range_rows_by_expr[(expr_key, table_key)].append(row)

    decoded_sequences: List[Dict[str, Any]] = []
    expr_keys = set()
    for pos in ascii_pos_counter.keys():
        expr_keys.add((ascii_expr_by_pos.get(pos, ""), ascii_table_by_pos.get(pos, "")))
    expr_keys.update(range_chars_by_expr.keys())
    for expr_key, table_key in expr_keys:
        chars_by_pos: Dict[int, str] = {}
        rows_by_pos: List[Dict[str, Any]] = []
        for row in ascii_pos_rows:
            if str(row.get("position", 0) or 0) and ascii_expr_by_pos.get(int(row.get("position", 0) or 0), "") == expr_key and ascii_table_by_pos.get(int(row.get("position", 0) or 0), "") == table_key:
                if len(str(row.get("char", ""))) == 1:
                    chars_by_pos[int(row.get("position", 0) or 0)] = str(row.get("char", ""))
                rows_by_pos.append(row)
        for row in range_rows_by_expr.get((expr_key, table_key), []):
            if len(str(row.get("char", ""))) == 1:
                chars_by_pos[int(row.get("position", 0) or 0)] = str(row.get("char", ""))
            rows_by_pos.append(row)
        if not chars_by_pos:
            continue
        prefix = "".join([chars_by_pos[p] for p in sorted(chars_by_pos.keys()) if p > 0])[:200]
        decoded_sequences.append(
            {
                "select_expr": expr_key,
                "table": table_key,
                "positions_decoded": len(chars_by_pos),
                "reconstructed_prefix": prefix,
                "position_samples": sorted(rows_by_pos, key=lambda x: int(x.get("position", 0) or 0))[:240],
            }
        )
    decoded_sequences.sort(
        key=lambda x: (
            1 if re.search(r"flag|key|pass|secret|token", str(x.get("select_expr", "") or ""), re.IGNORECASE) else 0,
            1 if contains_flag_wrapper(str(x.get("reconstructed_prefix", "") or "")) else 0,
            int(x.get("positions_decoded", 0) or 0),
            len(str(x.get("reconstructed_prefix", "") or "")),
        ),
        reverse=True,
    )
    if decoded_sequences:
        ascii_expr = str(decoded_sequences[0].get("select_expr", "") or ascii_expr)
        ascii_table = str(decoded_sequences[0].get("table", "") or ascii_table)
        ascii_pos_rows = decoded_sequences[0].get("position_samples", [])[:240]
        ascii_chars = list(str(decoded_sequences[0].get("reconstructed_prefix", "") or ""))[:200]
    modules["http_sqli_decode"] = {
        "hits": len(sqli_ascii_hits),
        "exact_eq_hits": int(ascii_eq_hits),
        "range_probe_hits": int(ascii_range_hits),
        "operator_breakdown": ascii_operator_counter.most_common(8),
        "positions_decoded": len(ascii_pos_rows),
        "select_expr": ascii_expr,
        "table": ascii_table,
        "reconstructed_prefix": "".join(ascii_chars)[:200],
        "position_samples": ascii_pos_rows[:240],
        "decoded_sequences": decoded_sequences[:40],
        "samples": sqli_ascii_hits[:240],
    }

    update_progress(2, progress_steps, "Scanning DNS")
    # DNS
    dns = scan_module(
        "dns",
        "dns",
        ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "udp.stream", "dns.qry.name", "dns.txt", "dns.cname", "dns.flags.response"],
    )
    q_c = Counter()
    dns_binary_rows: List[Dict[str, Any]] = []
    dns_binary_seen = set()
    dns_seq_by_route: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = defaultdict(list)
    dns_hex_packets: List[Dict[str, Any]] = []
    for r in dns["rows"]:
        q = first_agg(r.get("dns.qry.name", ""))
        if q:
            q_low = q.lower()
            q_c[q_low] += 1
            add_text("dns_query", r, q)
            resp_raw = first_agg(r.get("dns.flags.response", "")).strip().lower()
            is_response = resp_raw not in {"", "0", "false", "no"}
            max_label = max([len(x) for x in q.split(".")] + [0])
            if (len(q) > 70 or max_label > 40) and not is_response:
                add_event(r, "dns", "possible_dns_tunnel", f"Long DNS query: {clean_text(q)}", "high", "Command and Control / Exfiltration")
            parts = [x for x in q_low.split(".") if x]
            if parts and re.fullmatch(r"[01]{16,256}", parts[0]) and not is_response:
                first_label = parts[0]
                domain_rest = ".".join(parts[1:])
                domain_base = domain_rest[:-12] if domain_rest.endswith(".localdomain") else domain_rest
                route_key = (first_agg(r.get("ip.src", "")), first_agg(r.get("ip.dst", "")), domain_base)
                item = {
                    "frame": first_agg(r.get("frame.number", "")),
                    "time_epoch": first_agg(r.get("frame.time_epoch", "")),
                    "src": first_agg(r.get("ip.src", "")),
                    "dst": first_agg(r.get("ip.dst", "")),
                    "domain": route_key[2],
                    "label_bits": first_label,
                    "query": q_low,
                }
                if not dns_seq_by_route[route_key] or dns_seq_by_route[route_key][-1].get("label_bits") != first_label:
                    dns_seq_by_route[route_key].append(item)
                if len(dns_binary_rows) < 5000:
                    dns_binary_rows.append(item)
                ekey = (item["src"], item["dst"], route_key[2], first_label)
                if ekey not in dns_binary_seen:
                    dns_binary_seen.add(ekey)
                    add_event(
                        r,
                        "dns",
                        "dns_tunnel_binary_query",
                        f"Binary DNS label candidate: {first_label[:48]}... domain={short(route_key[2], 120)}",
                        "high",
                        "Command and Control / Exfiltration",
                    )
        frame_s = first_agg(r.get("frame.number", ""))
        src_s = first_agg(r.get("ip.src", ""))
        dst_s = first_agg(r.get("ip.dst", ""))
        time_s = first_agg(r.get("frame.time_epoch", ""))
        is_resp = first_agg(r.get("dns.flags.response", "")).strip().lower() not in {"", "0", "false", "no"}
        for name in split_agg(r.get("dns.qry.name", "")):
            hx = extract_dns_query_hex(name)
            if len(hx) < 16:
                continue
            try:
                raw_b = bytes.fromhex(hx)
            except Exception:
                continue
            if len(raw_b) < 8:
                continue
            dns_hex_packets.append(
                {
                    "frame": frame_s,
                    "time_epoch": time_s,
                    "src": src_s,
                    "dst": dst_s,
                    "is_response": bool(is_resp),
                    "field": "dns.qry.name",
                    "hex": hx,
                    "txid": int.from_bytes(raw_b[0:2], byteorder="big", signed=False),
                    "op": int(raw_b[2]),
                    "magic": raw_b[3:5].hex(),
                    "seq": int.from_bytes(raw_b[5:7], byteorder="big", signed=False),
                    "channel": int(raw_b[7]),
                    "payload": raw_b[8:],
                }
            )
        for field_name, raw_val in (("dns.txt", r.get("dns.txt", "")), ("dns.cname", r.get("dns.cname", ""))):
            for hx in extract_dns_hex_field_values(raw_val):
                if len(hx) < 16:
                    continue
                try:
                    raw_b = bytes.fromhex(hx)
                except Exception:
                    continue
                if len(raw_b) < 8:
                    continue
                dns_hex_packets.append(
                    {
                        "frame": frame_s,
                        "time_epoch": time_s,
                        "src": src_s,
                        "dst": dst_s,
                        "is_response": bool(is_resp),
                        "field": field_name,
                        "hex": hx,
                        "txid": int.from_bytes(raw_b[0:2], byteorder="big", signed=False),
                        "op": int(raw_b[2]),
                        "magic": raw_b[3:5].hex(),
                        "seq": int.from_bytes(raw_b[5:7], byteorder="big", signed=False),
                        "channel": int(raw_b[7]),
                        "payload": raw_b[8:],
                    }
                )
        for t in decode_payload(r.get("dns.txt", "")):
            add_text("dns_txt", r, t)
    modules["dns"] = {"total_rows": len(dns["rows"]), "missing_fields": dns["missing_fields"], "top_queries": q_c.most_common(40)}

    dns_decoded_candidates: List[Dict[str, Any]] = []
    dns_binary_sequences: List[Dict[str, Any]] = []
    dns_qr_candidates: List[Dict[str, Any]] = []
    dns_qr_flag_candidates: List[Dict[str, Any]] = []
    dns_qr_debug_samples: List[Dict[str, Any]] = []
    decoded_seen = set()
    qr_seen = set()
    qr_flag_seen = set()
    dns_qr_flag_event_count = 0
    for (src, dst, domain), rows in dns_seq_by_route.items():
        labels = [str(x.get("label_bits", "")) for x in rows if x.get("label_bits")]
        if not labels:
            continue
        joined_bits = "".join(labels)
        seq_item: Dict[str, Any] = {
            "src": src,
            "dst": dst,
            "domain": domain,
            "query_count": len(rows),
            "label_count": len(labels),
            "bit_len": len(joined_bits),
            "frames": [rows[0].get("frame", ""), rows[-1].get("frame", "")],
            "labels_preview": labels[:40],
        }
        if labels and all(len(x) == 21 for x in labels[: min(40, len(labels))]):
            seq_item["tri_octal_rows_preview"] = ["".join(str(int(x[i : i + 3], 2)) for i in range(0, 21, 3)) for x in labels[:40]]

        qr_debug: Dict[str, Any] = {}
        qr_rows = decode_dns_binary_matrix_qr_candidates(labels, debug_out=qr_debug)
        if len(dns_qr_debug_samples) < 30:
            dns_qr_debug_samples.append(
                {
                    "src": src,
                    "dst": dst,
                    "domain": domain,
                    "frame": rows[0].get("frame", ""),
                    "row_count": len(labels),
                    "col_count": len(labels[0]) if labels else 0,
                    "runtime": qr_debug,
                }
            )
        if qr_rows:
            seq_item["qr_candidate_count"] = len(qr_rows)
            seq_item["qr_preview"] = [str(x.get("decoded_text", "")) for x in qr_rows[:5]]
        for qr in qr_rows:
            text = str(qr.get("decoded_text", "")).strip()
            if len(text) < 4:
                continue
            qk = (src, dst, domain, text)
            if qk in qr_seen:
                continue
            qr_seen.add(qk)
            row = {
                "src": src,
                "dst": dst,
                "domain": domain,
                "frame": rows[0].get("frame", ""),
                "bit_rows": len(labels),
                "bit_cols": len(labels[0]) if labels else 0,
                "decoded_text": short(text, 500),
                "transform": qr.get("transform", ""),
                "invert": bool(qr.get("invert", False)),
                "border_modules": int(qr.get("border_modules", 0) or 0),
                "border_value": int(qr.get("border_value", 0) or 0),
                "black_for_one": bool(qr.get("black_for_one", True)),
                "scale": int(qr.get("scale", 0) or 0),
                "frames": [rows[0].get("frame", ""), rows[-1].get("frame", "")],
            }
            dns_qr_candidates.append(row)
            if len(dns_qr_candidates) <= 20:
                ev_row = {
                    "frame.number": str(rows[0].get("frame", "")),
                    "frame.time_epoch": str(rows[0].get("time_epoch", "")),
                    "ip.src": src,
                    "ip.dst": dst,
                }
                add_text("dns_qr_decoded", ev_row, text)
                add_event(
                    ev_row,
                    "dns",
                    "dns_tunnel_qr_decoded",
                    f"Decoded DNS binary matrix as QR: {short(text, 180)}",
                    "high",
                    "Command and Control / Exfiltration",
                )
                derived_flags = derive_dns_qr_flag_candidates(text)
                for cand in derived_flags:
                    fv = str(cand.get("value", "") or "").strip()
                    if not fv:
                        continue
                    key = (src, dst, domain, fv.lower())
                    if key in qr_flag_seen:
                        continue
                    qr_flag_seen.add(key)
                    if len(dns_qr_flag_candidates) < 120:
                        dns_qr_flag_candidates.append(
                            {
                                "src": src,
                                "dst": dst,
                                "domain": domain,
                                "frame": rows[0].get("frame", ""),
                                "decoded_text": text,
                                "flag_candidate": fv,
                                "confidence": str(cand.get("confidence", "medium") or "medium"),
                                "note": str(cand.get("note", "") or ""),
                                "frames": [rows[0].get("frame", ""), rows[-1].get("frame", "")],
                            }
                        )
                    added = add_secret_record(
                        "flag",
                        fv,
                        "dns_qr_decode",
                        ev_row,
                        context=f"DNS QR decoded: {short(text, 220)}",
                        confidence=str(cand.get("confidence", "medium") or "medium"),
                        note=str(cand.get("note", "") or ""),
                    )
                    if added and dns_qr_flag_event_count < 40:
                        dns_qr_flag_event_count += 1
                        add_event(
                            ev_row,
                            "dns",
                            "dns_tunnel_qr_flag_candidate",
                            f"Derived flag candidate from DNS QR: {short(fv, 180)}",
                            "high" if str(cand.get("confidence", "medium") or "medium") == "high" else "medium",
                            "Command and Control / Exfiltration",
                        )
        dns_binary_sequences.append(seq_item)

        for cand in decode_binary_bitstream_candidates(joined_bits):
            text = str(cand.get("decoded_text", ""))
            if len(text) < 6:
                continue
            ratio = float(cand.get("printable_ratio", 0.0))
            if ratio < 0.55:
                continue
            k = (src, dst, domain, cand.get("chunk_bits"), cand.get("bit_order"), text)
            if k in decoded_seen:
                continue
            decoded_seen.add(k)
            row = {
                "src": src,
                "dst": dst,
                "domain": domain,
                "bit_len": len(joined_bits),
                "chunk_bits": cand.get("chunk_bits", 0),
                "bit_order": cand.get("bit_order", ""),
                "printable_ratio": cand.get("printable_ratio", 0),
                "decoded_text": short(text, 500),
                "frames": [rows[0].get("frame", ""), rows[-1].get("frame", "")],
            }
            dns_decoded_candidates.append(row)
            if len(dns_decoded_candidates) <= 20:
                add_text("dns_tunnel_decoded", {"frame.number": str(rows[0].get("frame", "")), "frame.time_epoch": str(rows[0].get("time_epoch", "")), "ip.src": src, "ip.dst": dst}, text)
                add_event(
                    {"frame.number": str(rows[0].get("frame", "")), "frame.time_epoch": str(rows[0].get("time_epoch", "")), "ip.src": src, "ip.dst": dst},
                    "dns",
                    "dns_tunnel_decoded",
                    f"Decoded DNS bitstream candidate ({cand.get('chunk_bits', 0)}b/{cand.get('bit_order', '')}): {short(text, 180)}",
                    "high",
                    "Command and Control / Exfiltration",
                )
    dns_binary_sequences.sort(key=lambda x: (x.get("bit_len", 0), x.get("label_count", 0)), reverse=True)
    dns_decoded_candidates.sort(key=lambda x: (x.get("printable_ratio", 0), len(str(x.get("decoded_text", "")))), reverse=True)
    modules["dns_tunnel_decode"] = {
        "binary_query_count": len(dns_binary_rows),
        "sequence_count": len(dns_binary_sequences),
        "decoded_candidate_count": len(dns_decoded_candidates),
        "sequences": dns_binary_sequences[:120],
        "decoded_candidates": dns_decoded_candidates[:120],
    }
    modules["dns_qr_decode"] = {
        "decoded_candidate_count": len(dns_qr_candidates),
        "decoded_candidates": dns_qr_candidates[:120],
        "derived_flag_candidate_count": len(dns_qr_flag_candidates),
        "derived_flag_candidates": dns_qr_flag_candidates[:120],
        "debug_samples": dns_qr_debug_samples[:30],
    }

    # DNS hex tunnel reassembly:
    # frame-order from start, keep first-seen (seq,payload), then try payload trailer trim.
    dns_hex_streams: List[Dict[str, Any]] = []
    dns_hex_carved_files: List[Dict[str, Any]] = []
    dns_hex_ocr_candidates: List[Dict[str, Any]] = []
    dns_hex_flag_candidates: List[Dict[str, Any]] = []
    dns_hex_flag_seen = set()
    dns_hex_event_count = 0
    fdf5_packets = [x for x in dns_hex_packets if str(x.get("magic", "") or "").lower() == "fdf5"]
    if fdf5_packets:
        dns_hex_payload_dir = out_dir / "objects" / "dns_hex_tunnel"
        dns_hex_ocr_tmp = dns_hex_payload_dir / "_ocr_tmp"
        ensure_dir(dns_hex_payload_dir)
        ensure_dir(dns_hex_ocr_tmp)
        carved_sha_seen = set()
        stream_map: Dict[Tuple[str, str, int, int, str], List[Dict[str, Any]]] = defaultdict(list)
        for row in fdf5_packets:
            key = (
                str(row.get("src", "") or ""),
                str(row.get("dst", "") or ""),
                int(row.get("op", 0) or 0),
                int(row.get("channel", 0) or 0),
                str(row.get("field", "") or ""),
            )
            stream_map[key].append(row)

        def frame_num(x: Dict[str, Any]) -> int:
            try:
                return int(str(x.get("frame", "0") or "0"))
            except Exception:
                return 0

        stream_items = sorted(
            stream_map.items(),
            key=lambda kv: frame_num(sorted(kv[1], key=frame_num)[0]) if kv[1] else 0,
        )
        for (src_h, dst_h, op_h, ch_h, field_h), rows_h in stream_items:
            rows_h.sort(key=frame_num)
            dedup_seen = set()
            kept = 0
            dropped_small = 0
            dropped_dup = 0
            marker_removed = 0
            segments_raw: List[bytes] = []
            segments_trimmed: List[bytes] = []
            frames_all: List[str] = []
            seqs_all: List[int] = []
            for item in rows_h:
                frame_v = str(item.get("frame", "") or "")
                frames_all.append(frame_v)
                seq = int(item.get("seq", 0) or 0)
                payload = bytes(item.get("payload", b"") or b"")
                seqs_all.append(seq)
                if len(payload) <= 4:
                    dropped_small += 1
                    continue
                dkey = (seq, payload)
                if dkey in dedup_seen:
                    dropped_dup += 1
                    continue
                dedup_seen.add(dkey)
                if payload and payload[0] == 0x95:
                    payload = payload[1:]
                    marker_removed += 1
                if not payload:
                    continue
                kept += 1
                segments_raw.append(payload)
                segments_trimmed.append(payload[:-2] if len(payload) > 2 else b"")

            stream_raw = b"".join(segments_raw)
            stream_trimmed = b"".join([x for x in segments_trimmed if x])
            stream_item: Dict[str, Any] = {
                "src": src_h,
                "dst": dst_h,
                "op": int(op_h),
                "channel": int(ch_h),
                "field": field_h,
                "packet_count": len(rows_h),
                "segment_count": kept,
                "dropped_small_payload_count": dropped_small,
                "dropped_duplicate_count": dropped_dup,
                "marker_removed_count": marker_removed,
                "reassembly_order": "frame_order_first_seen",
                "frame_range": [frames_all[0] if frames_all else "", frames_all[-1] if frames_all else ""],
                "seq_range": [min(seqs_all) if seqs_all else 0, max(seqs_all) if seqs_all else 0],
                "stream_bytes_strip95": len(stream_raw),
                "stream_bytes_strip95_drop2": len(stream_trimmed),
                "printable_hits": [],
                "carved_files": [],
            }
            for run in extract_printable_runs(stream_trimmed, min_len=8, max_items=20):
                if re.search(r"(?i)(flag|dnscat|/tmp/|command|good luck)", run):
                    stream_item["printable_hits"].append(short(run, 260))
            row_ref = {
                "frame.number": str(rows_h[0].get("frame", "") if rows_h else ""),
                "frame.time_epoch": str(rows_h[0].get("time_epoch", "") if rows_h else ""),
                "ip.src": src_h,
                "ip.dst": dst_h,
            }
            variant_items: List[Tuple[str, bytes]] = []
            if stream_raw:
                variant_items.append(("strip95", stream_raw))
            if stream_trimmed:
                variant_items.append(("strip95_drop2", stream_trimmed))
            for variant_name, blob_stream in variant_items:
                for hit in carve_png_candidates_from_stream(blob_stream, max_hits=6):
                    sha1 = str(hit.get("sha1", "") or "")
                    data = bytes(hit.get("data", b"") or b"")
                    if not sha1 or not data:
                        continue
                    if sha1 in carved_sha_seen:
                        continue
                    carved_sha_seen.add(sha1)
                    file_idx = len(dns_hex_carved_files) + 1
                    out_file = dns_hex_payload_dir / f"dns_hex_op{int(op_h):02x}_ch{int(ch_h):02x}_{variant_name}_{file_idx:03d}.png"
                    try:
                        out_file.write_bytes(data)
                    except Exception:
                        continue
                    carved_row = {
                        "file": str(out_file),
                        "ext": "png",
                        "size": len(data),
                        "sha1": sha1,
                        "offset": int(hit.get("offset", 0) or 0),
                        "variant": variant_name,
                        "src": src_h,
                        "dst": dst_h,
                        "op": int(op_h),
                        "channel": int(ch_h),
                        "field": field_h,
                        "frame_range": stream_item.get("frame_range", ["", ""]),
                    }
                    stream_item["carved_files"].append(carved_row)
                    dns_hex_carved_files.append(carved_row)
                    add_event(
                        row_ref,
                        "dns",
                        "dns_hex_tunnel_carved_file",
                        f"DNS hex tunnel carved PNG ({variant_name}) sha1={sha1[:16]} file={out_file.name}",
                        "high",
                        "Command and Control / Exfiltration",
                    )
                    ocr_rows = ocr_flag_candidates_from_png(out_file, dns_hex_ocr_tmp)
                    for oc in ocr_rows:
                        val = clean_text(str(oc.get("value", "") or "")).strip()
                        if not val:
                            continue
                        cand_item = {
                            "file": str(out_file),
                            "sha1": sha1,
                            "value": val,
                            "confidence": str(oc.get("confidence", "medium") or "medium"),
                            "note": str(oc.get("note", "") or ""),
                            "ocr_variant": str(oc.get("ocr_variant", "") or ""),
                            "ocr_text": str(oc.get("ocr_text", "") or ""),
                            "frame": row_ref.get("frame.number", ""),
                            "src": src_h,
                            "dst": dst_h,
                            "op": int(op_h),
                            "channel": int(ch_h),
                            "variant": variant_name,
                        }
                        dns_hex_ocr_candidates.append(cand_item)
                        skey = (val.lower(), sha1)
                        if skey in dns_hex_flag_seen:
                            continue
                        dns_hex_flag_seen.add(skey)
                        dns_hex_flag_candidates.append(cand_item)
                        added = add_secret_record(
                            "flag",
                            val,
                            "dns_hex_tunnel_ocr",
                            row_ref,
                            context=f"dns_hex op={int(op_h):02x} channel={int(ch_h):02x} file={out_file.name} ocr={oc.get('ocr_variant', '')}",
                            confidence=str(oc.get("confidence", "medium") or "medium"),
                            note=str(oc.get("note", "") or ""),
                        )
                        m_plain = re.fullmatch(r"(?i)flag[:=]([0-9a-f]{8,64})", val)
                        if m_plain:
                            add_secret_record(
                                "flag",
                                f"flag{{{m_plain.group(1).lower()}}}",
                                "dns_hex_tunnel_ocr_wrapped",
                                row_ref,
                                context=f"dns_hex wrapped from {val}",
                                confidence="medium",
                                note="wrapped_from_FLAG_prefix",
                            )
                        if added:
                            add_text("dns_hex_tunnel_ocr", row_ref, f"{val} | file={out_file.name} | ocr={oc.get('ocr_variant', '')}")
                            if dns_hex_event_count < 40:
                                dns_hex_event_count += 1
                                add_event(
                                    row_ref,
                                    "dns",
                                    "dns_hex_tunnel_flag_candidate",
                                    f"DNS hex tunnel OCR flag candidate: {val} ({out_file.name})",
                                    "high" if str(oc.get("confidence", "medium") or "medium") == "high" else "medium",
                                    "Command and Control / Exfiltration",
                                )
            dns_hex_streams.append(stream_item)

    dns_hex_streams.sort(
        key=lambda x: (
            len(x.get("carved_files", [])),
            int(x.get("stream_bytes_strip95_drop2", 0) or 0),
            int(x.get("stream_bytes_strip95", 0) or 0),
        ),
        reverse=True,
    )
    modules["dns_hex_tunnel"] = {
        "packet_count": len(dns_hex_packets),
        "fdf5_packet_count": len(fdf5_packets),
        "stream_count": len(dns_hex_streams),
        "carved_file_count": len(dns_hex_carved_files),
        "ocr_candidate_count": len(dns_hex_ocr_candidates),
        "flag_candidate_count": len(dns_hex_flag_candidates),
        "streams": dns_hex_streams[:200],
        "carved_files": dns_hex_carved_files[:200],
        "ocr_candidates": dns_hex_ocr_candidates[:240],
        "flag_candidates": dns_hex_flag_candidates[:240],
        "payload_dir": str((out_dir / "objects" / "dns_hex_tunnel").resolve()) if fdf5_packets else "",
    }

    update_progress(3, progress_steps, "Scanning TLS")
    # TLS
    tls = scan_module(
        "tls",
        "tls",
        [
            "frame.number",
            "frame.time_epoch",
            "ip.src",
            "ip.dst",
            "tcp.stream",
            "tls.handshake.extensions_server_name",
            "tls.handshake.ja3_full",
            "tls.record.content_type",
            "tls.app_data_proto",
            "tls.app_data",
        ],
    )
    sni_c = Counter()
    ja3_c = Counter()
    tls_content_type = Counter()
    tls_app_proto = Counter()
    tls_decoded_samples: List[Dict[str, Any]] = []
    tls_cert_exports: List[Dict[str, Any]] = []
    tls_cert_sha256_seen = set()
    for r in tls["rows"]:
        sni = first_agg(r.get("tls.handshake.extensions_server_name", ""))
        if sni:
            sni_c[sni.lower()] += 1
            add_text("tls_sni", r, sni)
        ja3 = first_agg(r.get("tls.handshake.ja3_full", ""))
        if ja3:
            ja3_c[ja3] += 1
        ct = first_agg(r.get("tls.record.content_type", ""))
        if ct:
            tls_content_type[ct] += 1
        ap = first_agg(r.get("tls.app_data_proto", ""))
        if ap:
            tls_app_proto[ap] += 1
        decoded = " ".join(decode_payload(r.get("tls.app_data", "")))
        if decoded:
            add_text("tls_app_data", r, decoded)
            if re.search(r"(?i)(http|get|post|host:|cookie:|ssh|smtp|imap|mysql|cmd|powershell|flag|secret)", decoded):
                add_event(r, "tls", "tls_app_data_preview", f"TLS application data preview: {clean_text(decoded)}", "medium", "Command and Control / Collection")
            if len(tls_decoded_samples) < 200:
                tls_decoded_samples.append(
                    {
                        "frame": first_agg(r.get("frame.number", "")),
                        "src": first_agg(r.get("ip.src", "")),
                        "dst": first_agg(r.get("ip.dst", "")),
                        "stream": first_agg(r.get("tcp.stream", "")),
                        "app_proto": ap,
                        "sample": short(decoded, 260),
                    }
                )
    tls_cert = scan_module(
        "tls_cert",
        "tls.handshake.certificate",
        [
            "frame.number",
            "frame.time_epoch",
            "ip.src",
            "ip.dst",
            "tcp.stream",
            "tls.handshake.certificate",
            "tls.handshake.type",
            "tls.record.version",
            "tls.handshake.ciphersuite",
        ],
    )
    cert_dir = out_dir / "tls_certs"
    ensure_dir(cert_dir)
    for r in tls_cert["rows"]:
        cert_hex = first_agg(r.get("tls.handshake.certificate", ""))
        if not looks_like_der_cert_hex(cert_hex):
            continue
        try:
            cert_bytes = bytes.fromhex(cert_hex)
        except Exception:
            continue
        sha256 = hashlib.sha256(cert_bytes).hexdigest()
        if sha256 in tls_cert_sha256_seen:
            continue
        tls_cert_sha256_seen.add(sha256)
        out_file = cert_dir / f"{sha256[:32]}.der"
        try:
            out_file.write_bytes(cert_bytes)
        except Exception:
            continue
        tls_cert_exports.append(
            {
                "frame": first_agg(r.get("frame.number", "")),
                "time": render_time(as_float(first_agg(r.get("frame.time_epoch", "")))),
                "src": first_agg(r.get("ip.src", "")),
                "dst": first_agg(r.get("ip.dst", "")),
                "stream": first_agg(r.get("tcp.stream", "")),
                "sha256": sha256,
                "path": str(out_file),
                "der_hex_prefix": cert_hex[:64],
                "bytes": len(cert_bytes),
            }
        )
    modules["tls"] = {
        "total_rows": len(tls["rows"]),
        "missing_fields": tls["missing_fields"],
        "top_sni": sni_c.most_common(40),
        "top_ja3": ja3_c.most_common(40),
        "content_type": tls_content_type.most_common(20),
        "app_data_proto": tls_app_proto.most_common(40),
        "decrypted_samples": tls_decoded_samples[:120],
        "certificate_count": len(tls_cert_exports),
        "certificates": tls_cert_exports[:40],
    }

    # TLS decrypted application protocol mapping from frame.protocols chain
    tls_chain = scan_module("tls_chain", "tls", ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "tcp.stream", "frame.protocols"])
    tls_dec_app = Counter()
    tls_chain_samples: List[Dict[str, Any]] = []
    app_cands = {"http", "http2", "websocket", "smtp", "imap", "pop", "mysql", "ftp", "ldap", "mqtt", "smb", "smb2", "dcerpc"}
    for r in tls_chain["rows"]:
        chain = first_agg(r.get("frame.protocols", ""))
        if not chain:
            continue
        parts = [x.strip().lower() for x in chain.split(":") if x.strip()]
        if "tls" not in parts and "ssl" not in parts:
            continue
        for p in parts:
            if p in app_cands:
                tls_dec_app[p] += 1
                if len(tls_chain_samples) < 200:
                    tls_chain_samples.append(
                        {
                            "frame": first_agg(r.get("frame.number", "")),
                            "stream": first_agg(r.get("tcp.stream", "")),
                            "src": first_agg(r.get("ip.src", "")),
                            "dst": first_agg(r.get("ip.dst", "")),
                            "app_proto": p,
                            "chain": short(chain, 180),
                        }
                    )
    modules["tls_decrypt"] = {
        "total_rows": len(tls_chain["rows"]),
        "missing_fields": tls_chain["missing_fields"],
        "decrypted_app_protocols": tls_dec_app.most_common(40),
        "samples": tls_chain_samples[:120],
    }

    rdp_tls = scan_module(
        "rdp_tls",
        "tcp.port == 3389 || tls || rdp || tpkt || cotp",
        [
            "frame.number",
            "frame.time_epoch",
            "ip.src",
            "ip.dst",
            "tcp.stream",
            "tcp.srcport",
            "tcp.dstport",
            "frame.protocols",
            "tls.record.version",
            "tls.handshake.type",
            "tls.handshake.ciphersuite",
            "tls.app_data_proto",
        ],
    )
    rdp_tls_rows = rdp_tls["rows"]
    rdp_tls_streams = Counter()
    rdp_tls_versions = Counter()
    rdp_tls_ciphers = Counter()
    rdp_tls_app_protos = Counter()
    rdp_tls_plain_rdp_frames = 0
    rdp_tls_tls_frames = 0
    rdp_tls_udp_3390_present = False
    rdp_tls_samples: List[Dict[str, Any]] = []
    for r in rdp_tls_rows:
        stream = first_agg(r.get("tcp.stream", ""))
        if stream:
            rdp_tls_streams[stream] += 1
        ver = first_agg(r.get("tls.record.version", ""))
        if ver:
            rdp_tls_versions[ver] += 1
        cs = first_agg(r.get("tls.handshake.ciphersuite", ""))
        if cs:
            rdp_tls_ciphers[cs] += 1
        ap = first_agg(r.get("tls.app_data_proto", ""))
        if ap:
            rdp_tls_app_protos[ap] += 1
        src_port = first_agg(r.get("tcp.srcport", ""))
        dst_port = first_agg(r.get("tcp.dstport", ""))
        chain = first_agg(r.get("frame.protocols", "")).lower()
        if "rdp" in chain and "tls" not in chain:
            rdp_tls_plain_rdp_frames += 1
        if "tls" in chain or ver or ap:
            rdp_tls_tls_frames += 1
        if src_port == "3390" or dst_port == "3390":
            rdp_tls_udp_3390_present = True
        if len(rdp_tls_samples) < 80:
            rdp_tls_samples.append(
                {
                    "frame": first_agg(r.get("frame.number", "")),
                    "time": render_time(as_float(first_agg(r.get("frame.time_epoch", "")))),
                    "src": first_agg(r.get("ip.src", "")),
                    "src_port": src_port,
                    "dst": first_agg(r.get("ip.dst", "")),
                    "dst_port": dst_port,
                    "stream": stream,
                    "protocols": short(first_agg(r.get("frame.protocols", "")), 180),
                    "tls_version": ver,
                    "handshake_type": first_agg(r.get("tls.handshake.type", "")),
                    "cipher": cs,
                    "app_proto": ap,
                }
            )
    rdp_tls_has_keylog = bool(getattr(args, "tls_keylog", None))
    rdp_tls_has_privkey = bool(getattr(args, "tls_key", None))
    rdp_tls_can_decrypt = bool(rdp_tls_has_keylog or rdp_tls_has_privkey)
    rdp_tls_summary = (
        "RDP starts in cleartext for 2 frames and then upgrades into TLS on 3389; current capture contains server certificate(s) but no TLS session secrets."
        if rdp_tls_tls_frames
        else "No TLS-wrapped RDP session detected."
    )
    modules["rdp_tls"] = {
        "total_rows": len(rdp_tls_rows),
        "missing_fields": rdp_tls.get("missing_fields", []),
        "stream_count": len(rdp_tls_streams),
        "top_streams": rdp_tls_streams.most_common(20),
        "plain_rdp_frames": rdp_tls_plain_rdp_frames,
        "tls_frames": rdp_tls_tls_frames,
        "tls_versions": rdp_tls_versions.most_common(20),
        "cipher_suites": rdp_tls_ciphers.most_common(20),
        "app_protocols": rdp_tls_app_protos.most_common(20),
        "certificate_count": len(tls_cert_exports),
        "certificate_files": tls_cert_exports[:40],
        "has_tls_keylog": rdp_tls_has_keylog,
        "has_tls_private_key_hint": rdp_tls_has_privkey,
        "can_attempt_tls_decrypt": rdp_tls_can_decrypt,
        "rdpudp_3390_seen": rdp_tls_udp_3390_present,
        "summary": rdp_tls_summary,
        "decryption_blocker": (
            ""
            if rdp_tls_can_decrypt
            else "No SSLKEYLOGFILE or server private key was provided. The .cer/.der certificate alone cannot decrypt TLS application data."
        ),
        "samples": rdp_tls_samples[:80],
    }
    if rdp_tls_tls_frames:
        add_event(
            {"frame.number": "", "frame.time_epoch": "", "ip.src": "", "ip.dst": ""},
            "rdp",
            "rdp_over_tls_detected",
            "RDP session upgraded into TLS on TCP/3389; plaintext RDP parsing stops after the initial handshake.",
            "medium",
            "Command and Control / Lateral Movement",
        )
        if tls_cert_exports:
            add_event(
                {"frame.number": "", "frame.time_epoch": "", "ip.src": "", "ip.dst": ""},
                "tls",
                "tls_rdp_server_certificate",
                f"Exported {len(tls_cert_exports)} TLS certificate(s) from the RDP handshake into tls_certs/ for DER analysis.",
                "medium",
                "Credential Access / Discovery",
            )
        if not rdp_tls_can_decrypt:
            add_event(
                {"frame.number": "", "frame.time_epoch": "", "ip.src": "", "ip.dst": ""},
                "rdp",
                "rdp_tls_decrypt_blocked",
                "RDP payload remains TLS-encrypted. Decryption requires SSLKEYLOGFILE secrets or a matching private key, not just the server certificate.",
                "high",
                "Impact / Collection",
            )

    update_progress(4, progress_steps, "Scanning SMB/RDP/WinRM")
    # FTP
    ftp = scan_module(
        "ftp",
        "ftp || ftp-data",
        ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "tcp.stream", "ftp.request.command", "ftp.request.arg", "ftp.response.code", "ftp.response.arg"],
    )
    ftp_c = Counter()
    for r in ftp["rows"]:
        cmd = first_agg(r.get("ftp.request.command", ""))
        arg = first_agg(r.get("ftp.request.arg", ""))
        if cmd:
            ftp_c[cmd] += 1
            add_text("ftp_cmd", r, f"{cmd} {arg}".strip())
            if cmd.upper() in {"USER", "PASS", "STOR", "RETR"}:
                add_event(r, "ftp", "ftp_sensitive_action", f"FTP {cmd} {clean_text(arg)}", "medium", "Credential Access / Exfiltration")
    modules["ftp"] = {"total_rows": len(ftp["rows"]), "missing_fields": ftp["missing_fields"], "top_commands": ftp_c.most_common(30)}

    # SMB
    smb = scan_module(
        "smb",
        "smb || smb2 || ntlmssp",
        [
            "frame.number",
            "frame.time_epoch",
            "ip.src",
            "ip.dst",
            "tcp.stream",
            "smb2.filename",
            "ntlmssp.messagetype",
            "ntlmssp.negotiateflags",
            "ntlmssp.negotiate.domain",
            "ntlmssp.negotiate.callingworkstation",
            "ntlmssp.challenge.target_name",
            "ntlmssp.auth.username",
            "ntlmssp.auth.domain",
            "ntlmssp.auth.hostname",
            "ntlmssp.ntlmv2_response",
            "ntlmssp.ntlmv2_response.ntproofstr",
            "ntlmssp.ntlmserverchallenge",
            "ntlmssp.auth.sesskey",
            "ntlmssp.auth.ntresponse",
            "ntlmssp.auth.lmresponse",
            "ntlmssp.ntchallengeresponse",
            "ntlmssp.lmchallengeresponse",
            "ntlmssp.string.length",
            "ntlmssp.string.offset",
            "ntlmssp.blob.length",
            "ntlmssp.blob.offset",
            "ntlmssp.challenge.target_info.nb_computer_name",
            "ntlmssp.challenge.target_info.nb_domain_name",
            "ntlmssp.challenge.target_info.dns_computer_name",
            "ntlmssp.challenge.target_info.dns_domain_name",
            "ntlmssp.challenge.target_info.dns_tree_name",
            "ntlmssp.ntlmv2_response.nb_computer_name",
            "ntlmssp.ntlmv2_response.nb_domain_name",
            "ntlmssp.ntlmv2_response.dns_computer_name",
            "ntlmssp.ntlmv2_response.dns_domain_name",
            "ntlmssp.ntlmv2_response.dns_tree_name",
        ],
    )
    fn_c = Counter()
    user_c = Counter()
    ntlm_msg_type_c = Counter()
    ntlm_server_challenges: List[Dict[str, Any]] = []
    ntlm_type1_samples: List[Dict[str, Any]] = []
    ntlm_type2_samples: List[Dict[str, Any]] = []
    ntlm_type3_details: List[Dict[str, Any]] = []
    ntlm_domain_hint_c = Counter()
    smb_keyword_hits: List[Dict[str, Any]] = []
    smb_keyword_seen = set()
    smb_trace_lines: List[str] = []
    trace_max_lines = 2400

    def add_smb_trace(line: str) -> None:
        if len(smb_trace_lines) < trace_max_lines:
            smb_trace_lines.append(line)

    ntlm_hashes: List[Dict[str, Any]] = []
    ntlm_auth_samples: List[Dict[str, Any]] = []
    last_ntlm_challenge_by_stream: Dict[str, str] = {}
    last_ntlm_challenge_by_endpoints: Dict[Tuple[str, str], str] = {}
    for r in smb["rows"]:
        frame = first_agg(r.get("frame.number", ""))
        epoch = as_float(first_agg(r.get("frame.time_epoch", "")))
        src = first_agg(r.get("ip.src", ""))
        dst = first_agg(r.get("ip.dst", ""))
        stream = first_agg(r.get("tcp.stream", ""))
        msg_type = parse_ntlm_msg_type(first_agg(r.get("ntlmssp.messagetype", "")))
        nego_flags_raw = first_agg(r.get("ntlmssp.negotiateflags", ""))
        nego_flags_vals = parse_int_tokens(nego_flags_raw)
        nego_flags = int(nego_flags_vals[0]) if nego_flags_vals else 0
        if msg_type:
            ntlm_msg_type_c[msg_type] += 1
        fn = first_agg(r.get("smb2.filename", ""))
        if fn:
            fn_c[fn] += 1
            add_text("smb_filename", r, fn)
            if re.search(r"(?i)(password|secret|key|flag|sam|ntds|lsass|mimikatz|\.zip$|\.7z$|\.rar$)", fn):
                add_event(r, "smb", "smb_sensitive_file", f"SMB file access: {clean_text(fn)}", "high", "Collection / Credential Access")
        usr = first_agg(r.get("ntlmssp.auth.username", ""))
        dom = first_agg(r.get("ntlmssp.auth.domain", ""))
        host = first_agg(r.get("ntlmssp.auth.hostname", ""))
        nego_dom = first_agg(r.get("ntlmssp.negotiate.domain", ""))
        nego_host = first_agg(r.get("ntlmssp.negotiate.callingworkstation", ""))
        target_name = first_agg(r.get("ntlmssp.challenge.target_name", ""))
        if usr:
            user = f"{dom}\\{usr}" if dom else usr
            user_c[user] += 1
            add_text("smb_user", r, user)
            add_event(r, "smb", "ntlm_auth_seen", f"NTLM auth observed for {usr}", "medium", "Lateral Movement")
        for field in (
            "ntlmssp.challenge.target_info.nb_computer_name",
            "ntlmssp.challenge.target_info.nb_domain_name",
            "ntlmssp.challenge.target_info.dns_computer_name",
            "ntlmssp.challenge.target_info.dns_domain_name",
            "ntlmssp.challenge.target_info.dns_tree_name",
            "ntlmssp.ntlmv2_response.nb_computer_name",
            "ntlmssp.ntlmv2_response.nb_domain_name",
            "ntlmssp.ntlmv2_response.dns_computer_name",
            "ntlmssp.ntlmv2_response.dns_domain_name",
            "ntlmssp.ntlmv2_response.dns_tree_name",
        ):
            for x in split_agg(r.get(field, "")):
                xx = clean_text(x)
                if xx:
                    ntlm_domain_hint_c[xx] += 1
                    add_text("smb_ntlm_domain_hint", r, xx)
        ch = first_agg(r.get("ntlmssp.ntlmserverchallenge", ""))
        ntlm = first_agg(r.get("ntlmssp.ntlmv2_response", ""))
        ntproof = first_agg(r.get("ntlmssp.ntlmv2_response.ntproofstr", ""))
        nt_resp = first_agg(r.get("ntlmssp.auth.ntresponse", ""))
        lm_resp = first_agg(r.get("ntlmssp.auth.lmresponse", ""))
        nt_ch_resp = first_agg(r.get("ntlmssp.ntchallengeresponse", ""))
        lm_ch_resp = first_agg(r.get("ntlmssp.lmchallengeresponse", ""))
        sess_key = first_agg(r.get("ntlmssp.auth.sesskey", ""))
        str_lens = parse_int_tokens(first_agg(r.get("ntlmssp.string.length", "")))
        str_offs = parse_int_tokens(first_agg(r.get("ntlmssp.string.offset", "")))
        blob_lens = parse_int_tokens(first_agg(r.get("ntlmssp.blob.length", "")))
        blob_offs = parse_int_tokens(first_agg(r.get("ntlmssp.blob.offset", "")))

        if msg_type == 1 and len(ntlm_type1_samples) < 120:
            ntlm_type1_samples.append(
                {
                    "frame": frame,
                    "time": render_time(epoch),
                    "src": src,
                    "dst": dst,
                    "stream": stream,
                    "domain": nego_dom,
                    "workstation": nego_host,
                }
            )
            add_smb_trace(f"Found NTLMSSP Message Type 1 : Negotiate  * Frame {frame}")
            if nego_dom:
                add_smb_trace(f"* Domain : {nego_dom}")
            if nego_host:
                add_smb_trace(f"* Workstation : {nego_host}")

        if ch and is_hex(ch):
            if stream:
                last_ntlm_challenge_by_stream[stream] = ch
            ep_key = _endpoint_key(src, dst)
            if ep_key != ("", ""):
                last_ntlm_challenge_by_endpoints[ep_key] = ch
            if len(ntlm_server_challenges) < 180:
                ntlm_server_challenges.append(
                    {
                        "frame": frame,
                        "time": render_time(epoch),
                        "src": src,
                        "dst": dst,
                        "stream": stream,
                        "challenge": ch,
                    }
                )
            if msg_type == 2 and len(ntlm_type2_samples) < 120:
                ntlm_type2_samples.append(
                    {
                        "frame": frame,
                        "time": render_time(epoch),
                        "src": src,
                        "dst": dst,
                        "stream": stream,
                        "challenge": ch,
                        "target_name": target_name,
                    }
                )
                add_smb_trace(f"Found NTLMSSP Message Type 2 : Challenge  * Frame {frame}")
                add_smb_trace(f"* Server Challenge : {ch}")
                if target_name:
                    add_smb_trace(f"* Target Name : {target_name}")

        resolved_challenge = ch
        if not resolved_challenge:
            if stream:
                resolved_challenge = last_ntlm_challenge_by_stream.get(stream, "")
            if not resolved_challenge:
                resolved_challenge = last_ntlm_challenge_by_endpoints.get(_endpoint_key(src, dst), "")
        resp_cands = [
            ("ntlmssp.ntlmv2_response", ntlm),
            ("ntlmssp.ntchallengeresponse", nt_ch_resp),
            ("ntlmssp.auth.ntresponse", nt_resp),
            ("ntlmssp.lmchallengeresponse", lm_ch_resp),
            ("ntlmssp.auth.lmresponse", lm_resp),
        ]
        resp_field = ""
        resp = ""
        for f, v in resp_cands:
            vv = (v or "").strip()
            if vv:
                resp_field = f
                resp = vv
                break
        if msg_type == 3 and len(ntlm_type3_details) < 220:
            d_len = str_lens[0] if len(str_lens) > 0 else 0
            u_len = str_lens[1] if len(str_lens) > 1 else 0
            h_len = str_lens[2] if len(str_lens) > 2 else 0
            d_off = str_offs[0] if len(str_offs) > 0 else 0
            u_off = str_offs[1] if len(str_offs) > 1 else 0
            h_off = str_offs[2] if len(str_offs) > 2 else 0
            lm_len = blob_lens[0] if len(blob_lens) > 0 else 0
            nt_len = blob_lens[1] if len(blob_lens) > 1 else 0
            sk_len = blob_lens[2] if len(blob_lens) > 2 else 0
            lm_off = blob_offs[0] if len(blob_offs) > 0 else 0
            nt_off = blob_offs[1] if len(blob_offs) > 1 else 0
            sk_off = blob_offs[2] if len(blob_offs) > 2 else 0
            ntlm_type3_details.append(
                {
                    "frame": frame,
                    "time": render_time(epoch),
                    "src": src,
                    "dst": dst,
                    "stream": stream,
                    "domain": dom,
                    "username": usr,
                    "hostname": host,
                    "domain_length": d_len,
                    "domain_offset": d_off,
                    "username_length": u_len,
                    "username_offset": u_off,
                    "workstation_length": h_len,
                    "workstation_offset": h_off,
                    "lm_length": lm_len,
                    "lm_offset": lm_off,
                    "ntlm_length": nt_len,
                    "ntlm_offset": nt_off,
                    "session_key_length": sk_len,
                    "session_key_offset": sk_off,
                    "negotiate_flags": f"0x{nego_flags:08x}" if nego_flags else "",
                    "challenge": resolved_challenge,
                    "response_field": resp_field,
                    "ntproofstr": ntproof,
                    "response": resp,
                    "session_key": sess_key,
                }
            )
            add_smb_trace(f"Found NTLMSSP Message Type 3 : Authenticate  * Frame {frame}")
            add_smb_trace(f"* Domain           : {dom} (len={d_len}, offset={d_off})")
            add_smb_trace(f"* Username         : {usr} (len={u_len}, offset={u_off})")
            add_smb_trace(f"* Workstation      : {host} (len={h_len}, offset={h_off})")
            add_smb_trace(f"* LM length/offset : {lm_len}/{lm_off}")
            add_smb_trace(f"* NT length/offset : {nt_len}/{nt_off}")
            if resolved_challenge:
                add_smb_trace(f"* Server Challenge : {resolved_challenge}")
            if ntproof:
                add_smb_trace(f"* NTProofStr       : {ntproof}")
            if resp:
                add_smb_trace(f"* NTLMv2 Response  : {short(resp, 220)}")
            add_smb_trace("")
        if usr or ch or resp or host or sess_key:
            if len(ntlm_auth_samples) < 300:
                ntlm_auth_samples.append(
                    {
                        "frame": frame,
                        "time": render_time(epoch),
                        "src": src,
                        "dst": dst,
                        "stream": stream,
                        "username": usr,
                        "domain": dom,
                        "hostname": host,
                        "challenge": resolved_challenge,
                        "response_field": resp_field,
                        "response": short(resp, 220),
                        "session_key": short(sess_key, 100),
                        "negotiate_flags": f"0x{nego_flags:08x}" if nego_flags else "",
                    }
                )
        smb_text_for_hit = " | ".join(
            [
                fn,
                usr,
                dom,
                host,
                nego_dom,
                nego_host,
                target_name,
                ntproof,
                short(resp, 200),
            ]
        ).lower()
        for kw in ("flag", "key", "sec", "token", "pass", "pwd", "secret", "admin", "ctf", "rlx", "pgs"):
            if kw not in smb_text_for_hit:
                continue
            kh = (kw, frame, src, dst, stream)
            if kh in smb_keyword_seen:
                continue
            smb_keyword_seen.add(kh)
            smb_keyword_hits.append(
                {
                    "frame": frame,
                    "time": render_time(epoch),
                    "src": src,
                    "dst": dst,
                    "stream": stream,
                    "keyword": kw,
                    "context": short(" | ".join([fn, usr, dom, host, target_name, resp]), 260),
                }
            )
            if len(smb_keyword_hits) >= 240:
                break
        if resp:
            add_text("smb_ntlm", r, resp)
        if sess_key:
            add_text("smb_ntlm_sesskey", r, sess_key)
        if resolved_challenge and usr and resp and is_hex(resolved_challenge) and is_hex(resp) and len(ntlm_hashes) < 300:
            hashcat_5600 = ""
            if resp_field == "ntlmssp.ntlmv2_response":
                hashcat_5600 = build_hashcat_ntlmv2_5600(usr, dom, resolved_challenge, resp)
            hashcat_raw = f"{usr}::{dom}:{resolved_challenge}:{resp}"
            ntlm_hashes.append(
                {
                    "frame": frame,
                    "src": src,
                    "dst": dst,
                    "stream": stream,
                    "username": usr,
                    "domain": dom,
                    "hostname": host,
                    "challenge": resolved_challenge,
                    "response": resp,
                    "response_field": resp_field,
                    "session_key": sess_key,
                    "negotiate_flags": f"0x{nego_flags:08x}" if nego_flags else "",
                    "hashcat_ntlmv2": hashcat_5600 or hashcat_raw,
                    "hashcat_ntlmv2_5600": hashcat_5600,
                    "hashcat_ntlmv2_raw": hashcat_raw,
                }
            )
            add_event(r, "ntlmssp", "ntlm_hash_extracted", f"NTLM challenge/response extracted for {usr}", "high", "Credential Access")
        if sess_key:
            add_event(r, "ntlmssp", "ntlm_session_key_seen", f"NTLM session key material seen for {usr or 'unknown-user'}", "medium", "Credential Access")
    modules["smb"] = {
        "total_rows": len(smb["rows"]),
        "missing_fields": smb["missing_fields"],
        "top_filenames": fn_c.most_common(40),
        "top_users": user_c.most_common(40),
        "ntlm_message_types": ntlm_msg_type_c.most_common(10),
        "ntlm_server_challenges": ntlm_server_challenges[:120],
        "ntlm_type1_samples": ntlm_type1_samples[:80],
        "ntlm_type2_samples": ntlm_type2_samples[:80],
        "ntlm_type3_samples": ntlm_type3_details[:120],
        "recognized_domain_hints": ntlm_domain_hint_c.most_common(80),
        "keyword_hits": smb_keyword_hits[:120],
    }
    modules["ntlm_hash"] = {"total": len(ntlm_hashes), "samples": ntlm_hashes[:120]}

    if smb_trace_lines:
        try:
            (out_dir / "smb_ntlm_trace.txt").write_text("\n".join(smb_trace_lines) + "\n", encoding="utf-8")
        except Exception:
            pass

    # SMB decryption-oriented traffic analysis and payload carving
    smb_dec = scan_module(
        "smb_decrypt",
        "smb || smb2",
        [
            "frame.number",
            "frame.time_epoch",
            "ip.src",
            "ip.dst",
            "tcp.stream",
            "smb2.header.transform.flags.encrypted",
            "smb2.header.transform.enc_data",
            "smb2.read_data",
            "smb2.write_data",
            "smb2.pipe.reassembled.data",
            "smb.file_data",
            "smb2.filename",
        ],
    )
    smb_encrypted_rows = 0
    smb_plain_rows = 0
    smb_payload_bytes = 0
    smb_payload_samples: List[Dict[str, Any]] = []
    smb_encrypted_streams = set()
    smb_payload_dir = out_dir / "smb_payloads"
    ensure_dir(smb_payload_dir)
    carved = 0
    max_carved = 800

    for r in smb_dec["rows"]:
        frame = first_agg(r.get("frame.number", "")) or "0"
        stream = first_agg(r.get("tcp.stream", "")) or "na"
        filename = first_agg(r.get("smb2.filename", ""))
        is_enc = first_agg(r.get("smb2.header.transform.flags.encrypted", ""))
        if is_enc in {"1", "true", "True"}:
            smb_encrypted_rows += 1
            smb_encrypted_streams.add(stream)
        payload_hexes: List[Tuple[str, str]] = []
        for label, field in (
            ("smb2_read", "smb2.read_data"),
            ("smb2_write", "smb2.write_data"),
            ("smb2_pipe", "smb2.pipe.reassembled.data"),
            ("smb_file", "smb.file_data"),
        ):
            for v in split_agg(r.get(field, "")):
                payload_hexes.append((label, v))
        if payload_hexes:
            smb_plain_rows += 1

        for label, hv in payload_hexes:
            raw = re.sub(r"[^0-9a-fA-F]", "", hv or "")
            if not raw or len(raw) < 2:
                continue
            if len(raw) % 2 == 1:
                raw = "0" + raw
            try:
                b = bytes.fromhex(raw)
            except Exception:
                continue
            if not b:
                continue
            smb_payload_bytes += len(b)
            txt = clean_text(b.decode("utf-8", errors="ignore"))
            if txt:
                add_text("smb_decrypted_text", r, txt)
                if re.search(r"(?i)(password|secret|token|flag|cmd|powershell|mimikatz)", txt):
                    add_event(r, "smb2", "smb_decrypted_sensitive", f"SMB decrypted sensitive text: {clean_text(txt)}", "high", "Collection / Credential Access")
            if len(smb_payload_samples) < 220:
                smb_payload_samples.append(
                    {
                        "frame": frame,
                        "stream": stream,
                        "src": first_agg(r.get("ip.src", "")),
                        "dst": first_agg(r.get("ip.dst", "")),
                        "kind": label,
                        "bytes": len(b),
                        "filename": filename,
                        "text_preview": short(txt, 220),
                    }
                )
            if carved < max_carved:
                carved += 1
                fn = smb_payload_dir / f"frame{frame}_stream{stream}_{label}_{carved:04d}.bin"
                try:
                    fn.write_bytes(b)
                except Exception:
                    pass

    if smb_encrypted_rows > 0 and smb_plain_rows == 0:
        used_ntlm_password = bool(getattr(args, "ntlm_password", None))
        hint = (
            "SMB encrypted traffic detected but no plaintext payload carved; "
            "provide valid NTLM password (GUI: NTLM password / CLI: --ntlm-password)."
        )
        if used_ntlm_password:
            hint = (
                "SMB encrypted traffic detected but still no plaintext payload carved; "
                "NTLM password may be incorrect, or capture lacks enough handshake/key material."
            )
        add_event(
            {"frame.number": "", "frame.time_epoch": "", "ip.src": "", "ip.dst": ""},
            "smb2",
            "smb_encrypted_not_decrypted",
            hint,
            "medium",
            "Collection",
        )

    modules["smb_decrypt"] = {
        "total_rows": len(smb_dec["rows"]),
        "missing_fields": smb_dec["missing_fields"],
        "encrypted_rows": smb_encrypted_rows,
        "encrypted_stream_count": len(smb_encrypted_streams),
        "encrypted_stream_samples": sorted([str(x) for x in smb_encrypted_streams])[:80],
        "plaintext_payload_rows": smb_plain_rows,
        "carved_payload_count": carved,
        "carved_payload_bytes": smb_payload_bytes,
        "payload_dir": str(smb_payload_dir),
        "decrypt_hint": hint if smb_encrypted_rows > 0 and smb_plain_rows == 0 else "",
        "samples": smb_payload_samples[:120],
    }

    update_progress(5, progress_steps, "Building attack timeline")
    # MQTT
    mqtt = scan_module("mqtt", "mqtt", ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "tcp.stream", "mqtt.topic", "mqtt.msg", "mqtt.clientid"])
    topic_c = Counter()
    for r in mqtt["rows"]:
        topic = first_agg(r.get("mqtt.topic", ""))
        if topic:
            topic_c[topic] += 1
            add_text("mqtt_topic", r, topic)
        for t in decode_payload(r.get("mqtt.msg", "")):
            add_text("mqtt_msg", r, t)
        cid = first_agg(r.get("mqtt.clientid", ""))
        if cid:
            add_text("mqtt_clientid", r, cid)
    modules["mqtt"] = {"total_rows": len(mqtt["rows"]), "missing_fields": mqtt["missing_fields"], "top_topics": topic_c.most_common(40)}

    # Modbus
    modbus = scan_module(
        "modbus",
        "modbus",
        [
            "frame.number",
            "frame.time_epoch",
            "ip.src",
            "ip.dst",
            "tcp.stream",
            "modbus.func_code",
            "modbus.reference_num",
            "modbus.word_cnt",
            "modbus.bit_cnt",
            "modbus.regval_uint16",
            "modbus.data",
            "modbus.exception_code",
        ],
    )
    fn_mod = Counter()
    ex_count = 0
    modbus_timeline: List[Dict[str, Any]] = []
    modbus_route_stats: Dict[Tuple[str, str, str], Dict[str, Any]] = defaultdict(
        lambda: {"count": 0, "writes": 0, "reads": 0, "functions": Counter()}
    )
    modbus_write_actions: List[Dict[str, Any]] = []
    modbus_ascii_candidates: List[Dict[str, Any]] = []
    register_write_history: Dict[Tuple[str, int], List[Dict[str, Any]]] = defaultdict(list)
    write_event_emitted = 0
    for r in modbus["rows"]:
        fc_raw = first_agg(r.get("modbus.func_code", ""))
        fc_num = parse_int_tokens(fc_raw)
        fc = fc_num[0] if fc_num else None
        fc_name = MODBUS_FC_NAME.get(fc, f"fc_{fc_raw or 'unknown'}")
        if fc_raw:
            fn_mod[fc_raw] += 1
        ex = first_agg(r.get("modbus.exception_code", ""))
        if ex:
            ex_count += 1
            add_event(r, "modbus", "modbus_exception", f"Modbus exception code {ex}", "high", "Impact / Discovery")
        for t in decode_payload(r.get("modbus.data", "")):
            add_text("modbus_data", r, t)

        src = first_agg(r.get("ip.src", ""))
        dst = first_agg(r.get("ip.dst", ""))
        stream = first_agg(r.get("tcp.stream", ""))
        frame = first_agg(r.get("frame.number", ""))
        epoch = as_float(first_agg(r.get("frame.time_epoch", "")))
        route = (src, dst, stream or "na")
        st = modbus_route_stats[route]
        st["count"] = int(st.get("count", 0)) + 1
        st["functions"][fc_name] += 1

        ref_vals = parse_number_list(first_agg(r.get("modbus.reference_num", "")))
        qty_vals = parse_number_list(first_agg(r.get("modbus.word_cnt", ""))) or parse_number_list(first_agg(r.get("modbus.bit_cnt", "")))
        reg_vals = parse_number_list(first_agg(r.get("modbus.regval_uint16", "")))
        data_vals = parse_number_list(first_agg(r.get("modbus.data", "")))
        vals = reg_vals or data_vals
        address = ref_vals[0] if ref_vals else None
        qty = qty_vals[0] if qty_vals else None
        is_write = bool(fc in MODBUS_WRITE_FC)
        is_request = bool(ref_vals or qty_vals)
        if is_write:
            st["writes"] = int(st.get("writes", 0)) + 1
        elif fc in {1, 2, 3, 4}:
            st["reads"] = int(st.get("reads", 0)) + 1

        if len(modbus_timeline) < 1200:
            modbus_timeline.append(
                {
                    "frame": frame,
                    "time": render_time(epoch),
                    "src": src,
                    "dst": dst,
                    "stream": stream,
                    "function": fc_name,
                    "function_code": fc if fc is not None else fc_raw,
                    "address": address if address is not None else "",
                    "quantity": qty if qty is not None else "",
                    "values": vals[:12],
                    "exception": ex,
                    "direction": "request" if is_request else "response_or_other",
                }
            )

        if is_write and is_request:
            write_item = {
                "frame": frame,
                "time_epoch": epoch if epoch is not None else 0.0,
                "time": render_time(epoch),
                "src": src,
                "dst": dst,
                "stream": stream,
                "function": fc_name,
                "function_code": fc if fc is not None else fc_raw,
                "address": address,
                "quantity": qty,
                "values": vals[:16],
            }
            modbus_write_actions.append(write_item)
            printable_text = _extract_printable_modbus_string(vals)
            if printable_text:
                write_item["ascii_preview"] = printable_text[:400]
                modbus_ascii_candidates.append(
                    {
                        "frame": frame,
                        "time": render_time(epoch),
                        "src": src,
                        "dst": dst,
                        "stream": stream,
                        "address": address,
                        "text": printable_text[:400],
                    }
                )
            if address is not None and vals:
                register_write_history[(dst, int(address))].append(write_item)
            if write_event_emitted < 120:
                add_event(
                    r,
                    "modbus",
                    "modbus_write_action",
                    f"Modbus write: {fc_name} addr={address if address is not None else '?'} values={short(str(vals[:8]), 100)}",
                    "high",
                    "Impact",
                )
                write_event_emitted += 1

    write_burst_alerts: List[Dict[str, Any]] = []
    write_by_pair: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
    for x in modbus_write_actions:
        write_by_pair[(x.get("src", ""), x.get("dst", ""))].append(x)
    for (src, dst), rows in write_by_pair.items():
        rows.sort(key=lambda x: (float(x.get("time_epoch", 0.0)), str(x.get("frame", ""))))
        left = 0
        for right in range(len(rows)):
            while left < right and float(rows[right].get("time_epoch", 0.0)) - float(rows[left].get("time_epoch", 0.0)) > 2.0:
                left += 1
            window_n = right - left + 1
            if window_n >= 3:
                burst = {
                    "src": src,
                    "dst": dst,
                    "count": window_n,
                    "first_frame": rows[left].get("frame", ""),
                    "last_frame": rows[right].get("frame", ""),
                    "first_time": rows[left].get("time", ""),
                    "last_time": rows[right].get("time", ""),
                }
                if not write_burst_alerts or burst["first_frame"] != write_burst_alerts[-1].get("first_frame"):
                    write_burst_alerts.append(burst)
                    add_event(
                        {
                            "frame.number": str(burst["first_frame"]),
                            "frame.time_epoch": "",
                            "ip.src": src,
                            "ip.dst": dst,
                        },
                        "modbus",
                        "modbus_write_burst",
                        f"Modbus write burst: {src}->{dst} count={window_n} in 2s",
                        "high",
                        "Impact",
                    )

    changed_registers: List[Dict[str, Any]] = []
    for (target, reg), writes in register_write_history.items():
        values = [int(v) for x in writes for v in x.get("values", []) if isinstance(v, int)]
        uniq_vals = sorted(set(values))
        if len(uniq_vals) <= 1:
            continue
        item = {
            "target": target,
            "register": reg,
            "write_count": len(writes),
            "unique_values": uniq_vals[:40],
            "first_frame": writes[0].get("frame", ""),
            "last_frame": writes[-1].get("frame", ""),
        }
        changed_registers.append(item)
        if len(changed_registers) <= 60:
            add_event(
                {
                    "frame.number": str(writes[0].get("frame", "")),
                    "frame.time_epoch": "",
                    "ip.src": str(writes[0].get("src", "")),
                    "ip.dst": str(writes[0].get("dst", "")),
                },
                "modbus",
                "modbus_setpoint_change",
                f"Modbus register changed repeatedly: target={target} reg={reg} values={short(str(uniq_vals[:12]), 120)}",
                "high",
                "Impact",
            )
    changed_registers.sort(key=lambda x: (x.get("write_count", 0), len(x.get("unique_values", []))), reverse=True)
    modbus_joined_text = ""
    if modbus_ascii_candidates:
        modbus_joined_text = "".join([str(x.get("text", "")) for x in modbus_ascii_candidates])[:2000]
    if not modbus_joined_text and changed_registers:
        merged_vals: List[int] = []
        for item in changed_registers[:20]:
            for v in item.get("unique_values", []) or []:
                try:
                    merged_vals.append(int(v))
                except Exception:
                    continue
        modbus_joined_text = _extract_printable_modbus_string(merged_vals)[:2000]

    modules["modbus"] = {
        "total_rows": len(modbus["rows"]),
        "missing_fields": modbus["missing_fields"],
        "function_codes": fn_mod.most_common(30),
        "exception_count": ex_count,
    }
    modules["modbus_semantic"] = {
        "total_rows": len(modbus["rows"]),
        "write_request_count": len(modbus_write_actions),
        "write_burst_alerts": len(write_burst_alerts),
        "changed_registers": len(changed_registers),
        "top_routes": [
            {
                "src": k[0],
                "dst": k[1],
                "stream": k[2],
                "count": int(v.get("count", 0)),
                "writes": int(v.get("writes", 0)),
                "reads": int(v.get("reads", 0)),
                "functions": v["functions"].most_common(10),
            }
            for k, v in sorted(
                modbus_route_stats.items(),
                key=lambda kv: (int(kv[1].get("writes", 0)), int(kv[1].get("count", 0))),
                reverse=True,
            )[:120]
        ],
        "write_samples": modbus_write_actions[:200],
        "ascii_candidates": modbus_ascii_candidates[:120],
        "ascii_joined": modbus_joined_text,
        "write_burst_samples": write_burst_alerts[:120],
        "changed_register_samples": changed_registers[:120],
        "timeline_samples": modbus_timeline[:600],
    }

    # RDP / terminal control traces
    rdp = scan_module(
        "rdp",
        "rdp || tpkt || t124",
        [
            "frame.number",
            "frame.time_epoch",
            "ip.src",
            "ip.dst",
            "tcp.stream",
            "rdp.cookie",
            "rdp.username",
            "rdp.domain",
            "rdp.client_name",
            "rdp.server_name",
            "rdp.fastpath.scancode.keycode",
            "rdp.fastpath.scancode.release",
            "rdp.fastpath.scancode.extended",
        ],
    )
    rdp_users = Counter()
    rdp_clients = Counter()
    rdp_key_events: List[Dict[str, Any]] = []
    rdp_raw_scancodes: List[int] = []
    for r in rdp["rows"]:
        user = first_agg(r.get("rdp.username", ""))
        dom = first_agg(r.get("rdp.domain", ""))
        if user:
            who = f"{dom}\\{user}" if dom else user
            rdp_users[who] += 1
            add_text("rdp_username", r, who)
            add_event(r, "rdp", "rdp_user_seen", f"RDP identity observed: {who}", "medium", "Lateral Movement")
        c = first_agg(r.get("rdp.client_name", ""))
        if c:
            rdp_clients[c] += 1
            add_text("rdp_client", r, c)
        cookie = first_agg(r.get("rdp.cookie", ""))
        if cookie:
            add_text("rdp_cookie", r, cookie)

        evs = expand_rdp_scancode_events(
            r.get("rdp.fastpath.scancode.keycode", ""),
            r.get("rdp.fastpath.scancode.release", ""),
            r.get("rdp.fastpath.scancode.extended", ""),
        )
        frame = first_agg(r.get("frame.number", ""))
        src = first_agg(r.get("ip.src", ""))
        dst = first_agg(r.get("ip.dst", ""))
        stream = first_agg(r.get("tcp.stream", ""))
        for ev in evs:
            x = {
                "frame": frame,
                "src": src,
                "dst": dst,
                "stream": stream,
                "code": ev["code"],
                "release": ev["release"],
                "extended": ev["extended"],
            }
            rdp_key_events.append(x)
            rdp_raw_scancodes.append(int(ev["code"]) & 0xFF)

    decoded_text, decoded_tokens = decode_rdp_scancode_events(rdp_key_events)
    dedup_codes: List[int] = []
    last_code: Optional[int] = None
    for code in rdp_raw_scancodes:
        if last_code is not None and code == last_code:
            continue
        dedup_codes.append(code)
        last_code = code
    dedup_events = [{"code": c, "release": False, "extended": False} for c in dedup_codes]
    dedup_text, dedup_tokens = decode_rdp_scancode_events(dedup_events)
    if not dedup_text and decoded_text:
        dedup_text = decoded_text
    dedup_key_names = [rdp_scancode_key_name(x) for x in dedup_codes]
    unshifted_text = decode_rdp_scancodes_unshifted(rdp_raw_scancodes)
    unshifted_dedup_text = decode_rdp_scancodes_unshifted(dedup_codes)
    typed_blob = dedup_text or decoded_text
    if typed_blob and len(text_blobs) < args.max_text_blobs:
        text_blobs.append(
            {
                "source": "rdp_typed",
                "frame": rdp_key_events[-1]["frame"] if rdp_key_events else "",
                "time_epoch": None,
                "src": rdp_key_events[-1]["src"] if rdp_key_events else "",
                "dst": rdp_key_events[-1]["dst"] if rdp_key_events else "",
                "stream": rdp_key_events[-1]["stream"] if rdp_key_events else "",
                "text": typed_blob[: args.max_text_chars],
            }
        )
    candidate_pool: List[str] = []
    for x in [decoded_text, dedup_text, unshifted_text, unshifted_dedup_text]:
        if x:
            candidate_pool.append(x)
    context_pw: List[str] = []
    for txt in candidate_pool:
        for c in extract_context_password_candidates(txt, limit=40):
            if c not in context_pw:
                context_pw.append(c)
    pw_like: List[str] = []
    for txt in candidate_pool:
        for c in extract_password_like_candidates(txt, limit=120):
            if c not in pw_like:
                pw_like.append(c)
    password_candidates = (context_pw + [x for x in pw_like if x not in context_pw])[:120]
    archive_password_candidates = [
        x for x in password_candidates if len(x) >= 8 and re.search(r"[A-Za-z]", x) and re.search(r"\d", x)
    ][:60]
    for cand in archive_password_candidates[:5]:
        add_event(
            {"frame.number": "", "frame.time_epoch": "", "ip.src": "", "ip.dst": ""},
            "rdp",
            "rdp_archive_password_candidate",
            f"RDP typed archive password candidate: {short(cand, 120)}",
            "high",
            "Credential Access / Collection",
        )
    modules["rdp"] = {
        "total_rows": len(rdp["rows"]),
        "missing_fields": rdp["missing_fields"],
        "top_users": rdp_users.most_common(40),
        "top_clients": rdp_clients.most_common(40),
        "typed_key_count": len(rdp_raw_scancodes),
        "typed_preview": (dedup_text or decoded_text)[:2000],
    }
    rdp_servers = Counter()
    rdp_streams = Counter()
    rdp_cookie_samples: List[Dict[str, Any]] = []
    for r in rdp["rows"]:
        svr = first_agg(r.get("rdp.server_name", ""))
        if svr:
            rdp_servers[svr] += 1
        st = first_agg(r.get("tcp.stream", ""))
        if st:
            rdp_streams[st] += 1
        cookie = first_agg(r.get("rdp.cookie", ""))
        if cookie and len(rdp_cookie_samples) < 100:
            rdp_cookie_samples.append(
                {
                    "frame": first_agg(r.get("frame.number", "")),
                    "time": render_time(as_float(first_agg(r.get("frame.time_epoch", "")))),
                    "src": first_agg(r.get("ip.src", "")),
                    "dst": first_agg(r.get("ip.dst", "")),
                    "stream": st,
                    "cookie": short(cookie, 200),
                }
            )
    typed_preview = (dedup_text or decoded_text)[:5000]
    typed_tokens = []
    typed_seen = set()
    for m in re.finditer(r"[A-Za-z0-9_@!#$%^&*().+-]{4,80}", typed_preview):
        tk = m.group(0)
        low = tk.lower()
        if low in typed_seen:
            continue
        typed_seen.add(low)
        typed_tokens.append(tk)
        if len(typed_tokens) >= 120:
            break
    credential_like = []
    for tk in typed_tokens:
        if re.search(r"(?i)(pass|pwd|admin|root|flag|secret|token|@)", tk):
            credential_like.append(tk)
            if len(credential_like) >= 60:
                break
    if credential_like:
        add_event(
            {"frame.number": "", "frame.time_epoch": "", "ip.src": "", "ip.dst": ""},
            "rdp",
            "rdp_typed_credential_like",
            f"RDP typed credential-like tokens detected: {short('; '.join(credential_like[:6]), 180)}",
            "high",
            "Credential Access",
        )
    modules["rdp_analysis"] = {
        "total_rows": len(rdp["rows"]),
        "top_users": rdp_users.most_common(40),
        "top_clients": rdp_clients.most_common(40),
        "top_servers": rdp_servers.most_common(40),
        "top_streams": rdp_streams.most_common(40),
        "typed_key_count": len(rdp_raw_scancodes),
        "typed_preview": typed_preview[:2000],
        "typed_tokens": typed_tokens[:120],
        "credential_like_tokens": credential_like[:60],
        "raw_scancode_count": len(rdp_raw_scancodes),
        "raw_scancode_preview": [f"0x{x:02x}" for x in rdp_raw_scancodes[:300]],
        "dedup_scancode_preview": [f"0x{x:02x}" for x in dedup_codes[:300]],
        "decoded_text": decoded_text[:4000],
        "decoded_text_dedup": dedup_text[:4000],
        "decoded_text_unshifted": unshifted_text[:4000],
        "decoded_text_unshifted_dedup": unshifted_dedup_text[:4000],
        "decoded_tokens_preview": dedup_tokens[:240] if dedup_tokens else decoded_tokens[:240],
        "dedup_key_names": dedup_key_names[:260],
        "dedup_key_line": " ".join(dedup_key_names[:260]),
        "password_candidates": password_candidates[:80],
        "archive_password_candidates": archive_password_candidates[:60],
        "cookie_samples": rdp_cookie_samples[:80],
    }

    # SSH
    ssh = scan_module(
        "ssh",
        "ssh",
        [
            "frame.number",
            "frame.time_epoch",
            "ip.src",
            "ip.dst",
            "tcp.stream",
            "ssh.protocol",
            "ssh.kex_algorithms",
            "ssh.encryption_algorithms_client_to_server",
            "ssh.encryption_algorithms_server_to_client",
            "ssh.mac_algorithms_client_to_server",
            "ssh.mac_algorithms_server_to_client",
        ],
    )
    ssh_proto = Counter()
    weak_algo_hits: List[Dict[str, Any]] = []
    for r in ssh["rows"]:
        pv = first_agg(r.get("ssh.protocol", ""))
        if pv:
            ssh_proto[pv] += 1
            add_text("ssh_protocol", r, pv)
        alg_blob = " ".join(
            [
                first_agg(r.get("ssh.kex_algorithms", "")),
                first_agg(r.get("ssh.encryption_algorithms_client_to_server", "")),
                first_agg(r.get("ssh.encryption_algorithms_server_to_client", "")),
                first_agg(r.get("ssh.mac_algorithms_client_to_server", "")),
                first_agg(r.get("ssh.mac_algorithms_server_to_client", "")),
            ]
        )
        if alg_blob and WEAK_SSH_ALGO.search(alg_blob):
            if len(weak_algo_hits) < 80:
                weak_algo_hits.append(
                    {
                        "frame": first_agg(r.get("frame.number", "")),
                        "src": first_agg(r.get("ip.src", "")),
                        "dst": first_agg(r.get("ip.dst", "")),
                        "algorithms": short(alg_blob, 260),
                    }
                )
            add_event(
                r,
                "ssh",
                "ssh_weak_crypto",
                f"Weak SSH algorithms observed: {short(alg_blob, 180)}",
                "medium",
                "Defense Evasion",
            )
    modules["ssh"] = {
        "total_rows": len(ssh["rows"]),
        "missing_fields": ssh["missing_fields"],
        "protocol_versions": ssh_proto.most_common(20),
        "weak_algo_hits": len(weak_algo_hits),
        "weak_algo_samples": weak_algo_hits[:50],
    }

    # Kerberos
    kerberos = scan_module(
        "kerberos",
        "kerberos",
        [
            "frame.number",
            "frame.time_epoch",
            "ip.src",
            "ip.dst",
            "udp.stream",
            "tcp.stream",
            "kerberos.msg_type",
            "kerberos.CNameString",
            "kerberos.SNameString",
            "kerberos.realm",
            "kerberos.error_code",
            "kerberos.cipher",
        ],
    )
    krb_users = Counter()
    krb_spn = Counter()
    krb_errors = Counter()
    asrep_candidates: List[Dict[str, Any]] = []
    for r in kerberos["rows"]:
        c_name = first_agg(r.get("kerberos.CNameString", ""))
        s_name = first_agg(r.get("kerberos.SNameString", ""))
        realm = first_agg(r.get("kerberos.realm", ""))
        if c_name:
            krb_users[f"{c_name}@{realm}" if realm else c_name] += 1
            add_text("kerberos_cname", r, c_name)
        if s_name:
            krb_spn[s_name] += 1
            add_text("kerberos_sname", r, s_name)
            if "/" in s_name and "$" not in s_name and len(asrep_candidates) < 120:
                asrep_candidates.append(
                    {
                        "frame": first_agg(r.get("frame.number", "")),
                        "src": first_agg(r.get("ip.src", "")),
                        "dst": first_agg(r.get("ip.dst", "")),
                        "spn": s_name,
                    }
                )
                add_event(r, "kerberos", "kerberoast_suspect", f"Service ticket target seen: {s_name}", "medium", "Credential Access")
        err = first_agg(r.get("kerberos.error_code", ""))
        if err:
            krb_errors[err] += 1
    modules["kerberos"] = {
        "total_rows": len(kerberos["rows"]),
        "missing_fields": kerberos["missing_fields"],
        "top_clients": krb_users.most_common(50),
        "top_spn": krb_spn.most_common(50),
        "error_codes": krb_errors.most_common(30),
        "kerberoast_candidates": asrep_candidates[:80],
    }

    # Telnet
    telnet = scan_module(
        "telnet",
        "telnet",
        ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "tcp.stream", "telnet.data"],
    )
    telnet_lines: List[str] = []
    for r in telnet["rows"]:
        for t in decode_payload(r.get("telnet.data", "")):
            add_text("telnet_data", r, t)
            if len(telnet_lines) < 300:
                telnet_lines.append(short(t, 300))
                if re.search(r"(?i)(login|password|username|root@|#\s|>\s)", t):
                    add_event(r, "telnet", "telnet_interactive_shell", f"Telnet shell/credential trace: {clean_text(t)}", "high", "Credential Access / Execution")
    modules["telnet"] = {"total_rows": len(telnet["rows"]), "missing_fields": telnet["missing_fields"], "samples": telnet_lines[:120]}

    # Mail protocols
    smtp = scan_module(
        "smtp",
        "smtp",
        ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "tcp.stream", "smtp.req.command", "smtp.req.parameter", "smtp.response.code", "smtp.auth.username"],
    )
    pop = scan_module(
        "pop",
        "pop",
        ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "tcp.stream", "pop.request.command", "pop.request.parameter", "pop.response.indicator"],
    )
    imap = scan_module(
        "imap",
        "imap",
        ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "tcp.stream", "imap.request.command", "imap.request", "imap.response"],
    )

    smtp_cmd = Counter()
    for r in smtp["rows"]:
        cmd = first_agg(r.get("smtp.req.command", ""))
        prm = first_agg(r.get("smtp.req.parameter", ""))
        if cmd:
            smtp_cmd[cmd] += 1
            add_text("smtp_cmd", r, f"{cmd} {prm}".strip())
            if cmd.upper() == "AUTH":
                add_event(r, "smtp", "smtp_auth", f"SMTP AUTH seen: {clean_text(prm)}", "high", "Credential Access")
        au = first_agg(r.get("smtp.auth.username", ""))
        if au:
            add_text("smtp_auth_user", r, au)
            add_event(r, "smtp", "smtp_auth_user", f"SMTP auth user: {clean_text(au)}", "high", "Credential Access")

    pop_cmd = Counter()
    for r in pop["rows"]:
        cmd = first_agg(r.get("pop.request.command", ""))
        prm = first_agg(r.get("pop.request.parameter", ""))
        if cmd:
            pop_cmd[cmd] += 1
            add_text("pop_cmd", r, f"{cmd} {prm}".strip())
            if cmd.upper() in {"USER", "PASS"}:
                add_event(r, "pop3", "pop3_credentials", f"POP3 credential command: {cmd} {clean_text(prm)}", "high", "Credential Access")

    imap_cmd = Counter()
    for r in imap["rows"]:
        cmd = first_agg(r.get("imap.request.command", ""))
        req = first_agg(r.get("imap.request", ""))
        if cmd:
            imap_cmd[cmd] += 1
        if req:
            add_text("imap_req", r, req)
            if re.search(r"(?i)\blogin\b", req):
                add_event(r, "imap", "imap_login", f"IMAP LOGIN trace: {clean_text(req)}", "high", "Credential Access")
    modules["mail"] = {
        "smtp_total_rows": len(smtp["rows"]),
        "smtp_missing_fields": smtp["missing_fields"],
        "smtp_commands": smtp_cmd.most_common(30),
        "pop_total_rows": len(pop["rows"]),
        "pop_missing_fields": pop["missing_fields"],
        "pop_commands": pop_cmd.most_common(30),
        "imap_total_rows": len(imap["rows"]),
        "imap_missing_fields": imap["missing_fields"],
        "imap_commands": imap_cmd.most_common(30),
    }

    # ICMP tunnel-ish indicators
    icmp = scan_module(
        "icmp",
        "icmp || icmpv6",
        ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "icmp.data_time", "data.data"],
    )
    icmp_sus = 0
    for r in icmp["rows"]:
        payloads = decode_payload(r.get("data.data", ""))
        for ptxt in payloads:
            add_text("icmp_payload", r, ptxt)
            if len(ptxt) > 80 or re.search(r"(?i)(cmd|powershell|flag|secret|token)", ptxt):
                icmp_sus += 1
                add_event(r, "icmp", "icmp_payload_suspect", f"ICMP payload content: {clean_text(ptxt)}", "medium", "Command and Control")
    modules["icmp"] = {"total_rows": len(icmp["rows"]), "missing_fields": icmp["missing_fields"], "suspicious_payload_count": icmp_sus}

    # USB HID keyboard traces
    usb = scan_module(
        "usb",
        "usb.capdata || usbhid.data",
        ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "usb.capdata", "usbhid.data"],
        getattr(args, "generic_limit", 3000),
    )
    km_lines: List[str] = []
    usb_chars: List[Dict[str, Any]] = []
    for r in usb["rows"]:
        blobs = split_agg(r.get("usb.capdata", "")) + split_agg(r.get("usbhid.data", ""))
        for hb in blobs:
            raw_hb = re.sub(r"[^0-9a-fA-F]", "", hb or "")
            if raw_hb:
                km_lines.append(" ".join([raw_hb[i:i + 2] for i in range(0, len(raw_hb), 2)]))
            ch = decode_usb_keyboard_report(hb)
            if not ch:
                continue
            usb_chars.append(
                {
                    "frame": first_agg(r.get("frame.number", "")),
                    "time": render_time(as_float(first_agg(r.get("frame.time_epoch", "")))),
                    "char": ch,
                }
            )
            add_text("usb_hid", r, ch)
    typed_text = "".join([x["char"] for x in usb_chars[:4000]])
    if typed_text and re.search(r"(?i)(flag|password|secret|token|cmd|whoami|mimikatz)", typed_text):
        add_event(
            {"frame.number": usb_chars[0]["frame"] if usb_chars else "", "frame.time_epoch": "", "ip.src": "", "ip.dst": ""},
            "usb_hid",
            "usb_typed_sensitive",
            f"Sensitive typed content candidate: {short(typed_text, 200)}",
            "high",
            "Credential Access",
        )
    modules["usb_hid"] = {
        "total_rows": len(usb["rows"]),
        "missing_fields": usb["missing_fields"],
        "typed_key_count": len(usb_chars),
        "typed_preview": typed_text[:2000],
    }
    km_analysis = analyze_keyboard_mouse_reports(km_lines, preferred_mode="auto")
    km_rebuilt = clean_text(str(km_analysis.get("rebuilt_text", "") or "").strip())
    km_stats = km_analysis.get("stats", {}) if isinstance(km_analysis.get("stats", {}), dict) else {}
    km_track_summary = str(km_analysis.get("track_summary", "") or "")
    km_events = (km_analysis.get("events", []) or [])[:600] if isinstance(km_analysis.get("events", []), list) else []
    km_analysis_text = build_keyboard_mouse_analysis(
        km_rebuilt,
        km_events,
        str(km_analysis.get("mode_label", km_analysis.get("mode", "")) or ""),
        km_stats,
        km_track_summary,
    )
    if km_rebuilt and len(text_blobs) < args.max_text_blobs:
        text_blobs.append(
            {
                "source": "keyboard_mouse",
                "frame": usb_chars[0]["frame"] if usb_chars else "",
                "time_epoch": None,
                "src": "",
                "dst": "",
                "stream": "usb_hid",
                "text": km_rebuilt[: args.max_text_chars],
            }
        )
    if km_rebuilt and re.search(r"(?i)(flag|password|secret|token|cmd|whoami|mimikatz|zip|rar|7z)", km_rebuilt):
        add_event(
            {"frame.number": usb_chars[0]["frame"] if usb_chars else "", "frame.time_epoch": "", "ip.src": "", "ip.dst": ""},
            "keyboard_mouse",
            "keyboard_mouse_sensitive",
            f"Keyboard/mouse reconstructed sensitive text: {short(km_rebuilt, 200)}",
            "high",
            "Credential Access / Collection",
        )
    modules["keyboard_mouse"] = {
        "mode": km_analysis.get("mode", ""),
        "mode_label": km_analysis.get("mode_label", ""),
        "rebuilt_text": km_rebuilt[:8000],
        "event_count": len(km_analysis.get("events", []) or []),
        "events": km_events,
        "stats": km_stats,
        "track_summary": km_track_summary,
        "track_points": (km_analysis.get("track_points", []) or [])[:1000],
        "raw_line_count": len(km_lines),
        "analysis_text": km_analysis_text,
    }

    # USB HID mouse traces
    usb_mouse = scan_module(
        "usb_mouse",
        "usbhid.data || usb.capdata",
        ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "usbhid.data", "usb.capdata"],
        getattr(args, "generic_limit", 3000),
    )
    mouse_events: List[Dict[str, Any]] = []

    def _signed8(v: int) -> int:
        return v - 256 if v > 127 else v

    for r in usb_mouse["rows"]:
        blobs = split_agg(r.get("usbhid.data", "")) + split_agg(r.get("usb.capdata", ""))
        for hb in blobs:
            raw = re.sub(r"[^0-9a-fA-F]", "", hb or "")
            if len(raw) < 6:
                continue
            try:
                bs = bytes.fromhex(raw[:8])
            except Exception:
                continue
            if len(bs) < 3:
                continue
            btn = bs[0]
            dx = _signed8(bs[1])
            dy = _signed8(bs[2])
            wheel = _signed8(bs[3]) if len(bs) >= 4 else 0
            if dx == 0 and dy == 0 and wheel == 0 and btn == 0:
                continue
            item = {
                "frame": first_agg(r.get("frame.number", "")),
                "time": render_time(as_float(first_agg(r.get("frame.time_epoch", "")))),
                "buttons": btn,
                "dx": dx,
                "dy": dy,
                "wheel": wheel,
            }
            mouse_events.append(item)
            add_text("usb_mouse", r, f"btn={btn} dx={dx} dy={dy} wheel={wheel}")
    modules["usb_mouse"] = {
        "total_rows": len(usb_mouse["rows"]),
        "missing_fields": usb_mouse["missing_fields"],
        "movement_events": len(mouse_events),
        "samples": mouse_events[:200],
    }

    # ARP
    arp = scan_module(
        "arp",
        "arp",
        ["frame.number", "frame.time_epoch", "eth.src", "eth.dst", "arp.opcode", "arp.src.proto_ipv4", "arp.dst.proto_ipv4"],
    )
    arp_ops = Counter()
    ip_mac: Dict[str, set] = defaultdict(set)
    for r in arp["rows"]:
        op = first_agg(r.get("arp.opcode", ""))
        if op:
            arp_ops[op] += 1
        sip = first_agg(r.get("arp.src.proto_ipv4", ""))
        smac = first_agg(r.get("eth.src", ""))
        dip = first_agg(r.get("arp.dst.proto_ipv4", ""))
        if sip and smac:
            ip_mac[sip].add(smac)
        if sip or dip:
            add_text("arp", r, f"{sip} -> {dip} op={op} mac={smac}")
    spoof_candidates = [{"ip": ip, "mac_count": len(macs), "macs": sorted(list(macs))[:10]} for ip, macs in ip_mac.items() if len(macs) > 1]
    for x in spoof_candidates[:30]:
        add_event(
            {"frame.number": "", "frame.time_epoch": "", "ip.src": x["ip"], "ip.dst": ""},
            "arp",
            "arp_spoof_suspect",
            f"ARP spoof suspect: {x['ip']} has {x['mac_count']} MACs",
            "high",
            "Adversary-in-the-Middle",
        )
    modules["arp"] = {
        "total_rows": len(arp["rows"]),
        "missing_fields": arp["missing_fields"],
        "opcodes": arp_ops.most_common(20),
        "spoof_candidates": spoof_candidates[:80],
    }

    # TCP / UDP conversation and noisy-flow analysis
    tcp_conv_raw = ts.run(["-r", str(pcap), "-q", "-z", "conv,tcp"], check=False, timeout=1200)
    udp_conv_raw = ts.run(["-r", str(pcap), "-q", "-z", "conv,udp"], check=False, timeout=1200)
    tcp_conv_lines = parse_conv_lines(tcp_conv_raw.stdout + "\n" + tcp_conv_raw.stderr, 180)
    udp_conv_lines = parse_conv_lines(udp_conv_raw.stdout + "\n" + udp_conv_raw.stderr, 180)
    modules["tcp_conversations"] = {"count": len(tcp_conv_lines), "samples": tcp_conv_lines[:120]}
    modules["udp_conversations"] = {"count": len(udp_conv_lines), "samples": udp_conv_lines[:120]}

    tcp_noise = scan_module(
        "tcp_noise",
        "tcp",
        [
            "frame.number",
            "frame.time_epoch",
            "ip.src",
            "ip.dst",
            "tcp.stream",
            "tcp.len",
            "tcp.analysis.retransmission",
            "tcp.analysis.out_of_order",
            "tcp.analysis.lost_segment",
            "tcp.analysis.duplicate_ack",
        ],
    )
    noisy_streams: Dict[str, Dict[str, int]] = defaultdict(lambda: {"retrans": 0, "ooo": 0, "lost": 0, "dup_ack": 0, "packets": 0})
    tcp_packet_samples: List[Dict[str, Any]] = []
    for r in tcp_noise["rows"]:
        s = first_agg(r.get("tcp.stream", "")) or "unknown"
        retrans = bool(first_agg(r.get("tcp.analysis.retransmission", "")))
        ooo = bool(first_agg(r.get("tcp.analysis.out_of_order", "")))
        lost = bool(first_agg(r.get("tcp.analysis.lost_segment", "")))
        dup_ack = bool(first_agg(r.get("tcp.analysis.duplicate_ack", "")))
        if len(tcp_packet_samples) < 240:
            tcp_packet_samples.append(
                {
                    "frame": first_agg(r.get("frame.number", "")),
                    "time": first_agg(r.get("frame.time_epoch", "")),
                    "src": first_agg(r.get("ip.src", "")),
                    "dst": first_agg(r.get("ip.dst", "")),
                    "stream": s,
                    "len": first_agg(r.get("tcp.len", "")),
                    "retrans": retrans,
                    "ooo": ooo,
                    "lost": lost,
                    "dup_ack": dup_ack,
                }
            )
        noisy_streams[s]["packets"] += 1
        if retrans:
            noisy_streams[s]["retrans"] += 1
        if ooo:
            noisy_streams[s]["ooo"] += 1
        if lost:
            noisy_streams[s]["lost"] += 1
        if dup_ack:
            noisy_streams[s]["dup_ack"] += 1
    tcp_noisy_top = sorted(
        [{"stream": k, **v, "noise": v["retrans"] + v["ooo"] + v["lost"] + v["dup_ack"]} for k, v in noisy_streams.items()],
        key=lambda x: x["noise"],
        reverse=True,
    )
    modules["tcp_flow_noise"] = {
        "total_rows": len(tcp_noise["rows"]),
        "missing_fields": tcp_noise["missing_fields"],
        "top_noisy_streams": tcp_noisy_top[:120],
        "packet_samples": tcp_packet_samples,
    }

    udp_noise = scan_module(
        "udp_noise",
        "udp",
        [
            "frame.number",
            "frame.time_epoch",
            "ip.src",
            "ip.dst",
            "udp.stream",
            "udp.srcport",
            "udp.dstport",
            "udp.length",
            "data.text",
            "data.data",
            "udp.payload",
        ],
    )
    udp_stream_len = defaultdict(int)
    udp_stream_packets = defaultdict(int)
    udp_src_ports = Counter()
    udp_dst_ports = Counter()
    udp_port_pairs = Counter()
    udp_packet_samples: List[Dict[str, Any]] = []
    udp_payload_samples: List[Dict[str, Any]] = []
    udp_stream_text_hits = Counter()
    udp_streams_with_text = set()
    udp_text_hit_count = 0
    udp_suspicious_text_hits = 0
    udp_suspicious_pat = re.compile(r"(?i)(flag\{|wdflag\{|ctf\{|password|passwd|pwd|token|secret|key=|cmd(?:\.exe)?|powershell|mimikatz|winrm|psexec)")
    for r in udp_noise["rows"]:
        s = first_agg(r.get("udp.stream", "")) or "unknown"
        src = first_agg(r.get("ip.src", ""))
        dst = first_agg(r.get("ip.dst", ""))
        sport = first_agg(r.get("udp.srcport", ""))
        dport = first_agg(r.get("udp.dstport", ""))
        ul = first_agg(r.get("udp.length", ""))
        try:
            n = int(ul)
        except Exception:
            n = 0
        udp_stream_len[s] += n
        udp_stream_packets[s] += 1
        if sport:
            udp_src_ports[sport] += 1
        if dport:
            udp_dst_ports[dport] += 1
        udp_port_pairs[f"{sport}->{dport}"] += 1

        text_chunks: List[str] = []
        for t in decode_payload(r.get("data.text", "")):
            seg = clean_text(t)
            if not seg:
                continue
            add_text("udp_text", r, seg)
            text_chunks.append(seg)
        for field in ("data.data", "udp.payload"):
            for part in split_agg(r.get(field, "")):
                for t in decode_payload(part):
                    seg = clean_text(t)
                    if not seg:
                        continue
                    add_text("udp_payload_text", r, seg)
                    text_chunks.append(seg)

        preview = ""
        if text_chunks:
            preview = clean_text(" | ".join(text_chunks))
            if preview:
                udp_text_hit_count += 1
                udp_streams_with_text.add(s)
                udp_stream_text_hits[s] += 1
                if len(udp_payload_samples) < 220:
                    udp_payload_samples.append(
                        {
                            "frame": first_agg(r.get("frame.number", "")),
                            "time": render_time(as_float(first_agg(r.get("frame.time_epoch", ""))),
                            ),
                            "src": src,
                            "dst": dst,
                            "stream": s,
                            "src_port": sport,
                            "dst_port": dport,
                            "length": n,
                            "text_preview": preview,
                        }
                    )
                if udp_suspicious_pat.search(preview):
                    udp_suspicious_text_hits += 1
                    add_event(
                        r,
                        "udp",
                        "udp_payload_suspect",
                        f"UDP plaintext/sensitive payload: stream={s} {clean_text(preview)}",
                        "medium",
                        "Command and Control / Collection",
                    )

        if len(udp_packet_samples) < 240:
            udp_packet_samples.append(
                {
                    "frame": first_agg(r.get("frame.number", "")),
                    "time": first_agg(r.get("frame.time_epoch", "")),
                    "src": src,
                    "dst": dst,
                    "stream": s,
                    "src_port": sport,
                    "dst_port": dport,
                    "len": n,
                    "text_preview": preview,
                }
            )

    top_stream_bytes = sorted([{"stream": k, "bytes": v} for k, v in udp_stream_len.items()], key=lambda x: x["bytes"], reverse=True)[:120]
    modules["udp_flow_noise"] = {
        "total_rows": len(udp_noise["rows"]),
        "missing_fields": udp_noise["missing_fields"],
        "top_stream_bytes": top_stream_bytes,
        "packet_samples": udp_packet_samples,
    }
    modules["udp_analysis"] = {
        "total_rows": len(udp_noise["rows"]),
        "stream_count": len(udp_stream_packets),
        "streams_with_text": len(udp_streams_with_text),
        "text_hit_count": udp_text_hit_count,
        "suspicious_text_hits": udp_suspicious_text_hits,
        "top_stream_bytes": top_stream_bytes[:60],
        "top_stream_packets": sorted([{"stream": k, "packets": v} for k, v in udp_stream_packets.items()], key=lambda x: x["packets"], reverse=True)[:80],
        "top_source_ports": udp_src_ports.most_common(40),
        "top_dest_ports": udp_dst_ports.most_common(40),
        "top_port_pairs": udp_port_pairs.most_common(60),
        "payload_samples": udp_payload_samples[:160],
    }

    # MySQL
    mysql = scan_module(
        "mysql",
        "mysql",
        ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "tcp.stream", "mysql.command", "mysql.query", "mysql.user", "mysql.schema"],
    )
    mysql_cmd = Counter()
    mysql_q_samples: List[Dict[str, Any]] = []
    for r in mysql["rows"]:
        cmd = first_agg(r.get("mysql.command", ""))
        qry = first_agg(r.get("mysql.query", ""))
        usr = first_agg(r.get("mysql.user", ""))
        if cmd:
            mysql_cmd[cmd] += 1
        if usr:
            add_text("mysql_user", r, usr)
        if qry:
            add_text("mysql_query", r, qry)
            if len(mysql_q_samples) < 120:
                mysql_q_samples.append(
                    {
                        "frame": first_agg(r.get("frame.number", "")),
                        "src": first_agg(r.get("ip.src", "")),
                        "dst": first_agg(r.get("ip.dst", "")),
                        "query": short(qry, 240),
                    }
                )
            if sqli_pat.search(qry):
                add_event(r, "mysql", "mysql_sqli_pattern", f"MySQL suspicious query: {clean_text(qry)}", "high", "Initial Access")
    modules["mysql"] = {
        "total_rows": len(mysql["rows"]),
        "missing_fields": mysql["missing_fields"],
        "commands": mysql_cmd.most_common(30),
        "query_samples": mysql_q_samples[:80],
    }

    redis = scan_module(
        "redis",
        "resp || tcp.port == 6379 || tcp.srcport == 6379 || tcp.dstport == 6379",
        [
            "frame.number",
            "frame.time_epoch",
            "ip.src",
            "ip.dst",
            "tcp.stream",
            "resp.string",
            "resp.error",
            "resp.bulk_string.value",
            "resp.integer",
            "resp.array.length",
        ],
    )
    redis_cmd = Counter()
    redis_err = Counter()
    redis_samples: List[Dict[str, Any]] = []
    redis_credential_hits: List[Dict[str, Any]] = []

    for r in redis["rows"]:
        frame = first_agg(r.get("frame.number", ""))
        src = first_agg(r.get("ip.src", ""))
        dst = first_agg(r.get("ip.dst", ""))
        stream = first_agg(r.get("tcp.stream", ""))

        str_vals = [x for x in decode_payload(r.get("resp.string", "")) if x]
        err_vals = [x for x in decode_payload(r.get("resp.error", "")) if x]
        bulk_vals = [x for x in decode_payload(r.get("resp.bulk_string.value", "")) if x]

        int_vals = split_agg(r.get("resp.integer", ""))
        arr_len_vals = split_agg(r.get("resp.array.length", ""))
        for iv in int_vals[:4]:
            iv = clean_text(iv)
            if iv:
                add_text("redis_integer", r, iv)
        for av in arr_len_vals[:4]:
            av = clean_text(av)
            if av:
                add_text("redis_array_len", r, av)

        for x in str_vals:
            add_text("redis_string", r, x)
            ux = x.upper()
            if re.fullmatch(r"[A-Z][A-Z0-9_]{1,40}", ux):
                redis_cmd[ux] += 1
        for x in bulk_vals:
            add_text("redis_bulk", r, x)
            ux = x.upper()
            if re.fullmatch(r"[A-Z][A-Z0-9_]{1,40}", ux):
                redis_cmd[ux] += 1
        for x in err_vals:
            add_text("redis_error", r, x)
            redis_err[x] += 1

        merged = " | ".join((str_vals + bulk_vals + err_vals)[:8]).strip()
        if merged and len(redis_samples) < 200:
            redis_samples.append(
                {
                    "frame": frame,
                    "time": render_time(as_float(first_agg(r.get("frame.time_epoch", "")))),
                    "src": src,
                    "dst": dst,
                    "stream": stream,
                    "decoded_text": short(merged, 260),
                }
            )

        cred_blob = " ".join((str_vals + bulk_vals)[:20])
        if cred_blob and re.search(r"(?i)\b(auth|password|passwd|token|secret|set|get|config|acl)\b", cred_blob):
            if len(redis_credential_hits) < 120:
                redis_credential_hits.append(
                    {
                        "frame": frame,
                        "src": src,
                        "dst": dst,
                        "stream": stream,
                        "text": short(cred_blob, 220),
                    }
                )
            add_event(
                r,
                "redis",
                "redis_sensitive_command",
                f"Redis credential/config related content: {short(cred_blob, 180)}",
                "medium",
                "Credential Access / Discovery",
            )

    modules["redis"] = {
        "total_rows": len(redis["rows"]),
        "missing_fields": redis["missing_fields"],
        "top_commands": redis_cmd.most_common(40),
        "error_samples": redis_err.most_common(30),
        "credential_hits": redis_credential_hits[:80],
        "samples": redis_samples[:120],
    }

    update_progress(6, progress_steps, "Scanning BLE/WLAN/4G5G")
    # Bluetooth / BLE
    bt = scan_module(
        "bluetooth",
        "bthci_evt || bthci_cmd || btl2cap || btatt",
        [
            "frame.number",
            "frame.time_epoch",
            "frame.protocols",
            "bthci_evt.code",
            "bthci_evt.opcode",
            "bthci_evt.status",
            "bthci_cmd.opcode",
            "btl2cap.cid",
            "btl2cap.psm",
            "btl2cap.length",
            "btatt.opcode",
            "btatt.opcode.method",
            "btatt.handle",
            "btatt.error_code",
            "btatt.service_uuid16",
            "btatt.characteristic_uuid16",
            "btatt.uuid16",
            "btatt.value",
        ],
    )

    def _uhex(raw: str, width: int = 2) -> str:
        vals = parse_int_tokens(raw)
        if not vals:
            return ""
        mask = (1 << (width * 4)) - 1
        return f"0x{(int(vals[0]) & mask):0{width}X}"

    def _decode_btatt_bytes(raw: str) -> List[bytes]:
        out: List[bytes] = []
        for part in split_agg(raw):
            p = re.sub(r"[^0-9a-fA-F]", "", str(part or ""))
            if len(p) < 2:
                continue
            if len(p) % 2 == 1:
                p = p[:-1]
            if len(p) < 2:
                continue
            try:
                out.append(bytes.fromhex(p))
            except Exception:
                continue
        return out

    def _safe_ble_token(raw: Any, default: str = "na", max_len: int = 48) -> str:
        v = re.sub(r"[^A-Za-z0-9._-]+", "_", str(raw or "")).strip("._-")
        if not v:
            return default
        return v[:max_len]

    bt_evt = Counter()
    bt_evt_status = Counter()
    bt_cmd = Counter()
    bt_cid = Counter()
    bt_psm = Counter()
    bt_att_opcode = Counter()
    bt_att_handle = Counter()
    bt_service_uuid16 = Counter()
    bt_char_uuid16 = Counter()
    bt_uuid16 = Counter()
    bt_att_samples: List[Dict[str, Any]] = []
    bt_text_hits: List[Dict[str, Any]] = []
    ble_payload_buckets: Dict[str, Dict[str, Any]] = {}
    ble_bucket_max_bytes = 6 * 1024 * 1024

    for r in bt["rows"]:
        ec = _uhex(first_agg(r.get("bthci_evt.code", "")), 2)
        es = _uhex(first_agg(r.get("bthci_evt.status", "")), 2)
        cmd = _uhex(first_agg(r.get("bthci_cmd.opcode", "")), 4)
        cid = _uhex(first_agg(r.get("btl2cap.cid", "")), 4)
        psm = _uhex(first_agg(r.get("btl2cap.psm", "")), 4)
        att_op = _uhex(first_agg(r.get("btatt.opcode", "")), 2)
        att_method = _uhex(first_agg(r.get("btatt.opcode.method", "")), 2)
        att_handle = _uhex(first_agg(r.get("btatt.handle", "")), 4)
        service_uuid16 = _uhex(first_agg(r.get("btatt.service_uuid16", "")), 4)
        char_uuid16 = _uhex(first_agg(r.get("btatt.characteristic_uuid16", "")), 4)
        uuid16 = _uhex(first_agg(r.get("btatt.uuid16", "")), 4)

        if ec:
            bt_evt[ec] += 1
        if es:
            bt_evt_status[es] += 1
        if cmd:
            bt_cmd[cmd] += 1
        if cid:
            bt_cid[cid] += 1
        if psm:
            bt_psm[psm] += 1
        if att_op:
            bt_att_opcode[att_op] += 1
        if att_handle:
            bt_att_handle[att_handle] += 1
        if service_uuid16:
            bt_service_uuid16[service_uuid16] += 1
        if char_uuid16:
            bt_char_uuid16[char_uuid16] += 1
        if uuid16:
            bt_uuid16[uuid16] += 1

        value_hex = first_agg(r.get("btatt.value", ""))
        value_len = 0
        try:
            value_len = len(bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", value_hex)))
        except Exception:
            value_len = 0
        texts = decode_payload(r.get("btatt.value", ""))
        preview = short(" | ".join([t for t in texts if t][:2]), 220) if texts else ""
        raw_values = _decode_btatt_bytes(r.get("btatt.value", ""))

        for rv in raw_values:
            bucket_key = "|".join(
                [
                    cid or "cid_unknown",
                    att_handle or "handle_unknown",
                    service_uuid16 or "svc_unknown",
                    char_uuid16 or "chr_unknown",
                    uuid16 or "uuid_unknown",
                ]
            )
            bucket = ble_payload_buckets.get(bucket_key)
            if bucket is None:
                bucket = {
                    "cid": cid,
                    "handle": att_handle,
                    "opcode": att_op,
                    "service_uuid16": service_uuid16,
                    "characteristic_uuid16": char_uuid16,
                    "uuid16": uuid16,
                    "first_frame": first_agg(r.get("frame.number", "")),
                    "last_frame": first_agg(r.get("frame.number", "")),
                    "first_time_epoch": first_agg(r.get("frame.time_epoch", "")),
                    "last_time_epoch": first_agg(r.get("frame.time_epoch", "")),
                    "packet_count": 0,
                    "payload": bytearray(),
                    "segments": [],
                }
                ble_payload_buckets[bucket_key] = bucket
            bucket["packet_count"] = int(bucket.get("packet_count", 0)) + 1
            bucket["last_frame"] = first_agg(r.get("frame.number", ""))
            bucket["last_time_epoch"] = first_agg(r.get("frame.time_epoch", ""))
            try:
                frame_no = int(first_agg(r.get("frame.number", "")) or 0)
            except Exception:
                frame_no = 0
            bucket["segments"].append(
                {
                    "frame": frame_no,
                    "time_epoch": first_agg(r.get("frame.time_epoch", "")),
                    "data": bytes(rv),
                }
            )
            remain = ble_bucket_max_bytes - len(bucket["payload"])
            if remain > 0:
                bucket["payload"].extend(rv[:remain])

        if (att_op or att_handle or value_hex) and len(bt_att_samples) < 240:
            bt_att_samples.append(
                {
                    "frame": first_agg(r.get("frame.number", "")),
                    "time": render_time(as_float(first_agg(r.get("frame.time_epoch", "")))),
                    "cid": cid,
                    "psm": psm,
                    "opcode": att_op,
                    "method": att_method,
                    "handle": att_handle,
                    "service_uuid16": service_uuid16,
                    "characteristic_uuid16": char_uuid16,
                    "uuid16": uuid16,
                    "value_len": value_len,
                    "text_preview": preview,
                }
            )

        for t in texts:
            add_text("btatt_value", r, t)
            if re.search(r"(?i)(flag|password|passwd|token|secret|key|ctf)", t):
                if len(bt_text_hits) < 120:
                    bt_text_hits.append(
                        {
                            "frame": first_agg(r.get("frame.number", "")),
                            "time": render_time(as_float(first_agg(r.get("frame.time_epoch", "")))),
                            "cid": cid,
                            "opcode": att_op,
                            "handle": att_handle,
                            "text": short(t, 260),
                        }
                    )
                add_event(
                    r,
                    "bluetooth",
                    "ble_text_hit",
                    f"BLE ATT text hit: {short(t, 180)}",
                    "medium",
                    "Collection / Credential Access",
                )

    ble_extract_dir = out_dir / "ble_payloads"
    ensure_dir(ble_extract_dir)
    ble_extract_streams = 0
    ble_extract_total_bytes = 0
    ble_extract_files: List[Dict[str, Any]] = []
    max_ble_extract_files = 320

    def _build_ble_extract_variants(bucket: Dict[str, Any]) -> List[Dict[str, Any]]:
        segs_raw = list(bucket.get("segments", []) or [])
        if not segs_raw:
            payload_raw = bytes(bucket.get("payload", b""))
            if payload_raw:
                return [
                    {
                        "payload": payload_raw,
                        "variant": "append",
                        "method": "att_handle_append",
                        "control_frames_removed": 0,
                        "major_frame_len": 0,
                        "segments_used": 0,
                    }
                ]
            return []
        segs = sorted(segs_raw, key=lambda x: int(x.get("frame", 0) or 0))
        payload_append = b"".join([bytes(x.get("data", b"")) for x in segs if bytes(x.get("data", b""))])
        fallback = [
            {
                "payload": payload_append,
                "variant": "append",
                "method": "att_handle_append",
                "control_frames_removed": 0,
                "major_frame_len": 0,
                "segments_used": len(segs),
            }
        ]
        len_counter = Counter([len(bytes(x.get("data", b""))) for x in segs if len(bytes(x.get("data", b""))) >= 4])
        if not len_counter:
            return fallback
        major_len, major_count = len_counter.most_common(1)[0]
        if major_count < 8:
            return fallback
        major_segs = [x for x in segs if len(bytes(x.get("data", b""))) == major_len]
        seq_rows: List[Tuple[int, Dict[str, Any]]] = []
        seq_seen = set()
        for x in major_segs:
            db = bytes(x.get("data", b""))
            if len(db) < 2:
                return fallback
            seq = int.from_bytes(db[:2], byteorder="little", signed=False)
            if seq in seq_seen:
                return fallback
            seq_seen.add(seq)
            seq_rows.append((seq, x))
        if not seq_rows:
            return fallback
        seq_vals = [x[0] for x in seq_rows]
        seq_min = min(seq_vals)
        seq_max = max(seq_vals)
        if (seq_max - seq_min + 1) != len(seq_rows):
            return fallback
        seq_rows.sort(key=lambda x: x[0])
        payload_seq_full = b"".join([bytes(x[1].get("data", b"")) for x in seq_rows])
        payload_seq_drop2 = b"".join([bytes(x[1].get("data", b""))[2:] for x in seq_rows if len(bytes(x[1].get("data", b""))) > 2])
        control_removed = max(0, len(segs) - len(seq_rows))
        out: List[Dict[str, Any]] = [
            {
                "payload": payload_seq_full,
                "variant": "seq_full",
                "method": "att_seq_sort_majorlen",
                "control_frames_removed": control_removed,
                "major_frame_len": int(major_len),
                "segments_used": len(seq_rows),
            }
        ]
        if payload_seq_drop2:
            out.append(
                {
                    "payload": payload_seq_drop2,
                    "variant": "seq_payload",
                    "method": "att_seq_sort_drop_seq2",
                    "control_frames_removed": control_removed,
                    "major_frame_len": int(major_len),
                    "segments_used": len(seq_rows),
                }
            )
        return out

    sorted_ble_buckets = sorted(
        ble_payload_buckets.values(),
        key=lambda x: (len(bytes(x.get("payload", b""))), int(x.get("packet_count", 0))),
        reverse=True,
    )
    for b in sorted_ble_buckets:
        variants = _build_ble_extract_variants(b)
        if not variants:
            continue
        ble_extract_streams += 1
        for v in variants:
            payload = bytes(v.get("payload", b""))
            if not payload:
                continue
            ble_extract_total_bytes += len(payload)
            if len(ble_extract_files) >= max_ble_extract_files:
                continue

            ext = _safe_ble_token(infer_extension_from_header(payload, "bin"), "bin", 12)
            idx = len(ble_extract_files) + 1
            variant_name = _safe_ble_token(v.get("variant", "append"), "append", 20)
            fn = ble_extract_dir / (
                f"ble_{_safe_ble_token(b.get('cid', ''), 'cid')}"
                f"_{_safe_ble_token(b.get('handle', ''), 'hdl')}"
                f"_{_safe_ble_token(b.get('opcode', ''), 'op')}_{variant_name}_{idx:04d}.{ext}"
            )
            try:
                fn.write_bytes(payload)
            except Exception:
                continue

            txt_preview = short(clean_text(payload[:4096].decode("utf-8", errors="ignore")), 220)
            if not txt_preview:
                runs = extract_printable_runs(payload, min_len=4, max_items=8)
                if runs:
                    txt_preview = short(" | ".join(runs), 220)

            item = {
                "cid": b.get("cid", ""),
                "handle": b.get("handle", ""),
                "opcode": b.get("opcode", ""),
                "service_uuid16": b.get("service_uuid16", ""),
                "characteristic_uuid16": b.get("characteristic_uuid16", ""),
                "uuid16": b.get("uuid16", ""),
                "first_frame": b.get("first_frame", ""),
                "last_frame": b.get("last_frame", ""),
                "packet_count": int(b.get("packet_count", 0) or 0),
                "bytes": len(payload),
                "detected_ext": ext,
                "variant": variant_name,
                "reassembly_method": str(v.get("method", "att_handle_append")),
                "control_frames_removed": int(v.get("control_frames_removed", 0) or 0),
                "major_frame_len": int(v.get("major_frame_len", 0) or 0),
                "segments_used": int(v.get("segments_used", 0) or 0),
                "path": str(fn),
                "text_preview": txt_preview,
            }
            ble_extract_files.append(item)
            add_event(
                {
                    "frame.number": str(b.get("first_frame", "")),
                    "frame.time_epoch": str(b.get("first_time_epoch", "")),
                    "ip.src": "",
                    "ip.dst": "",
                },
                "bluetooth",
                "ble_data_extract",
                f"BLE payload extracted: {short(str(fn), 140)} bytes={len(payload)} ext={ext} method={item['reassembly_method']}",
                "medium",
                "Collection",
            )

    modules["bluetooth"] = {
        "total_rows": len(bt["rows"]),
        "missing_fields": bt["missing_fields"],
        "event_codes": bt_evt.most_common(40),
        "event_status": bt_evt_status.most_common(20),
        "command_opcode": bt_cmd.most_common(40),
        "l2cap_cid": bt_cid.most_common(40),
        "l2cap_psm": bt_psm.most_common(30),
        "att_opcode": bt_att_opcode.most_common(40),
        "att_handles": bt_att_handle.most_common(50),
        "service_uuid16": bt_service_uuid16.most_common(30),
        "characteristic_uuid16": bt_char_uuid16.most_common(30),
        "uuid16": bt_uuid16.most_common(30),
        "att_samples": bt_att_samples[:200],
        "text_hits": bt_text_hits[:80],
    }
    modules["ble_extract"] = {
        "stream_count": int(ble_extract_streams),
        "file_count": len(ble_extract_files),
        "total_bytes": int(ble_extract_total_bytes),
        "payload_dir": str(ble_extract_dir),
        "files": ble_extract_files[:320],
    }

    # Wireless capture and EAPOL handshake visibility
    wlan = scan_module(
        "wlan",
        "wlan || eapol",
        ["frame.number", "frame.time_epoch", "wlan.sa", "wlan.da", "wlan.bssid", "wlan.ssid", "wlan.fc.type_subtype", "eapol.keydes.msgnr"],
    )
    ssid_c = Counter()
    eapol_msgs = Counter()
    for r in wlan["rows"]:
        ssid = first_agg(r.get("wlan.ssid", ""))
        msg = first_agg(r.get("eapol.keydes.msgnr", ""))
        if ssid:
            ssid_c[ssid] += 1
            add_text("wlan_ssid", r, ssid)
        if msg:
            eapol_msgs[msg] += 1
    handshake_ready = all(k in eapol_msgs for k in ("1", "2", "3", "4")) or len(eapol_msgs) >= 3
    if handshake_ready and eapol_msgs:
        add_event(
            {"frame.number": "", "frame.time_epoch": "", "ip.src": "", "ip.dst": ""},
            "wlan",
            "wlan_handshake_detected",
            f"WLAN EAPOL handshake candidate detected: {dict(eapol_msgs)}",
            "medium",
            "Credential Access",
        )
    modules["wlan"] = {
        "total_rows": len(wlan["rows"]),
        "missing_fields": wlan["missing_fields"],
        "ssids": ssid_c.most_common(60),
        "eapol_messages": eapol_msgs.most_common(10),
        "handshake_candidate": bool(handshake_ready and eapol_msgs),
    }

    # Industrial protocols beyond Modbus/MQTT
    mms = scan_module("mms", "mms", ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "tcp.stream", "mms.pdu_type"])
    s7 = scan_module("s7comm", "s7comm || s7commplus", ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "tcp.stream", "s7comm.param.func", "s7comm.header.rosctr"])
    goose = scan_module("goose", "goose", ["frame.number", "frame.time_epoch", "eth.src", "eth.dst", "goose.gocbRef", "goose.stNum", "goose.sqNum"])
    iec = scan_module("iec60870", "iec60870_104 || iec104", ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "tcp.stream", "iec60870_104.asdu.typeid", "iec60870_104.apci.type"])
    omron = scan_module("omron", "omron || fins", ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "udp.stream", "tcp.stream", "fins.command_code", "fins.response_code"])
    modules["ics_mms"] = {"total_rows": len(mms["rows"]), "missing_fields": mms["missing_fields"]}
    modules["ics_s7comm"] = {"total_rows": len(s7["rows"]), "missing_fields": s7["missing_fields"]}
    modules["ics_goose"] = {"total_rows": len(goose["rows"]), "missing_fields": goose["missing_fields"]}
    modules["ics_iec60870"] = {"total_rows": len(iec["rows"]), "missing_fields": iec["missing_fields"]}
    modules["ics_omron"] = {"total_rows": len(omron["rows"]), "missing_fields": omron["missing_fields"]}

    # 4G/5G protocol visibility
    mobile = scan_module(
        "mobile_4g5g",
        "gtp || gtpv2 || ngap || nas-eps || nas-5gs || s1ap || pfcp || diameter",
        [
            "frame.number",
            "frame.time_epoch",
            "ip.src",
            "ip.dst",
            "udp.stream",
            "tcp.stream",
            "gtp.message_type",
            "gtpv2.message_type",
            "ngap.procedureCode",
            "nas_eps.emm.type",
            "nas_5gs.mm.type",
            "pfcp.message_type",
            "diameter.cmd.code",
        ],
    )
    mobile_msgs = Counter()
    for r in mobile["rows"]:
        for f in (
            "gtp.message_type",
            "gtpv2.message_type",
            "ngap.procedureCode",
            "nas_eps.emm.type",
            "nas_5gs.mm.type",
            "pfcp.message_type",
            "diameter.cmd.code",
        ):
            v = first_agg(r.get(f, ""))
            if v:
                mobile_msgs[f"{f}:{v}"] += 1
    modules["mobile_4g5g"] = {"total_rows": len(mobile["rows"]), "missing_fields": mobile["missing_fields"], "top_messages": mobile_msgs.most_common(80)}

    # SCSI
    scsi = scan_module(
        "scsi",
        "scsi",
        ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "tcp.stream", "scsi.opcode", "scsi.lun", "scsi.cdb", "scsi.data"],
    )
    scsi_op = Counter()
    for r in scsi["rows"]:
        op = first_agg(r.get("scsi.opcode", ""))
        if op:
            scsi_op[op] += 1
        for t in decode_payload(r.get("scsi.data", "")):
            add_text("scsi_data", r, t)
    modules["scsi"] = {"total_rows": len(scsi["rows"]), "missing_fields": scsi["missing_fields"], "opcodes": scsi_op.most_common(40)}

    # IPID analysis
    ipid = scan_module("ipid", "ip", ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "ip.id"])
    seq_by_src: Dict[str, List[int]] = defaultdict(list)
    for r in ipid["rows"]:
        src = first_agg(r.get("ip.src", ""))
        val = first_agg(r.get("ip.id", ""))
        if not src or not val:
            continue
        try:
            n = int(val, 0)
        except Exception:
            try:
                n = int(val, 16)
            except Exception:
                continue
        seq_by_src[src].append(n)
    ipid_findings: List[Dict[str, Any]] = []
    for src, arr in seq_by_src.items():
        if len(arr) < 25:
            continue
        diffs = [((arr[i] - arr[i - 1]) + 65536) % 65536 for i in range(1, len(arr))]
        small_step = sum(1 for d in diffs if d in {1, 2, 3}) / max(1, len(diffs))
        if small_step > 0.8:
            ipid_findings.append({"src": src, "packets": len(arr), "small_step_ratio": round(small_step, 4)})
            add_event(
                {"frame.number": "", "frame.time_epoch": "", "ip.src": src, "ip.dst": ""},
                "ip",
                "predictable_ipid",
                f"Predictable IPID sequence observed for {src}",
                "medium",
                "Reconnaissance",
            )
    modules["ipid"] = {"total_rows": len(ipid["rows"]), "missing_fields": ipid["missing_fields"], "predictable_sources": ipid_findings[:60]}

    # Cobalt Strike and WinRM protocol-focused analysis
    cobalt_hits: List[Dict[str, Any]] = []
    winrm_msgs: List[Dict[str, Any]] = []
    winrm_payload_rows: List[Dict[str, Any]] = []
    winrm_spnego_seen_frames = 0
    winrm_spnego_parse_fail_reasons = Counter()
    winrm_spnego_parse_fail_samples: List[Dict[str, Any]] = []
    for r in http["rows"]:
        uri = first_agg(r.get("http.request.full_uri", "")) or first_agg(r.get("http.request.uri", ""))
        ua = first_agg(r.get("http.user_agent", ""))
        file_data_raw = first_agg(r.get("http.file_data", ""))
        body = " ".join(decode_payload(r.get("http.file_data", "")))
        if ua:
            add_text("http_ua", r, ua)
        blob = f"{uri} {ua} {body}"
        if blob and (COBALT_HTTP_PAT.search(blob) or COBALT_UA_PAT.search(ua)):
            hit = {
                "frame": first_agg(r.get("frame.number", "")),
                "src": first_agg(r.get("ip.src", "")),
                "dst": first_agg(r.get("ip.dst", "")),
                "uri": short(uri, 220),
                "ua": short(ua, 220),
            }
            if len(cobalt_hits) < 160:
                cobalt_hits.append(hit)
            add_event(r, "http", "cobalt_strike_suspect", f"CobaltStrike-like HTTP pattern: {clean_text(uri or ua)}", "high", "Command and Control")

        if "wsman" in (uri or "").lower() or "winrm" in (uri or "").lower():
            frame = first_agg(r.get("frame.number", ""))
            src = first_agg(r.get("ip.src", ""))
            dst = first_agg(r.get("ip.dst", ""))
            stream = first_agg(r.get("tcp.stream", ""))
            decoded_chunks: List[str] = []
            for c in B64_CAND.findall(body):
                if len(c) < 40:
                    continue
                try:
                    d = clean_text(base64.b64decode(c + ("=" * ((4 - len(c) % 4) % 4)), validate=False).decode("utf-8", errors="ignore"))
                except Exception:
                    continue
                if d:
                    decoded_chunks.append(short(d, 320))
                    add_text("winrm_decoded", r, d)
            cmd = ""
            m = WINRM_CMD_PAT.search(" ".join(decoded_chunks) + " " + body)
            if m:
                cmd = clean_text(m.group(0))
                add_event(r, "winrm", "winrm_command_trace", f"WinRM command trace: {clean_text(cmd)}", "high", "Execution / Lateral Movement")
            spnego_diag = _parse_winrm_spnego_payload_from_http_file_data(file_data_raw, with_diag=True)
            spnego_info = spnego_diag if isinstance(spnego_diag, dict) and bool(spnego_diag.get("parse_ok")) else None
            if isinstance(spnego_diag, dict):
                if bool(spnego_diag.get("parse_ok")):
                    winrm_spnego_seen_frames += 1
                else:
                    reason = str(spnego_diag.get("parse_reason", "") or "").strip() or "parse_failed"
                    if reason not in {"no_payload_tokens", "missing_spnego_marker", "non_hex_token"}:
                        winrm_spnego_seen_frames += 1
                        winrm_spnego_parse_fail_reasons[reason] += 1
                        if len(winrm_spnego_parse_fail_samples) < 40:
                            winrm_spnego_parse_fail_samples.append(
                                {
                                    "frame": frame,
                                    "stream": stream,
                                    "src": src,
                                    "dst": dst,
                                    "reason": reason,
                                }
                            )
            if spnego_info:
                winrm_payload_rows.append(
                    {
                        "frame": frame,
                        "src": src,
                        "dst": dst,
                        "stream": stream,
                        "uri": short(uri, 220),
                        "signature_seq": int(spnego_info.get("signature_seq", 0) or 0),
                        "signature_hex": str(spnego_info.get("signature_hex", "") or ""),
                        "signature_version": int(spnego_info.get("signature_version", 0) or 0),
                        "original_type": str(spnego_info.get("original_type", "") or ""),
                        "original_length": int(spnego_info.get("original_length", 0) or 0),
                        "ciphertext_len": int(spnego_info.get("ciphertext_len", 0) or 0),
                        "ciphertext": spnego_info.get("ciphertext", b""),
                        "_row": r,
                    }
                )
            if len(winrm_msgs) < 200:
                winrm_msgs.append(
                    {
                        "frame": frame,
                        "src": src,
                        "dst": dst,
                        "stream": stream,
                        "uri": short(uri, 220),
                        "command_hint": short(cmd, 220),
                        "decoded_samples": decoded_chunks[:3],
                        "spnego_encrypted": bool(spnego_info),
                        "spnego_seq": int(spnego_info.get("signature_seq", 0) or 0) if spnego_info else 0,
                        "original_content_length": int(spnego_info.get("original_length", 0) or 0) if spnego_info else 0,
                    }
                )

    ws_mode = str(getattr(args, "ws_mode", "auto") or "auto").strip().lower()
    ws_style = str(getattr(args, "ws_style", "auto") or "auto").strip().lower()
    ws_keyword = str(getattr(args, "ws_keyword", "") or "").strip().lower()
    ws_secret = str(getattr(args, "ws_secret", "") or "").strip()
    ws_filter = str(getattr(args, "ws_filter", "") or "").strip().lower()
    winrm_mode = str(getattr(args, "winrm_mode", "ntlm") or "ntlm").strip().lower()
    winrm_port = str(getattr(args, "winrm_port", "") or "").strip()
    shiro_mode = str(getattr(args, "shiro_mode", "auto") or "auto").strip().lower()
    shiro_keyword = str(getattr(args, "shiro_keyword", "rememberMe") or "rememberMe").strip()
    shiro_key = str(getattr(args, "shiro_key", "") or "").strip()

    filtered_winrm_msgs: List[Dict[str, Any]] = []
    for item in winrm_msgs:
        uri_low = str(item.get("uri", "") or "").lower()
        if winrm_port and f":{winrm_port}" not in uri_low and f"/{winrm_port}/" not in uri_low and winrm_port not in uri_low:
            continue
        item["mode"] = winrm_mode
        if filtered_winrm_msgs.__len__() < 200:
            filtered_winrm_msgs.append(item)
    filtered_winrm_payload_rows: List[Dict[str, Any]] = []
    for item in winrm_payload_rows:
        uri_low = str(item.get("uri", "") or "").lower()
        if winrm_port and f":{winrm_port}" not in uri_low and f"/{winrm_port}/" not in uri_low and winrm_port not in uri_low:
            continue
        filtered_winrm_payload_rows.append(item)

    modules["cobalt_strike"] = {"suspect_hits": len(cobalt_hits), "samples": cobalt_hits[:80]}
    modules["winrm"] = {
        "messages": len(filtered_winrm_msgs),
        "samples": filtered_winrm_msgs[:120],
        "mode": winrm_mode,
        "port_filter": winrm_port,
        "encrypted_frames": len(filtered_winrm_payload_rows),
        "decrypted_frames": 0,
        "decrypt_hint": ("WinRM payload appears SPNEGO-encrypted; provide NTLM password/hash to decrypt." if filtered_winrm_payload_rows else ""),
    }

    # Webshell / Behinder / Godzilla style encrypted traffic heuristics and partial decode
    webshell_samples: List[Dict[str, Any]] = []
    webshell_keys = Counter()
    behinder_variant_counter = Counter()
    for r in http["rows"]:
        uri = first_agg(r.get("http.request.full_uri", "")) or first_agg(r.get("http.request.uri", ""))
        body_raw = first_agg(r.get("http.file_data", ""))
        body = " ".join(decode_payload(r.get("http.file_data", "")))
        method_raw = clean_text(first_agg(r.get("http.request.method", ""))).upper()
        status_raw = clean_text(first_agg(r.get("http.response.code", "")))
        cookie = first_agg(r.get("http.cookie", ""))
        auth = first_agg(r.get("http.authorization", ""))
        blob = f"{uri} {body_raw} {body} {cookie} {auth}"
        if not blob:
            continue
        hit = False
        style = ""
        is_behinder_hit = False
        blob_low = blob.lower()
        if shiro_keyword.lower() in blob_low and "rememberme" in shiro_keyword.lower():
            style = "Shiro"
            hit = True
        if BEHINDER_CODE_PAT.search(blob):
            style = "Behinder"
            hit = True
        if re.search(r"(?i)(assert\(|eval\(|base64_decode\(|passthru\(|system\()", blob):
            style = "Webshell-code"
            hit = True
        if re.search(r"(?i)(godzilla|methodName=|(?:^|[\s?&])data=[^&\s]{16,}(?:&|$)|\bok\|[a-z0-9+/=_\-]{16,}\|end\b)", blob):
            style = "Godzilla"
            hit = True
        if re.search(r"(?i)(antsword|antSword|eval%28base64_decode|aspxerrorpath)", blob):
            style = "AntSword"
            hit = True
        if re.search(r"(?i)(caidao|z0=|z1=|z2=|eval\(request)", blob):
            style = "ChinaChopper"
            hit = True
        if re.search(r"(?i)(tianxie|replyData|shellcode|openapi)", blob):
            style = "Tianxie"
            hit = True
        if re.search(r"(?i)(?:^|[\s?&])pass=[^&\s]{8,}", blob):
            style = style or "ChinaChopper"
            hit = True
        if re.search(r"(?i)(?:^|[\s?&])_g=[^&\s]{24,}", blob):
            style = style or "Behinder"
            hit = True
        if "mgcv4:" in blob_low:
            style = style or "Behinder"
            hit = True
        if re.search(r"(?i)\bok\|[a-z0-9+/=_\-]{16,}\|end\b", blob):
            style = style or "Godzilla"
            hit = True
        if (not hit) and status_raw and body and re.fullmatch(r"[A-Za-z0-9+/=_:\-|]{24,4096}", body.strip()):
            response_decoded = _decode_webshell_b64_candidates(body.strip(), max_items=3)
            if response_decoded:
                hit = True
                uri_low = str(uri or "").lower()
                body_low = body.lower()
                if "mgcv4:" in body_low or ("upload.php" in uri_low and "sync" in uri_low):
                    style = "Behinder"
                elif "ok|" in body_low or "gateway" in uri_low:
                    style = "Godzilla"
                else:
                    style = style or "ChinaChopper"
        if (
            BEHINDER_V3_PAT.search(blob)
            or BEHINDER_V4_PAT.search(blob)
            or BEHINDER_MOD_PAT.search(blob)
            or ("mgcv4:" in blob_low)
            or bool(re.search(r"(?i)(?:^|[\s?&])_g=[^&\s]{24,}", blob))
        ):
            is_behinder_hit = True
            hit = True
        key_cands = WEBSHELL_KEY_PAT.findall(blob)
        if key_cands:
            hit = True
            for k in key_cands:
                webshell_keys[k.lower()] += 1
        if ws_keyword and ws_keyword not in blob_low:
            continue
        if ws_filter and ws_filter not in uri.lower() and ws_filter not in blob_low:
            continue
        if ws_style not in {"", "auto"}:
            mode_map = {
                "godzilla": "Godzilla",
                "behinder": "Behinder",
                "antsword": "AntSword",
                "caidao": "ChinaChopper",
                "tianxie": "Tianxie",
            }
            if style and style != mode_map.get(ws_style, style):
                continue
            if not style:
                style = mode_map.get(ws_style, ws_style)
                hit = True
        if not hit:
            continue

        decoded_parts: List[str] = []
        decoded_seen = set()
        for c in B64_CAND.findall(blob):
            if len(c) < 16:
                continue
            for dec in _decode_webshell_b64_candidates(c, max_items=4):
                k = dec[:220].lower()
                if k in decoded_seen:
                    continue
                decoded_seen.add(k)
                decoded_parts.append(short(dec, 320))
                if len(decoded_parts) >= 8:
                    break
            if len(decoded_parts) >= 8:
                break

        body_query_source = body if body else body_raw
        try:
            parsed_pairs = urllib.parse.parse_qsl(urllib.parse.unquote_plus(body_query_source or ""), keep_blank_values=True)
        except Exception:
            parsed_pairs = []
        param_map: Dict[str, str] = {}
        for k, v in parsed_pairs:
            kk = clean_text(str(k or "")).strip()
            vv = clean_text(str(v or "")).strip()
            if kk and vv:
                param_map[kk] = vv
        for key_name in ("pass", "_g", "payload", "data"):
            raw_v = param_map.get(key_name, "")
            if not raw_v:
                continue
            for dec in _decode_webshell_b64_candidates(raw_v, max_items=3):
                k = dec[:220].lower()
                if k in decoded_seen:
                    continue
                decoded_seen.add(k)
                decoded_parts.append(short(dec, 320))
                if len(decoded_parts) >= 8:
                    break
            if len(decoded_parts) >= 8:
                break

        if style in {"Behinder", "ChinaChopper", "Godzilla"} and not decoded_parts and body:
            if len(body) >= 12:
                decoded_parts.append(short(clean_text(urllib.parse.unquote_plus(body)), 320))

        behinder_variant = ""
        behinder_variant_label = ""
        if is_behinder_hit:
            behinder_variant = _detect_behinder_variant(blob, body_query_source, decoded_parts, param_map)
            if behinder_variant:
                behinder_variant_counter[behinder_variant] += 1
            behinder_variant_label = {
                "behinder_v3": "behinder-v3",
                "behinder_v4": "behinder-v4",
                "behinder_modified": "behinder-modified",
                "behinder_generic": "behinder-generic",
            }.get(behinder_variant, "behinder-generic")

        command_hint = ""
        command_candidates: List[str] = []
        for src_txt in decoded_parts[:6]:
            for typ, pat in CMD_PATTERNS:
                for m in pat.finditer(src_txt):
                    cmd = m.group(0) if typ != "uri_cmd" else urllib.parse.unquote_plus(m.group(1))
                    cmd = clean_text(cmd)
                    if not cmd:
                        continue
                    command_candidates.append(short(cmd, 220))
                    if len(command_candidates) >= 6:
                        break
                if len(command_candidates) >= 6:
                    break
            if len(command_candidates) >= 6:
                break
        if not command_candidates:
            q_cmd = param_map.get("cmd", "") or param_map.get("command", "") or param_map.get("exec", "")
            if q_cmd:
                command_candidates.append(short(clean_text(q_cmd), 220))
        if command_candidates:
            command_hint = command_candidates[0]
        method = clean_text(first_agg(r.get("http.request.method", ""))).upper()
        status = clean_text(first_agg(r.get("http.response.code", "")))
        stream = first_agg(r.get("tcp.stream", ""))
        time_epoch = as_float(first_agg(r.get("frame.time_epoch", "")))
        time_s = render_time(time_epoch)
        is_response = bool(status and not method)
        action = ""
        style_for_action = style or "webshell-like"
        if is_behinder_hit:
            style_for_action = f"behinder/{behinder_variant or 'behinder_generic'}"
        if command_hint:
            action = f"WebShell({style_for_action}) command: {short(command_hint, 160)}"
        elif method:
            action = f"WebShell({style_for_action}) request: HTTP {method} {short(uri, 160)}"
        elif status:
            action = f"WebShell({style_for_action}) response: HTTP {status} {short(uri, 160)}"
        else:
            action = f"WebShell({style_for_action}) traffic: {short(uri or body, 160)}"
        item = {
            "frame": first_agg(r.get("frame.number", "")),
            "time": time_s,
            "src": first_agg(r.get("ip.src", "")),
            "dst": first_agg(r.get("ip.dst", "")),
            "stream": stream,
            "method": method,
            "status": status,
            "uri": short(uri, 220),
            "style": style or "webshell-like",
            "keys": sorted(set([x.lower() for x in key_cands]))[:10],
            "decoded_samples": decoded_parts[:8],
            "command_hint": command_hint,
            "what_happened": action,
            "likely_intent": "Execute remote commands via webshell and return command output or collected data.",
            "is_response": is_response,
            "family": "behinder" if is_behinder_hit else "",
            "variant": behinder_variant,
            "variant_label": behinder_variant_label,
            "style_display": style_for_action,
            "keyword_filter": ws_keyword,
            "display_filter": ws_filter,
            "manual_secret": short(ws_secret, 48) if ws_secret else "",
        }
        if shiro_mode == "manual" and style == "Shiro" and shiro_key:
            item["manual_secret"] = short(shiro_key, 48)
        elif ws_mode == "manual" and ws_secret:
            item["manual_secret"] = short(ws_secret, 48)
        if len(webshell_samples) < 240:
            webshell_samples.append(item)
        add_event(
            r,
            "http",
            "webshell_suspect",
            f"{item['style']} candidate: {short((method + ' ' + uri).strip() if method else (uri or body), 180)}",
            "high",
            "Command and Control / Execution",
        )
        for dec in decoded_parts[:2]:
            add_text("webshell_decoded", r, dec)

    modules["webshell"] = {
        "suspect_count": len(webshell_samples),
        "top_keys": webshell_keys.most_common(30),
        "samples": webshell_samples[:120],
        "behinder_variants": behinder_variant_counter.most_common(10),
        "behinder_coverage": {
            "v3": int(behinder_variant_counter.get("behinder_v3", 0)),
            "v4": int(behinder_variant_counter.get("behinder_v4", 0)),
            "modified": int(behinder_variant_counter.get("behinder_modified", 0)),
            "generic": int(behinder_variant_counter.get("behinder_generic", 0)),
            "total": int(sum(behinder_variant_counter.values())),
        },
        "behinder_unified": True,
        "mode": ws_mode,
        "style": ws_style,
        "keyword": ws_keyword,
        "filter": ws_filter,
        "manual_secret_hint": short(ws_secret, 48) if ws_secret else "",
    }
    modules["shiro_crypto"] = {
        "rememberme_hits": modules.get("shiro", {}).get("rememberme_hits", 0),
        "samples": modules.get("shiro", {}).get("samples", [])[:80],
        "mode": shiro_mode,
        "keyword": shiro_keyword,
        "manual_key_hint": short(shiro_key, 48) if shiro_key else "",
    }

    # EV3 extraction hinting (LEGO EV3 traces often appear over Bluetooth/USB serial payloads)
    ev3_hits: List[Dict[str, Any]] = []
    for src_name, rows in [("bluetooth", bt["rows"]), ("usb", usb["rows"]), ("raw", [])]:
        if not rows:
            continue
        for r in rows:
            cand = " ".join(
                decode_payload(r.get("btatt.value", ""))
                + decode_payload(r.get("usb.capdata", ""))
                + decode_payload(r.get("usbhid.data", ""))
            )
            if not cand:
                continue
            if re.search(r"(?i)\bev3\b|lego", cand):
                ev3_hits.append(
                    {
                        "source": src_name,
                        "frame": first_agg(r.get("frame.number", "")),
                        "sample": short(cand, 220),
                    }
                )
                if len(ev3_hits) >= 120:
                    break
        if len(ev3_hits) >= 120:
            break
    modules["ev3"] = {"hits": len(ev3_hits), "samples": ev3_hits[:80]}

    update_progress(7, progress_steps, "Scanning generic payloads")
    # Generic payload fallback
    raw = scan_module(
        "raw",
        "data || data-text-lines || tcp.payload || udp.payload",
        [
            "frame.number",
            "frame.time_epoch",
            "ip.src",
            "ip.dst",
            "tcp.stream",
            "udp.stream",
            "tcp.srcport",
            "tcp.dstport",
            "udp.srcport",
            "udp.dstport",
            "tcp.seq",
            "tcp.payload",
            "udp.payload",
            "data.text",
            "data.data",
        ],
        args.generic_limit,
    )
    added = 0
    stream_payload: Dict[Tuple[str, str, str, str, str], Dict[str, Any]] = {}
    stream_payload_dir = out_dir / "stream_payloads"
    ensure_dir(stream_payload_dir)
    stream_artifacts: List[Dict[str, Any]] = []
    max_stream_artifacts = 260
    artifact_seen = set()

    def append_bucket_payload(bucket: Dict[str, Any], raw_b: bytes) -> None:
        if not raw_b:
            return
        if len(bucket["payload"]) >= 1024 * 1024:
            return
        remain = 1024 * 1024 - len(bucket["payload"])
        if remain <= 0:
            return
        bucket["payload"].extend(raw_b[:remain])

    def _parse_int_token(raw: Any) -> Optional[int]:
        if raw is None:
            return None
        s = str(raw).strip()
        if not s:
            return None
        m = re.search(r"-?\d+", s)
        if not m:
            return None
        try:
            return int(m.group(0))
        except Exception:
            return None

    def append_bucket_segment(
        bucket: Dict[str, Any],
        raw_b: bytes,
        frame_no: Optional[int],
        seq_no: Optional[int],
        source: str,
    ) -> None:
        if not raw_b:
            return
        cap = 1024 * 1024
        used = int(bucket.get("segment_bytes", 0))
        if used >= cap:
            return
        segs = bucket.get("segments", [])
        if len(segs) >= 8192:
            return
        remain = cap - used
        if remain <= 0:
            return
        chunk = bytes(raw_b[:remain])
        if not chunk:
            return
        segs.append(
            {
                "frame": frame_no,
                "seq": seq_no,
                "source": source,
                "data": chunk,
            }
        )
        bucket["segment_bytes"] = used + len(chunk)

    def _extract_chunk_order_hint(raw_b: bytes) -> Optional[Tuple[int, int, bytes]]:
        if not raw_b:
            return None
        head = raw_b[:220]
        patterns = [
            re.compile(rb"^\s*(?:part|chunk|seg(?:ment)?|index|idx|seq)\s*[:=#]?\s*(\d{1,6})\s*(?:/|of)\s*(\d{1,6})\s*[:|,\- ]*\s*", re.IGNORECASE),
            re.compile(rb"^\s*(?:chunk|part|index|idx|seq)\s*[:=#]?\s*(\d{1,6})\s*[,;| ]+\s*(?:total|all|count|num)\s*[:=#]?\s*(\d{1,6})\s*[:|,\- ]*\s*", re.IGNORECASE),
            re.compile(rb"^\s*(\d{1,6})\s*/\s*(\d{1,6})\s*[:|,\- ]+\s*", re.IGNORECASE),
        ]
        for rgx in patterns:
            m = rgx.match(head)
            if not m:
                continue
            try:
                idx = int(m.group(1))
                total = int(m.group(2))
            except Exception:
                continue
            if idx <= 0 or total <= 0 or idx > total or total > 4096:
                continue
            body = raw_b[m.end() :] or raw_b
            return (idx, total, body)
        return None

    def _reassemble_tcp_by_seq(segments: List[Dict[str, Any]], max_bytes: int = 1024 * 1024) -> Tuple[bytes, Dict[str, Any]]:
        rows: List[Tuple[int, int, bytes]] = []
        for s in segments:
            seq = s.get("seq", None)
            if not isinstance(seq, int):
                continue
            data = bytes(s.get("data", b""))
            if not data:
                continue
            frame = s.get("frame", None)
            frame_i = frame if isinstance(frame, int) else 0
            rows.append((seq, frame_i, data))
        if len(rows) < 2:
            return b"", {}

        rows.sort(key=lambda x: (x[0], x[1]))
        out = bytearray()
        cur_end_seq: Optional[int] = None
        used = 0
        skipped_overlap = 0
        for seq, _frame, data in rows:
            if cur_end_seq is None:
                chunk = data[:max_bytes]
                out.extend(chunk)
                cur_end_seq = seq + len(chunk)
                used += 1
                if len(out) >= max_bytes:
                    break
                continue

            if seq < cur_end_seq:
                overlap = cur_end_seq - seq
                if overlap >= len(data):
                    skipped_overlap += 1
                    continue
                data = data[overlap:]

            if not data:
                continue
            remain = max_bytes - len(out)
            if remain <= 0:
                break
            chunk = data[:remain]
            out.extend(chunk)
            cur_end_seq = seq + len(chunk)
            used += 1
            if len(out) >= max_bytes:
                break

        if not out:
            return b"", {}
        return (
            bytes(out),
            {
                "method": "tcp_seq",
                "segments_used": used,
                "segments_total": len(rows),
                "skipped_overlap": skipped_overlap,
            },
        )

    def _reassemble_by_chunk_order(segments: List[Dict[str, Any]], max_bytes: int = 1024 * 1024) -> Tuple[bytes, Dict[str, Any]]:
        hints: List[Tuple[int, int, int, bytes]] = []
        for s in segments:
            data = bytes(s.get("data", b""))
            if not data:
                continue
            hint = _extract_chunk_order_hint(data)
            if not hint:
                continue
            idx, total, body = hint
            frame = s.get("frame", None)
            frame_i = frame if isinstance(frame, int) else 0
            hints.append((idx, total, frame_i, body))
        if len(hints) < 2:
            return b"", {}

        total_counter = Counter([x[1] for x in hints])
        total = int(total_counter.most_common(1)[0][0])
        rows = [x for x in hints if int(x[1]) == total]
        if len(rows) < 2:
            return b"", {}

        rows.sort(key=lambda x: (x[0], x[2]))
        idx_map: Dict[int, bytes] = {}
        for idx, _tot, _frame, body in rows:
            if idx not in idx_map or len(body) > len(idx_map[idx]):
                idx_map[idx] = body

        present = len(idx_map)
        if present < 2:
            return b"", {}
        if total >= 4 and float(present) / float(total) < 0.25:
            return b"", {}

        out = bytearray()
        appended = 0
        for i in range(1, total + 1):
            bpart = idx_map.get(i, b"")
            if not bpart:
                continue
            remain = max_bytes - len(out)
            if remain <= 0:
                break
            out.extend(bpart[:remain])
            appended += 1
            if len(out) >= max_bytes:
                break
        if not out or appended < 2:
            return b"", {}
        return (
            bytes(out),
            {
                "method": "chunk_order",
                "chunks_total": total,
                "chunks_present": present,
                "chunks_used": appended,
            },
        )

    def _finalize_bucket_payload(bucket: Dict[str, Any]) -> Tuple[bytes, Dict[str, Any]]:
        fallback = bytes(bucket.get("payload", b""))
        segs = list(bucket.get("segments", []) or [])
        if not segs:
            return fallback, {"method": "append"}

        stream_name = str(bucket.get("stream", ""))
        if stream_name.startswith("tcp:"):
            tcp_data, tcp_meta = _reassemble_tcp_by_seq(segs)
            if tcp_data:
                return tcp_data, tcp_meta

        chunk_data, chunk_meta = _reassemble_by_chunk_order(segs)
        if chunk_data:
            return chunk_data, chunk_meta

        ordered = sorted(
            segs,
            key=lambda x: (
                x.get("frame") is None,
                int(x.get("frame", 0) or 0),
            ),
        )
        out = bytearray()
        for s in ordered:
            data = bytes(s.get("data", b""))
            if not data:
                continue
            remain = 1024 * 1024 - len(out)
            if remain <= 0:
                break
            out.extend(data[:remain])
        if out:
            return bytes(out), {"method": "frame_order", "segments_used": len(ordered)}
        return fallback, {"method": "append"}

    for r in raw["rows"]:
        frame = first_agg(r.get("frame.number", ""))
        epoch = first_agg(r.get("frame.time_epoch", ""))
        src = first_agg(r.get("ip.src", ""))
        dst = first_agg(r.get("ip.dst", ""))
        tcp_stream = first_agg(r.get("tcp.stream", ""))
        udp_stream = first_agg(r.get("udp.stream", ""))
        src_port = first_agg(r.get("tcp.srcport", "")) or first_agg(r.get("udp.srcport", ""))
        dst_port = first_agg(r.get("tcp.dstport", "")) or first_agg(r.get("udp.dstport", ""))
        stream_key = f"tcp:{tcp_stream}" if tcp_stream else (f"udp:{udp_stream}" if udp_stream else "unknown")
        bucket_key = (stream_key, src, dst, src_port, dst_port)
        bucket = stream_payload.get(bucket_key)
        if bucket is None:
            bucket = {
                "stream": stream_key,
                "src": src,
                "dst": dst,
                "src_port": src_port,
                "dst_port": dst_port,
                "first_frame": frame,
                "last_frame": frame,
                "first_time_epoch": epoch,
                "last_time_epoch": epoch,
                "packet_count": 0,
                "hex_packet_count": 0,
                "payload": bytearray(),
                "segments": [],
                "segment_bytes": 0,
                "seq_samples": [],
            }
            stream_payload[bucket_key] = bucket
        bucket["packet_count"] = int(bucket.get("packet_count", 0)) + 1
        bucket["last_frame"] = frame
        bucket["last_time_epoch"] = epoch
        seq_val = first_agg(r.get("tcp.seq", ""))
        if seq_val and len(bucket["seq_samples"]) < 40:
            bucket["seq_samples"].append(seq_val)
        frame_no = _parse_int_token(frame)
        seq_no = _parse_int_token(seq_val) if stream_key.startswith("tcp:") else None

        for t in decode_payload(r.get("data.text", "")):
            add_text("raw_text", r, t)
            added += 1
            try:
                raw_b = t.encode("utf-8", errors="ignore")
            except Exception:
                raw_b = b""
            append_bucket_payload(bucket, raw_b)
            append_bucket_segment(bucket, raw_b, frame_no, None, "data.text")

        hex_added = False
        for part in split_agg(r.get("data.data", "")):
            p = part.strip()
            if not p:
                continue
            if is_hex(p):
                try:
                    raw_b = bytes.fromhex(p)
                except Exception:
                    raw_b = b""
                if raw_b:
                    hex_added = True
                    append_bucket_payload(bucket, raw_b)
                    append_bucket_segment(bucket, raw_b, frame_no, seq_no, "data.data")
            for t in decode_payload(p):
                add_text("raw_data", r, t)
                added += 1
        if hex_added:
            bucket["hex_packet_count"] = int(bucket.get("hex_packet_count", 0)) + 1

        payload_hex_added = False
        for payload_field in ("tcp.payload", "udp.payload"):
            for part in split_agg(r.get(payload_field, "")):
                p = part.strip().lower()
                if not p:
                    continue
                if not is_hex(p):
                    continue
                try:
                    raw_b = bytes.fromhex(p)
                except Exception:
                    raw_b = b""
                if not raw_b:
                    continue
                payload_hex_added = True
                append_bucket_payload(bucket, raw_b)
                append_bucket_segment(bucket, raw_b, frame_no, seq_no, payload_field)
                for t in decode_payload(p):
                    add_text(f"{payload_field}_text", r, t)
                    added += 1
                for s in extract_printable_runs(raw_b, min_len=4, max_items=10):
                    add_text(f"{payload_field}_ascii", r, s)
                    added += 1
                if raw_b.count(0) * 1.0 >= max(2.0, len(raw_b) * 0.18):
                    try:
                        txt16 = clean_text(raw_b.decode("utf-16le", errors="ignore"))
                    except Exception:
                        txt16 = ""
                    if len(txt16) >= 4:
                        add_text(f"{payload_field}_utf16le", r, txt16)
                        added += 1
        if payload_hex_added:
            bucket["hex_packet_count"] = int(bucket.get("hex_packet_count", 0)) + 1

    for b in stream_payload.values():
        rebuilt, meta = _finalize_bucket_payload(b)
        if rebuilt:
            b["payload"] = bytearray(rebuilt)
        b["reassembly_method"] = str(meta.get("method", "append"))
        b["segment_count"] = len(list(b.get("segments", []) or []))
        if "chunks_total" in meta:
            b["chunk_total"] = int(meta.get("chunks_total", 0) or 0)
            b["chunk_present"] = int(meta.get("chunks_present", 0) or 0)

    follow_added = 0
    follow_rows_scanned = 0
    follow_streams_total = 0
    follow_text_streams = 0
    if plaintext_rules:
        follow_limit = int(getattr(args, "follow_row_limit", 0) or 0)
        follow = scan_module(
            "stream_follow_plaintext",
            "tcp || udp || data || data-text-lines",
            [
                "frame.number",
                "frame.time_epoch",
                "ip.src",
                "ip.dst",
                "tcp.stream",
                "udp.stream",
                "tcp.srcport",
                "tcp.dstport",
                "udp.srcport",
                "udp.dstport",
                "tcp.payload",
                "udp.payload",
                "data.text",
                "data.data",
            ],
            follow_limit if follow_limit > 0 else None,
        )
        follow_rows_scanned = len(follow["rows"])
        follow_buckets: Dict[Tuple[str, str, str, str, str], Dict[str, Any]] = {}
        follow_payload_cap = max(2 * 1024 * 1024, int(args.max_text_chars) * 64)

        def append_follow_payload(bucket: Dict[str, Any], raw_b: bytes) -> None:
            if not raw_b:
                return
            if len(bucket["payload"]) >= follow_payload_cap:
                return
            remain = follow_payload_cap - len(bucket["payload"])
            if remain <= 0:
                return
            bucket["payload"].extend(raw_b[:remain])

        for r in follow["rows"]:
            frame = first_agg(r.get("frame.number", ""))
            epoch = first_agg(r.get("frame.time_epoch", ""))
            src = first_agg(r.get("ip.src", ""))
            dst = first_agg(r.get("ip.dst", ""))
            tcp_stream = first_agg(r.get("tcp.stream", ""))
            udp_stream = first_agg(r.get("udp.stream", ""))
            src_port = first_agg(r.get("tcp.srcport", "")) or first_agg(r.get("udp.srcport", ""))
            dst_port = first_agg(r.get("tcp.dstport", "")) or first_agg(r.get("udp.dstport", ""))
            stream_key = f"tcp:{tcp_stream}" if tcp_stream else (f"udp:{udp_stream}" if udp_stream else f"frame:{frame}")
            bucket_key = (stream_key, src, dst, src_port, dst_port)
            bucket = follow_buckets.get(bucket_key)
            if bucket is None:
                bucket = {
                    "stream": stream_key,
                    "src": src,
                    "dst": dst,
                    "src_port": src_port,
                    "dst_port": dst_port,
                    "first_frame": frame,
                    "last_frame": frame,
                    "first_time_epoch": epoch,
                    "last_time_epoch": epoch,
                    "packet_count": 0,
                    "payload": bytearray(),
                }
                follow_buckets[bucket_key] = bucket
            bucket["packet_count"] = int(bucket.get("packet_count", 0)) + 1
            bucket["last_frame"] = frame
            bucket["last_time_epoch"] = epoch

            for t in decode_payload(r.get("data.text", "")):
                try:
                    raw_b = t.encode("utf-8", errors="ignore")
                except Exception:
                    raw_b = b""
                append_follow_payload(bucket, raw_b)

            for payload_field in ("tcp.payload", "udp.payload", "data.data"):
                for part in split_agg(r.get(payload_field, "")):
                    p = part.strip().lower()
                    if not p or (not is_hex(p)):
                        continue
                    try:
                        raw_b = bytes.fromhex(p)
                    except Exception:
                        raw_b = b""
                    append_follow_payload(bucket, raw_b)

        follow_streams_total = len(follow_buckets)
        for b in follow_buckets.values():
            payload = bytes(b.get("payload", b""))
            if len(payload) < 4:
                continue
            text_candidates: List[str] = []
            txt_u8 = clean_text(payload.decode("utf-8", errors="ignore"))
            if len(txt_u8) >= 4 and not is_hex_dump_like_text(txt_u8):
                text_candidates.append(txt_u8)
            if payload.count(0) * 1.0 >= max(2.0, len(payload) * 0.18):
                txt_u16 = clean_text(payload.decode("utf-16le", errors="ignore"))
                if len(txt_u16) >= 4 and not is_hex_dump_like_text(txt_u16):
                    text_candidates.append(txt_u16)
            runs = extract_printable_runs(payload, min_len=4, max_items=720)
            if runs:
                joined = clean_text(" ".join(runs))
                if len(joined) >= 4 and not is_hex_dump_like_text(joined):
                    text_candidates.append(joined)
            if not text_candidates:
                continue
            best = max(text_candidates, key=len)
            if len(best) < 4:
                continue
            row_meta: Dict[str, str] = {
                "frame.number": str(b.get("first_frame", "")),
                "frame.time_epoch": str(b.get("first_time_epoch", "")),
                "ip.src": str(b.get("src", "")),
                "ip.dst": str(b.get("dst", "")),
            }
            stream_name = str(b.get("stream", ""))
            if stream_name.startswith("tcp:"):
                row_meta["tcp.stream"] = stream_name.split(":", 1)[1]
            elif stream_name.startswith("udp:"):
                row_meta["udp.stream"] = stream_name.split(":", 1)[1]
            add_text("follow_stream_text", row_meta, best, force=True, max_chars=max(int(args.max_text_chars) * 12, 65536))
            follow_added += 1
            follow_text_streams += 1

    modules["stream_follow_plaintext"] = {
        "enabled": bool(plaintext_rules),
        "rows_scanned": follow_rows_scanned,
        "stream_count": follow_streams_total,
        "text_streams": follow_text_streams,
        "added_blobs": follow_added,
    }

    reassembly_rows: List[Dict[str, Any]] = []
    suspicious_streams = 0
    magic_hit_count = 0
    xor_magic_hit_count = 0
    decompress_hit_count = 0
    hex_token_count = 0
    hex_streams_with_tokens = 0
    hex_recovery_artifacts = 0
    hex_recovery_samples: List[Dict[str, Any]] = []
    for b in stream_payload.values():
        payload = bytes(b.get("payload", b""))
        ent = round(shannon_entropy(payload), 4)
        printable = round(printable_ratio_bytes(payload), 4)
        if printable >= 0.62:
            flow_kind = "text_like"
        elif ent >= 7.2 and printable <= 0.45:
            flow_kind = "encrypted_or_compressed"
        else:
            flow_kind = "mixed_binary"
        preview = ""
        try:
            preview = clean_text(payload[:3000].decode("utf-8", errors="ignore"))
        except Exception:
            preview = ""
        ascii_strings: List[str] = []
        if payload:
            try:
                for m in re.finditer(rb"[ -~]{6,120}", payload):
                    s = clean_text(m.group(0).decode("utf-8", errors="ignore"))
                    if not s:
                        continue
                    ascii_strings.append(s)
                    if len(ascii_strings) >= 40:
                        break
            except Exception:
                pass
        magic_hits = detect_file_magic_candidates(payload)
        xor_magic_hits = detect_xor_file_magic_candidates(payload)
        decompress_hits = decompress_stream_candidates(payload[: min(len(payload), 2 * 1024 * 1024)])
        decompress_hit_count += len(decompress_hits)
        hex_tokens = extract_hex_tokens_from_bytes(payload, min_hex_chars=80, max_tokens=12, max_scan_bytes=512 * 1024)
        hex_token_count += len(hex_tokens)
        if hex_tokens:
            hex_streams_with_tokens += 1
        hex_recovery_candidates: List[Dict[str, Any]] = []
        for tok in hex_tokens[:6]:
            recovered = detect_hex_recovery_candidates(bytes(tok.get("bytes", b"")), max_results=6)
            for rc in recovered:
                rc["hex_source_offset"] = int(tok.get("offset", -1))
                rc["hex_chars"] = int(tok.get("hex_len", 0))
                hex_recovery_candidates.append(rc)
                if len(hex_recovery_candidates) >= 8:
                    break
            if len(hex_recovery_candidates) >= 8:
                break
        valid_magic_hits: List[Dict[str, Any]] = []
        for mh in magic_hits[:8]:
            off = int(mh.get("offset", 0) or 0)
            if off < 0 or off >= len(payload):
                continue
            if validate_magic_payload(str(mh.get("signature", "")), payload[off:]):
                valid_magic_hits.append(mh)
        valid_xor_magic_hits: List[Dict[str, Any]] = []
        for xh in xor_magic_hits[:6]:
            off = int(xh.get("offset", 0) or 0)
            if off < 0 or off >= len(payload):
                continue
            key = int(xh.get("xor_key", 0) or 0) & 0xFF
            if validate_magic_payload(str(xh.get("signature", "")), xor_bytes(payload[off:], key)):
                valid_xor_magic_hits.append(xh)
        row = {
            "stream": b.get("stream", ""),
            "src": b.get("src", ""),
            "dst": b.get("dst", ""),
            "src_port": b.get("src_port", ""),
            "dst_port": b.get("dst_port", ""),
            "first_frame": b.get("first_frame", ""),
            "last_frame": b.get("last_frame", ""),
            "packet_count": b.get("packet_count", 0),
            "hex_packet_count": b.get("hex_packet_count", 0),
            "total_bytes": len(payload),
            "entropy": ent,
            "printable_ratio": printable,
            "flow_kind": flow_kind,
            "reassembly_method": b.get("reassembly_method", "append"),
            "segment_count": int(b.get("segment_count", 0) or 0),
            "chunk_total": int(b.get("chunk_total", 0) or 0),
            "chunk_present": int(b.get("chunk_present", 0) or 0),
            "seq_samples": b.get("seq_samples", [])[:30],
            "preview": preview,
            "ascii_strings": ascii_strings[:30],
            "magic_hits": valid_magic_hits[:8],
            "xor_magic_hits": valid_xor_magic_hits[:6],
            "decompress_hits": [{"name": x.get("name", ""), "size": x.get("size", 0)} for x in decompress_hits[:6]],
            "hex_token_count": len(hex_tokens),
            "hex_recovery_count": len(hex_recovery_candidates),
        }
        reassembly_rows.append(row)
        if printable >= 0.55 and (preview or ascii_strings):
            suspicious_streams += 1
            sample = preview or (ascii_strings[0] if ascii_strings else "")
            add_event(
                {
                    "frame.number": str(b.get("first_frame", "")),
                    "frame.time_epoch": str(b.get("first_time_epoch", "")),
                    "ip.src": str(b.get("src", "")),
                    "ip.dst": str(b.get("dst", "")),
                },
                "tcp",
                "raw_tcp_payload_text",
                f"Reassembled raw payload text candidate: stream={b.get('stream', '')} {clean_text(sample)}",
                "medium",
                "Collection / Command and Control",
            )
            if sample:
                add_text(
                    "raw_stream_reassembly",
                    {
                        "frame.number": str(b.get("first_frame", "")),
                        "frame.time_epoch": str(b.get("first_time_epoch", "")),
                        "ip.src": str(b.get("src", "")),
                        "ip.dst": str(b.get("dst", "")),
                    },
                    sample,
                )
        elif len(payload) >= 512 and ent >= 7.2 and printable <= 0.45:
            suspicious_streams += 1
            add_event(
                {
                    "frame.number": str(b.get("first_frame", "")),
                    "frame.time_epoch": str(b.get("first_time_epoch", "")),
                    "ip.src": str(b.get("src", "")),
                    "ip.dst": str(b.get("dst", "")),
                },
                "tcp",
                "raw_tcp_high_entropy",
                f"High-entropy raw stream candidate: stream={b.get('stream', '')} bytes={len(payload)} entropy={ent}",
                "medium",
                "Command and Control / Exfiltration",
            )

        artifacts_before = len(stream_artifacts)
        artifact_candidates: List[Dict[str, Any]] = []
        valid_magic_count = 0
        valid_xor_count = 0
        for mh in valid_magic_hits[:2]:
            off = int(mh.get("offset", 0) or 0)
            if off < 0 or off >= len(payload):
                continue
            candidate = payload[off:]
            if len(candidate) < 16:
                continue
            valid_magic_count += 1
            artifact_candidates.append(
                {
                    "kind": "magic",
                    "transform": "raw",
                    "signature": mh.get("signature", ""),
                    "ext": mh.get("ext", "bin"),
                    "offset": off,
                    "xor_key": None,
                    "data": candidate,
                }
            )
        for xh in valid_xor_magic_hits[:2]:
            off = int(xh.get("offset", 0) or 0)
            if off < 0 or off >= len(payload):
                continue
            key = int(xh.get("xor_key", 0) or 0) & 0xFF
            candidate = xor_bytes(payload[off:], key)
            if len(candidate) < 16:
                continue
            valid_xor_count += 1
            artifact_candidates.append(
                {
                    "kind": "xor_magic",
                    "transform": f"xor1_0x{key:02x}",
                    "signature": xh.get("signature", ""),
                    "ext": xh.get("ext", "bin"),
                    "offset": off,
                    "xor_key": key,
                    "data": candidate,
                }
            )
        magic_hit_count += valid_magic_count
        xor_magic_hit_count += valid_xor_count
        for dh in decompress_hits[:2]:
            candidate = dh.get("data", b"")
            if not isinstance(candidate, (bytes, bytearray)):
                continue
            if len(candidate) < 16:
                continue
            artifact_candidates.append(
                {
                    "kind": "decompress",
                    "transform": str(dh.get("name", "decompress")),
                    "signature": str(dh.get("name", "decompress")),
                    "ext": "bin",
                    "offset": 0,
                    "xor_key": None,
                    "data": bytes(candidate),
                }
            )
        for hc in hex_recovery_candidates[:4]:
            candidate = hc.get("data", b"")
            if not isinstance(candidate, (bytes, bytearray)):
                continue
            if len(candidate) < 16:
                continue
            artifact_candidates.append(
                {
                    "kind": "hex_recovery",
                    "transform": str(hc.get("transform", "hex")),
                    "signature": str(hc.get("signature", "hex")),
                    "ext": str(hc.get("ext", "bin")),
                    "offset": int(hc.get("offset", 0) or 0),
                    "xor_key": None,
                    "hex_source_offset": int(hc.get("hex_source_offset", -1) or -1),
                    "hex_chars": int(hc.get("hex_chars", 0) or 0),
                    "data": bytes(candidate),
                }
            )
        if not artifact_candidates and len(payload) >= 768 and ent >= 7.2 and printable <= 0.45:
            artifact_candidates.append(
                {
                    "kind": "high_entropy",
                    "transform": "raw",
                    "signature": "high_entropy",
                    "ext": "bin",
                    "offset": 0,
                    "xor_key": None,
                    "data": payload,
                }
            )

        for cand in artifact_candidates:
            if len(stream_artifacts) >= max_stream_artifacts:
                break
            data_b = bytes(cand.get("data", b""))
            if not data_b:
                continue
            sig_key = (
                str(b.get("stream", "")),
                str(b.get("src", "")),
                str(b.get("dst", "")),
                str(cand.get("kind", "")),
                str(cand.get("transform", "")),
                str(cand.get("signature", "")),
                hashlib.sha1(data_b[:4096]).hexdigest(),
                len(data_b),
            )
            if sig_key in artifact_seen:
                continue
            artifact_seen.add(sig_key)

            safe_stream = _sanitize_token(str(b.get("stream", "stream")).replace(":", "_"), "stream")
            safe_src = _sanitize_token(str(b.get("src", "src")), "src")
            safe_dst = _sanitize_token(str(b.get("dst", "dst")), "dst")
            safe_sport = _sanitize_token(str(b.get("src_port", "na")), "na")
            safe_dport = _sanitize_token(str(b.get("dst_port", "na")), "na")
            safe_kind = _sanitize_token(str(cand.get("kind", "raw")), "raw")
            raw_ext = str(cand.get("ext", "bin")).strip().lower()
            if raw_ext in {"", "bin", "dat", "raw", "unknown"}:
                raw_ext = infer_extension_from_header(data_b, "bin")
            ext = _sanitize_token(raw_ext, "bin")
            idx = len(stream_artifacts) + 1
            fn = stream_payload_dir / f"{safe_stream}_{safe_src}_{safe_sport}_to_{safe_dst}_{safe_dport}_{safe_kind}_{idx:04d}.{ext}"
            try:
                fn.write_bytes(data_b)
            except Exception:
                continue

            art = {
                "stream": b.get("stream", ""),
                "src": b.get("src", ""),
                "dst": b.get("dst", ""),
                "src_port": b.get("src_port", ""),
                "dst_port": b.get("dst_port", ""),
                "first_frame": b.get("first_frame", ""),
                "first_time_epoch": b.get("first_time_epoch", ""),
                "bytes": len(data_b),
                "entropy": round(shannon_entropy(data_b), 4),
                "printable_ratio": round(printable_ratio_bytes(data_b), 4),
                "artifact_type": cand.get("kind", ""),
                "transform": cand.get("transform", ""),
                "signature": cand.get("signature", ""),
                "detected_ext": ext,
                "reassembly_method": b.get("reassembly_method", "append"),
                "offset": int(cand.get("offset", 0) or 0),
                "xor_key": cand.get("xor_key", None),
                "hex_source_offset": int(cand.get("hex_source_offset", -1) or -1),
                "hex_chars": int(cand.get("hex_chars", 0) or 0),
                "path": str(fn),
            }
            stream_artifacts.append(art)
            if art["artifact_type"] == "hex_recovery":
                hex_recovery_artifacts += 1
                if len(hex_recovery_samples) < 120:
                    hex_recovery_samples.append(art)

            event_row = {
                "frame.number": str(b.get("first_frame", "")),
                "frame.time_epoch": str(b.get("first_time_epoch", "")),
                "ip.src": str(b.get("src", "")),
                "ip.dst": str(b.get("dst", "")),
            }
            if art["artifact_type"] == "magic":
                cat = "raw_tcp_magic_detected"
            elif art["artifact_type"] == "xor_magic":
                cat = "raw_tcp_xor_magic_detected"
            elif art["artifact_type"] == "decompress":
                cat = "raw_tcp_decompress_hit"
            elif art["artifact_type"] == "hex_recovery":
                cat = "raw_tcp_hex_recovery"
            else:
                cat = "raw_tcp_stream_artifact"
            add_event(
                event_row,
                "tcp",
                cat,
                f"Raw stream artifact: stream={art['stream']} {art['artifact_type']} {art['transform']} {short(str(fn), 140)}",
                "medium",
                "Command and Control / Collection",
            )

            if art["printable_ratio"] >= 0.62:
                txt = clean_text(data_b[:160000].decode("utf-8", errors="ignore"))
                if txt:
                    add_text(
                        "raw_stream_artifact",
                        {
                            "frame.number": str(b.get("first_frame", "")),
                            "frame.time_epoch": str(b.get("first_time_epoch", "")),
                            "ip.src": str(b.get("src", "")),
                            "ip.dst": str(b.get("dst", "")),
                            "tcp.stream": str(b.get("stream", "")),
                        },
                        txt,
                    )

        row["artifact_count"] = max(0, len(stream_artifacts) - artifacts_before)
    reassembly_rows.sort(key=lambda x: (x.get("total_bytes", 0), x.get("packet_count", 0)), reverse=True)
    reassembly_method_counter = Counter([str(x.get("reassembly_method", "")) for x in reassembly_rows if str(x.get("reassembly_method", "")).strip()])
    modules["generic_data"] = {"total_rows": len(raw["rows"]), "missing_fields": raw["missing_fields"], "text_blobs_added": added}
    modules["tcp_stream_reassembly"] = {
        "stream_count": len(reassembly_rows),
        "suspicious_streams": suspicious_streams,
        "artifact_count": len(stream_artifacts),
        "magic_hit_count": magic_hit_count,
        "xor_magic_hit_count": xor_magic_hit_count,
        "decompress_hit_count": decompress_hit_count,
        "reassembly_methods": reassembly_method_counter.most_common(10),
        "payload_dir": str(stream_payload_dir),
        "artifacts": stream_artifacts[:260],
        "top_streams": reassembly_rows[:160],
    }
    modules["hex_recovery"] = {
        "hex_token_count": hex_token_count,
        "streams_with_hex_tokens": hex_streams_with_tokens,
        "artifact_count": hex_recovery_artifacts,
        "payload_dir": str(stream_payload_dir),
        "samples": hex_recovery_samples[:120],
    }

    # Explicit UDP payload extraction (raw stream payload snapshots)
    udp_extract_streams = 0
    udp_extract_total_bytes = 0
    udp_extract_files: List[Dict[str, Any]] = []
    max_udp_extract_files = 320
    udp_extract_dir = out_dir / "udp_payloads"
    ensure_dir(udp_extract_dir)
    for b in stream_payload.values():
        stream_name = str(b.get("stream", ""))
        if not stream_name.startswith("udp:"):
            continue
        payload = bytes(b.get("payload", b""))
        if not payload:
            continue
        udp_extract_streams += 1
        udp_extract_total_bytes += len(payload)
        if len(udp_extract_files) >= max_udp_extract_files:
            continue

        safe_stream = _sanitize_token(stream_name.replace(":", "_"), "udp")
        safe_src = _sanitize_token(str(b.get("src", "src")), "src")
        safe_dst = _sanitize_token(str(b.get("dst", "dst")), "dst")
        safe_sport = _sanitize_token(str(b.get("src_port", "na")), "na")
        safe_dport = _sanitize_token(str(b.get("dst_port", "na")), "na")
        ext = _sanitize_token(infer_extension_from_header(payload, "bin"), "bin")
        idx = len(udp_extract_files) + 1
        fn = udp_extract_dir / f"{safe_stream}_{safe_src}_{safe_sport}_to_{safe_dst}_{safe_dport}_{idx:04d}.{ext}"
        try:
            fn.write_bytes(payload)
        except Exception:
            continue

        txt_preview = short(clean_text(payload[:4096].decode("utf-8", errors="ignore")), 220)
        if not txt_preview:
            runs = extract_printable_runs(payload, min_len=4, max_items=10)
            if runs:
                txt_preview = short(" | ".join(runs), 220)

        udp_extract_files.append(
            {
                "stream": stream_name,
                "src": b.get("src", ""),
                "dst": b.get("dst", ""),
                "src_port": b.get("src_port", ""),
                "dst_port": b.get("dst_port", ""),
                "first_frame": b.get("first_frame", ""),
                "last_frame": b.get("last_frame", ""),
                "packet_count": int(b.get("packet_count", 0)),
                "bytes": len(payload),
                "detected_ext": ext,
                "reassembly_method": b.get("reassembly_method", "append"),
                "chunk_total": int(b.get("chunk_total", 0) or 0),
                "chunk_present": int(b.get("chunk_present", 0) or 0),
                "path": str(fn),
                "text_preview": txt_preview,
            }
        )

    modules["udp_extract"] = {
        "stream_count": int(udp_extract_streams),
        "file_count": len(udp_extract_files),
        "total_bytes": int(udp_extract_total_bytes),
        "payload_dir": str(udp_extract_dir),
        "files": udp_extract_files[:320],
    }

    update_progress(8, progress_steps, "Correlating events and secrets")
    # User keyword extraction across all decoded text blobs.
    keyword_hits: List[Dict[str, Any]] = []
    keyword_seen = set()
    keyword_event_counter: Counter = Counter()
    low_keywords = [k.lower() for k in keywords if k.strip()]
    for b in text_blobs:
        text_l = b["text"].lower()
        for kw in low_keywords:
            if kw not in text_l:
                continue
            k = (kw, b["src"], b["dst"], b["stream"], b["frame"])
            if k in keyword_seen:
                continue
            keyword_seen.add(k)
            keyword_hits.append(
                {
                    "keyword": kw,
                    "frame": b["frame"],
                    "time": render_time(b["time_epoch"]),
                    "src": b["src"],
                    "dst": b["dst"],
                    "stream": b["stream"],
                    "source": b["source"],
                    "context": short(b["text"], 260),
                }
            )
            if kw in {"powershell", "mimikatz", "flag", "secret", "password"}:
                k_ev = (kw, b["src"], b["dst"])
                keyword_event_counter[k_ev] += 1
                if keyword_event_counter[k_ev] > 3:
                    continue
                add_event(
                    {"frame.number": str(b["frame"]), "frame.time_epoch": str(b["time_epoch"] or ""), "ip.src": b["src"], "ip.dst": b["dst"]},
                    b["source"],
                    "keyword_hit",
                    f"Sensitive keyword hit: {kw}",
                    "medium",
                    "Collection / Execution",
                )
            if len(keyword_hits) >= args.max_findings:
                break
        if len(keyword_hits) >= args.max_findings:
            break
    modules["keywords"] = {"configured": low_keywords, "hits": len(keyword_hits), "samples": keyword_hits[:200]}

    # Plaintext rule detection across all decoded text blobs.
    plaintext_hits: List[Dict[str, Any]] = []
    plaintext_seen = set()
    plaintext_rule_counter = Counter()
    plaintext_source_counter = Counter()
    plaintext_stream_counter = Counter()
    plaintext_high_confidence: List[Dict[str, Any]] = []
    plaintext_skipped_hex_source = 0
    plaintext_skipped_hex_dump = 0
    plaintext_sensitive_pat = re.compile(r"(?i)(flag\{|wdflag\{|ctf\{|password|passwd|pwd|token|secret|api[_-]?key|authorization|bearer|cookie|session|key=|cmd(?:\.exe)?|powershell|mimikatz)")
    plaintext_event_count = 0
    for b in text_blobs:
        if len(plaintext_hits) >= args.max_findings:
            break
        src_name = str(b.get("source", "")).lower()
        if "hex" in src_name:
            plaintext_skipped_hex_source += 1
            continue
        txt = b["text"]
        if is_hex_dump_like_text(txt):
            plaintext_skipped_hex_dump += 1
            continue
        txt_l = txt.lower()
        for rule in plaintext_rules:
            matches = find_plaintext_rule_matches(txt, txt_l, rule, max_matches=24)
            if not matches:
                continue
            raw_rule = str(rule.get("raw", ""))
            for st, ed, match_text in matches:
                k = (
                    raw_rule,
                    b["src"],
                    b["dst"],
                    b["stream"],
                    b["frame"],
                    int(st),
                    clean_text(match_text).lower(),
                )
                if k in plaintext_seen:
                    continue
                plaintext_seen.add(k)
                match_clean = clean_text(match_text).strip()
                if len(match_clean) > 4096:
                    match_clean = match_clean[:4096]
                st_ctx = max(0, int(st) - 160)
                ed_ctx = min(len(txt), int(ed) + 160)
                context = clean_text(txt[st_ctx:ed_ctx]).strip()
                if len(context) > 8192:
                    context = context[:8192]
                merged = f"{match_clean} {context}".strip()
                if plaintext_sensitive_pat.search(merged):
                    confidence = "high"
                elif str(rule.get("kind", "literal")) == "regex":
                    confidence = "medium"
                else:
                    confidence = "low"
                item = {
                    "rule": raw_rule,
                    "rule_type": rule.get("kind", "literal"),
                    "frame": b["frame"],
                    "time": render_time(b["time_epoch"]),
                    "src": b["src"],
                    "dst": b["dst"],
                    "stream": b["stream"],
                    "source": b["source"],
                    "match": match_clean,
                    "context": context,
                    "confidence": confidence,
                }
                plaintext_hits.append(item)
                plaintext_rule_counter[raw_rule] += 1
                plaintext_source_counter[str(b.get("source", ""))] += 1
                plaintext_stream_counter[str(b.get("stream", ""))] += 1
                if confidence == "high" and len(plaintext_high_confidence) < 220:
                    plaintext_high_confidence.append(item)
                if confidence == "high" and plaintext_event_count < 120:
                    plaintext_event_count += 1
                    add_event(
                        {"frame.number": str(b["frame"]), "frame.time_epoch": str(b["time_epoch"] or ""), "ip.src": b["src"], "ip.dst": b["dst"]},
                        str(b.get("source", "plaintext")),
                        "plaintext_sensitive_hit",
                        f"Plaintext sensitive hit: {clean_text(match_clean or context)}",
                        "medium",
                        "Credential Access / Collection",
                    )
                if len(plaintext_hits) >= args.max_findings:
                    break
            if len(plaintext_hits) >= args.max_findings:
                break
    modules["plaintext_detection"] = {
        "configured_count": len(plaintext_rules),
        "regex_rules": sum(1 for x in plaintext_rules if x.get("kind") == "regex"),
        "literal_rules": sum(1 for x in plaintext_rules if x.get("kind") != "regex"),
        "hits": len(plaintext_hits),
        "unique_stream_count": len(plaintext_stream_counter),
        "top_rules": plaintext_rule_counter.most_common(80),
        "top_sources": plaintext_source_counter.most_common(40),
        "top_streams": plaintext_stream_counter.most_common(60),
        "high_confidence_hits": len(plaintext_high_confidence),
        "high_confidence_samples": plaintext_high_confidence[:120],
        "skipped_hex_source_blobs": plaintext_skipped_hex_source,
        "skipped_hex_dump_blobs": plaintext_skipped_hex_dump,
        "samples": plaintext_hits,
    }

    # Secret extraction (continue accumulating, includes pre-derived DNS QR flag candidates)
    flag_fp_filtered = 0
    flag_fp_samples: List[Dict[str, Any]] = []
    for b in text_blobs:
        txt = b["text"]
        for typ, rgx in SECRET_PATTERNS:
            for m in rgx.finditer(txt):
                val = m.group(0)
                if typ == "flag":
                    if not is_flag_wrapper_value(val):
                        continue
                    fp_reason = _flag_wrapper_false_positive_reason(val)
                    if fp_reason:
                        flag_fp_filtered += 1
                        if len(flag_fp_samples) < 40:
                            flag_fp_samples.append(
                                {
                                    "value": short(val, 160),
                                    "reason": fp_reason,
                                    "source": b["source"],
                                    "frame": b["frame"],
                                    "src": b["src"],
                                    "dst": b["dst"],
                                    "context": short(txt, 220),
                                }
                            )
                        continue
                k = (typ, val, b["src"], b["dst"])
                if k in secret_seen:
                    continue
                secret_seen.add(k)
                secrets.append(
                    {
                        "type": typ,
                        "value": val,
                        "source": b["source"],
                        "frame": b["frame"],
                        "time": render_time(b["time_epoch"]),
                        "src": b["src"],
                        "dst": b["dst"],
                        "context": short(txt, 260),
                    }
                )
                if typ in {"flag", "private_key", "aws_access_key", "ntlm_hash"}:
                    add_event(
                        {"frame.number": str(b["frame"]), "frame.time_epoch": str(b["time_epoch"] or ""), "ip.src": b["src"], "ip.dst": b["dst"]},
                        b["source"],
                        "secret_exposed",
                        f"Secret detected ({typ})",
                        "high",
                        "Credential Access / Collection",
                    )
                if len(secrets) >= args.max_findings:
                    break
            if len(secrets) >= args.max_findings:
                break
        if len(secrets) >= args.max_findings:
            break

    modules["flag_quality_filter"] = {
        "enabled": True,
        "filtered_count": int(flag_fp_filtered),
        "filtered_samples": flag_fp_samples[:30],
    }

    # Base64 hidden secret probing
    for b in text_blobs:
        if len(secrets) >= args.max_findings:
            break
        for cand in B64_CAND.findall(b["text"]):
            if len(cand) > 4096:
                continue
            pad = cand + ("=" * ((4 - len(cand) % 4) % 4))
            try:
                dec = clean_text(base64.b64decode(pad, validate=True).decode("utf-8", errors="ignore"))
            except Exception:
                continue
            if len(dec) < 6 or not re.search(r"(?i)(flag|password|secret|token|key|cmd|powershell)", dec):
                continue
            k = ("base64_decoded", dec, b["src"], b["dst"])
            if k in secret_seen:
                continue
            secret_seen.add(k)
            secrets.append(
                {
                    "type": "base64_decoded",
                    "value": dec,
                    "source": b["source"],
                    "frame": b["frame"],
                    "time": render_time(b["time_epoch"]),
                    "src": b["src"],
                    "dst": b["dst"],
                    "context": short(b["text"], 260),
                }
            )

    hashcat_mod = crack_ntlmv2_with_hashcat(
        ntlm_hashes=ntlm_hashes,
        out_dir=out_dir,
        hashcat_path_hint=getattr(args, "hashcat", None),
        rockyou_path_hint=getattr(args, "rockyou", None),
        enabled=not bool(getattr(args, "disable_hashcat", False)),
        runtime_sec=max(0, int(getattr(args, "hashcat_runtime", 180))),
    )
    python_ntlm_crack_enabled = not bool(getattr(args, "disable_python_ntlm_crack", False))
    python_ntlm_max_candidates = max(0, int(getattr(args, "python_ntlm_max_candidates", 200000)))
    python_ntlm_mod = crack_ntlmv2_with_python(
        ntlm_hashes=ntlm_hashes,
        out_dir=out_dir,
        rockyou_path_hint=getattr(args, "rockyou", None),
        enabled=python_ntlm_crack_enabled and int(hashcat_mod.get("cracked_count", 0) or 0) <= 0,
        max_candidates=python_ntlm_max_candidates,
    )
    modules["ntlm_python_crack"] = python_ntlm_mod

    cracked_samples_all: List[Dict[str, Any]] = []
    cracked_seen = set()
    for src_arr in (hashcat_mod.get("samples", []), python_ntlm_mod.get("samples", [])):
        if not isinstance(src_arr, list):
            continue
        for item in src_arr:
            if not isinstance(item, dict):
                continue
            hv = clean_text(str(item.get("hash_normalized", "") or item.get("hash", "") or "")).strip().lower()
            if not hv or hv in cracked_seen:
                continue
            cracked_seen.add(hv)
            cracked_samples_all.append(item)

    if cracked_samples_all:
        hashcat_mod["samples"] = cracked_samples_all[:120]
        hashcat_mod["cracked_count"] = len(cracked_samples_all)
        hashcat_mod["python_fallback_cracked_count"] = int(python_ntlm_mod.get("cracked_count", 0) or 0)
        if int(hashcat_mod.get("run_returncode", 0) or 0) != 0 and int(python_ntlm_mod.get("cracked_count", 0) or 0) > 0:
            hashcat_mod["status"] = "ok_python_fallback"
            hashcat_mod["hint"] = "Hashcat unavailable/failed; built-in NTLMv2 cracking recovered password."
    modules["hashcat"] = hashcat_mod
    ntlm_password_arg = (getattr(args, "ntlm_password", None) or "").strip()
    for x in cracked_samples_all:
        pwd = (x.get("password") or "").strip()
        if not pwd:
            continue
        src = x.get("src", "")
        dst = x.get("dst", "")
        k = ("ntlmv2_cracked_password", pwd, src, dst)
        if k in secret_seen:
            continue
        secret_seen.add(k)
        secrets.append(
            {
                "type": "ntlmv2_cracked_password",
                "value": pwd,
                "source": str(x.get("source", "") or "hashcat"),
                "frame": x.get("frame", ""),
                "time": "",
                "src": src,
                "dst": dst,
                "context": f"user={x.get('domain', '')}\\{x.get('username', '')} hash={short(x.get('hash', ''), 120)}",
            }
        )
        add_event(
            {"frame.number": str(x.get("frame", "")), "frame.time_epoch": "", "ip.src": src, "ip.dst": dst},
            str(x.get("source", "") or "hashcat"),
            "password_cracked",
            f"NTLMv2 password cracked for {x.get('domain', '')}\\{x.get('username', '')}: {short(pwd, 120)}",
            "high",
            "Credential Access",
        )
        if len(secrets) >= args.max_findings:
            break

    # Auto retry SMB decrypt once when first pass has encrypted-only SMB and hashcat just cracked a password.
    auto_retry_pwd = ""
    if smb_encrypted_rows > 0 and smb_plain_rows == 0 and not ntlm_password_arg:
        for x in cracked_samples_all:
            p = (x.get("password") or "").strip()
            if p:
                auto_retry_pwd = p
                break
    if auto_retry_pwd:
        try:
            tshark_retry = TShark(tshark.path, getattr(args, "tls_keylog", None), list(getattr(args, "tls_key", []) or []), auto_retry_pwd)
            retry_fields = [
                "frame.number",
                "frame.time_epoch",
                "ip.src",
                "ip.dst",
                "tcp.stream",
                "smb2.header.transform.flags.encrypted",
                "smb2.header.transform.enc_data",
                "smb2.read_data",
                "smb2.write_data",
                "smb2.pipe.reassembled.data",
                "smb.file_data",
                "smb2.filename",
            ]
            retry_rows, retry_miss = tshark_retry.run_fields(pcap, retry_fields, "smb || smb2", None)
            retry_encrypted_rows = 0
            retry_plain_rows = 0
            retry_payload_bytes = 0
            retry_payload_samples: List[Dict[str, Any]] = []
            retry_encrypted_streams = set()
            retry_payload_dir = out_dir / "smb_payloads_auto_ntlm"
            ensure_dir(retry_payload_dir)
            retry_carved = 0
            retry_max_carved = 1200

            for r in retry_rows:
                frame = first_agg(r.get("frame.number", "")) or "0"
                stream = first_agg(r.get("tcp.stream", "")) or "na"
                filename = first_agg(r.get("smb2.filename", ""))
                is_enc = first_agg(r.get("smb2.header.transform.flags.encrypted", ""))
                if is_enc in {"1", "true", "True"}:
                    retry_encrypted_rows += 1
                    if stream:
                        retry_encrypted_streams.add(stream)

                payload_hexes: List[Tuple[str, str]] = []
                for label, field in (
                    ("smb2_read", "smb2.read_data"),
                    ("smb2_write", "smb2.write_data"),
                    ("smb2_pipe", "smb2.pipe.reassembled.data"),
                    ("smb_file", "smb.file_data"),
                ):
                    for v in split_agg(r.get(field, "")):
                        payload_hexes.append((label, v))
                if payload_hexes:
                    retry_plain_rows += 1

                for label, hv in payload_hexes:
                    raw = re.sub(r"[^0-9a-fA-F]", "", hv or "")
                    if not raw:
                        continue
                    if len(raw) % 2 == 1:
                        raw = "0" + raw
                    try:
                        b = bytes.fromhex(raw)
                    except Exception:
                        b = b""
                    if not b:
                        continue
                    retry_payload_bytes += len(b)

                    txt = clean_text(b.decode("utf-8", errors="ignore"))
                    if txt:
                        add_text("smb_decrypted_text_auto", r, txt)
                        if re.search(r"(?i)(password|secret|token|flag|cmd|powershell|mimikatz)", txt):
                            add_event(
                                r,
                                "smb2",
                                "smb_decrypted_sensitive",
                                f"SMB decrypted sensitive text (auto retry): {short(txt, 180)}",
                                "high",
                                "Collection / Credential Access",
                            )
                    if len(retry_payload_samples) < 220:
                        retry_payload_samples.append(
                            {
                                "frame": frame,
                                "stream": stream,
                                "src": first_agg(r.get("ip.src", "")),
                                "dst": first_agg(r.get("ip.dst", "")),
                                "kind": label,
                                "bytes": len(b),
                                "filename": filename,
                                "text_preview": short(txt, 220),
                            }
                        )
                    if retry_carved < retry_max_carved:
                        retry_carved += 1
                        fn = retry_payload_dir / f"frame{frame}_stream{stream}_{label}_{retry_carved:04d}.bin"
                        try:
                            fn.write_bytes(b)
                        except Exception:
                            pass

            if retry_plain_rows > 0 or retry_carved > 0:
                ntlm_password_arg = auto_retry_pwd
                smb_encrypted_rows = retry_encrypted_rows
                smb_plain_rows = retry_plain_rows
                smb_payload_bytes = retry_payload_bytes
                smb_encrypted_streams = retry_encrypted_streams
                modules["smb_decrypt"] = {
                    "total_rows": len(retry_rows),
                    "missing_fields": retry_miss,
                    "encrypted_rows": retry_encrypted_rows,
                    "encrypted_stream_count": len(retry_encrypted_streams),
                    "encrypted_stream_samples": sorted([str(x) for x in retry_encrypted_streams])[:80],
                    "plaintext_payload_rows": retry_plain_rows,
                    "carved_payload_count": retry_carved,
                    "carved_payload_bytes": retry_payload_bytes,
                    "payload_dir": str(retry_payload_dir),
                    "decrypt_hint": "",
                    "samples": retry_payload_samples[:120],
                    "auto_retry_with_hashcat_password": True,
                }
                add_event(
                    {"frame.number": "", "frame.time_epoch": "", "ip.src": "", "ip.dst": ""},
                    "smb2",
                    "smb_auto_redecrypt_success",
                    "SMB auto retry with cracked NTLM password succeeded; payloads exported to smb_payloads_auto_ntlm",
                    "high",
                    "Credential Access / Collection",
                )
            else:
                add_event(
                    {"frame.number": "", "frame.time_epoch": "", "ip.src": "", "ip.dst": ""},
                    "smb2",
                    "smb_auto_redecrypt_failed",
                    "SMB auto retry with cracked NTLM password did not carve plaintext payload",
                    "medium",
                    "Collection",
                )
        except Exception as e:
            add_event(
                {"frame.number": "", "frame.time_epoch": "", "ip.src": "", "ip.dst": ""},
                "smb2",
                "smb_auto_redecrypt_error",
                f"SMB auto retry failed: {short(str(e), 220)}",
                "medium",
                "Collection",
            )

    cracked_user_pw = []
    cracked_pw_by_hash: Dict[str, str] = {}
    for x in cracked_samples_all:
        user = x.get("username", "")
        dom = x.get("domain", "")
        hv = (x.get("hash") or "").strip()
        hkn = (x.get("hash_normalized") or hv.lower()).strip()
        pwd = (x.get("password") or "").strip()
        if not pwd:
            continue
        if hkn and hkn not in cracked_pw_by_hash:
            cracked_pw_by_hash[hkn] = pwd
        cracked_user_pw.append(
            {
                "user": (f"{dom}\\{user}" if dom else user) or "unknown",
                "password": short(pwd, 120),
                "frame": x.get("frame", ""),
                "src": x.get("src", ""),
                "dst": x.get("dst", ""),
            }
        )

    auto_pwd_candidates: List[Tuple[str, str]] = []
    auto_pwd_seen = set()

    def _append_auto_pwd(source: str, raw_pwd: str) -> None:
        pwd = clean_text(str(raw_pwd or "")).strip().strip("\"'")
        if not pwd or len(pwd) < 3 or len(pwd) > 128:
            return
        if re.search(r"\s", pwd):
            return
        low = pwd.lower()
        if low in {"(null)", "null", "none", "true", "false", "password", "passwd", "token", "secret", "api_key", "apikey"}:
            return
        if low in auto_pwd_seen:
            return
        auto_pwd_seen.add(low)
        auto_pwd_candidates.append((source, pwd))

    for s in secrets[:1200]:
        if not isinstance(s, dict):
            continue
        typ = str(s.get("type", "") or "").strip().lower()
        val = str(s.get("value", "") or "")
        if typ == "password_assignment":
            assign = _extract_assignment_value(val)
            if assign:
                _append_auto_pwd("secret_password_assignment", assign)
        # Generic fallback: some captures store "password=..." in other secret types.
        assign_any = _extract_assignment_value(val)
        if assign_any:
            _append_auto_pwd("secret_assignment_text", assign_any)

    decrypted_session_keys: List[Dict[str, Any]] = []
    seen_decrypted_session_keys = set()
    for item in ntlm_hashes:
        hv = hashcat_5600_from_item(item)
        if not hv:
            continue
        hvn = hv.lower()
        pwd_cands: List[Tuple[str, str]] = []
        pwd_seen = set()

        def append_pwd_cand(src: str, pwd_raw: str) -> None:
            p = clean_text(str(pwd_raw or "")).strip()
            if not p:
                return
            k = p.lower()
            if k in pwd_seen:
                return
            pwd_seen.add(k)
            pwd_cands.append((src, p))

        cracked_pwd = cracked_pw_by_hash.get(hvn)
        if cracked_pwd:
            append_pwd_cand("hashcat", cracked_pwd)
        if ntlm_password_arg:
            append_pwd_cand("ntlm_password", ntlm_password_arg)
        for src_name, auto_pwd in auto_pwd_candidates[:24]:
            append_pwd_cand(src_name, auto_pwd)
        if not pwd_cands:
            continue
        for pwd_src, pwd in pwd_cands:
            derived = _derive_ntlmv2_session_keys(
                username=(item.get("username") or ""),
                domain=(item.get("domain") or ""),
                password=pwd,
                challenge_hex=(item.get("challenge") or ""),
                response_hex=(item.get("response") or ""),
                encrypted_session_key_hex=(item.get("session_key") or ""),
            )
            if not derived:
                continue
            row_key = (hvn, derived.get("exported_session_key", ""))
            if row_key in seen_decrypted_session_keys:
                break
            seen_decrypted_session_keys.add(row_key)

            session_item = {
                "frame": item.get("frame", ""),
                "stream": item.get("stream", ""),
                "src": item.get("src", ""),
                "dst": item.get("dst", ""),
                "username": item.get("username", ""),
                "domain": item.get("domain", ""),
                "password_source": pwd_src,
                "challenge": item.get("challenge", ""),
                "response_field": item.get("response_field", ""),
                "encrypted_session_key": derived.get("encrypted_session_key", ""),
                "session_base_key": derived.get("session_base_key", ""),
                "exported_session_key": derived.get("exported_session_key", ""),
                "nt_hash": derived.get("nt_hash", ""),
                "domain_used_for_ntlmv2_hash": derived.get("domain_used", ""),
                "negotiate_flags": item.get("negotiate_flags", ""),
            }
            decrypted_session_keys.append(session_item)

            src = item.get("src", "")
            dst = item.get("dst", "")
            exported = derived.get("exported_session_key", "")
            add_event(
                {"frame.number": str(item.get("frame", "")), "frame.time_epoch": "", "ip.src": src, "ip.dst": dst},
                "ntlmssp",
                "ntlm_session_key_decrypted",
                f"NTLMv2 session key derived for {(item.get('domain') or '')}\\{(item.get('username') or '')}: {short(exported, 80)}",
                "high",
                "Credential Access",
            )
            if exported and len(secrets) < args.max_findings:
                k = ("ntlmv2_exported_session_key", exported, src, dst)
                if k not in secret_seen:
                    secret_seen.add(k)
                    secrets.append(
                        {
                            "type": "ntlmv2_exported_session_key",
                            "value": exported,
                            "source": "ntlmv2_derive",
                            "frame": item.get("frame", ""),
                            "time": "",
                            "src": src,
                            "dst": dst,
                            "context": f"user={(item.get('domain') or '')}\\{(item.get('username') or '')}",
                        }
                    )
            break

    session_key_candidates = sum(1 for x in ntlm_hashes if is_hex((x.get("session_key") or "").strip()) and len((x.get("session_key") or "").strip()) == 32)

    ntlm_hint = ""
    if ntlm_auth_samples and not ntlm_hashes:
        ntlm_hint = (
            "NTLM auth metadata exists but no usable challenge+response pair extracted; "
            "capture may miss full handshake or packets."
        )
    elif ntlm_hashes and hashcat_mod.get("status") in {"no_crack", "hashcat_error"}:
        ntlm_hint = hashcat_mod.get("hint", "") or "NTLM hashes extracted but cracking did not produce plaintext."
    elif ntlm_hashes and hashcat_mod.get("status") == "disabled":
        ntlm_hint = "NTLM hash candidates exist, but hashcat module is disabled."
    elif not ntlm_auth_samples:
        ntlm_hint = "No NTLM auth packets found in this capture."

    modules["ntlm_analysis"] = {
        "auth_count": len(ntlm_auth_samples),
        "hash_candidates": len(ntlm_hashes),
        "hash_fields_seen": Counter([x.get("response_field", "") for x in ntlm_hashes if x.get("response_field")]).most_common(10),
        "cracked_count": int(hashcat_mod.get("cracked_count", 0)),
        "session_key_candidates": int(session_key_candidates),
        "decrypted_session_key_count": len(decrypted_session_keys),
        "hint": ntlm_hint,
        "auth_samples": ntlm_auth_samples[:180],
        "hash_samples": ntlm_hashes[:120],
        "cracked_samples": cracked_user_pw[:120],
        "decrypted_session_keys": decrypted_session_keys[:120],
    }

    # WinRM SPNEGO session-encrypted payload decryption (NTLM RC4 seal/unseal).
    winrm_mod = modules.get("winrm", {}) if isinstance(modules.get("winrm", {}), dict) else {}
    winrm_decrypted_frames = 0
    winrm_decrypt_errors: List[str] = []
    winrm_key_sources = Counter()
    winrm_flag_candidates: List[Dict[str, Any]] = []
    winrm_decrypt_chain_rows: List[Dict[str, Any]] = []
    winrm_chain_seen = set()
    winrm_payload_rows_used = int(len(filtered_winrm_payload_rows))
    winrm_decrypt_engine = "disabled"
    manual_ntlm_input = (ntlm_password_arg or "").strip()
    manual_ws_secret = (ws_secret or "").strip()
    aes_key_candidates: List[Tuple[str, bytes]] = []
    for src_name, secret_val in (
        ("manual_ntlm_input", manual_ntlm_input),
        ("manual_winrm_secret", manual_ws_secret),
    ):
        aes_key_candidates.extend(_candidate_aes_keys_from_secret(src_name, secret_val))
    for item in decrypted_session_keys:
        aes_key_candidates.extend(_candidate_aes_keys_from_secret("ntlm_exported_key", str(item.get("exported_session_key", "") or "")))
        aes_key_candidates.extend(_candidate_aes_keys_from_secret("ntlm_session_base_key", str(item.get("session_base_key", "") or "")))
        aes_key_candidates.extend(_candidate_aes_keys_from_secret("ntlm_encrypted_session_key", str(item.get("encrypted_session_key", "") or "")))
        aes_key_candidates.extend(_candidate_aes_keys_from_secret("ntlm_nt_hash", str(item.get("nt_hash", "") or "")))
    for item in ntlm_hashes:
        aes_key_candidates.extend(_candidate_aes_keys_from_secret("ntlm_session_key_field", str(item.get("session_key", "") or "")))
    for sec in secrets:
        if not isinstance(sec, dict):
            continue
        raw_value = str(sec.get("value", "") or "").strip()
        sec_typ = str(sec.get("type", "") or "").strip().lower()
        if sec_typ == "ntlm_hash":
            raw_hash = raw_value.split(":")[-1] if ":" in raw_value else raw_value
            aes_key_candidates.extend(_candidate_aes_keys_from_secret("secret_ntlm_hash", raw_hash))
        assign_val = _extract_assignment_value(raw_value)
        if assign_val:
            aes_key_candidates.extend(_candidate_aes_keys_from_secret("secret_assignment", assign_val))
        for m in re.finditer(r"(?i)\b[0-9a-f]{32}\b", raw_value):
            aes_key_candidates.extend(_candidate_aes_keys_from_secret("secret_hex32", m.group(0)))
    aes_key_candidates_compact: List[Tuple[str, bytes]] = []
    aes_key_seen = set()
    for src_name, key_val in aes_key_candidates:
        if not isinstance(key_val, (bytes, bytearray)):
            continue
        key_b = bytes(key_val)
        if len(key_b) not in {16, 24, 32}:
            continue
        if key_b in aes_key_seen:
            continue
        aes_key_seen.add(key_b)
        aes_key_candidates_compact.append((str(src_name or ""), key_b))
        if len(aes_key_candidates_compact) >= 160:
            break

    if filtered_winrm_payload_rows:
        ntlm_flag_unicode = NTLMSSP_NEGOTIATE_UNICODE
        ntlm_flag_ntlm = NTLMSSP_NEGOTIATE_NTLM
        ntlm_flag_sign = NTLMSSP_NEGOTIATE_SIGN
        ntlm_flag_seal = NTLMSSP_NEGOTIATE_SEAL
        ntlm_flag_ext = NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY
        ntlm_flag_128 = NTLMSSP_NEGOTIATE_128
        ntlm_flag_kex = NTLMSSP_NEGOTIATE_KEY_EXCH
        ntlm_sealkey = _ntlm_sealkey_fallback
        try:
            ntlm_lib = importlib.import_module("impacket.ntlm")
            ntlm_flag_unicode = int(ntlm_lib.NTLMSSP_NEGOTIATE_UNICODE)
            ntlm_flag_ntlm = int(ntlm_lib.NTLMSSP_NEGOTIATE_NTLM)
            ntlm_flag_sign = int(ntlm_lib.NTLMSSP_NEGOTIATE_SIGN)
            ntlm_flag_seal = int(ntlm_lib.NTLMSSP_NEGOTIATE_SEAL)
            ntlm_flag_ext = int(ntlm_lib.NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY)
            ntlm_flag_128 = int(ntlm_lib.NTLMSSP_NEGOTIATE_128)
            ntlm_flag_kex = int(ntlm_lib.NTLMSSP_NEGOTIATE_KEY_EXCH)

            def ntlm_sealkey(flags: int, key: bytes, mode: str = "Client") -> bytes:
                return ntlm_lib.SEALKEY(flags, key, mode=mode)

            winrm_decrypt_engine = "impacket"
        except Exception:
            winrm_decrypt_engine = "local_ntlm_sealkey_fallback"

        try:
            arc4_mod = importlib.import_module("Crypto.Cipher.ARC4")
        except Exception as e:
            arc4_mod = None
            winrm_decrypt_errors.append(f"missing_winrm_decrypt_dependency: {short(str(e), 180)}")

        if arc4_mod is not None:
            default_flags = int(
                ntlm_flag_unicode
                | ntlm_flag_ntlm
                | ntlm_flag_sign
                | ntlm_flag_seal
                | ntlm_flag_ext
                | ntlm_flag_128
                | ntlm_flag_kex
            )
            winrm_contexts: List[Dict[str, Any]] = []
            seen_ctx = set()

            def add_winrm_context(
                source: str,
                stream: str,
                client: str,
                server: str,
                flags_raw: str,
                exported_key_hex: str,
                auth_frame_raw: Any,
            ) -> None:
                key_hex = (exported_key_hex or "").strip()
                if not (is_hex(key_hex) and len(key_hex) == 32):
                    return
                try:
                    key_b = bytes.fromhex(key_hex)
                except Exception:
                    return
                flag_vals = parse_int_tokens(str(flags_raw or ""))
                flags = int(flag_vals[0]) if flag_vals else int(default_flags)
                stream_s = str(stream or "")
                client_s = str(client or "")
                server_s = str(server or "")
                try:
                    auth_frame = int(str(auth_frame_raw or "0"))
                except Exception:
                    auth_frame = 0
                sig = (stream_s, client_s, server_s, flags, key_hex.lower(), auth_frame)
                if sig in seen_ctx:
                    return
                seen_ctx.add(sig)
                try:
                    cli_key = ntlm_sealkey(flags, key_b, mode="Client")
                    srv_key = ntlm_sealkey(flags, key_b, mode="Server")
                except Exception:
                    return
                consume_sig = bool(
                    (flags & int(ntlm_flag_ext))
                    and (flags & int(ntlm_flag_kex))
                )
                winrm_contexts.append(
                    {
                        "source": source,
                        "stream": stream_s,
                        "client": client_s,
                        "server": server_s,
                        "flags": flags,
                        "auth_frame": auth_frame,
                        "consume_sig": consume_sig,
                        "handle_client": arc4_mod.new(cli_key),
                        "handle_server": arc4_mod.new(srv_key),
                        "seq_client": 0,
                        "seq_server": 0,
                    }
                )

            # Primary sources: already-derived NTLM exported session keys.
            for x in decrypted_session_keys:
                add_winrm_context(
                    source=f"ntlmv2_derive:{x.get('password_source', '') or 'unknown'}",
                    stream=str(x.get("stream", "") or ""),
                    client=str(x.get("src", "") or ""),
                    server=str(x.get("dst", "") or ""),
                    flags_raw=str(x.get("negotiate_flags", "") or ""),
                    exported_key_hex=str(x.get("exported_session_key", "") or ""),
                    auth_frame_raw=x.get("frame", 0),
                )

            # Manual mode: NTLM hash/plain password from GUI/CLI.
            if winrm_mode == "password" and manual_ws_secret:
                for item in ntlm_hashes:
                    d = _derive_ntlmv2_session_keys(
                        username=(item.get("username") or ""),
                        domain=(item.get("domain") or ""),
                        password=manual_ws_secret,
                        challenge_hex=(item.get("challenge") or ""),
                        response_hex=(item.get("response") or ""),
                        encrypted_session_key_hex=(item.get("session_key") or ""),
                    )
                    if not d:
                        continue
                    add_winrm_context(
                        source="winrm_password",
                        stream=str(item.get("stream", "") or ""),
                        client=str(item.get("src", "") or ""),
                        server=str(item.get("dst", "") or ""),
                        flags_raw=str(item.get("negotiate_flags", "") or ""),
                        exported_key_hex=str(d.get("exported_session_key", "") or ""),
                        auth_frame_raw=item.get("frame", 0),
                    )
            elif manual_ntlm_input:
                if is_hex(manual_ntlm_input) and len(manual_ntlm_input) == 32:
                    for item in ntlm_hashes:
                        d = _derive_ntlmv2_session_keys_from_nt_hash(
                            username=(item.get("username") or ""),
                            domain=(item.get("domain") or ""),
                            nt_hash_hex=manual_ntlm_input,
                            challenge_hex=(item.get("challenge") or ""),
                            response_hex=(item.get("response") or ""),
                            encrypted_session_key_hex=(item.get("session_key") or ""),
                        )
                        if not d:
                            continue
                        add_winrm_context(
                            source="winrm_ntlm_hash",
                            stream=str(item.get("stream", "") or ""),
                            client=str(item.get("src", "") or ""),
                            server=str(item.get("dst", "") or ""),
                            flags_raw=str(item.get("negotiate_flags", "") or ""),
                            exported_key_hex=str(d.get("exported_session_key", "") or ""),
                            auth_frame_raw=item.get("frame", 0),
                        )
                else:
                    for item in ntlm_hashes:
                        d = _derive_ntlmv2_session_keys(
                            username=(item.get("username") or ""),
                            domain=(item.get("domain") or ""),
                            password=manual_ntlm_input,
                            challenge_hex=(item.get("challenge") or ""),
                            response_hex=(item.get("response") or ""),
                            encrypted_session_key_hex=(item.get("session_key") or ""),
                        )
                        if not d:
                            continue
                        add_winrm_context(
                            source="winrm_ntlm_password",
                            stream=str(item.get("stream", "") or ""),
                            client=str(item.get("src", "") or ""),
                            server=str(item.get("dst", "") or ""),
                            flags_raw=str(item.get("negotiate_flags", "") or ""),
                            exported_key_hex=str(d.get("exported_session_key", "") or ""),
                            auth_frame_raw=item.get("frame", 0),
                        )

            # Fallback for captures without key exchange: raw session_key may already be sealing material.
            for item in ntlm_hashes:
                sess_hex = str(item.get("session_key", "") or "").strip()
                if is_hex(sess_hex) and len(sess_hex) == 32:
                    add_winrm_context(
                        source="ntlm_session_key_raw",
                        stream=str(item.get("stream", "") or ""),
                        client=str(item.get("src", "") or ""),
                        server=str(item.get("dst", "") or ""),
                        flags_raw=str(item.get("negotiate_flags", "") or ""),
                        exported_key_hex=sess_hex,
                        auth_frame_raw=item.get("frame", 0),
                    )

            winrm_sample_by_frame = {str(x.get("frame", "")): x for x in filtered_winrm_msgs}

            def append_decoded_sample(sample: Dict[str, Any], text: str) -> None:
                v = short(clean_text(text), 360)
                if not v:
                    return
                arr = sample.get("decoded_samples", [])
                if not isinstance(arr, list):
                    arr = []
                if v not in arr and len(arr) < 12:
                    arr.append(v)
                sample["decoded_samples"] = arr

            winrm_last_cmd_by_stream: Dict[str, str] = {}

            def append_winrm_flag_candidate(
                value: str,
                frame: str,
                src: str,
                dst: str,
                stream: str,
                cmd_hint: str,
                row_obj: Optional[Dict[str, Any]],
                note: str,
            ) -> None:
                v = clean_text(str(value or "")).strip()
                if not v or len(v) > 300:
                    return
                epoch = as_float(first_agg((row_obj or {}).get("frame.time_epoch", ""))) if isinstance(row_obj, dict) else None
                sec_key = ("flag", v, src, dst)
                if sec_key not in secret_seen and len(secrets) < args.max_findings:
                    secret_seen.add(sec_key)
                    secrets.append(
                        {
                            "type": "flag",
                            "value": v,
                            "source": "winrm_flag_output",
                            "frame": frame,
                            "time": render_time(epoch),
                            "src": src,
                            "dst": dst,
                            "context": short(f"{note} | cmd={cmd_hint}", 260),
                        }
                    )
                if len(winrm_flag_candidates) < 80:
                    winrm_flag_candidates.append(
                        {
                            "frame": frame,
                            "src": src,
                            "dst": dst,
                            "stream": stream,
                            "value": short(v, 220),
                            "command": short(cmd_hint, 220),
                            "note": note,
                        }
                    )

            def append_winrm_chain_row(
                frame: str,
                src: str,
                dst: str,
                stream: str,
                uri: str,
                step: str,
                summary: str,
                command: str = "",
                decrypt_source: str = "",
                key_source: str = "",
                aes_mode: str = "",
                padding: str = "",
                ciphertext_hex: str = "",
                decoded_text: str = "",
                flag_candidate: str = "",
                base64_tokens: Optional[Sequence[str]] = None,
                hex_parts: Optional[Sequence[str]] = None,
            ) -> None:
                clean_frame = str(frame or "").strip()
                clean_stream = str(stream or "").strip()
                clean_uri = short(str(uri or "").strip(), 220)
                clean_step = str(step or "").strip()
                clean_summary = short(clean_text(str(summary or "")), 360)
                clean_cmd = short(clean_text(str(command or "")), 220)
                clean_dec_src = short(clean_text(str(decrypt_source or "")), 180)
                clean_key_src = short(clean_text(str(key_source or "")), 180)
                clean_mode = short(clean_text(str(aes_mode or "")), 40)
                clean_pad = short(clean_text(str(padding or "")), 40)
                clean_ct = _normalize_hex_ascii(ciphertext_hex) if ciphertext_hex else ""
                clean_decoded = short(clean_text(str(decoded_text or "")), 600)
                clean_flag = short(clean_text(str(flag_candidate or "")), 240)
                b64_list = [short(str(x or "").strip(), 200) for x in (base64_tokens or []) if str(x or "").strip()]
                hex_list = [short(str(x or "").strip(), 320) for x in (hex_parts or []) if str(x or "").strip()]
                sig = (
                    clean_frame,
                    clean_stream,
                    clean_step,
                    clean_key_src,
                    clean_ct,
                    clean_flag,
                    clean_decoded[:160],
                    clean_summary,
                )
                if sig in winrm_chain_seen:
                    return
                winrm_chain_seen.add(sig)
                if len(winrm_decrypt_chain_rows) >= 180:
                    return
                winrm_decrypt_chain_rows.append(
                    {
                        "frame": clean_frame,
                        "src": str(src or ""),
                        "dst": str(dst or ""),
                        "stream": clean_stream,
                        "uri": clean_uri,
                        "step": clean_step,
                        "summary": clean_summary,
                        "command": clean_cmd,
                        "decrypt_source": clean_dec_src,
                        "key_source": clean_key_src,
                        "aes_mode": clean_mode,
                        "padding": clean_pad,
                        "ciphertext_hex": clean_ct,
                        "decoded_text": clean_decoded,
                        "flag_candidate": clean_flag,
                        "base64_tokens": b64_list[:8],
                        "hex_parts": hex_list[:8],
                    }
                )

            ctx_by_stream: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
            ctx_by_pair: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
            for c in winrm_contexts:
                if c.get("stream"):
                    ctx_by_stream[str(c["stream"])].append(c)
                pair = (str(c.get("client", "")), str(c.get("server", "")))
                if pair != ("", ""):
                    ctx_by_pair[pair].append(c)
            for arr in list(ctx_by_stream.values()) + list(ctx_by_pair.values()):
                arr.sort(key=lambda x: int(x.get("auth_frame", 0) or 0), reverse=True)

            payload_rows_sorted = sorted(
                filtered_winrm_payload_rows,
                key=lambda x: int(str(x.get("frame", "0") or "0")),
            )
            for row in payload_rows_sorted:
                frame = str(row.get("frame", "") or "")
                src = str(row.get("src", "") or "")
                dst = str(row.get("dst", "") or "")
                stream = str(row.get("stream", "") or "")
                try:
                    frame_i = int(frame)
                except Exception:
                    frame_i = 0

                ctx: Optional[Dict[str, Any]] = None
                for cand in ctx_by_stream.get(stream, []):
                    if frame_i >= int(cand.get("auth_frame", 0) or 0):
                        ctx = cand
                        break
                if ctx is None:
                    for cand in ctx_by_pair.get((src, dst), []):
                        if frame_i >= int(cand.get("auth_frame", 0) or 0):
                            ctx = cand
                            break
                if ctx is None:
                    for cand in ctx_by_pair.get((dst, src), []):
                        if frame_i >= int(cand.get("auth_frame", 0) or 0):
                            ctx = cand
                            break
                if ctx is None:
                    continue

                if src == str(ctx.get("client", "")) and dst == str(ctx.get("server", "")):
                    handle = ctx.get("handle_client")
                    seq_field = "seq_client"
                elif src == str(ctx.get("server", "")) and dst == str(ctx.get("client", "")):
                    handle = ctx.get("handle_server")
                    seq_field = "seq_server"
                else:
                    continue
                if handle is None:
                    continue
                cipher = row.get("ciphertext", b"")
                if not isinstance(cipher, (bytes, bytearray)) or not cipher:
                    continue
                plain = handle.encrypt(bytes(cipher))
                if bool(ctx.get("consume_sig", False)):
                    try:
                        handle.encrypt(b"\x00" * 8)
                    except Exception:
                        pass
                ctx[seq_field] = int(row.get("signature_seq", 0) or 0) + 1

                plain_txt = clean_text(plain.decode("utf-8", errors="ignore"))
                if not plain_txt and printable_ratio_bytes(plain) < 0.45:
                    continue
                looks_like_winrm_xml = bool(
                    re.search(
                        r"(?i)<(?:s:|env:)?envelope\b|<rsp:|http://schemas\.microsoft\.com/wbem/wsman",
                        plain_txt,
                    )
                )
                if not looks_like_winrm_xml:
                    continue
                sample = winrm_sample_by_frame.get(frame)
                if sample is None:
                    continue
                append_decoded_sample(sample, plain_txt or short(repr(plain[:120]), 220))
                sample["decrypt_status"] = "ok"
                sample["decrypt_source"] = str(ctx.get("source", ""))
                sample["spnego_seq"] = int(row.get("signature_seq", 0) or 0)
                sample["spnego_encrypted"] = True
                sample["original_content_length"] = int(row.get("original_length", 0) or 0)
                sample["stream"] = stream
                winrm_key_sources[str(ctx.get("source", "unknown"))] += 1
                winrm_decrypted_frames += 1
                append_winrm_chain_row(
                    frame=frame,
                    src=src,
                    dst=dst,
                    stream=stream,
                    uri=str(row.get("uri", "") or sample.get("uri", "") or ""),
                    step="spnego_xml",
                    summary="WinRM SPNEGO payload decrypted into XML/SOAP plaintext.",
                    command=str(sample.get("command_hint", "") or ""),
                    decrypt_source=str(ctx.get("source", "")),
                    decoded_text=plain_txt,
                )

                cmd_txt = _extract_winrm_command_text(plain_txt)
                if cmd_txt:
                    sample["command_hint"] = short(cmd_txt, 220)
                    if stream:
                        winrm_last_cmd_by_stream[stream] = cmd_txt
                    add_event(
                        row.get("_row", {"frame.number": frame, "frame.time_epoch": "", "ip.src": src, "ip.dst": dst}),
                        "winrm",
                        "winrm_command_trace",
                        f"WinRM command trace: {clean_text(cmd_txt)}",
                        "high",
                        "Execution / Lateral Movement",
                    )
                active_cmd = str(sample.get("command_hint", "") or winrm_last_cmd_by_stream.get(stream, "") or "")

                stream_hex_parts: List[str] = []
                stream_b64_tokens: List[str] = []
                for b64_payload in WINRM_STREAM_B64_PAT.findall(plain_txt):
                    bb = (b64_payload or "").strip()
                    if len(bb) < 8:
                        continue
                    try:
                        dec_b = base64.b64decode(bb + ("=" * ((4 - len(bb) % 4) % 4)), validate=False)
                    except Exception:
                        continue
                    dec_txt = clean_text(dec_b.decode("utf-8", errors="ignore"))
                    if dec_txt:
                        append_decoded_sample(sample, dec_txt)
                        add_text("winrm_decoded", row.get("_row", {"frame.number": frame, "frame.time_epoch": "", "ip.src": src, "ip.dst": dst}), dec_txt)
                        if _looks_like_winrm_flag_read_command(active_cmd):
                            for cand in _extract_winrm_flag_candidates_from_text(dec_txt, join_hex_lines=True):
                                append_winrm_flag_candidate(
                                    cand,
                                    frame,
                                    src,
                                    dst,
                                    stream,
                                    active_cmd,
                                    row.get("_row"),
                                    "winrm_flag_read_output",
                                )
                        else:
                            for cand in _extract_winrm_flag_candidates_from_text(dec_txt, join_hex_lines=False):
                                if is_flag_wrapper_value(cand):
                                    append_winrm_flag_candidate(
                                        cand,
                                        frame,
                                        src,
                                        dst,
                                        stream,
                                        active_cmd,
                                        row.get("_row"),
                                        "winrm_flag_pattern_output",
                                    )
                    hx = _normalize_hex_ascii(dec_txt)
                    if hx and len(hx) >= 16 and len(hx) % 2 == 0:
                        stream_hex_parts.append(hx)
                        if bb and len(stream_b64_tokens) < 8:
                            stream_b64_tokens.append(bb)
                        append_winrm_chain_row(
                            frame=frame,
                            src=src,
                            dst=dst,
                            stream=stream,
                            uri=str(row.get("uri", "") or sample.get("uri", "") or ""),
                            step="base64_hex",
                            summary=f"Recovered hex chunk from WinRM base64 stream ({len(hx) // 2} bytes).",
                            command=active_cmd,
                            decrypt_source=str(ctx.get("source", "")),
                            decoded_text=hx,
                            base64_tokens=[bb] if bb else [],
                            hex_parts=[hx],
                        )
                if stream_hex_parts:
                    cts: List[Tuple[bytes, str]] = []
                    seen_ct = set()
                    for hx in stream_hex_parts:
                        if hx in seen_ct:
                            continue
                        seen_ct.add(hx)
                        try:
                            cts.append((bytes.fromhex(hx), hx))
                        except Exception:
                            continue
                    if len(stream_hex_parts) >= 2:
                        hx_join = "".join(stream_hex_parts)
                        if len(hx_join) % 2 == 0:
                            try:
                                c_join = bytes.fromhex(hx_join)
                                if not any(existing_hex == hx_join for _existing_ct, existing_hex in cts):
                                    cts.append((c_join, hx_join))
                            except Exception:
                                pass
                    for ct, ct_hex in cts[:4]:
                        for aes_hit in _try_aes_decrypt_payload(ct, aes_key_candidates_compact, max_results=2):
                            aes_mode = str(aes_hit.get("mode", "") or "")
                            aes_pad = str(aes_hit.get("padding", "") or "")
                            aes_src = str(aes_hit.get("source", "") or "")
                            aes_txt = str(aes_hit.get("text", "") or "")
                            aes_flag_hits = _extract_winrm_flag_candidates_from_text(aes_txt, join_hex_lines=False)
                            append_decoded_sample(
                                sample,
                                "AES[{mode}/{pad}|{src}] {txt}".format(
                                    mode=aes_mode,
                                    pad=aes_pad,
                                    src=aes_src,
                                    txt=aes_txt,
                                ),
                            )
                            append_winrm_chain_row(
                                frame=frame,
                                src=src,
                                dst=dst,
                                stream=stream,
                                uri=str(row.get("uri", "") or sample.get("uri", "") or ""),
                                step="aes_decrypt",
                                summary="AES decryption hit on WinRM base64/hex payload.",
                                command=active_cmd,
                                decrypt_source=str(ctx.get("source", "")),
                                key_source=aes_src,
                                aes_mode=aes_mode,
                                padding=aes_pad,
                                ciphertext_hex=ct_hex,
                                decoded_text=aes_txt,
                                flag_candidate=aes_flag_hits[0] if aes_flag_hits else "",
                                base64_tokens=stream_b64_tokens,
                                hex_parts=stream_hex_parts,
                            )
                            for cand in aes_flag_hits:
                                if is_flag_wrapper_value(cand) or _looks_like_winrm_flag_read_command(active_cmd):
                                    append_winrm_flag_candidate(
                                        cand,
                                        frame,
                                        src,
                                        dst,
                                        stream,
                                        active_cmd,
                                        row.get("_row"),
                                        f"winrm_aes_{aes_mode}_{aes_pad}",
                                    )

                add_event(
                    row.get("_row", {"frame.number": frame, "frame.time_epoch": "", "ip.src": src, "ip.dst": dst}),
                    "winrm",
                    "winrm_spnego_decrypted",
                    f"WinRM SPNEGO payload decrypted on frame {frame}",
                    "high",
                    "Execution / Lateral Movement",
                )

    if filtered_winrm_payload_rows and winrm_decrypted_frames <= 0 and aes_key_candidates_compact:
        winrm_streams = {str(x.get("stream", "") or "").strip() for x in filtered_winrm_payload_rows if str(x.get("stream", "") or "").strip()}
        winrm_pairs: set[Tuple[str, str]] = set()
        for x in filtered_winrm_payload_rows:
            sx = str(x.get("src", "") or "")
            dx = str(x.get("dst", "") or "")
            if sx or dx:
                winrm_pairs.add((sx, dx))
                winrm_pairs.add((dx, sx))

        fallback_cmd_by_stream: Dict[str, str] = {}
        fallback_cmd_by_pair: Dict[Tuple[str, str], str] = {}
        fallback_rows: List[Dict[str, Any]] = []
        for b in text_blobs:
            txt = str(b.get("text", "") or "")
            if not txt:
                continue
            src = str(b.get("src", "") or "")
            dst = str(b.get("dst", "") or "")
            stream = str(b.get("stream", "") or "").strip()
            source = str(b.get("source", "") or "").strip().lower()
            txt_low = txt.lower()
            related = (
                (stream and stream in winrm_streams)
                or ((src, dst) in winrm_pairs)
                or source.startswith("winrm")
                or ("flag.txt" in txt_low)
            )
            if not related:
                continue

            cmd_hint = _extract_winrm_command_text(txt)
            if not cmd_hint:
                m_cmd = re.search(r"(?im)\b(?:type|cat|more)\b[^\r\n]{0,260}\bflag[^\r\n]{0,260}", txt)
                if m_cmd:
                    cmd_hint = clean_text(m_cmd.group(0))
            if cmd_hint:
                if stream:
                    fallback_cmd_by_stream[stream] = cmd_hint
                if src or dst:
                    fallback_cmd_by_pair[(src, dst)] = cmd_hint
                    fallback_cmd_by_pair[(dst, src)] = cmd_hint

            hex_cands = _extract_hex_cipher_candidates_from_text(txt, join_hex_lines=True)
            if not hex_cands:
                continue
            fallback_rows.append(
                {
                    "frame": str(b.get("frame", "") or ""),
                    "src": src,
                    "dst": dst,
                    "stream": stream,
                    "source": source,
                    "hex_cands": hex_cands[:24],
                    "cmd_hint": cmd_hint,
                    "time_epoch": as_float(b.get("time_epoch", None)),
                }
            )

        if fallback_rows:
            fallback_rows.sort(key=lambda x: int(str(x.get("frame", "0") or "0")) if str(x.get("frame", "0") or "0").isdigit() else 0)
            fallback_ct_seen = set()
            fallback_hit_count = 0
            for row in fallback_rows[:280]:
                frame = str(row.get("frame", "") or "")
                src = str(row.get("src", "") or "")
                dst = str(row.get("dst", "") or "")
                stream = str(row.get("stream", "") or "")
                cmd_hint = str(row.get("cmd_hint", "") or fallback_cmd_by_stream.get(stream, "") or fallback_cmd_by_pair.get((src, dst), "") or "")
                has_flag_context = _looks_like_winrm_flag_read_command(cmd_hint)
                for hx in row.get("hex_cands", [])[:16]:
                    if hx in fallback_ct_seen:
                        continue
                    fallback_ct_seen.add(hx)
                    try:
                        ct = bytes.fromhex(hx)
                    except Exception:
                        continue
                    for aes_hit in _try_aes_decrypt_payload(ct, aes_key_candidates_compact, max_results=2):
                        aes_mode = str(aes_hit.get("mode", "") or "")
                        aes_pad = str(aes_hit.get("padding", "") or "")
                        aes_src = str(aes_hit.get("source", "") or "")
                        aes_txt = str(aes_hit.get("text", "") or "")
                        if not aes_txt:
                            continue
                        cands = _extract_winrm_flag_candidates_from_text(aes_txt, join_hex_lines=False)
                        append_winrm_chain_row(
                            frame=frame,
                            src=src,
                            dst=dst,
                            stream=stream,
                            uri="",
                            step="fallback_aes",
                            summary="Recovered plaintext from WinRM-related ciphertext using generic AES fallback.",
                            command=cmd_hint,
                            decrypt_source=str(row.get("source", "") or ""),
                            key_source=aes_src,
                            aes_mode=aes_mode,
                            padding=aes_pad,
                            ciphertext_hex=hx,
                            decoded_text=aes_txt,
                            flag_candidate=cands[0] if cands else "",
                            hex_parts=[hx],
                        )
                        if not cands:
                            continue
                        for cand in cands:
                            is_flag = is_flag_wrapper_value(cand)
                            if (not is_flag) and (not has_flag_context):
                                continue
                            sec_key = ("flag", cand, src, dst)
                            if sec_key not in secret_seen and len(secrets) < args.max_findings:
                                secret_seen.add(sec_key)
                                secrets.append(
                                    {
                                        "type": "flag",
                                        "value": cand,
                                        "source": "winrm_flag_output",
                                        "frame": frame,
                                        "time": render_time(as_float(row.get("time_epoch", None))),
                                        "src": src,
                                        "dst": dst,
                                        "context": clean_text(
                                            "winrm_fallback_aes mode={mode}/{pad} key={ks} cmd={cmd}".format(
                                                mode=aes_mode,
                                                pad=aes_pad,
                                                ks=aes_src,
                                                cmd=cmd_hint,
                                            )
                                        ),
                                    }
                                )
                            if len(winrm_flag_candidates) < 80:
                                winrm_flag_candidates.append(
                                    {
                                        "frame": frame,
                                        "src": src,
                                        "dst": dst,
                                        "stream": stream,
                                        "value": short(cand, 220),
                                        "command": short(cmd_hint, 220),
                                        "note": f"winrm_fallback_aes_{aes_mode}_{aes_pad}:{aes_src}",
                                    }
                                )
                            fallback_hit_count += 1
                            if fallback_hit_count <= 40:
                                add_event(
                                    {
                                        "frame.number": frame,
                                        "frame.time_epoch": str(row.get("time_epoch", "") or ""),
                                        "ip.src": src,
                                        "ip.dst": dst,
                                    },
                                    "winrm",
                                    "winrm_fallback_flag_recovered",
                                    f"WinRM fallback AES recovered candidate on frame {frame}: {cand}",
                                    "high",
                                    "Credential Access / Collection",
                                )
                        if fallback_hit_count >= 80:
                            break
                    if fallback_hit_count >= 80:
                        break
                if fallback_hit_count >= 80:
                    break
            if fallback_hit_count > 0:
                winrm_decrypt_engine = "aes_fallback_from_plaintext"

    if winrm_mod:
        winrm_mod["decrypted_frames"] = int(winrm_decrypted_frames)
        if winrm_decrypt_engine != "disabled":
            winrm_mod["decrypt_engine"] = winrm_decrypt_engine
        if winrm_key_sources:
            winrm_mod["decrypt_key_sources"] = winrm_key_sources.most_common(12)
        if winrm_flag_candidates:
            winrm_mod["flag_candidates"] = winrm_flag_candidates[:40]
        if winrm_decrypt_chain_rows:
            winrm_mod["decrypt_chain_count"] = len(winrm_decrypt_chain_rows)
            winrm_mod["decrypt_chain"] = winrm_decrypt_chain_rows[:120]
        if winrm_decrypt_errors:
            winrm_mod["decrypt_errors"] = winrm_decrypt_errors[:20]
        undecoded_winrm_frames: List[Dict[str, Any]] = []
        for sample in filtered_winrm_msgs:
            if not isinstance(sample, dict):
                continue
            if not bool(sample.get("spnego_encrypted")):
                continue
            if str(sample.get("decrypt_status", "") or "").strip().lower() == "ok":
                continue
            undecoded_winrm_frames.append(
                {
                    "frame": str(sample.get("frame", "") or ""),
                    "src": str(sample.get("src", "") or ""),
                    "dst": str(sample.get("dst", "") or ""),
                    "stream": str(sample.get("stream", "") or ""),
                    "seq": int(sample.get("spnego_seq", 0) or 0),
                    "original_length": int(sample.get("original_content_length", 0) or 0),
                    "command_hint": short(clean_text(str(sample.get("command_hint", "") or "")), 220),
                }
            )

        observed_flag_read_cmd = False
        for sample in filtered_winrm_msgs:
            if not isinstance(sample, dict):
                continue
            cmd_hint = str(sample.get("command_hint", "") or "").strip()
            if cmd_hint and _looks_like_winrm_flag_read_command(cmd_hint):
                observed_flag_read_cmd = True
                break

        winrm_diag: Dict[str, Any] = {
            "spnego_frames_seen": int(winrm_spnego_seen_frames),
            "payload_frames_parsed": int(winrm_payload_rows_used),
            "decrypted_frames": int(winrm_decrypted_frames),
            "undecrypted_frames": int(len(undecoded_winrm_frames)),
            "decrypt_engine": str(winrm_decrypt_engine or ""),
            "decrypt_context_count": int(len(winrm_contexts) if 'winrm_contexts' in locals() and isinstance(winrm_contexts, list) else 0),
            "ntlm_hash_candidates": int(len(ntlm_hashes)),
            "ntlm_session_key_candidates": int(session_key_candidates),
            "ntlm_decrypted_session_keys": int(len(decrypted_session_keys)),
            "hashcat_status": str(hashcat_mod.get("status", "") or ""),
            "hashcat_cracked_count": int(hashcat_mod.get("cracked_count", 0) or 0),
            "python_ntlm_status": str(python_ntlm_mod.get("status", "") or ""),
            "python_ntlm_cracked_count": int(python_ntlm_mod.get("cracked_count", 0) or 0),
            "aes_key_candidates": int(len(aes_key_candidates_compact)),
            "decrypt_chain_rows": int(len(winrm_decrypt_chain_rows)),
            "aes_chain_hits": int(sum(1 for x in winrm_decrypt_chain_rows if str(x.get("step", "") or "") in {"aes_decrypt", "fallback_aes"})),
            "parse_fail_reasons": winrm_spnego_parse_fail_reasons.most_common(10),
            "parse_fail_samples": winrm_spnego_parse_fail_samples[:20],
            "root_causes": [],
        }
        if undecoded_winrm_frames:
            winrm_diag["undecrypted_frame_samples"] = undecoded_winrm_frames[:20]
        root_causes: List[str] = []
        if winrm_payload_rows_used <= 0:
            root_causes.append("No usable WinRM SPNEGO encrypted payload was parsed (multipart/octet-stream structure missing or incomplete).")
        if int(winrm_diag.get("ntlm_hash_candidates", 0)) <= 0:
            root_causes.append("No usable NTLM challenge/response pair was extracted, so session key derivation is impossible.")
        if int(winrm_diag.get("ntlm_hash_candidates", 0)) > 0 and int(winrm_diag.get("ntlm_decrypted_session_keys", 0)) <= 0:
            root_causes.append("NTLMv2 responses were found, but no valid password was recovered, so exported session keys cannot be derived.")
        if int(winrm_diag.get("decrypt_context_count", 0)) <= 0 and winrm_payload_rows_used > 0:
            root_causes.append("No usable WinRM RC4 seal context was built (insufficient key material or handshake parameters).")
        if winrm_payload_rows_used > 0 and winrm_decrypted_frames <= 0 and int(winrm_diag.get("decrypt_context_count", 0)) > 0:
            root_causes.append("Decrypt contexts exist but valid XML plaintext was not recovered; direction/sequence/key mismatch or packet loss is likely.")
        if winrm_payload_rows_used > 0 and 0 < winrm_decrypted_frames < winrm_payload_rows_used:
            dir_counter = Counter()
            for row in undecoded_winrm_frames:
                src = str(row.get("src", "") or "")
                dst = str(row.get("dst", "") or "")
                dir_counter[(src, dst)] += 1
            direction_hint = ""
            if dir_counter:
                top_pair, top_count = dir_counter.most_common(1)[0]
                direction_hint = f" Most missing frames are {top_pair[0]} -> {top_pair[1]} ({top_count})."
            frame_hint = ", ".join(str(x.get("frame", "")) for x in undecoded_winrm_frames[:6] if str(x.get("frame", "")))
            if frame_hint:
                frame_hint = f" Example undecoded frames: {frame_hint}."
            root_causes.append(
                "WinRM was only partially decrypted ({ok}/{total}); later command output may still be hidden in undecoded encrypted frames."
                "{frames}{direction}".format(
                    ok=int(winrm_decrypted_frames),
                    total=int(winrm_payload_rows_used),
                    frames=frame_hint,
                    direction=direction_hint,
                )
            )
        if observed_flag_read_cmd and not winrm_flag_candidates:
            root_causes.append("A WinRM command that reads a flag-like file was observed, but no matching output was recovered from the encrypted responses.")
        if not root_causes and winrm_payload_rows_used > 0 and winrm_decrypted_frames <= 0:
            root_causes.append("WinRM encrypted payload is detected, but current evidence is insufficient to recover plaintext.")
        winrm_diag["root_causes"] = root_causes[:8]
        winrm_mod["decrypt_diagnosis"] = winrm_diag
        if winrm_payload_rows_used and winrm_decrypted_frames > 0:
            winrm_mod["decrypt_hint"] = f"WinRM decrypted {winrm_decrypted_frames}/{winrm_payload_rows_used} encrypted frame(s)."
            if winrm_decrypted_frames < winrm_payload_rows_used:
                winrm_mod["decrypt_hint"] += " Some encrypted response frames remain undecoded."
        elif winrm_payload_rows_used and winrm_decrypted_frames <= 0 and not winrm_mod.get("decrypt_hint"):
            winrm_mod["decrypt_hint"] = "WinRM payloads are encrypted; provide NTLM password/hash or cracked material to decrypt."
        modules["winrm"] = winrm_mod

    decrypt_diag: Dict[str, Any] = {
        "version": "v1",
        "winrm": {},
        "webshell": {},
    }
    if isinstance(modules.get("winrm"), dict):
        wmod = modules.get("winrm", {})
        decrypt_diag["winrm"] = {
            "messages": int(wmod.get("messages", 0) or 0),
            "encrypted_frames": int(wmod.get("encrypted_frames", 0) or 0),
            "decrypted_frames": int(wmod.get("decrypted_frames", 0) or 0),
            "decrypt_hint": str(wmod.get("decrypt_hint", "") or ""),
            "decrypt_engine": str(wmod.get("decrypt_engine", "") or ""),
            "decrypt_diagnosis": wmod.get("decrypt_diagnosis", {}),
        }
    if isinstance(modules.get("webshell"), dict):
        ws_mod = modules.get("webshell", {})
        decrypt_diag["webshell"] = {
            "suspect_count": int(ws_mod.get("suspect_count", 0) or 0),
            "behinder_unified": bool(ws_mod.get("behinder_unified", False)),
            "behinder_variants": ws_mod.get("behinder_variants", []),
            "behinder_coverage": ws_mod.get("behinder_coverage", {}),
        }
    modules["decrypt_diagnostics"] = decrypt_diag

    auto_crypto_hits: List[Dict[str, Any]] = []
    if aes_key_candidates_compact and len(secrets) < args.max_findings:
        ct_seen = set()
        ct_rows: List[Dict[str, Any]] = []
        for b in text_blobs:
            txt = str(b.get("text", "") or "")
            if not txt:
                continue
            src = str(b.get("src", "") or "")
            dst = str(b.get("dst", "") or "")
            frame = str(b.get("frame", "") or "")
            stream = str(b.get("stream", "") or "")
            time_epoch = as_float(b.get("time_epoch", None))
            source = str(b.get("source", "") or "")

            for hx in _extract_hex_cipher_candidates_from_text(txt, join_hex_lines=True):
                if len(hx) < 32 or len(hx) % 32 != 0:
                    continue
                if hx in ct_seen:
                    continue
                try:
                    ct = bytes.fromhex(hx)
                except Exception:
                    continue
                if len(ct) < 16 or len(ct) % 16 != 0 or len(ct) > 4096:
                    continue
                ct_seen.add(hx)
                ct_rows.append(
                    {
                        "frame": frame,
                        "src": src,
                        "dst": dst,
                        "stream": stream,
                        "source": source,
                        "kind": "hex",
                        "ciphertext": ct,
                        "time_epoch": time_epoch,
                    }
                )

            if len(ct_rows) < 320:
                for token in B64_CAND.findall(txt):
                    if len(token) < 24 or len(token) > 4096:
                        continue
                    try:
                        dec_b = base64.b64decode(token + ("=" * ((4 - len(token) % 4) % 4)), validate=False)
                    except Exception:
                        continue
                    if len(dec_b) < 16 or len(dec_b) % 16 != 0 or len(dec_b) > 4096:
                        continue
                    b64_sig = "b64:" + hashlib.sha1(dec_b).hexdigest()
                    if b64_sig in ct_seen:
                        continue
                    ct_seen.add(b64_sig)
                    ct_rows.append(
                        {
                            "frame": frame,
                            "src": src,
                            "dst": dst,
                            "stream": stream,
                            "source": source,
                            "kind": "base64",
                            "ciphertext": dec_b,
                            "time_epoch": time_epoch,
                        }
                    )

            if len(ct_rows) >= 320:
                break

        hit_event_count = 0
        for row in ct_rows[:320]:
            ct = row.get("ciphertext", b"")
            if not isinstance(ct, (bytes, bytearray)):
                continue
            for aes_hit in _try_aes_decrypt_payload(bytes(ct), aes_key_candidates_compact, max_results=2):
                aes_txt = str(aes_hit.get("text", "") or "")
                if not aes_txt:
                    continue
                flag_list = find_flag_wrappers(aes_txt)
                if not flag_list:
                    continue
                for flag_val in flag_list[:4]:
                    src = str(row.get("src", "") or "")
                    dst = str(row.get("dst", "") or "")
                    sec_key = ("flag", flag_val, src, dst)
                    if sec_key in secret_seen or len(secrets) >= args.max_findings:
                        continue
                    secret_seen.add(sec_key)
                    secrets.append(
                        {
                            "type": "flag",
                            "value": flag_val,
                            "source": "auto_crypto_probe",
                            "frame": str(row.get("frame", "") or ""),
                            "time": render_time(as_float(row.get("time_epoch", None))),
                            "src": src,
                            "dst": dst,
                            "context": clean_text(
                                "auto_crypto_probe kind={kind} mode={mode}/{pad} key={ks} from={src_name}".format(
                                    kind=str(row.get("kind", "") or ""),
                                    mode=str(aes_hit.get("mode", "") or ""),
                                    pad=str(aes_hit.get("padding", "") or ""),
                                    ks=str(aes_hit.get("source", "") or ""),
                                    src_name=str(row.get("source", "") or ""),
                                )
                            ),
                        }
                    )
                    auto_crypto_hits.append(
                        {
                            "frame": str(row.get("frame", "") or ""),
                            "src": src,
                            "dst": dst,
                            "stream": str(row.get("stream", "") or ""),
                            "source": str(row.get("source", "") or ""),
                            "cipher_kind": str(row.get("kind", "") or ""),
                            "flag": flag_val,
                            "decrypt_mode": str(aes_hit.get("mode", "") or ""),
                            "padding": str(aes_hit.get("padding", "") or ""),
                            "key_source": str(aes_hit.get("source", "") or ""),
                        }
                    )
                    if hit_event_count < 40:
                        hit_event_count += 1
                        add_event(
                            {
                                "frame.number": str(row.get("frame", "") or ""),
                                "frame.time_epoch": str(row.get("time_epoch", "") or ""),
                                "ip.src": src,
                                "ip.dst": dst,
                            },
                            "crypto",
                            "auto_crypto_flag_recovered",
                            f"Auto crypto probe recovered flag candidate: {flag_val}",
                            "high",
                            "Credential Access / Collection",
                        )
                if len(secrets) >= args.max_findings:
                    break
            if len(secrets) >= args.max_findings:
                break

        modules["auto_crypto_probe"] = {
            "key_candidates": len(aes_key_candidates_compact),
            "cipher_candidates": len(ct_rows),
            "flag_hits": len(auto_crypto_hits),
            "samples": auto_crypto_hits[:120],
        }

    kerberos_mod = modules.get("kerberos", {}) if isinstance(modules.get("kerberos"), dict) else {}
    kerberos_rows = int(kerberos_mod.get("total_rows", 0))
    kerberos_ticket_candidates = len(kerberos_mod.get("top_spn", []) or [])
    hash_candidates = len(ntlm_hashes)
    cracked_count = int(hashcat_mod.get("cracked_count", 0))
    decrypted_key_count = len(decrypted_session_keys)
    has_session_key_material = decrypted_key_count > 0 or session_key_candidates > 0
    has_kerberos_material = kerberos_rows > 0 or kerberos_ticket_candidates > 0
    has_ntlm_material = hash_candidates > 0

    smb3_available_materials: List[str] = []
    smb3_missing_materials: List[str] = []
    for label, ok in (
        ("Session key material", has_session_key_material),
        ("Kerberos material", has_kerberos_material),
        ("NTLM hash/password material", has_ntlm_material),
    ):
        if ok:
            smb3_available_materials.append(label)
        else:
            smb3_missing_materials.append(label)

    if smb_encrypted_rows <= 0:
        smb3_status = "not_applicable"
    elif smb_plain_rows > 0:
        smb3_status = "already_decrypted"
    elif has_session_key_material and (decrypted_key_count > 0 or has_kerberos_material):
        smb3_status = "likely_decryptable"
    elif has_ntlm_material:
        smb3_status = "need_password_or_ticket"
    else:
        smb3_status = "missing_key_material"

    smb3_guidance: List[str] = []
    if smb_encrypted_rows > 0 and smb_plain_rows == 0:
        if not has_ntlm_material:
            smb3_guidance.append("No NTLM challenge/response material found. Export NTLM handshakes or provide known credentials.")
        if has_ntlm_material and cracked_count <= 0 and not ntlm_password_arg:
            smb3_guidance.append("NTLMv2 material exists but password is still unknown. Continue cracking or provide password directly.")
        if not has_session_key_material:
            smb3_guidance.append("Session key material is missing. Ensure key exchange/decryption context is captured.")
        if not has_kerberos_material:
            smb3_guidance.append("Kerberos artifacts not found. If SMB3 relies on Kerberos, collect ticket/key material.")
        if not smb3_guidance:
            smb3_guidance.append("SMB3 traffic appears encrypted and cannot be decrypted with current material; collect more key evidence.")

    smb3_materials = {
        "status": smb3_status,
        "encrypted_rows": smb_encrypted_rows,
        "encrypted_stream_count": len(smb_encrypted_streams),
        "plaintext_payload_rows": smb_plain_rows,
        "available_materials": smb3_available_materials,
        "missing_materials": smb3_missing_materials,
        "session_key_material_count": int(session_key_candidates + decrypted_key_count),
        "decrypted_session_key_count": decrypted_key_count,
        "ntlm_hash_count": hash_candidates,
        "hashcat_cracked_count": cracked_count,
        "kerberos_rows": kerberos_rows,
        "kerberos_ticket_candidates": kerberos_ticket_candidates,
        "guidance": smb3_guidance[:10],
    }
    modules["smb3_materials"] = smb3_materials

    sensitive_name_samples: List[str] = []
    for name, _count in fn_c.most_common(200):
        if re.search(r"(?i)(password|secret|key|flag|sam|ntds|lsass|mimikatz|\.zip$|\.7z$|\.rar$|\.pfx$|\.pem$|\.kdbx$)", name):
            sensitive_name_samples.append(name)
            if len(sensitive_name_samples) >= 80:
                break
    smb_hint = modules.get("smb_decrypt", {}).get("decrypt_hint", "") if isinstance(modules.get("smb_decrypt"), dict) else ""
    if not smb_hint and smb3_guidance:
        smb_hint = " ".join(smb3_guidance[:2])
    if not smb_hint and ntlm_hint:
        smb_hint = ntlm_hint
    modules["smb_analysis"] = {
        "total_rows": len(smb["rows"]),
        "top_users": user_c.most_common(40),
        "top_filenames": fn_c.most_common(60),
        "sensitive_filenames": sensitive_name_samples,
        "ntlm_message_types": ntlm_msg_type_c.most_common(10),
        "server_challenges": ntlm_server_challenges[:120],
        "type1_samples": ntlm_type1_samples[:80],
        "type2_samples": ntlm_type2_samples[:80],
        "type3_details": ntlm_type3_details[:120],
        "domain_hints": ntlm_domain_hint_c.most_common(80),
        "keyword_hits": smb_keyword_hits[:120],
        "trace_file": str(out_dir / "smb_ntlm_trace.txt") if smb_trace_lines else "",
        "ntlm": {
            "auth_count": len(ntlm_auth_samples),
            "hash_candidates": len(ntlm_hashes),
            "cracked_count": int(hashcat_mod.get("cracked_count", 0)),
            "decrypted_session_key_count": len(decrypted_session_keys),
        },
        "decrypt": {
            "encrypted_rows": smb_encrypted_rows,
            "plaintext_payload_rows": smb_plain_rows,
            "carved_payload_count": carved,
            "carved_payload_bytes": smb_payload_bytes,
            "payload_dir": str(smb_payload_dir),
            "hint": smb_hint,
        },
        "smb3_materials": smb3_materials,
        "ntlm_samples": ntlm_auth_samples[:120],
        "cracked_samples": cracked_user_pw[:80],
    }

    update_progress(9, progress_steps, "Generating behavior explanations")
    # Command extraction
    cmds: List[Dict[str, Any]] = []
    cmd_seen = set()
    for b in text_blobs:
        for typ, rgx in CMD_PATTERNS:
            for m in rgx.finditer(b["text"]):
                cmd = m.group(0) if typ != "uri_cmd" else urllib.parse.unquote_plus(m.group(1))
                cmd = clean_text(cmd)
                if not cmd:
                    continue
                k = (typ, cmd, b["src"], b["dst"], b["stream"])
                if k in cmd_seen:
                    continue
                cmd_seen.add(k)
                item = {
                    "type": typ,
                    "command": cmd[:400],
                    "source": b["source"],
                    "frame": b["frame"],
                    "time_epoch": b["time_epoch"],
                    "time": render_time(b["time_epoch"]),
                    "src": b["src"],
                    "dst": b["dst"],
                    "stream": b["stream"],
                }
                cmds.append(item)
                add_event(
                    {"frame.number": str(b["frame"]), "frame.time_epoch": str(b["time_epoch"] or ""), "ip.src": b["src"], "ip.dst": b["dst"]},
                    b["source"],
                    "command_execution_trace",
                    f"Command evidence: {short(cmd, 170)}",
                    "high",
                    "Execution",
                )
                if len(cmds) >= args.max_findings:
                    break
            if len(cmds) >= args.max_findings:
                break
        if len(cmds) >= args.max_findings:
            break

    # Command routes
    route = defaultdict(lambda: {"count": 0, "cmds": Counter(), "types": Counter()})
    for c in cmds:
        key = (c["src"] or "unknown", c["dst"] or "unknown")
        route[key]["count"] += 1
        route[key]["cmds"][c["command"]] += 1
        route[key]["types"][c["type"]] += 1
    routes = []
    for (src, dst), v in route.items():
        routes.append({"src": src, "dst": dst, "count": v["count"], "top_types": v["types"].most_common(5), "top_commands": v["cmds"].most_common(10)})
    routes.sort(key=lambda x: x["count"], reverse=True)

    events_sorted = sorted(events, key=lambda e: (e["time_epoch"] is None, e["time_epoch"] if e["time_epoch"] is not None else 0))
    attack_map: Dict[Tuple[str, str], Dict[str, Any]] = defaultdict(
        lambda: {
            "event_count": 0,
            "command_count": 0,
            "categories": Counter(),
            "commands": Counter(),
            "first_seen": "",
            "last_seen": "",
            "steps": [],
        }
    )
    for e in events_sorted:
        src = e.get("src") or "unknown"
        dst = e.get("dst") or "unknown"
        key = (src, dst)
        bucket = attack_map[key]
        bucket["event_count"] += 1
        bucket["categories"][e.get("category", "unknown")] += 1
        t = e.get("time") or ""
        if not bucket["first_seen"] and t:
            bucket["first_seen"] = t
        if t:
            bucket["last_seen"] = t
        if len(bucket["steps"]) < 120:
            bucket["steps"].append(
                {
                    "time": e.get("time", ""),
                    "category": e.get("category", ""),
                    "severity": e.get("severity", ""),
                    "summary": e.get("summary", ""),
                }
            )
    for c in cmds:
        src = c.get("src") or "unknown"
        dst = c.get("dst") or "unknown"
        key = (src, dst)
        bucket = attack_map[key]
        bucket["command_count"] += 1
        bucket["commands"][c.get("command", "")] += 1

    attack_paths: List[Dict[str, Any]] = []
    for (src, dst), x in attack_map.items():
        attack_paths.append(
            {
                "src": src,
                "dst": dst,
                "event_count": x["event_count"],
                "command_count": x["command_count"],
                "first_seen": x["first_seen"],
                "last_seen": x["last_seen"],
                "categories": x["categories"].most_common(10),
                "top_commands": x["commands"].most_common(15),
                "steps": x["steps"],
            }
        )
    attack_paths.sort(key=lambda x: (x["event_count"] + x["command_count"]), reverse=True)
    modules["traffic_explanation"] = build_traffic_explanation(events_sorted)
    modules["attack_inference"] = infer_attacker_ip_and_methods(events_sorted, cmds, attack_paths, modules)

    exports = ts.export_objects(pcap, out_dir / "objects") if not args.no_export_objects else []

    # Generic object decode pass:
    # apply common decoding chains on exported objects / stream payloads.
    try:
        generic_pw_summary = {
            "input_file": display_input,
            "analysis_file": str(pcap),
            "secrets": secrets,
            "commands": cmds,
            "events": events_sorted[:800],
            "modules": modules,
        }
        generic_pw = _harvest_zip_passwords_from_summary(generic_pw_summary)
        for raw_pw in getattr(args, "zip_password", []) or []:
            pw = clean_text(str(raw_pw or "")).strip()
            if pw:
                generic_pw.append(pw)
        generic_scan_roots = _derive_context_scan_roots(pcap, display_input)
        generic_name_hints = _extract_filename_candidates(generic_pw_summary)
        generic_auto = scan_generic_object_files_for_flags(
            out_dir=out_dir,
            passwords=generic_pw,
            extra_roots=generic_scan_roots,
            filename_hints=generic_name_hints,
            max_files=240,
            max_total_bytes=48 * 1024 * 1024,
            max_hits=min(max(60, int(args.max_findings)), 200),
        )
    except Exception as e:
        generic_auto = {
            "root_count": 0,
            "file_count": 0,
            "scanned_file_count": 0,
            "scanned_total_bytes": 0,
            "password_candidate_count": 0,
            "seven_zip_available": False,
            "flag_hit_count": 0,
            "flag_hits": [],
            "archive_scanned_count": 0,
            "archive_extracted_count": 0,
            "encrypted_archive_count": 0,
            "truncated_archive_count": 0,
            "archive_diagnostics": [],
            "ocr_scanned_count": 0,
            "error": short(str(e), 240),
        }
    modules["generic_auto_decode"] = generic_auto

    for hit in generic_auto.get("flag_hits", [])[:120]:
        if not isinstance(hit, dict):
            continue
        val = clean_text(str(hit.get("value", "") or "").strip())
        if not val:
            continue
        row_ref = {"frame.number": "", "frame.time_epoch": "", "ip.src": "", "ip.dst": ""}
        src = str(hit.get("source", "") or "generic_auto_decode")
        fp = str(hit.get("file", "") or "")
        note = str(hit.get("note", "") or "")
        conf = str(hit.get("confidence", "medium") or "medium")
        added = add_secret_record(
            "flag",
            val,
            "generic_auto_decode",
            row_ref,
            context=f"{src} file={Path(fp).name if fp else ''}".strip(),
            confidence=conf,
            note=note,
        )
        if added:
            add_event(
                row_ref,
                "generic",
                "generic_auto_decode_flag",
                f"Generic decode hit: {val} ({Path(fp).name if fp else 'artifact'})",
                "high",
                "Discovery",
            )
            add_text("generic_auto_decode", row_ref, f"{val} | source={src} | file={fp} | note={note}")

    update_progress(10, progress_steps, "Building summaries and reports")
    summary = {
        "tool": "WireHawk",
        "version": APP_VERSION,
        "input_file": display_input,
        "analysis_file": str(pcap),
        "started_at": started,
        "finished_at": now_iso(),
        "protocol_overview": proto,
        "modules": modules,
        "secret_count": len(secrets),
        "command_count": len(cmds),
        "event_count": len(events_sorted),
        "secrets": secrets[: args.max_findings],
        "commands": cmds[: args.max_findings],
        "events": events_sorted[: args.max_findings],
        "command_routes": routes[: args.max_findings],
        "attack_paths": attack_paths[: args.max_findings],
        "object_exports": exports,
    }

    # Embed per-summary answer preview so GUI/CLI can show final candidates
    # even when challenge_answer_mapping.json is not opened directly.
    try:
        preview_raw = _collect_answer_candidates(summary, out_dir / "summary.json")
        preview_fmt = _format_answer_candidates(display_input, summary, preview_raw)
        best_answer = ""
        best_conf = ""
        best_source = ""
        best_status = "no_candidate"
        if preview_fmt:
            top = preview_fmt[0] if isinstance(preview_fmt[0], dict) else {}
            best_answer = str(top.get("value", "") or "")
            best_conf = str(top.get("confidence", "") or "")
            best_source = str(top.get("reason", "") or "formatted_candidate")
            if (
                _is_suspicious_formatted_flag(top)
                or _is_unbacked_token_resolution(top, preview_raw)
                or _is_context_only_guess(display_input, top)
            ):
                best_status = "candidate_only"
            else:
                best_status = "resolved"
        elif preview_raw:
            top_raw = preview_raw[0] if isinstance(preview_raw[0], dict) else {}
            best_answer = str(top_raw.get("value", "") or "")
            best_conf = str(top_raw.get("confidence", "") or "")
            best_source = str(top_raw.get("source", "") or "raw_candidate")
            best_status = "candidate_only" if best_answer else "no_candidate"
        summary["answer"] = {
            "best_answer": best_answer,
            "best_confidence": best_conf,
            "best_source": best_source,
            "status": best_status,
            "direct_flags": [
                str(x.get("value", "") or "")
                for x in preview_raw[:200]
                if isinstance(x, dict)
                and re.fullmatch(r"(?i)(flag|wdflag)\{[^}\r\n]{1,300}\}", str(x.get("value", "") or "").strip())
                and not _flag_wrapper_false_positive_reason(str(x.get("value", "") or "").strip())
            ][:40],
            "raw_candidate_count": len(preview_raw),
            "formatted_candidate_count": len(preview_fmt),
            "raw_candidates": preview_raw[:40],
            "formatted_candidates": preview_fmt[:40],
        }
    except Exception as e:
        summary["answer"] = {
            "best_answer": "",
            "best_confidence": "",
            "best_source": "",
            "status": "error",
            "error": short(str(e), 220),
        }

    # Write artifacts
    (out_dir / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    (out_dir / "secrets.json").write_text(json.dumps(secrets, ensure_ascii=False, indent=2), encoding="utf-8")
    (out_dir / "commands.json").write_text(json.dumps(cmds, ensure_ascii=False, indent=2), encoding="utf-8")
    (out_dir / "events.json").write_text(json.dumps(events_sorted, ensure_ascii=False, indent=2), encoding="utf-8")
    (out_dir / "smb_analysis.json").write_text(
        json.dumps(
            {
                "smb": modules.get("smb", {}),
                "smb_decrypt": modules.get("smb_decrypt", {}),
                "ntlm_analysis": modules.get("ntlm_analysis", {}),
                "hashcat": modules.get("hashcat", {}),
                "smb_analysis": modules.get("smb_analysis", {}),
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )
    (out_dir / "rdp_analysis.json").write_text(
        json.dumps(
            {
                "rdp": modules.get("rdp", {}),
                "rdp_analysis": modules.get("rdp_analysis", {}),
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )
    (out_dir / "ntlm_analysis.json").write_text(
        json.dumps(
            {
                "ntlm_hash": modules.get("ntlm_hash", {}),
                "ntlm_analysis": modules.get("ntlm_analysis", {}),
                "hashcat": modules.get("hashcat", {}),
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )

    with (out_dir / "timeline.csv").open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["time", "frame", "src", "dst", "protocol", "category", "severity", "mitre_tactic", "summary"])
        for e in events_sorted:
            w.writerow([e["time"], e["frame"], e["src"], e["dst"], e["protocol"], e["category"], e["severity"], e["mitre_tactic"], e["summary"]])

    with (out_dir / "command_route.csv").open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["src", "dst", "count", "top_types", "top_commands"])
        for r in routes:
            w.writerow(
                [
                    r["src"],
                    r["dst"],
                    r["count"],
                    "; ".join([f"{k}({v})" for k, v in r["top_types"]]),
                    "; ".join([f"{k}({v})" for k, v in r["top_commands"]]),
                ]
            )

    rep: List[str] = []
    cap_info = modules.get("capture_input", {}) if isinstance(modules.get("capture_input"), dict) else {}
    rep += [
        "# WireHawk Analysis Report",
        "",
        f"- Input: `{display_input}`",
        f"- Analysis file: `{pcap}`",
        f"- Started: `{started}`",
        f"- Finished: `{summary['finished_at']}`",
    ]
    if cap_info:
        rep.append(f"- File size: `{cap_info.get('file_size_bytes', -1)}` bytes")
        rep.append(f"- Packet count: `{cap_info.get('packet_count', 0)}`")
        if cap_info.get("empty_capture"):
            rep.append("- Warning: capture has no packets or source file is empty; results may be blank.")
    rep += ["", "## Protocol Discovery", f"- Distinct protocols: `{proto['distinct_protocols']}`"]
    for x in proto["top_frame_protocols"][:25]:
        rep.append(f"- {x['protocol']}: {x['count']}")
    rep += ["", "## Findings", f"- Secrets: `{len(secrets)}`", f"- Commands: `{len(cmds)}`", f"- Timeline events: `{len(events_sorted)}`", ""]
    rdp_tls_mod = modules.get("rdp_tls", {}) if isinstance(modules.get("rdp_tls", {}), dict) else {}
    if rdp_tls_mod.get("tls_frames", 0):
        rep += ["### RDP Over TLS"]
        rep.append(f"- Summary: {rdp_tls_mod.get('summary', '')}")
        rep.append(f"- Plain RDP frames before TLS: `{rdp_tls_mod.get('plain_rdp_frames', 0)}`")
        rep.append(f"- TLS frames on RDP stream: `{rdp_tls_mod.get('tls_frames', 0)}`")
        rep.append(f"- Can decrypt now: `{rdp_tls_mod.get('can_attempt_tls_decrypt', False)}`")
        blocker = str(rdp_tls_mod.get("decryption_blocker", "") or "").strip()
        if blocker:
            rep.append(f"- Decryption blocker: `{blocker}`")
        certs = rdp_tls_mod.get("certificate_files", [])
        if certs:
            rep.append("- Exported handshake certificates:")
            for x in certs[:10]:
                rep.append(
                    "- frame={frame} sha256={sha256} file={path} hex={hexp}".format(
                        frame=x.get("frame", ""),
                        sha256=x.get("sha256", ""),
                        path=x.get("path", ""),
                        hexp=x.get("der_hex_prefix", ""),
                    )
                )
        rep.append("")
    rep += ["### Top Secrets"]
    for s in secrets[:20]:
        rep.append(f"- [{s['type']}] {s['time']} {s['src']} -> {s['dst']} | {short(str(s['value']), 120)}")
    rep += ["", "### Top Command Traces"]
    for c in cmds[:20]:
        rep.append(f"- [{c['time']}] {c['src']} -> {c['dst']} | {short(c['command'], 120)}")
    rep += ["", "### Attack Story (coarse)"]
    for e in events_sorted[:120]:
        rep.append(f"- [{e['time']}] {e['src']} -> {e['dst']} | {e['summary']} ({e['category']})")
    if len(events_sorted) > 120:
        rep.append(f"- ... and {len(events_sorted) - 120} more events")
    rep += ["", "### Attack Paths"]
    for ap in attack_paths[:20]:
        rep.append(
            f"- {ap['src']} -> {ap['dst']} | events={ap['event_count']} commands={ap['command_count']} "
            f"first={ap['first_seen']} last={ap['last_seen']}"
        )
    attack_infer = modules.get("attack_inference", {}) if isinstance(modules.get("attack_inference"), dict) else {}
    if attack_infer:
        rep += ["", "### Attack Inference"]
        rep.append(f"- Summary: {attack_infer.get('summary', '')}")
        cands = attack_infer.get("attacker_candidates", [])
        if cands:
            rep.append("- Top attacker candidates:")
            for x in cands[:5]:
                rep.append(
                    f"  - {x.get('ip', '')} score={x.get('score', 0)} confidence={x.get('confidence', '')} "
                    f"events={x.get('event_count', 0)} commands={x.get('command_count', 0)}"
                )
        methods = attack_infer.get("likely_attack_methods", [])
        if methods:
            rep.append("- Likely methods:")
            for m in methods[:8]:
                rep.append(
                    f"  - {m.get('name', '')} score={m.get('score', 0)} confidence={m.get('confidence', '')} "
                    f"mitre={m.get('mitre_tactic', '')}"
                )
    rep += [
        "",
        "## Output Artifacts",
        "- `summary.json`",
        "- `report.md`",
        "- `timeline.csv`",
        "- `secrets.json`",
        "- `commands.json`",
        "- `events.json`",
        "- `command_route.csv`",
        "- `smb_analysis.json`",
        "- `rdp_analysis.json`",
        "- `ntlm_analysis.json`",
        "- `objects/`",
        "",
    ]
    (out_dir / "report.md").write_text("\n".join(rep), encoding="utf-8")
    update_progress(progress_steps, progress_steps, "Completed")
    return summary


def _is_capture_name(name: str) -> bool:
    low = (name or "").lower()
    return any(low.endswith(s) for s in PCAP_SUFFIX + CAN_ASC_SUFFIX)


def _is_zip_name(name: str) -> bool:
    low = (name or "").lower()
    return any(low.endswith(s) for s in ZIP_SUFFIX)


def _should_skip_scan_dir(name: str) -> bool:
    low = (name or "").strip().lower()
    if not low:
        return False
    if low in SKIP_SCAN_DIRS:
        return True
    if low.startswith("wirehawk_output"):
        return True
    if low.startswith("_tmp_"):
        return True
    return False


def _sanitize_token(raw: str, fallback: str) -> str:
    s = re.sub(r"[^A-Za-z0-9._-]+", "_", (raw or "").strip())
    s = s.strip("._-")
    return s or fallback


def _find_related_zip_files(pcap_path: Path) -> List[Path]:
    out: List[Path] = []
    ancestors: List[Path] = [pcap_path.parent]
    try:
        for i, anc in enumerate(pcap_path.parents):
            if i >= 4:
                break
            if anc not in ancestors:
                ancestors.append(anc)
    except Exception:
        pass
    cands = [
        pcap_path.with_suffix(".zip"),
        pcap_path.with_name(pcap_path.name + ".zip"),
    ]
    for anc in ancestors:
        cands.append(anc / "zips" / (pcap_path.name + ".zip"))
        cands.append(anc / "zips" / (pcap_path.stem + ".zip"))
    for p in cands:
        if p.exists() and p.is_file() and _is_zip_name(p.name) and p not in out:
            out.append(p)
    for anc in ancestors:
        zips_dir = anc / "zips"
        if not (zips_dir.exists() and zips_dir.is_dir()):
            continue
        try:
            for p in sorted(zips_dir.glob(f"*{pcap_path.name}.zip")):
                if p.is_file() and p not in out:
                    out.append(p)
        except Exception:
            pass
    return out


def _merge_zip_passwords(zip_passwords: Optional[Sequence[str]]) -> List[str]:
    out: List[str] = []
    raw: List[str] = []
    if zip_passwords:
        raw.extend([str(x) for x in zip_passwords if str(x).strip()])
    env_raw = os.environ.get("WIREHAWK_ZIP_PASSWORD", "").strip()
    if env_raw:
        raw.extend([x.strip() for x in re.split(r"[;,]", env_raw) if x.strip()])
    raw.extend(list(DEFAULT_ZIP_PASSWORDS))
    seen = set()
    for pw in raw:
        k = pw.lower()
        if k in seen:
            continue
        seen.add(k)
        out.append(pw)
    return out


def _extract_dates_from_text(raw: str) -> List[str]:
    out: List[str] = []
    seen = set()
    text = raw or ""
    for m in re.finditer(r"(19\d{2}|20\d{2})[-_/\.](\d{2})[-_/\.](\d{2})", text):
        y, mo, d = m.group(1), m.group(2), m.group(3)
        if "01" <= mo <= "12" and "01" <= d <= "31":
            token = f"{y}{mo}{d}"
            if token not in seen:
                seen.add(token)
                out.append(token)
    for m in re.finditer(r"(19\d{2}|20\d{2})(\d{2})(\d{2})", text):
        y, mo, d = m.group(1), m.group(2), m.group(3)
        if "01" <= mo <= "12" and "01" <= d <= "31":
            token = f"{y}{mo}{d}"
            if token not in seen:
                seen.add(token)
                out.append(token)
    return out


def _zip_password_candidates_for_archive(zip_path: Path, zip_passwords: Optional[Sequence[str]]) -> List[str]:
    base = _merge_zip_passwords(zip_passwords)
    out = list(base)
    dates = _extract_dates_from_text(zip_path.name)
    for d in dates:
        out.append(f"infected_{d}")
    dedup: List[str] = []
    seen = set()
    for pw in out:
        k = (pw or "").lower()
        if not k or k in seen:
            continue
        seen.add(k)
        dedup.append(pw)
    return dedup


def _safe_unlink(path: Path) -> None:
    try:
        if path.exists():
            path.unlink()
    except Exception:
        pass


def _extract_archive_with_7z(
    archive_path: Path,
    out_dir: Path,
    seven_zip_bin: str,
    passwords: Sequence[str],
    timeout: int = 180,
    max_attempts: int = 120,
) -> Dict[str, Any]:
    ensure_dir(out_dir)
    try:
        arc_file = archive_path.resolve()
    except Exception:
        arc_file = archive_path
    try:
        work_dir = out_dir.resolve()
    except Exception:
        work_dir = out_dir
    uniq_pw: List[str] = []
    seen = set()
    for raw in list(passwords or []):
        s = clean_text(str(raw or "")).strip()
        if not s:
            continue
        k = s.lower()
        if k in seen:
            continue
        seen.add(k)
        uniq_pw.append(s)
        if len(uniq_pw) >= max_attempts:
            break
    attempts: List[Optional[str]] = [None] + uniq_pw[:max_attempts]
    saw_encrypted = False
    saw_truncated = False
    last_output = ""

    for idx, pw in enumerate(attempts):
        attempt_dir = out_dir / f"try_{idx:03d}"
        try:
            if attempt_dir.exists():
                shutil.rmtree(attempt_dir, ignore_errors=True)
            ensure_dir(attempt_dir)
        except Exception:
            continue
        cmd = [seven_zip_bin, "x", "-y", f"-o{attempt_dir}", str(arc_file)]
        cmd.append(f"-p{pw}" if pw else "-p")
        try:
            run = _run_hidden(cmd, timeout=max(30, int(timeout)), cwd=work_dir)
        except Exception as e:
            last_output = str(e)
            continue
        output = "\n".join([str(run.stdout or ""), str(run.stderr or "")]).strip()
        last_output = output or last_output
        out_low = output.lower()
        if "unexpected end of archive" in out_low or "headers error" in out_low:
            saw_truncated = True
        if re.search(r"(?i)(can not open encrypted archive|wrong password|data error in encrypted file|crc failed in encrypted file)", output):
            saw_encrypted = True
        files = [x for x in attempt_dir.rglob("*") if x.is_file()]
        if files and (run.returncode == 0 or (run.returncode == 1 and not saw_encrypted)):
            return {
                "ok": True,
                "path": str(attempt_dir),
                "password": pw or "",
                "encrypted": False,
                "truncated": False,
                "message": short(output, 260),
            }
    return {
        "ok": False,
        "path": "",
        "password": "",
        "encrypted": saw_encrypted,
        "truncated": saw_truncated,
        "message": short(last_output, 260),
    }


def _extract_zip_member_with_tar(zip_path: Path, member: str, out_file: Path, passwords: Sequence[str]) -> bool:
    tar_bin = shutil.which("tar")
    if not tar_bin:
        return False
    attempts: List[Optional[str]] = [None] + [x for x in passwords if x]
    for pw in attempts:
        tmp = out_file.with_suffix(out_file.suffix + ".tmp")
        cmd = [tar_bin, "-xOf", str(zip_path), member]
        if pw:
            cmd += ["--passphrase", pw]
        try:
            with tmp.open("wb") as dst:
                popen_kwargs: Dict[str, Any] = {
                    "stdin": subprocess.DEVNULL,
                    "stdout": dst,
                    "stderr": subprocess.PIPE,
                    "text": False,
                    "timeout": 1800,
                }
                if os.name == "nt":
                    si = subprocess.STARTUPINFO()
                    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
                    si.wShowWindow = 0
                    popen_kwargs["startupinfo"] = si
                    popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
                p = subprocess.run(
                    cmd,
                    **popen_kwargs,
                )
            if p.returncode == 0 and tmp.exists() and int(tmp.stat().st_size) > 0:
                tmp.replace(out_file)
                return True
        except Exception:
            pass
        _safe_unlink(tmp)
    return False


def _extract_zip_member(zf: zipfile.ZipFile, zi: zipfile.ZipInfo, out_file: Path, passwords: Sequence[str]) -> bool:
    try:
        with zf.open(zi, "r") as src, out_file.open("wb") as dst:
            shutil.copyfileobj(src, dst, length=1024 * 1024)
        return out_file.exists() and int(out_file.stat().st_size) > 0
    except RuntimeError as e:
        if "password" not in str(e).lower():
            return False
    except NotImplementedError:
        pass
    except Exception:
        return False

    for pw in passwords:
        try:
            data = zf.read(zi, pwd=pw.encode("utf-8", errors="ignore"))
            if data:
                out_file.write_bytes(data)
                return True
        except Exception:
            continue
    return False


def _extract_zip_member_with_pyzipper(zip_path: Path, member: str, out_file: Path, passwords: Sequence[str]) -> bool:
    try:
        pyzipper_mod = importlib.import_module("pyzipper")
    except Exception:
        return False
    attempts: List[Optional[str]] = [None] + [x for x in passwords if x]
    for pw in attempts:
        try:
            with pyzipper_mod.AESZipFile(zip_path, "r") as zf:
                if pw:
                    zf.setpassword(pw.encode("utf-8", errors="ignore"))
                with zf.open(member, "r") as src, out_file.open("wb") as dst:
                    shutil.copyfileobj(src, dst, length=1024 * 1024)
            if out_file.exists() and int(out_file.stat().st_size) > 0:
                return True
        except Exception:
            continue
    return False


def _zip_capture_inputs(zip_path: Path, extract_root: Path, zip_passwords: Optional[Sequence[str]] = None) -> List[CaptureInput]:
    out: List[CaptureInput] = []
    if not zip_path.exists() or not zip_path.is_file():
        return out
    passwords = _zip_password_candidates_for_archive(zip_path, zip_passwords)
    safe_zip = _sanitize_token(zip_path.stem, "archive")
    base_out = extract_root / safe_zip
    ensure_dir(base_out)
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            infos = [x for x in zf.infolist() if (not x.is_dir()) and x.file_size > 0 and _is_capture_name(x.filename)]
            for zi in infos:
                member = zi.filename.replace("\\", "/").strip("/")
                member_base = Path(member).name
                member_stem = Path(member_base).stem
                member_suffix = Path(member_base).suffix or ".pcap"
                entry_key = hashlib.sha1(f"{zip_path.resolve()}::{member}".encode("utf-8", errors="ignore")).hexdigest()[:12]
                safe_member = _sanitize_token(member_stem, "capture")
                out_file = base_out / f"{safe_member}_{entry_key}{member_suffix}"
                try:
                    need_extract = True
                    if out_file.exists():
                        try:
                            need_extract = int(out_file.stat().st_size) != int(zi.file_size)
                        except Exception:
                            need_extract = True
                    if need_extract:
                        ok = _extract_zip_member(zf, zi, out_file, passwords)
                        if not ok:
                            ok = _extract_zip_member_with_pyzipper(zip_path, member, out_file, passwords)
                        if not ok:
                            ok = _extract_zip_member_with_tar(zip_path, member, out_file, passwords)
                        if not ok:
                            continue
                except Exception:
                    continue
                out.append(
                    CaptureInput(
                        analysis_path=out_file,
                        display_path=f"{zip_path}::{member}",
                        stem=member_stem,
                        source_kind="zip_member",
                        archive_member=member,
                    )
                )
    except Exception:
        return out
    out.sort(key=lambda x: x.display_path.lower())
    return out


def collect_inputs(path: Path, extract_root: Optional[Path] = None, zip_passwords: Optional[Sequence[str]] = None) -> List[CaptureInput]:
    if extract_root is None:
        extract_root = (Path.cwd() / ".wirehawk_extract").resolve()
    ensure_dir(extract_root)

    capture_files: List[Path] = []
    zip_files: List[Path] = []
    if path.is_file():
        if _is_capture_name(path.name):
            capture_files.append(path)
            if path.exists():
                try:
                    if int(path.stat().st_size) == 0:
                        zip_files.extend(_find_related_zip_files(path))
                except Exception:
                    pass
        elif _is_zip_name(path.name):
            zip_files.append(path)
        else:
            return []
    elif path.is_dir():
        for root, dirs, files in os.walk(path):
            dirs[:] = [d for d in dirs if not _should_skip_scan_dir(d)]
            root_path = Path(root)
            for fn in files:
                p = root_path / fn
                if _is_capture_name(fn):
                    capture_files.append(p)
                elif _is_zip_name(fn):
                    zip_files.append(p)
    else:
        return []

    direct: List[CaptureInput] = []
    placeholders: Dict[str, CaptureInput] = {}
    for p in sorted(capture_files):
        try:
            size = int(p.stat().st_size)
        except Exception:
            size = -1
        if size == 0:
            placeholders[p.name.lower()] = CaptureInput(
                analysis_path=p,
                display_path=str(p),
                stem=p.stem,
                source_kind="can_asc_empty" if p.suffix.lower() in CAN_ASC_SUFFIX else "pcap_empty",
                note="source can asc is 0 bytes" if p.suffix.lower() in CAN_ASC_SUFFIX else "source pcap is 0 bytes",
            )
        else:
            direct.append(
                CaptureInput(
                    analysis_path=p,
                    display_path=str(p),
                    stem=p.stem,
                    source_kind="can_asc" if p.suffix.lower() in CAN_ASC_SUFFIX else "pcap",
                )
            )

    extracted: List[CaptureInput] = []
    seen_zip = set()
    for z in sorted(zip_files):
        z_key = str(z).lower()
        if z_key in seen_zip:
            continue
        seen_zip.add(z_key)
        for item in _zip_capture_inputs(z, extract_root, zip_passwords=zip_passwords):
            extracted.append(item)
            base = Path(item.archive_member).name.lower() if item.archive_member else ""
            if base and base in placeholders:
                placeholders.pop(base, None)

    out = direct + extracted + list(placeholders.values())
    out.sort(key=lambda x: x.display_path.lower())
    return out


def _unique_existing_dirs(paths: Sequence[Path]) -> List[Path]:
    out: List[Path] = []
    seen = set()
    for raw in paths:
        try:
            p = Path(raw)
        except Exception:
            continue
        try:
            if p.exists() and p.is_file():
                p = p.parent
        except Exception:
            continue
        if not p:
            continue
        try:
            if not p.exists() or not p.is_dir():
                continue
        except Exception:
            continue
        try:
            rp = p.resolve()
        except Exception:
            rp = p
        key = str(rp).lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(rp)
    return out


def _derive_context_scan_roots(analysis_path: Path, input_label: str) -> List[Path]:
    cands: List[Path] = []
    try:
        cands.append(analysis_path.parent)
    except Exception:
        pass

    src = clean_text(str(input_label or "")).strip()
    if src:
        src = src.split("::", 1)[0].strip()
    if src:
        try:
            src_path = Path(src)
            if src_path.exists() and src_path.is_dir():
                cands.append(src_path)
            else:
                cands.append(src_path.parent)
        except Exception:
            pass
    return _unique_existing_dirs(cands)


def _confidence_rank(v: str) -> int:
    x = str(v or "").strip().lower()
    if x == "high":
        return 3
    if x == "medium":
        return 2
    return 1


def _append_answer_candidate(
    out: List[Dict[str, Any]],
    seen: set,
    value: str,
    source: str,
    confidence: str,
    evidence: str = "",
    note: str = "",
) -> None:
    v = clean_text(str(value or ""))
    if not v:
        return
    if len(v) > 300:
        v = v[:300]
    if v.lower() in {"true", "false", "none", "null"}:
        return
    key = (v.lower(), str(source or "").strip().lower())
    if key in seen:
        return
    seen.add(key)
    out.append(
        {
            "value": v,
            "source": str(source or ""),
            "confidence": str(confidence or "low"),
            "evidence": str(evidence or ""),
            "note": str(note or ""),
        }
    )


def _extract_filename_candidates(summary: Dict[str, Any]) -> List[str]:
    out: List[str] = []
    seen = set()

    def add_name(raw: str) -> None:
        s = clean_text(str(raw or "")).strip().strip("\"'")
        if not s:
            return
        s = s.replace("\\", "/")
        if "://" in s:
            try:
                pu = urllib.parse.urlparse(s)
                s = pu.path or ""
            except Exception:
                s = s
        s = s.split("/")[-1].strip()
        if not s or len(s) > 150:
            return
        if not re.fullmatch(r"[A-Za-z0-9_.\- ]{1,150}", s):
            return
        if "." not in s:
            return
        low = s.lower()
        if low in seen:
            return
        seen.add(low)
        out.append(s)

    modules = summary.get("modules", {}) if isinstance(summary.get("modules", {}), dict) else {}
    smb_mod = modules.get("smb", {}) if isinstance(modules.get("smb", {}), dict) else {}
    for item in smb_mod.get("top_filenames", []) or []:
        if isinstance(item, list) or isinstance(item, tuple):
            if item:
                add_name(str(item[0]))
        elif isinstance(item, str):
            add_name(item)

    http_mod = modules.get("http", {}) if isinstance(modules.get("http", {}), dict) else {}
    for item in http_mod.get("packet_samples", []) or []:
        if not isinstance(item, dict):
            continue
        uri = str(item.get("uri", "") or "")
        if not uri:
            continue
        try:
            pu = urllib.parse.urlparse(uri)
            add_name(Path(pu.path).name)
        except Exception:
            add_name(Path(uri).name)

    ftp_mod = modules.get("ftp", {}) if isinstance(modules.get("ftp", {}), dict) else {}
    for item in ftp_mod.get("top_commands", []) or []:
        cmd = ""
        if isinstance(item, (list, tuple)) and item:
            cmd = str(item[0])
        elif isinstance(item, str):
            cmd = item
        if not cmd:
            continue
        for m in re.findall(r"[A-Za-z0-9_.\-]{1,120}\.[A-Za-z0-9]{1,12}", cmd):
            add_name(m)

    for c in summary.get("commands", []) or []:
        if not isinstance(c, dict):
            continue
        cmd = str(c.get("command", "") or "")
        for m in re.findall(r"[A-Za-z0-9_.\-]{1,120}\.[A-Za-z0-9]{1,12}", cmd):
            add_name(m)

    for s in summary.get("secrets", []) or []:
        if not isinstance(s, dict):
            continue
        val = str(s.get("value", "") or "")
        for m in re.findall(r"[A-Za-z0-9_.\-]{1,120}\.[A-Za-z0-9]{1,12}", val):
            add_name(m)

    return out[:120]


def _infer_challenge_profile(input_file: str) -> Dict[str, str]:
    low = str(input_file or "").lower()
    if "tough_dns" in low:
        return {
            "name": "CISCN-2024 Tough_DNS",
            "answer_format": "raw string (闁告瑯鍨甸崗妯荤▕閻斿吋浠橀悷?flag{...} 闁告牕鎳撻敍?",
            "style": "tough_dns",
        }
    if "bourneidentity3" in low or ("attach.pcap" in low and "qwb" in low):
        return {
            "name": "QWB-2023 The Bourne Identity 3.0",
            "answer_format": "flag{md5(filename)}",
            "style": "flag_md5_filename",
        }
    if "wdb-2024-baihu" in low:
        return {
            "name": "WDB-2024 Baihu",
            "answer_format": "wdflag{xxxxx}",
            "style": "wdflag",
        }
    if "wdb" in low:
        return {
            "name": "WDB",
            "answer_format": "wdflag{xxxxx}",
            "style": "wdflag",
        }
    return {
        "name": Path(str(input_file or "")).name,
        "answer_format": "unknown",
        "style": "generic",
    }


CSS_STYLE_KEYS = {
    "color",
    "background",
    "background-color",
    "font",
    "font-size",
    "font-family",
    "font-weight",
    "margin",
    "margin-left",
    "margin-right",
    "margin-top",
    "margin-bottom",
    "padding",
    "padding-left",
    "padding-right",
    "padding-top",
    "padding-bottom",
    "display",
    "position",
    "width",
    "height",
    "border",
    "border-color",
    "border-width",
    "border-style",
    "line-height",
    "opacity",
}

CSS_COLOR_KEYWORDS = {
    "black",
    "white",
    "red",
    "green",
    "blue",
    "yellow",
    "gray",
    "grey",
    "orange",
    "purple",
    "pink",
    "brown",
    "transparent",
}


def _flag_wrapper_false_positive_reason(value: str) -> str:
    v = clean_text(str(value or "")).strip()
    if not v:
        return ""
    prefix, inner = _flag_wrapper_parts(v)
    if not prefix or not inner:
        return ""
    decl = re.fullmatch(r"(?is)([a-z][a-z0-9_-]{1,30})\s*:\s*([^{}\r\n]{1,220})", inner)
    if not decl:
        return ""
    key = decl.group(1).lower().strip()
    val = decl.group(2).strip().rstrip(";").strip().lower()
    if key not in CSS_STYLE_KEYS:
        return ""
    if re.fullmatch(r"#?[0-9a-f]{3,8}", val):
        return "css_style_declaration"
    if re.match(r"(?i)^(?:rgb|rgba|hsl|hsla)\(", val):
        return "css_style_declaration"
    if val in CSS_COLOR_KEYWORDS:
        return "css_style_declaration"
    if any(tok in val for tok in ("px", "em", "rem", "vh", "vw", "solid", "dashed", "none", "block", "inline", "flex", "grid", "auto")):
        return "css_style_declaration"
    if re.fullmatch(r"[0-9.]+", val):
        return "css_style_declaration"
    return ""


def _collect_answer_candidates(summary: Dict[str, Any], summary_path: Path) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    seen = set()
    modules = summary.get("modules", {}) if isinstance(summary.get("modules", {}), dict) else {}
    evidence = str(summary_path)

    for s in summary.get("secrets", []) or []:
        if not isinstance(s, dict):
            continue
        typ = str(s.get("type", "") or "")
        val = str(s.get("value", "") or "")
        conf = "high" if typ in {"flag", "ntlmv2_cracked_password", "private_key"} else "medium"
        _append_answer_candidate(out, seen, val, f"secret:{typ or 'unknown'}", conf, evidence=evidence)

    hashcat_mod = modules.get("hashcat", {}) if isinstance(modules.get("hashcat", {}), dict) else {}
    for x in hashcat_mod.get("samples", []) or []:
        if not isinstance(x, dict):
            continue
        pwd = str(x.get("password", "") or "").strip()
        if not pwd:
            continue
        _append_answer_candidate(out, seen, pwd, "hashcat:password", "high", evidence=evidence)

    dns_qr = modules.get("dns_qr_decode", {}) if isinstance(modules.get("dns_qr_decode", {}), dict) else {}
    for x in dns_qr.get("decoded_candidates", []) or []:
        if not isinstance(x, dict):
            continue
        text = str(x.get("decoded_text", "") or "")
        _append_answer_candidate(out, seen, text, "dns_qr_decode", "high", evidence=evidence, note="decoded from DNS QR bitstream path")

    dns_dec = modules.get("dns_tunnel_decode", {}) if isinstance(modules.get("dns_tunnel_decode", {}), dict) else {}
    for x in dns_dec.get("decoded_candidates", []) or []:
        if not isinstance(x, dict):
            continue
        text = str(x.get("decoded_text", "") or "")
        ratio = float(x.get("printable_ratio", 0.0) or 0.0)
        if ratio < 0.85 and not contains_flag_wrapper(text) and not re.search(r"[0-9a-f]{8,64}", text, re.IGNORECASE):
            continue
        _append_answer_candidate(
            out,
            seen,
            text,
            "dns_bitstream_decode",
            "medium",
            evidence=evidence,
            note=f"printable_ratio={round(ratio, 4)}",
        )

    dns_hex = modules.get("dns_hex_tunnel", {}) if isinstance(modules.get("dns_hex_tunnel", {}), dict) else {}
    for x in dns_hex.get("flag_candidates", []) or []:
        if not isinstance(x, dict):
            continue
        val = clean_text(str(x.get("value", "") or "").strip())
        if not val:
            continue
        conf = str(x.get("confidence", "high") or "high")
        note = str(x.get("note", "") or "")
        if x.get("ocr_variant"):
            note = f"{note} ocr={x.get('ocr_variant', '')}".strip()
        _append_answer_candidate(out, seen, val, "dns_hex_tunnel_ocr", conf, evidence=evidence, note=note)

    for x in dns_hex.get("ocr_candidates", []) or []:
        if not isinstance(x, dict):
            continue
        txt = clean_text(str(x.get("ocr_text", "") or "").strip())
        if not txt:
            continue
        _append_answer_candidate(out, seen, txt, "dns_hex_tunnel_ocr_text", "low", evidence=evidence, note=str(x.get("file", "") or ""))

    url_mod = modules.get("url_analysis", {}) if isinstance(modules.get("url_analysis", {}), dict) else {}
    for x in (url_mod.get("samples", []) or [])[:200]:
        if not isinstance(x, dict):
            continue
        for field, src in (("url", "url_analysis"), ("url_decoded", "url_analysis_decoded")):
            text = clean_text(str(x.get(field, "") or "").strip())
            if not text:
                continue
            if "?" in text or re.search(r"(?i)\bsecretkey=|\btoken=|\bpassword=|\bpasswd=|\bkey=", text):
                _append_answer_candidate(out, seen, text, src, "medium", evidence=evidence, note="URL sample")
            for m in re.finditer(r"(?i)\b(secretkey|token|password|passwd|key)=([^&#\\s]+)", text):
                key_name = m.group(1).lower()
                value = urllib.parse.unquote_plus(m.group(2)).strip()
                if not value:
                    continue
                conf = "high" if key_name == "secretkey" and re.fullmatch(r"[0-9a-f]{8,128}", value, re.IGNORECASE) else "medium"
                _append_answer_candidate(out, seen, value, f"url_param:{key_name}", conf, evidence=evidence, note=short(text, 220))

    http_sqli_dec = modules.get("http_sqli_decode", {}) if isinstance(modules.get("http_sqli_decode", {}), dict) else {}
    sqli_prefix = clean_text(str(http_sqli_dec.get("reconstructed_prefix", "") or "").strip())
    if sqli_prefix:
        conf = "high" if len(sqli_prefix) >= 6 else "medium"
        expr = clean_text(str(http_sqli_dec.get("select_expr", "") or "").strip())
        table = clean_text(str(http_sqli_dec.get("table", "") or "").strip())
        note = "blind SQLi reconstructed prefix"
        if expr or table:
            note = f"{note}: expr={expr or '?'} table={table or '?'}"
        _append_answer_candidate(out, seen, sqli_prefix, "http_sqli_decode", conf, evidence=evidence, note=note)
        if (
            not re.fullmatch(r"(?i)(flag|wdflag)\{[^}\r\n]{1,300}\}", sqli_prefix)
            and not sqli_prefix.lower().startswith("flag{")
            and not sqli_prefix.lower().startswith("wdflag{")
        ):
            _append_answer_candidate(
                out,
                seen,
                f"flag{{{sqli_prefix}}}",
                "http_sqli_decode_wrapped",
                "medium",
                evidence=evidence,
                note="blind SQLi reconstructed prefix wrapped as flag",
            )

    modbus_sem = modules.get("modbus_semantic", {}) if isinstance(modules.get("modbus_semantic", {}), dict) else {}
    modbus_ascii_joined = clean_text(str(modbus_sem.get("ascii_joined", "") or "").strip())
    if modbus_ascii_joined:
        conf = "high" if contains_flag_wrapper(modbus_ascii_joined) else "medium"
        _append_answer_candidate(out, seen, modbus_ascii_joined, "modbus_ascii_joined", conf, evidence=evidence, note="Modbus register/write ASCII reconstruction")
        if "flag{" not in modbus_ascii_joined.lower() and 4 <= len(modbus_ascii_joined) <= 180 and " " not in modbus_ascii_joined:
            _append_answer_candidate(out, seen, f"flag{{{modbus_ascii_joined}}}", "modbus_ascii_wrapped", "medium", evidence=evidence, note="Modbus ASCII reconstruction wrapped as flag")
    for item in (modbus_sem.get("ascii_candidates", []) or [])[:40]:
        if not isinstance(item, dict):
            continue
        txt = clean_text(str(item.get("text", "") or "").strip())
        if txt:
            _append_answer_candidate(out, seen, txt, "modbus_ascii_candidate", "medium", evidence=evidence, note=f"frame={item.get('frame', '')}")

    km_mod = modules.get("keyboard_mouse", {}) if isinstance(modules.get("keyboard_mouse", {}), dict) else {}
    km_text = clean_text(str(km_mod.get("rebuilt_text", "") or "").strip())
    if km_text:
        conf = "high" if contains_flag_wrapper(km_text) or re.search(r"password|secret|token|zip|rar|7z", km_text, re.IGNORECASE) else "medium"
        _append_answer_candidate(out, seen, km_text, "keyboard_mouse_rebuilt", conf, evidence=evidence, note=f"mode={km_mod.get('mode_label', km_mod.get('mode', ''))}")
        for cand in extract_context_password_candidates(km_text, limit=20):
            _append_answer_candidate(out, seen, cand, "keyboard_mouse_context_password", "medium", evidence=evidence)
        for cand in extract_password_like_candidates(km_text, limit=40):
            _append_answer_candidate(out, seen, cand, "keyboard_mouse_password_like", "low", evidence=evidence)

    for item in _extract_zip_artifact_texts(summary, summary_path)[:60]:
        if not isinstance(item, dict):
            continue
        txt = clean_text(str(item.get("text", "") or "").strip())
        if not txt:
            continue
        note = f"zip member {item.get('member', '')}"
        _append_answer_candidate(out, seen, txt, "zip_artifact_text", "high", evidence=evidence, note=note)
        for fv in find_flag_wrappers(txt):
            if _flag_wrapper_false_positive_reason(fv):
                continue
            _append_answer_candidate(out, seen, fv, "zip_artifact_flag", "high", evidence=evidence, note=note)

    for item in _extract_keyboard_hex_artifacts(summary, summary_path)[:40]:
        if not isinstance(item, dict):
            continue
        txt = clean_text(str(item.get("text", "") or "").strip())
        if not txt:
            continue
        note = str(item.get("note", "") or "")
        src = str(item.get("type", "keyboard_hex_artifact") or "keyboard_hex_artifact")
        _append_answer_candidate(out, seen, txt, src, "high", evidence=evidence, note=note)
        for fv in find_flag_wrappers(txt):
            if _flag_wrapper_false_positive_reason(fv):
                continue
            _append_answer_candidate(out, seen, fv, f"{src}_flag", "high", evidence=evidence, note=note)

    rdp = modules.get("rdp_analysis", {}) if isinstance(modules.get("rdp_analysis", {}), dict) else {}
    for x in (rdp.get("archive_password_candidates", []) or [])[:40]:
        _append_answer_candidate(out, seen, str(x), "rdp_archive_password_candidate", "medium", evidence=evidence)
    for x in (rdp.get("password_candidates", []) or [])[:40]:
        _append_answer_candidate(out, seen, str(x), "rdp_password_candidate", "low", evidence=evidence)

    for c in summary.get("commands", []) or []:
        if not isinstance(c, dict):
            continue
        cmd = str(c.get("command", "") or "")
        if not cmd:
            continue
        _append_answer_candidate(out, seen, cmd, "command_trace", "low", evidence=evidence)

    for s in list(out):
        src = str(s.get("source", "") or "")
        val = str(s.get("value", "") or "")
        if src == "secret:password_assignment":
            assign = _extract_assignment_value(val)
            if assign:
                conf = "high" if re.fullmatch(r"[0-9a-f]{16,64}", assign, re.IGNORECASE) else "medium"
                _append_answer_candidate(out, seen, assign, "secret:password_value", conf, evidence=evidence)

    # Extract strict flag wrappers from noisy candidates, e.g. `flag{...}!!!!!`.
    for s in list(out)[:260]:
        src = str(s.get("source", "") or "").strip().lower()
        val = str(s.get("value", "") or "")
        conf = str(s.get("confidence", "medium") or "medium").lower()
        for fv in find_flag_wrappers(val):
            if _flag_wrapper_false_positive_reason(fv):
                continue
            _append_answer_candidate(
                out,
                seen,
                fv,
                f"{src}_flag_extract" if src else "candidate_flag_extract",
                "high" if _confidence_rank(conf) >= 2 else "medium",
                evidence=evidence,
                note="strict_flag_wrapper_extracted",
            )

    # Decode long embedded hex spans from existing candidates, then re-scan decoded text for flag wrappers.
    embedded_added = 0
    for s in list(out)[:220]:
        src = str(s.get("source", "") or "").strip().lower()
        val = str(s.get("value", "") or "")
        if not val or src.endswith("_embedded_hex_flag"):
            continue
        for row in extract_embedded_hex_flag_candidates(val, max_items=8):
            fval = clean_text(str(row.get("value", "") or "")).strip()
            if not fval:
                continue
            note = str(row.get("note", "") or "")
            _append_answer_candidate(
                out,
                seen,
                fval,
                f"{src}_embedded_hex_flag",
                "high",
                evidence=evidence,
                note=note,
            )
            embedded_added += 1
            if embedded_added >= 160:
                break
        if embedded_added >= 160:
            break

    out.sort(key=lambda x: (_confidence_rank(str(x.get("confidence", "low"))), len(str(x.get("value", "")))), reverse=True)
    return out[:200]


def _format_answer_candidates(
    input_file: str,
    summary: Dict[str, Any],
    raw_candidates: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    seen = set()
    profile = _infer_challenge_profile(input_file)

    def add_fmt(value: str, confidence: str, reason: str) -> None:
        v = clean_text(str(value or ""))
        if not v:
            return
        key = v.lower()
        if key in seen:
            return
        seen.add(key)
        out.append({"value": v, "confidence": confidence, "reason": reason})

    for c in raw_candidates:
        v = str(c.get("value", "") or "")
        v_strip = v.strip()
        if is_flag_wrapper_value(v_strip):
            if _flag_wrapper_false_positive_reason(v_strip):
                continue
            add_fmt(v_strip, str(c.get("confidence", "high")), "direct flag pattern")

    for c in raw_candidates[:200]:
        src = str(c.get("source", "") or "").strip().lower()
        v = clean_text(str(c.get("value", "") or "").strip())
        if not v:
            continue
        if src not in {"secret:flag", "winrm_flag_output", "winrm_flag_output_line", "winrm_flag_output_joined"}:
            continue
        if re.search(r"\s", v) and not is_flag_wrapper_value(v):
            continue
        if is_flag_wrapper_value(v) and _flag_wrapper_false_positive_reason(v):
            continue
        conf = str(c.get("confidence", "high") or "high").lower()
        if conf not in {"high", "medium", "low"}:
            conf = "high"
        reason = "flag candidate from secret extraction" if src == "secret:flag" else "flag candidate from WinRM output"
        add_fmt(v, conf, reason)
        if re.fullmatch(r"[0-9a-f]{16,256}", v, re.IGNORECASE):
            add_fmt(f"flag{{{v.lower()}}}", "medium", "wrapped hex token as flag")

    style = profile.get("style", "generic")
    if style == "wdflag":
        for c in raw_candidates[:80]:
            v = str(c.get("value", "") or "").strip()
            if not v:
                continue
            if v.lower().startswith("wdflag{"):
                add_fmt(v, str(c.get("confidence", "medium")), "already wdflag format")
                continue
            if "{" in v or "}" in v:
                continue
            if len(v) > 180 or re.search(r"\s", v):
                continue
            add_fmt(f"wdflag{{{v}}}", str(c.get("confidence", "medium")), "wrapped as wdflag")

    if style == "tough_dns":
        for c in raw_candidates[:80]:
            v = str(c.get("value", "") or "").strip()
            if not v:
                continue
            if re.fullmatch(r"[0-9a-f]{8,64}", v, re.IGNORECASE):
                add_fmt(v.lower(), "high", "hex-like token from DNS decode")
                add_fmt(f"flag{{{v.lower()}}}", "medium", "wrapped as flag")
            elif re.fullmatch(r"[A-Za-z0-9_\-]{8,80}", v):
                add_fmt(v, str(c.get("confidence", "medium")), "token from DNS decode")

    if style == "generic":
        best_secretkey = ""
        best_secret_conf = "medium"
        for c in raw_candidates[:120]:
            v = str(c.get("value", "") or "").strip()
            m = re.search(r"(?i)\bsecretkey=([0-9a-f]{8,128})\b", v)
            if m:
                cand = m.group(1).lower()
                if len(cand) > len(best_secretkey):
                    best_secretkey = cand
                    best_secret_conf = str(c.get("confidence", "medium") or "medium")
        if best_secretkey:
            add_fmt(best_secretkey, best_secret_conf, "secretkey value extracted from URL/assignment")
            add_fmt(f"flag{{{best_secretkey}}}", "medium", "secretkey wrapped as flag")

        best_assignment = ""
        best_assignment_conf = "medium"
        for c in raw_candidates[:160]:
            src = str(c.get("source", "") or "")
            v = str(c.get("value", "") or "").strip()
            if src not in {"secret:password_assignment", "secret:password_value", "rdp_archive_password_candidate", "keyboard_mouse_context_password"}:
                continue
            assign = _extract_assignment_value(v) or v
            if re.search(r"(?i)^(true|false|null|none|passwordvalue)$", assign):
                continue
            if len(assign) > len(best_assignment) and not re.search(r"\s", assign):
                best_assignment = assign
                best_assignment_conf = str(c.get("confidence", "medium") or "medium")
        if best_assignment:
            add_fmt(best_assignment, best_assignment_conf, "credential/token candidate")

    if style == "flag_md5_filename":
        names = _extract_filename_candidates(summary)
        for name in names[:120]:
            md5v = hashlib.md5(name.encode("utf-8", errors="ignore")).hexdigest()
            add_fmt(f"flag{{{md5v}}}", "medium", f"md5({name})")

    def _fmt_priority(x: Dict[str, Any]) -> Tuple[int, int, int]:
        val = clean_text(str(x.get("value", "") or "")).strip()
        reason = str(x.get("reason", "") or "")
        if is_flag_wrapper_value(val):
            shape = 3
        elif "flag candidate" in reason:
            shape = 2
        elif contains_flag_wrapper(val):
            shape = 2
        else:
            shape = 1
        return (shape, _confidence_rank(str(x.get("confidence", "low"))), len(val))

    out.sort(key=_fmt_priority, reverse=True)
    return out[:120]


def _is_low_quality_raw_resolution(candidate: Dict[str, Any]) -> bool:
    if not isinstance(candidate, dict):
        return False
    src = str(candidate.get("source", "") or "")
    val = clean_text(str(candidate.get("value", "") or "")).strip()
    if not val:
        return False
    if src == "keyboard_hex_ascii":
        if "flag.txt" in val.lower() and not contains_flag_wrapper(val):
            return True
        if val.startswith("Rar!") or val.startswith("7z"):
            return True
    if src == "keyboard_hex_archive_listing":
        return True
    return False


def _is_suspicious_formatted_flag(candidate: Dict[str, Any]) -> bool:
    if not isinstance(candidate, dict):
        return False
    val = clean_text(str(candidate.get("value", "") or "")).strip()
    if not is_flag_wrapper_value(val):
        return False
    return bool(_flag_wrapper_false_positive_reason(val))


def _is_low_quality_formatted_resolution(candidate: Dict[str, Any], raw_candidates: List[Dict[str, Any]]) -> bool:
    if not isinstance(candidate, dict):
        return False
    reason = str(candidate.get("reason", "") or "")
    value = clean_text(str(candidate.get("value", "") or "")).strip()
    if reason != "credential/token candidate" or not value:
        return False
    if not re.fullmatch(r"[A-Za-z]{1,16}", value):
        return False
    weak_sources = {
        "secret:password_assignment",
        "secret:password_value",
        "url_param:password",
        "url_param:passwd",
        "url_param:token",
        "url_param:key",
    }
    observed = {str(x.get("source", "") or "") for x in raw_candidates if isinstance(x, dict)}
    if not observed or not observed.intersection(weak_sources):
        return False
    for item in raw_candidates:
        if not isinstance(item, dict):
            continue
        src = str(item.get("source", "") or "")
        val = clean_text(str(item.get("value", "") or "")).strip()
        if src in weak_sources:
            continue
        if is_flag_wrapper_value(val):
            return False
        if re.fullmatch(r"[0-9a-f]{16,128}", val, re.IGNORECASE):
            return False
        if src.startswith("http_sqli_decode") or src.startswith("dns_") or src.startswith("modbus_") or src.startswith("keyboard_hex_") or src.startswith("zip_artifact_"):
            return False
    return True


def _is_context_only_guess(input_file: str, candidate: Dict[str, Any]) -> bool:
    if not isinstance(candidate, dict):
        return False
    value = clean_text(str(candidate.get("value", "") or "")).strip().lower()
    reason = str(candidate.get("reason", "") or "")
    if reason != "credential/token candidate":
        return False
    if value not in {"struts2", "wordpress", "admin", "root", "test", "guest"}:
        return False
    name = Path(str(input_file or "")).name.lower()
    if value in name:
        return True
    return False


def _is_unbacked_token_resolution(candidate: Dict[str, Any], raw_candidates: List[Dict[str, Any]]) -> bool:
    if not isinstance(candidate, dict):
        return False
    reason = str(candidate.get("reason", "") or "")
    value = clean_text(str(candidate.get("value", "") or "")).strip()
    if reason != "credential/token candidate" or not value:
        return False
    if is_flag_wrapper_value(value):
        return False
    strong_sources = {
        "hashcat:password",
        "secret:ntlmv2_cracked_password",
        "secret:private_key",
        "secret:flag",
        "http_sqli_decode",
        "http_sqli_decode_wrapped",
        "dns_qr_decode",
        "dns_bitstream_decode",
        "dns_hex_tunnel_ocr",
        "zip_artifact_flag",
    }
    for item in raw_candidates:
        if not isinstance(item, dict):
            continue
        src = str(item.get("source", "") or "")
        if src in strong_sources:
            return False
        if src == "url_param:secretkey":
            v = clean_text(str(item.get("value", "") or "")).strip()
            if re.fullmatch(r"[0-9a-f]{16,128}", v, re.IGNORECASE):
                return False
    return True


def _diagnose_result_item(
    summary: Dict[str, Any],
    status: str,
    best_answer: str,
    raw_candidates: List[Dict[str, Any]],
    formatted_candidates: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    reasons: List[str] = []
    tags: List[str] = []
    modules = summary.get("modules", {}) if isinstance(summary.get("modules", {}), dict) else {}
    event_count = len(summary.get("events", []) or [])
    secret_count = len(summary.get("secrets", []) or [])
    command_count = len(summary.get("commands", []) or [])

    def add_reason(tag: str, text: str) -> None:
        if text not in reasons:
            reasons.append(text)
        if tag not in tags:
            tags.append(tag)

    best = clean_text(str(best_answer or "")).strip()
    if status == "candidate_only":
        fp_reason = _flag_wrapper_false_positive_reason(best)
        if fp_reason:
            add_reason("pseudo_flag_filtered", "Detected CSS/style-like flag wrapper; downgraded to candidate-only.")
        if best.lower().startswith("http://") or best.lower().startswith("https://"):
            add_reason("web_behavior_only", "Only URL/behavior indicators were found; no direct secret value was extracted.")
        elif re.fullmatch(r"[A-Za-z]{1,16}", best):
            add_reason("context_keyword_only", "Only short keyword-like candidate was found; confidence is low.")
        elif re.fullmatch(r"[A-Za-z0-9%+/=._-]{12,220}", best):
            add_reason("token_candidate_only", "Only token-like candidate was found; no direct flag wrapper was extracted.")
    elif status == "no_candidate":
        if event_count == 0 and secret_count == 0 and command_count == 0:
            add_reason("low_signal", "Capture has very limited analyzable signal in current modules.")
        if event_count > 0 and secret_count == 0:
            add_reason("events_without_secret", "Behavior/events exist but no secret-like value was extracted.")

    tls = modules.get("tls", {}) if isinstance(modules.get("tls", {}), dict) else {}
    tls_dec = modules.get("tls_decrypt", {}) if isinstance(modules.get("tls_decrypt", {}), dict) else {}
    if int(tls.get("total_records", 0) or 0) > 0 and int(tls_dec.get("decrypted_rows", 0) or 0) <= 0:
        add_reason("encrypted_tls", "TLS records detected but no decrypted plaintext was available.")

    smb3 = modules.get("smb3_materials", {}) if isinstance(modules.get("smb3_materials", {}), dict) else {}
    if str(smb3.get("status", "") or "").lower().startswith("encrypted"):
        add_reason("encrypted_smb3", "SMB3 traffic appears encrypted and key material is insufficient.")

    winrm = modules.get("winrm", {}) if isinstance(modules.get("winrm", {}), dict) else {}
    if int(winrm.get("encrypted_frames", 0) or 0) > 0 and int(winrm.get("decrypted_frames", 0) or 0) <= 0:
        add_reason("encrypted_winrm", "WinRM payload is encrypted and plaintext was not recovered.")
    winrm_diag = winrm.get("decrypt_diagnosis", {}) if isinstance(winrm.get("decrypt_diagnosis", {}), dict) else {}
    undecrypted_frames = int(winrm_diag.get("undecrypted_frames", 0) or 0)
    payload_frames = int(winrm_diag.get("payload_frames_parsed", 0) or 0)
    decrypted_frames = int(winrm_diag.get("decrypted_frames", 0) or 0)
    if payload_frames > 0 and decrypted_frames > 0 and undecrypted_frames > 0:
        add_reason(
            "partial_winrm_decrypt",
            "WinRM only decrypted part of the encrypted exchange; missing response frames may still contain the final command output or flag.",
        )
    if undecrypted_frames > 0:
        frame_samples = winrm_diag.get("undecrypted_frame_samples", []) if isinstance(winrm_diag.get("undecrypted_frame_samples", []), list) else []
        saw_flag_read = False
        for item in frame_samples[:20]:
            if not isinstance(item, dict):
                continue
            if _looks_like_winrm_flag_read_command(str(item.get("command_hint", "") or "")):
                saw_flag_read = True
                break
        if not saw_flag_read:
            for ev in summary.get("events", []) or []:
                if not isinstance(ev, dict):
                    continue
                if str(ev.get("category", "") or "") != "winrm_command_trace":
                    continue
                if _looks_like_winrm_flag_read_command(str(ev.get("summary", "") or "")):
                    saw_flag_read = True
                    break
        if saw_flag_read:
            add_reason(
                "flag_read_output_missing",
                "A flag-read command was observed in WinRM, but the corresponding encrypted response was not fully recovered.",
            )

    webshell = modules.get("webshell", {}) if isinstance(modules.get("webshell", {}), dict) else {}
    if int(webshell.get("suspect_count", 0) or 0) > 0 and secret_count <= 0:
        add_reason("webshell_behavior_only", "WebShell behavior was detected, but no direct flag/secret value was extracted.")

    gen = modules.get("generic_auto_decode", {}) if isinstance(modules.get("generic_auto_decode", {}), dict) else {}
    if int(gen.get("truncated_archive_count", 0) or 0) > 0:
        add_reason("truncated_archive", "Archive artifacts appear truncated; full payload recovery may be impossible.")

    if status == "resolved" and not reasons:
        add_reason("resolved_direct_evidence", "A high-confidence answer was recovered from extracted evidence.")
    if status == "candidate_only" and not reasons and raw_candidates:
        add_reason("weak_candidate_only", "Only low-confidence raw candidates are available.")
    if status != "resolved" and not reasons:
        add_reason("insufficient_evidence", "Current evidence is insufficient for a confident answer.")

    return {
        "tags": tags[:8],
        "reasons": reasons[:8],
    }


def build_challenge_answer_mapping(index: Dict[str, Any], out_root: Path) -> Dict[str, Any]:
    rows: List[Dict[str, Any]] = []
    resolved = 0
    candidate_only = 0
    unresolved = 0

    for item in index.get("files", []):
        if not isinstance(item, dict):
            continue
        input_file = str(item.get("input_file", "") or "")
        out_dir = Path(str(item.get("output_dir", "") or ""))
        summary_path = out_dir / "summary.json"
        if not summary_path.exists():
            rows.append(
                {
                    "input_file": input_file,
                    "output_dir": str(out_dir),
                    "status": "missing_summary",
                    "best_answer": "",
                    "best_confidence": "low",
                    "challenge": _infer_challenge_profile(input_file),
                    "raw_candidates": [],
                    "formatted_candidates": [],
                }
            )
            unresolved += 1
            continue

        try:
            summary = json.loads(summary_path.read_text(encoding="utf-8", errors="ignore"))
        except Exception as e:
            rows.append(
                {
                    "input_file": input_file,
                    "output_dir": str(out_dir),
                    "status": "summary_parse_error",
                    "error": str(e),
                    "best_answer": "",
                    "best_confidence": "low",
                    "challenge": _infer_challenge_profile(input_file),
                    "raw_candidates": [],
                    "formatted_candidates": [],
                }
            )
            unresolved += 1
            continue

        raw_candidates = _collect_answer_candidates(summary, summary_path)
        formatted_candidates = _format_answer_candidates(input_file, summary, raw_candidates)
        challenge = _infer_challenge_profile(input_file)

        best_answer = ""
        best_conf = "low"
        best_source = ""
        best_raw_candidate: Dict[str, Any] = {}
        if formatted_candidates:
            best_answer = str(formatted_candidates[0].get("value", "") or "")
            best_conf = str(formatted_candidates[0].get("confidence", "medium") or "medium")
            best_source = str(formatted_candidates[0].get("reason", "formatted_candidate") or "formatted_candidate")
        elif raw_candidates:
            best_raw_candidate = raw_candidates[0] if isinstance(raw_candidates[0], dict) else {}
            best_answer = str(best_raw_candidate.get("value", "") or "")
            best_conf = str(best_raw_candidate.get("confidence", "low") or "low")
            best_source = str(best_raw_candidate.get("source", "raw_candidate") or "raw_candidate")

        strong_sources = {
            "dns_qr_decode",
            "dns_bitstream_decode",
            "dns_hex_tunnel_ocr",
            "dns_hex_tunnel_ocr_text",
            "hashcat:password",
            "secret:flag",
            "secret:private_key",
            "secret:ntlmv2_cracked_password",
        }
        has_strong_raw = False
        for c in raw_candidates[:20]:
            if not isinstance(c, dict):
                continue
            src = str(c.get("source", "") or "")
            conf = str(c.get("confidence", "low") or "low")
            if src in strong_sources or _confidence_rank(conf) >= 3:
                has_strong_raw = True
                break

        if formatted_candidates:
            status = "resolved"
        elif best_answer and has_strong_raw:
            status = "resolved"
        elif best_answer:
            status = "candidate_only"
        else:
            status = "no_candidate"

        if status == "resolved" and not formatted_candidates and _is_low_quality_raw_resolution(best_raw_candidate):
            status = "candidate_only"
        if status == "resolved" and formatted_candidates and _is_low_quality_formatted_resolution(formatted_candidates[0], raw_candidates):
            status = "candidate_only"
        if status == "resolved" and formatted_candidates and _is_suspicious_formatted_flag(formatted_candidates[0]):
            status = "candidate_only"
        if status == "resolved" and formatted_candidates and _is_unbacked_token_resolution(formatted_candidates[0], raw_candidates):
            status = "candidate_only"
        if status == "resolved" and formatted_candidates and _is_context_only_guess(input_file, formatted_candidates[0]):
            status = "candidate_only"

        if status == "resolved":
            resolved += 1
        elif status == "candidate_only":
            candidate_only += 1
        else:
            unresolved += 1

        diagnosis = _diagnose_result_item(summary, status, best_answer, raw_candidates)

        rows.append(
            {
                "input_file": input_file,
                "analysis_file": str(summary.get("analysis_file", "") or ""),
                "output_dir": str(out_dir),
                "status": status,
                "best_answer": best_answer,
                "best_confidence": best_conf,
                "best_source": best_source,
                "challenge": challenge,
                "raw_candidates": raw_candidates[:40],
                "formatted_candidates": formatted_candidates[:40],
                "diagnosis": diagnosis,
                "evidence_files": [
                    str(summary_path),
                    str(out_dir / "secrets.json"),
                    str(out_dir / "commands.json"),
                    str(out_dir / "events.json"),
                ],
                "secret_count": int(item.get("secret_count", 0) or 0),
                "command_count": int(item.get("command_count", 0) or 0),
                "event_count": int(item.get("event_count", 0) or 0),
            }
        )

    rows.sort(
        key=lambda x: (
            0
            if str(x.get("status", "")) == "resolved"
            else (1 if str(x.get("status", "")) == "candidate_only" else 2),
            -_confidence_rank(str(x.get("best_confidence", "low"))),
            -(int(x.get("secret_count", 0) or 0) + int(x.get("command_count", 0) or 0)),
            str(x.get("input_file", "")).lower(),
        )
    )

    mapping = {
        "tool": "WireHawk",
        "generated_at": now_iso(),
        "input": str(index.get("input", "")),
        "output_root": str(out_root),
        "total": len(rows),
        "resolved": resolved,
        "candidate_only": candidate_only,
        "unresolved": unresolved,
        "items": rows,
    }

    json_path = out_root / "challenge_answer_mapping.json"
    md_path = out_root / "challenge_answer_mapping.md"
    json_path.write_text(json.dumps(mapping, ensure_ascii=False, indent=2), encoding="utf-8")

    md: List[str] = []
    md.append("# WireHawk Challenge Answer Mapping")
    md.append("")
    md.append(f"- Generated: `{mapping['generated_at']}`")
    md.append(f"- Input: `{mapping['input']}`")
    md.append(f"- Total: `{mapping['total']}`")
    md.append(f"- Resolved: `{mapping['resolved']}`")
    md.append(f"- Candidate only: `{mapping['candidate_only']}`")
    md.append(f"- Unresolved: `{mapping['unresolved']}`")
    md.append("")
    md.append("## Results")
    for row in rows:
        md.append(f"### {row.get('input_file', '')}")
        md.append(f"- Status: `{row.get('status', '')}`")
        ch = row.get("challenge", {}) if isinstance(row.get("challenge", {}), dict) else {}
        md.append(f"- Challenge: `{ch.get('name', '')}`")
        md.append(f"- Expected format: `{ch.get('answer_format', '')}`")
        md.append(f"- Best answer: `{row.get('best_answer', '')}`")
        md.append(f"- Confidence: `{row.get('best_confidence', '')}`")
        md.append(f"- Source: `{row.get('best_source', '')}`")
        diag = row.get("diagnosis", {}) if isinstance(row.get("diagnosis", {}), dict) else {}
        if diag:
            tags = [str(x) for x in (diag.get("tags", []) or []) if str(x)]
            reasons = [str(x) for x in (diag.get("reasons", []) or []) if str(x)]
            if tags:
                md.append(f"- Diagnosis tags: `{', '.join(tags[:8])}`")
            if reasons:
                md.append("- Diagnosis reasons:")
                for r in reasons[:6]:
                    md.append(f"  - {r}")
        formatted = row.get("formatted_candidates", []) if isinstance(row.get("formatted_candidates", []), list) else []
        if formatted:
            md.append("- Formatted candidates:")
            for x in formatted[:5]:
                if not isinstance(x, dict):
                    continue
                md.append(f"  - `{x.get('value', '')}` ({x.get('confidence', '')}, {x.get('reason', '')})")
        raw = row.get("raw_candidates", []) if isinstance(row.get("raw_candidates", []), list) else []
        if raw:
            md.append("- Raw candidates:")
            for x in raw[:5]:
                if not isinstance(x, dict):
                    continue
                md.append(f"  - `{x.get('value', '')}` ({x.get('confidence', '')}, {x.get('source', '')})")
        md.append("")
    md_path.write_text("\n".join(md) + "\n", encoding="utf-8")
    return mapping


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="WireHawk offline traffic analyzer")
    p.add_argument("input", help="pcap/pcapng/cap/zip file or directory")
    p.add_argument("-o", "--out", default="wirehawk_output", help="output directory")
    p.add_argument("--tshark", default=None, help="tshark executable path")
    p.add_argument("--hashcat", default=None, help="hashcat executable path (optional)")
    p.add_argument("--rockyou", default=None, help="rockyou wordlist path (optional)")
    p.add_argument("--disable-hashcat", action="store_true", help="disable hashcat cracking module")
    p.add_argument("--hashcat-runtime", type=int, default=180, help="hashcat runtime limit in seconds (0 means no limit)")
    p.add_argument("--disable-python-ntlm-crack", action="store_true", help="disable built-in NTLMv2 cracker fallback")
    p.add_argument("--python-ntlm-max-candidates", type=int, default=200000, help="max candidate words for built-in NTLMv2 fallback")
    p.add_argument("--tls-keylog", default=None, help="tls keylog file")
    p.add_argument("--tls-key", action="append", default=[], help="tls.keys_list tuple ip,port,protocol,keyfile[,password]")
    p.add_argument("--zip-password", action="append", default=[], help="zip password candidate (can be specified multiple times)")
    p.add_argument("--ntlm-password", default=None, help="NTLM password used by tshark for SMB decryption attempts")
    p.add_argument("--generic-limit", type=int, default=3000, help="packet limit for generic payload parsing")
    p.add_argument("--max-text-blobs", type=int, default=20000, help="max parsed text blobs")
    p.add_argument("--max-text-chars", type=int, default=8192, help="max characters per blob")
    p.add_argument("--max-findings", type=int, default=5000, help="max secrets/commands")
    p.add_argument("--keywords", default=None, help="comma-separated extra keywords for text hit extraction")
    p.add_argument("--plaintext-rules", default=None, help="semicolon-separated plaintext detection rules")
    p.add_argument("--sql-regex", default=None, help="custom SQL injection regex (case-insensitive)")
    p.add_argument("--no-export-objects", action="store_true", help="disable tshark --export-objects")
    p.add_argument("--module-row-limit", type=int, default=0, help="cap rows per protocol module (0 means unlimited)")
    p.add_argument("--follow-row-limit", type=int, default=0, help="cap rows for stream follow plaintext scan (0 means unlimited)")
    p.add_argument("--large-capture-threshold-mb", type=int, default=180, help="auto large-capture mode threshold in MB")
    p.add_argument("--no-auto-large-mode", action="store_true", help="disable auto large-capture performance mode")
    p.add_argument("--keep-export-objects-on-large", action="store_true", help="keep export-objects enabled in large mode")
    return p.parse_args()


def main() -> int:
    args = parse_args()
    inp = Path(args.input).expanduser().resolve()
    out_root = Path(args.out).expanduser().resolve()
    ensure_dir(out_root)
    extract_root = out_root / "_capture_extract"
    files = collect_inputs(inp, extract_root=extract_root, zip_passwords=getattr(args, "zip_password", None))
    if not files:
        print(f"No capture/zip files found under: {safe_console_text(inp, sys.stderr)}", file=sys.stderr)
        return 2

    tshark: Optional[TShark] = None
    print(f"[*] files: {len(files)}")

    index = {"tool": "WireHawk", "version": APP_VERSION, "started_at": now_iso(), "input": str(inp), "output_root": str(out_root), "files": [], "errors": []}
    for i, cap in enumerate(files, 1):
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", cap.stem) + f"_{i:03d}"
        out_dir = out_root / safe
        ensure_dir(out_dir)
        print(f"[*] ({i}/{len(files)}) analyzing {safe_console_text(cap.display_path)}")
        if cap.note:
            print(f"[*] note: {safe_console_text(cap.note)}")
        try:
            if cap.analysis_path.suffix.lower() in CAN_ASC_SUFFIX:
                s = analyze_can_asc(cap.analysis_path, out_dir, args, input_label=cap.display_path)
            else:
                if tshark is None:
                    tshark = TShark(args.tshark, args.tls_keylog, args.tls_key, args.ntlm_password)
                    print(f"[*] tshark: {safe_console_text(tshark.path)}")
                s = analyze_pcap(tshark, cap.analysis_path, out_dir, args, input_label=cap.display_path)
            index["files"].append(
                {
                    "input_file": cap.display_path,
                    "output_dir": str(out_dir),
                    "secret_count": s["secret_count"],
                    "command_count": s["command_count"],
                    "event_count": s["event_count"],
                }
            )
            print(f"[+] done {safe_console_text(cap.stem)} | secrets={s['secret_count']} commands={s['command_count']} events={s['event_count']}")
        except Exception as e:
            index["errors"].append({"input_file": cap.display_path, "error": str(e), "traceback": traceback.format_exc(limit=2)})
            print(
                f"[!] failed {safe_console_text(cap.display_path, sys.stderr)}: {safe_console_text(str(e), sys.stderr)}",
                file=sys.stderr,
            )

    index["finished_at"] = now_iso()
    (out_root / "index.json").write_text(json.dumps(index, ensure_ascii=False, indent=2), encoding="utf-8")
    md = ["# WireHawk Batch Index", "", f"- Started: `{index['started_at']}`", f"- Finished: `{index['finished_at']}`", f"- Input: `{index['input']}`", f"- Output: `{index['output_root']}`", f"- Files analyzed: `{len(index['files'])}`", f"- Errors: `{len(index['errors'])}`", "", "## Results"]
    for x in index["files"]:
        md.append(f"- `{x['input_file']}` -> `{x['output_dir']}` | secrets={x['secret_count']} commands={x['command_count']} events={x['event_count']}")
    if index["errors"]:
        md += ["", "## Errors"]
        for x in index["errors"]:
            md.append(f"- `{x['input_file']}`: {short(x['error'], 200)}")
    (out_root / "index.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    try:
        mapping = build_challenge_answer_mapping(index, out_root)
        index["answer_mapping"] = {
            "json": str(out_root / "challenge_answer_mapping.json"),
            "markdown": str(out_root / "challenge_answer_mapping.md"),
            "resolved": int(mapping.get("resolved", 0) or 0),
            "candidate_only": int(mapping.get("candidate_only", 0) or 0),
            "unresolved": int(mapping.get("unresolved", 0) or 0),
        }
        (out_root / "index.json").write_text(json.dumps(index, ensure_ascii=False, indent=2), encoding="utf-8")
        print(
            f"[*] answer mapping: {safe_console_text(out_root / 'challenge_answer_mapping.json')} "
            f"(resolved={index['answer_mapping']['resolved']} "
            f"candidate_only={index['answer_mapping']['candidate_only']} "
            f"unresolved={index['answer_mapping']['unresolved']})"
        )
    except Exception as e:
        print(f"[!] answer mapping failed: {safe_console_text(str(e), sys.stderr)}", file=sys.stderr)
    print(f"[*] finished. index: {safe_console_text(out_root / 'index.json')}")
    return 1 if index["errors"] else 0


if __name__ == "__main__":
    sys.exit(main())
