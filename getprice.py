# -*- coding: utf-8 -*-
"""
v43 – Item categories, CSV export, robust NIC detection, and live stats.
      Windows Tk UI; single-file; only external module is zstandard (bundled in exe).
"""
import os
import io
import csv
import sys
import json
import time
import socket
import struct
import hashlib
import sqlite3
import threading
import subprocess
import queue
from datetime import datetime, timedelta
from typing import Dict, Tuple, Optional, List
import locale
import ctypes
from collections import Counter

# --- external (bundle into exe)
import zstandard

# --- stdlib UI
import tkinter as tk
from tkinter import ttk, messagebox

# =========================
# 配置（可改）
# =========================
APP_TITLE = "Market Packet Analyzer (v43)"
APP_PACKET_MAX_LEN = 999_999
PRINT_NAMES = True  # 显示名称（无名则显示ID）；入库/计算始终按ID
LOG_ID_ONLY = True  # 只有ID也入库（无价/无量）
ITEM_MAP_FILE = "item_map.json"  # 或 .csv（两列 id,name）
ITEM_MAP_RELOAD_SEC = 60
HISTORY_DB_PATH = "market_history.sqlite"
ZSTD_MAGIC = b"\x28\xB5\x2F\xFD"
MAX_ITEM_ID_MAX = 10000000  # 9_999_999
MAX_ITEM_ID_MIN = 1000000  # 1_000_000

# （可选）过滤：留空=不过滤
SERVER_IP_WHITELIST: List[str] = []
SERVER_PORT_WHITELIST: List[int] = []


def _set_cwd_to_exe_dir():
    try:
        if getattr(sys, "frozen", False):  # PyInstaller
            exe_dir = os.path.dirname(sys.executable)
        else:
            exe_dir = os.path.dirname(os.path.abspath(__file__))
        os.chdir(exe_dir)
    except Exception:
        pass


_set_cwd_to_exe_dir()


def ensure_admin_or_relaunch():
    try:
        is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        is_admin = False
    if is_admin:
        return True

    try:
        params = " ".join(['"{}"'.format(a) for a in sys.argv[1:]])
        ctypes.windll.shell32.ShellExecuteW(
            None, "runas", sys.executable, params, None, 1
        )
        os._exit(0)
    except Exception:
        pass
    return False


def _decode_best_effort(b: bytes) -> str:
    for enc in (
            "utf-8",
            locale.getpreferredencoding(False),
            "mbcs",
            f"cp{ctypes.windll.kernel32.GetOEMCP()}" if hasattr(ctypes, "windll") else None,
            "cp936", "gbk", "cp850", "cp437", "latin1"
    ):
        if not enc:
            continue
        try:
            return b.decode(enc)
        except Exception:
            continue
    return b.decode("utf-8", "ignore")


def list_windows_adapters():
    adapters = []
    try:
        out_bytes = subprocess.check_output(["ipconfig", "/all"], stderr=subprocess.STDOUT)
        out = _decode_best_effort(out_bytes)
    except Exception:
        out = ""

    if out:
        cur_name, cur_desc, ipv4s = None, None, []
        for raw in out.splitlines():
            line = raw.strip()
            if not line:
                continue
            if line.endswith(":") and ("适配器" in line or "adapter" in line.lower()):
                if cur_name and ipv4s:
                    adapters.append({"name": cur_name, "desc": cur_desc or "", "ipv4": ipv4s[:]})
                cur_name = line[:-1]
                cur_desc = None
                ipv4s = []
                continue
            if line.lower().startswith("description") or line.startswith("描述"):
                parts = line.split(":", 1)
                if len(parts) == 2:
                    cur_desc = parts[1].strip()
                continue
            if "ipv4" in line.lower():
                parts = line.split(":", 1)
                if len(parts) == 2:
                    ip = parts[1].split("(")[0].strip()
                    if ip:
                        ipv4s.append(ip)
        if cur_name and ipv4s:
            adapters.append({"name": cur_name, "desc": cur_desc or "", "ipv4": ipv4s[:]})

    if not adapters:
        try:
            ps_cmd = [
                "powershell", "-NoProfile", "-Command",
                "Get-NetIPAddress -AddressFamily IPv4 | "
                "Select-Object InterfaceAlias,IPAddress | ConvertTo-Json -Compress"
            ]
            ps_bytes = subprocess.check_output(ps_cmd, stderr=subprocess.STDOUT)
            ps_text = _decode_best_effort(ps_bytes)
            data = json.loads(ps_text) if ps_text.strip() else []
            if isinstance(data, dict):
                data = [data]
            alias_map = {}
            for row in data:
                alias = str(row.get("InterfaceAlias", "")).strip()
                ip = str(row.get("IPAddress", "")).strip()
                if alias and ip:
                    alias_map.setdefault(alias, []).append(ip)
            for alias, ips in alias_map.items():
                adapters.append({"name": alias, "desc": "PowerShell", "ipv4": ips})
        except Exception:
            pass

    return adapters


# ========== UI HOOK（供解析线程向UI推送数据） ==========
_UI_FEED_ITEMS_CB = None


def set_ui_feed_items_cb(cb):
    global _UI_FEED_ITEMS_CB
    _UI_FEED_ITEMS_CB = cb


# =========================
# ID 名称解析（热更新，支持分类）
# =========================
class ItemNameResolver:
    def __init__(self, path: str):
        self.path = path
        self._map: Dict[int, str] = {}  # id -> name
        self._id_to_category: Dict[int, str] = {}  # id -> category
        self._mtime = 0.0
        self._lock = threading.Lock()
        self._last_check = 0.0
        self._load_initial()

    def _load_initial(self):
        try:
            name_map, cat_map = self._load_file(self.path)
            self._map = name_map
            self._id_to_category = cat_map
            self._mtime = os.path.getmtime(self.path) if os.path.exists(self.path) else 0.0
            print(f"[IDMAP] Loaded {len(self._map)} entries from {self.path}")
        except Exception as e:
            print(f"[IDMAP] Load failed ({self.path}): {e}")

    def _load_file(self, path: str) -> Tuple[Dict[int, str], Dict[int, str]]:
        if not os.path.exists(path):
            return {}, {}

        name_map, cat_map = {}, {}
        if path.lower().endswith(".json"):
            with open(path, "r", encoding="utf-8") as f:
                raw = json.load(f)
            # 检查是新结构（带分类）还是旧结构
            is_categorized = all(isinstance(v, dict) for v in raw.values())

            if is_categorized:
                for cat_name, items in raw.items():
                    for k, v in items.items():
                        try:
                            iid = int(k)
                            name_map[iid] = str(v)
                            cat_map[iid] = cat_name
                        except Exception:
                            continue
            else:  # 旧结构
                for k, v in raw.items():
                    try:
                        iid = int(k)
                        name_map[iid] = str(v)
                        cat_map[iid] = "未分类"
                    except Exception:
                        continue
        elif path.lower().endswith(".csv"):
            with open(path, "r", encoding="utf-8", newline="") as f:
                for row in csv.reader(f):
                    if not row or len(row) < 2:
                        continue
                    try:
                        iid = int(row[0].strip())
                        name_map[iid] = row[1].strip()
                        cat_map[iid] = "未分类"
                    except Exception:
                        continue
        return name_map, cat_map

    def maybe_reload(self):
        now = time.time()
        if now - self._last_check < ITEM_MAP_RELOAD_SEC:
            return
        self._last_check = now
        try:
            if not os.path.exists(self.path):
                return
            mt = os.path.getmtime(self.path)
            if mt > self._mtime and (time.time() - mt) >= 0:
                name_map, cat_map = self._load_file(self.path)
                with self._lock:
                    self._map = name_map
                    self._id_to_category = cat_map
                    self._mtime = mt
                print(f"[IDMAP] Reloaded {len(name_map)} entries from {self.path}")
        except Exception as e:
            print(f"[IDMAP] Reload failed: {e}")

    def name(self, item_id: Optional[int]) -> str:
        if item_id is None:
            return "N/A"
        with self._lock:
            return self._map.get(item_id, str(item_id))

    def category(self, item_id: Optional[int]) -> str:
        if item_id is None:
            return "N/A"
        with self._lock:
            return self._id_to_category.get(item_id, "未分类")

    def get_all_categories(self) -> List[str]:
        with self._lock:
            return sorted(list(set(self._id_to_category.values())))

    def get_items_in_category(self, category: str) -> List[int]:
        with self._lock:
            return [iid for iid, cat in self._id_to_category.items() if cat == category]


IDRES = ItemNameResolver(ITEM_MAP_FILE)


# =========================
# SQLite 历史库（按 item_id 记录）
# =========================
class HistoryDB:
    def __init__(self, path: str):
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._init_schema()

    def _init_schema(self):
        with self._conn:
            self._conn.execute("""
            CREATE TABLE IF NOT EXISTS prices(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                item_id INTEGER NOT NULL,
                qty INTEGER,
                price INTEGER,
                followed INTEGER,
                packet_hash TEXT
            );""")
            self._conn.execute("CREATE INDEX IF NOT EXISTS idx_prices_item_ts ON prices(item_id, ts);")

    def log_batch(self, items: list, ts_iso: str, packet_hash: str, log_id_only: bool = True):
        rows = []
        for it in items:
            iid = it.get("1")
            qty = it.get("2")
            price = it.get("3")
            followed = 1 if it.get("4") == 1 else 0
            if (price is None or qty is None) and not log_id_only:
                continue
            rows.append((ts_iso, iid, qty, price, followed, packet_hash))
        if not rows:
            return
        with self._lock, self._conn:
            self._conn.executemany(
                "INSERT INTO prices(ts,item_id,qty,price,followed,packet_hash) VALUES(?,?,?,?,?,?)",
                rows
            )

    def distinct_items(self) -> List[int]:
        cur = self._conn.cursor()
        cur.execute("SELECT DISTINCT item_id FROM prices ORDER BY item_id ASC")
        return [r[0] for r in cur.fetchall()]

    def timeseries(self, item_id: int, since_iso: Optional[str]) -> List[Tuple[str, int]]:
        cur = self._conn.cursor()
        if since_iso:
            cur.execute("SELECT ts, price FROM prices WHERE item_id=? AND price IS NOT NULL AND ts>=? ORDER BY ts ASC",
                        (item_id, since_iso))
        else:
            cur.execute("SELECT ts, price FROM prices WHERE item_id=? AND price IS NOT NULL ORDER BY ts ASC",
                        (item_id,))
        return cur.fetchall()

    def stats(self, item_id: int, since_iso: Optional[str]) -> Tuple[
        int, Optional[float], Optional[int], Optional[float]]:
        cur = self._conn.cursor()
        if since_iso:
            cur.execute("SELECT price FROM prices WHERE item_id=? AND price IS NOT NULL AND ts>=?",
                        (item_id, since_iso))
        else:
            cur.execute("SELECT price FROM prices WHERE item_id=? AND price IS NOT NULL", (item_id,))
        prices = [r[0] for r in cur.fetchall()]
        if not prices:
            return 0, None, None, None
        count = len(prices)
        mean = sum(prices) / count
        c = Counter(prices)
        maxn = max(c.values())
        modes = sorted([p for p, n in c.items() if n == maxn])
        mode = modes[0] if modes else None
        var = sum((p - mean) ** 2 for p in prices) / count
        std = var ** 0.5
        return count, mean, mode, std

    def delete_older_than_days(self, days: int) -> int:
        cutoff = (datetime.now() - timedelta(days=days)).isoformat(timespec="seconds")
        with self._lock, self._conn:
            cur = self._conn.execute("DELETE FROM prices WHERE ts < ?", (cutoff,))
            return cur.rowcount

    def latest_prices_all(self) -> Dict[int, Optional[int]]:
        q = """
        SELECT p.item_id, p.price
        FROM prices p
        JOIN (
          SELECT item_id, MAX(ts) AS ts
          FROM prices
          WHERE price IS NOT NULL
          GROUP BY item_id
        ) t ON p.item_id = t.item_id AND p.ts = t.ts
        """
        cur = self._conn.cursor()
        cur.execute(q)
        out = {}
        for iid, price in cur.fetchall():
            out[int(iid)] = price
        return out

    def get_latest_records_all(self) -> Dict[int, Dict]:
        """返回每个商品最新的完整记录(ts, qty, price)。"""
        q = """
        SELECT p.item_id, p.ts, p.qty, p.price
        FROM prices p
        JOIN (
          SELECT item_id, MAX(ts) AS ts
          FROM prices
          GROUP BY item_id
        ) t ON p.item_id = t.item_id AND p.ts = t.ts
        """
        cur = self._conn.cursor()
        cur.execute(q)
        out = {}
        for iid, ts, qty, price in cur.fetchall():
            out[int(iid)] = {"ts": ts, "qty": qty, "price": price}
        return out


HISTDB = HistoryDB(HISTORY_DB_PATH)


# =========================
# Protobuf-like 解析工具
# =========================
def _decode_varint_at(buf: bytes, idx: int):
    result, shift, i = 0, 0, idx
    while i < len(buf):
        x = buf[i]
        result |= (x & 0x7F) << shift
        i += 1
        if not (x & 0x80):
            return result, i
        shift += 7
        if shift > 35:
            break
    return None, idx


def maybe_decompress_zstd(data: bytes):
    idx = data.find(ZSTD_MAGIC)
    if idx == -1:
        return data, False, None
    try:
        dctx = zstandard.ZstdDecompressor()
        with dctx.stream_reader(io.BytesIO(data[idx:])) as r:
            dec = r.read()
        return dec, True, idx
    except Exception:
        return data, False, idx


def decode_item_chunk_strict(chunk: bytes):
    i = 0
    n = len(chunk)
    seen = set()
    d = {}
    if n == 0 or chunk[0] != 0x08:
        return d, False
    while i < n:
        tag, j = _decode_varint_at(chunk, i)
        if tag is None:
            return d, False
        wire_type = tag & 0x07
        field_no = tag >> 3
        if wire_type != 0 or field_no < 1 or field_no > 4 or field_no in seen:
            return d, False
        val, k = _decode_varint_at(chunk, j)
        if val is None:
            return d, False
        d[field_no] = val
        seen.add(field_no)
        i = k
    if 1 not in d:
        return d, False
    if not (2 <= n <= 64):
        return d, False
    return d, True


def scan_container_candidates(payload: bytes, max_hits: int = 200):
    hits = []
    i = 0
    while i < len(payload) - 2 and len(hits) < max_hits:
        if payload[i] == 0x0A:
            L, j = _decode_varint_at(payload, i + 1)
            if L is not None and L > 0 and j + L <= len(payload):
                hits.append({"offset": i, "length": L, "data_start": j, "end": j + L})
                i = j + L
                continue
        i += 1
    return hits


def find_first_item_start_strict(buf: bytes, search_limit: int = 1 << 20) -> int:
    limit = min(len(buf), search_limit)
    i = 0
    while i < limit - 2:
        if buf[i] == 0x12:
            L, j = _decode_varint_at(buf, i + 1)
            if L is not None and L > 0 and j + L <= len(buf):
                d, ok = decode_item_chunk_strict(buf[j:j + L])
                if ok:
                    return i
        i += 1
    return -1


def parse_items_strict_and_classify(payload: bytes):
    start = find_first_item_start_strict(payload)
    items = []
    container = None
    if start >= 0:
        cands = scan_container_candidates(payload, max_hits=200)
        for c in cands:
            if c["data_start"] <= start < c["end"]:
                container = c
        limit_end = container["end"] if container else len(payload)
    else:
        limit_end = len(payload)
    pos = start if start >= 0 else 0
    if start >= 0:
        while pos < limit_end:
            if payload[pos] != 0x12:
                pos += 1
                continue
            L, nxt = _decode_varint_at(payload, pos + 1)
            if L is None or L <= 0 or nxt + L > limit_end:
                pos += 1
                continue
            chunk = payload[nxt:nxt + L]
            d, ok = decode_item_chunk_strict(chunk)
            if ok:
                items.append({"1": d.get(1), "2": d.get(2), "3": d.get(3), "4": d.get(4)})
            pos = nxt + L
    pkt_type = "product" if items else "other"
    return pkt_type, items, {}  # debug info removed for simplicity


# =========================
# 报文处理（解压/解析/入库 + UI推送）
# =========================
def _filter_items_by_id_len(items: list) -> list:
    out = []
    for it in items:
        iid = it.get("1")
        if isinstance(iid, int) and MAX_ITEM_ID_MIN <= iid <= MAX_ITEM_ID_MAX:
            out.append(it)
    return out


def process_sub_packet(sub_packet_data: bytes):
    try:
        dec, ok, idx = maybe_decompress_zstd(sub_packet_data)
        if ok:
            sub_packet_data = dec
        pkt_type, items, _ = parse_items_strict_and_classify(sub_packet_data)
        items = _filter_items_by_id_len(items)
        ts_iso = datetime.now().isoformat(timespec="seconds")
        if items:
            packet_hash = hashlib.sha1(sub_packet_data[:2048]).hexdigest()
            HISTDB.log_batch(items, ts_iso, packet_hash, log_id_only=LOG_ID_ONLY)
            if _UI_FEED_ITEMS_CB:
                try:
                    _UI_FEED_ITEMS_CB(ts_iso, items)
                except Exception:
                    pass
    except Exception as e:
        print(f"Error processing sub-packet: {e}")


def process_final_packet(app_packet: bytes):
    dec, ok, idx = maybe_decompress_zstd(app_packet)
    payload = dec if ok else app_packet
    stream = io.BytesIO(payload)
    while stream.tell() < len(payload):
        pos = stream.tell()
        lb = stream.read(4)
        if not lb or len(lb) < 4:
            break
        sub_len = int.from_bytes(lb, "big")
        if not (0 < sub_len < APP_PACKET_MAX_LEN):
            stream.seek(pos + 1)
            continue
        sub_body_len = sub_len - 4
        if sub_body_len <= 0 or stream.tell() + sub_body_len > len(payload):
            break
        sub_data = stream.read(sub_body_len)
        process_sub_packet(sub_data)


# =========================
# TCP 重组 + Windows Raw Socket 抓包
# =========================
class FlowState:
    __slots__ = ("expected", "cache", "buffer", "last_ts")

    def __init__(self):
        self.expected: Optional[int] = None
        self.cache: Dict[int, bytes] = {}
        self.buffer = bytearray()
        self.last_ts = time.time()


def feed_flow(state: FlowState, seq: int, payload: bytes):
    if not payload:
        return
    if state.expected is None:
        state.expected = seq
    state.cache[seq] = payload
    while state.expected in state.cache:
        chunk = state.cache.pop(state.expected)
        state.buffer += chunk
        state.expected = (state.expected + len(chunk)) & 0xFFFFFFFF
    state.last_ts = time.time()


def parse_reassembled_data(flow: FlowState):
    buf = flow.buffer
    i = 0
    while True:
        if len(buf) - i < 4:
            break
        pkt_len = int.from_bytes(buf[i:i + 4], "big")
        if 0 < pkt_len < APP_PACKET_MAX_LEN and i + pkt_len <= len(buf):
            chunk = bytes(buf[i:i + pkt_len])
            process_final_packet(chunk)
            i += pkt_len
        else:
            i += 1
    if i > 0:
        del buf[:i]


def ip_to_str(b):
    return ".".join(str(x) for x in b)


def parse_ipv4(packet: bytes, has_eth: bool) -> Optional[Tuple[str, str, int, int, int, bytes]]:
    off = 14 if has_eth else 0
    if len(packet) < off + 20:
        return None
    ver_ihl = packet[off]
    version = ver_ihl >> 4
    ihl = (ver_ihl & 0x0F) * 4
    if version != 4 or len(packet) < off + ihl + 20:
        return None
    total_len = struct.unpack("!H", packet[off + 2:off + 4])[0]
    if off + total_len > len(packet):
        total_len = len(packet) - off
    proto = packet[off + 9]
    src = packet[off + 12:off + 16]
    dst = packet[off + 16:off + 20]
    if proto != 6:
        return None
    ip_payload = packet[off + ihl: off + total_len]
    if len(ip_payload) < 20:
        return None
    sport, dport, seq, ack, doff_flags = struct.unpack("!HHIIH", ip_payload[:14])
    data_offset = (doff_flags >> 12) * 4
    if len(ip_payload) < data_offset:
        return None
    tcp_payload = ip_payload[data_offset:]
    return (ip_to_str(src), ip_to_str(dst), sport, dport, seq, tcp_payload)


def get_default_outbound_ip() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
    except Exception:
        ip = "127.0.0.1"
    finally:
        s.close()
    return ip


class SnifferThread(threading.Thread):
    def __init__(self, bind_ip: str, status_cb=None):
        super().__init__(daemon=True)
        self.bind_ip = bind_ip
        self.stop_evt = threading.Event()
        self.status_cb = status_cb

    def stop(self):
        self.stop_evt.set()

    def run(self):
        try:
            is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            is_admin = False

        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
            s.bind((self.bind_ip, 0))
            s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2 * 1024 * 1024)
            rcvall_ok = True
            try:
                s.ioctl(0x98000001, 1)  # SIO_RCVALL ON
            except OSError as e:
                rcvall_ok = False
                msg = f"SIO_RCVALL 失败：{e}"
                if getattr(e, "winerror", None) == 10013:
                    msg += "（权限被拒绝：请确认以管理员运行）"
                if self.status_cb:
                    self.status_cb(msg)
                s.close()
                return
            s.settimeout(0.5)
        except Exception as e:
            if self.status_cb:
                self.status_cb(f"启动失败：{e}")
            return

        if self.status_cb:
            self.status_cb(
                f"抓取中（绑定 {self.bind_ip}，管理员={'是' if is_admin else '否'}，RCVALL={'OK' if rcvall_ok else 'FAIL'}）…")

        flows: Dict[Tuple[str, str, int, int], FlowState] = {}
        pkts_ipv4 = pkts_tcp = parsed_hits = 0
        last_beat = time.time()

        try:
            while not self.stop_evt.is_set():
                try:
                    pkt = s.recvfrom(65535)[0]
                except socket.timeout:
                    now = time.time()
                    if now - last_beat >= 1.0 and self.status_cb:
                        self.status_cb(
                            f"抓取中（{self.bind_ip}） IPv4/s:{pkts_ipv4} TCP/s:{pkts_tcp} 命中/s:{parsed_hits} 流:{len(flows)}")
                        pkts_ipv4 = pkts_tcp = parsed_hits = 0
                        last_beat = now
                    continue
                except Exception:
                    break

                parsed = parse_ipv4(pkt, has_eth=False)
                if not parsed:
                    continue
                pkts_ipv4 += 1

                src, dst, sport, dport, seq, payload = parsed
                pkts_tcp += 1

                key = (src, dst, sport, dport)
                st = flows.get(key)
                if st is None:
                    st = FlowState()
                    flows[key] = st
                before = len(st.buffer)
                feed_flow(st, seq, payload)
                parse_reassembled_data(st)
                if len(st.buffer) < before:
                    parsed_hits += 1

                now = time.time()
                if now - last_beat >= 1.0 and self.status_cb:
                    self.status_cb(
                        f"抓取中（{self.bind_ip}） IPv4/s:{pkts_ipv4} TCP/s:{pkts_tcp} 命中/s:{parsed_hits} 流:{len(flows)}")
                    pkts_ipv4 = pkts_tcp = parsed_hits = 0
                    last_beat = now
        finally:
            try:
                s.ioctl(0x98000001, 0)  # OFF
            except Exception:
                pass
            s.close()
            if self.status_cb:
                self.status_cb("已停止抓取。")


# =========================
# Tk UI
# =========================
class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(APP_TITLE)
        self.geometry("1100x740")
        self.minsize(960, 620)

        self.sniffer: Optional[SnifferThread] = None
        self.adapters = list_windows_adapters()
        if not self.adapters:
            messagebox.showwarning("提醒", "未能列出网卡。将使用系统默认出口IP。")

        self.capture_q: "queue.Queue[Tuple[str, list]]" = queue.Queue(maxsize=10000)

        self.item_vars: Dict[int, tk.BooleanVar] = {}
        self.item_price_labels: Dict[int, tk.Label] = {}
        self.latest_price_by_id: Dict[int, Optional[int]] = {}

        # 用于管理分类卡片UI组件
        self._category_ui: Dict[str, Dict] = {}

        self._build_ui()
        self._populate_adapters()
        self._refresh_item_list()

        set_ui_feed_items_cb(self._ui_feed_items)
        self.after(150, self._drain_capture_q)

    def _build_ui(self):
        topbar = ttk.Frame(self)
        topbar.pack(fill="x", padx=10, pady=6)
        ttk.Label(topbar, text="网卡：").pack(side="left")
        self.nic_combo = ttk.Combobox(topbar, width=50, state="readonly")
        self.nic_combo.pack(side="left", padx=5)
        self.btn_start = ttk.Button(topbar, text="开始抓取", command=self._toggle_capture)
        self.btn_start.pack(side="left", padx=5)
        ttk.Separator(self, orient="horizontal").pack(fill="x")

        notebook = ttk.Notebook(self)
        notebook.pack(fill="both", expand=True, padx=8, pady=8)

        # Tab 0: 抓取监控
        self.tab_cap = ttk.Frame(notebook)
        notebook.add(self.tab_cap, text="抓取监控")
        cap_top = ttk.Frame(self.tab_cap)
        cap_top.pack(fill="x")
        self.cap_max_rows_var = tk.IntVar(value=1000)
        ttk.Label(cap_top, text="保留最大行数").pack(side="left")
        ttk.Spinbox(cap_top, from_=100, to=20000, textvariable=self.cap_max_rows_var, width=7).pack(side="left", padx=6)
        ttk.Button(cap_top, text="清空", command=self._cap_clear).pack(side="left", padx=6)
        cols = ("ts", "item", "qty", "price", "state")
        self.cap_tree = ttk.Treeview(self.tab_cap, columns=cols, show="headings")
        self.cap_tree.heading("ts", text="时间")
        self.cap_tree.column("ts", width=160, anchor="center")
        self.cap_tree.heading("item", text="商品")
        self.cap_tree.column("item", width=360, anchor="w")
        self.cap_tree.heading("qty", text="数量")
        self.cap_tree.column("qty", width=80, anchor="center")
        self.cap_tree.heading("price", text="单价")
        self.cap_tree.column("price", width=100, anchor="center")
        self.cap_tree.heading("state", text="状态")
        self.cap_tree.column("state", width=80, anchor="center")
        vsb = ttk.Scrollbar(self.tab_cap, orient="vertical", command=self.cap_tree.yview)
        self.cap_tree.configure(yscrollcommand=vsb.set)
        self.cap_tree.pack(side="left", fill="both", expand=True, pady=6)
        vsb.pack(side="left", fill="y")

        # Tab 1: 商品列表 (带分类标签页)
        self.tab_items = ttk.Frame(notebook)
        notebook.add(self.tab_items, text="商品列表")
        top_items = ttk.Frame(self.tab_items)
        top_items.pack(fill="x")
        ttk.Label(top_items, text="商品分类：").pack(side="left")
        ttk.Button(top_items, text="刷新列表", command=self._refresh_item_list).pack(side="left", padx=6)
        ttk.Button(top_items, text="全选当前页", command=self._select_all_items).pack(side="left", padx=6)
        ttk.Button(top_items, text="清空当前页", command=self._select_none_items).pack(side="left", padx=6)
        self.item_notebook = ttk.Notebook(self.tab_items)
        self.item_notebook.pack(fill="both", expand=True, pady=6)

        # Tab 2: 价格曲线
        self.tab_chart = ttk.Frame(notebook)
        notebook.add(self.tab_chart, text="价格曲线")
        top2 = ttk.Frame(self.tab_chart)
        top2.pack(fill="x")
        self.range_var_chart = tk.StringVar(value="1d")
        for txt, val in (("1天", "1d"), ("1周", "7d"), ("全部", "all")):
            ttk.Radiobutton(top2, text=txt, value=val, variable=self.range_var_chart).pack(side="left")
        ttk.Button(top2, text="刷新曲线", command=self._draw_chart).pack(side="left", padx=8)
        self.auto_refresh = tk.BooleanVar(value=False)
        self.auto_refresh_sec = tk.IntVar(value=5)
        ttk.Checkbutton(top2, text="自动刷新", variable=self.auto_refresh, command=self._toggle_autorefresh).pack(
            side="left", padx=8)
        ttk.Label(top2, text="间隔(s)：").pack(side="left")
        ttk.Spinbox(top2, from_=2, to=60, textvariable=self.auto_refresh_sec, width=5).pack(side="left")
        self.canvas = tk.Canvas(self.tab_chart, bg="white")
        self.canvas.pack(fill="both", expand=True, pady=6)

        # Tab 3: 数据统计
        self.tab_stats = ttk.Frame(notebook)
        notebook.add(self.tab_stats, text="数据统计")
        top3 = ttk.Frame(self.tab_stats)
        top3.pack(fill="x")
        self.range_var_stats = tk.StringVar(value="1d")
        for txt, val in (("1天", "1d"), ("1周", "7d"), ("全部", "all")):
            ttk.Radiobutton(top3, text=txt, value=val, variable=self.range_var_stats).pack(side="left")
        ttk.Button(top3, text="刷新统计", command=self._refresh_stats).pack(side="left", padx=8)
        self.stats_tree = ttk.Treeview(self.tab_stats, columns=("id", "name", "count", "mean", "mode", "std"),
                                       show="headings", height=15)
        for c, t, w in (
        ("id", "ID", 100), ("name", "名称", 220), ("count", "样本", 70), ("mean", "均价", 100), ("mode", "众数", 100),
        ("std", "标准差", 100)):
            self.stats_tree.heading(c, text=t)
            self.stats_tree.column(c, width=w, anchor="center")
        self.stats_tree.pack(fill="both", expand=True, pady=6)

        # Tab 4: 工具与设置
        self.tab_settings = ttk.Frame(notebook)
        notebook.add(self.tab_settings, text="工具与设置")
        s1 = ttk.LabelFrame(self.tab_settings, text="历史清理")
        s1.pack(fill="x", padx=8, pady=8)
        ttk.Label(s1, text="删除 X 天前的历史记录：").pack(side="left")
        self.clean_days = tk.IntVar(value=30)
        ttk.Spinbox(s1, from_=1, to=3650, textvariable=self.clean_days, width=7).pack(side="left", padx=8)
        ttk.Button(s1, text="执行删除", command=self._do_clean).pack(side="left", padx=6)

        s_export = ttk.LabelFrame(self.tab_settings, text="数据导出")
        s_export.pack(fill="x", padx=8, pady=8)
        ttk.Button(s_export, text="导出最新数据 (CSV)", command=self._do_export_csv).pack(side="left", padx=6)

        s2 = ttk.LabelFrame(self.tab_settings, text="状态")
        s2.pack(fill="x", padx=8, pady=8)
        self.status_var = tk.StringVar(value="就绪")
        self.lbl_status = ttk.Label(s2, textvariable=self.status_var)
        self.lbl_status.pack(anchor="w")

        ttk.Label(self, text="提示：需管理员权限运行。zstd 压缩包会被自动解压解析。").pack(anchor="w", padx=10,
                                                                                        pady=(0, 6))
        self._timer_id = None

    def _populate_adapters(self):
        entries = []
        for a in self.adapters:
            ip = a["ipv4"][0] if a["ipv4"] else ""
            entries.append(f"{a['name']} | {a['desc']} | {ip}")
        if not entries:
            default_ip = get_default_outbound_ip()
            entries = [f"默认出口 | 系统选择 | {default_ip}"]
        self.nic_combo["values"] = entries
        self.nic_combo.current(0)

    def _toggle_capture(self):
        if self.sniffer and self.sniffer.is_alive():
            self.sniffer.stop()
            self.sniffer = None
            self.btn_start.configure(text="开始抓取")
            return
        sel = self.nic_combo.get()
        ip = sel.split("|")[-1].strip() if sel else get_default_outbound_ip()
        if ip == "127.0.0.1":
            if not messagebox.askyesno("提示", "当前绑定 127.0.0.1，可能抓不到外网流量。继续？"):
                return
        self.sniffer = SnifferThread(bind_ip=ip, status_cb=self._set_status)
        self.sniffer.start()
        self.btn_start.configure(text="停止抓取")

    def _set_status(self, msg: str):
        self.status_var.set(msg)

    def _get_current_category_ids(self) -> List[int]:
        try:
            current_tab_id = self.item_notebook.select()
            category_name = self.item_notebook.tab(current_tab_id, "text")
            return self._category_ui.get(category_name, {}).get("item_ids", [])
        except Exception:
            return []

    def _select_all_items(self):
        for iid in self._get_current_category_ids():
            if iid in self.item_vars:
                self.item_vars[iid].set(True)

    def _select_none_items(self):
        for iid in self._get_current_category_ids():
            if iid in self.item_vars:
                self.item_vars[iid].set(False)

    def _create_category_tab(self, category_name: str, item_ids: List[int]):
        tab_frame = ttk.Frame(self.item_notebook)
        self.item_notebook.add(tab_frame, text=category_name)

        container = ttk.Frame(tab_frame)
        container.pack(fill="both", expand=True)
        canvas = tk.Canvas(container, borderwidth=0)
        vsb = ttk.Scrollbar(container, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=vsb.set)
        canvas.pack(side="left", fill="both", expand=True)
        vsb.pack(side="left", fill="y")
        inner_frame = ttk.Frame(canvas)
        window = canvas.create_window((0, 0), window=inner_frame, anchor="nw")

        def _layout_cards(event=None):
            width = max(300, canvas.winfo_width())
            col_w = 260
            cols = max(1, int((width - 20) / col_w))
            for child in inner_frame.grid_slaves():
                child.grid_forget()

            widgets = self._category_ui.get(category_name, {}).get("card_widgets", [])
            for idx, card in enumerate(widgets):
                r, c = idx // cols, idx % cols
                card.grid(row=r, column=c, padx=8, pady=8, sticky="nsew")
            for c in range(cols):
                inner_frame.grid_columnconfigure(c, weight=1)

        inner_frame.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda e: (canvas.itemconfigure(window, width=e.width), _layout_cards()))

        self._category_ui[category_name] = {
            "canvas": canvas, "inner_frame": inner_frame, "card_widgets": [], "item_ids": item_ids
        }
        return inner_frame, _layout_cards

    def _refresh_item_list(self):
        IDRES.maybe_reload()
        all_db_ids = set(HISTDB.distinct_items())
        latest_prices = HISTDB.latest_prices_all()
        prev_selected = {iid for iid, var in self.item_vars.items() if var.get()}

        # 清理旧UI
        for tab_id in self.item_notebook.tabs():
            self.item_notebook.forget(tab_id)
        self.item_vars.clear()
        self.item_price_labels.clear()
        self._category_ui.clear()

        categories = ["全部"] + IDRES.get_all_categories()
        for cat_name in categories:
            if cat_name == "全部":
                item_ids = sorted(list(all_db_ids))
            else:
                item_ids = sorted([iid for iid in IDRES.get_items_in_category(cat_name) if iid in all_db_ids])

            if not item_ids:
                continue

            inner_frame, layout_func = self._create_category_tab(cat_name, item_ids)

            card_widgets = []
            for iid in item_ids:
                name = IDRES.name(iid) if PRINT_NAMES else str(iid)
                label_text = f"{name} ({iid})" if PRINT_NAMES else str(iid)
                price_val = latest_prices.get(iid)
                price_text = f"最新价格：{'—' if price_val is None else price_val}"

                var = tk.BooleanVar(value=(iid in prev_selected))
                card = ttk.Frame(inner_frame, relief="groove", borderwidth=1, padding=8)
                ttk.Label(card, text=label_text, anchor="w").pack(anchor="w")
                lbl_price = ttk.Label(card, text=price_text, foreground="#444")
                lbl_price.pack(anchor="w", pady=(4, 0))
                ttk.Checkbutton(card, text="选择", variable=var).pack(anchor="w", pady=(6, 0))

                self.item_vars[iid] = var
                self.item_price_labels[iid] = lbl_price
                card_widgets.append(card)

            self._category_ui[cat_name]["card_widgets"] = card_widgets
            layout_func()

    def _get_selected_item_ids(self) -> List[int]:
        ids = [iid for iid, var in self.item_vars.items() if var.get()]
        if len(ids) > 10:
            messagebox.showinfo("提示", "一次最多展示 10 个商品的曲线/统计，已截断。")
            ids = ids[:10]
        return ids

    def _range_to_since_iso(self, which: str) -> Optional[str]:
        if which == "1d":
            return (datetime.now() - timedelta(days=1)).isoformat(timespec="seconds")
        if which == "7d":
            return (datetime.now() - timedelta(days=7)).isoformat(timespec="seconds")
        return None

    def _draw_chart(self):
        ids = self._get_selected_item_ids()
        if not ids:
            messagebox.showinfo("提示", "请在“商品列表”中勾选至少一个商品。")
            return
        since = self._range_to_since_iso(self.range_var_chart.get())
        series = {}
        for iid in ids:
            rows = HISTDB.timeseries(iid, since)
            pts = [(datetime.fromisoformat(ts), price) for ts, price in rows]
            if pts:
                series[iid] = pts

        self.canvas.delete("all")
        W, H = self.canvas.winfo_width() or 800, self.canvas.winfo_height() or 400
        pad = 50
        x0, y0, x1, y1 = pad, pad, W - pad, H - 60
        self.canvas.create_rectangle(x0, y0, x1, y1)
        all_pts = [p for pts in series.values() for p in pts]
        if not all_pts:
            self.canvas.create_text(W // 2, H // 2, text="无数据", fill="gray")
            return
        tmin, tmax = min(p[0] for p in all_pts), max(p[0] for p in all_pts)
        vmin, vmax = min(p[1] for p in all_pts), max(p[1] for p in all_pts)
        if vmin == vmax: vmax = vmin + 1
        if tmin == tmax: tmax = tmin + timedelta(seconds=1)

        def tx(t):
            return x0 + (t - tmin).total_seconds() / (tmax - tmin).total_seconds() * (x1 - x0)

        def ty(v):
            return y1 - (v - vmin) / (vmax - vmin) * (y1 - y0)

        colors = ["#1f77b4", "#ff7f0e", "#2ca02c", "#d62728", "#9467bd",
                  "#8c564b", "#e377c2", "#7f7f7f", "#bcbd22", "#17becf"]
        legend_y = y1 + 20
        for idx, (iid, pts) in enumerate(series.items()):
            if len(pts) >= 2:
                coords = []
                for t, v in pts: coords.extend([tx(t), ty(v)])
                self.canvas.create_line(coords, fill=colors[idx % len(colors)], width=2)
            name = IDRES.name(iid)
            self.canvas.create_rectangle(x0 + idx * 120, legend_y - 8, x0 + idx * 120 + 16, legend_y + 8,
                                         fill=colors[idx % len(colors)], outline="")
            self.canvas.create_text(x0 + idx * 120 + 20, legend_y, text=f"{name}({iid})", anchor="w")

    def _toggle_autorefresh(self):
        if self.auto_refresh.get():
            self._schedule_autorefresh()
        elif self._timer_id:
            self.after_cancel(self._timer_id)
            self._timer_id = None

    def _schedule_autorefresh(self):
        self._draw_chart()
        self._refresh_stats()
        if self.auto_refresh.get():
            interval = max(2, int(self.auto_refresh_sec.get()))
            self._timer_id = self.after(interval * 1000, self._schedule_autorefresh)

    def _refresh_stats(self):
        ids = self._get_selected_item_ids()
        if not ids:
            messagebox.showinfo("提示", "请在“商品列表”中勾选至少一个商品。")
            return
        since = self._range_to_since_iso(self.range_var_stats.get())
        for row in self.stats_tree.get_children():
            self.stats_tree.delete(row)
        for iid in ids:
            cnt, mean, mode, std = HISTDB.stats(iid, since)
            name = IDRES.name(iid)

            def fmt(v, d=2): return f"{v:.{d}f}" if isinstance(v, (int, float)) else ("—" if v is None else str(v))

            self.stats_tree.insert("", "end", values=(iid, name, cnt, fmt(mean), mode or "—", fmt(std)))

    def _do_clean(self):
        days = int(self.clean_days.get())
        if days <= 0:
            messagebox.showerror("错误", "天数必须大于0")
            return
        n = HISTDB.delete_older_than_days(days)
        messagebox.showinfo("完成", f"已删除 {n} 条早于 {days} 天的记录。")
        self._refresh_item_list()

    def _do_export_csv(self):
        try:
            latest_records = HISTDB.get_latest_records_all()
            latest_prices = HISTDB.latest_prices_all()
            all_ids = sorted(list(set(latest_records.keys()) | set(latest_prices.keys())))

            rows = [["商品ID", "商品名称", "最新价格", "最新数量", "更新时间"]]
            for iid in all_ids:
                rec = latest_records.get(iid)
                price = rec.get("price") if rec and rec.get("price") is not None else latest_prices.get(iid)
                final_price = price if price is not None else -1

                # 数量逻辑：优先用最新记录的数量，没有则为-1
                qty = rec.get("qty") if rec else None
                final_qty = qty if qty is not None else -1

                ts = rec.get("ts") if rec else ""
                name = IDRES.name(iid)
                rows.append([iid, name, final_price, final_qty, ts])

            filename = f"market_latest_data_{datetime.now():%Y-%m-%d_%H-%M-%S}.csv"
            with open(filename, "w", newline="", encoding="utf-8-sig") as f:
                writer = csv.writer(f)
                writer.writerows(rows)

            messagebox.showinfo("导出成功", f"数据已导出到文件：\n{os.path.abspath(filename)}")
        except Exception as e:
            messagebox.showerror("导出失败", f"发生错误：{e}")

    def _ui_feed_items(self, ts_iso: str, items: list):
        try:
            self.capture_q.put_nowait((ts_iso, items))
        except queue.Full:
            pass

    def _drain_capture_q(self):
        drained = 0
        while drained < 200:
            try:
                ts_iso, items = self.capture_q.get_nowait()
            except queue.Empty:
                break
            drained += 1
            for it in items:
                iid, qty, price, followed = it.get("1"), it.get("2"), it.get("3"), it.get("4") == 1
                name = IDRES.name(iid)
                label = f"{name}({iid})" if PRINT_NAMES else str(iid)
                self.cap_tree.insert("", 0,
                                     values=(ts_iso, label, qty or "N/A", price or "N/A", "★关" if followed else ""))
                if price is not None:
                    self.latest_price_by_id[iid] = price
                    lbl = self.item_price_labels.get(iid)
                    if lbl:
                        try:
                            lbl.configure(text=f"最新价格：{price}")
                        except Exception:
                            pass

        max_rows = max(100, int(self.cap_max_rows_var.get() or 1000))
        rows = self.cap_tree.get_children()
        if len(rows) > max_rows:
            self.cap_tree.delete(rows[max_rows:])

        self.after(150, self._drain_capture_q)

    def _cap_clear(self):
        self.cap_tree.delete(*self.cap_tree.get_children())


# =========================
# 入口
# =========================
if __name__ == "__main__":
    _set_cwd_to_exe_dir()
    ensure_admin_or_relaunch()
    app = App()
    app.mainloop()
