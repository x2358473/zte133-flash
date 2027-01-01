#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ZTE ZX279133 本地零依赖 Web 刷机向导（默认聚焦 F7005MV3）。

整合 zteonu.py / bootweb_mtdrw.py / bootweb_env.py / boards.py：
  1. 环境与出厂状态预检（只读：网卡/MAC、80/23 端口、是否已恢复出厂、192.168.9.x 网段冲突）
  2. 一键开启并固化 Telnet（复用 zteonu.py，默认 root / Zte521）
  3. 一键硬件巡检 + 强制备份（env 128 KiB + 前 7 MiB 原厂分区 TFTP 回传与 MD5 强校验）
  4. 分步强校验刷入 bootweb（0x4C0000）+ 更新 env（0x280000，含 zxboot 兜底）+ 重启光猫
  5. 自动探测 192.168.9.1 bootweb 就绪，并可直接上传 out/ 下的 ZWRT 刷机包

仅依赖 Python 3.10+ 标准库，默认仅监听 127.0.0.1:8088。
"""

from __future__ import annotations

import argparse
import collections
import contextlib
import hashlib
import http.client
import json
import os
import queue
import re
import socket
import struct
import subprocess
import sys
import tarfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BASE = Path(__file__).resolve().parent
REPO_ROOT = BASE.parent
FW_DIR = REPO_ROOT / "out"
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

import boards  # noqa: E402
import bootweb_env  # noqa: E402
import bootweb_menu  # noqa: E402
import bootweb_mtdrw  # noqa: E402
import zteonu  # noqa: E402

UIMAGE_MAGIC = b"\x27\x05\x19\x56"
BOOTWEB_URL = "http://192.168.9.1"
OEM_FIRST7M_LEN = 0x700000  # 7 MiB: u-boot (3M) + others (2M) + parameter tags (2M)

# ---------------------------------------------------------------------------
# Live SSE log hub (ring buffer + thread-safe broadcast)
# ---------------------------------------------------------------------------
_LOG_LOCK = threading.Lock()
_LOG_HISTORY: collections.deque[str] = collections.deque(maxlen=300)
_LOG_SUBS: set[queue.Queue[str]] = set()


def emit_log(msg: str) -> None:
    text = msg if isinstance(msg, str) else str(msg)
    if not text.endswith("\n"):
        text += "\n"
    sys.stdout.write(text)
    sys.stdout.flush()
    with _LOG_LOCK:
        for line in text.splitlines(keepends=True):
            _LOG_HISTORY.append(line)
        for q in list(_LOG_SUBS):
            try:
                q.put_nowait(text)
            except Exception:
                pass


class _LogWriter:
    """Redirect stdout/stderr lines cleanly into emit_log."""

    def __init__(self) -> None:
        self._buf = ""

    def write(self, s: str) -> int:
        if not s:
            return 0
        self._buf += s.replace("\r\n", "\n").replace("\r", "\n")
        while "\n" in self._buf:
            line, self._buf = self._buf.split("\n", 1)
            emit_log(line)
        return len(s)

    def flush(self) -> None:
        if self._buf:
            emit_log(self._buf)
            self._buf = ""


@contextlib.contextmanager
def capture_all_logs():
    """Capture both print() stdout and zteonu._LOG_SINKS into SSE hub."""
    zq: queue.Queue[str] = queue.Queue(maxsize=1000)
    stop_evt = threading.Event()

    def _pump_zteonu():
        while not stop_evt.is_set() or not zq.empty():
            try:
                chunk = zq.get(timeout=0.1)
                for line in chunk.splitlines():
                    if line:
                        with _LOG_LOCK:
                            _LOG_HISTORY.append(line + "\n")
                            for sub in list(_LOG_SUBS):
                                try:
                                    sub.put_nowait(line + "\n")
                                except Exception:
                                    pass
            except queue.Empty:
                continue

    with zteonu._LOG_LOCK:
        zteonu._LOG_SINKS.add(zq)
    pump = threading.Thread(target=_pump_zteonu, daemon=True)
    pump.start()
    writer = _LogWriter()
    try:
        with contextlib.redirect_stdout(writer):
            yield
    finally:
        writer.flush()
        with zteonu._LOG_LOCK:
            zteonu._LOG_SINKS.discard(zq)
        stop_evt.set()
        pump.join(timeout=1.5)


# ---------------------------------------------------------------------------
# Shared state & single-task mutex
# ---------------------------------------------------------------------------
_STATE_LOCK = threading.Lock()
_RUNNING = False
_TASK_NAME = ""
_BOARD_KEY = boards.F7005MV3.key
_HOST = boards.F7005MV3.host


def _empty_state() -> dict:
    return {
        "precheckDone": False,
        "precheckOk": False,
        "httpOpen": False,
        "telnetOpen": False,
        "clientMac": "",
        "clientIp": "",
        "clientIface": "",
        "conflict9": [],
        "factoryReset": None,  # True / False / None
        "ontStatusText": "",
        "ontLoid": "",
        "ontRegion": "",
        "telnetReady": False,
        "probed": False,
        "detectedBoard": "",
        "modelHint": "",
        "mtdRows": [],
        "wholeDev": "",
        "wholeWritable": False,
        "bootwebRegion": "",  # 全 0xFF / 已是当前镜像 / 其他数据
        "bootwebSame": False,
        "bootwebImgName": "",
        "bootwebImgSize": 0,
        "bootwebImgMd5": "",
        "fpSha256": "",
        "fpOk": False,
        "currentBootcmd": "",
        "envCrcOk": False,
        "envBackupFile": "",
        "envBackupMd5": "",
        "oemBackupFile": "",
        "oemBackupMd5": "",
        "oemBackupSize": 0,
        "bootwebWritten": False,
        "bootwebReadbackMd5": "",
        "envWritten": False,
        "envUbootCmds": [],
        "lastRebootAt": "",
        "bootwebAlive": False,
        "bootwebState": None,
        "flashProgress": None,
        "lastError": "",
        "lastMessage": "",
    }


_STATE = _empty_state()


def _get_board() -> boards.Board:
    with _STATE_LOCK:
        return boards.BOARDS.get(_BOARD_KEY, boards.F7005MV3)


def _update_state(**kwargs) -> None:
    with _STATE_LOCK:
        _STATE.update(kwargs)


def _list_backups() -> list[dict]:
    items = []
    if bootweb_mtdrw.BACK.is_dir():
        for p in sorted(bootweb_mtdrw.BACK.iterdir(), key=lambda x: x.stat().st_mtime, reverse=True):
            if p.is_file():
                st = p.stat()
                items.append({
                    "name": p.name,
                    "size": st.st_size,
                    "mtime": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime)),
                    "url": "/api/backups/" + urllib.parse.quote(p.name, safe=""),
                })
    return items


def _list_firmware_candidates() -> list[dict]:
    items = []
    if FW_DIR.is_dir():
        for p in sorted(FW_DIR.rglob("*"), key=lambda x: x.stat().st_mtime, reverse=True):
            if p.is_file() and p.suffix in (".bin", ".itb"):
                rel = p.relative_to(REPO_ROOT).as_posix()
                items.append({
                    "name": p.name,
                    "path": rel,
                    "size": p.stat().st_size,
                    "kind": "initramfs" if p.suffix == ".itb" else "sysupgrade",
                })
    return items


def _board_summary(b: boards.Board) -> dict:
    return {
        "key": b.key,
        "name": b.name,
        "host": b.host,
        "bootwebOff": f"0x{b.bootweb_off:x}",
        "bootwebLen": b.bootweb_len,
        "envOff": f"0x{b.env_off:x}",
        "envSize": b.env_size,
        "writeMode": b.write_mode,
        "envMode": b.env_mode,
        "resetHelp": b.reset_help,
        "knownBases": [x[:12] + "..." for x in b.bases],
        "expectedBoardId": "zte_" + b.key,
    }


def _snapshot_status() -> dict:
    with _STATE_LOCK:
        st = dict(_STATE)
        bk = _BOARD_KEY
        host = _HOST
        running = _RUNNING
        task_name = _TASK_NAME
    return {
        "running": running,
        "taskName": task_name,
        "boardKey": bk,
        "host": host,
        "boards": [_board_summary(b) for b in boards.BOARDS.values()],
        "state": st,
        "backups": _list_backups(),
        "firmwareCandidates": _list_firmware_candidates(),
    }


# ---------------------------------------------------------------------------
# Helpers: network, HTML precheck, image lookup, TFTP receiver, bootweb API
# ---------------------------------------------------------------------------
def _tcp_open(host: str, port: int, timeout: float = 2.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _detect_local_ip_for(host: str) -> tuple[str, str]:
    """Return (local_ip, interface_name) used to reach host."""
    local_ip = ""
    iface = ""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect((host, 80))
        local_ip = s.getsockname()[0]
        s.close()
    except OSError:
        pass
    try:
        if sys.platform == "darwin":
            out = subprocess.run(["route", "-n", "get", host], capture_output=True, text=True, timeout=5).stdout
            m = re.search(r"interface:\s*(\S+)", out)
            if m:
                iface = m.group(1)
        else:
            out = subprocess.run(["ip", "route", "get", host], capture_output=True, text=True, timeout=5).stdout
            m = re.search(r"dev\s+(\S+)", out)
            if m:
                iface = m.group(1)
    except Exception:
        pass
    return local_ip, iface


def _detect_subnet_9_conflicts(host_iface: str) -> list[str]:
    """Detect local interfaces on 192.168.9.x that conflict with bootweb (192.168.9.1)."""
    conflicts = []
    try:
        if sys.platform == "darwin":
            out = subprocess.run(["ifconfig"], capture_output=True, text=True, timeout=5).stdout
            cur = ""
            for line in out.splitlines():
                m_if = re.match(r"^([a-z0-9]+):", line)
                if m_if:
                    cur = m_if.group(1)
                m_ip = re.search(r"\binet (192\.168\.9\.\d+)\b", line)
                if m_ip:
                    tag = f"{cur}: {m_ip.group(1)}"
                    if cur == host_iface:
                        tag += "（当前直连口）"
                    conflicts.append(tag)
        else:
            out = subprocess.run(["ip", "-4", "-o", "addr"], capture_output=True, text=True, timeout=5).stdout
            for line in out.splitlines():
                m = re.search(r"^\d+:\s+(\S+)\s+inet\s+(192\.168\.9\.\d+/\d+)", line)
                if m:
                    conflicts.append(f"{m.group(1)}: {m.group(2)}")
    except Exception:
        pass
    return conflicts


def _check_ont_factory_reset(host: str) -> dict:
    """Inspect http://<host>/ login page HTML for factory-reset status."""
    info = {"factoryReset": None, "statusText": "无法读取登录页", "loid": "", "region": ""}
    try:
        req = urllib.request.Request(f"http://{host}/", headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=4) as resp:
            raw = resp.read()
        try:
            html = raw.decode("gb2312", "replace")
        except Exception:
            html = raw.decode("utf-8", "replace")

        if "ImmortalWrt" in html or "LuCI" in html or "luci-static" in html:
            info["statusText"] = "检测到设备已运行 OpenWrt / ZWRT"
            return info

        st_m = re.search(r'var\s+Status\s*=\s*"([^"]*)"', html)
        rs_m = re.search(r'var\s+Result\s*=\s*"([^"]*)"', html)
        cv_m = re.search(r'var\s+CurrentVersion\s*=\s*"([^"]*)"', html)
        loid_m = re.search(r'LOID[：:]\s*"\s*\+\s*"([^"]*)"', html)

        status_val = st_m.group(1) if st_m else ""
        result_val = rs_m.group(1) if rs_m else ""
        loid_val = loid_m.group(1) if loid_m else ""
        region_val = cv_m.group(1) if cv_m else ""

        info["loid"] = loid_val
        info["region"] = region_val
        if st_m:
            if status_val == "0" and result_val == "1":
                info["factoryReset"] = False
                info["statusText"] = f"已注册/未恢复出厂（Status={status_val}, Result={result_val}, LOID={loid_val or '无'}）"
            elif status_val == "99" or (not loid_val and result_val == "99"):
                info["factoryReset"] = True
                info["statusText"] = f"已恢复出厂（Status={status_val}, Result={result_val}, LOID 为空）"
            else:
                info["factoryReset"] = None
                info["statusText"] = f"状态 Status={status_val or '?'} Result={result_val or '?'} LOID={loid_val or '空'}"
        elif "ZXHN F7005" in html or "F7005MV3" in html:
            info["statusText"] = "检测到中兴 F7005 登录页（未包含 Status 字段）"
        else:
            info["statusText"] = "HTTP 80 可达，但未识别到中兴 F7005 登录页特征"
    except Exception as ex:
        info["statusText"] = f"读取登录页失败: {ex}"
    return info


def _find_bootweb_image(board: boards.Board) -> Path | None:
    return bootweb_menu.find_one(board.image_candidates())


def _md5_bytes(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()


def _md5_file(path: Path) -> str:
    return bootweb_mtdrw.md5(path)


def _backup_first7m_via_tftp(t, local_ip: str, whole_dev: str, length: int = OEM_FIRST7M_LEN) -> tuple[Path, str]:
    """Read 0x0..length from whole_dev on ONT and pull back via embedded RFC 1350 TFTP WRQ receiver."""
    if not local_ip:
        raise RuntimeError("无法确定本机回传 IP，请确认网卡直连光猫")
    if not re.match(r"^/dev/mtd\d+$", whole_dev):
        raise RuntimeError(f"非法 MTD 设备节点: {whole_dev}")

    emit_log(f"[backup] 正在读取 {whole_dev} 前 {length // 1048576} MiB (u-boot + others + parameter tags)...")
    out = t.run(
        f"/tmp/mtdrw read {whole_dev} 0 {length} /tmp/first7m.bin 2>&1; "
        "ls -l /tmp/first7m.bin; md5sum /tmp/first7m.bin",
        90,
    )
    m = re.search(r"([0-9a-f]{32})\s+/tmp/first7m\.bin", out)
    if not m:
        raise RuntimeError(f"读取前 7 MiB 失败:\n{out}")
    ont_md5 = m.group(1)
    emit_log(f"[backup] 设备端读取完成: {length} B, md5={ont_md5}")

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((local_ip, 0))
    udp_port = sock.getsockname()[1]
    sock.settimeout(30)
    received = bytearray()
    err: list[str] = []

    def _tftp_rx():
        try:
            pkt, peer = sock.recvfrom(4096)
            if len(pkt) < 2 or struct.unpack("!H", pkt[:2])[0] != 2:
                err.append("收到非 TFTP WRQ 数据包")
                return
            sock.sendto(struct.pack("!HH", 4, 0), peer)
            expected_blk = 1
            while True:
                pkt, peer2 = sock.recvfrom(4096)
                op = struct.unpack("!H", pkt[:2])[0]
                if op == 3:
                    blk = struct.unpack("!H", pkt[2:4])[0]
                    data = pkt[4:]
                    if blk == expected_blk:
                        received.extend(data)
                        sock.sendto(struct.pack("!HH", 4, blk), peer2)
                        expected_blk = (expected_blk + 1) & 0xFFFF
                        if len(data) < 512:
                            break
                    else:
                        sock.sendto(struct.pack("!HH", 4, blk), peer2)
                elif op == 5:
                    err.append(f"TFTP ERROR: {pkt[4:]!r}")
                    break
        except Exception as ex:
            err.append(str(ex))
        finally:
            sock.close()

    th = threading.Thread(target=_tftp_rx, daemon=True)
    th.start()
    try:
        emit_log(f"[backup] 正在通过内置 TFTP 传回本机 ({local_ip}:{udp_port})...")
        tout = t.run(
            f"tftp -p -l /tmp/first7m.bin -r first7m.bin {local_ip} {udp_port} 2>&1; echo TFTP_RC=$?",
            120,
        )
        th.join(timeout=60)
        if err:
            raise RuntimeError(f"TFTP 回传失败: {'; '.join(err)}")
        if "TFTP_RC=0" not in tout:
            raise RuntimeError(f"设备端 tftp 返回异常:\n{tout}")
    finally:
        try:
            t.run("rm -f /tmp/first7m.bin", 15)
        except Exception:
            pass

    data = bytes(received)
    local_md5 = _md5_bytes(data)
    if len(data) != length or local_md5 != ont_md5:
        raise RuntimeError(f"7 MiB 备份校验失败: size={len(data)}/{length}, md5={local_md5} vs {ont_md5}")

    bootweb_mtdrw.BACK.mkdir(parents=True, exist_ok=True)
    bak = bootweb_mtdrw.BACK / f"oem_first7m.{time.strftime('%Y%m%d-%H%M%S')}.bin"
    bak.write_bytes(data)
    emit_log(f"[ok] 前 7 MiB 原厂关键分区备份成功: {bak.name} ({len(data)} B, md5={local_md5})")
    return bak, local_md5


def _http_get_json(url: str, timeout: float = 3.0) -> dict:
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def _validate_sysupgrade_for_board(path: Path, board: boards.Board) -> None:
    if path.suffix != ".bin":
        raise RuntimeError("网页刷机请选 *.bin（sysupgrade 镜像）；.itb 请使用 bootweb 原生页面的「内存启动」功能")
    expected = f"BOARD=zte_{board.key}"
    try:
        with tarfile.open(path, "r:") as tf:
            ctrl_member = next((m for m in tf.getmembers() if m.name.endswith("/CONTROL")), None)
            if not ctrl_member:
                raise RuntimeError("固件包内未找到 CONTROL 文件，拒绝刷入")
            ctrl_text = tf.extractfile(ctrl_member).read().decode("utf-8", "replace").strip()
            if expected not in ctrl_text.splitlines():
                raise RuntimeError(f"固件机型不匹配：期望 {expected}，实际 {ctrl_text!r}")
    except tarfile.TarError as ex:
        raise RuntimeError(f"无法解析 sysupgrade tar 包: {ex}")


def _bootweb_upload_and_flash(fw_path: Path, board: boards.Board, auto_reboot: bool) -> None:
    _validate_sysupgrade_for_board(fw_path, board)
    size = fw_path.stat().st_size
    emit_log(f"[bootweb] 校验固件机型通过: {fw_path.name} ({size / 1048576:.2f} MiB)")

    state = _http_get_json(f"{BOOTWEB_URL}/api/state", timeout=5)
    token = state.get("token", "")
    if not token:
        raise RuntimeError("bootweb /api/state 未返回 token，请确认设备已进入 bootweb")
    emit_log(f"[bootweb] 连接成功，版本={state.get('version', '?')}，开始上传...")
    _update_state(flashProgress="uploading", bootwebState=state)

    parsed = urllib.parse.urlparse(BOOTWEB_URL)
    conn = http.client.HTTPConnection(parsed.hostname, parsed.port or 80, timeout=180)
    try:
        conn.request(
            "POST",
            "/api/upload",
            body=fw_path.read_bytes(),
            headers={
                "X-Bootweb-Token": str(token),
                "Content-Type": "application/octet-stream",
                "Content-Length": str(size),
            },
        )
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", "replace")
        if resp.status != 200:
            raise RuntimeError(f"上传失败 HTTP {resp.status}: {body[:300]}")
    finally:
        conn.close()

    emit_log("[bootweb] 上传完成，等待校验状态 ready...")
    ready_state = None
    for _ in range(30):
        st = _http_get_json(f"{BOOTWEB_URL}/api/state", timeout=5)
        _update_state(bootwebState=st)
        phase = str(st.get("state") or st.get("status") or "").lower()
        if phase == "ready":
            ready_state = st
            break
        if phase in ("error", "failed"):
            raise RuntimeError(f"bootweb 校验失败: {json.dumps(st, ensure_ascii=False)}")
        time.sleep(1)
    if not ready_state:
        raise RuntimeError("等待 bootweb ready 状态超时")

    img_id = ready_state.get("id") or ready_state.get("upload_id")
    img_sha = ready_state.get("sha256") or ready_state.get("upload_sha256")
    if not img_id or not img_sha:
        raise RuntimeError(f"bootweb ready 响应缺少 id/sha256: {ready_state}")

    emit_log(f"[bootweb] 校验 ready (id={img_id}, sha256={str(img_sha)[:16]}...)，发送确认写入指令...")
    _update_state(flashProgress="flashing")
    confirm_body = f"{img_id}\n{img_sha}\n".encode("utf-8")
    conn = http.client.HTTPConnection(parsed.hostname, parsed.port or 80, timeout=30)
    try:
        conn.request(
            "POST",
            "/api/confirm",
            body=confirm_body,
            headers={
                "X-Bootweb-Token": str(token),
                "Content-Type": "text/plain",
                "Content-Length": str(len(confirm_body)),
            },
        )
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", "replace")
        if resp.status != 200:
            raise RuntimeError(f"确认写入失败 HTTP {resp.status}: {body[:300]}")
    finally:
        conn.close()

    emit_log("[bootweb] 正在擦写 ubi 和 kernel（约 30~90 秒，切勿断电！）...")
    for _ in range(180):
        time.sleep(2)
        try:
            st = _http_get_json(f"{BOOTWEB_URL}/api/state", timeout=5)
        except Exception:
            continue
        _update_state(bootwebState=st)
        phase = str(st.get("state") or st.get("status") or "").lower()
        if phase == "success":
            emit_log("[ok] bootweb 刷写成功！设备即将启动 ZWRT。")
            _update_state(flashProgress="success")
            if auto_reboot:
                try:
                    req = urllib.request.Request(
                        f"{BOOTWEB_URL}/api/reboot",
                        data=b"",
                        headers={"X-Bootweb-Token": str(token)},
                        method="POST",
                    )
                    urllib.request.urlopen(req, timeout=5).read()
                    emit_log("[ok] 已发送重启命令。请把网卡改回 DHCP，稍后访问 http://192.168.1.1")
                except Exception:
                    emit_log("[info] 重启指令已触发（连接已断开属正常现象）。")
            return
        if phase in ("error", "failed"):
            _update_state(flashProgress="error")
            raise RuntimeError(f"bootweb 写入失败: {json.dumps(st, ensure_ascii=False)}")
    raise RuntimeError("轮询 bootweb 写入结果超时，请打开 http://192.168.9.1 查看日志")


# ---------------------------------------------------------------------------
# Task implementations
# ---------------------------------------------------------------------------
def _open_device_session(board: boards.Board, host: str):
    t = bootweb_mtdrw.connect("telnet", host, board=board)
    t.login(board)
    http_proc, ip, port = bootweb_mtdrw.start_http(host)
    bootweb_mtdrw.ensure_mtdrw(t, ip, port)
    return t, http_proc, ip, port


def _close_device_session(t, http_proc) -> None:
    try:
        t.close()
    finally:
        if http_proc:
            http_proc.terminate()


def _task_precheck(params: dict) -> None:
    global _BOARD_KEY, _HOST
    board = boards.resolve(params.get("board"), boards.F7005MV3)
    host = (params.get("host") or board.host).strip()
    with _STATE_LOCK:
        _BOARD_KEY = board.key
        _HOST = host

    emit_log(f"=== 步骤 1：环境与出厂状态预检（{board.name} / {host}） ===")
    local_ip, iface = _detect_local_ip_for(host)
    mac = ""
    try:
        mac = zteonu.detect_client_mac(host)
    except Exception as ex:
        emit_log(f"[warn] 客户端 MAC 自动探测失败: {ex}")
    conflicts = _detect_subnet_9_conflicts(iface)
    http_open = _tcp_open(host, 80, 2.0)
    telnet_open = _tcp_open(host, 23, 2.0)

    emit_log(f"[net] 直连网卡={iface or '?'}  本机IP={local_ip or '?'}  客户端MAC={mac or '?'}")
    emit_log(f"[net] {host}:80={'通' if http_open else '不通'}  {host}:23={'已开启' if telnet_open else '未开启'}")
    if conflicts:
        emit_log(f"[warn] 检测到 192.168.9.x 网段冲突: {', '.join(conflicts)}（进入 bootweb 前需临时关闭 Wi-Fi/断开冲突网卡）")

    fact = {"factoryReset": None, "statusText": "HTTP 80 不通，跳过登录页检测", "loid": "", "region": ""}
    if http_open:
        fact = _check_ont_factory_reset(host)
        emit_log(f"[ont] {fact['statusText']}")
        if fact["factoryReset"] is False:
            emit_log("[warn] 光猫仍处于已注册状态，默认超密通常已被运营商修改！建议先拔光纤并长按 Reset 15~20 秒恢复出厂后再开 Telnet。")

    _update_state(
        precheckDone=True,
        precheckOk=http_open or telnet_open,
        httpOpen=http_open,
        telnetOpen=telnet_open,
        clientIp=local_ip,
        clientIface=iface,
        clientMac=mac,
        conflict9=conflicts,
        factoryReset=fact["factoryReset"],
        ontStatusText=fact["statusText"],
        ontLoid=fact["loid"],
        ontRegion=fact["region"],
        telnetReady=telnet_open,
        lastMessage="预检完成",
    )


def _task_open_telnet(params: dict) -> None:
    board = _get_board()
    host = (params.get("host") or _HOST or board.host).strip()
    user = (params.get("user") or "CMCCAdmin").strip()
    passwd = params.get("pass") or "aDm8H%MdA"
    mac = (params.get("mac") or "").strip()
    adapt = bool(params.get("adapt", True))
    mode = params.get("mode") if params.get("mode") in ("restart", "reboot") else "restart"

    emit_log(f"=== 步骤 2：开启并固化 Telnet（{host}, user={user}, adapt={adapt}, mode={mode}） ===")
    if _tcp_open(host, 23, 1.5):
        emit_log("[info] 检测到 23 端口已开放，尝试直接验证 root / Zte521...")
        try:
            t = bootweb_mtdrw.connect("telnet", host, board=board)
            t.login(board)
            t.close()
            _update_state(telnetOpen=True, telnetReady=True, lastMessage="Telnet 已可用（无需重复开启）")
            emit_log("[ok] 现有永久 Telnet 登录验证通过！")
            return
        except Exception as ex:
            emit_log(f"[warn] 现有 23 端口无法用默认密码登录 ({ex})，继续走工厂模式开启...")

    opts = {
        "action": "solidify",
        "ip": host,
        "port": 80,
        "user": user,
        "pass": passwd,
        "telnet_port": 23,
        "mac": mac,
        "dev_mac": "",
        "adapt": adapt,
        "mode": mode,
    }
    zteonu.run_task(opts)
    _update_state(telnetOpen=True, telnetReady=True, lastMessage="永久 Telnet 开启并验证通过（root / Zte521）")
    emit_log("[ok] 永久 Telnet 固化完成！")


def _task_probe_and_backup(params: dict) -> None:
    board = _get_board()
    host = (params.get("host") or _HOST or board.host).strip()
    emit_log(f"=== 步骤 3：硬件巡检 + 自动备份（{board.name} / {host}） ===")

    img = _find_bootweb_image(board)
    img_name, img_size, img_md5 = "", 0, ""
    if img and img.is_file():
        data = img.read_bytes()
        img_name = img.name
        img_size = len(data)
        img_md5 = _md5_bytes(data)
        emit_log(f"[img] 本地 bootweb: {img_name} ({img_size} B, md5={img_md5})")
    else:
        emit_log(f"[warn] 未找到 {board.name} 的 bootweb 镜像（搜索规则: {board.image_candidates()}）")

    t, http_proc, local_ip, _ = _open_device_session(board, host)
    try:
        rows = bootweb_mtdrw.mtd_rows(t)
        parsed_rows = []
        for row in rows:
            off = bootweb_mtdrw.mtd_offset(t, row["dev"])
            parsed_rows.append({
                "dev": row["dev"],
                "off": f"0x{off:x}" if off is not None else "?",
                "size": f"0x{row['size']:x}",
                "erasesize": f"0x{row['erasesize']:x}",
                "label": row["label"],
            })
            emit_log(f"  {row['dev']:<10} off={parsed_rows[-1]['off']:<10} size=0x{row['size']:x} \"{row['label']}\"")

        hint = bootweb_menu.model_hint(t)
        detected = boards.detect(r["label"] for r in rows) or boards.detect_by_name(hint)
        detected_name = detected.name if detected else "未知"
        emit_log(f"[board] 机型串: {hint or '<空>'}  自动识别: {detected_name}")

        whole = bootweb_mtdrw.whole_flash(t)
        whole_dev = whole["dev"] if whole else ""
        whole_writable = bootweb_mtdrw.mtd_writable(t, whole_dev) if whole else False
        emit_log(f"[mtd] whole flash: {whole_dev or '无'}  可写={'yes' if whole_writable else 'NO'}")

        region_md5 = ""
        fp_sha = ""
        if whole:
            region_md5 = bootweb_mtdrw.read_md5(t, whole_dev, board.bootweb_off, board.bootweb_len)
            fp_sha = bootweb_mtdrw.read_sha256(t, whole_dev, 0, board.fp_size)
        else:
            part = bootweb_mtdrw.find_mtd(t, board.bootweb_part)
            if part:
                region_md5 = bootweb_mtdrw.read_md5(t, part["dev"], board.bootweb_rel, board.bootweb_len)
            ub = bootweb_mtdrw.find_mtd(t, "u-boot") or bootweb_mtdrw.find_mtd(t, "boot")
            if ub:
                fp_sha = bootweb_mtdrw.read_sha256(t, ub["dev"], 0, board.fp_size)

        blank_md5 = _md5_bytes(b"\xff" * board.bootweb_len)
        expected_md5 = _md5_bytes(img.read_bytes().ljust(board.bootweb_len, b"\xff")) if img else ""
        bootweb_same = bool(expected_md5 and region_md5 == expected_md5)
        if bootweb_same:
            region_status = "已是当前镜像"
        elif region_md5 == blank_md5:
            region_status = "全 0xFF"
        else:
            region_status = "其他数据"
        fp_ok = boards.is_known_base(board, fp_sha)
        emit_log(f"[bootweb] {hex(board.bootweb_off)} 状态: {region_status}")
        emit_log(f"[fp] U-Boot 指纹: {fp_sha}  白名单: {'OK' if fp_ok else 'UNKNOWN'}")

        # Backup env block
        env_bak_name, env_bak_md5, cur_bootcmd, env_crc_ok = "", "", "", False
        if board.env_mode == "linux":
            blob, pairs, endian = bootweb_env.read_env_block(t, board)
            env_crc_ok = True
            cur_bootcmd = next((v.decode("latin1") for k, v in pairs if k == b"bootcmd"), "<none>")
            bootweb_mtdrw.BACK.mkdir(parents=True, exist_ok=True)
            bak = bootweb_mtdrw.BACK / f"env.orig.{time.strftime('%Y%m%d-%H%M%S')}.bin"
            bak.write_bytes(blob)
            env_bak_name = bak.name
            env_bak_md5 = _md5_bytes(blob)
            emit_log(f"[ok] env 已备份: {bak.name} ({len(blob)} B, md5={env_bak_md5}, endian={endian}, bootcmd={cur_bootcmd})")
        else:
            emit_log(f"[info] {board.name} 为 uboot env 模式，跳过 Linux 侧 env 块备份")

        # Backup first 7 MiB OEM partitions for whole-flash boards (F7005MV3 / G7716V6)
        oem_bak_name, oem_bak_md5, oem_bak_size = "", "", 0
        if whole and board.write_mode == "whole":
            oem_path, oem_bak_md5 = _backup_first7m_via_tftp(t, local_ip, whole_dev, OEM_FIRST7M_LEN)
            oem_bak_name = oem_path.name
            oem_bak_size = oem_path.stat().st_size

        _update_state(
            probed=True,
            telnetReady=True,
            detectedBoard=detected_name,
            modelHint=hint,
            mtdRows=parsed_rows,
            wholeDev=whole_dev,
            wholeWritable=whole_writable,
            bootwebRegion=region_status,
            bootwebSame=bootweb_same,
            bootwebImgName=img_name,
            bootwebImgSize=img_size,
            bootwebImgMd5=img_md5,
            fpSha256=fp_sha,
            fpOk=fp_ok,
            currentBootcmd=cur_bootcmd,
            envCrcOk=env_crc_ok,
            envBackupFile=env_bak_name,
            envBackupMd5=env_bak_md5,
            oemBackupFile=oem_bak_name,
            oemBackupMd5=oem_bak_md5,
            oemBackupSize=oem_bak_size,
            lastMessage="巡检与备份全部完成",
        )
    finally:
        _close_device_session(t, http_proc)


def _task_write_bootweb(params: dict) -> None:
    board = _get_board()
    host = (params.get("host") or _HOST or board.host).strip()
    img = _find_bootweb_image(board)
    if not img or not img.is_file():
        raise RuntimeError(f"未找到 {board.name} 的 bootweb 镜像")
    raw = img.read_bytes()
    if len(raw) > board.bootweb_len:
        raise RuntimeError(f"镜像过大: {len(raw)} > {board.bootweb_len}")
    if raw[:4] != UIMAGE_MAGIC:
        raise RuntimeError(f"镜像不是 legacy uImage (magic={raw[:4].hex()})")
    local_md5 = _md5_bytes(raw)

    emit_log(f"=== 步骤 4A：写入 bootweb（{img.name} -> {hex(board.bootweb_off)}） ===")
    t, http_proc, ip, port = _open_device_session(board, host)
    try:
        whole = bootweb_mtdrw.require_whole(t, for_write=True)
        dev = whole["dev"]
        bootweb_mtdrw.upload(t, ip, port, img, "/tmp/bootweb.img")
        bootweb_mtdrw.write_range(t, board.bootweb_off, "/tmp/bootweb.img", len(raw), True, dev, "/tmp")
        emit_log(f"[verify] 正在对 {dev} @ {hex(board.bootweb_off)} ({len(raw)} B) 做独立回读 MD5 校验...")
        got_md5 = bootweb_mtdrw.read_md5(t, dev, board.bootweb_off, len(raw))
        emit_log(f"[verify] local={local_md5}  readback={got_md5}")
        if got_md5 != local_md5:
            raise RuntimeError(f"bootweb 回读 MD5 不一致！请勿写入 env（期望 {local_md5}，实际 {got_md5}）")
        _update_state(
            bootwebWritten=True,
            bootwebSame=True,
            bootwebRegion="已是当前镜像",
            bootwebReadbackMd5=got_md5,
            lastMessage=f"bootweb 写入并回读校验通过（MD5: {got_md5}）",
        )
        emit_log("[ok] bootweb 写入并精确回读 MD5 校验通过！")
    finally:
        _close_device_session(t, http_proc)


def _task_write_env(params: dict) -> None:
    board = _get_board()
    host = (params.get("host") or _HOST or board.host).strip()
    emit_log(f"=== 步骤 4B：写入 U-Boot env（{board.name}） ===")

    if board.env_mode != "linux":
        cmds = bootweb_menu.uboot_env_commands(board)
        out = bootweb_mtdrw.WORK / f"{board.key}-uboot-env.txt"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text("\n".join(cmds) + "\n", encoding="utf-8")
        emit_log(f"[info] {board.name} 请在 U-Boot 控制台执行以下命令（已保存到 {out}）：")
        for c in cmds:
            emit_log("  " + c)
        _update_state(envUbootCmds=cmds, envWritten=True, lastMessage=f"已生成 U-Boot env 命令文件: {out.name}")
        return

    t, http_proc, ip, port = _open_device_session(board, host)
    try:
        blob, pairs, endian = bootweb_env.read_env_block(t, board)
        old_cmd = next((v.decode("latin1") for k, v in pairs if k == b"bootcmd"), "<none>")
        want_cmd = board.bootcmd.rstrip().rstrip(";")
        if "zxboot" not in want_cmd:
            want_cmd += "; zxboot"
        want_web = board.bootweb_var
        emit_log(f"[env] old bootcmd: {old_cmd}")
        emit_log(f"[env] new bootcmd: {want_cmd}")
        emit_log(f"[env] bootweb    : {want_web}")

        bootweb_mtdrw.BACK.mkdir(parents=True, exist_ok=True)
        bak = bootweb_mtdrw.BACK / f"env.prewrite.{time.strftime('%Y%m%d-%H%M%S')}.bin"
        bak.write_bytes(blob)
        emit_log(f"[backup] 写前再次备份: {bak.name} (md5={_md5_bytes(blob)})")

        cmd_b = want_cmd.encode("latin1")
        web_b = want_web.encode("latin1")
        new_pairs = [(k, cmd_b if k == b"bootcmd" else v) for k, v in pairs]
        if not any(k == b"bootcmd" for k, _ in new_pairs):
            new_pairs.append((b"bootcmd", cmd_b))
        new_pairs = [(k, web_b if k == b"bootweb" else v) for k, v in new_pairs]
        if not any(k == b"bootweb" for k, _ in new_pairs):
            new_pairs.append((b"bootweb", web_b))

        patched = bootweb_env.build_env(new_pairs, endian)
        bootweb_env.write_env_block(t, ip, port, patched, board)

        # Read-back verification
        _, after, _ = bootweb_env.read_env_block(t, board)
        got_cmd = next((v.decode("latin1") for k, v in after if k == b"bootcmd"), "")
        got_web = next((v.decode("latin1") for k, v in after if k == b"bootweb"), "")
        if got_cmd != want_cmd or got_web != want_web:
            raise RuntimeError(f"env 回读字段不一致: bootcmd={got_cmd!r}, bootweb={got_web!r}")
        _update_state(
            envWritten=True,
            envCrcOk=True,
            currentBootcmd=got_cmd,
            lastMessage="U-Boot env 写入并 CRC+回读校验通过",
        )
        emit_log("[ok] U-Boot env 写入并 CRC + 内容回读校验通过！")
    finally:
        _close_device_session(t, http_proc)


def _task_reboot_ont(params: dict) -> None:
    board = _get_board()
    host = (params.get("host") or _HOST or board.host).strip()
    emit_log(f"=== 步骤 4C：重启光猫（{host}） ===")
    t = bootweb_mtdrw.connect("telnet", host, board=board)
    try:
        t.login(board)
        t.reboot()
        emit_log("[ok] 已发送重启命令！")
        emit_log(f"[tip] {board.reset_help}")
        emit_log("[tip] 若 Mac Wi-Fi 网关也是 192.168.9.1，请先临时关闭 Wi-Fi 并把有线网卡设为 192.168.9.2/24。")
        _update_state(lastRebootAt=time.strftime("%H:%M:%S"), lastMessage="光猫正在重启，请在 LAN 灯亮起时按住 Reset 3~4 秒")
    finally:
        try:
            t.close()
        except Exception:
            pass


def _task_probe_bootweb(params: dict) -> None:
    emit_log("=== 步骤 5A：探测 bootweb（http://192.168.9.1/api/state） ===")
    try:
        st = _http_get_json(f"{BOOTWEB_URL}/api/state", timeout=3)
        emit_log(f"[ok] bootweb 已就绪: {json.dumps(st, ensure_ascii=False)}")
        _update_state(bootwebAlive=True, bootwebState=st, lastMessage="bootweb 已就绪，可跳转或直接刷入固件")
    except Exception as ex:
        emit_log(f"[info] 暂未检测到 bootweb: {ex}")
        _update_state(bootwebAlive=False, lastMessage="未检测到 192.168.9.1，请确认已关闭冲突网卡并按住 Reset 进入 bootweb")


def _task_bootweb_flash(params: dict) -> None:
    board = _get_board()
    rel_path = (params.get("firmwarePath") or "").strip()
    auto_reboot = bool(params.get("autoReboot", True))
    if not rel_path:
        raise RuntimeError("请先选择要刷入的固件文件")
    fw_path = (REPO_ROOT / rel_path).resolve()
    try:
        fw_path.relative_to(FW_DIR.resolve())
    except ValueError:
        raise RuntimeError("固件路径必须位于项目 out/ 目录内")
    if not fw_path.is_file():
        raise RuntimeError(f"固件文件不存在: {fw_path}")
    emit_log(f"=== 步骤 5B：通过 bootweb 刷入 ZWRT（{fw_path.name}） ===")
    _bootweb_upload_and_flash(fw_path, board, auto_reboot)
    _update_state(lastMessage=f"刷写完成：{fw_path.name}")


def _validate_and_start(action: str, params: dict) -> tuple[bool, int, str]:
    global _RUNNING, _TASK_NAME
    board = _get_board()
    with _STATE_LOCK:
        st = dict(_STATE)
        if _RUNNING:
            return False, 409, f"已有任务正在运行: {_TASK_NAME}"

    # Server-side safety gates
    if action == "write-bootweb":
        if not params.get("confirm"):
            return False, 400, "缺少 confirm=true 确认标志"
        if not st["probed"]:
            return False, 400, "请先完成第 3 步（硬件巡检与备份）"
        if board.write_mode != "whole" or not st["wholeWritable"]:
            return False, 400, f"{board.name} 当前 whole flash 不可写或不支持 Linux 直写，请参考 README"
        if board.env_mode == "linux" and not st["envBackupFile"]:
            return False, 400, "缺少 env 备份，禁止写入"
        if not st["fpOk"] and not params.get("allowUnknownFp"):
            return False, 400, "U-Boot 指纹不在白名单，已安全拦截（如确需强制写入需勾选风险确认）"
    elif action == "write-env":
        if not params.get("confirm"):
            return False, 400, "缺少 confirm=true 确认标志"
        if not (st["bootwebWritten"] or st["bootwebSame"]):
            return False, 400, "bootweb 尚未写入或未通过 MD5 校验，禁止修改 env"
    elif action == "reboot-ont":
        if not params.get("confirm"):
            return False, 400, "缺少 confirm=true 确认标志"
    elif action == "bootweb-flash":
        if not params.get("confirm"):
            return False, 400, "缺少 confirm=true 确认标志"

    handlers = {
        "precheck": _task_precheck,
        "open-telnet": _task_open_telnet,
        "probe-and-backup": _task_probe_and_backup,
        "write-bootweb": _task_write_bootweb,
        "write-env": _task_write_env,
        "reboot-ont": _task_reboot_ont,
        "probe-bootweb": _task_probe_bootweb,
        "bootweb-flash": _task_bootweb_flash,
    }
    fn = handlers.get(action)
    if not fn:
        return False, 400, f"未知操作: {action}"

    def _runner():
        global _RUNNING, _TASK_NAME
        _update_state(lastError="")
        try:
            with capture_all_logs():
                fn(params)
        except Exception as ex:
            emit_log(f"[ERROR] {action} 失败: {ex}")
            _update_state(lastError=str(ex), lastMessage=f"{action} 失败")
        finally:
            with _STATE_LOCK:
                _RUNNING = False
                _TASK_NAME = ""

    with _STATE_LOCK:
        _RUNNING = True
        _TASK_NAME = action
    threading.Thread(target=_runner, daemon=True).start()
    return True, 200, "started"


# ---------------------------------------------------------------------------
# Web UI (self-contained single-page wizard)
# ---------------------------------------------------------------------------
HTML_PAGE = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ZTE133 免拆刷机向导</title>
<style>
:root {
  --bg: #f4f7fb; --card: #ffffff; --border: #d9e2ec; --text: #1e293b; --muted: #64748b;
  --primary: #2563eb; --primary-d: #1d4ed8; --ok: #15803d; --ok-bg: #dcfce7;
  --warn: #b45309; --warn-bg: #fef3c7; --err: #b91c1c; --err-bg: #fee2e2;
  --term-bg: #0f172a; --term-fg: #e2e8f0;
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--text); font: 14px/1.55 -apple-system, BlinkMacSystemFont, "PingFang SC", "Microsoft YaHei", sans-serif; }
header { background: #fff; border-bottom: 1px solid var(--border); padding: 12px 20px; display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; }
header h1 { margin: 0; font-size: 18px; color: #0f172a; }
header .sub { font-size: 12px; color: var(--muted); }
.top-controls { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
select, input[type=text], input[type=password] { padding: 6px 8px; border: 1px solid #cbd5e1; border-radius: 6px; font: inherit; background: #fff; color: var(--text); }
.layout { display: grid; grid-template-columns: minmax(420px, 1.15fr) minmax(360px, 0.85fr); gap: 16px; padding: 16px 20px; max-width: 1400px; margin: 0 auto; align-items: start; }
@media (max-width: 980px) { .layout { grid-template-columns: 1fr; } }
.card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; margin-bottom: 14px; box-shadow: 0 1px 2px rgba(15,23,42,.04); }
.step-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 8px; }
.step-title { font-size: 15px; font-weight: 600; display: flex; align-items: center; gap: 8px; }
.num { display: inline-flex; width: 22px; height: 22px; border-radius: 50%; background: var(--primary); color: #fff; font-size: 12px; align-items: center; justify-content: center; }
.badge { font-size: 11px; padding: 2px 8px; border-radius: 999px; background: #e2e8f0; color: #334155; font-weight: 600; }
.badge.ok { background: var(--ok-bg); color: var(--ok); }
.badge.warn { background: var(--warn-bg); color: var(--warn); }
.badge.err { background: var(--err-bg); color: var(--err); }
.grid2 { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin: 8px 0; }
label { font-size: 12px; color: var(--muted); display: flex; flex-direction: column; gap: 3px; }
.row { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-top: 10px; }
button { border: 1px solid var(--primary); background: var(--primary); color: #fff; padding: 7px 14px; border-radius: 6px; font: inherit; font-weight: 500; cursor: pointer; }
button:hover:not(:disabled) { background: var(--primary-d); }
button.secondary { background: #fff; color: var(--primary); }
button.secondary:hover:not(:disabled) { background: #eff6ff; }
button.danger { background: #dc2626; border-color: #dc2626; }
button.danger:hover:not(:disabled) { background: #b91c1c; }
button:disabled { opacity: 0.45; cursor: not-allowed; }
.alert { padding: 8px 10px; border-radius: 6px; font-size: 12.5px; margin-top: 8px; }
.alert.warn { background: var(--warn-bg); color: #92400e; border: 1px solid #fcd34d; }
.alert.err { background: var(--err-bg); color: #991b1b; border: 1px solid #fca5a5; }
.alert.ok { background: var(--ok-bg); color: #166534; border: 1px solid #86efac; }
.kv { display: grid; grid-template-columns: 130px 1fr; gap: 4px 10px; font-size: 12.5px; margin-top: 8px; }
.kv .k { color: var(--muted); }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; word-break: break-all; }
.sticky { position: sticky; top: 14px; }
#log { background: var(--term-bg); color: var(--term-fg); border-radius: 8px; padding: 10px 12px; height: 470px; overflow: auto; font: 12px/1.5 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; white-space: pre-wrap; word-break: break-all; margin: 0; }
#log .err { color: #fca5a5; }
#log .ok { color: #86efac; }
#log .warn { color: #fde68a; }
.backup-list { list-style: none; padding: 0; margin: 6px 0 0; }
.backup-list li { display: flex; justify-content: space-between; align-items: center; gap: 8px; padding: 5px 0; border-bottom: 1px dashed #e2e8f0; font-size: 12.5px; }
.backup-list a { color: var(--primary); text-decoration: none; font-weight: 500; }
.hint { font-size: 12px; color: var(--muted); margin: 6px 0 0; }
.chk { flex-direction: row; align-items: center; gap: 6px; color: var(--text); cursor: pointer; }
.status-bar { display: flex; align-items: center; gap: 8px; font-size: 12px; color: var(--muted); }
.dot { width: 9px; height: 9px; border-radius: 50%; background: #94a3b8; }
.dot.run { background: #2563eb; animation: pulse 1s infinite; }
@keyframes pulse { 50% { opacity: .3; } }
</style>
</head>
<body>
<header>
  <div>
    <h1>ZTE133 免拆刷机向导</h1>
    <div class="sub">零依赖本地 Web 工具 · 复用 zteonu / mtdrw / env / bootweb 安全门禁</div>
  </div>
  <div class="top-controls">
    <label style="flex-direction:row;align-items:center;gap:6px;">机型
      <select id="boardSelect" onchange="switchBoard()"></select>
    </label>
    <label style="flex-direction:row;align-items:center;gap:6px;">光猫 IP
      <input id="hostInput" type="text" value="192.168.1.1" style="width:128px;">
    </label>
    <div class="status-bar"><span class="dot" id="runDot"></span><span id="runText">空闲</span></div>
  </div>
</header>

<div class="layout">
  <main>
    <!-- Step 1 -->
    <section class="card">
      <div class="step-head">
        <div class="step-title"><span class="num">1</span>环境与出厂状态预检（只读）</div>
        <span class="badge" id="b1">未检测</span>
      </div>
      <div class="hint">自动检测直连网卡/MAC、80/23 端口连通性、光猫是否已彻底恢复出厂，以及是否存在 192.168.9.x 网段冲突。</div>
      <div class="row">
        <button onclick="doAction('precheck')" class="act">① 运行预检</button>
      </div>
      <div id="s1Info"></div>
    </section>

    <!-- Step 2 -->
    <section class="card">
      <div class="step-head">
        <div class="step-title"><span class="num">2</span>一键开启并固化 Telnet</div>
        <span class="badge" id="b2">未开启</span>
      </div>
      <div class="grid2">
        <label>超管账号<input id="telUser" type="text" value="CMCCAdmin"></label>
        <label>超管密码<input id="telPass" type="password" value="aDm8H%MdA"></label>
        <label>客户端 MAC（留空自动探测）<input id="telMac" type="text" placeholder="自动探测"></label>
        <label style="justify-content:flex-end;">
          <span class="chk" style="display:flex;"><input id="telAdapt" type="checkbox" checked>适配新固件 v2/v3（re_rand）</span>
        </label>
      </div>
      <div class="row">
        <button onclick="openTelnet()" class="act">② 开启并固化 Telnet（root / Zte521）</button>
      </div>
      <div class="hint">提示：若 401 拒绝且未恢复出厂，请先拔光纤并长按 Reset 15~20 秒，不要反复重试以免锁死工厂态。</div>
    </section>

    <!-- Step 3 -->
    <section class="card">
      <div class="step-head">
        <div class="step-title"><span class="num">3</span>硬件巡检与保命备份（强制门禁）</div>
        <span class="badge" id="b3">未巡检</span>
      </div>
      <div class="hint">读取分区表、whole flash 可写性、0x4C0000 状态、U-Boot 指纹白名单，并自动备份 env (128 KiB) 与前 7 MiB 原厂关键分区（含光校准数据）。</div>
      <div class="row">
        <button onclick="doAction('probe-and-backup')" class="act">③ 执行巡检并自动备份</button>
      </div>
      <div id="s3Info"></div>
    </section>

    <!-- Step 4 -->
    <section class="card">
      <div class="step-head">
        <div class="step-title"><span class="num">4</span>写入 bootweb 与 U-Boot env（分步强校验）</div>
        <span class="badge" id="b4">待解锁</span>
      </div>
      <div class="hint">安全规则：先完成第 3 步备份 → 刷入 bootweb 并通过独立回读 MD5 校验 → 才能写入带 zxboot 兜底的 env。</div>
      <label class="chk" style="margin-top:8px;display:flex;" id="unknownFpWrap" hidden>
        <input id="allowUnknownFp" type="checkbox">我已知晓 U-Boot 指纹不在白名单，仍强制写入 bootweb
      </label>
      <div class="row">
        <button id="btnBootweb" onclick="writeBootweb()" class="act" disabled>4A. 写入 bootweb（0x4C0000）</button>
        <button id="btnEnv" onclick="writeEnv()" class="act danger" disabled>4B. 写入 env（0x280000）</button>
        <button id="btnReboot" onclick="rebootOnt()" class="act secondary" disabled>4C. 重启光猫</button>
      </div>
      <div id="s4Info"></div>
    </section>

    <!-- Step 5 -->
    <section class="card">
      <div class="step-head">
        <div class="step-title"><span class="num">5</span>进入 bootweb 并刷入 ZWRT</div>
        <span class="badge" id="b5">未检测</span>
      </div>
      <div class="hint" id="resetHint">断电重上电或重启后，在 LAN 灯亮起时按住 Reset 3~4 秒；关闭冲突 Wi-Fi 并把有线网卡设为 <b>192.168.9.2/24</b>。</div>
      <div class="row">
        <button onclick="doAction('probe-bootweb')" class="act secondary">5A. 检测 192.168.9.1</button>
        <a href="http://192.168.9.1" target="_blank" style="font-size:13px;color:var(--primary);">↗ 打开 bootweb 原网页</a>
      </div>
      <div class="grid2" style="grid-template-columns:1fr;margin-top:10px;">
        <label>选择 out/ 里的 ZWRT 刷机包（sysupgrade .bin）
          <select id="fwSelect"></select>
        </label>
      </div>
      <div class="row">
        <label class="chk" style="display:flex;"><input id="autoReboot" type="checkbox" checked>刷写成功后自动重启</label>
        <button id="btnFlashFw" onclick="flashFw()" class="act">5B. 通过 bootweb 直接刷入所选固件</button>
      </div>
      <div id="s5Info"></div>
    </section>
  </main>

  <aside class="sticky">
    <section class="card">
      <div class="step-head">
        <div class="step-title" style="font-size:14px;">实时操作日志</div>
        <button class="secondary" style="padding:3px 10px;font-size:12px;" onclick="document.getElementById('log').innerHTML=''">清空</button>
      </div>
      <pre id="log"></pre>
    </section>

    <section class="card">
      <div class="step-head">
        <div class="step-title" style="font-size:14px;">本机备份文件（flash-script/back/）</div>
        <button class="secondary" style="padding:3px 10px;font-size:12px;" onclick="refreshStatus()">刷新</button>
      </div>
      <ul class="backup-list" id="backupList"><li class="hint">暂无备份文件</li></ul>
    </section>
  </aside>
</div>

<script>
const $ = id => document.getElementById(id);
let curStatus = null;
let boardsMap = {};

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
function fmtSize(n) {
  if (!n && n !== 0) return '?';
  if (n < 1024) return n + ' B';
  if (n < 1048576) return (n/1024).toFixed(1) + ' KiB';
  return (n/1048576).toFixed(2) + ' MiB';
}
function appendLog(txt) {
  const el = $('log');
  const nearBottom = el.scrollTop + el.clientHeight >= el.scrollHeight - 40;
  for (const line of String(txt).split(/(?<=\n)/)) {
    const sp = document.createElement('span');
    sp.textContent = line;
    if (/\[ERROR\]|失败|MISMATCH|拒绝|不一致|BAD/i.test(line)) sp.className = 'err';
    else if (/\[ok\]|通过|成功/i.test(line)) sp.className = 'ok';
    else if (/\[warn\]|冲突|未恢复出厂/i.test(line)) sp.className = 'warn';
    el.appendChild(sp);
  }
  if (nearBottom) el.scrollTop = el.scrollHeight;
}
function setBadge(id, text, cls='') {
  const b = $(id); b.textContent = text; b.className = 'badge ' + cls;
}

function renderStatus(d) {
  curStatus = d;
  const st = d.state;
  const running = d.running;

  // Board selector init once
  if (!$('boardSelect').options.length) {
    for (const b of d.boards) {
      boardsMap[b.key] = b;
      const opt = new Option(`${b.name} (${b.key})`, b.key);
      $('boardSelect').add(opt);
    }
    $('boardSelect').value = d.boardKey;
  } else {
    for (const b of d.boards) boardsMap[b.key] = b;
  }
  const board = boardsMap[d.boardKey];
  if (board) $('resetHint').innerHTML = esc(board.resetHelp);

  // Firmware selector (preserve choice)
  const prevFw = $('fwSelect').value;
  $('fwSelect').innerHTML = '';
  const bins = d.firmwareCandidates.filter(f => f.kind === 'sysupgrade');
  if (!bins.length) {
    $('fwSelect').add(new Option('（out/ 目录下暂无 *.bin 固件）', ''));
  } else {
    for (const f of bins) {
      $('fwSelect').add(new Option(`${f.path} (${fmtSize(f.size)})`, f.path));
    }
    if (prevFw && [...$('fwSelect').options].some(o => o.value === prevFw)) $('fwSelect').value = prevFw;
  }

  // Running bar
  $('runDot').className = 'dot' + (running ? ' run' : '');
  $('runText').textContent = running ? `执行中: ${d.taskName}` : (st.lastError ? '上次失败' : '空闲');
  document.querySelectorAll('.act').forEach(btn => { btn.disabled = running; });

  // Step 1
  if (st.precheckDone) {
    const ok = st.precheckOk && st.factoryReset !== false;
    setBadge('b1', st.precheckOk ? (st.factoryReset === false ? '未恢复出厂' : '预检通过') : '连接失败', ok ? 'ok' : (st.precheckOk ? 'warn' : 'err'));
    let h = `<div class="kv">
      <div class="k">直连网卡 / IP</div><div class="mono">${esc(st.clientIface||'?')} / ${esc(st.clientIp||'?')}</div>
      <div class="k">客户端 MAC</div><div class="mono">${esc(st.clientMac||'?')}</div>
      <div class="k">端口 80 / 23</div><div>${st.httpOpen?'通':'不通'} / ${st.telnetOpen?'已开启':'未开启'}</div>
      <div class="k">光猫状态</div><div>${esc(st.ontStatusText)}</div>
    </div>`;
    if (st.conflict9 && st.conflict9.length) {
      h += `<div class="alert warn">⚠ 检测到 192.168.9.x 网段冲突：${esc(st.conflict9.join('，'))}。进入 bootweb（192.168.9.1）前请先临时关闭 Wi-Fi！</div>`;
    }
    if (st.factoryReset === false) {
      h += `<div class="alert warn">⚠ 光猫当前仍处于已注册状态，请先拔掉光纤并长按 Reset 15~20 秒恢复出厂（或填写运营商真实超管密码）。</div>`;
    }
    $('s1Info').innerHTML = h;
    if (!$('telMac').value && st.clientMac) $('telMac').value = st.clientMac;
  }

  // Step 2
  setBadge('b2', st.telnetReady ? '已就绪 (root/Zte521)' : '未开启', st.telnetReady ? 'ok' : '');

  // Step 3
  if (st.probed) {
    const ok = st.fpOk && st.wholeWritable && st.envCrcOk && st.oemBackupFile;
    setBadge('b3', ok ? '巡检+备份OK' : (st.fpOk ? '请检查告警' : '指纹UNKNOWN'), ok ? 'ok' : 'warn');
    let h = `<div class="kv">
      <div class="k">识别机型</div><div>${esc(st.detectedBoard)} (${esc(st.modelHint)})</div>
      <div class="k">whole flash</div><div class="mono">${esc(st.wholeDev||'无')} · 可写=${st.wholeWritable?'yes':'NO'}</div>
      <div class="k">bootweb 槽</div><div>${esc(st.bootwebRegion)} ${st.bootwebImgName?`(${esc(st.bootwebImgName)})`:''}</div>
      <div class="k">U-Boot 指纹</div><div class="mono">${esc(st.fpSha256||'无')} · <b>${st.fpOk?'白名单 OK':'UNKNOWN'}</b></div>
      <div class="k">当前 bootcmd</div><div class="mono">${esc(st.currentBootcmd||'-')}</div>
      <div class="k">env 备份</div><div class="mono">${esc(st.envBackupFile||'无')}</div>
      <div class="k">前 7 MiB 备份</div><div class="mono">${esc(st.oemBackupFile||'无')} ${st.oemBackupSize?`(${fmtSize(st.oemBackupSize)})`:''}</div>
    </div>`;
    if (!st.fpOk) h += `<div class="alert err">⚠ U-Boot 指纹不在白名单，默认已锁定写入 bootweb。</div>`;
    if (st.bootwebRegion === '其他数据') h += `<div class="alert warn">⚠ bootweb 槽位不是全 0xFF，写入将覆盖现有数据。</div>`;
    $('s3Info').innerHTML = h;
    $('unknownFpWrap').hidden = !!st.fpOk;
  }

  // Step 4 gating
  if (!running) {
    const canBootweb = st.probed && board && board.writeMode === 'whole' && st.wholeWritable && !!st.envBackupFile;
    $('btnBootweb').disabled = !canBootweb;
    $('btnEnv').disabled = !(st.bootwebWritten || st.bootwebSame);
    $('btnReboot').disabled = !st.telnetReady;
    $('btnFlashFw').disabled = !bins.length;
  }
  if (st.envWritten && (st.bootwebWritten || st.bootwebSame)) {
    setBadge('b4', '全部写入并校验OK', 'ok');
  } else if (st.bootwebWritten || st.bootwebSame) {
    setBadge('b4', 'bootweb 就绪，待写 env', 'warn');
  } else if (st.probed) {
    setBadge('b4', '已解锁', '');
  }
  let s4 = '';
  if (st.bootwebReadbackMd5) s4 += `<div class="alert ok">bootweb 回读 MD5 校验通过：<span class="mono">${esc(st.bootwebReadbackMd5)}</span></div>`;
  if (st.envWritten && st.currentBootcmd) s4 += `<div class="alert ok">env 写入并校验通过 · bootcmd：<span class="mono">${esc(st.currentBootcmd)}</span></div>`;
  if (st.envUbootCmds && st.envUbootCmds.length) s4 += `<div class="alert warn">请在 U-Boot 控制台执行：<pre class="mono">${esc(st.envUbootCmds.join('\n'))}</pre></div>`;
  if (st.lastRebootAt) s4 += `<div class="alert ok">已于 ${esc(st.lastRebootAt)} 触发重启，请在 LAN 灯亮起时按住 Reset 3~4 秒。</div>`;
  $('s4Info').innerHTML = s4;

  // Step 5
  if (st.bootwebAlive) {
    setBadge('b5', 'bootweb 在线', 'ok');
    $('s5Info').innerHTML = `<div class="alert ok">检测到 bootweb 在线：版本 ${esc(st.bootwebState?.version||'?')}，状态 ${esc(st.bootwebState?.state||st.bootwebState?.status||'ready')}</div>`;
  } else if (st.flashProgress === 'success') {
    setBadge('b5', '刷写成功', 'ok');
  }

  // Backups
  const bl = $('backupList');
  if (!d.backups.length) {
    bl.innerHTML = '<li class="hint">暂无备份文件</li>';
  } else {
    bl.innerHTML = d.backups.map(b =>
      `<li><span class="mono">${esc(b.name)}<br><span class="hint">${fmtSize(b.size)} · ${esc(b.mtime)}</span></span><a href="${esc(b.url)}">下载</a></li>`
    ).join('');
  }
}

async function refreshStatus() {
  try {
    const r = await fetch('/api/status');
    if (r.ok) renderStatus(await r.json());
  } catch (e) {}
}
async function switchBoard() {
  await fetch('/api/board', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({board: $('boardSelect').value, host: $('hostInput').value.trim()})});
  refreshStatus();
}
async function doAction(action, extra={}) {
  const body = Object.assign({action, board: $('boardSelect').value, host: $('hostInput').value.trim()}, extra);
  const r = await fetch('/api/action', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body)});
  const j = await r.json();
  if (!r.ok) { alert(j.error || '操作被拒绝'); }
  refreshStatus();
}
function openTelnet() {
  doAction('open-telnet', {
    user: $('telUser').value.trim(),
    pass: $('telPass').value,
    mac: $('telMac').value.trim(),
    adapt: $('telAdapt').checked,
    mode: 'restart',
  });
}
function writeBootweb() {
  const allow = $('allowUnknownFp').checked;
  if (!confirm('确认擦除 0x4C0000 并写入 bootweb 镜像？\n（写入后会强制独立回读 MD5 校验，此步骤不动原厂系统和 env）')) return;
  doAction('write-bootweb', {confirm: true, allowUnknownFp: allow});
}
function writeEnv() {
  if (!confirm('确认写入 U-Boot env（单副本 128 KiB，带 zxboot 回原厂兜底）？\n写前会自动二次备份，写后强制校验 CRC 和内容。')) return;
  doAction('write-env', {confirm: true});
}
function rebootOnt() {
  if (!confirm('确认重启光猫？\n重启后 LAN 灯亮起瞬间请按住 Reset 3~4 秒进入 bootweb（记得先关冲突 Wi-Fi 并把有线网卡设为 192.168.9.2/24）。')) return;
  doAction('reboot-ont', {confirm: true});
}
function flashFw() {
  const fw = $('fwSelect').value;
  if (!fw) { alert('请先选择固件文件'); return; }
  if (!confirm(`确认通过 bootweb（192.168.9.1）刷入：\n${fw}\n\n刷写会覆盖原厂系统分区（约 30~90 秒，切勿断电）！`)) return;
  doAction('bootweb-flash', {confirm: true, firmwarePath: fw, autoReboot: $('autoReboot').checked});
}

const es = new EventSource('/api/logs');
es.onmessage = e => { try { appendLog(JSON.parse(e.data)); } catch (_) { appendLog(e.data); } };
refreshStatus();
setInterval(refreshStatus, 1800);
</script>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# HTTP server handler
# ---------------------------------------------------------------------------
class WizardHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "zte133-flash-web/1.0"

    def _send_json(self, obj: dict, code: int = 200) -> None:
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> dict:
        ln = int(self.headers.get("Content-Length", "0") or 0)
        if ln <= 0:
            return {}
        return json.loads(self.rfile.read(ln).decode("utf-8"))

    def do_GET(self) -> None:
        path = urllib.parse.urlparse(self.path).path
        if path == "/":
            raw = HTML_PAGE.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        elif path == "/api/status":
            self._send_json(_snapshot_status())
        elif path == "/api/logs":
            q: queue.Queue[str] = queue.Queue(maxsize=1000)
            with _LOG_LOCK:
                hist = list(_LOG_HISTORY)
                _LOG_SUBS.add(q)
            try:
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                for line in hist:
                    self.wfile.write(b"data: " + json.dumps(line, ensure_ascii=False).encode("utf-8") + b"\n\n")
                self.wfile.flush()
                while True:
                    try:
                        chunk = q.get(timeout=15)
                        self.wfile.write(b"data: " + json.dumps(chunk, ensure_ascii=False).encode("utf-8") + b"\n\n")
                    except queue.Empty:
                        self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionError):
                pass
            finally:
                with _LOG_LOCK:
                    _LOG_SUBS.discard(q)
        elif path.startswith("/api/backups/"):
            raw_name = path[len("/api/backups/"):]
            if not raw_name or "%" in raw_name:
                decoded = urllib.parse.unquote(raw_name)
            else:
                decoded = raw_name
            if "/" in decoded or "\\" in decoded or ".." in decoded or decoded.startswith(".") or not decoded:
                self._send_json({"ok": False, "error": "非法文件名"}, 400)
                return
            target = (bootweb_mtdrw.BACK / decoded).resolve()
            try:
                target.relative_to(bootweb_mtdrw.BACK.resolve())
            except ValueError:
                self._send_json({"ok": False, "error": "路径越界"}, 400)
                return
            if not target.is_file():
                self._send_json({"ok": False, "error": "备份文件不存在"}, 404)
                return
            data = target.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Disposition", f'attachment; filename="{target.name}"')
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        else:
            self._send_json({"ok": False, "error": "Not Found"}, 404)

    def do_POST(self) -> None:
        global _BOARD_KEY, _HOST, _STATE
        path = urllib.parse.urlparse(self.path).path
        try:
            body = self._read_json()
        except Exception as ex:
            self._send_json({"ok": False, "error": f"JSON 解析失败: {ex}"}, 400)
            return

        if path == "/api/board":
            with _STATE_LOCK:
                if _RUNNING:
                    self._send_json({"ok": False, "error": "任务运行中，暂不可切换机型"}, 409)
                    return
            try:
                board = boards.resolve(body.get("board"), boards.F7005MV3)
            except SystemExit as ex:
                self._send_json({"ok": False, "error": str(ex)}, 400)
                return
            with _STATE_LOCK:
                _BOARD_KEY = board.key
                _HOST = (body.get("host") or board.host).strip()
                _STATE = _empty_state()
            emit_log(f"[info] 已切换机型: {board.name} ({_HOST})")
            self._send_json({"ok": True, "board": board.key})
        elif path == "/api/action":
            action = str(body.get("action") or "").strip()
            ok, code, msg = _validate_and_start(action, body)
            self._send_json({"ok": ok, "message" if ok else "error": msg}, code)
        else:
            self._send_json({"ok": False, "error": "Not Found"}, 404)

    def log_message(self, fmt: str, *args) -> None:
        pass


def main() -> int:
    ap = argparse.ArgumentParser(description="ZTE133 免拆刷机本地 Web 向导")
    ap.add_argument("--listen", default="127.0.0.1:8088", help="监听地址（默认 127.0.0.1:8088）")
    ap.add_argument("--no-browser", action="store_true", help="启动时不自动打开浏览器")
    args = ap.parse_args()

    host, sep, port_s = args.listen.rpartition(":")
    if not sep:
        host, port_s = args.listen, "8088"
    port = int(port_s)
    srv = ThreadingHTTPServer((host, port), WizardHandler)
    url = f"http://{host}:{port}"
    emit_log(f"[web] ZTE133 刷机向导已启动: {url}")
    if host not in ("127.0.0.1", "localhost", "::1"):
        emit_log("[warn] 当前监听非回环地址且无鉴权，请仅在可信局域网内使用！")
    if not args.no_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        emit_log("[web] 已停止")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
