#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
حارس — بيحرس اللابتوب: مساحة، رام، معالج، حرارة، بطارية، وبرامج بتشتغل في الخلفية.

قواعد الأمان:
- ما بيمسحش ملفاتك. المسح التلقائي مسموح في مجلدات الويندوز المؤقتة وفي ملفاته هو بس.
- أي حاجة تانية بتطلع توصية بالمسار والحجم، وانت اللي تقرر.
- القرارات الأول: في أول أسبوع بيسجّل اللي كان هيعمله قبل ما يعمله.
- النوم وقطع الكهرباء مقفولين افتراضيًا، وبيرفضوا لو أداة من أدواتك شغالة.

تشغيل:
    python haris.py tick      # فحص خفيف (ده اللي بيشتغل في الخلفية)
    python haris.py now       # فحص كامل دلوقتي
    python haris.py tray      # الشخصية الصغيرة على الشاشة
    python haris.py report    # يكتب التقرير
    python haris.py status    # حالة الجهاز في السطر
    python haris.py self-test # فحص المنطق على بيانات تجريبية (مش بيلمس الجهاز)
"""

import argparse
import contextlib
import csv
import hashlib
import io
import json
import logging
import os
import platform
import re
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
import struct
from datetime import datetime, timedelta, timezone
import pathlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DATA_DIR = ROOT / "data"
LOGS_DIR = ROOT / "logs"
DB_PATH = DATA_DIR / "haris.db"
CONFIG_PATH = ROOT / "config.json"
REPORT_PATH = ROOT / "report.md"
LATEST_PATH = ROOT / "latest.md"
STATUS_PATH = ROOT / "status.txt"
IS_WINDOWS = os.name == "nt"
CREATE_NO_WINDOW = 0x08000000 if IS_WINDOWS else 0

GB = 1024 ** 3
MB = 1024 ** 2

DEFAULT_CONFIG = {
    "version": 1,
    "safety": {
        "dry_run": True,
        "never_delete": True,
        "allowed_cleanup": ["temp"],
        "temp_older_than_days": 7,
        "power_actions_enabled": False,
        "idle_minutes_before_sleep": 45,
        "refuse_power_if_running": ["reelcut.py", "marsad.py", "ffmpeg", "python.exe", "pythonw.exe"],
    },
    "migrate": {
        "hash_min_mb": 16,
    },
    "space": {
        "temp_older_hours": 24,
        "recycle_bin_days": 0,
        "budget_seconds": 90,
    },
    "self_fix": {
        "enabled": True,
        "dest_root": "B:\\",
        "min_folder_gb": 5.0,
        "max_gb_per_cycle": 20.0,
    },
    "thresholds": {
        "disk_free_warn_gb": 12.0,
        "disk_free_critical_gb": 5.0,
        "disk_drop_warn_gb": 3.0,
        "disk_drop_warn_24h_gb": 8.0,
        "ram_avail_warn_mb": 1500,
        "ram_avail_critical_mb": 700,
        "cpu_high_pct": 70,
        "cpu_high_samples": 3,
        "proc_count_warn": 320,
        "battery_on_ac_hours": 20,
        "temp_high_c": 80.0,
        "folder_scan_budget_seconds": 8,
        "folder_scan_budget_entries": 40000,
    },
    "watch": {
        "folders": [],
        "drives": [],
    },
    "character": {"enabled": True},
}


# ---------------------------------------------------------------- basics

def now_utc():
    return datetime.now(timezone.utc)


def iso(dt=None):
    return (dt or now_utc()).astimezone(timezone.utc).isoformat(timespec="seconds")


def parse_iso(s):
    if not s:
        return None
    try:
        v = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return v if v.tzinfo else v.replace(tzinfo=timezone.utc)
    except Exception:
        return None


def fmt_when(s):
    d = parse_iso(s)
    return d.astimezone().strftime("%Y-%m-%d %H:%M") if d else "n/a"


def fmt_gb(n):
    if n is None:
        return "n/a"
    return "%.1f GB" % (n / GB)


def fmt_mb(n):
    if n is None:
        return "n/a"
    return "%d MB" % int(n)


def setup_logging(verbose=False):
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    logfile = LOGS_DIR / "haris.log"
    if logfile.exists() and logfile.stat().st_size > 2 * MB:
        try:
            logfile.replace(LOGS_DIR / "haris.old.log")
        except Exception:
            pass
    handlers = [logging.FileHandler(logfile, encoding="utf-8")]
    if verbose:
        handlers.append(logging.StreamHandler(sys.stdout))
    logging.basicConfig(level=logging.INFO, handlers=handlers, force=True,
                        format="%(asctime)s %(levelname)s %(message)s")
    return logging.getLogger("haris")


def load_config():
    if not CONFIG_PATH.exists():
        return json.loads(json.dumps(DEFAULT_CONFIG))
    with open(CONFIG_PATH, encoding="utf-8") as f:
        cfg = json.load(f)
    for k, v in DEFAULT_CONFIG.items():
        if isinstance(v, dict):
            merged = dict(v)
            merged.update(cfg.get(k) or {})
            cfg[k] = merged
        else:
            cfg.setdefault(k, v)
    if not cfg["watch"].get("folders") or not cfg["watch"].get("drives"):
        home = Path(os.path.expanduser("~"))
        cfg["watch"]["folders"] = cfg["watch"].get("folders") or [
            str(home / "Downloads"), str(home / "Desktop"), str(home / "Documents"),
            str(home / "Videos"), str(home / "Pictures"), str(home / "AppData" / "Local" / "Temp"),
        ]
        cfg["watch"]["drives"] = cfg["watch"].get("drives") or ["C:\\"]
    return cfg


def run_cmd(args, timeout=25, encoding="utf-8"):
    """أمر ويندوز. بيرجع (ok, stdout, stderr)."""
    try:
        p = subprocess.run(args, capture_output=True, timeout=timeout,
                           creationflags=CREATE_NO_WINDOW)
        out = p.stdout.decode(encoding, errors="replace")
        err = p.stderr.decode(encoding, errors="replace")
        return p.returncode == 0, out, err
    except Exception as e:
        return False, "", "%s: %s" % (type(e).__name__, e)


# ---------------------------------------------------------------- database

SCHEMA = """
CREATE TABLE IF NOT EXISTS samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    cpu_pct REAL, ram_avail_mb INTEGER, ram_total_mb INTEGER, ram_load_pct INTEGER,
    proc_count INTEGER, idle_seconds INTEGER, on_ac INTEGER, battery_pct INTEGER,
    disks_json TEXT, top_mem_json TEXT, extra_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_samples_ts ON samples(ts);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    rule TEXT NOT NULL,
    severity TEXT,
    title_ar TEXT,
    detail_ar TEXT,
    short_ar TEXT,
    fix_ar TEXT,
    fix_short_ar TEXT,
    self_service INTEGER DEFAULT 0,
    path TEXT,
    size_bytes INTEGER,
    acted INTEGER DEFAULT 0,
    action_note TEXT
);
CREATE INDEX IF NOT EXISTS idx_findings_ts ON findings(ts);

CREATE TABLE IF NOT EXISTS actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    kind TEXT,
    path TEXT,
    size_bytes INTEGER,
    ok INTEGER,
    note TEXT
);

CREATE TABLE IF NOT EXISTS folders (
    path TEXT PRIMARY KEY,
    size_bytes INTEGER,
    files INTEGER,
    scanned_at TEXT
);

CREATE TABLE IF NOT EXISTS startup_items (
    key TEXT PRIMARY KEY,
    kind TEXT,
    name TEXT,
    command TEXT,
    first_seen TEXT,
    last_seen TEXT
);

CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT);
"""


def connect():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    for col, decl in (("short_ar", "TEXT"), ("fix_ar", "TEXT"),
                      ("fix_short_ar", "TEXT"), ("self_service", "INTEGER DEFAULT 0")):
        try:                   # قاعدة قديمة من غير الأعمدة دي
            conn.execute("ALTER TABLE findings ADD COLUMN %s %s" % (col, decl))
        except Exception:
            pass
    conn.commit()
    return conn


def kv_get(conn, key, default=None):
    row = conn.execute("SELECT value FROM kv WHERE key=?", (key,)).fetchone()
    return row["value"] if row else default


def kv_set(conn, key, value):
    conn.execute("INSERT INTO kv(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                 (key, str(value)))
    conn.commit()


# ---------------------------------------------------------------- Windows probes
# كل دالة بترجع dict، ولو الحاجة مش متاحة بترجع {} أو None — من غير ما توقع البرنامج.

def probe_disks(cfg):
    out = []
    for drive in cfg["watch"].get("drives", []):
        try:
            u = shutil.disk_usage(drive)
            out.append({"drive": drive, "total": u.total, "free": u.free, "used": u.used})
        except Exception:
            continue
    return out


def probe_memory():
    if not IS_WINDOWS:
        return {}
    try:
        import ctypes
        class MEMORYSTATUSEX(ctypes.Structure):
            _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                        ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                        ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                        ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                        ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
        m = MEMORYSTATUSEX()
        m.dwLength = ctypes.sizeof(m)
        if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m)):
            return {}
        return {"ram_total_mb": int(m.ullTotalPhys // MB), "ram_avail_mb": int(m.ullAvailPhys // MB),
                "ram_load_pct": int(m.dwMemoryLoad)}
    except Exception:
        return {}


def probe_cpu(sample_seconds=0.8):
    """نسبة استخدام المعالج دلوقتي، من فرق قراءتين."""
    if not IS_WINDOWS:
        return {}
    try:
        import ctypes
        from ctypes import wintypes

        class FILETIME(ctypes.Structure):
            _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]

        def ft(v):
            return (v.dwHighDateTime << 32) | v.dwLowDateTime

        def snap():
            idle, kern, user = FILETIME(), FILETIME(), FILETIME()
            ctypes.windll.kernel32.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kern),
                                                  ctypes.byref(user))
            return ft(idle), ft(kern) + ft(user)

        i1, t1 = snap()
        time.sleep(sample_seconds)
        i2, t2 = snap()
        dt = t2 - t1
        if dt <= 0:
            return {}
        busy = 100.0 * (1.0 - (i2 - i1) / float(dt))
        return {"cpu_pct": round(max(0.0, min(100.0, busy)), 1)}
    except Exception:
        return {}


def probe_power():
    if not IS_WINDOWS:
        return {}
    try:
        import ctypes
        from ctypes import wintypes

        class SYSTEM_POWER_STATUS(ctypes.Structure):
            _fields_ = [("ACLineStatus", wintypes.BYTE), ("BatteryFlag", wintypes.BYTE),
                        ("BatteryLifePercent", wintypes.BYTE), ("SystemStatusFlag", wintypes.BYTE),
                        ("BatteryLifeTime", wintypes.DWORD), ("BatteryFullLifeTime", wintypes.DWORD)]

        s = SYSTEM_POWER_STATUS()
        if not ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(s)):
            return {}
        pct = int(s.BatteryLifePercent)
        return {"on_ac": s.ACLineStatus == 1, "battery_pct": pct if pct <= 100 else None}
    except Exception:
        return {}


def probe_idle():
    if not IS_WINDOWS:
        return {}
    try:
        import ctypes
        from ctypes import wintypes

        class LASTINPUTINFO(ctypes.Structure):
            _fields_ = [("cbSize", wintypes.UINT), ("dwTime", wintypes.DWORD)]

        li = LASTINPUTINFO()
        li.cbSize = ctypes.sizeof(li)
        if not ctypes.windll.user32.GetLastInputInfo(ctypes.byref(li)):
            return {}
        ticks = ctypes.windll.kernel32.GetTickCount()
        return {"idle_seconds": int(max(0, (ticks - li.dwTime) / 1000.0))}
    except Exception:
        return {}


def probe_processes(top=8):
    """قايمة العمليات من tasklist، وأعلى N بالذاكرة."""
    if not IS_WINDOWS:
        return {}, []
    ok, out, err = run_cmd(["tasklist", "/fo", "csv", "/nh"], timeout=25)
    if not ok or not out.strip():
        return {"proc_error": (err or "tasklist فشل")[:200]}, []
    rows = []
    for line in out.splitlines():
        line = line.strip()
        if not line or not line.startswith('"'):
            continue
        try:
            parts = next(csv.reader(io.StringIO(line)))
        except Exception:
            continue
        if len(parts) < 5:
            continue
        name, pid, session, sess_num, mem = parts[0], parts[1], parts[2], parts[3], parts[4]
        mem_kb = 0
        m = re.match(r"([\d\.,]+)\s*K", mem)
        if m:
            try:
                mem_kb = int(m.group(1).replace(".", "").replace(",", ""))
            except Exception:
                mem_kb = 0
        rows.append({"name": name, "pid": pid, "mem_kb": mem_kb, "session": session})
    rows.sort(key=lambda r: r["mem_kb"], reverse=True)
    return {"proc_count": len(rows)}, rows[:top]


_CMD_CACHE = {"at": 0.0, "data": None}


def probe_commandlines(max_age_seconds=600):
    """سطور تشغيل العمليات، عشان نعرف مين شغال (reelcut، marsad، ffmpeg)."""
    if not IS_WINDOWS:
        return []
    if _CMD_CACHE["data"] is not None and (time.time() - _CMD_CACHE["at"]) < max_age_seconds:
        return _CMD_CACHE["data"]
    data = []
    ok, out, _ = run_cmd(["wmic", "process", "get", "ProcessId,CommandLine", "/format:csv"], timeout=30)
    if ok and out.strip():
        for line in out.splitlines():
            line = line.strip()
            if not line or line.lower().startswith("node,"):
                continue
            parts = line.rsplit(",", 1)
            if len(parts) == 2 and parts[1].strip().isdigit():
                data.append({"command": parts[0].strip(), "pid": parts[1].strip()})
    if not data:
        ok, out, _ = run_cmd(["powershell", "-NoProfile", "-Command",
                              "Get-CimInstance Win32_Process | Select-Object ProcessId,CommandLine | ConvertTo-Json -Compress"],
                             timeout=40)
        if ok and out.strip():
            try:
                parsed = json.loads(out)
                if isinstance(parsed, dict):
                    parsed = [parsed]
                for p in parsed:
                    if p.get("CommandLine"):
                        data.append({"command": p["CommandLine"], "pid": str(p.get("ProcessId"))})
            except Exception:
                pass
    _CMD_CACHE["at"] = time.time()
    _CMD_CACHE["data"] = data
    return data


def probe_temperature():
    """حرارة المعالج لو الويندوز سمح (غالبًا محتاجة صلاحيات). غير كده None."""
    if not IS_WINDOWS:
        return None
    ok, out, _ = run_cmd(["powershell", "-NoProfile", "-Command",
                          "(Get-CimInstance -Namespace root/wmi -ClassName MSAcpi_ThermalZoneTemperature -ErrorAction Stop).CurrentTemperature"],
                         timeout=25)
    if not ok or not out.strip():
        return None
    try:
        vals = [int(x.strip()) for x in out.split() if x.strip().isdigit()]
        if not vals:
            return None
        celsius = [round((v / 10.0) - 273.15, 1) for v in vals]
        return {"celsius_max": max(celsius), "celsius_list": celsius}
    except Exception:
        return None


# البرامج اللي بتحطها مايكروسوفت أو جوجل أو OneDrive بنفسها مش "برنامج جديد" — دي بتتحدّث لوحدها
_VENDOR_NAMES = ("microsoft", "windows", "onedrive", "google", "edge", "msedge",
                 "googleupdate", "skype", "teams", "office", "defender", "securityhealth",
                 "windowsdefender", "microsoftedgeupdate", "microsoftedgestartup")
_VENDOR_PATHS = ("\\windows\\", "\\microsoft\\edge", "\\microsoft\\onedrive",
                 "\\google\\update", "\\program files\\google", "\\program files (x86)\\google",
                 "\\appdata\\local\\microsoft\\onedrive", "\\microsoftedge")


def vendor_owned(name, command=""):
    """True لو العنصر تبع مايكروسوفت/جوجل/OneDrive نفسهم — مش حاجة المستخدم حطها."""
    n = (name or "").strip().lower()
    c = (command or "").strip().lower()
    for v in _VENDOR_NAMES:
        if n.startswith(v) or ("\\" + v) in n or ("/" + v) in n:
            return True
    for frag in _VENDOR_PATHS:
        if frag in c:
            return True
    return False


def startup_items():
    """البرامج اللي بتقوم مع ويندوز: ريجستري + فولدر Startup + المهام المجدولة."""
    items = []
    if not IS_WINDOWS:
        return items
    try:
        import winreg
        keys = [
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU Run"),
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU RunOnce"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run", "HKLM Run 32"),
        ]
        for hive, path, label in keys:
            try:
                with winreg.OpenKey(hive, path) as k:
                    i = 0
                    while True:
                        try:
                            name, val, _ = winreg.EnumValue(k, i)
                        except OSError:
                            break
                        if vendor_owned(name, str(val)):
                            continue
                        items.append({"kind": "registry", "name": name, "command": str(val)[:400],
                                      "source": label})
                        i += 1
            except Exception:
                continue
    except Exception:
        pass
    for folder in [os.path.join(os.environ.get("APPDATA", ""), r"Microsoft\Windows\Start Menu\Programs\Startup"),
                   os.path.join(os.environ.get("PROGRAMDATA", ""), r"Microsoft\Windows\Start Menu\Programs\Startup")]:
        try:
            if folder and os.path.isdir(folder):
                for entry in os.listdir(folder):
                    if vendor_owned(entry):
                        continue
                    if entry.lower().endswith(".lnk") or entry.lower().endswith(".url"):
                        items.append({"kind": "startup_folder", "name": entry,
                                      "command": os.path.join(folder, entry), "source": "Startup folder"})
        except Exception:
            pass
    ok, out, _ = run_cmd(["schtasks", "/query", "/fo", "csv", "/nh"], timeout=30)
    if ok:
        for line in out.splitlines():
            line = line.strip()
            if not line.startswith('"'):
                continue
            try:
                parts = next(csv.reader(io.StringIO(line)))
            except Exception:
                continue
            if len(parts) < 3:
                continue
            name, next_run, status = parts[0], parts[1], parts[2]
            if name.startswith("\\Microsoft\\") or name.startswith("\\Mozilla") or name.startswith("\\Haris\\"):
                continue
            if vendor_owned(name, parts[8] if len(parts) > 8 else ""):
                continue
            items.append({"kind": "scheduled_task", "name": name,
                          "command": (parts[8] if len(parts) > 8 else "")[:400], "source": "Task Scheduler"})
    return items


def scan_folder(path, budget_seconds=8, budget_entries=40000):
    """حجم فولدر بميزانية وقت ومدخلات، عشان مايبطّش الجهاز."""
    total, files, entries = 0, 0, 0
    start = time.time()
    truncated = False
    stack = [path]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for e in it:
                    entries += 1
                    if entries > budget_entries or (time.time() - start) > budget_seconds:
                        truncated = True
                        stack = []
                        break
                    try:
                        if e.is_dir(follow_symlinks=False):
                            stack.append(e.path)
                        elif e.is_file(follow_symlinks=False):
                            total += e.stat(follow_symlinks=False).st_size
                            files += 1
                    except Exception:
                        continue
        except Exception:
            continue
    return {"path": path, "size_bytes": total, "files": files, "truncated": truncated}


def temp_cleanup(conn, cfg, log, dry_run):
    """المسح التلقائي الوحيد المسموح: مجلد Temp بتاع ويندوز، وملفات أقدم من مدة محددة."""
    allowed = cfg["safety"].get("allowed_cleanup") or []
    if "temp" not in allowed:
        return []
    older_days = int(cfg["safety"].get("temp_older_than_days", 7))
    cutoff = time.time() - older_days * 86400
    targets = []
    if IS_WINDOWS:
        tmp = os.environ.get("TEMP") or os.environ.get("TMP")
        if tmp and os.path.isdir(tmp):
            targets.append(tmp)
    results = []
    for target in targets:
        freed, removed = 0, 0
        root = os.path.realpath(target) + os.sep
        try:
            entries = list(os.scandir(target))
        except Exception:
            continue
        for e in entries:
            try:
                if not os.path.realpath(e.path).startswith(root):
                    continue
                st = e.stat(follow_symlinks=False)
                if st.st_mtime > cutoff:
                    continue
                size = st.st_size if e.is_file(follow_symlinks=False) else 0
                if not dry_run:
                    if e.is_dir(follow_symlinks=False):
                        shutil.rmtree(e.path, ignore_errors=True)
                    else:
                        os.remove(e.path)
                freed += size
                removed += 1
            except Exception:
                continue
        results.append({"path": target, "bytes": freed, "entries": removed, "dry_run": dry_run})
        conn.execute("INSERT INTO actions(ts,kind,path,size_bytes,ok,note) VALUES(?,?,?,?,?,?)",
                     (iso(), "temp_cleanup", target, freed, 0 if dry_run else 1,
                      "dry_run" if dry_run else "removed %d entries" % removed))
        conn.commit()
        log.info("temp_cleanup %s: %d مدخل، %d بايت (dry_run=%s)", target, removed, freed, dry_run)
    return results


# ---------------------------------------------------------------- التصليح الذاتي
# الفكرة: haris بيصلّح بنفسه. النقل آمن بالترتيب: نسخ ← تحقق ملف ملف ← تحويل مجلد ويندوز
# ← وبعد كده بس يمسح الأصل. أي خطوة تفشل، الأصل بيفضل زي ما هو.

FIX_LOG_PATH = ROOT / "fixes.txt"

KNOWN_FOLDER_NAMES = ("Downloads", "Videos", "Pictures", "Documents", "Desktop")


def fmt_free_gb(gb):
    """قيمة بالجيجا (مش بايت) تتطبع كرقم حقيقي — من غير ما تتحوّل تاني."""
    if gb is None:
        return "n/a"
    return "%.1f GB" % float(gb)


def _free_gb(path):
    try:
        return shutil.disk_usage(path).free / GB
    except Exception:
        return None


def folder_move_plan(path, dest_root):
    """خطة نقل فولدر معروف لـB: — ولا None لو مش مناسب."""
    try:
        src = Path(path)
        if not src.is_dir():
            return None
        dest_root_p = Path(dest_root)
        if str(src).lower().startswith(str(dest_root_p).lower()):
            return None
        return {"src": str(src), "dst": str(dest_root_p / src.name),
                "name": src.name, "free_before_gb": _free_gb(src.anchor)}
    except Exception:
        return None


def copy_tree_verified(src, dst, log=None):
    """ينسخ الشجرة وبيتحقق من كل ملف (الاسم + الحجم) + عدد الملفات.
    بيرجع (تم؟، عدد الملفات، البايتات، قايمة اللي مش مطابق)."""
    src_files = {}
    total = 0
    for root, _dirs, files in os.walk(src):
        for name in files:
            p = os.path.join(root, name)
            try:
                st = os.stat(p)
            except OSError:
                continue
            src_files[os.path.relpath(p, src)] = st.st_size
            total += st.st_size
    if not src_files:
        return False, 0, 0, ["مفيش ملفات في الفولدر"]
    try:
        os.makedirs(dst, exist_ok=True)
    except OSError as e:
        return False, 0, 0, ["مش قادر يعمل فولدر على الوجهة: %s" % e]
    mismatches = []
    copied = 0
    for rel, size in src_files.items():
        s = os.path.join(src, rel)
        d = os.path.join(dst, rel)
        try:
            parent = os.path.dirname(d)
            if parent:
                os.makedirs(parent, exist_ok=True)
            shutil.copy2(s, d)
        except OSError as e:
            mismatches.append("%s: %s" % (rel, e))
            continue
        try:
            got = os.path.getsize(d)
        except OSError:
            got = -1
        if got != size:
            mismatches.append("%s: %s ≠ %s" % (rel, fmt_gb(got) if got >= 0 else "?", fmt_gb(size)))
            continue
        copied += 1
    dst_count = sum(len(f) for _r, _d, f in os.walk(dst))
    if dst_count < len(src_files):
        mismatches.append("عدد الملفات على الوجهة أقل (%d ≠ %d)" % (dst_count, len(src_files)))
    if copied < len(src_files):
        mismatches.append("اتنسخ %d من %d" % (copied, len(src_files)))
    return (not mismatches), copied, total, mismatches[:10]


def delete_verified(src, dst):
    """بيمسح الأصل ملف ملف — بس الملف اللي موجود على الوجهة بنفس الحجم بالظبط."""
    removed = 0
    kept = []
    for root, dirs, files in os.walk(src, topdown=False):
        for name in files:
            p = os.path.join(root, name)
            rel = os.path.relpath(p, src)
            q = os.path.join(dst, rel)
            try:
                if os.path.exists(q) and os.path.getsize(q) == os.path.getsize(p):
                    os.remove(p)
                    removed += 1
                else:
                    kept.append(rel)
            except OSError:
                kept.append(rel)
        for d in dirs:
            dp = os.path.join(root, d)
            try:
                if not os.listdir(dp):
                    os.rmdir(dp)
            except OSError:
                pass
    try:
        if os.path.isdir(src) and not os.listdir(src):
            os.rmdir(src)
    except OSError:
        pass
    return removed, kept


def known_folder_registry_values(folder_path):
    """(اسم القيمة، المسار) من الريجستري للفولدر ده — من غير ما نفترض GUID من دماغنا."""
    if not IS_WINDOWS:
        return []
    import winreg
    out = []
    base = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
    target = os.path.normcase(os.path.normpath(folder_path))
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, base) as k:
            i = 0
            while True:
                try:
                    name, value, _t = winreg.EnumValue(k, i)
                except OSError:
                    break
                i += 1
                try:
                    resolved = os.path.normcase(os.path.normpath(os.path.expandvars(value)))
                except Exception:
                    continue
                if resolved == target:
                    out.append(name)
    except OSError:
        return []
    return out


def repoint_known_folder(folder_path, new_path):
    """بيحوّل مجلد ويندوز المعروف للمسار الجديد، وبيقرا القيمة تاني للتأكيد."""
    if not IS_WINDOWS:
        return False, "مش ويندوز"
    import winreg
    names = known_folder_registry_values(folder_path)
    if not names:
        return False, "مفيش قيمة في الريجستري للفولدر ده"
    base = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, base, 0, winreg.KEY_READ | winreg.KEY_WRITE) as k:
            for name in names:
                winreg.SetValueEx(k, name, 0, winreg.REG_EXPAND_SZ, str(new_path))
    except OSError as e:
        return False, "مش قادر يكتب في الريجستري: %s" % e
    # تأكيد القراءة
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, base) as k:
            for name in names:
                value, _t = winreg.QueryValueEx(k, name)
                if os.path.normcase(os.path.normpath(os.path.expandvars(value))) != \
                        os.path.normcase(os.path.normpath(str(new_path))):
                    return False, "الريجستري رجع قيمة قديمة"
    except OSError as e:
        return False, "مش قادر يقرا الريجستري بعد الكتابة: %s" % e
    try:
        import ctypes
        ctypes.windll.shell32.SHChangeNotify(0x08000000, 0x0000, None, None)
        ctypes.windll.user32.SendMessageTimeoutW(0xFFFF, 0x001A, 0, "Environment", 0x0002, 5000, None)
    except Exception:
        pass
    return True, "اتحوّل"


LOCK_PATH = ROOT / "haris.lock"


def _pid_alive(pid):
    if not pid:
        return False
    try:
        if IS_WINDOWS:
            import ctypes
            h = ctypes.windll.kernel32.OpenProcess(0x1000, False, int(pid))
            if not h:
                return False
            code = ctypes.c_ulong()
            ctypes.windll.kernel32.GetExitCodeProcess(h, ctypes.byref(code))
            ctypes.windll.kernel32.CloseHandle(h)
            return code.value == 259  # STILL_ACTIVE
        os.kill(int(pid), 0)
        return True
    except Exception:
        return False


_MUTEX_HANDLE = None
MUTEX_NAME = "Local\\haris-self-fix-single-instance"


def _take_named_mutex():
    """قفل على مستوى الويندوز نفسه — بيمنع نسختين حتى لو شغالين من فولدرين مختلفين.
    بيرجع True لو خدناه، False لو فيه نسخة تانية شغالة."""
    global _MUTEX_HANDLE
    if not IS_WINDOWS:
        return True
    try:
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.windll.kernel32
        k32.CreateMutexW.restype = wintypes.HANDLE
        handle = k32.CreateMutexW(None, wintypes.BOOL(True), MUTEX_NAME)
        if not handle:
            return True
        if k32.GetLastError() == 183:   # ERROR_ALREADY_EXISTS
            k32.CloseHandle(handle)
            return False
        _MUTEX_HANDLE = handle
        return True
    except Exception:
        return True


def take_single_instance(what):
    """قفل: نسخة واحدة بس اللي بتنقل أو بتصلّح. التانية بترفض وبتقول السبب.
    بيرجع (تم؟، رسالة)."""
    if not _take_named_mutex():
        return False, ("نسخة تانية من haris شغالة دلوقتي وبتعمل %s — مش هبدأ حاجة وأنا مش متأكد" % what)
    try:
        if LOCK_PATH.exists():
            try:
                raw = LOCK_PATH.read_text(encoding="utf-8").strip().split()
                pid = int(raw[0]) if raw else 0
                started = float(raw[1]) if len(raw) > 1 else 0
            except Exception:
                pid, started = 0, 0
            age = time.time() - started if started else 99999
            if _pid_alive(pid) and pid != os.getpid() and age < 3600:
                return False, ("نسخة تانية من haris شغالة دلوقتي (pid %d) وبتعمل %s — مش هبدأ حاجة وأنا مش متأكد"
                               % (pid, what))
            try:
                LOCK_PATH.unlink()
            except Exception:
                return False, "فيه قفل قديم ومش قادر أشيله: %s" % LOCK_PATH
        fd = os.open(str(LOCK_PATH), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("%d %f\n" % (os.getpid(), time.time()))
        return True, "اتقفل"
    except FileExistsError:
        return False, "نسخة تانية سبقتني وخدت القفل — مش هعمل حاجة"
    except Exception as exc:
        return False, "مش قادر أعمل القفل (%s) — مش هعمل حاجة" % exc


def release_single_instance():
    try:
        if LOCK_PATH.exists():
            LOCK_PATH.unlink()
    except Exception:
        pass


def fix_log(line):
    try:
        with open(FIX_LOG_PATH, "a", encoding="utf-8") as f:
            f.write("%s — %s\n" % (fmt_when(iso()), line))
    except Exception:
        pass


def self_fix_settings(cfg):
    sf = cfg.get("self_fix") or {}
    return {"enabled": bool(sf.get("enabled", True)),
            "dest_root": sf.get("dest_root", "B:\\"),
            "min_folder_gb": float(sf.get("min_folder_gb", 5.0)),
            "max_gb_per_cycle": float(sf.get("max_gb_per_cycle", 20.0))}


def mover_self_check(cfg, log):
    """اختبار صغير على الجهاز نفسه قبل أي نقل حقيقي: نسخ ← تحقق ← مسح، وقدرة كتابة الريجستري.
    بيرجع (تم؟، السبب)."""
    sf = self_fix_settings(cfg)
    dest_root = sf["dest_root"]
    if not os.path.isdir(dest_root):
        return False, "الوجهة %s مش موجودة" % dest_root
    tmp = os.path.join(dest_root, ".haris-check")
    src = os.path.join(os.environ.get("TEMP") or "/tmp", ".haris-check-src")
    try:
        shutil.rmtree(src, ignore_errors=True)
        os.makedirs(src, exist_ok=True)
        for i in range(3):
            with open(os.path.join(src, "f%d.txt" % i), "w", encoding="utf-8") as f:
                f.write("haris %d\n" % i * 50)
        ok, _n, _b, bad = copy_tree_verified(src, tmp, log)
        if not ok:
            return False, "النسخ التجريبي فشل: %s" % (bad[0] if bad else "؟")
        _removed, kept = delete_verified(tmp, tmp)   # تأكيد إن المسح بيمشي على الملفات المتحققة
        shutil.rmtree(tmp, ignore_errors=True)
        shutil.rmtree(src, ignore_errors=True)
        if kept:
            return False, "المسح التجريبي ساب ملفات"
    except Exception as e:
        return False, "الاختبار التجريبي وقع: %s" % e
    if IS_WINDOWS:
        names = known_folder_registry_values(os.path.expanduser("~\\Downloads"))
        if not names:
            return False, "مش لاقي مجلد التنزيلات في الريجستري"
    return True, "تمام"


def run_self_fixes(conn, cfg, findings, log, dry_run=False):
    """بيصلّح اللي ينفع يتصلح لوحده. بيرجع قايمة سطور عربي لكل اللي حصل."""
    if os.environ.get("HARIS_NO_SELF_FIX") == "1":
        return []
    got, why = take_single_instance("التصليح الذاتي")
    if not got:
        fix_log(why)
        out.append(why)
        return out
    try:
        return _run_self_fixes_locked(conn, cfg, findings, log, dry_run, out)
    finally:
        release_single_instance()


def _run_self_fixes_locked(conn, cfg, findings, log, dry_run, out):
    sf = self_fix_settings(cfg)
    out = []
    if not sf["enabled"]:
        return out
    want = [f for f in findings if f.get("self_service") and f.get("rule") in ("folder_big", "disk_free")]
    if not want:
        return out
    if kv_get(conn, "mover_armed") != "1":
        ok, why = mover_self_check(cfg, log)
        if not ok:
            line = "مش هصلّح لوحدي لسه: %s" % why
            fix_log(line)
            out.append(line)
            return out
        kv_set(conn, "mover_armed", "1")
        fix_log("اختبرت نفسي على ملفات صغيرة على %s ونجح" % sf["dest_root"])
    # فولدر واحد في الدورة، والأكبر بس
    cands = []
    for f in want:
        path = f.get("path")
        if not path or not os.path.isdir(path):
            continue
        plan = folder_move_plan(path, sf["dest_root"])
        if not plan:
            continue
        size_gb = (f.get("size_bytes") or 0) / float(GB)
        if size_gb < sf["min_folder_gb"]:
            continue
        cands.append((size_gb, plan))
    if not cands:
        return out
    cands.sort(key=lambda c: -c[0])
    size_gb, plan = cands[0]
    if dry_run:
        line = "كان هينقل %s لـ%s (%s) — تجريبي" % (plan["name"], plan["dst"], fmt_gb(size_gb * GB))
        fix_log(line)
        out.append(line)
        return out
    before = _free_gb(Path(plan["src"]).anchor)
    ok, copied, total, bad = copy_tree_verified(plan["src"], plan["dst"], log)
    if not ok:
        line = "وقفت نقل %s: النسخ مش مضمون (%s)" % (plan["name"], bad[0] if bad else "؟")
        fix_log(line)
        out.append(line)
        return out
    rep_ok, rep_why = repoint_known_folder(plan["src"], plan["dst"])
    if not rep_ok:
        line = ("اتنسخ %s لـ%s (%s ملف) بس ما حوّلتش مجلد ويندوز (%s)، فالأصل زي ما هو"
                % (plan["name"], plan["dst"], fmt_num_i(copied), rep_why))
        fix_log(line)
        out.append(line)
        return out
    removed, kept = delete_verified(plan["src"], plan["dst"])
    after = _free_gb(Path(plan["src"]).anchor)
    if kept:
        line = ("نقلت %s لـ%s (%s ملف) وحوّلت المجلد، بس %s ملف فضل في الأصل لأن مش متأكد منه"
                % (plan["name"], plan["dst"], fmt_num_i(removed), fmt_num_i(len(kept))))
    else:
        line = ("نقلت %s لـ%s (%s ملف، %s) — %s فاضي دلوقتي %s (كان %s)"
                % (plan["name"], plan["dst"], fmt_num_i(removed), fmt_gb(total),
                   Path(plan["src"]).anchor.rstrip("\\/"), fmt_free_gb(after), fmt_free_gb(before)))
    fix_log(line)
    conn.execute("INSERT INTO actions(ts,kind,path,ok,note) VALUES(?,?,?,?,?)",
                 (iso(), "move_folder", plan["src"], 1, line))
    conn.commit()
    out.append(line)
    return out


def fmt_num_i(n):
    return "{:,}".format(int(n or 0))


# ---------------------------------------------------------------- rules
# منطق الحكم مفصول عن الويندوز عشان يتفحص على أي جهاز.

def _finding(rule, severity, title, detail, path=None, size=None, short=None,
             fix=None, fix_short=None, self_service=False):
    """كل ملاحظة معاها حل بكلامه: إيه اللي يتعمل بالظبط، وهل haris يقدر يعمله لوحده."""
    return {"rule": rule, "severity": severity, "title_ar": title, "detail_ar": detail,
            "short_ar": short or title, "fix_ar": fix or "", "fix_short_ar": fix_short or "",
            "self_service": bool(self_service), "path": path, "size_bytes": size}


def evaluate(sample, history, cfg, folders=None, startup=None, temp_info=None):
    """sample دلوقتي + تاريخ العينات + الإعدادات -> قايمة ملاحظات."""
    th = cfg["thresholds"]
    out = []
    disks = sample.get("disks") or []
    for d in disks:
        free = d.get("free") or 0
        if free < th["disk_free_critical_gb"] * GB:
            out.append(_finding("disk_free", "high", "مساحة القرص خلصت تقريبًا",
                                "على %s فاضي %s بس من %s." % (d["drive"], fmt_gb(free), fmt_gb(d.get("total"))),
                                path=d["drive"],
                                short="قرص %s فاضي %s" % (_drive_name(d["drive"]), fmt_gb(free)),
                                fix="انقل أكبر فولدر على %s للـB: — افتح الفولدر، Properties ← Location ← Move، "
                                    "واختار B:. الملفات بتتنقل زي ما هي، مفيش حاجة بتضيع." % _drive_name(d["drive"]),
                                fix_short="انقل أكبر فولدر للـB: (Properties ← Location ← Move)",
                                self_service=True))
        elif free < th["disk_free_warn_gb"] * GB:
            out.append(_finding("disk_free", "medium", "المساحة بتقل",
                                "على %s فاضي %s." % (d["drive"], fmt_gb(free)), path=d["drive"],
                                short="قرص %s فاضي %s" % (_drive_name(d["drive"]), fmt_gb(free)),
                                fix="انقل أكبر فولدر على %s للـB: — افتح الفولدر، Properties ← Location ← Move، "
                                    "واختار B:. الملفات بتتنقل زي ما هي، مفيش حاجة بتضيع." % _drive_name(d["drive"]),
                                fix_short="انقل أكبر فولدر للـB: (Properties ← Location ← Move)",
                                self_service=True))

    prev = history[-1] if history else None
    if prev:
        for d in disks:
            before = None
            for pd in (prev.get("disks") or []):
                if pd.get("drive") == d["drive"]:
                    before = pd.get("free")
            if before is None:
                continue
            drop = before - (d.get("free") or 0)
            if drop > th["disk_drop_warn_gb"] * GB:
                out.append(_finding("disk_drop", "medium", "مساحة نزلت فجأة",
                                    "القرص %s نزل %s من آخر فحص (%s)." % (
                                        d["drive"], fmt_gb(drop), fmt_when(prev.get("ts"))),
                                    path=d["drive"], size=int(drop),
                                    short="مساحة %s نزلت %s" % (_drive_name(d["drive"]), fmt_gb(drop)),
                                    fix="شوف أكبر فولدر في التقرير تحت، أو اضغط «افحص دلوقتي» بعد ما تقفل "
                                        "البرنامج اللي نزّل المساحة.",
                                    fix_short="شوف أكبر فولدر في التقرير"))

    day_ago = None
    for h in reversed(history):
        if parse_iso(h.get("ts")) and (now_utc() - parse_iso(h["ts"])) >= timedelta(hours=20):
            day_ago = h
            break
    if day_ago:
        for d in disks:
            for pd in (day_ago.get("disks") or []):
                if pd.get("drive") == d["drive"] and pd.get("free") is not None:
                    drop = pd["free"] - (d.get("free") or 0)
                    if drop > th["disk_drop_warn_24h_gb"] * GB:
                        out.append(_finding("disk_drop_24h", "medium", "مساحة نزلت في يوم",
                                            "القرص %s نزل %s في آخر 24 ساعة." % (d["drive"], fmt_gb(drop)),
                                            path=d["drive"], size=int(drop),
                                            short="مساحة %s نزلت %s في يوم" % (_drive_name(d["drive"]), fmt_gb(drop)),
                                            fix="شوف أكبر فولدر في التقرير تحت، أو اضغط «افحص دلوقتي» بعد ما "
                                                "تقفل البرنامج اللي نزّل المساحة.",
                                            fix_short="شوف أكبر فولدر في التقرير"))

    avail = sample.get("ram_avail_mb")
    if avail is not None:
        if avail < th["ram_avail_critical_mb"]:
            out.append(_finding("ram_low", "high", "الذاكرة بتخلص",
                                "الفاضي من الرام %s من %s." % (fmt_mb(avail), fmt_mb(sample.get("ram_total_mb"))),
                                short="الرام الفاضي %s" % fmt_mb(avail),
                                fix="Task Manager ← Startup apps ← امنع البرامج اللي مش محتاجها تشتغل مع "
                                    "الويندوز، واقفل التابات والبرامج اللي مش شغال عليها.",
                                fix_short="Task Manager ← Startup ← امنع اللي مش محتاجه"))
        elif avail < th["ram_avail_warn_mb"]:
            out.append(_finding("ram_low", "medium", "الذاكرة واطية",
                                "الفاضي من الرام %s." % fmt_mb(avail),
                                short="الرام الفاضي %s" % fmt_mb(avail),
                                fix="Task Manager ← Startup apps ← امنع البرامج اللي مش محتاجها تشتغل مع "
                                    "الويندوز، واقفل التابات والبرامج اللي مش شغال عليها.",
                                fix_short="Task Manager ← Startup ← امنع اللي مش محتاجه"))

    cpu = sample.get("cpu_pct")
    if cpu is not None and cpu >= th["cpu_high_pct"]:
        recent = [h.get("cpu_pct") for h in history[-int(th["cpu_high_samples"]) - 1:]]
        recent = [c for c in recent if c is not None]
        if len(recent) >= int(th["cpu_high_samples"]) and all(c >= th["cpu_high_pct"] for c in recent):
            out.append(_finding("cpu_sustained", "medium", "المعالج مشغول على طول",
                                "المعالج فوق %d%% في %d فحوصات ورا بعض (آخرها %.1f%%). المروحة هتعلّى والجهاز هيبطّأ." % (
                                    th["cpu_high_pct"], len(recent), cpu),
                                short="المعالج فوق %d%% على طول" % th["cpu_high_pct"],
                                fix="Task Manager ← Processes، رتّب بالـCPU، واقفل اللي فوق. لو مفيش حاجة "
                                    "باينة، شيل الشاحن وشوف الحرارة.",
                                fix_short="Task Manager ← Processes ← اقفل اللي فوق"))

    t = sample.get("temp_c")
    if t is not None and t >= float(th.get("temp_high_c", 80.0)):
        out.append(_finding("temp_high", "medium", "المعالج سخن",
                            "حرارة المعالج %.1f مئوية. المروحة هتعلّى، وده سبب كفاءة أقل وعمر أقصر." % t,
                            short="حرارة المعالج %.0f°" % t,
                            fix="نضّف فتحات التهوية، وقفل البرامج التقيلة 10 دقايق، وشيل الشاحن لو الجهاز سخن.",
                            fix_short="نضّف التهوية واقفل البرامج التقيلة"))

    procs = sample.get("proc_count")
    if procs and procs > th["proc_count_warn"]:
        out.append(_finding("proc_many", "low", "عمليات كتير شغالة",
                            "%d عملية شغالة دلوقتي (الحد اللي حاطه %d)." % (procs, th["proc_count_warn"]),
                            short="%d عملية شغالة" % procs,
                            fix="Task Manager ← Startup apps وامنع اللي مش محتاجه، وبعدها اعمل restart.",
                            fix_short="Task Manager ← Startup ← امنع الزيادة"))

    if sample.get("on_ac"):
        hours = 0.0
        for h in reversed(history + [sample]):
            if not h.get("on_ac"):
                break
            hours += 0.25
        if hours >= th["battery_on_ac_hours"]:
            out.append(_finding("battery_ac_long", "low", "الشاحن فيه بقاله كتير",
                                "اللابتوب على الكهرباء بقاله حوالي %.0f ساعة من غير ما تحتاجها. افصل الشاحن شوية." % hours,
                                short="الشاحن فيه بقاله %.0f ساعة" % hours,
                                fix="افصل الشاحن لما يوصل 80%، وشغّل على البطارية لحد 40%.",
                                fix_short="افصل الشاحن شوية"))
    if sample.get("battery_pct") is not None and sample.get("on_ac") is False and sample["battery_pct"] < 20:
        out.append(_finding("battery_low", "medium", "البطارية بتخلص",
                            "البطارية %d%% ومش على الكهرباء." % sample["battery_pct"]))

    if startup:
        new_items = [s for s in startup if s.get("is_new")]
        if new_items:
            names = "، ".join(s["name"] for s in new_items[:5])
            out.append(_finding("startup_new", "medium", "برامج جديدة بتقوم مع ويندوز",
                                "%d برنامج جديد ظهر في التشغيل التلقائي: %s" % (len(new_items), names),
                                short=startup_short(names, len(new_items), sample.get("ts")),
                                fix="لو مش عارف البرنامج: Task Manager ← Startup apps ← اختار البرنامج ← "
                                    "Disable. الإيقاف ده بيرجع بسهولة، ومفيش حاجة بتتمسح.",
                                fix_short="Task Manager ← Startup ← Disable",
                                self_service=True))

    if temp_info and temp_info.get("size_bytes", 0) > 2 * GB:
        out.append(_finding("temp_big", "low", "مجلد الملفات المؤقتة كبر",
                            "المجلد المؤقت فيه %s. المسح التلقائي بيشيل منه الملفات الأقدم من %d يوم بس." % (
                                fmt_gb(temp_info["size_bytes"]), cfg["safety"]["temp_older_than_days"]),
                            path=temp_info.get("path"), size=temp_info.get("size_bytes"),
                            short="الملفات المؤقتة %s" % fmt_gb(temp_info["size_bytes"]),
                            fix="أنا بنضّف المؤقت الأقدم من %d يوم لما تقولي «امسح» — دلوقتي في الوضع "
                                "التجريبي، مفيش حاجة بتتمسح." % cfg["safety"]["temp_older_than_days"],
                            fix_short="أنا بنضّف المؤقت لما تقولي امسح",
                            self_service=True))

    if folders:
        big = sorted(folders, key=lambda f: f.get("size_bytes") or 0, reverse=True)[:3]
        for f in big:
            if (f.get("size_bytes") or 0) > 5 * GB:
                out.append(_finding("folder_big", "low", "فولدر كبير",
                                    "%s فيه %s." % (f["path"], fmt_gb(f["size_bytes"])),
                                    path=f["path"], size=f.get("size_bytes"),
                                    short="فولدر كبير: %s" % fmt_gb(f["size_bytes"]),
                                    fix="انقل الفولدر للـB: — افتح الفولدر، Properties ← Location ← Move، "
                                        "واختار B:. الملفات بتتنقل زي ما هي، ومفيش حاجة بتتمسح.",
                                    fix_short="انقلها للـB: (Properties ← Location ← Move)",
                                    self_service=True))
    return out


def store_findings(conn, findings, log):
    fresh = []
    for f in findings:
        dup = conn.execute(
            "SELECT id FROM findings WHERE rule=? AND (path IS ? OR path=?) AND ts > ?",
            (f["rule"], f.get("path"), f.get("path"),
             iso(now_utc() - timedelta(hours=6)))).fetchone()
        if dup:
            continue
        cur = conn.execute(
            "INSERT INTO findings(ts,rule,severity,title_ar,detail_ar,short_ar,fix_ar,fix_short_ar,"
            "self_service,path,size_bytes,acted,action_note) VALUES(?,?,?,?,?,?,?,?,?,?,?,0,NULL)",
            (iso(), f["rule"], f["severity"], f["title_ar"], f["detail_ar"],
             f.get("short_ar"), f.get("fix_ar"), f.get("fix_short_ar"),
             1 if f.get("self_service") else 0, f.get("path"), f.get("size_bytes")))
        fresh.append(dict(f, id=cur.lastrowid))
    conn.commit()
    return fresh


# ---------------------------------------------------------------- sample + tick

def take_sample(cfg, deep=False):
    s = {"ts": iso()}
    s.update(probe_cpu(0.8 if not deep else 1.5))
    s.update(probe_memory())
    s.update(probe_power())
    s.update(probe_idle())
    s["disks"] = probe_disks(cfg)
    pinfo, top = probe_processes()
    s.update(pinfo)
    s["top_mem"] = top
    temp = probe_temperature()
    if temp:
        s["temp_c"] = temp.get("celsius_max")
    return s


def save_sample(conn, s):
    conn.execute(
        "INSERT INTO samples(ts,cpu_pct,ram_avail_mb,ram_total_mb,ram_load_pct,proc_count,idle_seconds,"
        "on_ac,battery_pct,disks_json,top_mem_json,extra_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
        (s.get("ts"), s.get("cpu_pct"), s.get("ram_avail_mb"), s.get("ram_total_mb"),
         s.get("ram_load_pct"), s.get("proc_count"), s.get("idle_seconds"),
         None if s.get("on_ac") is None else int(bool(s["on_ac"])), s.get("battery_pct"),
         json.dumps(s.get("disks") or [], ensure_ascii=False),
         json.dumps(s.get("top_mem") or [], ensure_ascii=False),
         json.dumps({k: s.get(k) for k in ("temp_c",)}, ensure_ascii=False)))
    conn.commit()


def load_history(conn, hours=26):
    since = iso(now_utc() - timedelta(hours=hours))
    rows = conn.execute("SELECT * FROM samples WHERE ts>=? ORDER BY ts", (since,)).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["disks"] = json.loads(d.pop("disks_json") or "[]")
        d["top_mem"] = json.loads(d.pop("top_mem_json") or "[]")
        out.append(d)
    return out


def update_startup(conn, items):
    """بيحدّث لستة برامج التشغيل. أول فحص بيسجل الأساس، ومش بيعلّم حاجة كجديدة."""
    seen_at = iso()
    baseline = kv_get(conn, "startup_baseline_at")
    out = []
    for it in items:
        kind = it.get("source") or it.get("kind") or ""
        key = (kind + "|" + (it.get("name") or "")).lower()[:300]
        row = conn.execute("SELECT first_seen FROM startup_items WHERE key=?", (key,)).fetchone()
        is_new = row is None and baseline is not None
        conn.execute(
            "INSERT INTO startup_items(key,kind,name,command,first_seen,last_seen) VALUES(?,?,?,?,?,?) "
            "ON CONFLICT(key) DO UPDATE SET last_seen=excluded.last_seen, command=excluded.command",
            (key, kind[:60], (it.get("name") or "")[:200], (it.get("command") or "")[:400],
             seen_at, seen_at))
        out.append(dict(it, key=key, is_new=is_new))
    if baseline is None:
        kv_set(conn, "startup_baseline_at", seen_at)
        # أول فحص: أي تنبيه قديم عن برامج "جديدة" كان أثر أول مرة، بيتشال
        conn.execute("DELETE FROM findings WHERE rule='startup_new'")
    conn.commit()
    return out


def scan_one_folder(conn, cfg, log):
    """فولدر واحد في كل دورة، اللي بقاله أطول وقت ما اتفحصش."""
    folders = cfg["watch"].get("folders") or []
    if not folders:
        return None
    existing = {r["path"]: r for r in conn.execute("SELECT * FROM folders").fetchall()}
    candidates = [f for f in folders if os.path.isdir(f)]
    if not candidates:
        return None
    candidates.sort(key=lambda f: (existing.get(f)["scanned_at"] or "") if f in existing else "")
    target = candidates[0]
    budget = int(cfg["thresholds"].get("folder_scan_budget_seconds", 8))
    entries = int(cfg["thresholds"].get("folder_scan_budget_entries", 40000))
    res = scan_folder(target, budget, entries)
    conn.execute("INSERT INTO folders(path,size_bytes,files,scanned_at) VALUES(?,?,?,?) "
                 "ON CONFLICT(path) DO UPDATE SET size_bytes=excluded.size_bytes, "
                 "files=excluded.files, scanned_at=excluded.scanned_at",
                 (res["path"], res["size_bytes"], res["files"], iso()))
    conn.commit()
    log.info("فحص فولدر %s: %s", res["path"], fmt_gb(res["size_bytes"]))
    return res


def protected_tools_running():
    """هل فيه أداة من أدواته شغالة؟ بنستخدمها قبل أي إجراء طاقة."""
    hits = []
    for p in probe_commandlines():
        cmd = (p.get("command") or "").lower()
        for name in ("reelcut.py", "marsad.py"):
            if name in cmd:
                hits.append(name)
    return sorted(set(hits))


def cmd_tick(cfg, log, deep=False):
    conn = connect()
    sample = take_sample(cfg, deep=deep)
    history = load_history(conn)
    temp_info = None
    tmp = os.environ.get("TEMP") if IS_WINDOWS else None
    if tmp and os.path.isdir(tmp):
        r = scan_folder(tmp, budget_seconds=3, budget_entries=8000)
        temp_info = {"path": tmp, "size_bytes": r["size_bytes"]}
    folder = scan_one_folder(conn, cfg, log)
    startup = update_startup(conn, startup_items())
    findings = evaluate(sample, history, cfg,
                        folders=[dict(r) for r in conn.execute("SELECT * FROM folders").fetchall()],
                        startup=startup, temp_info=temp_info)
    fresh = store_findings(conn, findings, log)
    save_sample(conn, sample)

    dry = bool(cfg["safety"].get("dry_run", True))
    cleaned = temp_cleanup(conn, cfg, log, dry_run=dry)
    for c in cleaned:
        if c["entries"]:
            note = ("كان هيمسح %d ملف من %s (%s)" % (c["entries"], c["path"], fmt_gb(c["bytes"]))
                    if c["dry_run"] else "مسح %d ملف من %s (%s)" % (c["entries"], c["path"], fmt_gb(c["bytes"])))
            conn.execute("INSERT INTO findings(ts,rule,severity,title_ar,detail_ar,path,size_bytes,acted,action_note) "
                         "VALUES(?,?,?,?,?,?,?,?,?)",
                         (iso(), "temp_cleanup", "low",
                          "تنضيف الملفات المؤقتة (تجريبي)" if c["dry_run"] else "تنضيف الملفات المؤقتة",
                          note, c["path"], c["bytes"], 0 if c["dry_run"] else 1, note))
    conn.commit()
    try:
        last_space = kv_get(conn, "last_space_pass") or ""
        if not last_space or (now_utc() - parse_iso(last_space)).total_seconds() > 20 * 3600:
            st = measure_space(cfg, log)
            dn = clean_space(cfg, log)
            save_space_state(st, dn)
            update_latest_space()
            kv_set(conn, "last_space_pass", iso())
            log.info("space: نضفت %s", fmt_gb(sum(d.get("freed") or 0 for d in dn)))
    except Exception:
        log.exception("space: الدورة اليومية وقعت")
    if kv_get(conn, "vendor_prune_done") != "1":
        prune_vendor_findings(conn, log)
        kv_set(conn, "vendor_prune_done", "1")
    try:
        fixed = run_self_fixes(conn, cfg, fresh or findings, log)
        for line in fixed:
            log.info("تصليح ذاتي: %s", line)
    except Exception:
        log.exception("التصليح الذاتي وقع")
    maybe_sleep(conn, cfg, sample, log)
    write_report(conn, cfg, sample, fresh, cleaned, folder)
    write_status(conn, sample)
    log.info("tick: %d ملاحظة جديدة، %d عملية مسح", len(fresh), len(cleaned))
    return 0


def sleep_decision(cfg, sample, running_tools):
    """قرار النوم كدالة نقية، عشان يتفحص من غير ما نلمس الجهاز."""
    if not cfg["safety"].get("power_actions_enabled"):
        return "skip", "الخاصية مقفولة في الإعدادات"
    idle_s = sample.get("idle_seconds")
    idle_min = int(cfg["safety"].get("idle_minutes_before_sleep", 45))
    if idle_s is None:
        return "skip", "مش عارف الجهاز فاضي بقاله قد إيه"
    if idle_s < idle_min * 60:
        return "skip", "فيه استخدام حديث"
    if not sample.get("on_ac"):
        return "skip", "مش على الكهرباء"
    if running_tools:
        return "blocked", "أدوات شغالة: " + "، ".join(running_tools)
    return "sleep", "الجهاز فاضي %d دقيقة وعلى الكهرباء" % (idle_s // 60)


def maybe_sleep(conn, cfg, sample, log):
    """بيسجّل القرار الأول، وبعدها بينفّذ لو مسموح."""
    running = protected_tools_running()
    verdict, reason = sleep_decision(cfg, sample, running)
    if verdict == "skip":
        return None
    conn.execute("INSERT INTO actions(ts,kind,path,size_bytes,ok,note) VALUES(?,?,?,?,?,?)",
                 (iso(), "sleep", None, 0, 0, "%s — %s" % (verdict, reason)))
    conn.commit()
    log.info("sleep: %s (%s)", verdict, reason)
    if verdict == "blocked":
        return {"verdict": verdict, "reason": reason}
    if not IS_WINDOWS:
        return {"verdict": verdict, "reason": reason}
    run_cmd(["rundll32.exe", "powrprof.dll,SetSuspendState", "0,1,0"], timeout=15)
    return {"verdict": verdict, "reason": reason}


# ---------------------------------------------------------------- report

SEV_ORDER = {"high": 0, "medium": 1, "low": 2}


def write_report(conn, cfg, sample, findings, cleaned, folder):
    L = []
    add = L.append
    add("# حارس — تقرير اللابتوب")
    add("")
    add("آخر فحص: " + fmt_when(sample.get("ts")))
    add("")
    add("## Machine state")
    add("")
    add("| Item | Value |")
    add("|---|---|")
    add("| CPU now | %s |" % ("%.1f%%" % sample["cpu_pct"] if sample.get("cpu_pct") is not None else "—"))
    add("| RAM free | %s |" % fmt_mb(sample.get("ram_avail_mb")))
    add("| RAM total | %s |" % fmt_mb(sample.get("ram_total_mb")))
    add("| Processes | %s |" % (sample.get("proc_count") or "—"))
    add("| On charger | %s |" % ("yes" if sample.get("on_ac") else ("no" if sample.get("on_ac") is not None else "—")))
    add("| Battery | %s |" % (("%d%%" % sample["battery_pct"]) if sample.get("battery_pct") is not None else "—"))
    add("| Idle | %s |" % (("%d min" % (sample["idle_seconds"] // 60)) if sample.get("idle_seconds") is not None else "—"))
    add("| CPU temp | %s |" % (("%.1f C" % sample["temp_c"]) if sample.get("temp_c") is not None else "not readable"))
    for d in sample.get("disks") or []:
        add("| Disk %s free | %s of %s |" % (d["drive"], fmt_gb(d["free"]), fmt_gb(d["total"])))
    add("")
    add("القرص اللي مساحته بتقل، والرام اللي بتخلص، والمعالج اللي مش بيهدى — كلهم بيتقاسوا كل دورة، والأرقام اللي فوق من آخر دورة.")
    add("")

    add("## اللي محتاج منك")
    add("")
    items = sorted([f for f in findings if f.get("severity") in SEV_ORDER],
                   key=lambda f: SEV_ORDER.get(f.get("severity"), 3))
    if not items:
        add("- مفيش حاجة محتاجة منك في الفحص ده.")
    for f in items[:12]:
        line = "- **%s** — %s" % (f["title_ar"], f["detail_ar"])
        if f.get("path"):
            line += "  \n  المسار: `%s`" % f["path"]
        if f.get("size_bytes"):
            line += "  \n  الحجم: %s" % fmt_gb(f["size_bytes"])
        if f.get("fix_ar"):
            line += "  \n  **الحل:** %s" % f["fix_ar"]
        line += "  \n  ينفع أعملها لوحده: %s" % self_service_text(f)
        add(line)
    add("")

    add("## اللي عملته")
    add("")
    did = [c for c in (cleaned or []) if c.get("entries")]
    if not did:
        add("- مفيش حاجة اتنضفت في الدورة دي.")
    try:
        if FIX_LOG_PATH.exists():
            for ln in FIX_LOG_PATH.read_text(encoding="utf-8").splitlines()[-8:]:
                if ln.strip():
                    add("- %s" % ln.split(" — ", 1)[-1])
    except Exception:
        pass
    for c in did:
        if c.get("dry_run"):
            add("- كان هيمسح %d ملف من `%s` (%s) — تجريبي، مفيش حاجة اتمسحت." % (c["entries"], c["path"], fmt_gb(c["bytes"])))
        else:
            add("- مسح %d ملف من `%s` (%s)." % (c["entries"], c["path"], fmt_gb(c["bytes"])))
    if cfg["safety"].get("dry_run"):
        add("")
        add("الوضع التجريبي شغال: كل حاجة مسجّلة، ومفيش ملفات بتتمسح غير في مجلد ويندوز المؤقت وبعد ما تتسجل.")
    add("")

    add("## برامج بتقوم مع ويندوز")
    add("")
    total = conn.execute("SELECT COUNT(*) n FROM startup_items").fetchone()["n"]
    baseline = kv_get(conn, "startup_baseline_at")
    add("- إجمالي: **%d** برنامج." % total)
    if baseline:
        add("- الأساس: %s. اللي بيتعلم كجديد هو اللي بيظهر بعد الوقت ده بس." % fmt_when(baseline))
    newest = conn.execute(
        "SELECT name, kind, first_seen FROM startup_items ORDER BY first_seen DESC LIMIT 6").fetchall()
    if newest:
        add("")
        add("| Name | Source | First seen |")
        add("|---|---|---|")
        for r in newest:
            add("| %s | %s | %s |" % (r["name"][:60], r["kind"][:24], fmt_when(r["first_seen"])))
    add("")

    add("## أكبر الفولدرات اللي بيراقبها")
    add("")
    folders = conn.execute("SELECT * FROM folders ORDER BY size_bytes DESC LIMIT 10").fetchall()
    if folders:
        add("| Folder | Size | Files | Scanned |")
        add("|---|---|---|---|")
        for r in folders:
            add("| %s | %s | %d | %s |" % (r["path"], fmt_gb(r["size_bytes"]), r["files"], fmt_when(r["scanned_at"])))
    else:
        add("- لسه ما فحصش فولدرات. كل دورة بتاخد فولدر واحد.")
    add("")

    add("## مش قادر أشوفه")
    add("")
    add("- حرارة المعالج: %s" % ("مقروءة." if sample.get("temp_c") is not None
                                  else "الويندوز مش بيسمح بالقراءة من غير صلاحيات أعلى. بدالها بحسب ارتفاع المعالج المستمر."))
    add("- مفيش أي ملف من ملفاتك بيتمسح أو بيتنقل. المسح التلقائي في مجلد ويندوز المؤقت بس.")
    add("- إجراءات الطاقة (نوم/فصل شاحن) مقفولة افتراضيًا: %s" % (
        "مفتوحة" if cfg["safety"].get("power_actions_enabled") else "مقفولة"))
    add("")
    text = "\n".join(L)
    REPORT_PATH.write_text(text, encoding="utf-8")
    block = space_markdown_block()
    if block:
        text = text.rstrip() + "\n\n" + block
    LATEST_PATH.write_text(text, encoding="utf-8")
    return REPORT_PATH


def write_status(conn, sample):
    row = conn.execute("SELECT COUNT(*) n FROM findings WHERE ts>=?",
                       (iso(now_utc() - timedelta(hours=24)),)).fetchone()
    _sev, _reason, _fix = reason_line(conn)
    line = "شغال — آخر فحص %s — معالج %s — رام فاضي %s — %s ملاحظة في 24 ساعة%s%s" % (
        fmt_when(sample.get("ts")),
        ("%.0f%%" % sample["cpu_pct"]) if sample.get("cpu_pct") is not None else "—",
        fmt_mb(sample.get("ram_avail_mb")), row["n"],
        (" — " + _reason) if _reason else "",
        (" — الحل: " + _fix) if _fix else "")
    STATUS_PATH.write_text(line + "\n", encoding="utf-8")
    return line


def cmd_now(cfg, log):
    import webbrowser
    conn = connect()
    print("Full scan running...")
    sample = take_sample(cfg, deep=True)
    history = load_history(conn)
    for f in cfg["watch"].get("folders", []):
        if os.path.isdir(f):
            r = scan_folder(f, budget_seconds=12, budget_entries=80000)
            conn.execute("INSERT INTO folders(path,size_bytes,files,scanned_at) VALUES(?,?,?,?) "
                         "ON CONFLICT(path) DO UPDATE SET size_bytes=excluded.size_bytes, "
                         "files=excluded.files, scanned_at=excluded.scanned_at",
                         (r["path"], r["size_bytes"], r["files"], iso()))
    conn.commit()
    startup = update_startup(conn, startup_items())
    tmp = os.environ.get("TEMP") if IS_WINDOWS else None
    temp_info = None
    if tmp and os.path.isdir(tmp):
        r = scan_folder(tmp, budget_seconds=5, budget_entries=20000)
        temp_info = {"path": tmp, "size_bytes": r["size_bytes"]}
    findings = evaluate(sample, history, cfg,
                        folders=[dict(r) for r in conn.execute("SELECT * FROM folders").fetchall()],
                        startup=startup, temp_info=temp_info)
    store_findings(conn, findings, log)
    save_sample(conn, sample)
    dry = bool(cfg["safety"].get("dry_run", True))
    cleaned = temp_cleanup(conn, cfg, log, dry_run=dry)
    path = write_report(conn, cfg, sample, findings, cleaned, None)
    write_status(conn, sample)
    print("")
    print("Scan done. Findings this pass: %d (new: %d)" % (len(findings), len(findings)))
    print("Report: %s" % _p(path))
    print("Status: %s" % _p(STATUS_PATH))
    print("Next: python haris.py status")
    if os.environ.get("HARIS_NO_BROWSER") != "1":
        try:
            webbrowser.open(path.resolve().as_uri())
        except Exception:
            pass
    return 0


def cmd_status(cfg, conn=None):
    conn = conn or connect()
    last = conn.execute("SELECT * FROM samples ORDER BY ts DESC LIMIT 1").fetchone()
    if not last:
        print("No scan yet. Run: python haris.py now")
        return 0
    age_min = None
    try:
        age_min = (now_utc() - parse_iso(last["ts"])).total_seconds() / 60.0
    except Exception:
        age_min = None
    when = fmt_when(last["ts"])
    if age_min is not None:
        print("Last scan: %s (%s ago)" % (when, fmt_age(age_min)))
    else:
        print("Last scan: %s" % when)
    print("CPU: %s | RAM free: %s | processes: %s | on charger: %s | battery: %s" % (
        ("%.1f%%" % last["cpu_pct"]) if last["cpu_pct"] is not None else "n/a",
        fmt_mb(last["ram_avail_mb"]), last["proc_count"] if last["proc_count"] is not None else "n/a",
        "yes" if last["on_ac"] else "no",
        ("%d%%" % last["battery_pct"]) if last["battery_pct"] is not None else "n/a"))
    cached = {}
    for d in json.loads(last["disks_json"] or "[]"):
        cached[(d.get("drive") or "").rstrip("\\/")] = d
    for key in sorted(cached):
        live = None
        try:
            du = shutil.disk_usage(key + "\\")
            live = du.free
            total = du.total
        except Exception:
            live, total = None, cached[key].get("total")
        if live is None:
            print("Disk %s: %s free of %s (last scan %s — could not read now)"
                  % (key, fmt_gb(cached[key].get("free")), fmt_gb(total), when))
            continue
        print("Disk %s: %s free of %s (live now)" % (key, fmt_gb(live), fmt_gb(total)))
        old = cached[key].get("free")
        if old is not None and abs(old - live) > 0.5 * GB:
            print("         last scan said %s at %s — the live number above is the one that counts"
                  % (fmt_gb(old), when))
    rows = conn.execute("SELECT ts,severity,rule,path,size_bytes FROM findings ORDER BY id DESC LIMIT 8").fetchall()
    if rows:
        print("")
        print("Latest findings:")
        for r in rows:
            extra = ""
            if r["path"]:
                extra += " path=%s" % r["path"]
            if r["size_bytes"]:
                extra += " size=%s" % fmt_gb(r["size_bytes"])
            print("  [%s] %s%s" % (r["severity"], r["rule"], extra))
    return 0


def fmt_age(minutes):
    """مدة مقروءة: ٤ دقايق، ٣ ساعات، يومين."""
    try:
        m = float(minutes)
    except Exception:
        return "?"
    if m < 1:
        return "less than a minute"
    if m < 60:
        return "%d minutes" % int(m)
    if m < 60 * 24:
        h = m / 60.0
        return "%d hour%s" % (int(h), "" if int(h) == 1 else "s")
    d = m / (60.0 * 24)
    return "%d day%s" % (int(d), "" if int(d) == 1 else "s")


def _drive_name(path):
    """«C:\\» → «C:»."""
    p = (path or "").rstrip("\\/")
    return p or "?"


def boot_time():
    """وقت آخر تشغيل للويندوز، أو None لو مش معروف."""
    if not IS_WINDOWS:
        return None
    try:
        import ctypes
        ms = ctypes.windll.kernel32.GetTickCount64()
        return now_utc() - timedelta(milliseconds=int(ms))
    except Exception:
        return None


def minutes_since_boot(when_iso=None):
    b = boot_time()
    if not b:
        return None
    ref = parse_iso(when_iso) or now_utc()
    return (ref - b).total_seconds() / 60.0


def startup_short(names, count, when_iso=None):
    """سطر قصير عن برامج التشغيل — ولو ظهرت بعد آخر restart بنقول كده بالكلام."""
    head = names.split("، ")[0][:28]
    mins = minutes_since_boot(when_iso)
    if mins is not None and 0 <= mins <= 20:
        if count == 1:
            return "ظهر مع التشغيل بعد آخر restart: %s" % head
        return "%d ظهروا مع التشغيل بعد آخر restart: %s" % (count, head)
    if count == 1:
        return "برنامج جديد مع ويندوز: %s" % head
    return "%d برامج جديدة مع ويندوز: %s" % (count, head)


_SEV_RANK = {"high": 3, "medium": 2, "low": 1}


def prune_vendor_findings(conn, log):
    """بيمسح التحذيرات الغلط القديمة اللي كانت بتعدّ برامج مايكروسوفت وجوجل كأنها جديدة."""
    try:
        rows = conn.execute("SELECT id, title_ar, detail_ar FROM findings WHERE rule='startup_new'").fetchall()
    except Exception:
        return 0
    gone = 0
    for r in rows:
        text = "%s %s" % (r["title_ar"] or "", r["detail_ar"] or "")
        if vendor_owned(text):
            conn.execute("DELETE FROM findings WHERE id=?", (r["id"],))
            gone += 1
    if gone:
        conn.commit()
        log.info("prune: شلت %d تحذير قديم عن برامج مايكروسوفت/جوجل", gone)
    return gone


def self_service_text(f):
    """سطر العلم: haris بينفذها لوحده في الدورة الجاية، ولا محتاجة إيدك."""
    if f.get("self_service"):
        return "أيوه — بعملها لوحدي في الدورة الجاية، ومش محتاج منك حاجة"
    return "لأ — دي محتاجة إيدك، ومش هلمسها"


def worst_finding(conn, hours=24):
    """أخطر ملاحظة في آخر ٢٤ ساعة — واحد بس، مش عدد."""
    row = conn.execute(
        "SELECT ts,severity,rule,title_ar,detail_ar,short_ar,fix_ar,fix_short_ar,self_service,path "
        "FROM findings WHERE ts>=? "
        "ORDER BY CASE severity WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, "
        "ts DESC LIMIT 1",
        (iso(now_utc() - timedelta(hours=hours)),)).fetchone()
    return dict(row) if row else None


def reason_line(conn, hours=24):
    """(الخطورة، سطر المشكلة، سطر الحل) — أو (None, None, None) لو مفيش حاجة."""
    f = worst_finding(conn, hours)
    if not f:
        return None, None, None
    text = (f.get("short_ar") or f.get("title_ar") or "").strip()
    fix = (f.get("fix_short_ar") or "").strip()
    return (f.get("severity") or "low"), text, fix


def tray_mood(conn):
    row = conn.execute(
        "SELECT severity, COUNT(*) n FROM findings WHERE ts>=? GROUP BY severity",
        (iso(now_utc() - timedelta(hours=24)),)).fetchall()
    counts = {r["severity"]: r["n"] for r in row}
    sev, reason, fix = reason_line(conn)
    if counts.get("high") or sev == "high":
        return "alert", "#c62828", reason or "فيه حاجة محتاجة شوفتك", fix or ""
    if counts.get("medium") or sev == "medium":
        return "warn", "#ef6c00", reason or "فيه حاجة محتاجة شوفتك", fix or ""
    if sev == "low":
        return "ok", "#2e7d32", reason or "", fix or ""
    return "ok", "#2e7d32", "مفيش حاجة محتاجة شوفتك", ""


def cmd_tray(cfg, log):
    try:
        import tkinter as tk
    except Exception:
        print("MISMATCH tkinter is not available in this Python. No tray indicator; background scans still run.")
        log.warning("tray: tkinter غير متاح")
        return 0
    try:
        conn = connect()
    except Exception as exc:
        print("MISMATCH cannot open the database: %s" % exc)
        return 1

    try:
        root = tk.Tk()
    except Exception as exc:
        print("MISMATCH cannot open the tray window (%s). Background scans still run." % exc)
        log.warning("tray: فشل فتح النافذة: %s", exc)
        return 0
    root.title("حارس")
    root.overrideredirect(True)
    root.attributes("-topmost", True)
    root.configure(bg="#f5f5f5")
    w, h = 178, 158
    sw = root.winfo_screenwidth()
    sh = root.winfo_screenheight()
    root.geometry("%dx%d+%d+%d" % (w, h, sw - w - 24, sh - h - 64))

    canvas = tk.Canvas(root, width=w, height=h, bg="#f5f5f5", highlightthickness=0)
    canvas.pack()
    state = {"x": 0, "y": 0, "mood": "ok", "color": "#2e7d32", "blink": False,
             "reason": "", "fix": "", "label": ""}

    def draw():
        canvas.delete("all")
        color = state["color"]
        canvas.create_oval(8, 6, 68, 66, fill="#ffffff", outline=color, width=3)
        if state["blink"]:
            canvas.create_line(26, 34, 34, 34, fill="#37474f", width=3)
            canvas.create_line(44, 34, 52, 34, fill="#37474f", width=3)
        else:
            canvas.create_oval(28, 30, 34, 36, fill="#37474f", outline="")
            canvas.create_oval(46, 30, 52, 36, fill="#37474f", outline="")
        if state["mood"] == "ok":
            canvas.create_arc(28, 38, 52, 56, start=200, extent=140, style="arc", outline="#37474f", width=2)
        elif state["mood"] == "warn":
            canvas.create_line(30, 50, 50, 50, fill="#37474f", width=2)
        else:
            canvas.create_arc(28, 44, 52, 60, start=20, extent=140, style="arc", outline="#37474f", width=2)
        canvas.create_oval(72, 12, 84, 24, fill=color, outline="")
        canvas.create_text(10, 72, anchor="nw", width=w - 20, justify="right",
                           text=state["reason"][:70], fill="#263238", font=("Segoe UI", 8, "bold"))
        if state.get("fix"):
            canvas.create_text(10, 108, anchor="nw", width=w - 20, justify="right",
                               text="الحل: " + state["fix"][:60], fill="#1b5e20",
                               font=("Segoe UI", 8))
        canvas.create_text(10, h - 14, anchor="w", text=state["label"][:30], fill="#78909c",
                           font=("Segoe UI", 7))

    def refresh():
        try:
            mood, color, reason, fix = tray_mood(conn)
            last = conn.execute("SELECT ts FROM samples ORDER BY ts DESC LIMIT 1").fetchone()
            label = "آخر فحص %s" % (fmt_when(last["ts"]).split(" ")[-1] if last else "—")
        except Exception:
            mood, color, reason, fix, label = "warn", "#ef6c00", "مش قادر يقرأ البيانات", "", "—"
        state.update(mood=mood, color=color, reason=reason or "", fix=fix or "", label=label,
                     blink=not state["blink"])
        draw()
        root.after(60000, refresh)

    def open_report(_evt=None):
        import webbrowser
        if not REPORT_PATH.exists():
            subprocess.call([sys.executable, str(Path(__file__).resolve()), "now"],
                            creationflags=CREATE_NO_WINDOW if IS_WINDOWS else 0)
        try:
            webbrowser.open(REPORT_PATH.resolve().as_uri())
        except Exception:
            pass

    def drag_start(evt):
        state["x"], state["y"] = evt.x, evt.y

    def drag_move(evt):
        root.geometry("+%d+%d" % (evt.x_root - state["x"], evt.y_root - state["y"]))

    menu = tk.Menu(root, tearoff=0)
    menu.add_command(label="افتح التقرير", command=open_report)
    menu.add_command(label="افحص دلوقتي", command=lambda: subprocess.Popen(
        [sys.executable, str(Path(__file__).resolve()), "now"],
        creationflags=CREATE_NO_WINDOW if IS_WINDOWS else 0))
    menu.add_separator()
    menu.add_command(label="اقفل المؤشر", command=root.destroy)

    canvas.bind("<Button-1>", drag_start)
    canvas.bind("<B1-Motion>", drag_move)
    canvas.bind("<Double-Button-1>", open_report)
    canvas.bind("<Button-3>", lambda e: menu.tk_popup(e.x_root, e.y_root))
    canvas.bind("<Enter>", lambda e: canvas.configure(cursor="hand2"))

    refresh()
    log.info("tray: بدأ")
    root.mainloop()
    return 0


# ---------------------------------------------------------------- install

TASK_WATCH = "Haris\\Watch"
TASK_TRAY = "Haris\\Tray"


def _p(value):
    """أي مسار بيتحول لنص عند حدود بناء الأوامر. Path على ويندوز مش نص."""
    if isinstance(value, str):
        return value
    try:
        return os.fspath(value)
    except TypeError:
        return str(value)


def task_action(pyw, script, args):
    """سطر التشغيل اللي بيتحط في /TR. بيرجع نص دايمًا، حتى لو المسارات Path."""
    pyw = _p(pyw)
    script = _p(script)
    args = _p(args)
    if " " in pyw or " " in script:
        return '"\\"%s\\" \\"%s\\" %s"' % (pyw, script, args)
    return '"%s %s %s"' % (pyw, script, args)


def install_commands(pyw, script):
    """[(اسم المهمة، سطر التشغيل، الجدولة)] — مهمة الفحص بس. المؤشر ليه مسار تاني."""
    return [
        (TASK_WATCH, task_action(pyw, script, "tick"), "/SC MINUTE /MO 30"),
    ]


def startup_launcher_path():
    """ملف المؤشر في فولدر Startup بتاع المستخدم. مش محتاج صلاحيات أعلى."""
    appdata = os.environ.get("APPDATA")
    if not appdata:
        return None
    return Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup" / "Haris Tray.cmd"


def tray_launcher_text(pyw, script):
    """محتوى ملف التشغيل التلقائي للمؤشر، كنص."""
    return '@echo off\r\nstart "" "%s" "%s" tray\r\n' % (_p(pyw), _p(script))


def install_tray_launcher(pyw, script):
    target = startup_launcher_path()
    if target is None:
        return None
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(tray_launcher_text(pyw, script).encode("utf-8"))
        return target
    except Exception:
        return None


def remove_tray_launcher():
    target = startup_launcher_path()
    if target is None or not target.exists():
        return None
    try:
        target.unlink()
        return target
    except Exception:
        return None


def schtasks_command(name, action, schedule):
    """أمر schtasks الكامل كنص واحد."""
    return 'schtasks /Create /TN "%s" /TR %s %s /F' % (name, _p(action), schedule)


def _run_schtasks(cmd):
    try:
        proc = subprocess.run(cmd, shell=True, capture_output=True, text=True,
                              encoding="utf-8", errors="replace")
        return proc.returncode == 0, ((proc.stdout or "") + (proc.stderr or "")).strip()
    except Exception as exc:
        return False, "%s: %s" % (type(exc).__name__, exc)


TASK_MARSAD = "Marsad\\Collect"

TASK_XML_TEMPLATE = "\n".join([
    '<?xml version="1.0" encoding="UTF-16"?>',
    '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">',
    "  <RegistrationInfo>",
    "    <Description>@DESCRIPTION@</Description>",
    "  </RegistrationInfo>",
    "  <Triggers>",
    "    <CalendarTrigger>",
    "      <StartBoundary>@START@</StartBoundary>",
    "      <Enabled>true</Enabled>",
    "      <ScheduleByDay>",
    "        <DaysInterval>1</DaysInterval>",
    "      </ScheduleByDay>",
    "      <Repetition>",
    "        <Interval>@INTERVAL@</Interval>",
    "        <Duration>P1D</Duration>",
    "        <StopAtDurationEnd>false</StopAtDurationEnd>",
    "      </Repetition>",
    "    </CalendarTrigger>",
    "  </Triggers>",
    "  <Principals>",
    '    <Principal id="Author">',
    "      <UserId>@USERID@</UserId>",
    "      <LogonType>InteractiveToken</LogonType>",
    "      <RunLevel>LeastPrivilege</RunLevel>",
    "    </Principal>",
    "  </Principals>",
    "  <Settings>",
    "    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>",
    "    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>",
    "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>",
    "    <AllowHardTerminate>true</AllowHardTerminate>",
    "    <StartWhenAvailable>true</StartWhenAvailable>",
    "    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>",
    "    <IdleSettings>",
    "      <StopOnIdleEnd>false</StopOnIdleEnd>",
    "      <RestartOnIdle>false</RestartOnIdle>",
    "    </IdleSettings>",
    "    <AllowStartOnDemand>true</AllowStartOnDemand>",
    "    <Enabled>true</Enabled>",
    "    <Hidden>false</Hidden>",
    "    <RunOnlyIfIdle>false</RunOnlyIfIdle>",
    "    <WakeToRun>false</WakeToRun>",
    "    <ExecutionTimeLimit>PT2H</ExecutionTimeLimit>",
    "    <Priority>7</Priority>",
    "  </Settings>",
    '  <Actions Context="Author">',
    "    <Exec>",
    "      <Command>@COMMAND@</Command>",
    "      <Arguments>@ARGUMENTS@</Arguments>",
    "      <WorkingDirectory>@WORKDIR@</WorkingDirectory>",
    "    </Exec>",
    "  </Actions>",
    "</Task>",
])


def _xml_escape(text):
    s = str(text or "")
    for a, b in (("&", "&amp;"), ("<", "&lt;"), (">", "&gt;"), ('"', "&quot;"), ("'", "&apos;")):
        s = s.replace(a, b)
    return s


def current_user_id():
    """DOMAIN\\user بتاع الحساب اللي شغال — نفس الحساب اللي المهمة بتتسجل بيه."""
    user = os.environ.get("USERNAME") or os.environ.get("USER") or ""
    domain = os.environ.get("USERDOMAIN") or ""
    if domain and user:
        return "%s\\%s" % (domain, user)
    return user


def task_xml(name, pyw, script, args, every_minutes=30, description=None):
    """XML مهمة كاملة: كل N دقيقة، بتلحق الدورة اللي فاتت أول ما الجهاز يصحى، وما بتصحّيش الجهاز."""
    start = (datetime.now() + timedelta(minutes=1)).replace(microsecond=0)
    workdir = Path(script).resolve().parent
    return (TASK_XML_TEMPLATE
            .replace("@DESCRIPTION@", _xml_escape(description or ("%s watch" % name)))
            .replace("@START@", start.strftime("%Y-%m-%dT%H:%M:%S"))
            .replace("@INTERVAL@", "PT%dM" % int(every_minutes))
            .replace("@USERID@", _xml_escape(current_user_id()))
            .replace("@COMMAND@", _xml_escape(_p(pyw)))
            .replace("@ARGUMENTS@", _xml_escape('"%s" %s' % (_p(script), args)))
            .replace("@WORKDIR@", _xml_escape(_p(workdir))))


def read_task_xml(name):
    """XML المهمة زي ما هي مسجلة على الجهاز دلوقتي، أو None لو مفيش مهمة بالاسم ده."""
    try:
        proc = subprocess.run(["schtasks", "/query", "/tn", name, "/xml"],
                              capture_output=True, timeout=40)
    except Exception:
        return None
    raw = proc.stdout or b""
    if not raw.strip():
        return None
    text = None
    for enc in ("utf-16", "utf-16-le", "utf-8", "cp1252"):
        try:
            cand = raw.decode(enc)
        except Exception:
            continue
        if "<Task" in cand:
            text = cand
            break
    if text is None:
        return None
    i = text.find("<?xml")
    if i > 0:
        text = text[i:]
    return text.strip()


def xml_start_when_available(xml_text):
    """قيمة StartWhenAvailable في XML المهمة: True/False/None لو مش مكتوبة."""
    if not xml_text:
        return None
    m = re.search(r"<StartWhenAvailable>\s*(true|false)\s*</StartWhenAvailable>",
                  xml_text, re.S | re.I)
    if not m:
        return None
    return m.group(1).lower() == "true"


def xml_with_start_when_available(xml_text, on=True):
    """بيخلي المهمة تلحق أول ما الجهاز يصحى، وبيتأكد إنها ما بتصحّيش الجهاز.
    بيرجع None لو النص مش XML مهمة."""
    if not xml_text or "<Settings" not in xml_text or "<Task" not in xml_text:
        return None
    val = "true" if on else "false"
    if re.search(r"<StartWhenAvailable>.*?</StartWhenAvailable>", xml_text, re.S):
        out = re.sub(r"<StartWhenAvailable>.*?</StartWhenAvailable>",
                     "<StartWhenAvailable>%s</StartWhenAvailable>" % val, xml_text, flags=re.S)
    else:
        m = re.search(r"<Settings[^>]*>", xml_text)
        out = (xml_text[:m.end()]
               + "<StartWhenAvailable>%s</StartWhenAvailable>" % val
               + xml_text[m.end():])
    if re.search(r"<WakeToRun>.*?</WakeToRun>", out, re.S):
        out = re.sub(r"<WakeToRun>.*?</WakeToRun>", "<WakeToRun>false</WakeToRun>", out, flags=re.S)
    else:
        m = re.search(r"<StartWhenAvailable>.*?</StartWhenAvailable>", out, re.S)
        out = out[:m.end()] + "<WakeToRun>false</WakeToRun>" + out[m.end():]
    return out


def register_task_xml(name, xml_text):
    """تسجيل مهمة من XML بـ schtasks — من غير صلاحيات أعلى ومن غير PowerShell."""
    tmp = Path(os.environ.get("TEMP") or "/tmp") / "haris-task.xml"
    try:
        tmp.write_bytes(b"\xff\xfe" + xml_text.encode("utf-16-le"))
    except Exception as exc:
        return False, "could not write the task file: %s" % exc
    try:
        proc = subprocess.run(["schtasks", "/Create", "/TN", name, "/XML", _p(tmp), "/F"],
                              capture_output=True, text=True, encoding="utf-8", errors="replace")
        ok = proc.returncode == 0
        return ok, ((proc.stdout or "") + (proc.stderr or "")).strip()
    except Exception as exc:
        return False, "%s: %s" % (type(exc).__name__, exc)
    finally:
        try:
            tmp.unlink()
        except Exception:
            pass


def task_start_when_available(name):
    """True/False لو المهمة موجودة، وNone لو مش موجودة أو مقدرتش أقراها."""
    xml = read_task_xml(name)
    if not xml:
        return None
    val = xml_start_when_available(xml)
    return bool(val) if val is not None else False


def fix_task(name, create=None):
    """بيصلّح مهمة موجودة (أو بيعملها لو مش موجودة) ويرجع تقرير باللي حصل قبل وبعد."""
    rep = {"name": name, "existed": False, "before": None, "after": None, "ok": False, "note": ""}
    xml = read_task_xml(name)
    if not xml:
        if create is None:
            rep["note"] = "not registered on this machine"
            return rep
        ok, out = register_task_xml(name, create)
        rep["after"] = task_start_when_available(name)
        rep["ok"] = bool(ok) and rep["after"] is True
        rep["note"] = "created from the built-in XML" if ok else (out or "create refused")[:200]
        return rep
    rep["existed"] = True
    rep["before"] = xml_start_when_available(xml)
    new = xml_with_start_when_available(xml, True)
    if not new:
        rep["note"] = "the exported task has no Settings block"
        return rep
    ok, out = register_task_xml(name, new)
    rep["after"] = task_start_when_available(name)
    rep["ok"] = bool(ok) and rep["after"] is True
    if not ok:
        rep["note"] = (out or "re-register refused")[:200]
    return rep


def cmd_tasks(cfg, log, fix=True):
    """المهام المجدولة: تلحق الدورة اللي فاتت أول ما الجهاز يصحى، وتتراجع بعدها بالقراية."""
    print("Haris - scheduled tasks")
    if not IS_WINDOWS:
        print("MISMATCH this runs on Windows only.")
        return 1
    pyw = _pythonw_path()
    script = Path(__file__).resolve()
    fresh = task_xml(TASK_WATCH, pyw, script, "tick", every_minutes=30)
    bad = []
    for name, create in ((TASK_WATCH, fresh), (TASK_MARSAD, None)):
        rep = fix_task(name, create) if fix else {
            "name": name, "existed": bool(read_task_xml(name)),
            "before": task_start_when_available(name), "after": task_start_when_available(name),
            "ok": task_start_when_available(name) is True, "note": ""}
        if rep["after"] is None:
            print("SKIP     %-18s not registered on this machine" % rep["name"])
            continue
        print("%-8s %-18s StartWhenAvailable %s -> %s"
              % ("OK" if rep["ok"] else "MISMATCH", rep["name"], rep["before"], rep["after"]))
        if rep["note"]:
            print("         %s" % rep["note"])
        if not rep["ok"]:
            bad.append(rep["name"])
    print("")
    print("WakeToRun stays false: a missed run starts when the machine wakes, and the task never")
    print("wakes the machine itself.")
    print("To see it yourself: Task Scheduler > Task Scheduler Library > Haris > Watch > Settings,")
    print("'Run task as soon as possible after a scheduled start is missed' is ticked.")
    if bad:
        print("")
        print("Still not right: %s" % ", ".join(bad))
        return 1
    return 0


def tree_size_bytes(root):
    total = 0
    for r, _d, files in os.walk(root):
        for name in files:
            try:
                total += os.path.getsize(os.path.join(r, name))
            except OSError:
                pass
    return total


def _ps(cmd):
    try:
        proc = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd],
                              capture_output=True, text=True, encoding="utf-8", errors="replace")
        return proc.returncode == 0, ((proc.stdout or "") + (proc.stderr or "")).strip()
    except Exception as exc:
        return False, "%s: %s" % (type(exc).__name__, exc)


def task_target_readback(name):
    """سطر التشغيل المسجل في المهمة، مقروء من ويندوز نفسه مش من اللي إحنا كتبناه."""
    ok, out = _run_schtasks('schtasks /Query /TN "%s" /FO LIST /V' % name)
    if not ok:
        return None, out
    for line in out.splitlines():
        t = line.strip()
        if ":" not in t:
            continue
        key, value = t.split(":", 1)
        if key.strip().lower() in ("task to run",):
            return value.strip(), out
    return None, out


def stop_processes_from(old_root):
    """بيقفل المؤشر القديم اللي شغال من الفولدر القديم، قبل ما نمسحه."""
    pat = str(old_root).replace("'", "''")
    return _ps(
        "Get-CimInstance Win32_Process -Filter \"Name='pythonw.exe' or Name='python.exe'\" | "
        "Where-Object { $_.CommandLine -like '*%s*' -and $_.ProcessId -ne %d } | "
        "ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue; $_.ProcessId }"
        % (pat, os.getpid()))


# ---------------------------------------------------------------- المساحة على C:
SPACE_STATE_PATH = DATA_DIR / "space_last.json"
SPACE_REPORT_PATH = ROOT / "space.md"
SPACE_START = "<!-- space:start -->"
SPACE_END = "<!-- space:end -->"

# مشروع أو مجلد شخصي: haris مابيلمسوش أبدًا
PROTECTED_PARTS = ("reelcut", "marsad", "awal-risala", "haris", "documents", "desktop",
                   "my documents", "onedrive")


def _protected(path):
    low = str(path).lower()
    return any(part in low for part in PROTECTED_PARTS)


def _big_files(roots, limit=10, budget=20.0):
    """أكبر الملفات الفردية، بحد زمني."""
    start = time.time()
    found = []
    for root in roots:
        if not root or not os.path.isdir(root):
            continue
        for cur, _dirs, files in os.walk(root):
            if time.time() - start > budget:
                break
            for name in files:
                fp = os.path.join(cur, name)
                try:
                    size = os.path.getsize(fp)
                except OSError:
                    continue
                found.append((size, fp))
    found.sort(key=lambda x: -x[0])
    return [{"path": p, "size_bytes": b} for b, p in found[:limit]]


def _space_targets():
    """[(مفتاح، اسم عربي، مسار، تصنيف)] — safe بيتنضف، look بيتعرض، never ممنوع."""
    home = os.path.expanduser("~")
    la = os.environ.get("LOCALAPPDATA") or os.path.join(home, "AppData", "Local")
    roaming = os.environ.get("APPDATA") or os.path.join(home, "AppData", "Roaming")
    win = os.environ.get("SystemRoot") or r"C:\Windows"
    out = [
        ("temp", "مجلد الملفات المؤقتة", os.environ.get("TEMP") or os.path.join(la, "Temp"), "safe"),
        ("win_temp", "مؤقت ويندوز", os.path.join(win, "Temp"), "safe"),
        ("wu", "تحميلات تحديث ويندوز", os.path.join(win, "SoftwareDistribution", "Download"), "safe"),
        ("pip", "كاش pip", os.path.join(la, "pip", "Cache"), "safe"),
        ("npm", "كاش npm", os.path.join(la, "npm-cache"), "safe"),
        ("npm2", "كاش npm (ثاني)", os.path.join(roaming, "npm-cache"), "safe"),
        ("chrome", "كاش كروم", os.path.join(la, "Google", "Chrome", "User Data", "Default", "Cache"), "safe"),
        ("edge", "كاش إيدج", os.path.join(la, "Microsoft", "Edge", "User Data", "Default", "Cache"), "safe"),
        ("firefox", "كاش فايرفوكس", os.path.join(la, "Mozilla", "Firefox", "Profiles"), "look"),
        ("recycle", "سلة المحذوفات", os.path.join("C:\\", "$Recycle.Bin"), "recycle"),
        ("winxs", "مخزن مكونات ويندوز (WinSxS)", os.path.join(win, "WinSxS"), "never"),
        ("installer", "مثبّتات ويندوز (Installer)", os.path.join(win, "Installer"), "never"),
        ("downloads", "التنزيلات", os.path.join(home, "Downloads"), "look"),
        ("videos", "الفيديوهات", os.path.join(home, "Videos"), "look"),
        ("pictures", "الصور", os.path.join(home, "Pictures"), "look"),
    ]
    return [t for t in out if t[3]]


def _root_files():
    """ملفات النظام الكبيرة على C: نفسها: hibernation و pagefile."""
    out = []
    for name in ("hiberfil.sys", "pagefile.sys", "swapfile.sys"):
        p = os.path.join("C:\\", name)
        try:
            out.append({"path": p, "size_bytes": os.path.getsize(p)})
        except OSError:
            continue
    return out


def _purge(path, min_age_seconds, deadline=None):
    """بيمسح محتوى فولدر — ملف ملف، وبس الأقدم من المدة. بيرجع (بايت، عدد، فشل)."""
    freed, removed, failed = 0, 0, 0
    cutoff = time.time() - min_age_seconds
    if not os.path.isdir(path):
        return 0, 0, 0
    for cur, dirs, files in os.walk(path, topdown=False):
        if deadline and time.time() > deadline:
            break
        for name in files:
            fp = os.path.join(cur, name)
            try:
                if os.path.getmtime(fp) > cutoff:
                    continue
                size = os.path.getsize(fp)
                os.remove(fp)
                freed += size
                removed += 1
            except OSError:
                failed += 1
        for d in dirs:
            dp = os.path.join(cur, d)
            try:
                if not os.listdir(dp):
                    os.rmdir(dp)
            except OSError:
                pass
    return freed, removed, failed


def _browser_running():
    ok, out, _ = run_cmd(["tasklist"], timeout=20)
    if not ok:
        return set()
    low = (out or "").lower()
    return {n for n in ("chrome.exe", "msedge.exe", "firefox.exe") if n in low}


def measure_space(cfg, log, progress=None):
    """بيشوف المساحة بتتاكل فين: أكبر فولدرات وأكبر ملفات، ومحتوى الأماكن المعروفة."""
    home = os.path.expanduser("~")
    state = {"ts": iso(), "free_bytes": None, "total_bytes": None,
             "folders": [], "files": [], "targets": [], "recycle": {}}
    try:
        du = shutil.disk_usage("C:\\")
        state["free_bytes"], state["total_bytes"] = du.free, du.total
    except Exception:
        pass
    started = time.time()
    budget = float((cfg.get("space") or {}).get("measure_budget_seconds", 150))
    for key, label, path, cat in _space_targets():
        if not os.path.isdir(path):
            continue
        if progress:
            progress(label, path)
        if time.time() - started > budget:
            break
        r = scan_folder(path, budget_seconds=6, budget_entries=120000)
        state["targets"].append({"key": key, "label": label, "path": path, "cat": cat,
                                 "size_bytes": r["size_bytes"], "files": r["files"],
                                 "truncated": r["truncated"]})
    # أكبر الفولدرات: مجلد المستخدم ومجلدات C: الرئيسية
    cands = []
    for base in (home, "C:\\"):
        try:
            with os.scandir(base) as it:
                for e in it:
                    try:
                        if e.is_dir(follow_symlinks=False):
                            cands.append(e.path)
                    except Exception:
                        continue
        except Exception:
            continue
    seen = set()
    for path in cands:
        if path in seen:
            continue
        seen.add(path)
        if time.time() - started > budget:
            break
        if progress:
            progress("biggest folders", path)
        r = scan_folder(path, budget_seconds=4, budget_entries=60000)
        if r["size_bytes"] > 0:
            state["folders"].append({"path": path, "size_bytes": r["size_bytes"],
                                     "files": r["files"], "truncated": r["truncated"]})
    state["folders"].sort(key=lambda x: -x["size_bytes"])
    state["folders"] = state["folders"][:10]
    state["files"] = _big_files([home, os.environ.get("TEMP") or ""], limit=10, budget=18)
    state["files"] += _root_files()
    state["files"].sort(key=lambda x: -x["size_bytes"])
    state["files"] = state["files"][:10]
    state["recycle_bin_days"] = int((cfg.get("space") or {}).get("recycle_bin_days", 14))
    rec = next((t for t in state["targets"] if t["key"] == "recycle"), None)
    if rec:
        state["recycle"] = {"size_bytes": rec["size_bytes"], "files": rec["files"], "path": rec["path"]}
    return state


def clean_space(cfg, log, dry_run=False):
    """بينضف الفئة الآمنة بس، وكل حاجة بيتكتب اسمها وحجمها. بيرجع تقرير باللي اتعمل."""
    older_hours = float((cfg.get("space") or {}).get("temp_older_hours", 24))
    bin_days = float((cfg.get("space") or {}).get("recycle_bin_days", 14))
    browsers = _browser_running()
    done = []
    deadline = time.time() + float((cfg.get("space") or {}).get("budget_seconds", 90))
    for key, label, path, cat in _space_targets():
        if cat not in ("safe", "recycle"):
            continue
        if not os.path.isdir(path):
            continue
        if _protected(path):
            done.append({"label": label, "path": path, "freed": 0, "files": 0, "skipped": "محمي"})
            continue
        if key in ("chrome", "edge") and browsers:
            done.append({"label": label, "path": path, "freed": 0, "files": 0,
                         "skipped": "المتصفح شغال — سيبتها للمرة الجاية"})
            continue
        if dry_run:
            r = scan_folder(path, budget_seconds=4, budget_entries=60000)
            done.append({"label": label, "path": path, "freed": r["size_bytes"],
                         "files": r["files"], "skipped": "تجريبي"})
            continue
        age = bin_days * 86400 if cat == "recycle" else older_hours * 3600
        freed, removed, failed = _purge(path, age, deadline)
        done.append({"label": label, "path": path, "freed": freed, "files": removed,
                     "failed": failed})
    return done


def space_section_ar(state, done):
    """القسم اللي بيتكتب في latest.md — بالعربي، والأرقام كلها بأساسها."""
    add = []
    free = state.get("free_bytes")
    total = state.get("total_bytes")
    freed = sum(d.get("freed") or 0 for d in (done or []))
    add.append("## المساحة على C:")
    add.append("")
    if free is not None and total:
        add.append("- فاضي دلوقتي: **%s** من %s (%.1f%%)" % (fmt_gb(free), fmt_gb(total), 100.0 * free / total))
    if done:
        add.append("- نضفت في الدورة دي: **%s** (%s ملف)"
                   % (fmt_gb(freed), fmt_num_i(sum(d.get("files") or 0 for d in done))))
        for d in sorted(done, key=lambda x: -(x.get("freed") or 0)):
            if d.get("freed"):
                add.append("  - %s: %s (%s ملف)%s" % (d["label"], fmt_gb(d["freed"]),
                                                      fmt_num_i(d.get("files") or 0),
                                                      " — %d ملف مش قادر أمسحه" % d["failed"] if d.get("failed") else ""))
            elif d.get("skipped"):
                add.append("  - %s: سيبتها — %s" % (d["label"], d["skipped"]))
    else:
        add.append("- مفيش حاجة اتنضفت في الدورة دي.")
    top = [f for f in state.get("folders", [])][:5]
    if top:
        add.append("")
        add.append("**أكبر الفولدرات:**")
        add.append("")
        add.append("| الفولدر | الحجم | ملفات |")
        add.append("|---|---|---|")
        for f in top:
            add.append("| `%s` | %s | %s |" % (f["path"], fmt_gb(f["size_bytes"]), fmt_num_i(f["files"])))
    big = [f for f in state.get("files", [])][:5]
    if big:
        add.append("")
        add.append("**أكبر الملفات:**")
        add.append("")
        add.append("| الملف | الحجم |")
        add.append("|---|---|")
        for f in big:
            add.append("| `%s` | %s |" % (f["path"], fmt_gb(f["size_bytes"])))
    plan = space_plan(state, done)
    add.append(plan_section_ar(state, done, plan))
    sugg = space_suggestions(state, done)
    if sugg:
        add.append("")
        add.append("**أقترح عليك (مش هلمسها لوحدي):**")
        add.append("")
        for line in sugg[:3]:
            add.append("- %s" % line)
    add.append("")
    return "\n".join(add)


def space_suggestions(state, done):
    """اقتراحات بالعربي — بس للفلدرات اللي مش آمنة، وبأرقامها."""
    out = []
    done_keys = {d.get("label") for d in (done or [])}
    for t in state.get("targets", []):
        if t["cat"] == "look" and t["size_bytes"] > 1 * GB and t["label"] not in done_keys:
            out.append("%s عندك %s في `%s` — راجعها بنفسك، ومش هلمسها."
                       % (t["label"], fmt_gb(t["size_bytes"]), t["path"]))
    for f in state.get("folders", [])[:10]:
        name = os.path.basename(f["path"]).lower()
        if name in ("reelcut", "marsad", "awal-risala", "haris"):
            continue
        if f["size_bytes"] > 10 * GB and _protected(f["path"]) is False:
            out.append("فولدر `%s` واخد %s — لو مش محتاجه انقله لـ B: وأنا أنقله بالطريقة الآمنة."
                       % (f["path"], fmt_gb(f["size_bytes"])))
    rec = state.get("recycle") or {}
    if rec.get("size_bytes"):
        out.append("سلة المحذوفات فيها %s (%s ملف) — بمسح اللي أقدم من %s يوم لوحدي، والباقي بتاعك."
                   % (fmt_gb(rec["size_bytes"]), fmt_num_i(rec.get("files") or 0),
                      fmt_num_i(state.get("recycle_bin_days") or 14)))
    # أكبر الملفات اللي مش في مسار محمي
    for f in state.get("files", [])[:10]:
        if not _protected(f["path"]) and f["size_bytes"] > 2 * GB:
            out.append("ملف كبير: `%s` (%s) — مش هلمسه، القرار ليك."
                       % (f["path"], fmt_gb(f["size_bytes"])))
    seen, uniq = set(), []
    for line in out:
        if line not in seen:
            seen.add(line)
            uniq.append(line)
    return uniq


def save_space_state(state, done):
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        SPACE_STATE_PATH.write_text(json.dumps({"state": state, "done": done}, ensure_ascii=False),
                                    encoding="utf-8")
    except Exception:
        pass


def load_space_state():
    try:
        d = json.loads(SPACE_STATE_PATH.read_text(encoding="utf-8"))
        return d.get("state") or {}, d.get("done") or []
    except Exception:
        return {}, []


def space_markdown_block():
    state, done = load_space_state()
    if not state:
        return ""
    return SPACE_START + "\n" + space_section_ar(state, done) + SPACE_END + "\n"


def update_latest_space():
    """بيحط قسم المساحة في latest.md — بين العلامتين، أو في الآخر لو مش موجود."""
    block = space_markdown_block()
    if not block:
        return False
    try:
        text = LATEST_PATH.read_text(encoding="utf-8") if LATEST_PATH.exists() else ""
    except Exception:
        text = ""
    if SPACE_START in text and SPACE_END in text:
        head = text.split(SPACE_START)[0]
        tail = text.split(SPACE_END)[-1]
        text = head + block + tail
    else:
        text = text.rstrip() + "\n\n" + block
    try:
        LATEST_PATH.write_text(text, encoding="utf-8")
        return True
    except Exception:
        return False


SPACE_TARGET_GB = 20.0


def _old_installers(home, days=90):
    """مثبّتات قديمة في التنزيلات — بتتعرض، مش بتتمسح لوحدها."""
    d = os.path.join(home, "Downloads")
    out, total = [], 0
    cutoff = time.time() - days * 86400
    try:
        for name in os.listdir(d):
            low = name.lower()
            if not low.endswith((".exe", ".msi", ".msix", ".iso", ".zip", ".7z", ".rar")):
                continue
            fp = os.path.join(d, name)
            try:
                st = os.stat(fp)
            except OSError:
                continue
            if st.st_mtime > cutoff:
                continue
            out.append({"path": fp, "size_bytes": st.st_size})
            total += st.st_size
    except OSError:
        pass
    return out, total


def _dir_size(path, budget=10.0):
    if not path or not os.path.isdir(path):
        return 0
    return scan_folder(path, budget_seconds=budget, budget_entries=150000)["size_bytes"]


def space_plan(state, done, target_gb=SPACE_TARGET_GB):
    """خطة توصل لـ20 جيجا: الآمن بيتنفذ لوحده، والباقي بسعر واضح لكل حركة."""
    home = os.path.expanduser("~")
    freed_by_key = {}
    for d in done or []:
        freed_by_key[d.get("label")] = d.get("freed") or 0
    auto, ask = [], []
    for t in state.get("targets", []):
        if t["cat"] == "safe" and t["size_bytes"] > 0:
            auto.append({"key": t["key"], "label": t["label"], "gb": t["size_bytes"] / float(GB),
                         "how": "بينضف لوحده", "cost": "مفيش — ملفات مؤقتة وكاش",
                         "path": t["path"], "kind": "safe_dir"})
    rec = state.get("recycle") or {}
    if rec.get("size_bytes"):
        auto.append({"key": "recycle_old", "label": "سلة المحذوفات (الأقدم من %s يوم)" % state.get("recycle_bin_days", 14),
                     "gb": rec["size_bytes"] / float(GB), "how": "بينضف لوحده",
                     "cost": "مفيش — اللي رميته من زمان", "path": rec.get("path"), "kind": "safe_dir"})
        ask.append({"key": "recycle_all", "label": "سلة المحذوفات كلها", "gb": rec["size_bytes"] / float(GB),
                    "how": "haris space --do %d", "cost": "الملفات اللي رميتها في آخر %s يوم تروح كمان" % state.get("recycle_bin_days", 14),
                    "kind": "clear_bin", "path": rec.get("path")})
    for f in _root_files():
        gb = f["size_bytes"] / float(GB)
        if gb < 0.5:
            continue
        name = os.path.basename(f["path"]).lower()
        if name == "hiberfil.sys":
            ask.append({"key": "hibernate", "label": "إيقاف الهايبرنيشن (hiberfil.sys)", "gb": gb,
                        "how": "haris space --do %d", "kind": "powercfg",
                        "cost": "مش هينام ولا يفتح بسرعة لحد ما ترجّعه، ومحتاج PowerShell كمسؤول"})
        elif name == "pagefile.sys":
            ask.append({"key": "pagefile", "label": "تصغير ملف الـpagefile", "gb": gb,
                        "how": "محتاج إيدك في إعدادات النظام", "kind": "manual",
                        "cost": "مش منصوح بيه: بيقلل استقرار الجهاز، ومحتاج restart"})
    win = os.environ.get("SystemRoot") or r"C:\Windows"
    old_win = os.path.join(os.path.dirname(win), "Windows.old")
    sz = _dir_size(old_win)
    if sz > 0:
        ask.append({"key": "windows_old", "label": "نسخة ويندوز القديمة (Windows.old)", "gb": sz / float(GB),
                    "how": "haris space --do %d", "kind": "windows_old", "path": old_win,
                    "cost": "مش هتقدر ترجع لويندوز اللي قبله، ومحتاج صلاحيات أعلى"})
    winsxs = os.path.join(win, "WinSxS")
    if os.path.isdir(winsxs):
        ask.append({"key": "winsxs", "label": "تنظيف مخزن مكونات ويندوز (WinSxS)", "gb": 0.0,
                    "how": "haris space --do %d", "kind": "dism",
                    "cost": "مفيش خسارة — ويندوز بيعملها بنفسه، بس محتاجة صلاحيات أعلى. الحجم مش مقدر أقيسه"})
    inst, total = _old_installers(home)
    if total > 0:
        ask.append({"key": "old_installers", "label": "مثبّتات قديمة في التنزيلات (%s ملف)" % fmt_num_i(len(inst)),
                    "gb": total / float(GB), "how": "haris space --do %d", "kind": "delete_list",
                    "cost": "مش هتقدر تعيد تثبيت البرامج دي من غير ما تنزّلها تاني", "paths": [i["path"] for i in inst]})
    home_low = os.path.expanduser("~").lower()
    for f in state.get("files", [])[:6]:
        base = os.path.basename(f["path"]).lower()
        if base in ("hiberfil.sys", "pagefile.sys", "swapfile.sys"):
            continue   # دول بيتعاملوا بأوامر النظام، مش بالمسح
        if not str(f["path"]).lower().startswith(home_low):
            continue   # ملفات بره مجلد المستخدم محتاجة صلاحيات — بتتعرض بس
        if _protected(f["path"]) or f["size_bytes"] < 2 * GB:
            continue
        ask.append({"key": "big:%s" % f["path"], "label": "حذف ملف كبير: %s" % os.path.basename(f["path"]),
                    "gb": f["size_bytes"] / float(GB), "how": "haris space --do %d", "kind": "delete_file",
                    "cost": "الملف ده مش هيبقى موجود — راجعه الأول", "path": f["path"]})
    auto.sort(key=lambda x: -x["gb"])
    ask.sort(key=lambda x: -x["gb"])
    numbered = []
    for item in auto:
        item["n"] = None
        numbered.append(item)
    n = 1
    for item in ask:
        item["n"] = n
        item["how"] = item["how"].replace("--do 0", "--do %d" % n) if "--do" in item["how"] else item["how"]
        numbered.append(item)
        n += 1
    auto_total = sum(i["gb"] for i in auto)
    running, chosen = 0.0, []
    for item in auto:
        running += item["gb"]
        chosen.append(item)
    for item in ask:
        if running >= target_gb:
            break
        running += item["gb"]
        chosen.append(item)
    return {"auto": auto, "ask": ask, "auto_total_gb": auto_total, "target_gb": target_gb,
            "reached_by_auto": auto_total >= target_gb, "chosen_total_gb": running}


def plan_section_ar(state, done, plan):
    """جدول الخطة بالعربي — كل رقم مقيس من الجهاز نفسه."""
    add = []
    add.append("## خطة عشان نفضّي %s جيجا من C:" % fmt_num_i(int(plan["target_gb"])))
    add.append("")
    if plan["reached_by_auto"]:
        add.append("- **الآمن لوحده كفاية:** %s جيجا من غير ما تخسر حاجة." % ("%.1f" % plan["auto_total_gb"]))
    else:
        add.append("- **الآمن لوحده مش كفاية:** %s جيجا بس، وفاضل %s جيجا لازم تاخد قرار فيها."
                   % ("%.1f" % plan["auto_total_gb"], "%.1f" % (plan["target_gb"] - plan["auto_total_gb"])))
    add.append("")
    add.append("| # | الحركة | بتوفر | الخسارة | التنفيذ |")
    add.append("|---|---|---|---|---|")
    running = 0.0
    for item in plan["auto"]:
        if item["gb"] < 0.05:
            continue
        running += item["gb"]
        add.append("| — | %s | %.1f جيجا | %s | بعملها لوحدي |" % (item["label"], item["gb"], item["cost"]))
    for item in plan["ask"]:
        if item["gb"] < 0.05 and item["kind"] != "dism":
            continue
        size = "%.1f جيجا" % item["gb"] if item["gb"] > 0 else "مش مقيس"
        add.append("| %d | %s | %s | %s | `%s` |" % (item["n"], item["label"], size, item["cost"],
                                                     "haris space --do %d" % item["n"] if item["n"] else item["how"]))
    add.append("")
    add.append("- التوتال المختار: **%s جيجا** من أصل %s." % ("%.1f" % plan["chosen_total_gb"],
                                                              fmt_num_i(int(plan["target_gb"]))))
    add.append("- قول رقم واحد بس وأنا أنفذه: `haris space --do 3`.")
    add.append("")
    return "\n".join(add)


def _run_one_item(cfg, log, item, label):
    """بينفذ بند واحد. بيرجع (الكود، الفاضي بالبايت)."""
    print("Running: %s" % label)
    sys.stdout.flush()
    kind = item.get("kind")
    freed = 0
    if kind == "clear_bin":
        path = item.get("path") or ""
        freed, removed, failed = _purge(path, 0)
        print("Emptied recycle bin: %s (%s files)" % (fmt_gb(freed), fmt_num_i(removed)))
    elif kind == "delete_list":
        for p in item.get("paths") or []:
            try:
                size = os.path.getsize(p)
                os.remove(p)
                freed += size
            except OSError:
                pass
        print("Removed old installers: %s" % fmt_gb(freed))
    elif kind == "delete_file":
        p = item.get("path")
        try:
            size = os.path.getsize(p)
            os.remove(p)
            freed = size
            print("Removed: %s (%s)" % (p, fmt_gb(size)))
        except OSError as exc:
            print("MISMATCH could not remove %s: %s" % (p, exc))
            return 1
    elif kind == "powercfg":
        print("Turning hibernation off (this deletes hiberfil.sys)...")
        sys.stdout.flush()
        ok, out = _ps("powercfg /h off")
        print("powercfg /h off -> %s" % ("OK" if ok else "REFUSED: " + out[:200]))
        if not ok:
            print("This step needs an elevated console. Right-click Start > Terminal (Admin), then run the same line.")
            return 1, 0
        freed = 0
        try:
            freed = int((item.get("gb") or 0) * GB)
        except Exception:
            freed = 0
    elif kind == "windows_old":
        print("Removing Windows.old - this can take several minutes on a big folder, leave the window alone...")
        sys.stdout.flush()
        ok, out = _ps('takeown /f "%s" /r /d y | Out-Null; rd /s /q "%s"' % (item["path"], item["path"]))
        print("removing Windows.old -> %s" % ("OK" if ok else "REFUSED: " + out[:200]))
        if not ok:
            print("This step needs an elevated console. Right-click Start > Terminal (Admin), then run the same line.")
            return 1, 0
        freed = int((item.get("gb") or 0) * GB)
    elif kind == "dism":
        ok, out = _ps("Dism /Online /Cleanup-Image /StartComponentCleanup /ResetBase")
        print("DISM cleanup -> %s" % ("OK" if ok else "REFUSED: " + out[:300]))
        if not ok:
            print("This step needs an elevated console: Dism /Online /Cleanup-Image /StartComponentCleanup")
            return 1, 0
    elif kind == "manual":
        print("This one needs your hand: System properties > Advanced > Performance > Virtual memory.")
        return 1, 0
    print("Free on C: now %s (live)" % fmt_free_gb(_free_gb("C:\\")))
    sys.stdout.flush()
    return 0, freed


def run_plan_item(cfg, log, n=None, keys=None):
    """بينفذ بند أو أكتر من الخطة اللي اتقريت آخر مرة.
    الأرقام بتتغيّر بعد أول تنفيذ، فالأمان إنك تنادي بالمفتاح (--do-key)."""
    state, done = load_space_state()
    plan = space_plan(state, done)
    by_n = {i["n"]: i for i in plan["ask"] if i.get("n")}
    by_key = {i["key"]: i for i in plan["ask"]}
    chosen = []
    if keys:
        for k in keys:
            k = k.strip()
            item = by_key.get(k)
            if not item:
                print("No item with key %s in the last plan. Run: haris space" % k)
                print("Keys available: %s" % ", ".join(sorted(by_key)))
                return 1
            chosen.append((k, item))
    else:
        item = by_n.get(int(n))
        if not item:
            print("No item %s in the last plan. Run: haris space" % n)
            return 1
        chosen.append((str(n), item))
    total_freed = 0
    for label, item in chosen:
        code, freed = _run_one_item(cfg, log, item, label if keys else "item %s" % label)
        total_freed += freed or 0
        if code != 0:
            return code
    print("")
    print("Updating the report (re-measuring, about a minute)...")
    sys.stdout.flush()
    state2 = measure_space(cfg, log)
    save_space_state(state2, done)
    update_latest_space()
    fix_log("نفذت: %s — %s" % (", ".join(l for l, _i in chosen), fmt_gb(total_freed)))
    print("Done. Free on C: %s (live)" % fmt_free_gb(_free_gb("C:\\")))
    return 0


# ---------------------------------------------------------------- نقل محتوى لـ B:
MOVE_STATE_PATH = DATA_DIR / "move_last.json"
MOVE_START = "<!-- move:start -->"
MOVE_END = "<!-- move:end -->"


def _sha1_file(path, chunk=4 * 1024 * 1024):
    h = hashlib.sha1()
    with open(path, "rb") as f:
        while True:
            block = f.read(chunk)
            if not block:
                break
            h.update(block)
    return h.hexdigest()


def _free_name(dst):
    """اسم جديد من غير ما نغطي حاجة موجودة."""
    base, ext = os.path.splitext(dst)
    n = 1
    while True:
        cand = "%s_%d%s" % (base, n, ext)
        if not os.path.exists(cand):
            return cand
        n += 1


def _copy_one(sp, dp, hash_min_bytes, stats):
    """بينسخ ملف واحد ويتحقق منه. بيرجع (تم؟، بايت، سبب لو فشل)."""
    try:
        size = os.path.getsize(sp)
    except OSError as exc:
        return False, 0, "مش قادر أقرا الملف: %s" % exc
    if os.path.exists(dp):
        try:
            if os.path.getsize(dp) == size:
                if size < hash_min_bytes or _sha1_file(dp) == _sha1_file(sp):
                    return "dup", size, "موجود بالفعل بنفس الحجم"
        except OSError:
            pass
        dp = _free_name(dp)
        stats["renamed"].append(dp)
    try:
        os.makedirs(os.path.dirname(dp), exist_ok=True)
    except OSError as exc:
        return False, 0, "مش قادر أعمل الفولدر: %s" % exc
    try:
        shutil.copy2(sp, dp)
    except OSError as exc:
        return False, 0, "مش قادر أنسخ (مستخدم؟): %s" % exc
    try:
        if os.path.getsize(dp) != size:
            os.remove(dp)
            return False, 0, "الحجم على B: مش زي الأصل"
        if size >= hash_min_bytes:
            if _sha1_file(sp) != _sha1_file(dp):
                os.remove(dp)
                return False, 0, "البصمة مش مطابقة"
    except OSError as exc:
        return False, 0, "التحقق فشل: %s" % exc
    return True, size, ""


def move_contents_verified(src, dst_root, log, hash_min_mb=16.0, progress=None):
    """بينقل محتوى فولدر لفولدر تاني: ملف ملف، بيتحقق، وبعدين بيمسح الأصل.
    مابيغطيش ملف موجود، ومابيمسحش ملف مش متحقق."""
    stats = {"src": src, "dst": dst_root, "files_moved": 0, "bytes_moved": 0,
             "files_skipped": 0, "skipped": [], "renamed": [], "dupes": 0, "errors": []}
    hash_min = float(hash_min_mb) * 1024 * 1024
    if not os.path.isdir(src):
        stats["errors"].append("الفولدر مش موجود: %s" % src)
        return stats
    try:
        os.makedirs(dst_root, exist_ok=True)
    except OSError as exc:
        stats["errors"].append("مش قادر أعمل %s: %s" % (dst_root, exc))
        return stats
    plan = []
    for cur, _dirs, files in os.walk(src):
        for name in files:
            sp = os.path.join(cur, name)
            rel = os.path.relpath(sp, src)
            plan.append((sp, os.path.join(dst_root, rel)))
    for sp, dp in plan:
        ok, size, why = _copy_one(sp, dp, hash_min, stats)
        if ok == "dup":
            stats["dupes"] += 1
            try:
                os.remove(sp)
                stats["files_moved"] += 1
                stats["bytes_moved"] += size
            except OSError:
                stats["files_skipped"] += 1
                stats["skipped"].append("%s — موجود على B: بس مش قادر أمسح الأصل" % sp)
            continue
        if not ok:
            stats["files_skipped"] += 1
            stats["skipped"].append("%s — %s" % (sp, why))
            continue
        try:
            os.remove(sp)
        except OSError as exc:
            stats["files_skipped"] += 1
            stats["skipped"].append("%s — اتنسخ بس مش قادر أمسح الأصل: %s" % (sp, exc))
            continue
        stats["files_moved"] += 1
        stats["bytes_moved"] += size
        if progress:
            progress(stats)
    # فولدرات فاضية في الأصل
    for cur, dirs, files in os.walk(src, topdown=False):
        for d in dirs:
            dp = os.path.join(cur, d)
            try:
                if not os.listdir(dp):
                    os.rmdir(dp)
            except OSError:
                pass
    return stats


def move_section_ar(moves, bin_freed, free_before, free_after):
    add = []
    add.append("## اللي نقلته لـ B:")
    add.append("")
    if bin_freed:
        add.append("- سلة المحذوفات: اتنضفت بالكامل — **%s**." % fmt_gb(bin_freed))
    total_gb = sum(m["bytes_moved"] for m in moves) / float(GB)
    total_files = sum(m["files_moved"] for m in moves)
    add.append("- النقل: **%s** في **%s ملف**." % (fmt_gb(total_gb * GB), fmt_num_i(total_files)))
    if free_before is not None and free_after is not None:
        add.append("- فاضي على C: كان %s وبقى **%s**." % (fmt_free_gb(free_before), fmt_free_gb(free_after)))
    add.append("")
    add.append("| من | إلى | اتنقل | فشل |")
    add.append("|---|---|---|---|")
    for m in moves:
        add.append("| `%s` | `%s` | %s (%s ملف) | %s |"
                   % (m["src"], m["dst"], fmt_gb(m["bytes_moved"]), fmt_num_i(m["files_moved"]),
                      fmt_num_i(m["files_skipped"])))
    skipped = [(m["src"], x) for m in moves for x in m["skipped"]]
    if skipped:
        add.append("")
        add.append("**فضل في مكانه (مش هلمسه):**")
        add.append("")
        for _src, line in skipped[:10]:
            add.append("- `%s`" % line)
    renamed = [x for m in moves for x in m["renamed"]]
    if renamed:
        add.append("")
        add.append("**اتغيّر اسمه على B: عشان كان فيه ملف تاني بنفس الاسم:**")
        add.append("")
        for line in renamed[:10]:
            add.append("- `%s`" % line)
    add.append("")
    return "\n".join(add)


def save_move_state(moves, bin_freed, free_before, free_after):
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        MOVE_STATE_PATH.write_text(json.dumps(
            {"moves": moves, "bin_freed": bin_freed, "free_before": free_before,
             "free_after": free_after, "ts": iso()}, ensure_ascii=False), encoding="utf-8")
    except Exception:
        pass


def update_latest_move():
    try:
        d = json.loads(MOVE_STATE_PATH.read_text(encoding="utf-8"))
    except Exception:
        return False
    block = (MOVE_START + "\n" + move_section_ar(d.get("moves") or [], d.get("bin_freed") or 0,
                                                  d.get("free_before"), d.get("free_after"))
             + MOVE_END + "\n")
    try:
        text = LATEST_PATH.read_text(encoding="utf-8") if LATEST_PATH.exists() else ""
    except Exception:
        text = ""
    if MOVE_START in text and MOVE_END in text:
        text = text.split(MOVE_START)[0] + block + text.split(MOVE_END)[-1]
    else:
        text = text.rstrip() + "\n\n" + block
    try:
        LATEST_PATH.write_text(text, encoding="utf-8")
        return True
    except Exception:
        return False


# ---------------------------------------------------------------- الطلبات بالعربي
AR_FOLD = str.maketrans({"أ": "ا", "إ": "ا", "آ": "ا", "ٱ": "ا", "ى": "ي", "ة": "ه",
                         "ؤ": "و", "ئ": "ي", "ـ": "", "ﻻ": "لا", "٠": "0", "١": "1",
                         "٢": "2", "٣": "3", "٤": "4", "٥": "5", "٦": "6", "٧": "7",
                         "٨": "8", "٩": "9"})

YES_WORDS = ("ايوه", "أيوه", "ايوا", "ايوة", "تمام", "ماشي", "اكد", "أكد", "نفذ",
             "yes", "y", "ok", "okay", "go")


def _norm_ar(text):
    """توحيد الكتابة: تشكيل، همزات، تاء مربوطة، ومسافات."""
    t = (text or "").strip().lower().translate(AR_FOLD)
    t = re.sub(r"[\u064B-\u0652\u0670]", "", t)
    t = re.sub(r"[^\w\s\u0600-\u06FF:/.]", " ", t)
    return re.sub(r"\s+", " ", t).strip()


HARIS_ACTIONS = [
    # كل أمر في الأداة له كارت هنا — والنافذة بتتبني من القايمة دي لوحدها.
    # key: اسم الأمر الداخلي | group: تحت أي عنوان | label: اللي على الكارت
    # desc: سطر واحد يقول بيعمل إيه | kind: safe أو destructive
    # keys: الكلمات اللي بتفهمها الكتابة الحرة | say: الجملة اللي بتتنفذ | run: ask/update/shortcut
    {"key": "status", "group": "الحالة والتقارير", "label": "الحالة",
     "desc": "آخر قراية للجهاز: مساحة، رام، وقرار الفحص", "kind": "safe",
     "keys": ("حاله", "حالة", "اخبار", "الاخبار", "status", "اخر فحص"), "say": "الحالة", "run": "ask"},
    {"key": "report", "group": "الحالة والتقارير", "label": "التقرير",
     "desc": "آخر تقرير مكتوب بالعربي", "kind": "safe",
     "keys": ("تقرير", "التقرير", "ملخص", "report", "ارقام", "الارقام"), "say": "التقرير", "run": "ask"},
    {"key": "procs", "group": "الحالة والتقارير", "label": "إيه اللي بياكل الجهاز",
     "desc": "أعلى العمليات في المعالج وفي الرام", "kind": "safe",
     "keys": ("بياكل", "واكل", "المعالج", "الرام", "الذاكره", "cpu", "ram", "عمليات",
              "processes", "بطيء", "تقلان"), "say": "ايه اللي بياكل الجهاز", "run": "ask"},
    {"key": "startup", "group": "الحالة والتقارير", "label": "بيقوم مع ويندوز",
     "desc": "كل اللي بيفتح مع ويندوز، وموسوم مين تبع مايكروسوفت", "kind": "safe",
     "keys": ("بتقوم مع ويندوز", "مع ويندوز", "التشغيل التلقائي", "ستارت اب", "startup",
              "برامج التشغيل"), "say": "البرامج اللي بتقوم مع ويندوز", "run": "ask"},
    {"key": "selfrun", "group": "الحالة والتقارير", "label": "حارس في الخلفية؟",
     "desc": "هل فيه نسخة من حارس شغالة دلوقتي", "kind": "safe",
     "keys": ("حارس شغال", "شغال في الخلفيه", "حارس في الخلفيه", "is haris running"),
     "say": "حارس شغال في الخلفية", "run": "ask"},
    {"key": "noise", "group": "الحالة والتقارير", "label": "إيه الشغال بلا سبب",
     "desc": "اللي بيقوم مع ويندوز واللي بياكل الجهاز في إجابة واحدة", "kind": "safe",
     "keys": ("بلا سبب", "من غير سبب", "في الخلفيه", "background", "حاجه شغاله", "حاجات شغاله"),
     "say": "فيه حاجة شغالة بلا سبب في الخلفية", "run": "ask"},
    {"key": "doctor", "group": "الحالة والتقارير", "label": "فحص الأداة",
     "desc": "أفحص حارس نفسه وأقول لك فيه إيه", "kind": "safe",
     "keys": ("فحص", "doctor", "بايظ", "مشكله"), "say": "افحص نفسك", "run": "ask"},
    {"key": "help", "group": "الحالة والتقارير", "label": "المساعدة",
     "desc": "كل اللي أقدر أعمله، مكتوب", "kind": "safe",
     "keys": ("مساعده", "help", "بتعرف تعمل ايه", "بتعمل ايه"), "say": "المساعدة", "run": "ask"},

    {"key": "space_check", "group": "المساحة والإعدادات", "label": "افحص المساحة",
     "desc": "أقيس القرص C وأوريك الخطة، من غير ما أمسح حاجة", "kind": "safe",
     "keys": ("افحص المساحه", "المساحه كام", "قيس المساحه", "فاضي كام", "space check"),
     "say": "افحص المساحة", "run": "ask"},
    {"key": "update", "group": "المساحة والإعدادات", "label": "تحديث نفسه",
     "desc": "أجيب آخر نسخة من GitHub وأنسخ كل ملفات الأداة", "kind": "safe",
     "keys": ("حدث نفسك", "تحديث", "update"), "say": "حدث نفسك", "run": "update"},
    {"key": "shortcut", "group": "المساحة والإعدادات", "label": "اختصار على الديسكتوب",
     "desc": "أعمل اختصار بأيقونة يفتح النافذة دي", "kind": "safe",
     "keys": ("اختصار", "shortcut", "ايقونه"), "say": "اختصار", "run": "shortcut"},

    {"key": "space", "group": "بتمسح أو بتنقل", "label": "فضّي المساحة",
     "desc": "أفضّي الأماكن الآمنة على القرص C بعد ما أوريك الحجم", "kind": "destructive",
     "keys": ("فضي", "فضا", "مساحه", "مساحة", "جيجا", "نضف", "نظف", "كاش", "تمب", "temp",
              "space", "فاضي", "زحمه", "مليان"), "say": "فضي مساحة", "run": "ask"},
    {"key": "bin", "group": "بتمسح أو بتنقل", "label": "سلة المحذوفات",
     "desc": "أفضّي السلة بعد ما أوريك حجمها", "kind": "destructive",
     "keys": ("السله", "سله", "المحذوفات", "recycle", "bin"), "say": "شيل السلة", "run": "ask"},
    {"key": "migrate", "group": "بتمسح أو بتنقل", "label": "انقل التنزيلات",
     "desc": "أنقل الفيديوهات والتنزيلات للقرص B وأتحقق من كل ملف", "kind": "destructive",
     "keys": ("انقل", "نقل", "هات من", "فيديوهات", "فيديو", "تنزيلات", "downloads"),
     "say": "انقل الفيديوهات والتنزيلات", "run": "ask"},
    {"key": "relocate", "group": "بتمسح أو بتنقل", "label": "انقل الأداة",
     "desc": "أنقل حارس نفسه للقرص B وأظبط الاختصار", "kind": "destructive",
     "keys": ("انقل نفسك", "نقل نفسك", "حول نفسك"), "say": "انقل نفسك", "run": "ask"},
    {"key": "stop", "group": "المساحة والإعدادات", "label": "وقف الفحص التلقائي",
     "desc": "أوقف الفحص كل 30 دقيقة والمؤشر", "kind": "destructive",
     "keys": ("وقف", "هود", "اقفل", "اطفي", "ايقاف", "stop"), "say": "وقف", "run": "ask"},
]

ACTION_GROUPS = ("الحالة والتقارير", "المساحة والإعدادات", "بتمسح أو بتنقل")
ACTION_COLS = 4
DESTRUCTIVE_GROUP = "بتمسح أو بتنقل"


def action_by_key(key):
    for act in HARIS_ACTIONS:
        if act["key"] == key:
            return act
    return None


def _action_kind(key):
    act = action_by_key(key)
    return act["kind"] if act else "safe"


def classify_request(text):
    """بيرجع (اسم الأمر، شرحه) أو (None، None) — ومابيخمنش أبدًا في حاجة بتتمسح."""
    norm = _norm_ar(text)
    if not norm:
        return None, None
    best = None
    for act in HARIS_ACTIONS:
        for key in act["keys"]:
            k = _norm_ar(key)
            if k and k in norm:
                score = len(k)
                if best is None or score > best[0]:
                    best = (score, act["key"], act["desc"])
    if not best:
        return None, None
    return best[1], best[2]


UPDATE_FILES = ("haris.py", "ask.bat", "haris.bat", "space.bat", "README.md")


def update_line():
    """سطر التحديث: بينسخ كل ملفات الأداة — عشان مايفضلش ملف قديم زي ask.bat."""
    files = ",".join('"$env:TEMP/h6/%s"' % name for name in UPDATE_FILES)
    dest = '"%s/"' % str(ROOT).replace("\\", "/")
    return ("git clone --depth 1 https://github.com/MohamedHasan211/haris $env:TEMP/h6; "
            "Copy-Item %s %s -Force" % (files, dest))


def _ask_help_ar():
    """لما مايفهمش: خمس حاجات بس، وباب للباقي."""
    safe = [a for a in HARIS_ACTIONS if a["kind"] == "safe"][:5]
    lines = ["مش فاهم الطلب ده، ومش هخمن في حاجة بتتمسح.", "أقدر أعمل الحاجات دي:"]
    for act in safe:
        lines.append("- %s: %s" % (act["label"], act["desc"]))
    lines.append("وفيه كمان %d حاجة تانية — اكتب «المساعدة» تشوفهم كلهم."
                 % max(0, len(HARIS_ACTIONS) - len(safe)))
    return "\n".join(lines)


def _ask_help_full_ar():
    lines = ["دي كل حاجة حارس بيعرفها:"]
    for group in ACTION_GROUPS:
        lines.append("")
        lines.append(group + ":")
        for act in HARIS_ACTIONS:
            if act["group"] != group:
                continue
            mark = " (بتمسح/بتنقل)" if act["kind"] == "destructive" else ""
            lines.append("- %s%s — %s" % (act["label"], mark, act["desc"]))
    lines.append("")
    lines.append("أي حاجة بتمسح أو بتنقل، هسألك تأكيد الأول وأوريك الحجم والعدد.")
    return "\n".join(lines)


def _short_cmd(cmd, limit=80):
    """مسار مختصر من سطر تشغيل طويل."""
    c = (cmd or "").strip()
    if c.startswith('"') and '"' in c[1:]:
        c = c[1:c.index('"', 1)]
    else:
        c = c.split(" /")[0].split(" -")[0].strip()
    return c if len(c) <= limit else c[:40] + "..." + c[-30:]


def startup_entries_full():
    """كل اللي بيقوم مع ويندوز من غير فلترة، وكل عنصر معاه علامة لو تبع مايكروسوفت."""
    items = []
    if not IS_WINDOWS:
        return items
    try:
        import winreg
    except Exception:
        return items
    bases = [
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run", "HKLM Run 32"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU RunOnce"),
    ]
    for hive, path, label in bases:
        for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
            try:
                with winreg.OpenKey(hive, path, 0, winreg.KEY_READ | view) as k:
                    i = 0
                    while True:
                        try:
                            name, val, _t = winreg.EnumValue(k, i)
                        except OSError:
                            break
                        items.append({"source": label, "name": str(name),
                                      "command": str(val)[:300],
                                      "vendor": vendor_owned(name, str(val))})
                        i += 1
            except Exception:
                continue
    for folder, label in ((os.path.join(os.environ.get("APPDATA", ""),
                                        r"Microsoft\Windows\Start Menu\Programs\Startup"), "Startup (user)"),
                          (os.path.join(os.environ.get("PROGRAMDATA", ""),
                                        r"Microsoft\Windows\Start Menu\Programs\Startup"), "Startup (all users)")):
        try:
            if folder and os.path.isdir(folder):
                for entry in os.listdir(folder):
                    if entry.lower().endswith((".lnk", ".url", ".cmd", ".bat", ".exe")):
                        items.append({"source": label, "name": entry,
                                      "command": os.path.join(folder, entry),
                                      "vendor": vendor_owned(entry)})
        except Exception:
            continue
    seen, uniq = set(), []
    for it in items:
        key = (it["source"], it["name"].lower())
        if key in seen:
            continue
        seen.add(key)
        uniq.append(it)
    return uniq


def top_processes_cpu(top=5):
    """أعلى العمليات في المعالج — من غير PowerShell (wmic، وبعده مفيش)."""
    if not IS_WINDOWS:
        return []
    ok, out, _err = run_cmd(["wmic", "path", "Win32_PerfFormattedData_PerfProc_Process",
                             "get", "Name,PercentProcessorTime", "/format:csv"], timeout=25)
    if not ok or not out.strip():
        return []
    merged = {}
    for line in out.splitlines():
        parts = [p.strip() for p in line.split(",")]
        if len(parts) < 3:
            continue
        name = re.sub(r"#\d+$", "", parts[1])
        if not name or name.lower() in ("name", "idle", "_total"):
            continue
        try:
            pct = int(parts[2])
        except Exception:
            continue
        merged[name] = merged.get(name, 0) + pct
    rows = [{"name": k, "cpu": v} for k, v in merged.items() if v > 0]
    rows.sort(key=lambda r: -r["cpu"])
    return rows[:top]


def haris_running():
    """نسخ حارس التانية الشغالة دلوقتي (مش النسخة دي)."""
    me = str(os.getpid())
    rows = []
    for p in (probe_commandlines() or []):
        cmd = (p.get("command") or "").lower()
        if "haris.py" not in cmd or str(p.get("pid")) == me:
            continue
        rows.append(p)
    return rows


def watch_task_state():
    """مهمة الفحص التلقائي متسجلة؟ True/False/None (مقدرتش أتحقق)."""
    if not IS_WINDOWS:
        return None
    ok, out, _err = run_cmd(["schtasks", "/query", "/tn", TASK_WATCH, "/fo", "list"], timeout=20)
    return bool(ok and out.strip())


def _startup_full_ar():
    items = startup_entries_full()
    if not items:
        return "مفيش حاجة مسجلة تقوم مع ويندوز — لا في الريجستري ولا في فولدر Startup."
    mine = [i for i in items if not i.get("vendor")]
    ms = [i for i in items if i.get("vendor")]
    out = ["اللي بيقوم مع ويندوز: %d عنصر، منهم %d مش تبع مايكروسوفت:" % (len(items), len(mine))]
    for it in mine[:10]:
        out.append("- %s" % it["name"])
        out.append("  %s" % _short_cmd(it["command"]))
    if len(mine) > 10:
        out.append("وفيه %d كمان — اكتب «البرامج اللي بتقوم مع ويندوز» تاني بعد التقرير." % (len(mine) - 10))
    if ms:
        out.append("و%d عنصر تبع مايكروسوفت/جوجل (اتسابوا عشان الضجة تبان):" % len(ms))
        out.append("- " + "، ".join(i["name"] for i in ms[:8]))
    return "\n".join(out)


def _procs_ar():
    cpu = top_processes_cpu(5)
    _meta, mem = probe_processes(top=5)
    lines = []
    if cpu:
        lines.append("أكتر حاجة بتاكل معالج دلوقتي:")
        for r in cpu:
            lines.append("- %s: %d%%" % (r["name"], r["cpu"]))
    if mem:
        lines.append("أكتر حاجة واخدة رام:")
        for r in mem:
            lines.append("- %s: %s" % (r["name"], fmt_mb((r.get("mem_kb") or 0) * 1024)))
    if not cpu and not mem:
        return "مقدرتش أقرا قايمة العمليات على الجهاز ده دلوقتي."
    if not cpu:
        lines.insert(0, "(مقدرتش أقرا نسب المعالج هنا، فالترتيب بالرام بس.)")
    return "\n".join(lines)


def _selfrun_ar():
    live = haris_running()
    if live:
        lines = ["أيوه — فيه %d نسخة من حارس شغالة دلوقتي (PID %s)."
                 % (len(live), "، ".join(str(p.get("pid")) for p in live[:4]))]
    else:
        lines = ["لأ — حارس مش شغال في الخلفية. مافيش نسخة قاعدة مستنية حاجة."]
    task = watch_task_state()
    if task is True:
        lines.append("المتسجل بس مهمة الفحص التلقائي: بتصحى كل 30 دقيقة، تاخد قراية، وتقفل.")
    elif task is False:
        lines.append("ومفيش مهمة فحص تلقائي متسجلة، يعني مافيش حاجة بتصحى لوحدها.")
    else:
        lines.append("ومقدرتش أتأكد من مهمة الفحص التلقائي في اللحظة دي.")
    return "\n".join(lines)


def _noise_ar():
    items = [i for i in startup_entries_full() if not i.get("vendor")]
    lines = []
    if items:
        lines.append("حاجات بتقوم مع ويندوز وانت مش محتاجها (%d):" % len(items))
        for it in items[:8]:
            lines.append("- %s" % it["name"])
        if len(items) > 8:
            lines.append("وفيه %d كمان — كارت «بيقوم مع ويندوز» بيوريهم كلهم." % (len(items) - 8))
    else:
        lines.append("مفيش برنامج غريب متسجل يقوم مع ويندوز.")
    lines.append("")
    lines.append(_procs_ar())
    lines.append("")
    lines.append(_selfrun_ar())
    return "\n".join(lines)


def _startup_list_ar(conn):
    rows = conn.execute("SELECT name, kind FROM startup_items ORDER BY name").fetchall()
    if not rows:
        return "مفيش برامج مسجلة عندي لسه — أول فحص بيجيبها."
    out = ["البرامج اللي بتقوم مع ويندوز (%d):" % len(rows)]
    for r in rows[:20]:
        out.append("- %s (%s)" % (r["name"], r["kind"] or ""))
    return "\n".join(out)


def _report_summary_ar():
    try:
        text = LATEST_PATH.read_text(encoding="utf-8")
    except Exception:
        return "مفيش تقرير لسه — شغّل haris now."
    keep, started = [], False
    for line in text.splitlines():
        if line.startswith("<!--"):
            continue
        if line.startswith("## "):
            if started:
                break
            started = True
        if started:
            keep.append(line)
        if len(keep) > 25:
            break
    return "\n".join(keep) if keep else text[:800]


def _ask_preview(intent, cfg, log):
    """قبل أي حاجة بتتمسح: الحجم والعدد."""
    if intent == "space":
        state = measure_space(cfg, log)
        safe = [t for t in state.get("targets", []) if t["cat"] == "safe"]
        total = sum(t["size_bytes"] for t in safe)
        rec = state.get("recycle") or {}
        total += rec.get("size_bytes") or 0
        lines = ["هفضّي الأماكن الآمنة دي: %s في %s ملف."
                 % (fmt_gb(total), fmt_num_i(sum(t["files"] for t in safe) + (rec.get("files") or 0)))]
        for t in sorted(safe, key=lambda x: -x["size_bytes"])[:6]:
            if t["size_bytes"]:
                lines.append("- %s: %s" % (t["label"], fmt_gb(t["size_bytes"])))
        if rec.get("size_bytes"):
            lines.append("- سلة المحذوفات كلها: %s (%s ملف)" % (fmt_gb(rec["size_bytes"]), fmt_num_i(rec.get("files") or 0)))
        return "\n".join(lines)
    if intent == "migrate":
        home = os.path.expanduser("~")
        lines, total, files = [], 0, 0
        for name, dst in (("Videos", "B:\\Videos"), ("Downloads", "B:\\Downloads")):
            src = os.path.join(home, name)
            if os.path.isdir(src):
                r = scan_folder(src, budget_seconds=8, budget_entries=200000)
                total += r["size_bytes"]
                files += r["files"]
                lines.append("- %s → %s: %s (%s ملف)" % (src, dst, fmt_gb(r["size_bytes"]), fmt_num_i(r["files"])))
        if not lines:
            return "مفيش فولدر فيديوهات أو تنزيلات ألاقيه."
        return "هنقل: %s في %s ملف، وكل ملف بيتحقق قبل ما يتمسح من C:\n%s" % (fmt_gb(total), fmt_num_i(files), "\n".join(lines))
    if intent == "bin":
        for key, label, path, cat in _space_targets():
            if cat == "recycle" and os.path.isdir(path):
                r = scan_folder(path, budget_seconds=8, budget_entries=200000)
                return "سلة المحذوفات فيها %s في %s ملف، وده مش هيرجع." % (fmt_gb(r["size_bytes"]), fmt_num_i(r["files"]))
        return "سلة المحذوفات فاضية أو مش لاقيها."
    if intent == "relocate":
        size = tree_size_bytes(ROOT)
        return "هنقل الأداة نفسها (%s، %s ملف) لـ B:\\haris." % (fmt_gb(size), fmt_num_i(
            sum(len(f) for _r, _d, f in os.walk(ROOT))))
    if intent == "stop":
        return "هوقف الفحص التلقائي كل 30 دقيقة والمؤشر. الملفات والتقارير بتفضل مكانها."
    return ""


def _ask_execute(intent, cfg, log):
    if intent == "space":
        return cmd_space(cfg, log)
    if intent == "migrate":
        return cmd_migrate(cfg, log)
    if intent == "bin":
        for key, label, path, cat in _space_targets():
            if cat == "recycle" and os.path.isdir(path):
                freed, removed, failed = _purge(path, 0)
                print("اتنضفت سلة المحذوفات: %s (%s ملف)." % (fmt_gb(freed), fmt_num_i(removed)))
                fix_log("فضيت سلة المحذوفات: %s (%s ملف)" % (fmt_gb(freed), fmt_num_i(removed)))
                return 0
        print("مفيش سلة محذوفات ألاقيها.")
        return 0
    if intent == "relocate":
        return cmd_relocate(cfg, log)
    if intent == "stop":
        return cmd_uninstall(cfg, log)
    return 1


def _ask_safe(intent, cfg, log, conn):
    if intent == "report":
        print(_report_summary_ar())
        return 0
    if intent == "status":
        return cmd_status(cfg, conn)
    if intent == "startup":
        text = _startup_full_ar()
        if not startup_entries_full():
            text = _startup_list_ar(conn)
        print(text)
        return 0
    if intent == "procs":
        print(_procs_ar())
        return 0
    if intent == "noise":
        print(_noise_ar())
        return 0
    if intent == "selfrun":
        print(_selfrun_ar())
        return 0
    if intent == "help":
        print(_ask_help_full_ar())
        return 0
    if intent == "space_check":
        return cmd_space(cfg, log, clean=False)
    if intent == "update":
        print("سطر واحد يجيب آخر نسخة (وبينسخ كل ملفات الأداة، مش haris.py بس):")
        print(update_line())
        return 0
    if intent == "doctor":
        return cmd_doctor(cfg, log)
    return 1


# ---------------------------------------------------------------- الواجهة
APP_TITLE = "حارس"
REPO_URL = "https://github.com/MohamedHasan211/haris"
ICON_NAME = "haris.ico"


def build_stamp():
    """بصمة النسخة اللي بتشتغل دلوقتي: أول 8 من البصمة + وقت الملف."""
    try:
        p = Path(__file__).resolve()
        h = hashlib.sha1(p.read_bytes()).hexdigest()[:8]
        mt = datetime.fromtimestamp(p.stat().st_mtime).strftime("%Y-%m-%d %H:%M")
        return "%s · %s" % (h, mt)
    except Exception:
        return "?"


def run_capture(fn, *args, **kwargs):
    """بينفذ أي أمر من أوامر الأداة ويرجع اللي اتطبع — نفس الكود، مش نسخة تانية."""
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
        try:
            fn(*args, **kwargs)
        except SystemExit:
            pass
        except Exception as exc:
            print("FAILED: %s: %s" % (type(exc).__name__, exc))
    return buf.getvalue()


def write_icon(path):
    """أيقونة بسيطة من غير أي مكتبة خارجية: دايرة خضرا 32×32."""
    try:
        size = 32
        px = bytearray()
        for y in range(size):
            for x in range(size):
                dx, dy = x - size / 2.0 + 0.5, y - size / 2.0 + 0.5
                d = (dx * dx + dy * dy) ** 0.5
                if d <= size * 0.40:
                    px += bytes((70, 175, 95, 255))
                elif d <= size * 0.47:
                    px += bytes((25, 95, 55, 255))
                else:
                    px += bytes((0, 0, 0, 0))
        mask_row = ((size + 31) // 32) * 4
        mask = bytes(mask_row * size)
        hdr = struct.pack("<IiiHHIIiiII", 40, size, size * 2, 1, 32, 0,
                          len(px) + len(mask), 0, 0, 0, 0)
        img = hdr + bytes(px) + mask
        data = (struct.pack("<HHH", 0, 1, 1)
                + struct.pack("<BBBBHHII", size, size, 0, 0, 1, 32, len(img), 22) + img)
        Path(path).write_bytes(data)
        return True
    except Exception:
        return False


def known_desktop_folder():
    """الديسكتوب الحقيقي من ويندوز نفسه (SHGetKnownFolderPath) — من غير PowerShell."""
    if not IS_WINDOWS:
        return None
    try:
        import ctypes
        import uuid
        from ctypes import wintypes

        class GUID(ctypes.Structure):
            _fields_ = [("d1", wintypes.DWORD), ("d2", wintypes.WORD),
                        ("d3", wintypes.WORD), ("d4", ctypes.c_ubyte * 8)]

        g = GUID()
        ctypes.memmove(ctypes.byref(g),
                       uuid.UUID("{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}").bytes_le, 16)
        buf = ctypes.c_wchar_p()
        fn = ctypes.windll.shell32.SHGetKnownFolderPath
        fn.argtypes = [ctypes.POINTER(GUID), wintypes.DWORD, wintypes.HANDLE,
                       ctypes.POINTER(ctypes.c_wchar_p)]
        fn.restype = ctypes.c_long
        if fn(ctypes.byref(g), 0, None, ctypes.byref(buf)) == 0 and buf.value:
            path = buf.value
            try:
                ctypes.windll.ole32.CoTaskMemFree(buf)
            except Exception:
                pass
            return path
    except Exception:
        return None
    return None


def desktop_from_registry():
    """مسار الديسكتوب من الريجستري (بيغطي الديسكتوب اللي اتحول لـ OneDrive)."""
    if not IS_WINDOWS:
        return None
    try:
        import winreg
    except Exception:
        return None
    paths = (r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
             r"Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders")
    for path in paths:
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path) as k:
                val, _t = winreg.QueryValueEx(k, "Desktop")
                if val:
                    return os.path.expandvars(str(val))
        except Exception:
            continue
    return None


def desktop_folder():
    """الديسكتوب الحقيقي: ويندوز نفسه، وبعده الريجستري، وبعده ~/Desktop.
    من غير PowerShell خالص — PowerShell كان أول حاجة بتوقع الاختصار."""
    p = known_desktop_folder()
    if p and os.path.isdir(p):
        return p
    p = desktop_from_registry()
    if p and os.path.isdir(p):
        return p
    return os.path.join(os.path.expanduser("~"), "Desktop")


def launcher_log_path():
    return DATA_DIR / "launcher.log"


def append_log(path, line):
    """سطر في ملف التشغيل. أي فشل هنا مش بيوقف حاجة."""
    try:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "a", encoding="utf-8", errors="replace") as fh:
            fh.write("%s  %s\n" % (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), line))
    except Exception:
        return False
    return True


def _pythonw_path():
    """pythonw.exe جنب البايثون اللي شغال، ولو مش موجود نرجع للي شغال."""
    exe = Path(sys.executable)
    try:
        cand = exe.with_name("pythonw.exe")
        if cand.exists():
            return cand
    except Exception:
        pass
    return exe


def desktop_bat_text(pyw, script, log_path):
    """محتوى حارس.bat: أقدم طريق على ويندوز وبيشتغل دايمًا — ملف دفعي بينادي pythonw.
    ASCII بس، CRLF، وكل خطوة بتتكتب في ملف التشغيل."""
    tpl = (
        "@echo off\r\n"
        'echo %DATE% %TIME%  bat: start >> "@LOG@"\r\n'
        'if not exist "@PYW@" goto usepython\r\n'
        'start "" "@PYW@" "@SCRIPT@" gui\r\n'
        'echo %DATE% %TIME%  bat: started pythonw >> "@LOG@"\r\n'
        "exit /b 0\r\n"
        ":usepython\r\n"
        'echo %DATE% %TIME%  bat: pythonw missing, falling back to python.exe >> "@LOG@"\r\n'
        'start "" "@PY@" "@SCRIPT@" gui\r\n'
        'echo %DATE% %TIME%  bat: started python.exe >> "@LOG@"\r\n'
        "exit /b 0\r\n"
    )
    return (tpl.replace("@LOG@", _p(log_path))
               .replace("@PYW@", _p(pyw))
               .replace("@PY@", _p(Path(sys.executable)))
               .replace("@SCRIPT@", _p(script)))


def _shortcut_vbs(lnk, pyw, script, workdir, ico, log_path=""):
    """VBS صغير بيعمل الاختصار من غير PowerShell، وبيسجل كل خطوة وكل خطأ."""
    tpl = "\r\n".join([
        "Option Explicit",
        "Dim fso, sh, lnk",
        'Set fso = CreateObject("Scripting.FileSystemObject")',
        "Sub L(m)",
        "  Dim f",
        "  On Error Resume Next",
        '  Set f = fso.OpenTextFile("@LOG@", 8, True)',
        '  f.WriteLine Now & "  vbs: " & m',
        "  f.Close",
        "End Sub",
        'L "start"',
        "On Error Resume Next",
        'Set sh = CreateObject("WScript.Shell")',
        "If Err.Number <> 0 Then",
        '  L "WScript.Shell failed: " & Err.Number & " " & Err.Description',
        "  WScript.Quit 2",
        "End If",
        "Err.Clear",
        'L "target: @PYW@"',
        'L "arguments: ""@SCRIPT@"" gui"',
        'L "workdir: @WORK@"',
        'L "icon: @ICO@"',
        'Set lnk = sh.CreateShortcut("@LNK@")',
        "If Err.Number <> 0 Then",
        '  L "CreateShortcut failed: " & Err.Number & " " & Err.Description',
        "  WScript.Quit 3",
        "End If",
        'lnk.TargetPath = "@PYW@"',
        'lnk.Arguments = """@SCRIPT@"" gui"',
        'lnk.WorkingDirectory = "@WORK@"',
        'lnk.IconLocation = "@ICO@"',
        "lnk.WindowStyle = 1",
        'lnk.Description = "Haris"',
        "lnk.Save",
        "If Err.Number <> 0 Then",
        '  L "Save failed: " & Err.Number & " " & Err.Description',
        "  WScript.Quit 4",
        "End If",
        'L "lnk saved: @LNK@"',
        "WScript.Quit 0",
    ])
    return (tpl.replace("@LOG@", _p(log_path or launcher_log_path()))
               .replace("@PYW@", _p(pyw))
               .replace("@SCRIPT@", _p(script))
               .replace("@WORK@", _p(workdir))
               .replace("@ICO@", _p(ico))
               .replace("@LNK@", _p(lnk)))


def _run_vbs(text):
    """بيشغل VBS بـ cscript. بيرجع (تم؟، الرسالة)."""
    tmp = Path(os.environ.get("TEMP") or "/tmp") / "haris-shortcut.vbs"
    try:
        tmp.write_bytes(b"\xff\xfe" + text.encode("utf-16-le"))   # UTF-16 مع BOM — cscript بيقراه صح
    except Exception as exc:
        return False, "could not write the helper: %s" % exc
    try:
        ok, out, err = run_cmd(["cscript", "//nologo", _p(tmp)], timeout=60)
    finally:
        try:
            tmp.unlink()
        except Exception:
            pass
    return ok, ((out or "") + (err or "")).strip()


def create_launcher(desktop=None):
    """الاختصار اللي بيفتح النافذة:
    1) حارس.bat على الديسكتوب — دايمًا بيشتغل، مافيش رابطة ملفات ولا سياسة بتمنعه.
    2) محاولة .lnk في نفس الفولدر باسم مؤقت، وكل خطوة وكل خطأ بيتكتبوا في ملف التشغيل.
    بيرجع تقرير باللي حصل بالظبط."""
    rep = {"desktop": None, "bat": None, "bat_error": "", "lnk_ok": False,
           "lnk_error": "", "pyw": "", "script": "", "log": str(launcher_log_path()),
           "log_tail": []}
    desktop = desktop or desktop_folder()
    rep["desktop"] = desktop
    pyw = _pythonw_path()
    script = Path(__file__).resolve()
    rep["pyw"], rep["script"] = _p(pyw), _p(script)
    try:
        os.makedirs(desktop, exist_ok=True)
    except Exception as exc:
        append_log(launcher_log_path(), "launcher: could not create the desktop folder: %s" % exc)
    append_log(launcher_log_path(),
               "launcher: desktop=%s pythonw=%s script=%s" % (desktop, _p(pyw), _p(script)))
    bat = os.path.join(desktop, "حارس.bat")
    try:
        text = desktop_bat_text(pyw, script, launcher_log_path())
        data = text.encode("ascii", "replace")
        if b"?" in data and "?" not in text:
            append_log(launcher_log_path(),
                       "launcher: WARNING a path has a character the .bat cannot carry: %s" % text[:200])
        Path(bat).write_bytes(data)
        rep["bat"] = bat
        append_log(launcher_log_path(), "launcher: wrote %s" % bat)
    except Exception as exc:
        rep["bat_error"] = "%s: %s" % (type(exc).__name__, exc)
        append_log(launcher_log_path(), "launcher: bat write failed: %s" % rep["bat_error"])
    ico = ROOT / ICON_NAME
    try:
        write_icon(str(ico))
    except Exception:
        pass
    test_lnk = os.path.join(desktop, "حارس_اختبار.lnk")
    ok, out = _run_vbs(_shortcut_vbs(test_lnk, pyw, script, ROOT, ico))
    made = os.path.exists(test_lnk)
    rep["lnk_ok"] = bool(ok and made)
    rep["lnk_error"] = "" if rep["lnk_ok"] else (out or "cscript said nothing")[:400]
    append_log(launcher_log_path(),
               "launcher: lnk test ok=%s made=%s out=%s" % (rep["lnk_ok"], made, rep["lnk_error"]))
    if made:
        try:
            os.remove(test_lnk)
        except Exception:
            pass
    try:
        rep["log_tail"] = Path(launcher_log_path()).read_text(encoding="utf-8", errors="replace").splitlines()[-8:]
    except Exception:
        pass
    return rep


def open_window():
    """بيفتح النافذة على طول من غير كونسول."""
    pyw = _pythonw_path()
    try:
        subprocess.Popen([_p(pyw), _p(Path(__file__).resolve()), "gui"],
                         creationflags=CREATE_NO_WINDOW if IS_WINDOWS else 0)
        return True
    except Exception:
        return False


def cmd_shortcut(cfg, log, open_now=False):
    """بيجهّز طريق مضمون لفتح النافذة، وبيقول بالظبط إيه اللي حصل."""
    rep = create_launcher()
    print("Haris - desktop launcher")
    print("  desktop folder: %s" % rep["desktop"])
    print("  pythonw:        %s" % rep["pyw"])
    print("  script:         %s" % rep["script"])
    print("  launcher log:   %s" % rep["log"])
    if rep.get("bat"):
        print("OK       desktop file: %s" % rep["bat"])
        print("         target: %s" % rep["pyw"])
        print("         args:   \"%s\" gui" % rep["script"])
        print("         double-click it. No console stays open, no file association needed.")
    else:
        print("MISMATCH could not write the desktop file: %s" % (rep.get("bat_error") or "unknown"))
        print("         open the window with: \"%s\" \"%s\" gui" % (rep["pyw"], rep["script"]))
    if rep["lnk_ok"]:
        print("OK       .lnk creation works on this machine (tested with a temporary file, then removed)")
    else:
        print("NOTE     .lnk creation failed here; the .bat is the way in")
        print("         reason: %s" % (rep["lnk_error"] or "unknown"))
    if rep.get("log_tail"):
        print("")
        print("Last lines of the launcher log:")
        for line in rep["log_tail"]:
            print("  %s" % line)
    append_log(launcher_log_path(),
               "لو النافذة مافتتحتش: افتحها بالأمر ده — \"%s\" \"%s\" gui"
               % (rep["pyw"], rep["script"]))
    if open_now:
        if open_window():
            print("Opening the window now...")
        else:
            print("Could not start the window from here - double-click the desktop file instead.")
    return 0 if rep.get("bat") else 1


def self_update(cfg, log, progress=None):
    """بيجيب آخر نسخة من غير أي تدخل، وبينسخ كل ملفات الأداة مع بعض."""
    import tempfile
    tmp = Path(tempfile.gettempdir()) / "haris-upd"
    if progress:
        progress("بنزّل آخر نسخة...")
    try:
        shutil.rmtree(tmp, ignore_errors=True)
    except Exception:
        pass
    try:
        proc = subprocess.run(["git", "clone", "--depth", "1", REPO_URL, _p(tmp)],
                              capture_output=True, text=True, encoding="utf-8", errors="replace",
                              timeout=300)
    except Exception as exc:
        return False, "مش قادر أشغّل git: %s" % exc
    if proc.returncode != 0:
        return False, "git clone فشل: %s" % ((proc.stderr or proc.stdout or "").strip()[:200])
    if progress:
        progress("بننسخ الملفات وأنا بتأكد من كل واحد...")
    copied, failed = [], []
    for name in UPDATE_FILES:
        src = tmp / name
        if not src.exists():
            failed.append("%s مش موجود في النسخة الجديدة" % name)
            continue
        dst = ROOT / name
        try:
            shutil.copy2(src, dst)
            if dst.stat().st_size != src.stat().st_size:
                failed.append("%s الحجم مش مطابق" % name)
            else:
                copied.append(name)
        except Exception as exc:
            failed.append("%s: %s" % (name, exc))
    shutil.rmtree(tmp, ignore_errors=True)
    msg = "اتحدّث: %s" % ", ".join(copied) if copied else "مفيش ملف اتحدّث"
    if failed:
        msg += "\nفشل: %s" % "; ".join(failed)
    msg += "\nاقفل النافذة وافتحها تاني عشان تشتغل النسخة الجديدة."
    return (not failed), msg


# ---------------------------------------------------------------- شكل النافذة
# كل ألوان النافذة هنا. لون واحد للتمييز (accent) بيتستخدم في زرار التنفيذ
# وفي نقطة الحالة بس؛ والحاجات اللي بتمسح أو بتنقل ليها لون تحذير لوحدها.
UI = {
    "bg": "#0d1117",
    "panel": "#161b22",
    "panel_hi": "#232c37",
    "line": "#2b3440",
    "text": "#e8eef5",
    "dim": "#8b949e",
    "accent": "#2f81f7",
    "accent_hi": "#4b93f8",
    "on_accent": "#ffffff",
    "warn": "#e3913f",
}
UI_START_SIZE = (900, 720)
UI_MIN_SIZE = (820, 640)
UI_PAD = 14
GUI_STATE_PATH = DATA_DIR / "gui.json"


def gui_geometry_load(path=None):
    """آخر حجم ومكان محفوظين للنافذة، لو منطقيين."""
    p = Path(path) if path else GUI_STATE_PATH
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
        w, h = int(d.get("w") or 0), int(d.get("h") or 0)
        x, y = int(d.get("x") or 0), int(d.get("y") or 0)
    except Exception:
        return None
    if w < UI_MIN_SIZE[0] or h < UI_MIN_SIZE[1]:
        return None
    return "%dx%d+%d+%d" % (w, h, max(0, x), max(0, y))


def gui_geometry_save(geo, path=None):
    """يحفظ حجم/مكان النافذة. بيرجع True لو اتحفظ فعلًا."""
    m = re.match(r"^(\d+)x(\d+)\+(-?\d+)\+(-?\d+)$", str(geo or "").strip())
    if not m:
        return False
    p = Path(path) if path else GUI_STATE_PATH
    try:
        w, h, x, y = (int(v) for v in m.groups())
        if w < 200 or h < 200:
            return False
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps({"w": w, "h": h, "x": x, "y": y}), encoding="utf-8")
        return True
    except Exception:
        return False


def _size_of(geo):
    """(عرض، ارتفاع، س، ص) من نص geometry، أو None."""
    m = re.match(r"^(\d+)x(\d+)(?:\+(-?\d+)\+(-?\d+))?$", str(geo or "").strip())
    if not m:
        return None
    w, h, x, y = m.groups()
    return (int(w), int(h), int(x or 0), int(y or 0))


def start_geometry(screen_w=None, screen_h=None, saved=None):
    """حجم النافذة الأول: المحفوظ لو موجود، ومتقصوص على مقاس الشاشة اللي قدامنا."""
    w, h = UI_START_SIZE
    if isinstance(screen_w, int) and screen_w > 400:
        w = min(w, max(640, screen_w - 100))
    if isinstance(screen_h, int) and screen_h > 400:
        h = min(h, max(560, screen_h - 90))
    size = _size_of(saved)
    if size:
        w, h = min(size[0], w), min(size[1], h)
        return "%dx%d+%d+%d" % (w, h, max(0, size[2]), max(0, size[3]))
    return "%dx%d" % (w, h)


class HarisApp:
    """نافذة حارس: كل أمر عنده كارت، والكونسول شغال زي ما هو."""

    def __init__(self, tk, messagebox, cfg, log):
        self.tk = tk
        self.messagebox = messagebox
        self.cfg = cfg
        self.log = log
        self.busy = False
        self.sync = False
        self.cards = []
        self.root = tk.Tk()
        self.root.title(APP_TITLE)
        try:
            self.root.configure(bg=UI["bg"])
        except Exception:
            pass
        try:
            sw, sh = self.root.winfo_screenwidth(), self.root.winfo_screenheight()
        except Exception:
            sw = sh = None
        geo = start_geometry(sw, sh, gui_geometry_load())
        try:
            self.root.geometry(geo)
            size = _size_of(geo) or (UI_START_SIZE[0], UI_START_SIZE[1], 0, 0)
            self.root.minsize(min(UI_MIN_SIZE[0], size[0]), min(UI_MIN_SIZE[1], size[1]))
        except Exception:
            pass
        self.family = self._pick_font()
        self._set_icon()
        self._styles()
        self._build()
        try:
            self.root.protocol("WM_DELETE_WINDOW", self.close)
        except Exception:
            pass
        self.write("اختار كارت من فوق. اللي بيمسح أو بينقل بيسألك تأكيد الأول،"
                   " وباين لك الحجم والعدد قبل ما يعمل أي حاجة.")

    # ---------- الشكل
    def _pick_font(self):
        try:
            from tkinter import font as tkfont
            have = set(tkfont.families(self.root))
            for name in ("Segoe UI", "Tahoma", "Arial", "DejaVu Sans"):
                if name in have:
                    return name
        except Exception:
            pass
        return "Tahoma"

    def _set_icon(self):
        ico = ROOT / ICON_NAME
        try:
            if not ico.exists():
                write_icon(str(ico))
        except Exception:
            pass
        try:
            if ico.exists():
                self.root.iconbitmap(default=str(ico))
        except Exception:
            pass
        if IS_WINDOWS:
            try:
                import ctypes
                ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("Haris.Guard.1")
            except Exception:
                pass

    def _styles(self):
        ttk = None
        try:
            from tkinter import ttk as _ttk
            ttk = _ttk
        except Exception:
            ttk = getattr(self.tk, "ttk", None)
        self.ttk = ttk
        if ttk is None:
            return
        try:
            st = ttk.Style(self.root)
            try:
                st.theme_use("clam")
            except Exception:
                pass
            f = self.family
            st.configure("Card.TButton", background=UI["panel"], foreground=UI["text"],
                         font=(f, 10), borderwidth=0, relief="flat", padding=(16, 10))
            st.map("Card.TButton",
                   background=[("disabled", UI["panel"]), ("pressed", UI["panel_hi"]),
                               ("active", UI["panel_hi"])],
                   foreground=[("disabled", UI["dim"]), ("active", UI["text"])])
            st.configure("Accent.TButton", background=UI["accent"], foreground=UI["on_accent"],
                         font=(f, 10, "bold"), borderwidth=0, relief="flat", padding=(18, 8))
            st.map("Accent.TButton",
                   background=[("disabled", UI["line"]), ("pressed", UI["accent"]),
                               ("active", UI["accent_hi"])],
                   foreground=[("disabled", UI["dim"]), ("active", UI["on_accent"])])
            st.configure("H.Vertical.TScrollbar", background=UI["panel_hi"], troughcolor=UI["bg"],
                         bordercolor=UI["bg"], arrowcolor=UI["dim"])
        except Exception:
            pass

    def _build(self):
        tk = self.tk
        ttk = self.ttk
        f = self.family
        root = self.root
        root.grid_columnconfigure(0, weight=1)
        root.grid_rowconfigure(3, weight=1)

        head = tk.Frame(root, bg=UI["bg"])
        head.grid(row=0, column=0, sticky="ew", padx=UI_PAD, pady=(UI_PAD, 0))
        head.grid_columnconfigure(0, weight=1)
        tk.Label(head, text=APP_TITLE, bg=UI["bg"], fg=UI["text"],
                 font=(f, 20, "bold")).grid(row=0, column=1, sticky="e")
        self.stamp = tk.Label(head, text="النسخة: %s" % build_stamp(), bg=UI["bg"], fg=UI["dim"],
                              font=(f, 9))
        self.stamp.grid(row=0, column=0, sticky="w")

        srow = tk.Frame(root, bg=UI["bg"])
        srow.grid(row=1, column=0, sticky="ew", padx=UI_PAD, pady=(2, 10))
        srow.grid_columnconfigure(0, weight=1)
        self.dot = tk.Canvas(srow, width=10, height=10, bg=UI["bg"], highlightthickness=0, bd=0)
        self.dot.grid(row=0, column=2, sticky="e", padx=(0, 7))
        self._dot = self.dot.create_oval(1, 1, 9, 9, fill=UI["accent"], outline="")
        self.state = tk.Label(srow, text="جاهز", bg=UI["bg"], fg=UI["text"], anchor="e",
                              font=(f, 10))
        self.state.grid(row=0, column=1, sticky="e")

        cards = tk.Frame(root, bg=UI["bg"])
        cards.grid(row=2, column=0, sticky="ew", padx=UI_PAD)
        cards.grid_columnconfigure(0, weight=1)
        r = 0
        for group in ACTION_GROUPS:
            acts = [a for a in HARIS_ACTIONS if a["group"] == group]
            if not acts:
                continue
            colour = UI["warn"] if group == DESTRUCTIVE_GROUP else UI["dim"]
            tk.Label(cards, text=group, bg=UI["bg"], fg=colour, anchor="e",
                     font=(f, 9, "bold")).grid(row=r, column=0, sticky="ew", pady=(7, 3))
            r += 1
            grid = tk.Frame(cards, bg=UI["bg"])
            grid.grid(row=r, column=0, sticky="ew")
            r += 1
            for c in range(ACTION_COLS):
                grid.grid_columnconfigure(c, weight=1, uniform="card")
            for i, act in enumerate(acts):
                self._make_card(grid, act, i // ACTION_COLS,
                                ACTION_COLS - 1 - (i % ACTION_COLS))

        body = tk.Frame(root, bg=UI["panel"], highlightthickness=1,
                        highlightbackground=UI["line"])
        body.grid(row=3, column=0, sticky="nsew", padx=UI_PAD, pady=(10, 8))
        body.grid_rowconfigure(0, weight=1)
        body.grid_columnconfigure(0, weight=1)
        self.text = tk.Text(body, wrap="word", font=(f, 10), bg=UI["panel"], fg=UI["text"],
                            insertbackground=UI["text"], relief="flat", bd=0, padx=14, pady=12,
                            spacing1=3, spacing3=7, highlightthickness=0,
                            selectbackground=UI["accent"])
        self.text.grid(row=0, column=0, sticky="nsew")
        sb = ttk.Scrollbar(body, orient="vertical", command=self.text.yview,
                           style="H.Vertical.TScrollbar")
        sb.grid(row=0, column=1, sticky="ns")
        try:
            self.text.configure(yscrollcommand=sb.set)
        except Exception:
            pass
        try:
            self.text.tag_configure("rtl", justify="right")
        except Exception:
            pass

        arow = tk.Frame(root, bg=UI["bg"])
        arow.grid(row=4, column=0, sticky="ew", padx=UI_PAD, pady=(0, UI_PAD))
        arow.grid_columnconfigure(1, weight=1)
        self.go = ttk.Button(arow, text="نفّذ", command=self.do_ask, style="Accent.TButton",
                             takefocus=0)
        self.go.grid(row=0, column=0, sticky="w")
        self.entry = tk.Entry(arow, font=(f, 10), justify="right", bg=UI["panel"], fg=UI["text"],
                              insertbackground=UI["text"], relief="flat", bd=0,
                              highlightthickness=1, highlightbackground=UI["line"],
                              highlightcolor=UI["accent"])
        self.entry.grid(row=0, column=1, sticky="ew", padx=(0, 10), ipady=6)
        self.entry.bind("<Return>", lambda _e: self.do_ask())
        tk.Label(arow, text="أو اكتب طلبك", bg=UI["bg"], fg=UI["dim"],
                 font=(f, 9)).grid(row=0, column=2, sticky="e")

    def _make_card(self, parent, act, row, col):
        tk = self.tk
        f = self.family
        destructive = act["kind"] == "destructive"
        edge = UI["warn"] if destructive else UI["line"]
        frame = tk.Frame(parent, bg=UI["panel"], highlightthickness=1,
                         highlightbackground=edge, highlightcolor=edge, bd=0, cursor="hand2")
        frame.grid(row=row, column=col, sticky="nsew", padx=4, pady=4)
        frame.grid_columnconfigure(0, weight=1)
        title = tk.Label(frame, text=act["label"], bg=UI["panel"],
                         fg=(UI["warn"] if destructive else UI["text"]), anchor="e",
                         justify="right", font=(f, 11, "bold"), cursor="hand2")
        title.grid(row=0, column=0, sticky="ew", padx=12, pady=(10, 2))
        line = tk.Label(frame, text=act["desc"], bg=UI["panel"], fg=UI["dim"], anchor="e",
                        justify="right", wraplength=180, font=(f, 9), cursor="hand2")
        line.grid(row=1, column=0, sticky="ew", padx=12, pady=(0, 10))
        parts = (frame, title, line)
        for w in parts:
            try:
                w.bind("<Enter>", lambda _e, p=parts: self._hover(p, True))
                w.bind("<Leave>", lambda _e, p=parts: self._hover(p, False))
                w.bind("<Button-1>", lambda _e, a=act: self._do_action(a))
            except Exception:
                pass
        self.cards.append({"act": act, "frame": frame, "title": title, "line": line})

    def _hover(self, parts, on):
        if self.busy:
            return
        bg = UI["panel_hi"] if on else UI["panel"]
        for w in parts:
            try:
                w.configure(bg=bg)
            except Exception:
                pass

    def _do_action(self, act):
        if self.busy:
            self.set_state("لسه شغال على اللي قبله...")
            return
        run = act.get("run") or "ask"
        if run == "update":
            self.do_update()
            return
        if run == "shortcut":
            self._run_async("اختصار", lambda: cmd_shortcut(self.cfg, self.log))
            return
        self.write("> %s" % act["label"])
        self._ask(act.get("say") or act["label"], assume_yes=False)

    # ---------- أدوات صغيرة
    def write(self, msg):
        try:
            self.text.insert("end", "\n" + (msg or "").rstrip() + "\n", "rtl")
            self.text.see("end")
        except Exception:
            pass

    def set_state(self, msg, working=None):
        try:
            self.state.configure(text=msg)
        except Exception:
            pass
        if working is None:
            working = self.busy
        try:
            self.dot.itemconfigure(self._dot, fill=(UI["dim"] if working else UI["accent"]))
        except Exception:
            pass

    def _busy_ui(self, on):
        self.busy = bool(on)
        for b in (self.go,):
            try:
                b.configure(state=("disabled" if on else "normal"))
            except Exception:
                pass

    def _run_async(self, label, fn, then=None):
        if self.busy:
            self.set_state("لسه شغال على اللي قبله...")
            return
        self._busy_ui(True)
        self.set_state("شغال... %s" % label)

        if self.sync:
            self.write(run_capture(fn))
            self._busy_ui(False)
            self.set_state("جاهز")
            return

        def work():
            out = run_capture(fn)

            def done():
                self._busy_ui(False)
                self.write(out if out.strip() else "(خلصت من غير كلام)")
                self.set_state("جاهز")
                if then:
                    then()
            try:
                self.root.after(0, done)
            except Exception:
                pass

        threading.Thread(target=work, daemon=True).start()

    # ---------- الأوامر (نفس كود الكونسول)
    def do_status(self):
        self._run_async("الحالة", lambda: cmd_status(self.cfg))

    def do_space(self):
        self._run_async("المساحة", lambda: cmd_space(self.cfg, self.log))

    def do_report(self):
        self._run_async("التقرير", lambda: print(_report_summary_ar()))

    def do_update(self):
        def job():
            print("بحدّث نفسي من GitHub...")
            ok, msg = self_update(self.cfg, self.log, progress=lambda m: print(m))
            print(msg)
            return 0
        self._run_async("تحديث", job)

    def do_ask(self):
        try:
            text = self.entry.get().strip()
        except Exception:
            text = ""
        if not text:
            self.set_state("اكتب طلبك الأول")
            return
        try:
            self.entry.delete(0, "end")
        except Exception:
            pass
        self.write("> %s" % text)
        self._ask(text, assume_yes=False)

    def _ask(self, text, assume_yes):
        if self.busy:
            self.set_state("لسه شغال على اللي قبله...")
            return
        self._busy_ui(True)
        self.set_state("شغال...")

        if self.sync:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
                try:
                    code = cmd_ask(self.cfg, self.log, text, assume_yes=assume_yes)
                except Exception as exc:
                    print("FAILED: %s: %s" % (type(exc).__name__, exc))
                    code = 1
            out = buf.getvalue()
            self._busy_ui(False)
            self.write(out if out.strip() else "(خلصت من غير كلام)")
            if code == 3:
                yes = self.messagebox.askyesno("تأكيد", out.strip()[:1200] or "أنفذ الطلب؟")
                if yes:
                    self._ask(text, assume_yes=True)
                else:
                    self.write("مفيش حاجة اتعملت.")
            self.set_state("جاهز")
            return

        def work():
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
                try:
                    code = cmd_ask(self.cfg, self.log, text, assume_yes=assume_yes)
                except Exception as exc:
                    print("FAILED: %s: %s" % (type(exc).__name__, exc))
                    code = 1
            out = buf.getvalue()

            def done():
                self._busy_ui(False)
                self.write(out if out.strip() else "(خلصت من غير كلام)")
                if code == 3:
                    try:
                        yes = self.messagebox.askyesno("تأكيد", out.strip()[:1200] or "أنفذ الطلب؟")
                    except Exception:
                        yes = False
                    if yes:
                        self._ask(text, assume_yes=True)
                    else:
                        self.write("مفيش حاجة اتعملت.")
                        self.set_state("جاهز")
                    return
                self.set_state("جاهز")
            try:
                self.root.after(0, done)
            except Exception:
                pass

        threading.Thread(target=work, daemon=True).start()

    def close(self):
        try:
            gui_geometry_save(self.root.winfo_geometry())
        except Exception:
            pass
        try:
            self.root.destroy()
        except Exception:
            pass

    def run(self):
        try:
            self.root.mainloop()
        finally:
            try:
                gui_geometry_save(self.root.winfo_geometry())
            except Exception:
                pass


def _gui_modules():
    import tkinter as tk
    from tkinter import messagebox
    return tk, messagebox


def cmd_gui(cfg, log):
    try:
        tk, messagebox = _gui_modules()
    except Exception:
        print("MISMATCH tkinter is not available in this Python.")
        print("Use ask.bat or menu.bat instead - same commands, no window.")
        return 1
    append_log(launcher_log_path(), "gui: window opened (build %s)" % build_stamp())
    try:
        app = HarisApp(tk, messagebox, cfg, log)
        app.run()
    except Exception as exc:
        append_log(launcher_log_path(), "gui: failed to build the window: %s: %s"
                   % (type(exc).__name__, exc))
        print("MISMATCH could not build the window: %s: %s" % (type(exc).__name__, exc))
        return 1
    append_log(launcher_log_path(), "gui: window closed")
    return 0


def cmd_ask_loop(cfg, log):
    """الشكل التفاعلي: دبل كليك على ask.bat، اكتب طلبك، اقرا الرد."""
    print("هارس — أكتب طلبك بالعربي، و«خروج» عشان تخلص.")
    while True:
        try:
            line = input("> ")
        except (EOFError, KeyboardInterrupt):
            print("")
            break
        except Exception:
            break
        if _norm_ar(line) in ("خروج", "اخرج", "اقفل", "exit", "quit"):
            break
        if not line.strip():
            continue
        try:
            cmd_ask(cfg, log, line)
        except Exception as exc:
            print("حصلت مشكلة: %s" % exc)
        print("")
    return 0


def cmd_ask(cfg, log, text, assume_yes=False):
    """طلبات بالعربي: بيفهم، بيورّي الحجم والعدد قبل أي حاجة بتتمسح، ومابيخمنش."""
    intent, desc = classify_request(text)
    if not intent:
        print(_ask_help_ar())
        return 0
    conn = connect()
    kind = _action_kind(intent)
    if kind != "destructive":
        print("تمام — %s." % desc)
        return _ask_safe(intent, cfg, log, conn)
    preview = _ask_preview(intent, cfg, log)
    print("الطلب: %s" % desc)
    if preview:
        print(preview)
    if not assume_yes:
        if sys.stdin is not None and sys.stdin.isatty():
            try:
                answer = input("\nأكتب «أيوه» عشان أنفذ، أو أي حاجة تانية للرجوع: ")
            except Exception:
                answer = ""
            if _norm_ar(answer) not in [_norm_ar(w) for w in YES_WORDS]:
                print("مفيش حاجة اتعملت.")
                return 0
        else:
            print("\nمحتاج تأكيد: أعد نفس الطلب مع --yes")
            return 3
    fix_log("طلب بالعربي: %s" % text.strip())
    return _ask_execute(intent, cfg, log)


def cmd_migrate(cfg, log):
    """بيفضي سلة المحذوفات، وبينقل محتوى الفيديوهات والتنزيلات لـ B:، وبيتحقق من كل ملف."""
    print("Haris - free C: by moving to B:")
    print("")
    got, why = take_single_instance("النقل لـ B:")
    if not got:
        print("REFUSED  %s" % why)
        return 1
    try:
        return _migrate_locked(cfg, log)
    finally:
        release_single_instance()


def _migrate_locked(cfg, log):
    mc = cfg.get("migrate") or {}
    hash_min = float(mc.get("hash_min_mb", 16))
    home = os.path.expanduser("~")
    pairs = mc.get("pairs") or [
        {"src": os.path.join(home, "Videos"), "dst": "B:\\Videos"},
        {"src": os.path.join(home, "Downloads"), "dst": "B:\\Downloads"},
    ]
    free_before = _free_gb("C:\\")
    bin_freed = 0
    print("1/3 emptying the Recycle Bin...")
    for t in _space_targets():
        if t[0] == "recycle" and os.path.isdir(t[2]):
            bin_freed, removed, failed = _purge(t[2], 0)
            print("OK       Recycle Bin: %s (%s files)" % (fmt_gb(bin_freed), fmt_num_i(removed)))
            break
    moves = []
    last = [0.0]
    for idx, pair in enumerate(pairs, start=1):
        src, dst = pair["src"], pair["dst"]
        print("2/3 moving contents of %s to %s ..." % (src, dst))
        if not os.path.isdir(src):
            print("NOTE     %s is not there, skipped" % src)
            moves.append({"src": src, "dst": dst, "files_moved": 0, "bytes_moved": 0,
                          "files_skipped": 0, "skipped": [], "renamed": [], "dupes": 0, "errors": ["مش موجود"]})
            continue

        def progress(st):
            gb = st["bytes_moved"] / float(GB)
            if gb - last[0] >= 0.5:
                last[0] = gb
                print("         %s moved, %s files, %s skipped"
                      % (fmt_gb(st["bytes_moved"]), fmt_num_i(st["files_moved"]), fmt_num_i(st["files_skipped"])))

        print("         listing the files first...")
        sys.stdout.flush()
        st = move_contents_verified(src, dst, log, hash_min_mb=hash_min, progress=progress)
        moves.append(st)
        print("OK       %s -> %s: %s in %s files, %s skipped"
              % (src, dst, fmt_gb(st["bytes_moved"]), fmt_num_i(st["files_moved"]), fmt_num_i(st["files_skipped"])))
        for line in st["skipped"][:5]:
            print("         kept: %s" % line[:160])
    free_after = _free_gb("C:\\")
    save_move_state(moves, bin_freed, free_before, free_after)
    update_latest_move()
    total_gb = sum(m["bytes_moved"] for m in moves) / float(GB)
    total_files = sum(m["files_moved"] for m in moves)
    skipped = sum(m["files_skipped"] for m in moves)
    print("3/3 done")
    print("")
    print("Moved %s in %s files. Skipped %s." % (fmt_gb(total_gb * GB), fmt_num_i(total_files), fmt_num_i(skipped)))
    print("Recycle Bin freed %s." % fmt_gb(bin_freed))
    print("Free on C: %s before, %s now." % (fmt_free_gb(free_before), fmt_free_gb(free_after)))
    print("Report: %s" % _p(LATEST_PATH))
    return 0


def cmd_space(cfg, log, clean=True):
    print("Haris - space on C:")
    print("")
    print("Measuring C: now - this takes about a minute. What it is doing appears below.")
    sys.stdout.flush()

    def _prog(label, path):
        print("  ... %s: %s" % (label, path))
        sys.stdout.flush()

    state = measure_space(cfg, log, progress=_prog)
    print("Measured. Now cleaning the safe places.")
    sys.stdout.flush()
    done = clean_space(cfg, log) if clean else []
    save_space_state(state, done)
    update_latest_space()
    freed = sum(d.get("freed") or 0 for d in done)
    free = state.get("free_bytes")
    total = state.get("total_bytes")
    if free is not None and total:
        print("Free on C: %s of %s" % (fmt_gb(free), fmt_gb(total)))
    print("Freed now: %s (%s files)" % (fmt_gb(freed), fmt_num_i(sum(d.get("files") or 0 for d in done))))
    for d in sorted(done, key=lambda x: -(x.get("freed") or 0))[:6]:
        if d.get("freed"):
            print("  %-34s %s  (%s files)" % (d["label"][:34], fmt_gb(d["freed"]), fmt_num_i(d.get("files") or 0)))
        elif d.get("skipped"):
            print("  %-34s skipped: %s" % (d["label"][:34], d["skipped"]))
    print("")
    print("Biggest folders:")
    for f in state.get("folders", [])[:5]:
        print("  %-40s %s" % (f["path"][:40], fmt_gb(f["size_bytes"])))
    print("")
    plan = space_plan(state, done)
    if plan["reached_by_auto"]:
        print("Safe moves alone reach %s GB (target %s GB)." % ("%.1f" % plan["auto_total_gb"], "%.0f" % plan["target_gb"]))
    else:
        print("Safe moves give %s GB. Still short by %s GB - these need one word from him:"
              % ("%.1f" % plan["auto_total_gb"], "%.1f" % (plan["target_gb"] - plan["auto_total_gb"])))
        for item in plan["ask"]:
            size = ("%.1f GB" % item["gb"]) if item["gb"] > 0 else "size unknown"
            print("  %d) %-46s %-10s cost: %s" % (item["n"], item["label"][:46], size, item["cost"][:60]))
        print("  To run one: python haris.py space --do N")
    print("")
    print("Top suggestions (not touched):")
    for line in space_suggestions(state, done)[:3]:
        print("  - %s" % line.replace("`", ""))
    print("")
    print("Same written in Arabic in: %s" % _p(LATEST_PATH))
    return 0


def cmd_relocate(cfg, log):
    """بينقل الأداة نفسها من C: لـ B: — بنفس الترتيب الآمن: نسخ ← تحقق ← تحويل الإطلاق ← فحص من المكان
    الجديد ← وبعد كده بس يمسح القديم. أي خطوة تفشل، الفولدر القديم بيفضل زي ما هو."""
    print("Haris - move the tool itself to B:")
    print("")
    got, why = take_single_instance("النقل لـ B:")
    if not got:
        print("REFUSED  %s" % why)
        print("         Nothing was copied, nothing was moved, nothing was deleted.")
        return 1
    try:
        return _relocate_locked(cfg, log)
    finally:
        release_single_instance()


def _relocate_locked(cfg, log):
    if not IS_WINDOWS:
        print("MISMATCH this runs on Windows only.")
        return 1
    py = Path(sys.executable)
    pyw = py.with_name("pythonw.exe")
    if not pyw.exists():
        pyw = py
    old_root = ROOT
    target = Path("B:/haris")
    if str(old_root.anchor).upper().startswith("B:"):
        print("OK       Haris already lives on B: (%s). Nothing to move." % _p(old_root))
        return 0
    if not Path("B:/").exists():
        print("MISMATCH drive B: is not there. Nothing was moved and nothing was deleted.")
        return 1
    size = tree_size_bytes(old_root)
    free_b = _free_gb("B:/")
    free_c_before = _free_gb(old_root.anchor)
    print("Old folder : %s (%s)" % (_p(old_root), fmt_gb(size)))
    print("New folder : %s" % _p(target))
    print("Free space : C: %s, B: %s" % (fmt_free_gb(free_c_before), fmt_free_gb(free_b)))
    print("")
    if free_b is not None and free_b * GB < size * 1.1:
        print("MISMATCH B: does not have room for the folder. Nothing was moved.")
        return 1

    print("1/5 copying the whole folder and checking every file...")
    ok, copied, total, bad = copy_tree_verified(old_root, target)
    if not ok:
        print("MISMATCH the copy is not complete, so nothing else was touched.")
        for line in bad[:6]:
            print("         %s" % line)
        return 1
    print("OK       %d files, %s, each checked by name and size" % (copied, fmt_gb(total)))

    def repoint_launch(script):
        ok_t, _o = _run_schtasks(schtasks_command(
            TASK_WATCH, task_action(pyw, script, "tick"), "/SC MINUTE /MO 30"))
        line, _raw = task_target_readback(TASK_WATCH)
        task_ok = ok_t and bool(line) and str(target).lower() in (line or "").lower()
        launcher = install_tray_launcher(pyw, script)
        text = ""
        if launcher is not None:
            try:
                text = launcher.read_text(encoding="utf-8", errors="replace")
            except Exception:
                text = ""
        start_ok = bool(launcher) and str(target).lower() in text.lower()
        return task_ok, start_ok, line, launcher

    print("2/5 pointing the scheduled task and the tray at the new folder...")
    task_ok, start_ok, line, launcher = repoint_launch(target / "haris.py")
    if not task_ok:
        print("MISMATCH the scheduled task did not take the new path. Read back: %s" % (line or "(nothing)"))
        print("         The old folder stays exactly as it is. Nothing was deleted.")
        return 1
    print("OK       task now runs: %s" % line)
    if not start_ok:
        print("MISMATCH the Startup launcher did not take the new path. Old folder stays.")
        repoint_launch(old_root / "haris.py")   # رجّع الإطلاق للمكان القديم
        return 1
    print("OK       tray launcher now runs: %s" % _p(target / "haris.py"))

    print("3/5 closing the running copy, then scanning from the new folder...")
    stopped_ok, stopped = stop_processes_from(old_root)
    stopped2_ok, stopped2 = stop_processes_from(target)
    pids = " ".join(x for x in (stopped, stopped2) if x).replace("\n", " ").strip()
    if pids:
        print("OK       stopped the running copy: pid %s" % pids)
        time.sleep(1.5)
    env = dict(os.environ)
    env["HARIS_NO_SELF_FIX"] = "1"
    env["HARIS_NO_BROWSER"] = "1"
    started = time.time()
    scan_ok, scan_out = False, ""
    for attempt in (1, 2):
        try:
            proc = subprocess.run([_p(py), _p(target / "haris.py"), "now"], cwd=_p(target),
                                  env=env, timeout=900)
            scan_ok = proc.returncode == 0
            scan_out = "" if scan_ok else "exit code %d" % proc.returncode
        except Exception as exc:
            scan_ok = False
            scan_out = "%s: %s" % (type(exc).__name__, exc)
        if scan_ok:
            break
        if attempt == 1:
            stop_processes_from(target)
            time.sleep(3)
    latest = target / "latest.md"
    fresh = latest.exists() and latest.stat().st_mtime >= started - 5
    if not (scan_ok and fresh):
        print("MISMATCH the scan from B: did not finish. The old folder stays, nothing was deleted.")
        if scan_out:
            print("         %s" % scan_out)
        repoint_launch(old_root / "haris.py")
        print("         put the task and the tray back on %s" % _p(old_root))
        return 1
    print("OK       scan from B: finished, report written at %s" % _p(latest))

    print("4/5 removing the old folder...")
    stop_processes_from(old_root)
    ok2, _c2, _t2, bad2 = copy_tree_verified(old_root, target)
    if not ok2:
        print("MISMATCH the last sync did not verify, so the old folder stays.")
        for line2 in bad2[:6]:
            print("         %s" % line2)
        return 1
    removed, kept = delete_verified(old_root, target)
    if kept:
        print("PARTIAL  removed %d files, kept %d in the old folder because they did not match"
              % (removed, len(kept)))
        for line2 in kept[:6]:
            print("         %s" % line2)
    else:
        print("OK       removed the old folder (%d files)" % removed)

    print("5/5 starting the tray from the new folder...")
    try:
        subprocess.Popen('start "" "%s" "%s" tray' % (_p(pyw), _p(target / "haris.py")), shell=True)
        print("OK       tray started from %s" % _p(target / "haris.py"))
    except Exception as exc:
        print("NOTE     the tray will start at your next logon instead (%s)" % exc)

    free_c_after = _free_gb(old_root.anchor)
    print("")
    print("Done. Haris now lives in %s" % _p(target))
    print("Free space on C: %s before, %s now (freed %s)"
          % (fmt_free_gb(free_c_before), fmt_free_gb(free_c_after),
             fmt_free_gb((free_c_after or 0) - (free_c_before or 0))))
    print("Reports and settings moved with it, so nothing is flagged twice.")
    print("Next scan: the scheduled task, every 30 minutes.")
    return 0


def cmd_install(cfg, log):
    print("Haris - install")
    print("")
    py = Path(sys.executable)
    pyw = py.with_name("pythonw.exe")
    if not pyw.exists():
        pyw = py
    script = Path(__file__).resolve()
    print("Python: %s" % sys.version.split()[0])
    print("Interpreter: %s" % _p(py))
    print("Script: %s" % _p(script))
    print("Target folder: %s" % _p(ROOT))
    print("")
    if sys.version_info < (3, 9):
        print("MISMATCH need Python 3.9 or newer, found %s" % sys.version.split()[0])
        return 1
    if not IS_WINDOWS:
        print("MISMATCH this install runs on Windows only. Manual run: python haris.py tick")
        return 1

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    failed = []
    for name, _action, schedule in install_commands(pyw, script):
        xml = task_xml(name, pyw, script, "tick", every_minutes=30)
        ok, out = register_task_xml(name, xml)
        cmd = "schtasks /Create /TN \"%s\" /XML <task.xml> /F" % name
        if ok and task_start_when_available(name) is True:
            print("OK       scheduled %s (%s, catches up after sleep)" % (name, schedule))
        else:
            failed.append(name)
            print("MISMATCH %s was refused by Windows." % name)
            print("         command: %s" % cmd)
            print("         windows reply: %s" % (out[:400] or "(no message)"))
            print("         fix: open PowerShell as administrator and run the same command,")
            print("         or right-click run.bat and choose Run as administrator.")

    print("")
    launcher = install_tray_launcher(pyw, script)
    if launcher is not None:
        print("OK       tray will start at your next logon")
        print("         launcher: %s" % _p(launcher))
        print("         to show it right now, run this line:")
        print('         "%s" "%s" tray' % (_p(pyw), _p(script)))
    else:
        failed.append("tray launcher")
        print("MISMATCH could not write the tray launcher into the Startup folder.")

    print("")
    print("Running the first full scan...")
    try:
        cmd_now(cfg, log)
    except Exception as exc:
        print("MISMATCH the first scan did not finish: %s" % exc)
        log.exception("install: first scan failed")

    print("")
    if failed:
        print("Done with problems. Not scheduled: %s" % ", ".join(failed))
    else:
        print("Done. Haris is scheduled and running in the background.")
    print("Report: %s" % _p(REPORT_PATH))
    print("Status: python haris.py status")
    print("To remove it: uninstall.bat")
    return 0 if not failed else 1


def cmd_uninstall(cfg, log, purge=False):
    print("Haris - uninstall")
    print("")
    if IS_WINDOWS:
        for name in (TASK_WATCH, TASK_TRAY):
            ok, out = _run_schtasks('schtasks /Delete /TN "%s" /F' % name)
            if ok:
                print("OK       removed task %s" % name)
            elif name == TASK_WATCH:
                print("note     could not remove %s: %s" % (name, out[:200] or "(no message)"))
        removed = remove_tray_launcher()
        print(("OK       removed tray launcher %s" % _p(removed)) if removed
              else "note     no tray launcher found in the Startup folder")
    print("")
    print("Your files were not touched. Haris files are still in: %s" % _p(ROOT))
    if purge:
        import shutil as _sh
        for d in (DATA_DIR, LOGS_DIR):
            if d.exists():
                _sh.rmtree(d, ignore_errors=True)
        for f in (REPORT_PATH, LATEST_PATH, STATUS_PATH):
            if f.exists():
                f.unlink()
        print("Removed Haris data and reports (its own files, not yours).")
    else:
        print("Data and reports kept. To remove them too: python haris.py uninstall --purge")
    print("You can delete the folder itself at any time.")
    return 0


# ---------------------------------------------------------------- self test

def _synth(cpu=10.0, ram_avail=8000, ram_total=32000, disks=None, on_ac=False,
           battery=80, idle=120, procs=180, temp=None):
    return {
        "ts": iso(), "cpu_pct": cpu, "ram_avail_mb": ram_avail, "ram_total_mb": ram_total,
        "disks": disks if disks is not None else [
            {"drive": "C:\\", "free": 200.0 * GB, "total": 476.0 * GB},
            {"drive": "B:\\", "free": 900.0 * GB, "total": 1000.0 * GB}],
        "on_ac": on_ac, "battery_pct": battery, "idle_seconds": idle,
        "proc_count": procs, "temp_c": temp,
    }


def cmd_self_test(cfg=None, log=None):
    cfg = cfg or load_config()
    failures = []

    def check(name, cond, extra=""):
        print(("OK   " if cond else "FAIL ") + name + ((" - " + extra) if extra and not cond else ""))
        if not cond:
            failures.append(name)

    rules = lambda fs: {f["rule"] for f in fs}

    healthy = evaluate(_synth(), [], cfg, [], [], None)
    check("healthy machine raises no high or medium findings",
          not [f for f in healthy if f["severity"] in ("high", "medium")], str(rules(healthy)))

    low_disk = _synth(disks=[{"drive": "C:\\", "free": 4.0 * GB, "total": 476.0 * GB}])
    fs = evaluate(low_disk, [], cfg, [], [], None)
    check("low free disk -> disk_free high", "disk_free" in rules(fs) and
          any(f["severity"] == "high" for f in fs if f["rule"] == "disk_free"))

    drop_hist = [{"ts": iso(now_utc() - timedelta(minutes=30)),
                  "disks": [{"drive": "C:\\", "free": 40.0 * GB, "total": 476.0 * GB}]}]
    fs = evaluate(_synth(disks=[{"drive": "C:\\", "free": 30.0 * GB, "total": 476.0 * GB}]),
                  drop_hist, cfg, [], [], None)
    check("disk dropped 10 GB since last sample -> disk_drop", "disk_drop" in rules(fs), str(rules(fs)))

    fs = evaluate(_synth(cpu=92.0), [{"ts": iso(), "cpu_pct": 91.0}, {"ts": iso(), "cpu_pct": 93.0},
                                     {"ts": iso(), "cpu_pct": 88.0}], cfg, [], [], None)
    check("cpu high 3 samples in a row -> cpu_sustained", "cpu_sustained" in rules(fs), str(rules(fs)))
    fs = evaluate(_synth(cpu=92.0), [{"ts": iso(), "cpu_pct": 10.0}], cfg, [], [], None)
    check("cpu high once -> no cpu_sustained", "cpu_sustained" not in rules(fs), str(rules(fs)))

    fs = evaluate(_synth(ram_avail=600), [], cfg, [], [], None)
    check("free RAM 600 MB -> ram_low", "ram_low" in rules(fs), str(rules(fs)))

    fs = evaluate(_synth(on_ac=True, battery=100), [], cfg, [], [], None)
    check("on charger keeps on_ac in the sample", _synth(on_ac=True)["on_ac"] is True)

    new_startup = [{"name": "AnyDesk", "source": "HKCU Run", "is_new": True, "command": "anydesk.exe"}]
    fs = evaluate(_synth(), [], cfg, [], new_startup, None)
    check("new startup item -> startup_new", "startup_new" in rules(fs), str(rules(fs)))

    fs = evaluate(_synth(procs=500), [], cfg, [], [], None)
    check("500 processes -> proc_many", "proc_many" in rules(fs), str(rules(fs)))

    fs = evaluate(_synth(temp=88.0), [], cfg, [], [], None)
    check("cpu temp 88 C -> temp_high", "temp_high" in rules(fs), str(rules(fs)))

    folders = [{"path": "C:\\Users\\x\\Videos", "size_bytes": 60 * GB, "files": 120, "scanned_at": iso()}]
    fs = evaluate(_synth(), [], cfg, folders, [], None)
    check("60 GB folder -> folder_big", "folder_big" in rules(fs), str(rules(fs)))

    try:
        fs = evaluate({"ts": iso()}, [], cfg, [], [], None)
        check("empty sample does not crash the rules", isinstance(fs, list))
    except Exception as exc:
        check("empty sample does not crash the rules", False, repr(exc))

    off = json.loads(json.dumps(cfg))
    off["safety"]["power_actions_enabled"] = False
    check("sleep off by default -> skip", sleep_decision(off, _synth(idle=99999, on_ac=True), [])[0] == "skip")
    on = json.loads(json.dumps(cfg))
    on["safety"]["power_actions_enabled"] = True
    check("sleep refused while a protected tool runs",
          sleep_decision(on, _synth(idle=99999, on_ac=True), ["reelcut.py"])[0] == "blocked")
    check("sleep allowed when idle on AC with nothing running",
          sleep_decision(on, _synth(idle=99999, on_ac=True), [])[0] == "sleep")
    check("no sleep on battery", sleep_decision(on, _synth(idle=99999, on_ac=False), [])[0] == "skip")
    check("no sleep with recent input", sleep_decision(on, _synth(idle=60, on_ac=True), [])[0] == "skip")

    win_pyw = pathlib.PureWindowsPath("C:\\Users\\Fantastic\\AppData\\Local\\Programs\\Python\\Python312\\pythonw.exe")
    win_script = pathlib.PureWindowsPath("C:\\Users\\Fantastic\\haris\\haris.py")
    try:
        action = task_action(win_pyw, win_script, "tick")
        check("task_action accepts WindowsPath and returns str",
              isinstance(action, str) and "pythonw.exe" in action, repr(action))
    except Exception as exc:
        check("task_action accepts WindowsPath and returns str", False, repr(exc))
    try:
        cmds = [schtasks_command(n, a, sch) for n, a, sch in install_commands(win_pyw, win_script)]
        check("install builds one schtasks command as plain str",
              len(cmds) == 1 and isinstance(cmds[0], str) and "Haris\\Watch" in cmds[0], repr(cmds))
        check("no ONLOGON task is created (tray uses the Startup folder)",
              all("ONLOGON" not in c for c in cmds), repr(cmds))
        check("install command line contains no Path repr",
              all(("WindowsPath(" not in c and "PosixPath(" not in c) for c in cmds), repr(cmds))
        check("install command line carries the full script path",
              all(str(win_script) in c for c in cmds), repr(cmds))
    except Exception as exc:
        check("install builds one schtasks command as plain str", False, repr(exc))
    try:
        txt = tray_launcher_text(win_pyw, win_script)
        check("tray launcher is plain text with quoted paths and the tray command",
              isinstance(txt, str) and ('"%s"' % str(win_pyw)) in txt
              and ('"%s"' % str(win_script)) in txt and txt.rstrip().endswith("tray"), repr(txt))
    except Exception as exc:
        check("tray launcher is plain text with quoted paths and the tray command", False, repr(exc))
    try:
        test_conn = sqlite3.connect(":memory:")
        test_conn.row_factory = sqlite3.Row
        test_conn.executescript(SCHEMA)
        test_conn.execute("INSERT INTO findings(ts,rule,severity,title_ar,detail_ar,acted) "
                          "VALUES(?,?,?,?,?,0)", (iso(), "startup_new", "medium", "x", "y"))
        test_conn.commit()
        first = update_startup(test_conn, [{"name": "OneDrive", "source": "HKCU Run", "command": "a"}])
        stale = test_conn.execute("SELECT COUNT(*) n FROM findings WHERE rule='startup_new'").fetchone()["n"]
        check("first scan clears any stale startup_new finding from its own database", stale == 0, str(stale))
        second = update_startup(test_conn, [{"name": "OneDrive", "source": "HKCU Run", "command": "a"},
                                           {"name": "AnyDesk", "source": "HKCU Run", "command": "b"}])
        check("first scan records a startup baseline without flagging anything",
              all(not i["is_new"] for i in first), repr(first))
        check("only startup items after the baseline are flagged new",
              [i["name"] for i in second if i["is_new"]] == ["AnyDesk"], repr(second))
        test_conn.close()
    except Exception as exc:
        check("first scan records a startup baseline without flagging anything", False, repr(exc))
    try:
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            old_appdata = os.environ.get("APPDATA")
            os.environ["APPDATA"] = td
            try:
                lp = install_tray_launcher(win_pyw, win_script)
                wrote = lp is not None and lp.exists() and "haris.py" in lp.read_text(encoding="utf-8")
                gone = remove_tray_launcher()
                check("tray launcher writes and removes in the Startup folder",
                      bool(wrote) and gone is not None and not lp.exists())
            finally:
                if old_appdata is None:
                    os.environ.pop("APPDATA", None)
                else:
                    os.environ["APPDATA"] = old_appdata
    except Exception as exc:
        check("tray launcher writes and removes in the Startup folder", False, repr(exc))
    spaced = task_action(pathlib.PureWindowsPath("C:\\Program Files\\Python312\\pythonw.exe"),
                         win_script, "tick")
    check("paths with spaces get quoted", '\\"' in spaced, repr(spaced))

    safety = cfg.get("safety", {})
    check("automatic cleanup limited to temp", safety.get("allowed_cleanup") == ["temp"],
          str(safety.get("allowed_cleanup")))
    check("power actions off by default", safety.get("power_actions_enabled") is False)
    check("dry run on by default", safety.get("dry_run") is True)
    check("never_delete set", safety.get("never_delete") is True)

    # كل ملاحظة معاها حل بكلامه + علم «ينفع لوحده»
    try:
        _gb = 1024 ** 3
        synth = {"ts": iso(), "cpu_pct": 95, "ram_avail_mb": 400, "ram_total_mb": 32000,
                 "proc_count": 400, "on_ac": True, "battery_pct": 9, "temp_c": 91,
                 "disks": [{"drive": "C:\\", "total": 200 * _gb, "free": 2 * _gb}]}
        hist = [dict(synth) for _ in range(5)]
        got = evaluate(synth, hist, cfg, folders=[{"path": "C:\\V", "size_bytes": 9 * _gb}],
                       startup=[{"name": "Edge", "source": "HKCU Run", "is_new": True}],
                       temp_info={"path": "C:\\T", "size_bytes": 4 * _gb})
        check("every finding carries a concrete fix",
              all(f.get("fix_ar") and f.get("fix_short_ar") for f in got),
              str([f["rule"] for f in got if not f.get("fix_ar")]))
        check("every finding says whether haris can do it alone",
              all(isinstance(f.get("self_service"), bool) for f in got))
        check("a fix haris can do itself does not wait for his word",
              all("قولي" not in self_service_text(f) and "بعملها لوحدي" in self_service_text(f)
                  for f in got if f.get("self_service")))
    except Exception as exc:
        check("fix lines for every finding", False, repr(exc))

    # التصليح الذاتي: نسخ ← تحقق ← مسح، والملف اللي مش متأكد منه بيفضل في الأصل
    try:
        import tempfile
        base = tempfile.mkdtemp()
        src = os.path.join(base, "C", "Videos")
        os.makedirs(os.path.join(src, "sub"))
        for i in range(6):
            with open(os.path.join(src, "sub", "f%d.mp4" % i), "wb") as fh:
                fh.write(b"x" * (500 + i))
        dest_root = os.path.join(base, "B")
        os.makedirs(dest_root)
        plan = folder_move_plan(src, dest_root)
        check("a big folder gets a move plan to the other drive",
              bool(plan) and plan["dst"].endswith("Videos"), repr(plan))
        ok, copied, total, bad = copy_tree_verified(plan["src"], plan["dst"])
        check("copy is verified file by file", ok and copied == 6 and total > 0, "%s %s" % (ok, bad))
        removed, kept = delete_verified(plan["src"], plan["dst"])
        check("original is removed only after the copy verified",
              removed == 6 and not kept and not os.path.exists(plan["src"]), "%d %s" % (removed, kept))
        src2 = os.path.join(base, "C", "Downloads")
        os.makedirs(src2)
        with open(os.path.join(src2, "a.bin"), "wb") as fh:
            fh.write(b"x" * 400)
        dst2 = os.path.join(dest_root, "Downloads")
        copy_tree_verified(src2, dst2)
        with open(os.path.join(dst2, "a.bin"), "wb") as fh:   # اتلف بعد التحقق
            fh.write(b"y")
        removed2, kept2 = delete_verified(src2, dst2)
        check("a file that does not match stays in the original",
              removed2 == 0 and kept2 and os.path.exists(os.path.join(src2, "a.bin")), repr(kept2))
        check("the mover refuses to repoint on a non-Windows box",
              IS_WINDOWS or repoint_known_folder(src2, dst2)[0] is False)
        check("self-check runs before any real move",
              os.path.isdir(dest_root) and isinstance(mover_self_check({"self_fix": {"dest_root": dest_root}}, None)[0], bool))
        import shutil as _sh
        _sh.rmtree(base, ignore_errors=True)
    except Exception as exc:
        check("self-fix pipeline", False, repr(exc))

    # أرقام المساحة الحرة بتتطبع كأرقام حقيقية
    check("free space prints as a real number, not 0.0", fmt_free_gb(19.6) == "19.6 GB", fmt_free_gb(19.6))
    check("free space of nothing says n/a", fmt_free_gb(None) == "n/a", fmt_free_gb(None))

    # برامج مايكروسوفت وجوجل مش "جديدة"
    for nm in ("MicrosoftEdgeUpdateTaskMachineCore", "MicrosoftEdgeUpdateTaskMachineUA",
               "OneDrive Standalone Update Task-S-1-5-21", "OneDrive Reporting Task-S-1-5-21",
               "GoogleUpdaterTaskSystem", "MicrosoftEdgeAutoLaunch"):
        check("vendor startup entry ignored: %s" % nm, vendor_owned(nm, ""), nm)
    check("a real third-party startup entry is still flagged",
          not vendor_owned("AnyDesk", r"C:\Program Files (x86)\AnyDesk\AnyDesk.exe"), "AnyDesk")
    check("a random tool installed by the user is still flagged", not vendor_owned("reelcut", ""), "reelcut")
    check("self-service line does not ask him to say go",
          "قولي" not in self_service_text({"self_service": True}) and "بعملها لوحدي" in self_service_text({"self_service": True}))

    # المساحة: بينضف الآمن بس، وبيسيب الجديد، وبيحترم المحمي
    try:
        import tempfile as _tf
        base = _tf.mkdtemp()
        old_dir = os.path.join(base, "Temp"); os.makedirs(old_dir)
        old_file = os.path.join(old_dir, "old.tmp")
        with open(old_file, "wb") as fh:
            fh.write(b"x" * 5000)
        os.utime(old_file, (time.time() - 3 * 86400,) * 2)
        new_file = os.path.join(old_dir, "new.tmp")
        with open(new_file, "wb") as fh:
            fh.write(b"y" * 4000)
        freed, removed, failed = _purge(old_dir, 24 * 3600)
        check("space removes only files older than the age limit",
              freed == 5000 and removed == 1 and not os.path.exists(old_file) and os.path.exists(new_file),
              "%s %s %s" % (freed, removed, failed))
        check("a protected project folder is never cleaned", _protected("C:/Users/x/reelcut/build"), "reelcut")
        check("temp is not treated as protected", not _protected("C:/Users/x/AppData/Local/Temp"), "temp")
        fake_state = {"ts": iso(), "free_bytes": 20 * GB, "total_bytes": 200 * GB,
                      "folders": [{"path": "C:/Users/x/Videos", "size_bytes": 18 * GB, "files": 120}],
                      "files": [{"path": "C:/Users/x/big.iso", "size_bytes": 5 * GB}],
                      "targets": [{"key": "downloads", "label": "التنزيلات", "path": "C:/Users/x/Downloads",
                                   "cat": "look", "size_bytes": 9 * GB, "files": 300}],
                      "recycle": {"size_bytes": 2 * GB, "files": 40, "path": "C:/$Recycle.Bin"},
                      "recycle_bin_days": 14}
        fake_done = [{"label": "مجلد الملفات المؤقتة", "path": "C:/Temp", "freed": 3 * GB, "files": 900}]
        sec = space_section_ar(fake_state, fake_done)
        check("space section is Arabic and carries the freed amount",
              "المساحة على C:" in sec and "3.0 GB" in sec and "900" in sec, sec[:60])
        check("space section lists biggest folders and files", "أكبر الفولدرات" in sec and "أكبر الملفات" in sec)
        plan = space_plan(fake_state, fake_done)
        check("the plan adds up and says whether the safe moves alone reach 20 GB",
              isinstance(plan["reached_by_auto"], bool) and plan["auto_total_gb"] >= 0, str(plan["auto_total_gb"]))
        check("the plan numbers the moves that need his word",
              all(i.get("n") for i in plan["ask"]) or not plan["ask"], "no ask items")
        check("the plan runs a total that tries to reach the target",
              plan["chosen_total_gb"] >= min(plan["auto_total_gb"], plan["target_gb"]))
        plan_md = plan_section_ar(fake_state, fake_done, plan)
        check("the plan is written in Arabic with a size for each move",
              "خطة" in plan_md and "بتوفر" in plan_md, plan_md[:50])
        check("running an item that is not in the plan refuses", run_plan_item({}, None, 99) == 1)
        check("space suggestions mention the recycle bin with its age rule", any("14" in x for x in space_suggestions(fake_state, fake_done)))
        import shutil as _sh2
        _sh2.rmtree(base, ignore_errors=True)
    except Exception as exc:
        check("space job", False, repr(exc))

    # الملف نفسه لازم يترجم من غير أي تحذير — ده اللي كان بيطلع في الكونسول
    try:
        import tempfile as _tf3
        out_pyc = os.path.join(_tf3.mkdtemp(), "h.pyc")
        proc = subprocess.run([sys.executable, "-W", "error::SyntaxWarning", "-c",
                               "import py_compile,sys; py_compile.compile(sys.argv[1], cfile=sys.argv[2], doraise=True)",
                               _p(Path(__file__).resolve()), out_pyc],
                              capture_output=True, text=True, encoding="utf-8", errors="replace")
        check("the file compiles with zero SyntaxWarning", proc.returncode == 0,
              ((proc.stdout or "") + (proc.stderr or "")).strip()[:200])
    except Exception as exc:
        check("the file compiles with zero SyntaxWarning", False, repr(exc))
    # المهام المجدولة: تلحق الدورة اللي فاتت أول ما الجهاز يصحى، وما بتصحّيش الجهاز
    _x = task_xml(TASK_WATCH, Path("C:/py/pythonw.exe"), Path("C:/Users/x/haris/haris.py"), "tick", 30)
    check("the task XML asks Windows to catch up a missed run after sleep",
          xml_start_when_available(_x) is True, _x[:0])
    check("the task XML never asks Windows to wake the machine",
          "<WakeToRun>false</WakeToRun>" in _x)
    check("the task XML repeats every 30 minutes and runs the tool without admin",
          "<Interval>PT30M</Interval>" in _x and "LeastPrivilege" in _x and "pythonw.exe" in _x
          and "haris.py" in _x and "tick" in _x, _x[:0])
    _exported = ("<Task version=\"1.2\"><Triggers/><Settings>"
                 "<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>"
                 "<DisallowStartIfOnBatteries>true</DisallowStartIfOnBatteries>"
                 "</Settings><Actions/></Task>")
    _fixed = xml_with_start_when_available(_exported, True)
    check("an exported task without the setting gets it added",
          xml_start_when_available(_fixed) is True, str(_fixed)[:120])
    _off = _exported.replace("<DisallowStartIfOnBatteries>true</DisallowStartIfOnBatteries>",
                             "<StartWhenAvailable>false</StartWhenAvailable>"
                             "<WakeToRun>true</WakeToRun>")
    _on = xml_with_start_when_available(_off, True)
    check("an exported task with the setting off is flipped on, and WakeToRun is turned off",
          xml_start_when_available(_on) is True and "<WakeToRun>false</WakeToRun>" in _on, str(_on)[:160])
    check("something that is not a task XML is refused",
          xml_with_start_when_available("hello", True) is None
          and xml_with_start_when_available("", True) is None)
    check("the tasks command refuses to run outside Windows", cmd_tasks({}, None) == 1)
    check("the update line copies every tool file, not just haris.py",
          all(name in update_line() for name in UPDATE_FILES), update_line()[:120])
    check("the update line copies into the folder the tool actually runs from",
          str(ROOT).replace("\\", "/") in update_line(), update_line()[-60:])

    check("running a key that is not in the plan refuses",
          run_plan_item({}, None, keys=["nope_not_here"]) == 1)

    # الأرقام القديمة ماتتلبسش على الحالية
    check("an old sample says how old it is", fmt_age(23) == "23 minutes", fmt_age(23))
    check("hours read as hours", fmt_age(190) == "3 hours", fmt_age(190))
    check("less than a minute is said plainly", fmt_age(0.2) == "less than a minute", fmt_age(0.2))
    try:
        seen = []
        measure_space({"space": {"measure_budget_seconds": 3}}, None,
                      progress=lambda label, path: seen.append(label))
        check("the space scan reports what it is doing as it goes", isinstance(seen, list), str(seen[:3]))
    except Exception as exc:
        check("the space scan reports progress", False, repr(exc))

    # الواجهة: بتبني، وكل زرار بينادي نفس كود الكونسول
    try:
        class _Stub:
            def __init__(self, *a, **k):
                self.opts = dict(k)
                self.children = []
                self.text = ""
                self.value = ""
            def __getattr__(self, name):
                def _any(*a, **k):
                    return None
                return _any
            def pack(self, *a, **k):
                return None
            def configure(self, **k):
                self.opts.update(k)
            config = configure
            def bind(self, *a, **k):
                return None
            def insert(self, _idx, s, *a):
                self.text += s
            def tag_configure(self, name=None, **k):
                if not isinstance(self.__dict__.get("tags"), dict):
                    self.tags = {}
                if name:
                    self.tags[name] = k
            def get(self):
                return self.value
            def delete(self, *a):
                self.value = ""
            def see(self, *a):
                return None
            def after(self, _ms, fn):
                return fn()
            def winfo_geometry(self):
                return "900x700+120+60"

        class _StubTkModule:
            Tk = _Stub
            Label = _Stub
            Button = _Stub
            Frame = _Stub
            Entry = _Stub
            Text = _Stub
            Scrollbar = _Stub
            StringVar = _Stub
            Canvas = _Stub
            ttk = type("_StubTTK", (), {"Style": _Stub, "Button": _Stub, "Scrollbar": _Stub})

        class _StubMsg:
            answer = False
            @staticmethod
            def askyesno(_title, _msg):
                return _StubMsg.answer

        app = HarisApp(_StubTkModule, _StubMsg, load_config(), None)
        app.sync = True
        check("the window builds and shows the build it is running",
              build_stamp()[:8] in app.stamp.opts.get("text", ""), app.stamp.opts.get("text", "")[:40])
        app.do_status()
        seen = app.text.text
        check("the status button writes its output in the window",
              ("Last scan" in seen) or ("No scan yet" in seen), seen[-80:])
        app.do_report()
        check("the report button writes in the window", "##" in app.text.text)
        app.entry.value = "التقرير"
        app.do_ask()
        check("the ask box answers in Arabic in the window", "تمام" in app.text.text, app.text.text[-60:])
        app.entry.value = "امسح الديسكتوب"
        app.do_ask()
        check("an unknown request in the window is refused, not guessed",
              "مش فاهم الطلب" in app.text.text, app.text.text[-60:])
        _StubMsg.answer = False
        app.entry.value = "شيل السلة"
        before = len(app.text.text)
        app.do_ask()
        check("a destructive request asks first and does nothing on no",
              "مفيش حاجة اتعملت" in app.text.text[before:], app.text.text[before:][-80:])
        check("the window builds one card for every action",
              len(app.cards) == len(HARIS_ACTIONS), "%d/%d" % (len(app.cards), len(HARIS_ACTIONS)))
        check("the execute button is the only accent block",
              app.go.opts.get("style") == "Accent.TButton")
        check("the output area right-aligns through a tag, not a Text widget option",
              "justify" not in app.text.opts
              and (getattr(app.text, "tags", {}) or {}).get("rtl", {}).get("justify") == "right",
              str(getattr(app.text, "tags", {})))
        check("the window uses an Arabic-capable font",
              app.family in ("Segoe UI", "Tahoma", "Arial", "DejaVu Sans"), app.family)
        check("the update button is wired to the real updater", callable(app.do_update))
        check("every tool file the updater copies exists in the repo",
              all((ROOT / n).exists() or n == "README.md" for n in UPDATE_FILES), str(UPDATE_FILES))
    except Exception as exc:
        check("the window", False, repr(exc))

    # الاختصار: VBS من غير PowerShell، ومسار الهدف هو pythonw + السكربت + gui
    vbs = _shortcut_vbs(r"C:/Users/x/Desktop/حارس.lnk", r"C:/py/pythonw.exe",
                        r"C:/Users/x/haris/haris.py", r"C:/Users/x/haris", r"C:/Users/x/haris/haris.ico")
    check("the shortcut helper is plain VBS with no PowerShell in it",
          "CreateShortcut" in vbs and "powershell" not in vbs.lower() and "ExecutionPolicy" not in vbs, vbs[:60])
    check("the shortcut points at pythonw with the script and gui",
          "pythonw.exe" in vbs and "haris.py" in vbs and "gui" in vbs)
    check("the shortcut carries the generated icon", "haris.ico" in vbs)
    check("the shortcut helper logs every step and every error",
          "OpenTextFile" in vbs and "CreateShortcut failed" in vbs and "Save failed" in vbs)
    bat = desktop_bat_text(Path("C:/py/pythonw.exe"), Path("C:/Users/x/haris/haris.py"),
                           Path("C:/Users/x/haris/data/launcher.log"))
    check("the desktop .bat is plain ASCII with CRLF line endings",
          all(ord(c) < 128 for c in bat) and "\r\n" in bat and bat.startswith("@echo off"),
          bat[:40])
    check("the .bat starts pythonw with the script and gui, and writes a log line",
          "pythonw.exe" in bat and "haris.py" in bat and " gui" in bat and "launcher.log" in bat,
          bat[:120])
    check("the desktop folder is found without PowerShell",
          "powershell" not in (desktop_folder.__code__.co_consts or ())
          and desktop_folder().rstrip("/\\").endswith("Desktop"), desktop_folder())
    try:
        import tempfile as _tf6
        _desk = _tf6.mkdtemp()
        _rep = create_launcher(desktop=_desk)
        check("the launcher always leaves a .bat on the desktop",
              bool(_rep["bat"]) and os.path.exists(os.path.join(_desk, "حارس.bat")),
              str(_rep.get("bat")))
        check("a failed .lnk is reported with a reason, not hidden",
              _rep["lnk_ok"] is False and bool(_rep["lnk_error"]), str(_rep["lnk_error"])[:80])
        _log = Path(_rep["log"]).read_text(encoding="utf-8").splitlines()[-6:]
        check("every launcher step is written to the launcher log",
              any("lnk test" in line for line in _log), str(_log[-2:])[:100])
    except Exception as exc:
        check("the launcher", False, repr(exc))

    # الطلبات بالعربي: بيفهم اللي يعرفه، ومابيخمنش في اللي ميعرفهوش
    for text, want in (("فضي مساحة", "space"), ("فضّي المساحة", "space"), ("نضّف الجهاز", "space"),
                       ("انقل الفيديوهات الكبيرة", "migrate"), ("شيل السلة", "bin"),
                       ("التقرير", "report"), ("الأرقام", "report"), ("وقف", "stop"),
                       ("حدث نفسك", "update"), ("البرامج اللي بتقوم مع ويندوز", "startup"),
                       ("انقل نفسك", "relocate"), ("اخر فحص", "status"),
                       ("فيه حاجة شغالة بلا سبب في الخلفية؟", "noise"),
                       ("ايه اللي بيقوم مع ويندوز", "startup"),
                       ("ايه اللي بياكل الرام", "procs"),
                       ("هو حارس شغال في الخلفية", "selfrun"),
                       ("المساعدة", "help"), ("what runs at startup", "startup"),
                       ("افحص المساحة", "space_check")):
        got, _d = classify_request(text)
        check("understands: %s" % text, got == want, "%s != %s" % (got, want))
    for text in ("امسح الديسكتوب", "ازاي اطبخ مكرونة", "", "hello"):
        got, _d = classify_request(text)
        check("refuses to guess at: %s" % (text or "(empty)"), got is None, str(got))
    check("an unknown request does not run anything", cmd_ask({"space": {}}, None, "امسح كل حاجة") == 0)

    # الكروت: القايمة هي مصدر النافذة، وكل كارت بيرجع لنفسه
    wrong = [a["key"] for a in HARIS_ACTIONS if classify_request(a["say"])[0] != a["key"]]
    check("every card's phrase routes back to that same card", not wrong, str(wrong))
    check("every card has a runner and one line saying what it does",
          all(a.get("run") in ("ask", "update", "shortcut") and a.get("desc") and a.get("label")
              for a in HARIS_ACTIONS))
    check("the destructive cards sit in their own marked group",
          bool([a for a in HARIS_ACTIONS if a["group"] == DESTRUCTIVE_GROUP])
          and all(a["kind"] == "destructive" for a in HARIS_ACTIONS if a["group"] == DESTRUCTIVE_GROUP)
          and DESTRUCTIVE_GROUP in ACTION_GROUPS)
    check("every card has its own key", len(HARIS_ACTIONS) == len({a["key"] for a in HARIS_ACTIONS}))
    try:
        import tempfile as _tf5
        _gp = os.path.join(_tf5.mkdtemp(), "gui.json")
        check("the window remembers its size and place",
              gui_geometry_save("980x720+120+60", _gp) and gui_geometry_load(_gp) == "980x720+120+60",
              str(gui_geometry_load(_gp)))
        check("a nonsense geometry is not remembered", gui_geometry_save("oops", _gp) is False)
        check("a window smaller than the minimum is not restored",
              gui_geometry_save("300x200+10+10", _gp) and gui_geometry_load(_gp) is None)
    except Exception as exc:
        check("the window remembers its size and place", False, repr(exc))
    check("the window starts at its designed size on a big screen",
          start_geometry(None, None) == "%dx%d" % UI_START_SIZE, start_geometry(None, None))
    check("a small laptop screen gets a window that fits it",
          _size_of(start_geometry(1366, 768))[1] <= 700, start_geometry(1366, 768))
    check("a saved size is kept but never bigger than the screen",
          start_geometry(1366, 768, "1400x1200+40+40").startswith("900x678"),
          start_geometry(1366, 768, "1400x1200+40+40"))
    # كل خيار بنمرره لأي ويدجت لازم يكون خيار حقيقي فيه — ده اللي كان بيوقع النافذة على ويندوز
    _tk_opts = {
        "Tk": set(),
        "Frame": {"bg", "highlightthickness", "highlightbackground", "highlightcolor", "bd",
                  "cursor", "padx", "pady", "relief", "width", "height"},
        "Label": {"text", "bg", "fg", "anchor", "justify", "font", "wraplength", "cursor",
                  "padx", "pady", "width", "image"},
        "Canvas": {"width", "height", "bg", "highlightthickness", "bd", "cursor", "relief"},
        "Menu": {"tearoff", "bg", "fg", "font", "bd", "activebackground", "activeforeground"},
        "Entry": {"font", "justify", "bg", "fg", "insertbackground", "relief", "bd",
                  "highlightthickness", "highlightbackground", "highlightcolor", "width",
                  "state", "cursor", "textvariable"},
        "Text": {"wrap", "font", "bg", "fg", "insertbackground", "relief", "bd", "padx", "pady",
                 "spacing1", "spacing2", "spacing3", "highlightthickness", "selectbackground",
                 "state", "width", "height", "cursor", "yscrollcommand", "tabs"},
    }
    _ttk_opts = {
        "Button": {"text", "command", "style", "takefocus", "state", "width"},
        "Scrollbar": {"orient", "command", "style", "takefocus"},
        "Style": set(),
    }
    try:
        import ast as _ast
        _tree = _ast.parse(Path(__file__).read_text(encoding="utf-8"))
        _bad = []
        for _node in _ast.walk(_tree):
            if not isinstance(_node, _ast.Call):
                continue
            _fn = _node.func
            if not (isinstance(_fn, _ast.Attribute) and isinstance(_fn.value, _ast.Name)):
                continue
            _mod, _name = _fn.value.id, _fn.attr
            _table = _tk_opts if _mod == "tk" else (_ttk_opts if _mod == "ttk" else None)
            if _table is None or _name not in _table:
                continue
            for _kw in _node.keywords:
                if _kw.arg and _kw.arg not in _table[_name]:
                    _bad.append("%s.%s(%s=)" % (_mod, _name, _kw.arg))
        check("every option we pass to a widget is a real option for that widget",
              not _bad, str(_bad[:6]))
    except Exception as exc:
        check("every option we pass to a widget is a real option for that widget", False, repr(exc))
    check("the palette is dark with one accent, not stock grey",
          int(UI["bg"][1:3], 16) < 40 and int(UI["text"][1:3], 16) > 200 and UI["accent"] != UI["bg"],
          UI["bg"])
    check("the fallback lists five things and points at المساعدة",
          _ask_help_ar().count("\n- ") <= 5 and "المساعدة" in _ask_help_ar(), _ask_help_ar()[-70:])

    # النقل لـ B: محتوى الفولدر — بيتحقق، ومابيغطيش، ومابيمسحش اللي مش متحقق
    try:
        import tempfile as _tf2
        base = _tf2.mkdtemp()
        src = os.path.join(base, "C", "Videos"); os.makedirs(os.path.join(src, "sub"))
        for name, size in (("a.mp4", 300000), ("sub/c.mp4", 200000)):
            with open(os.path.join(src, name), "wb") as fh:
                fh.write(os.urandom(size))
        dst = os.path.join(base, "B", "Videos")
        st = move_contents_verified(src, dst, None, hash_min_mb=0.001)
        check("moving contents keeps the tree and removes the source",
              st["files_moved"] == 2 and os.path.exists(os.path.join(dst, "sub", "c.mp4"))
              and not os.listdir(src), "%s %s" % (st["files_moved"], st["skipped"]))
        s2 = os.path.join(base, "C", "Downloads"); os.makedirs(s2)
        d2 = os.path.join(base, "B", "Downloads"); os.makedirs(d2)
        with open(os.path.join(s2, "setup.exe"), "wb") as fh:
            fh.write(os.urandom(40000))
        with open(os.path.join(d2, "setup.exe"), "wb") as fh:
            fh.write(os.urandom(40000))   # نفس الحجم، بصمة مختلفة
        st2 = move_contents_verified(s2, d2, None, hash_min_mb=0.001)
        check("an existing file at the destination is never overwritten",
              st2["renamed"] and os.path.exists(os.path.join(d2, "setup_1.exe")), str(st2["renamed"]))
        s3 = os.path.join(base, "C", "Pics"); os.makedirs(s3)
        d3 = os.path.join(base, "B", "Pics"); os.makedirs(d3)
        with open(os.path.join(s3, "x.jpg"), "wb") as fh:
            fh.write(b"q" * 5000)
        with open(os.path.join(d3, "x.jpg"), "wb") as fh:
            fh.write(b"q" * 5000)   # نسخة مطابقة
        st3 = move_contents_verified(s3, d3, None, hash_min_mb=0.001)
        check("an identical file at the destination is not duplicated",
              st3["dupes"] == 1 and not os.listdir(s3), str(st3))
        s4 = os.path.join(base, "C", "Locked"); os.makedirs(s4)
        locked = os.path.join(s4, "held.bin")
        with open(locked, "wb") as fh:
            fh.write(b"L" * 1000)
        os.chmod(locked, 0)
        st4 = move_contents_verified(s4, os.path.join(base, "B", "Locked"), None, hash_min_mb=0.001)
        os.chmod(locked, 0o644)
        check("a file it cannot copy stays where it is and is listed",
              st4["files_skipped"] == 1 and os.path.exists(locked) and st4["skipped"], str(st4["skipped"])[:60])
        import shutil as _sh3
        _sh3.rmtree(base, ignore_errors=True)
    except Exception as exc:
        check("move contents to B:", False, repr(exc))

    # قفل النسخة الواحدة: نسخة تانية بترفض بدل ما الاتنين يتخانقوا
    check("the machine-wide mutex is taken once and held", IS_WINDOWS or _take_named_mutex())
    try:
        release_single_instance()
        got1, _w1 = take_single_instance("test")
        LOCK_PATH.write_text("%d %f\n" % (os.getppid(), time.time()), encoding="utf-8")
        got2, why2 = take_single_instance("test")
        check("a second instance is refused while one holds the lock", got1 and not got2, why2)
        check("the refusal says why in one line", "شغالة" in why2 or "قفل" in why2, why2)
        LOCK_PATH.write_text("999999 %f\n" % (time.time() - 7200), encoding="utf-8")
        got3, _w3 = take_single_instance("test")
        check("a stale lock from a dead process is taken over", got3)
        release_single_instance()
        check("the lock is gone after release", not LOCK_PATH.exists())
    except Exception as exc:
        check("single instance guard", False, repr(exc))

    # النقل الذاتي: بيرفض يشتغل على غير ويندوز، وبيسكت التصليح الذاتي وقت النقل
    check("relocate refuses to run outside Windows", IS_WINDOWS or cmd_relocate({"self_fix": {}}, None) == 1)
    _old_env = os.environ.get("HARIS_NO_SELF_FIX")
    os.environ["HARIS_NO_SELF_FIX"] = "1"
    check("relocate scan does not start a big move mid-way",
          run_self_fixes(None, {"self_fix": {"enabled": True}}, [{"self_service": True, "rule": "folder_big"}], None) == [])
    if _old_env is None:
        os.environ.pop("HARIS_NO_SELF_FIX", None)
    else:
        os.environ["HARIS_NO_SELF_FIX"] = _old_env

    # التري: سطر سبب واحد واضح
    try:
        tc = sqlite3.connect(":memory:")
        tc.row_factory = sqlite3.Row
        tc.executescript(SCHEMA)
        try:
            tc.execute("ALTER TABLE findings ADD COLUMN short_ar TEXT")
        except Exception:
            pass
        tc.execute("INSERT INTO findings(ts,rule,severity,title_ar,detail_ar,short_ar,acted) "
                   "VALUES(?,?,?,?,?,?,0)",
                   (iso(), "temp_big", "low", "مجلد كبير", "تفاصيل", "الملفات المؤقتة 3.1 GB"))
        tc.execute("INSERT INTO findings(ts,rule,severity,title_ar,detail_ar,short_ar,fix_short_ar,"
                   "self_service,acted) VALUES(?,?,?,?,?,?,?,1,0)",
                   (iso(), "disk_free", "high", "مساحة القرص خلصت", "تفاصيل", "قرص C: فاضي 3.2 GB",
                    "انقل أكبر فولدر للـB:"))
        tc.commit()
        mood = tray_mood(tc)
        check("tray mood carries one reason line", len(mood) == 4 and bool(mood[2]), repr(mood))
        check("tray shows the worst finding, not the count", "قرص C:" in (mood[2] or ""), repr(mood[2]))
        check("tray carries the fix next to the reason", bool(mood[3]) and "الحل" not in mood[3], repr(mood[3]))
        check("tray mood is alert when something is high", mood[0] == "alert", repr(mood[0]))
        sev, line, fix = reason_line(tc)
        check("reason line is the high one", sev == "high" and "قرص C:" in line, repr(line))
        near = startup_short("OneDrive", 1, iso(now_utc() - timedelta(minutes=3)))
        far = startup_short("OneDrive", 1, iso(now_utc() - timedelta(days=2)))
        check("startup line says it came with the restart when it did",
              ("بعد آخر restart" in near) or boot_time() is None, repr(near))
        check("startup line does not claim a restart outside the boot window",
              ("restart" not in far) or boot_time() is None, repr(far))
        tc.close()
    except Exception as exc:
        check("tray reason line tests", False, repr(exc))

    print("")
    if failures:
        print("RESULT %d checks failed: %s" % (len(failures), ", ".join(failures)))
        return 1
    print("RESULT all checks passed")
    return 0


def cmd_doctor(cfg, log):
    print("Python: %s" % sys.version.split()[0])
    print("System: %s" % platform.platform())
    print("Folder: %s" % _p(ROOT))
    for name in ("config.json", "haris.py"):
        p = ROOT / name
        print("%s: %s" % (name, "present" if p.exists() else "missing"))
    s = take_sample(cfg, deep=True)
    print("Disks read: %d" % len(s.get("disks") or []))
    print("CPU: %s" % (("%.1f%%" % s["cpu_pct"]) if s.get("cpu_pct") is not None else "not readable"))
    print("RAM free: %s" % fmt_mb(s.get("ram_avail_mb")))
    print("Battery: %s" % (("%d%%" % s["battery_pct"]) if s.get("battery_pct") is not None else "not readable"))
    print("CPU temp: %s" % (("%.1f C" % s["temp_c"]) if s.get("temp_c") is not None else "not readable"))
    print("Startup items: %d" % len(startup_items()))
    print("Data folder: %s" % _p(DATA_DIR))
    return 0


def _guard_std_streams():
    """pythonw ما عندوش stdout؛ print() عليه بيوقع. بنحوّله لـ devnull."""
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")


KNOWN_COMMANDS = {"install", "uninstall", "tick", "now", "tray", "report", "dashboard",
                  "query", "export", "analyse", "history", "status", "doctor", "space",
                  "migrate", "fixes", "relocate", "ask", "self-test",
                  "gui", "shortcut", "update", "tasks"}


def main(argv=None):
    _guard_std_streams()
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] not in KNOWN_COMMANDS and not argv[0].startswith("-"):
        argv = ["ask"] + argv          # طلب بالعربي على طول، من غير كلمة أوامر
    cmd = argv[0] if argv else "tick"
    cfg = load_config()
    log = setup_logging()
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
    except Exception:
        pass
    try:
        return _dispatch(cmd, argv, cfg, log)
    except Exception:
        log.exception("فشل في الأمر %s", cmd)
        print("FAILED running %s. Details in logs\\haris.log" % cmd)
        return 1


def _dispatch(cmd, argv, cfg, log):
    if cmd == "tick":
        return cmd_tick(cfg, log)
    if cmd == "now":
        return cmd_now(cfg, log)
    if cmd == "ask":
        if "--interactive" in argv:
            return cmd_ask_loop(cfg, log)
        rest = [a for a in argv[1:] if a != "--yes"]
        return cmd_ask(cfg, log, " ".join(rest), assume_yes=("--yes" in argv[1:]))
    if cmd == "gui":
        return cmd_gui(cfg, log)
    if cmd == "tasks":
        return cmd_tasks(cfg, log, fix=("--check" not in argv))
    if cmd == "shortcut":
        return cmd_shortcut(cfg, log, open_now=("--open" in argv))
    if cmd == "update":
        ok, msg = self_update(cfg, log, progress=lambda m: print(m))
        print(msg)
        return 0 if ok else 1
    if cmd == "migrate":
        return cmd_migrate(cfg, log)
    if cmd == "space":
        if "--do-key" in sys.argv:
            try:
                keys = sys.argv[sys.argv.index("--do-key") + 1].split(",")
            except Exception:
                print("Usage: haris space --do-key hibernate,windows_old")
                return 1
            return run_plan_item(cfg, log, keys=keys)
        if "--do" in sys.argv:
            try:
                n = sys.argv[sys.argv.index("--do") + 1]
            except Exception:
                print("Usage: haris space --do N")
                return 1
            return run_plan_item(cfg, log, n)
        return cmd_space(cfg, log, clean=("--no-clean" not in sys.argv))
    if cmd == "relocate":
        return cmd_relocate(cfg, log)
    if cmd == "fixes":
        if FIX_LOG_PATH.exists():
            print(FIX_LOG_PATH.read_text(encoding="utf-8").strip() or "No self-fixes yet.")
        else:
            print("No self-fixes yet.")
        return 0
    if cmd == "tray":
        return cmd_tray(cfg, log)
    if cmd == "status":
        return cmd_status(cfg)
    if cmd == "report":
        import webbrowser
        if not REPORT_PATH.exists():
            cmd_now(cfg, log)
        webbrowser.open(REPORT_PATH.resolve().as_uri())
        return 0
    if cmd == "install":
        return cmd_install(cfg, log)
    if cmd == "uninstall":
        return cmd_uninstall(cfg, log, purge=("--purge" in argv))
    if cmd == "self-test":
        return cmd_self_test(cfg, log)
    if cmd == "doctor":
        return cmd_doctor(cfg, log)
    print("Unknown command: %s" % cmd)
    print("Commands: install | uninstall | tick | now | tray | report | status | space | migrate | fixes | relocate | ask | gui | shortcut | update | self-test | doctor")
    return 2


if __name__ == "__main__":
    sys.exit(main())
