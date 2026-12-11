# -*- coding: utf-8 -*-
"""
wda_manager.py —— 查询 / 解除窗口显示亲和性（Window Display Affinity, WDA）保护

原版只能读取其他进程窗口的 WDA 状态，因为 SetWindowDisplayAffinity 要求
「调用线程必须与目标窗口属于同一进程」，跨进程调用一律失败。

本版新增「跨进程 DLL 注入」：
  1. 自动编译（或使用现成的）与目标进程位数一致的 wda_inject.dll；
  2. 用 CreateRemoteThread + LoadLibraryW 把 DLL 装进目标进程；
  3. DLL 在目标进程内部枚举本进程所有顶层窗口，逐个调用
     SetWindowDisplayAffinity(hwnd, WDA_NONE)，并把执行结果写到 DLL 同目录的
     wda_result_<pid>.txt；
  4. 主脚本读取结果文件，再用 GetWindowDisplayAffinity 复核最终状态。

用法：
  python wda_manager.py 程序名.exe                     # 查询并解除保护
  python wda_manager.py 程序名.exe --read-only         # 只查询（原版行为）
  python wda_manager.py 程序名.exe --dll C:\\x\\x64.dll # 使用已编译的 DLL
  python wda_manager.py 程序名.exe --arch x86          # 强制按 32 位编译
  python wda_manager.py --build-only --arch x64        # 只编译 DLL，不注入
  python wda_manager.py 程序名.exe --force             # 已是 WDA_NONE 也强制注入

注意：仅用于本机自有窗口 / 自动化测试 / 录屏无障碍等合法场景。
"""

import os
import sys
import glob
import time
import shutil
import struct
import argparse
import ctypes
import subprocess
from ctypes import wintypes

try:
    import psutil
    import win32gui
    import win32process
except ImportError as _e:
    sys.exit(
        f"缺少依赖：{_e}\n"
        "本脚本需要 psutil 与 pywin32，请用已安装这些库的 Python 运行，例如：\n"
        r"  C:\Python315\python.exe wda_manager.py target.exe" "\n"
        "安装命令：pip install psutil pywin32"
    )

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PY_BITS = struct.calcsize("P") * 8

# ---------------------------------------------------------------------------
# WDA 常量与原版查询能力
# ---------------------------------------------------------------------------
WDA_NONE = 0x00
WDA_MONITOR = 0x01
WDA_EXCLUDEFROMCAPTURE = 0x11

WDA_NAMES = {
    WDA_NONE: "WDA_NONE",
    WDA_MONITOR: "WDA_MONITOR",
    WDA_EXCLUDEFROMCAPTURE: "WDA_EXCLUDEFROMCAPTURE",
}

user32 = ctypes.WinDLL("user32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

PVOID = ctypes.c_void_p
SIZE_T = ctypes.c_size_t

get_affinity = user32.GetWindowDisplayAffinity
get_affinity.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
get_affinity.restype = wintypes.BOOL

set_affinity = user32.SetWindowDisplayAffinity
set_affinity.argtypes = [wintypes.HWND, wintypes.DWORD]
set_affinity.restype = wintypes.BOOL


def find_processes(exe_name):
    """根据 EXE 名称查找所有匹配的进程。"""
    pids = set()
    for proc in psutil.process_iter(["pid", "name"]):
        try:
            name = proc.info["name"] or ""
            if name.lower() == exe_name.lower():
                pids.add(proc.info["pid"])
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return pids


def get_windows(pids, visible_only=False):
    """获取指定进程的顶层窗口；visible_only=True 时排除隐藏辅助窗口。"""
    windows = []

    def callback(hwnd, _):
        _, pid = win32process.GetWindowThreadProcessId(hwnd)
        if pid in pids and (not visible_only or win32gui.IsWindowVisible(hwnd)):
            windows.append((hwnd, pid))
        return True

    win32gui.EnumWindows(callback, None)
    return windows


def get_wda(hwnd):
    """获取窗口 WDA 状态（允许跨进程读取）。"""
    affinity = wintypes.DWORD()
    if get_affinity(hwnd, ctypes.byref(affinity)):
        return affinity.value
    return None


# ---------------------------------------------------------------------------
# 注入 DLL 的 C 源码（同时会写出 wda_inject.c，方便自行编译）
# ---------------------------------------------------------------------------
DLL_SOURCE = r"""
/* wda_inject.c
 * Minimal injection DLL. To avoid disturbing the target process
 * (especially Electron / Chromium based apps) it intentionally:
 *   - does no work inside DllMain;
 *   - creates no threads, enumerates no windows, walks no child windows,
 *     writes no files and never unloads itself;
 *   - exports a single function WdaSetAll, invoked by a second
 *     CreateRemoteThread from the manager, which only touches the HWNDs
 *     explicitly supplied by the manager.
 * Depends only on kernel32.dll / user32.dll, no dynamic CRT.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#define WDA_NONE_VALUE 0x00000000ul

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH)
        DisableThreadLibraryCalls(hModule);  /* skip THREAD_ATTACH notifications */
    return TRUE;
}

/* lpParam points to a block of memory in the target process, fixed layout
 * (works for both x86 and x64):
 *   DWORD count;
 *   DWORD reserved;
 *   unsigned long long hwnd[count];
 *   DWORD err[count];        <- filled by this function, 0 means success
 * Thread exit code = number of windows that failed.
 */
__declspec(dllexport) DWORD WINAPI WdaSetAll(LPVOID lpParam)
{
    DWORD *raw = (DWORD *)lpParam;
    DWORD n = raw[0];
    unsigned long long *hwnds = (unsigned long long *)(raw + 2);
    DWORD *errs = (DWORD *)((char *)lpParam + 8 + 8 * n);
    DWORD i, failed = 0;

    if (n == 0 || n > 4096) return 0xFFFFFFFFul;
    for (i = 0; i < n; ++i) {
        HWND h = (HWND)(ULONG_PTR)hwnds[i];
        if (SetWindowDisplayAffinity(h, WDA_NONE_VALUE)) {
            errs[i] = 0ul;
        } else {
            errs[i] = GetLastError();
            ++failed;
        }
    }
    return failed;
}
""".lstrip("\n")


# ---------------------------------------------------------------------------
# PE 文件解析（判断 DLL 位数 / 解析导出表 / 校验远程函数地址）
# ---------------------------------------------------------------------------
class InjectionError(Exception):
    pass


def _u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def _u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


MACHINE_NAMES = {0x014C: "x86", 0x8664: "x64", 0xAA64: "arm64"}


class PEFile:
    def __init__(self, path):
        with open(path, "rb") as f:
            self.data = f.read()
        d = self.data
        if len(d) < 0x40 or d[:2] != b"MZ":
            raise InjectionError(f"不是有效 PE 文件：{path}")
        pe = _u32(d, 0x3C)
        if d[pe:pe + 4] != b"PE\0\0":
            raise InjectionError(f"PE 头无效：{path}")
        coff = pe + 4
        self.machine = _u16(d, coff)
        nsec = _u16(d, coff + 2)
        opt_size = _u16(d, coff + 16)
        opt = coff + 20
        magic = _u16(d, opt)
        self.pe32plus = (magic == 0x20B)
        dd = opt + (112 if self.pe32plus else 96)
        self.exp_rva = _u32(d, dd)
        self.exp_size = _u32(d, dd + 4)

        sec = opt + opt_size
        self.sections = []
        for i in range(nsec):
            s = sec + i * 40
            self.sections.append((
                _u32(d, s + 12),   # VirtualAddress
                _u32(d, s + 8),    # VirtualSize
                _u32(d, s + 20),   # PointerToRawData
                _u32(d, s + 16),   # SizeOfRawData
            ))

    @property
    def arch(self):
        return MACHINE_NAMES.get(self.machine, hex(self.machine))

    def rva_to_offset(self, rva):
        for va, vs, raw, rs in self.sections:
            if va <= rva < va + max(vs, rs):
                off = raw + (rva - va)
                if off < len(self.data):
                    return off
        return None

    def export(self, name):
        """返回 (函数RVA, 转发器字符串或 None)。"""
        if not self.exp_rva:
            return None, None
        o = self.rva_to_offset(self.exp_rva)
        if o is None:
            return None, None
        d = self.data
        n_names = _u32(d, o + 24)
        a_funcs = _u32(d, o + 28)
        a_names = _u32(d, o + 32)
        a_ords = _u32(d, o + 36)
        fo = self.rva_to_offset(a_funcs)
        no = self.rva_to_offset(a_names)
        oo = self.rva_to_offset(a_ords)
        if fo is None or no is None or oo is None:
            return None, None
        target = name.encode("ascii")
        for i in range(n_names):
            nr = _u32(d, no + i * 4)
            so = self.rva_to_offset(nr)
            if so is None:
                continue
            end = d.find(b"\0", so)
            if end < 0 or d[so:end] != target:
                continue
            ordinal = _u16(d, oo + i * 2)
            fr = _u32(d, fo + ordinal * 4)
            if fr == 0:
                return None, None
            if self.exp_rva <= fr < self.exp_rva + self.exp_size:
                foff = self.rva_to_offset(fr)
                if foff is None:
                    return None, None
                fend = d.find(b"\0", foff)
                return fr, d[foff:fend].decode("ascii", "replace")
            return fr, None
        return None, None

    def find_export(self, text):
        """按子串查找导出（兼容 x86 stdcall 修饰名），返回 (导出名, RVA)。"""
        if not self.exp_rva:
            return None
        o = self.rva_to_offset(self.exp_rva)
        if o is None:
            return None
        d = self.data
        n_names = _u32(d, o + 24)
        a_funcs = _u32(d, o + 28)
        a_names = _u32(d, o + 32)
        a_ords = _u32(d, o + 36)
        fo = self.rva_to_offset(a_funcs)
        no = self.rva_to_offset(a_names)
        oo = self.rva_to_offset(a_ords)
        if fo is None or no is None or oo is None:
            return None
        needle = text.encode("ascii")
        for i in range(n_names):
            nr = _u32(d, no + i * 4)
            so = self.rva_to_offset(nr)
            if so is None:
                continue
            end = d.find(b"\0", so)
            if end < 0 or needle not in d[so:end]:
                continue
            ordinal = _u16(d, oo + i * 2)
            fr = _u32(d, fo + ordinal * 4)
            if fr == 0 or self.exp_rva <= fr < self.exp_rva + self.exp_size:
                return None
            return d[so:end].decode("ascii", "replace"), fr
        return None


def pe_arch(path):
    try:
        return PEFile(path).arch
    except (OSError, InjectionError, struct.error):
        return None


def pe_bytes_at_rva(path, rva, size=16):
    pe = PEFile(path)
    off = pe.rva_to_offset(rva)
    if off is None:
        raise InjectionError(f"RVA 0x{rva:X} 无法映射到文件偏移：{path}")
    with open(path, "rb") as f:
        f.seek(off)
        return f.read(size)


# ---------------------------------------------------------------------------
# 编译 / 定位注入 DLL
# ---------------------------------------------------------------------------
def write_c_source():
    path = os.path.join(SCRIPT_DIR, "wda_inject.c")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(DLL_SOURCE)
    return path


def find_vcvarsall():
    roots = [
        os.environ.get("ProgramFiles", r"C:\Program Files"),
        os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
    ]
    for root in roots:
        hits = glob.glob(os.path.join(
            root, "Microsoft Visual Studio", "*", "*",
            "VC", "Auxiliary", "Build", "vcvarsall.bat"))
        if hits:
            return sorted(hits)[-1]
    return None


def _run(cmd, timeout=180, shell=False):
    try:
        return subprocess.run(
            cmd, shell=shell, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, str(e)


def build_dll(arch, src_path, out_path):
    """尝试用 MSVC 或 MinGW 编译出指定位数的 DLL，成功返回路径。"""
    attempts = []

    # 1) 已在 Developer Command Prompt 中：直接用 cl
    #    用 shell=True 传整条命令字符串，避免 list2cmdline 对内部引号二次转义
    if shutil.which("cl"):
        cmdline = ('cl /nologo /LD /MT /O2 /W3 '
                   f'/Fe:"{out_path}" "{src_path}" /link user32.lib kernel32.lib')
        r = _run(cmdline, shell=True)
        if r is not None and getattr(r, "returncode", 1) == 0 and pe_arch(out_path) == arch:
            return out_path
        attempts.append(("cl", r))

    # 2) 通过 vcvarsall.bat 切换到对应工具集
    #    "call" 开头可避开 cmd /c 对首字符引号的特殊剥离规则
    vcvars = find_vcvarsall()
    if vcvars:
        toolset = "x64" if arch == "x64" else "x86"
        cmdline = (f'call "{vcvars}" {toolset} && cl /nologo /LD /MT /O2 /W3 '
                   f'/Fe:"{out_path}" "{src_path}" /link user32.lib kernel32.lib')
        r = _run(cmdline, shell=True)
        if r is not None and getattr(r, "returncode", 1) == 0 and pe_arch(out_path) == arch:
            return out_path
        attempts.append((f"vcvarsall {toolset}", r))

    # 3) MinGW-w64 / gcc
    ccs = (["x86_64-w64-mingw32-gcc", "gcc"] if arch == "x64"
           else ["i686-w64-mingw32-gcc", "gcc"])
    for cc in ccs:
        exe = shutil.which(cc)
        if not exe:
            continue
        cmd = [exe, "-shared", "-O2", "-Wall",
               "-m64" if arch == "x64" else "-m32",
               "-o", out_path, src_path, "-luser32", "-lkernel32"]
        r = _run(cmd)
        if r is not None and getattr(r, "returncode", 1) == 0 and pe_arch(out_path) == arch:
            return out_path
        attempts.append((cc, r))

    detail = ""
    for tag, r in attempts:
        if r is None or isinstance(r, tuple):
            continue
        tail = (r.stderr or r.stdout or "").strip().splitlines()[-8:]
        detail += f"\n  [{tag}] " + " / ".join(tail)
    raise InjectionError(
        f"无法自动编译 {arch} DLL{('：' + detail) if detail else '（系统未找到可用 C 编译器）'}。\n"
        f"  可自行编译后使用 --dll 指定：\n"
        f"    cl /LD /MT /O2 /Fe:wda_inject_{arch}.dll wda_inject.c /link user32.lib kernel32.lib\n"
        f"    gcc -shared -O2 -m{'64' if arch == 'x64' else '32'} "
        f"-o wda_inject_{arch}.dll wda_inject.c -luser32\n"
        f"  源码已生成：{src_path}")


def has_wda_export(path):
    """判断 DLL 是否为新版（导出 WdaSetAll）；旧版 DLL 必须重新编译。"""
    try:
        return PEFile(path).find_export("WdaSetAll") is not None
    except (OSError, InjectionError, struct.error):
        return False


def resolve_dll(arch, user_dll=None, rebuild=False):
    """定位（必要时重新编译）与目标进程位数一致的新版 DLL。"""
    # 始终同步 C 源码，避免目录里残留旧版 .c 造成混淆
    src_path = write_c_source()

    if user_dll:
        p = os.path.abspath(user_dll)
        if not os.path.isfile(p):
            raise InjectionError(f"指定的 DLL 不存在：{p}")
        a = pe_arch(p)
        if a != arch:
            raise InjectionError(f"DLL 架构为 {a}，但目标进程需要 {arch}（位数不匹配会导致目标进程崩溃）")
        if not has_wda_export(p):
            raise InjectionError("该 DLL 是旧版（缺少 WdaSetAll 导出），请用新源码重新编译，或去掉 --dll 让脚本自动重编")
        return p

    out_path = os.path.join(SCRIPT_DIR, f"wda_inject_{arch}.dll")
    if not rebuild and os.path.isfile(out_path) and pe_arch(out_path) == arch:
        if has_wda_export(out_path):
            return out_path
        print(f"[编译] 检测到旧版 {os.path.basename(out_path)}，将用新源码重新编译")

    print(f"[编译] 正在生成 {os.path.basename(out_path)} ({arch}) ...")
    build_dll(arch, src_path, out_path)
    if not has_wda_export(out_path):
        raise InjectionError("编译产物缺少 WdaSetAll 导出，请检查编译输出")
    print(f"[编译] 完成：{out_path}")
    return out_path


# ---------------------------------------------------------------------------
# 跨进程注入
# ---------------------------------------------------------------------------
PROCESS_CREATE_THREAD = 0x0002
PROCESS_VM_OPERATION = 0x0008
PROCESS_VM_READ = 0x0010
PROCESS_VM_WRITE = 0x0020
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
MEM_RELEASE = 0x8000
PAGE_READWRITE = 0x04
TH32CS_SNAPMODULE = 0x00000008
TH32CS_SNAPMODULE32 = 0x00000010

kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL
kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, PVOID, SIZE_T, wintypes.DWORD, wintypes.DWORD]
kernel32.VirtualAllocEx.restype = PVOID
kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, PVOID, SIZE_T, wintypes.DWORD]
kernel32.VirtualFreeEx.restype = wintypes.BOOL
kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, PVOID, PVOID, SIZE_T, ctypes.POINTER(SIZE_T)]
kernel32.WriteProcessMemory.restype = wintypes.BOOL
kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, PVOID, PVOID, SIZE_T, ctypes.POINTER(SIZE_T)]
kernel32.ReadProcessMemory.restype = wintypes.BOOL
kernel32.CreateRemoteThread.argtypes = [wintypes.HANDLE, PVOID, SIZE_T, PVOID, PVOID, wintypes.DWORD, PVOID]
kernel32.CreateRemoteThread.restype = wintypes.HANDLE
kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
kernel32.WaitForSingleObject.restype = wintypes.DWORD
kernel32.GetExitCodeThread.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
kernel32.GetExitCodeThread.restype = wintypes.BOOL
kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
kernel32.GetModuleHandleW.restype = wintypes.HMODULE
kernel32.GetProcAddress.argtypes = [wintypes.HMODULE, wintypes.LPCSTR]
kernel32.GetProcAddress.restype = PVOID
kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE


class MODULEENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("th32ModuleID", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("GlblcntUsage", wintypes.DWORD),
        ("ProccntUsage", wintypes.DWORD),
        ("modBaseAddr", PVOID),
        ("modBaseSize", wintypes.DWORD),
        ("hModule", wintypes.HMODULE),
        ("szModule", wintypes.WCHAR * 256),
        ("szExePath", wintypes.WCHAR * 260),
    ]


for _fn in ("Module32FirstW", "Module32NextW"):
    f = getattr(kernel32, _fn)
    f.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
    f.restype = wintypes.BOOL


def fmt_err():
    return ctypes.FormatError(ctypes.get_last_error()).strip()


def read_remote(h_process, address, size=16):
    buf = (ctypes.c_ubyte * size)()
    got = SIZE_T()
    ok = kernel32.ReadProcessMemory(
        h_process, ctypes.c_void_p(address),
        ctypes.c_void_p(ctypes.addressof(buf)), size, ctypes.byref(got))
    if not ok or got.value != size:
        raise InjectionError(f"读取目标进程内存 0x{address:X} 失败：{fmt_err()}")
    return bytes(buf)


def list_remote_modules(pid):
    """返回 {模块名小写: (基址, 大小)}，兼容 64 位进程枚举 32 位目标进程。"""
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)
    if not snap or snap == ctypes.c_void_p(-1).value:
        raise InjectionError(f"枚举目标进程模块失败：{fmt_err()}")
    mods = {}
    try:
        entry = MODULEENTRY32W()
        entry.dwSize = ctypes.sizeof(MODULEENTRY32W)
        if not kernel32.Module32FirstW(snap, ctypes.byref(entry)):
            raise InjectionError(f"Module32FirstW 失败：{fmt_err()}")
        while True:
            base = entry.modBaseAddr or 0
            if base:
                mods[entry.szModule.lower()] = (int(base), int(entry.modBaseSize))
            if not kernel32.Module32NextW(snap, ctypes.byref(entry)):
                break
    finally:
        kernel32.CloseHandle(snap)
    return mods


def check_remote_code(h_process, addr, path, rva, base, size):
    """
    校验远程函数地址是否可信：必须落在模块映像范围内，且入口前 4 字节与
    磁盘上的机器码一致。末尾字节可能因基址重定位不同而不同（x86 的
    jmp [绝对地址] 尤其常见），因此只做前缀比对。
    """
    if not (base <= addr < base + size):
        raise InjectionError(
            f"LoadLibraryW 地址 0x{addr:X} 不在模块 0x{base:X}~0x{base + size:X} 范围内，已中止注入")
    expected = pe_bytes_at_rva(path, rva, 8)
    actual = read_remote(h_process, addr, 8)
    if actual[:4] != expected[:4]:
        raise InjectionError(
            f"LoadLibraryW 入口机器码不匹配（期望 {expected[:4].hex()}，"
            f"实际 {actual[:4].hex()}，地址 0x{addr:X}），已中止注入")
    return actual == expected


def system_dll_path(name, arch):
    """返回本地磁盘上与目标进程位数一致的系统 DLL 路径。"""
    windir = os.environ.get("WINDIR") or os.path.join(
        os.environ.get("SystemDrive", "C:"), "Windows")
    if arch == "x64":
        sub = "System32" if PY_BITS == 64 else "Sysnative"
    else:
        sub = "SysWOW64" if PY_BITS == 64 else "System32"   # 32 位进程会被重定向到 SysWOW64
    return os.path.join(windir, sub, name)


def resolve_remote_loadlibrary(h_process, pid, arch):
    """
    求 LoadLibraryW 在「目标进程地址空间」中的真实入口地址。

    位数一致时：kernel32/kernelbase 在所有进程基址相同，直接取本地
    GetProcAddress 的地址（它已自动解析转发器），再用字节比对校验。

    位数不一致（64 位 Python -> 32 位目标）时：枚举目标进程模块拿到
    kernel32.dll 基址，解析对应位数 DLL 的导出表得到 RVA（跟随转发器），
    再与磁盘上的函数机器码逐字节比对，校验通过才允许注入，
    避免因地址算错而让目标进程崩溃。
    """
    same_bits = (arch == "x64" and PY_BITS == 64) or (arch == "x86" and PY_BITS == 32)

    if same_bits:
        hmod = kernel32.GetModuleHandleW("kernel32.dll")
        addr = kernel32.GetProcAddress(hmod, b"LoadLibraryW")
        if not addr:
            raise InjectionError("本机 GetProcAddress(LoadLibraryW) 失败")
        addr = int(addr)
        if read_remote(h_process, addr) != ctypes.string_at(addr, 16):
            raise InjectionError("LoadLibraryW 远程地址校验失败，已中止注入")
        return addr

    if PY_BITS == 32:
        raise InjectionError("32 位 Python 无法向 64 位进程注入，请改用 64 位 Python 运行本脚本")

    mods = list_remote_modules(pid)
    k32 = mods.get("kernel32.dll")
    if not k32:
        raise InjectionError("目标进程中找不到 kernel32.dll")
    base, size = k32

    path = system_dll_path("kernel32.dll", arch)
    if not os.path.isfile(path):
        raise InjectionError(f"找不到对应位数的系统 DLL：{path}")
    rva, fwd = PEFile(path).export("LoadLibraryW")
    if rva is None:
        raise InjectionError(f"无法从 {path} 解析 LoadLibraryW 导出")

    if fwd:
        dll, _, func = fwd.partition(".")
        mod_name = dll.lower()
        if not mod_name.endswith(".dll"):
            mod_name += ".dll"
        mod = mods.get(mod_name)
        if not mod:
            raise InjectionError(f"转发目标模块 {mod_name} 未在目标进程中加载（转发器：{fwd}）")
        if func.startswith("#"):
            raise InjectionError(f"暂不支持按序号转发的导出：{fwd}")
        base, size = mod
        path = system_dll_path(mod_name, arch)
        if not os.path.isfile(path):
            raise InjectionError(f"找不到转发目标 DLL：{path}")
        rva, fwd2 = PEFile(path).export(func)
        if rva is None or fwd2:
            raise InjectionError(f"无法解析转发目标 {fwd} 的真实函数地址")

    addr = base + rva
    # 宽松比对（前缀一致 + 模块范围），兼容 x86 基址重定位造成的末尾差异
    check_remote_code(h_process, addr, path, rva, base, size)
    return addr


def _remote_thread(h_proc, address, param, timeout=10000):
    """在目标进程起一次远程线程，返回线程退出码。"""
    h_thread = kernel32.CreateRemoteThread(
        h_proc, None, 0, ctypes.c_void_p(address),
        ctypes.c_void_p(param) if param else None, 0, None)
    if not h_thread:
        raise InjectionError(f"CreateRemoteThread 失败：{fmt_err()}")
    kernel32.WaitForSingleObject(h_thread, timeout)
    code = wintypes.DWORD()
    kernel32.GetExitCodeThread(h_thread, ctypes.byref(code))
    kernel32.CloseHandle(h_thread)
    return code.value


def inject_and_apply(pid, dll_path, arch, hwnds):
    """
    两步注入，全程只创建 2 个远程线程，尽量不惊动目标进程：
      1) CreateRemoteThread(LoadLibraryW) 加载 DLL（DllMain 不做任何事）；
      2) CreateRemoteThread(WdaSetAll, HWND列表) 在目标进程内逐个设置 WDA_NONE。
    返回 (loadlib_addr, dll_base, export_name, failed_count, errs)。
    """
    dll_path = os.path.abspath(dll_path)
    if pe_arch(dll_path) != arch:
        raise InjectionError(f"DLL 位数与目标进程 {arch} 不一致")
    if not hwnds:
        raise InjectionError("没有需要处理的窗口")

    desired = (PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | PROCESS_VM_READ |
               PROCESS_VM_WRITE | PROCESS_QUERY_INFORMATION)
    h_proc = kernel32.OpenProcess(desired, False, pid)
    if not h_proc:
        err = ctypes.get_last_error()
        hint = ""
        if err == 5:
            hint = "（权限不足：请以管理员身份运行；若目标是受保护进程/PPL 则无法注入）"
        raise InjectionError(f"OpenProcess({pid}) 失败：{ctypes.FormatError(err).strip()} {hint}")

    remote_path = None
    remote_job = None
    try:
        load_addr = resolve_remote_loadlibrary(h_proc, pid, arch)

        # --- 1) 加载 DLL ---
        wide = (dll_path + "\0").encode("utf-16-le")
        remote_path = kernel32.VirtualAllocEx(
            h_proc, None, len(wide), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)
        if not remote_path:
            raise InjectionError(f"VirtualAllocEx(DLL路径) 失败：{fmt_err()}")
        src = ctypes.create_string_buffer(wide)
        written = SIZE_T()
        if not kernel32.WriteProcessMemory(
                h_proc, remote_path, ctypes.c_void_p(ctypes.addressof(src)),
                len(wide), ctypes.byref(written)) or written.value != len(wide):
            raise InjectionError(f"WriteProcessMemory(DLL路径) 失败：{fmt_err()}")
        module = _remote_thread(h_proc, load_addr, remote_path)
        if module == 0:
            raise InjectionError(
                "LoadLibraryW 在目标进程返回 NULL（DLL 位数不符、路径不可读、"
                "依赖缺失或被安全软件拦截）")

        # --- 2) 定位导出函数 WdaSetAll ---
        dll_name = os.path.basename(dll_path).lower()
        mod = list_remote_modules(pid).get(dll_name)
        if not mod:
            raise InjectionError("DLL 已加载但枚举不到模块，可能已被目标进程卸载")
        dll_base, dll_size = mod
        found = PEFile(dll_path).find_export("WdaSetAll")
        if not found:
            raise InjectionError("DLL 中找不到 WdaSetAll 导出（请用新源码重新编译）")
        exp_name, exp_rva = found
        exp_addr = dll_base + exp_rva
        check_remote_code(h_proc, exp_addr, dll_path, exp_rva, dll_base, dll_size)

        # --- 3) 把 HWND 列表写进目标进程 ---
        count = len(hwnds)
        job = (struct.pack("<II", count, 0)
               + b"".join(struct.pack("<Q", int(h)) for h in hwnds)
               + b"\0" * (4 * count))
        remote_job = kernel32.VirtualAllocEx(
            h_proc, None, len(job), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)
        if not remote_job:
            raise InjectionError(f"VirtualAllocEx(HWND列表) 失败：{fmt_err()}")
        job_buf = ctypes.create_string_buffer(job)
        written = SIZE_T()
        if not kernel32.WriteProcessMemory(
                h_proc, remote_job, ctypes.c_void_p(ctypes.addressof(job_buf)),
                len(job), ctypes.byref(written)) or written.value != len(job):
            raise InjectionError(f"WriteProcessMemory(HWND列表) 失败：{fmt_err()}")

        # --- 4) 调用导出函数（唯一一次真正改 WDA 的远程线程） ---
        failed_count = _remote_thread(h_proc, exp_addr, remote_job)

        # --- 5) 读回每个窗口的 GetLastError ---
        errs = [None] * count
        buf = (wintypes.DWORD * count)()
        got = SIZE_T()
        if kernel32.ReadProcessMemory(
                h_proc, ctypes.c_void_p(remote_job + 8 + 8 * count),
                ctypes.c_void_p(ctypes.addressof(buf)), 4 * count,
                ctypes.byref(got)) and got.value == 4 * count:
            errs = list(buf)

        return load_addr, dll_base, exp_name, failed_count, errs
    finally:
        if remote_job:
            kernel32.VirtualFreeEx(h_proc, remote_job, 0, MEM_RELEASE)
        if remote_path:
            kernel32.VirtualFreeEx(h_proc, remote_path, 0, MEM_RELEASE)
        kernel32.CloseHandle(h_proc)


# ---------------------------------------------------------------------------
# 状态复核
# ---------------------------------------------------------------------------
def verify_wda(hwnds, timeout=3.0):
    deadline = time.time() + timeout
    states = []
    while True:
        states = [get_wda(h) for h in hwnds]
        if all(s == WDA_NONE for s in states):
            return True, states
        if time.time() >= deadline:
            return False, states
        time.sleep(0.15)


def process_arch(pid):
    """判断目标进程位数：优先读 EXE 的 PE 头，失败则问系统。"""
    try:
        exe = psutil.Process(pid).exe()
        if exe and os.path.isfile(exe):
            a = pe_arch(exe)
            if a in ("x64", "x86"):
                return a
    except (psutil.AccessDenied, psutil.NoSuchProcess, OSError, InjectionError):
        pass

    h = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return "x64" if PY_BITS == 64 else "x86"
    try:
        try:
            fn = kernel32.IsWow64Process2
            fn.argtypes = [wintypes.HANDLE, ctypes.POINTER(ctypes.c_ushort),
                           ctypes.POINTER(ctypes.c_ushort)]
            fn.restype = wintypes.BOOL
            pm = ctypes.c_ushort()
            nm = ctypes.c_ushort()
            if fn(h, ctypes.byref(pm), ctypes.byref(nm)):
                machine = pm.value or nm.value
                a = MACHINE_NAMES.get(machine)
                if a:
                    return a
        except AttributeError:
            pass
        wow = wintypes.BOOL()
        kernel32.IsWow64Process.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)]
        kernel32.IsWow64Process.restype = wintypes.BOOL
        if kernel32.IsWow64Process(h, ctypes.byref(wow)):
            return "x86" if wow.value else ("x64" if PY_BITS == 64 else "x86")
    finally:
        kernel32.CloseHandle(h)
    return "x64" if PY_BITS == 64 else "x86"


# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------
def manage_wda(exe_name, args):
    pids = find_processes(exe_name)
    if not pids:
        print(f"未找到进程：{exe_name}")
        return 2

    print(f"目标程序：{exe_name}")
    print(f"进程 PID：{sorted(pids)}")

    windows = get_windows(pids)
    if not windows:
        print("未找到对应的顶层窗口")
        return 2

    states = []
    for hwnd, pid in windows:
        title = win32gui.GetWindowText(hwnd)
        affinity = get_wda(hwnd)
        states.append((hwnd, pid, title, affinity))
        print("-" * 60)
        print(f"PID：{pid}")
        print(f"HWND：{hwnd}")
        print(f"窗口标题：{title}")
        if affinity is None:
            print("WDA 状态：读取失败")
        else:
            print(f"WDA 状态：{WDA_NAMES.get(affinity, hex(affinity))}")

    if args.read_only:
        print("-" * 60)
        print("只读模式：未做任何修改")
        return 0

    protected = [(h, p) for h, p, _, a in states
                 if a is not None and (a != WDA_NONE or args.force)
                 and win32gui.IsWindowVisible(h)]
    if not protected:
        print("-" * 60)
        print("所有窗口当前均为 WDA_NONE，无需注入（可使用 --force 强制执行）")
        return 0

    by_pid = {}
    for hwnd, pid in protected:
        by_pid.setdefault(pid, []).append(hwnd)

    print("-" * 60)
    print(f"待解除保护的窗口：{len(protected)} 个，涉及进程：{len(by_pid)} 个")

    failed = 0
    for pid, hwnds in sorted(by_pid.items()):
        print()
        print(f"[注入] PID {pid}，窗口 {len(hwnds)} 个")

        # 本进程窗口直接设置，不用注入
        if pid == os.getpid():
            ok = 0
            for h in hwnds:
                if set_affinity(h, WDA_NONE):
                    ok += 1
                else:
                    print(f"  HWND {h} 修改失败：{ctypes.get_last_error()}")
            print(f"  本进程窗口直接设置完成：{ok}/{len(hwnds)}")
            continue

        arch = args.arch if args.arch != "auto" else process_arch(pid)
        if arch not in ("x64", "x86"):
            print(f"  不支持的目标架构：{arch}，跳过")
            failed += 1
            continue

        try:
            dll = resolve_dll(arch, args.dll, args.rebuild)
            print(f"  目标架构：{arch}")
            print(f"  注入 DLL：{dll}")
            load_addr, dll_base, exp_name, failed_count, errs = inject_and_apply(
                pid, dll, arch, hwnds)
            print(f"  LoadLibraryW 入口：0x{load_addr:X}（已校验）")
            print(f"  DLL 已加载，基址：0x{dll_base:X}；导出函数：{exp_name}")
            if failed_count == 0xFFFFFFFF:
                print("  进程内执行结果：参数异常（HWND 列表过大）")
            else:
                print(f"  进程内执行结果：{len(hwnds) - failed_count}/{len(hwnds)} 个窗口设置成功")
            for h, e in zip(hwnds, errs):
                if e:
                    print(f"    HWND {h:#x} 失败，GetLastError={e}")

            ok_all, final = verify_wda(hwnds, timeout=min(args.timeout, 3.0))
            n_none = sum(1 for s in final if s == WDA_NONE)
            print(f"  复核：{n_none}/{len(hwnds)} 个窗口已为 WDA_NONE"
                  + ("  ✓" if ok_all else "  ✗（状态未完全生效）"))
            if not ok_all:
                failed += 1

        except InjectionError as e:
            print(f"  注入失败：{e}")
            failed += 1

    print()
    print("=" * 60)
    if failed:
        print(f"完成，但有 {failed} 处未成功（详见上方输出）")
        return 1
    print("完成：指定进程的窗口已解除 WDA 保护")
    return 0


def main():
    parser = argparse.ArgumentParser(
        description="查询并跨进程解除窗口 WDA 保护（DLL 注入）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="示例：python wda_manager.py target.exe")
    parser.add_argument("exe", nargs="?", help="目标程序名，如 notepad.exe")
    parser.add_argument("--read-only", action="store_true", help="只查询状态，不注入")
    parser.add_argument("--force", action="store_true", help="已是 WDA_NONE 时也强制注入")
    parser.add_argument("--dll", help="使用已编译好的 DLL（跳过自动编译）")
    parser.add_argument("--arch", choices=["auto", "x64", "x86"], default="auto",
                        help="DLL/目标架构，默认自动判断")
    parser.add_argument("--build-only", action="store_true", help="只编译 DLL，不注入")
    parser.add_argument("--rebuild", action="store_true", help="强制重新编译 DLL")
    parser.add_argument("--timeout", type=float, default=6.0, help="等待注入结果秒数")
    args = parser.parse_args()

    if args.build_only:
        arch = args.arch if args.arch != "auto" else ("x64" if PY_BITS == 64 else "x86")
        try:
            path = resolve_dll(arch, args.dll, args.rebuild)
            print(f"可用 DLL：{path}（{pe_arch(path)}）")
            return 0
        except InjectionError as e:
            print(f"编译失败：{e}")
            return 1

    if not args.exe:
        parser.error("请提供目标程序名，或使用 --build-only")
    return manage_wda(args.exe, args)


if __name__ == "__main__":
    sys.exit(main())
