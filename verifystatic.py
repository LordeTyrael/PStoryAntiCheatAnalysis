import hashlib
import math
import os
import re
import struct
import sys

SHA = "4c066a12c9aadd58365c5d9df09993b8083a466761ad83cf3da3d0852c84e006"
SIZE = 54209024
HERE = os.path.dirname(os.path.abspath(__file__))
EXE = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "pstory_client.exe")
if not os.path.isfile(EXE):
    sys.exit("usage: verifystatic.py <pstory_client.exe>")

VM = {
    "hyper": ["VMware", "VBox", "VirtualBox", "innotek", "QEMU", "XenVMM", "KVMKVM", "Microsoft Hv", "Bochs", "SeaBIOS", "Parallels", "VirtualPC", "Virtual Machine"],
    "guest": ["SbieDll", "Sandboxie", "Cuckoo", "hypervisor", "Hyper-V", "vmtoolsd", "VBoxService", "xenservice", "VBoxGuest", "vmci"],
    "reg": ["Services\\Disk\\Enum", "SOFTWARE\\VMware", "SystemBiosVersion"],
    "refusal": ["cannot run", "application cannot", "under a v"],
}
BLACK = [
    "x64dbg.exe", "x32dbg.exe", "x96dbg.exe", "ollydbg.exe", "ida.exe", "ida64.exe",
    "idaq.exe", "idaq64.exe", "windbg.exe", "windbgx.exe", "dbgx.shell.exe",
    "reclass.net.exe", "reclassex.exe", "reclassex64.exe", "scylla.exe",
    "scylla_x64.exe", "scylla_x86.exe", "extreme injector v3.exe", "xenos.exe",
    "xenos64.exe", "ksdumper.exe", "ksdumperclient.exe", "httpdebuggerui.exe",
    "httpdebuggersvc.exe", "dnspy.exe", "dnspy-x86.exe",
]
LABELS = [
    "debug:remote", "debug:port", "debug:object", "debug:flags", "debug:kernel",
    "handles:api", "handles:table", "handle:pid=", "iat:", "hook:", "instances:",
    "image:", "private:", "mapped:", "unknown:", "mmap:", "hidden:",
    "policy:extension", "policy:image", "process:", "thread:", "dr7:", "unavailable",
    "text:", "text-unreadable:", "NtQueryInformationProcess", "NtQuerySystemInformation",
    "NtQueryObject", "CompareObjectHandles", "NtQueryInformationThread",
]
DEV = [
    "PStory.TrustedDevice.Seed.v1", "PStory.TrustedDevice.SealedSeed.v1",
    "PStory.TrustedDevice.Credential.v1", "PStory.TrustedDevice.Context.v1",
    "PStory.TrustedDevice.Id.v1", "trustedDeviceToken", "smbios_record_strings_unterminated",
    "pstory-live-api-c4c019aee2cb.herokuapp.com", "PSTORY_AC_PROHIBIT_DYNAMIC_CODE",
    "Local\\PStory.Client.Instance.", "Global\\PStory.Client.Official",
    "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0",
]
WATCH = ["IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "NtQuerySystemInformation", "NtQueryObject", "CompareObjectHandles", "NtQueryInformationThread", "ReadProcessMemory", "VirtualQuery", "WSAConnect"]
SENS = ["CryptUnprotectData", "CryptProtectData", "MiniDumpWriteDump", "StackWalk64", "SymInitialize", "RegSetValueExW", "RegCreateKeyExW", "OpenClipboard", "GetClipboardData", "SetClipboardData", "GetClipboardSequenceNumber", "GetForegroundWindow", "GetWindowThreadProcessId", "MessageBoxW", "MessageBoxA", "GetSystemFirmwareTable", "WTHelperProvDataFromStateData"]
PRIV = {
    "keylog": ["SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "GetKeyboardState", "RegisterRawInputDevices", "GetRawInputData", "BlockInput", "keybd_event", "SendInput"],
    "screen": ["BitBlt", "PrintWindow", "GetWindowDC", "CreateCompatibleDC", "StretchBlt", "GetDIBits"],
    "window": ["EnumWindows", "GetWindowTextA", "GetWindowTextW", "GetClassNameW", "FindWindowW", "FindWindowA"],
    "inject": ["WriteProcessMemory", "CreateRemoteThread", "VirtualAllocEx", "SetThreadContext", "NtCreateThreadEx"],
    "wallet": ["Login Data", "Local State", "Web Data", "leveldb", "wallet.dat", "Exodus", "Electrum", "MetaMask", "Coinbase", "keystore"],
    "exfil": ["pastebin", "telegram", "t.me", "webhook", "ngrok", "transfer.sh"],
}

d = open(EXE, "rb").read()
dl = d.lower()
t16 = d.decode("utf-16le", "ignore").lower()

def ent(b):
    n = len(b)
    if not n:
        return 0.0
    c = [0] * 256
    for x in b:
        c[x] += 1
    e = -sum((v / n) * math.log2(v / n) for v in c if v)
    return e if e > 0 else 0.0

def hits(k, word=False):
    if word:
        a = re.findall(rb"(?<![A-Za-z0-9_])" + re.escape(k.encode("latin1")) + rb"(?![A-Za-z0-9_])", d, re.I)
        u = re.findall(r"(?<![A-Za-z0-9_])" + re.escape(k.lower()) + r"(?![A-Za-z0-9_])", t16)
        return len(a), len(u)
    return dl.count(k.lower().encode("latin1")), t16.count(k.lower())

pe = struct.unpack_from("<I", d, 0x3c)[0]
mach, ns, ts, _, _, osz, _ = struct.unpack_from("<HHIIIHH", d, pe + 4)
f = pe + 24
ep = struct.unpack_from("<I", d, f + 16)[0]
ib = struct.unpack_from("<Q", d, f + 24)[0]
nd = struct.unpack_from("<I", d, f + 108)[0]
dirs = [struct.unpack_from("<II", d, f + 112 + 8 * i) for i in range(min(nd, 16))]
secs = [(n.rstrip(b"\0").decode("latin1"), va, vs, rp, rs) for n, vs, va, rs, rp in
        (struct.unpack_from("<8sIIII", d, f + osz + 40 * i) for i in range(ns))]

def off(r):
    for n, va, vs, rp, rs in secs:
        if va <= r < va + max(vs, rs):
            return rp + r - va
    return None

def cstr(r):
    o = off(r)
    return d[o:].split(b"\0", 1)[0].decode("latin1") if o is not None else "?"

imp = {}
if len(dirs) > 1 and dirs[1][0]:
    o = off(dirs[1][0])
    while o is not None:
        oft, _, _, nm, ft = struct.unpack_from("<IIIII", d, o)
        if not (oft or nm or ft):
            break
        fs = []
        t = off(oft or ft)
        if t is not None:
            for j in range(65536):
                v = struct.unpack_from("<Q", d, t + 8 * j)[0]
                if not v:
                    break
                fs.append("#%d" % (v & 0xffff) if v >> 63 else cstr((v & 0x7fffffff) + 2))
        imp[cstr(nm)] = fs
        o += 20
iset = {x for v in imp.values() for x in v}

print("size %d %s | sha %s %s" % (len(d), "OK" if len(d) == SIZE else "BAD", hashlib.sha256(d).hexdigest(), "OK" if hashlib.sha256(d).hexdigest() == SHA else "BAD"))
print("pe %s ts 0x%x ep 0x%x ib 0x%x" % ("x64" if mach == 0x8664 else hex(mach), ts, ep, ib))
for n, va, vs, rp, rs in secs:
    print("sec %-8s va %08x vsize %08x ent %.3f" % (n, va, vs, ent(d[rp:rp + rs])))
print("imports %d / %d dlls" % (len(iset), len(imp)))
print("watch " + " ".join("%s=%s" % (n, "iat" if n in iset else "-") for n in WATCH))
print("sens " + " ".join("%s=%s" % (n, "iat" if n in iset else "-") for n in SENS))
print("vm " + " ".join("%s=%d" % (g, sum(sum(hits(x)) for x in xs)) for g, xs in VM.items()) + " sorry=%d" % sum(hits("Sorry")))
print("blacklist %d/%d utf16 ascii_leak=%s" % (sum(1 for n in BLACK if hits(n)[1]), len(BLACK), [n for n in BLACK if hits(n)[0]] or "none"))
print("labels missing=%s" % ([s for s in LABELS if not sum(hits(s))] or "none"))
for s in DEV:
    a, u = hits(s)
    print("str %-50s a%d u%d" % (s, a, u))
for g, ks in PRIV.items():
    h = [(k, hits(k, True), k in iset) for k in ks]
    bad = [k for k, (a, u), i in h if a or u or i]
    print("priv %-8s %s" % (g, bad or "clean"))
