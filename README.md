> **This document is not intended to bypass PSTORY anti-cheat.**
>
> *Because I will show how to do it in another document.*

PStory is a heavily customized PokeTibia (an OTClient-based Pokémon MMO). As of 15/12/2026, its client (`pstory_dx.exe`, also shipped as `pstory_client.exe`; x86-64 PE, 54,209,024 bytes, MSVC C++, link timestamp 2026-12-10 12:03:46 UTC) ships a self-policing anti-cheat against debugging, hooking and tampering.

The guard runs from an autonomous lowest-priority thread on a randomised timer and watches debuggers, hooks, injected code, handles, threads, hidden modules, its own import table and its own integrity (§2). The orchestration and at least one pass (the image-integrity labels `text:` and `text-unreadable:`) sit in an encrypted code section that cannot be read statically (§7, §8), so neither server reporting nor a VM refusal can be assumed absent.

## 1. Verdict Table

| Category | Verdict |
| --- | --- |
| `IsDebuggerPresent` / `CheckRemoteDebuggerPresent` | Present, called directly from the anti-debug stage |
| NTDLL anti-debug (`NtQueryInformationProcess`) | Present: `ProcessDebugPort` (7), `ProcessDebugObjectHandle` (0x1e), `ProcessDebugFlags` (0x1f), plus `NtQuerySystemInformation` (0x23) kernel-debugger check |
| Debugger / tool blacklist | Present: 26 UTF-16 image names plus a `cheatengine` prefix test |
| Import-table probe | Present: labels unexpected imports `iat:<dll>:<index>` |
| IAT / inline hook detection | Present: 10 watched functions across `ws2_32`, `kernel32`, `user32` |
| Handle-table scan | Present: `NtQuerySystemInformation` class `0x40`, every handle in the system filtered for handles to the client, with owner process attribution |
| Thread scan | Present: includes other threads' debug registers |
| Process memory / hidden module scan | Present: walks its own address space, checks PE headers, reads mapped files from disk |
| Module enumeration and metadata | Present: full paths, file SHA-256 and Authenticode status |
| Process mitigation hardening | Present: extension-point, image-load and optional dynamic-code policies |
| VM / sandbox detection | No plaintext indicators and no device/registry/MAC probe; `MessageBoxW/A` are bound, the encrypted layer cannot be read statically |
| Device identity | Present: CNG SHA-256 over SMBIOS data plus a sealed local seed, domain-separated as `PStory.TrustedDevice.*` |
| Single-instance / launch-path gate | Present: named mutex plus a `GetDriveTypeW` check on the volume that holds the image |
| Server reporting | Not found in plaintext: no send call anywhere in the cluster |
| Local enforcement | Not found in plaintext: a hit appends a label; nothing terminates the process |

## 2. The Engine Is Autonomous

The client does not wait for the server to ask for anything. A small thread entry runs the watchdog and then tears the thread down.

The watchdog sets its own priority to `THREAD_PRIORITY_LOWEST`, so the scans stay out of the frame budget, runs a one-time static initialiser, and seeds the timer from four bytes of RNG (falling back to a steady-clock read when the RNG call fails):

```c
first_interval = (rand % 0x2ee1) + 8000;    //  8,000 .. 20,000 ms
next_interval  = (rand % 0x9c41) + 20000;   // 20,000 .. 60,000 ms
```

The wait is a condition variable with a steady-clock deadline on the context mutex, re-checked every slice against a stop byte in the context. When the deadline passes, the watchdog releases the mutex, calls the orchestrator stub with an 8-byte scratch buffer, and draws the next interval.

The orchestrator stub does nothing but tail-call into the VM-protected section, where the target disassembles as junk with real calls embedded, the signature of the protected layer. That is the orchestrator: this thread entry and the stage functions below have no plaintext callers at all, so the encrypted orchestrator is what invokes them. Two more stubs of the same kind point into the same protected section.

Results land in a global context object reached through a TLS-guarded accessor. It holds a mutex, a flag bitmask (each check ORs in its own bit), a deduplicated label list capped at 16 entries, a stop byte polled by the watchdog, a 20-slot statistics table (one per flag bit: hit count, flag, timestamp in ms since process start, last scan id) and a scan id incremented per pass. Appending a label means: lock, OR the flag into the bitmask, bump the slot for that flag bit (timestamp from `QueryPerformanceCounter` minus a startup baseline), dedupe, append if the list is under 16 entries, unlock. Several stages inline the same logic instead of calling the shared appender.

The plaintext stage functions:

| stage | emits |
| --- | --- |
| anti-debug (`IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, `NtQueryInformationProcess`, `NtQuerySystemInformation`) | `debug:*` |
| system handle-table scan with owner attribution | `handles:*`, `handle:pid=...` |
| own import-directory probe | `iat:<dll>:<index>` |
| anti-hook watchlist over resolved API entry points | `hook:<name>` |
| single-instance check over 16 named mutexes | `instances:<count>` |
| own-process memory, hidden PE and mapped-file scan | `image:`, `private:`, `mapped:`, `unknown:`, `mmap:`, `hidden:` |
| loaded-module enumeration and metadata hand-off | module metadata |
| mitigation-policy verification | `policy:extension`, `policy:image` |
| process blacklist over the snapshot | `process:<name>` |
| thread scan with debug-register check | `thread:<hex>`, `dr7:<hex>` |

A worker thread started by the cluster (once, guarded by a state byte in the context) raises itself to `THREAD_PRIORITY_TIME_CRITICAL` (falling back to `LOWEST` if that fails) and drains a work queue: it computes per-module metadata (file hash, Authenticode status) and writes it into a metadata cache, recording how long the collection took. The module stage reads from that cache.

Every stage resolves its NT APIs through `GetProcAddress`, so the import table shows none of it: `NtQueryInformationProcess`, `NtQuerySystemInformation`, `NtQueryObject`, `CompareObjectHandles` and `NtQueryInformationThread` exist only as plain `.rdata` strings inside the label vocabulary. A shared accessor returns a table of resolved process and memory APIs (its slots behave as `OpenProcess` and `VirtualQueryEx`), and most stages call through it.

## 3. Anti-Debug and the Blacklist

The anti-debug stage appends a label per hit; the label strings are built from immediates, so they never appear as literals:

| probe | label |
| --- | --- |
| `IsDebuggerPresent()` | `debug:remote` |
| `CheckRemoteDebuggerPresent(GetCurrentProcess(), ...)` | `debug:remote` |
| `NtQueryInformationProcess` class `7` (`ProcessDebugPort`), non-zero out value | `debug:port` |
| `NtQueryInformationProcess` class `0x1e` (`ProcessDebugObjectHandle`), non-zero handle (closed afterwards) | `debug:object` |
| `NtQueryInformationProcess` class `0x1f` (`ProcessDebugFlags`), value not equal to 0 | `debug:flags` |
| `NtQuerySystemInformation(0x23, buf, 2, 0)` (`SystemKernelDebuggerInformation`), byte 0 set and byte 1 clear | `debug:kernel` |

The blacklist is a table of 26 UTF-16 strings, stored as UTF-16 so a plain ASCII `strings` pass finds nothing: `x64dbg.exe`, `x32dbg.exe`, `x96dbg.exe`, `ollydbg.exe`, `ida.exe`, `ida64.exe`, `idaq.exe`, `idaq64.exe`, `windbg.exe`, `windbgx.exe`, `dbgx.shell.exe`, `reclass.net.exe`, `reclassex.exe`, `reclassex64.exe`, `scylla.exe`, `scylla_x64.exe`, `scylla_x86.exe`, `extreme injector v3.exe`, `xenos.exe`, `xenos64.exe`, `ksdumper.exe`, `ksdumperclient.exe`, `httpdebuggerui.exe`, `httpdebuggersvc.exe`, `dnspy.exe`, `dnspy-x86.exe`.

The process blacklist stage lowercases each `PROCESSENTRY32.szExeFile` with `towlower`, runs a case-insensitive substring test for `cheatengine` restricted to the first 11 characters, then compares against the table; a hit appends `process:<name>`. No other process or DLL name table exists in the image.

## 4. The Anti-Hook Watchlist and the Import-Table Probe

The anti-hook stage walks a table of (module, function) pairs, resolves each with `GetModuleHandleW` plus `GetProcAddress`, then inspects the first bytes of the resolved entry point through the API table (the `VirtualQueryEx` slot): it requires the page to be `MEM_IMAGE` and decodes relative jumps, indirect jumps, `push imm32` plus `ret` stubs and `mov rax, imm64` plus `jmp` stubs to find the real target. If the target leaves the module that owns the export, the entry is reported as hooked.

| module | functions watched |
| --- | --- |
| `ws2_32.dll` | `send`, `recv`, `WSASend`, `WSARecv`, `connect`, `WSAConnect`, `WSAIoctl` |
| `kernel32.dll` | `ReadProcessMemory`, `VirtualQuery` |
| `user32.dll` | `GetCurrentInputMessageSource` |

A hit appends `hook:<name>` and the stage records metadata for the module that owns the target. It is a targeted list: packet path, cross-process memory reads and input provenance.

The import-directory probe is a separate stage. It walks the PE import descriptors of the main module, and for each imported function not present in an expected list it appends `iat:` plus DLL name plus index. It looks for imports that should not be in the image, rather than for modified entry points.

## 5. Memory, Thread, Handle and Module Scans

Memory scan. Calls `GetSystemInfo`, then walks its own address space region by region through the `VirtualQueryEx` slot, classifying every region (`image:`, `private:`, `mapped:`, `unknown:`, plus protection, size, base and mapped file). A region that is not an image yet starts with `MZ` and a valid `PE\0\0` header is labelled `mmap:`; when a PE is found the stage also opens the mapped file on disk and reads its first 0x400 bytes. A final pass emits `hidden:`.

Thread scan. Resolves `NtQueryInformationThread` from ntdll, takes a `TH32CS_SNAPTHREAD` snapshot and loops `Thread32First/Next`. For every thread of its own process it opens the thread, queries the Win32 start address, and binary-searches the address against the module range table. Unknown start addresses are recorded in a set and labelled `thread:<hex>`. It then calls `GetThreadContext` with the debug-register context: on its own thread directly, on other threads after suspending and resuming them with a temporary priority bump. If `DR7` is non-zero and any of the debug address registers is set, it appends `dr7:<hex>`. When the snapshot fails the stage appends `unavailable`.

Handle scan. Resolves `NtQuerySystemInformation`, `NtQueryObject` and `CompareObjectHandles` at runtime, queries the extended handle information class into a 1 MB buffer that doubles up to 64 MB across 8 attempts, and filters entries that refer to the client. Failures are labelled `handles:api` (APIs missing) or `handles:table` with details such as `query_table`, `buffer_limit` and the NT status. Owner attribution runs on every candidate process: it records `handle:pid=<pid>`, the process start time, the executable path from `QueryFullProcessImageNameW`, and the parent pid and image, and special-cases the captcha webview helper images. That label class is capped at 4 entries.

Module pass. Calls `GetCurrentProcess()`, then a wrapper that fills a 0x2000-byte buffer with the process image path, then `GetModuleHandleW(0)` and the module list walker. Metadata (SHA-256 of the module file and Authenticode status) comes from the worker thread in §2.

## 6. Process Mitigation Hardening

One routine, called once at startup from the CRT wrapper:

1. `SetProcessMitigationPolicy(6, {1})` = `ProcessExtensionPointDisablePolicy`, which kills `AppInit_DLLs` and legacy extension-point injection. It reads the policy back with `GetProcessMitigationPolicy` and stores the result in a global flag.
2. `GetModuleFileNameW(NULL, ...)` -> `GetVolumePathNameW` -> `GetDriveTypeW` on the volume holding the image. The drive must be `3` (`DRIVE_FIXED`) or `6` (`DRIVE_RAMDISK`); launching from a network or UNC path fails this gate.
3. `SetProcessMitigationPolicy(10, {drive_ok | 2})` = `ProcessImageLoadPolicy`, then read back into a second global flag.
4. Reads the UTF-16 environment variable `PSTORY_AC_PROHIBIT_DYNAMIC_CODE`; if it is `"1"`, calls `SetProcessMitigationPolicy(2, {1})` = `ProcessDynamicCodePolicy` (Arbitrary Code Guard, no JIT and no dynamic code generation).

The verification stage re-reads both policies with `GetProcessMitigationPolicy` (classes 6 and 10) and appends `policy:extension` / `policy:image` when the stored state or the live readback says the policy is not in force. The decompiled control flow around the class-10 readback is partly opaque (empty branches left by the decompiler), so treat the exact class-10 predicate as open; the class-6 branch is explicit.

Single-instance gate: the same routine builds `Local\PStory.Client.Instance.` plus an index (0 to 15) and calls `CreateMutexW(0, 0, name)`, keeping the first handle that does not raise `ERROR_ALREADY_EXISTS`. The check stage opens `Local\PStory.Client.Instance.0` through `.15` with `OpenMutexW(SYNCHRONIZE, FALSE, name)`, closes each handle it gets, and if the count exceeds 1 appends `instances:<count>`.

## 7. The Protected Layer

The code is split across three executable sections: the main code section (about 29 MB, entropy 6.5) holding the client and the whole plaintext anti-cheat cluster; a second executable section (about 6.9 MB, entropy 7.26) holding encrypted or VM-protected code; and a third executable section (about 7.8 MB, entropy 7.36) holding the entry point, a TLS callback and runtime plumbing.

| property | value |
| --- | --- |
| entry point | in the third section; first bytes are `push rbp; pushfq; mov rbp, imm64; xor rbp, imm64; jg ...`, a junk stub that performs no real work |
| TLS callbacks | one callback in the protected section plus the two CRT callbacks |
| exception directory | encrypted-looking: entropy 7.94 |

The orchestrator, the two stage stubs, the appender call site and the context reader all live in the second (VM-protected) section. They disassemble as flag-juggling junk with real calls embedded, which is why the stage list in §2 is a list of components rather than a call order: the orchestrator decides the order, and the order cannot be read from the file.

The import dispatch is also obfuscated. The PE declares 470 imports across 17 DLLs in a single import directory, with no delay-load and no bound imports, so the inventory is exhaustive. Calls in the decompiled code go through small thunks, and the pointer table behind them has a valid name pointer in only 298 of its 470 slots; the rest hold non-pointer data.

## 8. The VM Question

A byte-level scan over the whole 54.2 MB file, ASCII and UTF-16LE, case-insensitive, returns zero for every plaintext indicator class:

| indicator class | result |
| --- | --- |
| `VMware`, `VBox`, `VirtualBox`, `innotek`, `QEMU`, `XenVMM`, `KVMKVM`, `Microsoft Hv`, `Bochs`, `SeaBIOS`, `Parallels`, `VirtualPC`, `Virtual Machine` | 0 |
| `SbieDll`, `Sandboxie`, `Cuckoo`, `hypervisor`, `Hyper-V`, `vmtoolsd`, `VBoxService`, `xenservice`, `VBoxGuest`, `vmci` | 0 |
| `Services\Disk\Enum`, `SOFTWARE\VMware`, `SystemBiosVersion` | 0 |
| `cannot run`, `application cannot`, `under a v` | 0 |
| `Sorry` | 1 hit, unrelated (container UI string, `Sorry, not possible.`); the MPL license header only contains `not possible` |

The only registry path literal in the image is `HARDWARE\DESCRIPTION\System\CentralProcessor\0` (CPU name, used by the device identity block in §9). The only firmware access is `GetSystemFirmwareTable('RSMB')` for SMBIOS, used by the same block. `GetAdaptersInfo` is not imported, there is no MAC OUI comparison, there is no `cpuid` hypervisor leaf query, and the anti-cheat cluster contains zero `cpuid` and zero `rdtsc` instructions. `MessageBoxW` and `MessageBoxA` are imported, but no plaintext code path references a refusal message.

So: no VM check in the plaintext game and anti-cheat code; a refusal dialog inside the encrypted layer remains unreadable.

A VM can also trip the plaintext checks for mundane reasons: a shared-folder or UNC launch fails the drive-type gate, restrictive container policies fail the mitigation policies, a network shim or proxy DLL displaces `send`/`recv`, a guest agent holding a handle to the game shows up as `handle:pid=`, a hypervisor mapping a PE image privately shows up as `mmap:`, and a hardware breakpoint left armed in any thread shows up as `dr7:`. None of those is a deliberate refusal.

## 9. What It Collects, and What It Does Not

Device identity. The client builds a per-machine identity with Windows CNG (`BCryptOpenAlgorithmProvider(L"SHA256")`), domain-separated with five prefixes: `PStory.TrustedDevice.Seed.v1`, `.SealedSeed.v1`, `.Credential.v1`, `.Context.v1` and `.Id.v1`. The identity builder reads SMBIOS through a dynamic `GetSystemFirmwareTable('RSMB', 0, ...)` lookup and its parser (whose only failure string is `smbios_record_strings_unterminated`), combines it with a locally sealed seed managed by the seed store (files `\seed.bin` and `\seed.lock` under a directory obtained through `WTHelperProvDataFromStateData`), and hashes the result with the `Id.v1` and `Credential.v1` prefixes. The context hash builder checks the API host `https://pstory-live-api-c4c019aee2cb.herokuapp.com` before using its input. The login layer on top of it carries a `trustedDeviceToken` and the error strings `trusted_device_failed`, `trusted_device_pending`, `trusted_device_revoked` and the registry key `TrustedDevices` / `PStory trusted device`: it is a "remember this device" login token, not a hardware ban hash.

Anti-cheat telemetry is kernel-object introspection rather than desktop snooping. It covers every running process name, every handle in the system with owner and parent attribution, threads including other processes' debug registers, its own address space, loaded modules with full paths and file hashes, its own import directory, the Windows account SID (`OpenProcessToken`, `GetTokenInformation`, `GetSidSubAuthority`), SMBIOS data and the CPU name, and the certificate store (`CertOpenSystemStoreW`, `CertEnumCertificatesInStore`).

Audited separately from anti-cheat, the import table plus a byte-level string scan over the whole file says none of the following exist:

| capability | evidence |
| --- | --- |
| keylogging | `SetWindowsHookExA/W`, `GetAsyncKeyState`, `GetKeyboardState`, `RegisterRawInputDevices`, `GetRawInputData`, `BlockInput`, `keybd_event`, `SendInput` none imported, none present as strings |
| screen capture | `BitBlt`, `PrintWindow`, `GetWindowDC`, `CreateCompatibleDC`, `StretchBlt`, `GetDIBits` none imported |
| window-title harvesting | `EnumWindows`, `GetWindowTextA/W`, `GetClassNameW`, `FindWindowW/A` none imported |
| code injection | `WriteProcessMemory`, `CreateRemoteThread`, `VirtualAllocEx`, `SetThreadContext`, `NtCreateThreadEx` none imported |
| browser / wallet theft | zero hits for `Login Data`, `Local State`, `Web Data`, `leveldb`, `wallet.dat`, `Exodus`, `Electrum`, `MetaMask`, `Coinbase`, `keystore` |
| exfiltration endpoints | zero hits for `pastebin`, `telegram`, `t.me`, `webhook`, `ngrok`, `transfer.sh` |

Imported but sensitive, bound without a confirmed live call site for each (treat as "available to the binary" rather than "proven in use"):

- `MiniDumpWriteDump` + `StackWalk64` + `SymInitialize` (dbghelp): a self-scoped crash reporter; a minidump of its own process can contain the user's session token in memory, so this is the one item with genuine privacy weight.
- `CryptUnprotectData` / `CryptProtectData` (DPAPI, fits the sealed seed store), `OpenClipboard` / `GetClipboardData` / `SetClipboardData` / `GetClipboardSequenceNumber` (Qt clipboard, text only, on demand) and `GetForegroundWindow` / `GetWindowThreadProcessId` (no confirmed call site in the cluster).
- `RegSetValueExW` / `RegCreateKeyExW`: registry writes exist (settings, trusted device store); no `CurrentVersion\Run`, `Winlogon` or `Shell\Open\Command` strings, so no persistence.

## 10. Where the Results Go

The evidence in plaintext says the results are recorded and nothing in plaintext sends them:

- The context accessor has exactly two callers: the watchdog and a function inside the encrypted section.
- The label appender is called by the plaintext stages and by a second function inside the encrypted section.
- No `send`, `WSASend`, `WSARecv` or `connect` call exists in any plaintext stage.

The encrypted orchestrator both reads the context and appends to it, so the protected layer is where reporting or enforcement would be wired. What it does with the labels cannot be read statically, and whether the server receives `debug:*` / `hook:` / `text:*` labels is not observable from this image.

## 11. What Was Searched For and NOT Found

| technique | search method | result |
| --- | --- | --- |
| PEB `BeingDebugged` / `NtGlobalFlag` | byte pattern `65 48 8b 04 25 60 00 00 00` (`gs:[0x60]`) | zero matches in the image |
| `NtSetInformationThread` (`ThreadHideFromDebugger`) | imports + strings | absent |
| `AddVectoredExceptionHandler` | import table | absent |
| RDTSC delta trap | byte scan of the cluster range | zero `RDTSC` |
| CPUID hypervisor probe | byte scan of the cluster range | zero `CPUID`; the image-wide hits belong to CryptoPP's feature detection |
| INT3 (`0xCC`) scan over `.text` | decompilation of the cluster + byte scan | no scan loop |
| `GetAdaptersInfo`, `MachineGuid`, volume serial, `Win32_Processor`, WMI | import table + strings | absent |
| `PStory.HardwareBan`, `hardware_id_*` | byte scan | absent |
| `ReadProcessMemory`, `VirtualQuery`, `WSAConnect`, `CompareObjectHandles`, all `Nt*` | import table | absent from the IAT; present only as strings resolved at runtime |

## 12. Conclusion

1. The client is a self-policing guard: a lowest-priority thread on a randomised timer enters a VM-protected orchestrator that runs the checks above; the orchestration, the image-integrity pass and the context consumer all live in the encrypted section, and the plaintext stages are components with no plaintext callers.
2. There is no plaintext VM check, and the encrypted layer is large enough to host a refusal; static analysis can neither confirm nor exclude one, nor whether the server ever receives the recorded labels.
3. Device identity is a CNG SHA-256 identity over SMBIOS plus a sealed local seed (`PStory.TrustedDevice.*`), serving the "trust this device" login flow, not a hardware ban hash. Privacy-wise the binary is clean: no keylogging, screen capture, window-title harvesting, injection, browser or wallet access or exfiltration endpoints; the sensitive imports are the self-scoped crash reporter, DPAPI and Qt's clipboard.

## Method note

Analysed image sha256 `4c066a12c9aadd58365c5d9df09993b8083a466761ad83cf3da3d0852c84e006`. Decompilation against a live project database, plus string and byte-pattern work done directly on the file, because UTF-16 tables, split immediates, `GetProcAddress`-resolved APIs and an encrypted orchestration layer are all invisible to a plain `strings` pass and to an import-table review. Because the import dispatch is obfuscated, per-API call counts cannot be read off the IAT and static xref analysis on IAT slots returns nothing; no call counts are claimed anywhere above, only import presence (exact) and call sites observed in decompiled code. The encrypted sections were not decrypted; everything said about them is limited to what can be seen from outside (sizes, entropy, entry point, TLS callback, the stubs and the two call sites into the plaintext cluster). Confirming actual use of `MiniDumpWriteDump`, anything behind the encrypted layer, or whether the server receives the labels needs a dynamic check. A companion script, `verifystatic.py`, reproduces the hash, PE parse and byte scans on the file on disk.
