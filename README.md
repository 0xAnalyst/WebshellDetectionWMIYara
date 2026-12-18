# Webshell Detection Through WMI Event Subscription and Yara Rules

ASPX webshell detection on the IIS host itself: a WMI permanent event subscription that runs YARA
whenever a file lands in a web root, plus YARA rules for modern ASPX tradecraft, the IIS worker's
process chain, process memory and network captures.

![Threat Hunting](https://img.shields.io/badge/purpose-threat%20hunting-blue)
![Platform](https://img.shields.io/badge/platform-IIS%20%2F%20Windows-lightgrey)
![YARA](https://img.shields.io/badge/rules-YARA-green)
![License](https://img.shields.io/badge/license-MIT-lightgrey)

> **Companion project:** [Webshell Watch](https://github.com/0xAnalyst/webshell-watch) watches web roots
> and access logs from outside the servers (Apache and IIS, nothing installed on them) and shows every
> finding on one dashboard. This repository works on the Windows host itself. They cover different
> layers and can run side by side.

---

## Repository structure

```
WebshellDetectionWMIYara/
├── README.md
├── index.html                          # GitHub Pages card view
├── WMIWebShellmonitor.ps1              # WMI subscription: run YARA on every new file in a folder
├── rules.yar                           # The original 2017 rules (broad, noisy: see below)
│
└── yara/
    ├── yara/                           # Static rules for ASPX files
    │   ├── aspx_assembly_load.yar
    │   ├── aspx_dinvoke.yar
    │   ├── aspx_etw_amsi_patch.yar
    │   ├── aspx_roslyn_eval.yar
    │   └── aspx_syscall_stub.yar
    ├── process-chain/                  # What the IIS worker (w3wp.exe) runs
    │   ├── w3wp_child_process.yar
    │   ├── lolbin_from_iis.yar
    │   └── impersonation_from_iis.yar
    ├── memory/                         # Process memory (yara -p / a memory dump)
    │   └── reflective_pe_memory.yar
    └── network/                        # Packet captures and proxy logs
        └── network_detection.yar
```

---

## Detection layers

| Layer | How it runs | Files | What it catches |
|-------|-------------|-------|-----------------|
| On file creation | WMI event subscription → YARA | `WMIWebShellmonitor.ps1` | A new file in a watched folder that matches the rules |
| Static | YARA file scan | `yara/yara/` | Dynamic P/Invoke, Assembly.Load, ETW/AMSI patches, direct syscalls, Roslyn eval |
| Process chain | YARA over process command lines / Sysmon output | `yara/process-chain/` | w3wp.exe spawning shells and recon tools, LOLBins, token impersonation |
| Memory | `yara -p` / memory dumps | `yara/memory/` | Reflective PE loads, manually mapped PEs, a second clean ntdll |
| Network | YARA over PCAPs or proxy logs | `yara/network/` | DoH C2, long-lived WebSockets from IIS, commands hidden in headers |

---

## YARA rules

### Static file rules — `yara/yara/`

| Rule file | Rules | Detects | ATT&CK |
|-----------|-------|---------|--------|
| `aspx_dinvoke.yar` | `ASPX_DynamicPInvoke_GetProcAddress`, `ASPX_DynamicPInvoke_XorObfuscated` | Win32 APIs resolved at runtime with GetProcAddress, no DllImport | T1106 · T1027 |
| `aspx_assembly_load.yar` | `ASPX_AssemblyLoad_InMemory`, `ASPX_AssemblyLoad_XorEncoded` | Assembly.Load() from a byte array, with or without an XOR decode loop | T1620 · T1027 |
| `aspx_etw_amsi_patch.yar` | `ASPX_ETW_Patch`, `ASPX_AMSI_Patch`, `ASPX_ETW_AMSI_Combined` | EtwEventWrite / AmsiScanBuffer byte patches | T1562.001 · T1562.006 |
| `aspx_syscall_stub.yar` | `ASPX_DirectSyscall_Stub`, `ASPX_HeavensGate_WOW64` | Direct syscall stubs, Heaven's Gate WOW64 transitions | T1055 · T1562.006 |
| `aspx_roslyn_eval.yar` | `ASPX_Roslyn_RuntimeCompile`, `ASPX_Roslyn_CompileAndLoad` | CSharpScript evaluation, Roslyn compile-to-memory then load | T1027.010 · T1620 |

### Process chain rules — `yara/process-chain/`

| Rule file | Rules | Detects | ATT&CK |
|-----------|-------|---------|--------|
| `w3wp_child_process.yar` | `W3WP_Spawns_Shell`, `W3WP_Spawns_Recon_Tool` | cmd.exe / powershell.exe / wscript.exe and discovery tools started by w3wp.exe | T1059.001 · T1059.003 · T1057 · T1018 |
| `lolbin_from_iis.yar` | `LOLBin_From_IIS_Worker`, `MSBuild_Inline_Task_From_IIS` | MSBuild, regsvr32, mshta, certutil, bitsadmin from IIS | T1127.001 · T1218 |
| `impersonation_from_iis.yar` | `ASPX_CreateProcessAsUser_Impersonate`, `ASPX_ShellExecuteEx_Runas` | CreateProcessAsUser with an impersonated token, ShellExecuteEx "runas" | T1134.001 · T1548.002 |

### Memory rules — `yara/memory/`

| Rule file | Rules | Detects | ATT&CK |
|-----------|-------|---------|--------|
| `reflective_pe_memory.yar` | `Memory_ReflectivePE_MZHeader`, `Memory_ManuallyMapped_PE`, `Memory_NtdllCleanCopy_Unhook` | MZ/PE headers outside mapped images, manually mapped PEs, a second clean ntdll.dll (hook bypass) | T1620 · T1055 · T1562.001 |

### Network rules — `yara/network/`

| Rule file | Rules | Detects | ATT&CK |
|-----------|-------|---------|--------|
| `network_detection.yar` | `Network_DnsOverHTTPS_C2`, `Network_WebSocket_LongLived_IIS`, `Network_HeaderBased_C2` | High-entropy DoH queries, persistent WebSockets from IIS, commands in User-Agent or custom headers | T1071.004 · T1071.001 |

### The original rules — `rules.yar`

Two rules from 2017 (`CMD`, `SQL`) that match on single strings such as `cmd.exe`, `eval(` or
`system.data.sqlclient`. They catch crude webshells but also fire on plenty of legitimate ASP.NET code.
Prefer the rules under `yara/` and keep `rules.yar` for triage.

---

## WMI monitor — `WMIWebShellmonitor.ps1`

The script registers a permanent WMI event subscription (filter, consumer and binding, all named
`WebShellWatcher…`). Every 5 seconds WMI checks a folder for new files, and when one appears it runs
YARA over the folder and writes the matches to a log file. It survives reboots.

### Setup

1. Install [YARA for Windows](https://github.com/VirusTotal/yara/releases) and copy the rules beside it.
2. Edit the paths in the script before running it. They are hard-coded:

   | In the script | What it is |
   |---------------|-----------|
   | `c:\\\\monitorme` (in the WQL query) | The folder to watch, such as your web root. Backslashes are doubled twice. |
   | `C:\monitor\yara\yara64.exe` | The YARA executable |
   | `C:\monitor\yara\rules.yar` | The rules file. Point it at a file that includes the rules you want from `yara/` |
   | `C:\monitorme` (in the command line) | The folder YARA scans: the same folder |
   | `C:\test.txt` | The log file, overwritten on each run |

3. Run it once in an elevated PowerShell:

```powershell
.\WMIWebShellmonitor.ps1
```

The subscription watches one folder, not its subfolders. Register one per folder you need.

### Remove it

```powershell
Get-WmiObject -Namespace root\subscription -Class __FilterToConsumerBinding | Where-Object { $_.Filter -like '*WebShellWatcherfilter*' } | Remove-WmiObject
Get-WmiObject -Namespace root\subscription -Class __EventFilter -Filter "Name='WebShellWatcherfilter'" | Remove-WmiObject
Get-WmiObject -Namespace root\subscription -Class CommandLineEventConsumer -Filter "Name='WebShellWatcherconsumer'" | Remove-WmiObject
```

---

## Coverage map

How each technique in a test set of ASPX webshells is detected here:

| Webshell technique | Detection method | Rule file |
|--------------------|------------------|-----------|
| `CreateProcess_Dynamic.aspx` | Static YARA | `aspx_dinvoke.yar` |
| `WinExec_Syscall.aspx` | Static YARA | `aspx_syscall_stub.yar` |
| `ShellExecuteEx_Runas.aspx` | Static YARA | `impersonation_from_iis.yar` |
| `NtCreateProcess_Unhook.aspx` | Memory scan | `reflective_pe_memory.yar` |
| `CreateProcessAsUser_Impersonate.aspx` | Static YARA | `impersonation_from_iis.yar` |
| `WMI_Com_ETW_AMSI_Patch.aspx` | Static YARA | `aspx_etw_amsi_patch.yar` |
| `InMemory_Assembly_XOR.aspx` | Static YARA | `aspx_assembly_load.yar` |
| `COMShell.aspx` | Process chain | `w3wp_child_process.yar` |
| `DoHShell.aspx` | Network YARA | `network_detection.yar` |
| `WebSocketShell.aspx` | Network YARA | `network_detection.yar` |
| `ETWPatchShell.aspx` | Static YARA | `aspx_etw_amsi_patch.yar` |
| `ReflectivePEShell.aspx` | Memory scan | `reflective_pe_memory.yar` |

---

## Credits

`rules.yar` (2017): Ahmed Shawky (lnxg33k).

## Licence

MIT (`LICENSE`).

## References

- [MITRE ATT&CK — Web Shell T1505.003](https://attack.mitre.org/techniques/T1505/003/)
- [YARA Documentation](https://yara.readthedocs.io/)
- [NSA/CISA Web Shell Advisory](https://media.defense.gov/2020/Jun/09/2002313081/-1/-1/0/CSI-DETECT-AND-PREVENT-WEB-SHELL-MALWARE-20200422.PDF)
- [Sysmon Configuration — SwiftOnSecurity](https://github.com/SwiftOnSecurity/sysmon-config)

---

> **Disclaimer:** All detection tools are for authorized threat hunting and security monitoring in environments you own or have explicit permission to monitor.
