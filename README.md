# signstomp

Signing-level-guided module stomping for remote shellcode placement.

## Mechanism

Chains three undocumented or under-documented behaviors into a surgical module-stomping primitive:

1. **NtQueryVirtualMemory(MemoryImageInformation, class 6)** -- queries the kernel's
   runtime Code Integrity signing level for each MEM_IMAGE region. The returned
   MEMORY_IMAGE_INFORMATION structure (undocumented, available since Win10 RS1) contains
   the SE_SIGNING_LEVEL value that ci.dll assigned during section creation. The signing
   level is encoded in bits [5:2] of the ImageFlags field. Most tooling queries only
   class 0 (MemoryBasicInformation) and never inspects this structure.

2. **NtCompareSigningLevels(imageLevel, threshold)** -- undocumented ntdll export wrapping
   SeCompareSigningLevels in the kernel. Returns STATUS_SUCCESS when imageLevel >= threshold,
   negative NTSTATUS otherwise. Used to identify modules whose CI validation result confirms
   weak or absent signing (below SE_SIGNING_LEVEL_MICROSOFT by default). Falls back to
   direct numeric comparison on builds where the export is absent.

3. **Signing-level-guided target selection** -- the combination of (1) and (2) provides
   zero-false-positive surgical target selection: only modules whose kernel-assigned CI
   level is below the operator-specified threshold are selected for stomping. This avoids
   stomping Microsoft-signed modules that would trigger CI callbacks, cause integrity
   violations, or destabilize the target process.

After target selection, the module stomping flow proceeds:

- NtUnmapViewOfSection removes the unsigned target module from the target process
- NtCreateSection creates a pagefile-backed section (PAGE_EXECUTE_READWRITE max, required for RW+RX dual views)
- NtMapViewOfSection maps an RW view locally (write shellcode as a local memory op)
- Local view unmapped after write
- NtMapViewOfSection maps an RX view remotely at the vacated module address
- Operator triggers execution via C2 framework or optional APC hint

Strict W^X enforced throughout: no page is ever simultaneously writable and executable.

## Build

```
make            # -> signstomp.x64.o
make verify     # CRT helpers, DFR symbols, sensitive strings, .rdata audit
make clean
```

Requires `x86_64-w64-mingw32-gcc` (MinGW-w64 cross toolchain).

## Usage

```
inline-execute signstomp.x64.o <pid:int> <shellcode:binary> [threshold:short] [tid:int]
```

Arguments:

| # | Type | Description |
|---|------|-------------|
| 1 | int | Target process PID |
| 2 | binary | Raw x64 shellcode (max 4 MB) |
| 3 | short | Signing threshold (optional, default 8 = SE_SIGNING_LEVEL_MICROSOFT) |
| 4 | int | Target thread ID for APC hint (optional, 0 = report address only) |

Output:

- `target: <addr> sz=<hex> sl=<level>` -- selected stomp target with its signing level
- `mapped: <addr>` -- final remote shellcode address
- `ok <addr> <size>` -- success confirmation

The signing threshold controls which modules are eligible. Lower values narrow the
candidate pool to only the weakest-signed modules. The default of 8 (Microsoft)
selects any module not signed at Microsoft level or above.

When no thread ID is supplied, the BOF reports the mapped shellcode address for the
operator to trigger execution through their C2 framework. When a TID is supplied,
it is reported as a hint but manual trigger is still required (the BOF does not open
NtOpenThread to minimize handle creation events).

## Supported Versions

- Windows 10 version 2004 (20H1, Build 19041) and later
- Windows 11 all versions
- x64 only

MemoryImageInformation (class 6) is available from Win10 RS1 (1607), but the
ImageSigningLevel bitfield layout used here was confirmed on 20H1+.

## Telemetry

### ETW-TI kernel events

| Event | Fired? | Notes |
|-------|--------|-------|
| ALLOCVM_REMOTE | No | No remote allocation; section-backed mapping used |
| WRITEVM_REMOTE | No | Shellcode written to local RW view, not NtWriteVirtualMemory |
| PROTECTEXECVM | No | Remote view mapped directly as RX, no protection change |
| MapViewRemote | Yes | Fires on remote NtMapViewOfSection (unavoidable) |
| SetContextThread | No | No thread context manipulation |
| QueueApcThread | No | APC not queued by the BOF (operator-triggered) |

Net visible ETW-TI: MapViewRemote only. This is the lowest-priority event in standard
EDR correlation rule sets.

NtUnmapViewOfSection on the target module generates an unmap event observable in kernel
telemetry, but this is indistinguishable from normal DLL unload patterns.

### Minifilter IRPs

None generated. All operations are memory-backed (pagefile section). No file I/O.

### Kernel callbacks

| Callback | Triggered? | Notes |
|----------|-----------|-------|
| ObRegisterCallbacks | Yes | Fires on NtOpenProcess. Access mask: PROCESS_QUERY_INFORMATION, PROCESS_VM_OPERATION (0x0408) |
| PsSetCreateProcessNotifyRoutine | No | No process creation |
| PsSetCreateThreadNotifyRoutine | No | No thread creation |
| PsSetLoadImageNotifyRoutine | No | No image load (section is pagefile-backed, not file-backed) |

The process handle uses only PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION (0x0408).
PROCESS_VM_WRITE is not requested because the shared section pattern writes to a local
view, not via NtWriteVirtualMemory. The handle is held for the duration of the operation
and closed on exit.

### Handle access masks

| Handle | Access |
|--------|--------|
| Process | `PROCESS_QUERY_INFORMATION \| PROCESS_VM_OPERATION` (0x0408) |
| Section | `SECTION_MAP_WRITE \| SECTION_MAP_READ \| SECTION_MAP_EXECUTE \| SECTION_QUERY` (0x000F) |

### User-mode hook status

- All NT syscalls dispatched via Hell's Hall SSN resolution + indirect `syscall;ret` gadget within ntdll
- Return-address spoofing on all syscall dispatches
- PEB walk + DJB2 hash for module and export resolution (zero string residue)
- No NTDLL$/KERNEL32$/KERNELBASE$ DFR symbols in the COFF
- NtCompareSigningLevels resolved by hash as a non-syscall ntdll export (not through DFR)
- `objcopy --strip-unneeded` applied to build output

### Sigma / detection mapping

- **Remote section mapping at previously-occupied module base**: a MEM_MAPPED region
  replacing a previously MEM_IMAGE region at the same base address is anomalous.
  Custom detection logic could correlate NtUnmapViewOfSection + NtMapViewOfSection
  targeting the same address in a remote process.
- **Pagefile-backed section with PAGE_EXECUTE_READ**: while less suspicious than RWX,
  pagefile-backed executable sections are uncommon in normal application behavior.
- **PROCESS_VM_WRITE handle to remote process**: ObRegisterCallbacks-based detections
  flag this access mask. Hold time is short but the open event is logged.
- **No known Sigma rule** directly maps to signing-level-guided target selection as a
  technique. The MemoryImageInformation query itself generates no telemetry events.

## OPSEC notes

- Zero plaintext API or DLL name strings in the binary. All resolution via compile-time
  DJB2 hash constants.
- .rdata section contains only generic format strings (hex format specifiers).
- API table zeroed on exit to minimize memory residue for post-execution scanning.
- Section MaximumProtection is PAGE_EXECUTE_READWRITE (required for the dual-view
  pattern: local RW + remote RX). Individual views enforce W^X (never RWX on a page).
- Process handle avoids PROCESS_VM_WRITE, which is the highest-signal bit in
  ObRegisterCallbacks monitors, by using the shared section write pattern instead.
- The BOF deliberately does not resolve NtOpenThread, keeping the handle footprint to
  one process handle and one section handle.

## Disclaimer

This tool is provided for authorized red-team engagements and security research only. Unauthorized use against systems you do not own or have explicit written permission to test is prohibited. The author assumes no responsibility for misuse or damage caused by this software.

## License

MIT, see [LICENSE](LICENSE).
