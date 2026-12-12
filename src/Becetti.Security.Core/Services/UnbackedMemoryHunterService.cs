using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using Becetti.Security.Core.Models;

namespace Becetti.Security.Core.Services;

public interface IUnbackedMemoryHunterService
{
    Task<OperationResult<UnbackedMemoryScanReport>> ScanAsync(int maxProcesses = 60, CancellationToken ct = default);
}

/// <summary>
/// Unbacked Memory / Suspicious Thread Hunter.
/// Scans live processes for thread start addresses that point to private executable
/// memory not backed by a loaded module on disk (common fileless/injection indicator).
/// Uses real Win32 APIs: Toolhelp snapshots, OpenProcess/OpenThread,
/// NtQueryInformationThread, VirtualQueryEx, QueryFullProcessImageName.
/// </summary>
public sealed class UnbackedMemoryHunterService : IUnbackedMemoryHunterService
{
    public async Task<OperationResult<UnbackedMemoryScanReport>> ScanAsync(int maxProcesses = 60, CancellationToken ct = default)
    {
        if (!OperatingSystem.IsWindows())
            return OperationResult<UnbackedMemoryScanReport>.Fail("Unbacked memory scan requires Windows.", "UNSUPPORTED_OS");

        maxProcesses = Math.Clamp(maxProcesses, 10, 200);

        return await Task.Run(() =>
        {
            try
            {
                var findings = new List<SuspiciousThreadFinding>();
                int processesScanned = 0;
                int threadsScanned = 0;

                var processes = Process.GetProcesses()
                    .OrderByDescending(p => { try { return p.WorkingSet64; } catch { return 0L; } })
                    .Take(maxProcesses)
                    .ToList();

                // Pre-read thread snapshot once
                var threadsByPid = GetThreadsByProcessId();

                foreach (var proc in processes)
                {
                    ct.ThrowIfCancellationRequested();
                    IntPtr hProcess = IntPtr.Zero;
                    try
                    {
                        processesScanned++;
                        hProcess = OpenProcess(ProcessAccessFlags.QueryInformation | ProcessAccessFlags.VmRead, false, (uint)proc.Id);
                        if (hProcess == IntPtr.Zero)
                            continue;

                        var processPath = GetProcessPath(hProcess);
                        var processName = SafeGet(() => proc.ProcessName, "unknown");
                        var modules = GetModuleRanges(hProcess);

                        if (!threadsByPid.TryGetValue((uint)proc.Id, out var threadIds))
                            continue;

                        foreach (var tid in threadIds)
                        {
                            ct.ThrowIfCancellationRequested();
                            threadsScanned++;
                            IntPtr hThread = IntPtr.Zero;
                            try
                            {
                                hThread = OpenThread(ThreadAccessFlags.QueryInformation, false, tid);
                                if (hThread == IntPtr.Zero)
                                    continue;

                                var startAddress = GetThreadStartAddress(hThread);
                                if (startAddress == IntPtr.Zero)
                                    continue;

                                if (!VirtualQueryEx(hProcess, startAddress, out var mbi, (UIntPtr)Marshal.SizeOf<MEMORY_BASIC_INFORMATION>()))
                                    continue;

                                // We care about committed private executable memory (fileless/unbacked) or RWX private.
                                bool committed = mbi.State == MEM_COMMIT;
                                bool isPrivate = mbi.Type == MEM_PRIVATE;
                                bool executable = IsExecutable(mbi.Protect);
                                bool rwx = IsReadWriteExecute(mbi.Protect);

                                if (!committed || !isPrivate || !executable)
                                    continue;

                                var module = FindContainingModule(modules, startAddress);
                                bool backedByModule = module is not null;

                                // Flag private executable start addresses not inside a known module.
                                if (backedByModule)
                                    continue;

                                var risk = rwx ? "Critical" : "High";
                                var reason = rwx
                                    ? "Thread start address points to private RWX memory not backed by a module (possible shellcode/injection)."
                                    : "Thread start address points to private executable memory not backed by a module (possible fileless execution/injection).";

                                findings.Add(new SuspiciousThreadFinding
                                {
                                    ProcessId = proc.Id,
                                    ProcessName = processName,
                                    ProcessPath = processPath,
                                    ThreadId = (int)tid,
                                    StartAddress = ToHex(startAddress),
                                    AllocationBase = ToHex(mbi.AllocationBase),
                                    RegionSize = mbi.RegionSize.ToUInt64().ToString(),
                                    MemoryState = DescribeState(mbi.State),
                                    MemoryType = DescribeType(mbi.Type),
                                    Protection = DescribeProtect(mbi.Protect),
                                    IsPrivateExecutable = isPrivate && executable,
                                    IsUnbacked = !backedByModule,
                                    Risk = risk,
                                    Reason = reason
                                });
                            }
                            finally
                            {
                                if (hThread != IntPtr.Zero) CloseHandle(hThread);
                            }
                        }
                    }
                    catch
                    {
                        // Access denied / protected process - skip.
                    }
                    finally
                    {
                        if (hProcess != IntPtr.Zero) CloseHandle(hProcess);
                        try { proc.Dispose(); } catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("UnbackedMemoryHunterService", ex); }
                    }
                }

                // Deduplicate by PID+StartAddress
                var deduped = findings
                    .GroupBy(f => $"{f.ProcessId}|{f.StartAddress}")
                    .Select(g => g.First())
                    .OrderByDescending(f => f.Risk == "Critical" ? 2 : 1)
                    .ThenBy(f => f.ProcessName)
                    .ThenBy(f => f.ThreadId)
                    .ToList();

                var report = new UnbackedMemoryScanReport
                {
                    ScannedAt = DateTimeOffset.UtcNow,
                    ProcessesScanned = processesScanned,
                    ThreadsScanned = threadsScanned,
                    SuspiciousFindings = deduped.Count,
                    Findings = deduped,
                    Summary = deduped.Count == 0
                        ? $"No unbacked executable thread start addresses found across {processesScanned} process(es) ({threadsScanned} threads scanned)."
                        : $"Found {deduped.Count} suspicious unbacked/private-executable thread start address(es) across {processesScanned} process(es)."
                };

                return OperationResult<UnbackedMemoryScanReport>.Ok(report, report.Summary);
            }
            catch (Exception ex)
            {
                return OperationResult<UnbackedMemoryScanReport>.Fail($"Unbacked memory scan failed: {ex.Message}", "UNBACKED_SCAN_FAILED");
            }
        }, ct).ConfigureAwait(false);
    }

    private static Dictionary<uint, List<uint>> GetThreadsByProcessId()
    {
        var map = new Dictionary<uint, List<uint>>();
        IntPtr snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snap == INVALID_HANDLE_VALUE) return map;
        try
        {
            var entry = new THREADENTRY32 { dwSize = (uint)Marshal.SizeOf<THREADENTRY32>() };
            if (!Thread32First(snap, ref entry)) return map;
            do
            {
                if (!map.TryGetValue(entry.th32OwnerProcessID, out var list))
                {
                    list = new List<uint>();
                    map[entry.th32OwnerProcessID] = list;
                }
                list.Add(entry.th32ThreadID);
            } while (Thread32Next(snap, ref entry));
        }
        finally
        {
            CloseHandle(snap);
        }
        return map;
    }

    private static IntPtr GetThreadStartAddress(IntPtr hThread)
    {
        IntPtr startAddress = IntPtr.Zero;
        int retLen = 0;
        // ThreadQuerySetWin32StartAddress = 9
        int status = NtQueryInformationThread(hThread, 9, ref startAddress, IntPtr.Size, ref retLen);
        if (status != 0) return IntPtr.Zero;
        return startAddress;
    }

    private static string GetProcessPath(IntPtr hProcess)
    {
        try
        {
            var sb = new StringBuilder(1024);
            int size = sb.Capacity;
            if (QueryFullProcessImageName(hProcess, 0, sb, ref size))
                return sb.ToString(0, size);
        }
        catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("UnbackedMemoryHunterService", ex); }
        return string.Empty;
    }

    private sealed record ModuleRange(ulong BaseAddr, ulong EndAddr, string Path);

    private static List<ModuleRange> GetModuleRanges(IntPtr hProcess)
    {
        var list = new List<ModuleRange>();
        try
        {
            var modules = new IntPtr[1024];
            if (!EnumProcessModulesEx(hProcess, modules, (uint)(modules.Length * IntPtr.Size), out var bytesNeeded, LIST_MODULES_ALL))
                return list;
            int count = Math.Min(modules.Length, (int)(bytesNeeded / (uint)IntPtr.Size));
            for (int i = 0; i < count; i++)
            {
                if (modules[i] == IntPtr.Zero) continue;
                if (GetModuleInformation(hProcess, modules[i], out var modInfo, (uint)Marshal.SizeOf<MODULEINFO>()))
                {
                    var baseAddr = (ulong)modInfo.lpBaseOfDll.ToInt64();
                    var end = baseAddr + modInfo.SizeOfImage;
                    var name = new StringBuilder(1024);
                    GetModuleFileNameEx(hProcess, modules[i], name, (uint)name.Capacity);
                    list.Add(new ModuleRange(baseAddr, end, name.ToString()));
                }
            }
        }
        catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("UnbackedMemoryHunterService", ex); }
        return list;
    }

    private static ModuleRange? FindContainingModule(List<ModuleRange> modules, IntPtr address)
    {
        ulong addr = (ulong)address.ToInt64();
        foreach (var m in modules)
        {
            if (addr >= m.BaseAddr && addr < m.EndAddr)
                return m;
        }
        return null;
    }

    private static bool IsExecutable(uint protect)
    {
        uint p = protect & 0xFF;
        return p == PAGE_EXECUTE || p == PAGE_EXECUTE_READ || p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY;
    }

    private static bool IsReadWriteExecute(uint protect)
    {
        uint p = protect & 0xFF;
        return p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY;
    }

    private static string DescribeState(uint state) => state switch
    {
        MEM_COMMIT => "MEM_COMMIT",
        MEM_RESERVE => "MEM_RESERVE",
        MEM_FREE => "MEM_FREE",
        _ => $"0x{state:X}"
    };

    private static string DescribeType(uint type) => type switch
    {
        MEM_PRIVATE => "MEM_PRIVATE",
        MEM_MAPPED => "MEM_MAPPED",
        MEM_IMAGE => "MEM_IMAGE",
        _ => $"0x{type:X}"
    };

    private static string DescribeProtect(uint protect)
    {
        uint p = protect & 0xFF;
        string name = p switch
        {
            PAGE_NOACCESS => "PAGE_NOACCESS",
            PAGE_READONLY => "PAGE_READONLY",
            PAGE_READWRITE => "PAGE_READWRITE",
            PAGE_WRITECOPY => "PAGE_WRITECOPY",
            PAGE_EXECUTE => "PAGE_EXECUTE",
            PAGE_EXECUTE_READ => "PAGE_EXECUTE_READ",
            PAGE_EXECUTE_READWRITE => "PAGE_EXECUTE_READWRITE",
            PAGE_EXECUTE_WRITECOPY => "PAGE_EXECUTE_WRITECOPY",
            _ => $"0x{p:X}"
        };
        if ((protect & PAGE_GUARD) != 0) name += "|PAGE_GUARD";
        return name;
    }

    private static string ToHex(IntPtr ptr) => "0x" + ptr.ToInt64().ToString("X");

    private static T SafeGet<T>(Func<T> f, T fallback)
    {
        try { return f(); } catch { return fallback; }
    }

    private const uint TH32CS_SNAPTHREAD = 0x00000004;
    private static readonly IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);

    private const uint MEM_COMMIT = 0x1000;
    private const uint MEM_RESERVE = 0x2000;
    private const uint MEM_FREE = 0x10000;

    private const uint MEM_PRIVATE = 0x20000;
    private const uint MEM_MAPPED = 0x40000;
    private const uint MEM_IMAGE = 0x1000000;

    private const uint PAGE_NOACCESS = 0x01;
    private const uint PAGE_READONLY = 0x02;
    private const uint PAGE_READWRITE = 0x04;
    private const uint PAGE_WRITECOPY = 0x08;
    private const uint PAGE_EXECUTE = 0x10;
    private const uint PAGE_EXECUTE_READ = 0x20;
    private const uint PAGE_EXECUTE_READWRITE = 0x40;
    private const uint PAGE_EXECUTE_WRITECOPY = 0x80;
    private const uint PAGE_GUARD = 0x100;

    private const uint LIST_MODULES_ALL = 0x03;

    [Flags]
    private enum ProcessAccessFlags : uint
    {
        QueryInformation = 0x0400,
        VmRead = 0x0010
    }

    [Flags]
    private enum ThreadAccessFlags : uint
    {
        QueryInformation = 0x0040
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct THREADENTRY32
    {
        public uint dwSize;
        public uint cntUsage;
        public uint th32ThreadID;
        public uint th32OwnerProcessID;
        public int tpBasePri;
        public int tpDeltaPri;
        public uint dwFlags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MEMORY_BASIC_INFORMATION
    {
        public IntPtr BaseAddress;
        public IntPtr AllocationBase;
        public uint AllocationProtect;
        public UIntPtr RegionSize;
        public uint State;
        public uint Protect;
        public uint Type;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MODULEINFO
    {
        public IntPtr lpBaseOfDll;
        public uint SizeOfImage;
        public IntPtr EntryPoint;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool Thread32First(IntPtr hSnapshot, ref THREADENTRY32 lpte);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool Thread32Next(IntPtr hSnapshot, ref THREADENTRY32 lpte);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(ProcessAccessFlags dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenThread(ThreadAccessFlags dwDesiredAccess, bool bInheritHandle, uint dwThreadId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationThread(IntPtr ThreadHandle, int ThreadInformationClass, ref IntPtr ThreadInformation, int ThreadInformationLength, ref int ReturnLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool VirtualQueryEx(IntPtr hProcess, IntPtr lpAddress, out MEMORY_BASIC_INFORMATION lpBuffer, UIntPtr dwLength);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageName(IntPtr hProcess, int dwFlags, StringBuilder lpExeName, ref int lpdwSize);

    [DllImport("psapi.dll", SetLastError = true)]
    private static extern bool EnumProcessModulesEx(IntPtr hProcess, [Out] IntPtr[] lphModule, uint cb, out uint lpcbNeeded, uint dwFilterFlag);

    [DllImport("psapi.dll", SetLastError = true)]
    private static extern bool GetModuleInformation(IntPtr hProcess, IntPtr hModule, out MODULEINFO lpmodinfo, uint cb);

    [DllImport("psapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern uint GetModuleFileNameEx(IntPtr hProcess, IntPtr hModule, StringBuilder lpFilename, uint nSize);
}
