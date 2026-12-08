using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

namespace BwSshAgent.Core.Native;

/// <summary>
/// Reports the calling thread's Window Station / Desktop (e.g. <c>WinSta0\Default</c>) and Job Object
/// breakaway policy so on-demand launch can avoid spawning hidden-desktop GUI instances.
/// </summary>
public static class SessionDesktop
{
    public const string InteractiveDefault = @"WinSta0\Default";

    public static string Current()
    {
        var winSta = ObjectName(GetProcessWindowStation());
        var desktop = ObjectName(GetThreadDesktop(GetCurrentThreadId()));
        if (winSta == null || desktop == null)
        {
            return "<unknown>";
        }
        return $@"{winSta}\{desktop}";
    }

    public static bool IsInteractiveDefault() => IsInteractiveDefault(Current());

    public static bool IsInteractiveDefault(string? desktop) =>
        string.Equals(desktop, InteractiveDefault, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// True when the current process belongs to a Job Object that explicitly permits child breakaway
    /// (<c>JOB_OBJECT_LIMIT_BREAKAWAY_OK</c> or <c>JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK</c>).
    /// </summary>
    public static bool AllowsJobBreakaway()
    {
        var process = GetCurrentProcess();
        if (!IsProcessInJob(process, IntPtr.Zero, out var inJob) || !inJob)
        {
            return false;
        }
        var info = new JOBOBJECT_BASIC_LIMIT_INFORMATION();
        var size = (uint)Marshal.SizeOf<JOBOBJECT_BASIC_LIMIT_INFORMATION>();
        if (!QueryInformationJobObject(IntPtr.Zero, JobObjectBasicLimitInformation, ref info, size, out _))
        {
            return false;
        }
        return (info.LimitFlags & (JOB_OBJECT_LIMIT_BREAKAWAY_OK | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK)) != 0;
    }

    /// <summary>
    /// Launches <paramref name="exePath"/> without inheriting the caller's stdio handles so ssh's stdout/stderr
    /// pipelines do not block waiting for bwssh to exit. Uses <c>CREATE_BREAKAWAY_FROM_JOB</c> only when the
    /// enclosing Job Object explicitly allows it, otherwise falls back to ShellExecute.
    /// </summary>
    public static bool TryLaunchDetached(string exePath, string arguments)
    {
        if (AllowsJobBreakaway() && TryCreateProcessBreakaway(exePath, arguments))
        {
            return true;
        }
        try
        {
            Process.Start(new ProcessStartInfo(exePath, arguments) { UseShellExecute = true })?.Dispose();
            return true;
        }
        catch (Exception ex)
        {
            Log.Error("Launching bwssh process failed", ex);
            return false;
        }
    }

    private static bool TryCreateProcessBreakaway(string exePath, string arguments)
    {
        var cmdLine = new StringBuilder($"\"{exePath}\"");
        if (!string.IsNullOrWhiteSpace(arguments))
        {
            cmdLine.Append(' ').Append(arguments);
        }
        var si = new STARTUPINFOW { cb = (uint)Marshal.SizeOf<STARTUPINFOW>() };
        var workDir = Path.GetDirectoryName(exePath);
        const uint flags = CREATE_BREAKAWAY_FROM_JOB | CREATE_NEW_PROCESS_GROUP;
        if (!CreateProcessW(exePath, cmdLine, IntPtr.Zero, IntPtr.Zero, false, flags, IntPtr.Zero, workDir, ref si, out var pi))
        {
            return false;
        }
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return true;
    }

    private static string? ObjectName(IntPtr handle)
    {
        if (handle == IntPtr.Zero)
        {
            return null;
        }
        var buffer = new byte[512];
        if (!GetUserObjectInformationW(handle, UOI_NAME, buffer, (uint)buffer.Length, out var needed) || needed < 2)
        {
            return null;
        }
        var len = (int)Math.Min(needed, (uint)buffer.Length);
        return Encoding.Unicode.GetString(buffer, 0, len).TrimEnd('\0');
    }

    private const int UOI_NAME = 2;
    private const int JobObjectBasicLimitInformation = 2;
    private const uint JOB_OBJECT_LIMIT_BREAKAWAY_OK = 0x00000800;
    private const uint JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK = 0x00001000;
    private const uint CREATE_NEW_PROCESS_GROUP = 0x00000200;
    private const uint CREATE_BREAKAWAY_FROM_JOB = 0x01000000;

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_BASIC_LIMIT_INFORMATION
    {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public nuint MinimumWorkingSetSize;
        public nuint MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public nuint Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFOW
    {
        public uint cb;
        public string? lpReserved;
        public string? lpDesktop;
        public string? lpTitle;
        public uint dwX;
        public uint dwY;
        public uint dwXSize;
        public uint dwYSize;
        public uint dwXCountChars;
        public uint dwYCountChars;
        public uint dwFillAttribute;
        public uint dwFlags;
        public ushort wShowWindow;
        public ushort cbReserved2;
        public IntPtr lpReserved2;
        public IntPtr hStdInput;
        public IntPtr hStdOutput;
        public IntPtr hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION
    {
        public IntPtr hProcess;
        public IntPtr hThread;
        public uint dwProcessId;
        public uint dwThreadId;
    }

    [DllImport("user32.dll")]
    private static extern IntPtr GetProcessWindowStation();

    [DllImport("user32.dll")]
    private static extern IntPtr GetThreadDesktop(uint threadId);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool GetUserObjectInformationW(IntPtr obj, int index, byte[] info, uint length, out uint needed);

    [DllImport("kernel32.dll")]
    private static extern uint GetCurrentThreadId();

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool IsProcessInJob(IntPtr process, IntPtr job, out bool result);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool QueryInformationJobObject(IntPtr job, int infoClass, ref JOBOBJECT_BASIC_LIMIT_INFORMATION info, uint length, out uint returned);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateProcessW(
        string? applicationName,
        StringBuilder? commandLine,
        IntPtr processAttributes,
        IntPtr threadAttributes,
        bool inheritHandles,
        uint creationFlags,
        IntPtr environment,
        string? currentDirectory,
        ref STARTUPINFOW startupInfo,
        out PROCESS_INFORMATION processInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);
}
