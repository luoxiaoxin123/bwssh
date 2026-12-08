using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using BwSshAgent.Core.Native;

namespace BwSshAgent.Core.Settings;

/// <summary>
/// Starts bwssh on demand instead of keeping it resident: a <c>Match exec</c> line in ~/.ssh/config runs
/// <c>bwssh.exe --ensure-agent</c> before ssh connects, and small scripts in ~/bin make Git Bash use the
/// Windows OpenSSH client (Git's bundled ssh cannot talk to Windows named pipes).
/// </summary>
public sealed class OnDemandLaunch
{
    public const string EnsureArg = "--ensure-agent";
    private const string BeginMarker = "# >>> bwssh: start bwssh on demand (managed by bwssh) >>>";
    private const string EndMarker = "# <<< bwssh <<<";
    private const string ShimMarker = "# Managed by bwssh";
    private static readonly string[] ShimTools = ["ssh", "scp", "sftp", "ssh-add"];

    private readonly IOnDemandTask _task;

    public OnDemandLaunch(string? home = null, IOnDemandTask? task = null)
    {
        var isolatedHome = home != null;
        home ??= Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        SshConfigPath = Path.Combine(home, ".ssh", "config");
        BinDir = Path.Combine(home, "bin");
        _task = task ?? (isolatedHome ? NullOnDemandTask.Instance : WindowsOnDemandTask.Instance);
    }

    public string SshConfigPath { get; }
    public string BinDir { get; }
    public string? LastTaskError { get; private set; }

    public bool IsTaskRegisteredFor(string exePath) => _task.IsRegisteredFor(exePath);

    /// <summary>The Windows OpenSSH folder the Git Bash scripts forward to. Overridable for tests.</summary>
    public string WindowsOpenSshDir { get; init; } = Path.Combine(Environment.SystemDirectory, "OpenSSH");

    public bool IsConfigured => ReadConfig().Text.Contains(BeginMarker, StringComparison.Ordinal);

    /// <summary>Names of the ~/bin scripts written by bwssh.</summary>
    public IReadOnlyList<string> InstalledShims => ShimTools.Where(t => IsOurShim(Path.Combine(BinDir, t))).ToList();

    /// <summary>
    /// Adds the Match exec block to the top of ~/.ssh/config (backing the old file up to config.bwssh.bak) and writes the
    /// Git Bash scripts. Returns the ~/bin scripts skipped because a file of the user's own already has that name.
    /// </summary>
    public IReadOnlyList<string> Enable(string exePath)
    {
        WriteConfigBlock(exePath, backup: true);
        var skipped = new List<string>();
        Directory.CreateDirectory(BinDir);
        foreach (var tool in ShimTools)
        {
            var path = Path.Combine(BinDir, tool);
            if (File.Exists(path) && !IsOurShim(path))
            {
                skipped.Add(tool);
                continue;
            }
            File.WriteAllText(path, ShimScript(tool), new UTF8Encoding(false));
        }
        LastTaskError = _task.TryRegister(exePath, out var taskError) ? null : taskError;
        return skipped;
    }

    public void Disable()
    {
        var (text, bom) = ReadConfig();
        var stripped = RemoveBlock(text);
        if (stripped != text)
        {
            WriteConfig(stripped, bom);
        }
        foreach (var tool in ShimTools)
        {
            var path = Path.Combine(BinDir, tool);
            if (IsOurShim(path))
            {
                File.Delete(path);
            }
        }
        _task.TryDelete();
        LastTaskError = null;
    }

    /// <summary>Keeps the exe path in ~/.ssh/config and the trigger-less launch task current when the app is moved or updated.</summary>
    public void RefreshPath(string exePath)
    {
        var (text, _) = ReadConfig();
        if (!text.Contains(BeginMarker, StringComparison.Ordinal))
        {
            return;
        }
        if (!text.Contains(MatchLine(exePath), StringComparison.Ordinal))
        {
            WriteConfigBlock(exePath, backup: false);
        }
        if (!_task.IsRegisteredFor(exePath))
        {
            LastTaskError = _task.TryRegister(exePath, out var taskError) ? null : taskError;
        }
    }

    internal static string MatchLine(string exePath)
    {
        // Both ssh builds run the command through a shell (cmd for Windows OpenSSH, sh for Git's ssh), and the
        // value can't nest quotes: use the 8.3 name if the path has spaces, and forward slashes for sh.
        var path = exePath.Contains(' ') ? ShortPath(exePath) : exePath;
        return $"Match exec \"{path.Replace('\\', '/')} {EnsureArg}\"";
    }

    private void WriteConfigBlock(string exePath, bool backup)
    {
        var (text, bom) = ReadConfig();
        var newline = text.Contains("\r\n", StringComparison.Ordinal) || text.Length == 0 ? "\r\n" : "\n";
        // "Match all" closes our block so the user's top-level settings that follow stay unconditional.
        var block = string.Join(newline, BeginMarker, MatchLine(exePath), "Match all", EndMarker) + newline;
        var rest = RemoveBlock(text);
        if (backup && File.Exists(SshConfigPath))
        {
            File.Copy(SshConfigPath, SshConfigPath + ".bwssh.bak", overwrite: true);
        }
        WriteConfig(block + (rest.Length > 0 ? newline + rest : ""), bom);
    }

    private static string RemoveBlock(string text)
    {
        var begin = text.IndexOf(BeginMarker, StringComparison.Ordinal);
        if (begin < 0)
        {
            return text;
        }
        var end = text.IndexOf(EndMarker, begin, StringComparison.Ordinal);
        end = end < 0 ? text.Length : end + EndMarker.Length;
        // Also drop the line break after the block and the blank line WriteConfigBlock put after it.
        for (var i = 0; i < 2; i++)
        {
            if (end < text.Length && text[end] == '\r')
            {
                end++;
            }
            if (end < text.Length && text[end] == '\n')
            {
                end++;
            }
        }
        return text[..begin] + text[end..];
    }

    private (string Text, bool Bom) ReadConfig()
    {
        if (!File.Exists(SshConfigPath))
        {
            return ("", false);
        }
        var bytes = File.ReadAllBytes(SshConfigPath);
        var bom = bytes.AsSpan().StartsWith(Encoding.UTF8.Preamble);
        return (Encoding.UTF8.GetString(bom ? bytes[3..] : bytes), bom);
    }

    private void WriteConfig(string text, bool bom)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(SshConfigPath)!);
        // Overwrite in place rather than replace, so the file keeps its ACL (Windows OpenSSH checks it).
        using var stream = new FileStream(SshConfigPath, FileMode.Create, FileAccess.Write);
        if (bom)
        {
            stream.Write(Encoding.UTF8.Preamble);
        }
        stream.Write(Encoding.UTF8.GetBytes(text));
    }

    private string ShimScript(string tool)
    {
        var exe = Path.Combine(WindowsOpenSshDir, tool + ".exe");
        // C:\Windows\System32\OpenSSH\ssh.exe -> /c/Windows/System32/OpenSSH/ssh.exe
        var posix = "/" + char.ToLowerInvariant(exe[0]) + exe[2..].Replace('\\', '/');
        return $"#!/bin/sh\n{ShimMarker}: use the Windows OpenSSH client, which can reach the bwssh agent pipe.\nexec \"{posix}\" \"$@\"\n";
    }

    private static bool IsOurShim(string path)
    {
        try
        {
            return File.Exists(path) && new FileInfo(path).Length < 4096 && File.ReadAllText(path).Contains(ShimMarker, StringComparison.Ordinal);
        }
        catch (IOException)
        {
            return false;
        }
    }

    /// <summary>
    /// Entry point of <c>bwssh.exe --ensure-agent</c>, run by ssh before it connects: returns at once when the agent
    /// pipe exists, otherwise starts bwssh in the interactive desktop session (via the trigger-less scheduled task
    /// when available, direct detached launch on <c>WinSta0\Default</c>, or a DCOM-activating Toast prompt on hidden
    /// desktops) and waits until the pipe is listening.
    /// </summary>
    public static int EnsureAgent(string exePath, string pipeName, string appMutexName, int timeoutSeconds = 60, Func<int, bool>? promptLaunch = null)
    {
        var hooks = new EnsureHooks
        {
            Task = WindowsOnDemandTask.Instance,
            CurrentDesktop = SessionDesktop.Current,
            PipeExists = PipeExists,
            IsMutexRunning = () =>
            {
                var exists = Mutex.TryOpenExisting(appMutexName, out var mutex);
                mutex?.Dispose();
                return exists;
            },
            DirectLaunch = SessionDesktop.TryLaunchDetached,
            PromptLaunch = promptLaunch,
        };
        return EnsureAgentCore(exePath, pipeName, timeoutSeconds, hooks);
    }

    internal sealed class EnsureHooks
    {
        public required IOnDemandTask Task { get; init; }
        public required Func<string> CurrentDesktop { get; init; }
        public required Func<string, bool> PipeExists { get; init; }
        public required Func<bool> IsMutexRunning { get; init; }
        public required Func<string, string, bool> DirectLaunch { get; init; }
        public Func<int, bool>? PromptLaunch { get; init; }
        public TextWriter Stderr { get; init; } = Console.Error;
        public Action<int> Sleep { get; init; } = Thread.Sleep;
        public TimeSpan RunningWait { get; init; } = TimeSpan.FromSeconds(3);
        public TimeSpan TaskWait { get; init; } = TimeSpan.FromSeconds(15);
        public TimeSpan LaunchWait { get; init; } = TimeSpan.FromSeconds(20);
        public TimeSpan? PromptWaitOverride { get; init; }
        public int PollIntervalMs { get; init; } = 50;
    }

    internal static int EnsureAgentCore(string exePath, string pipeName, int timeoutSeconds, EnsureHooks hooks)
    {
        if (hooks.PipeExists(pipeName))
        {
            return 0;
        }
        if (hooks.IsMutexRunning())
        {
            return WaitForPipe(pipeName, hooks.RunningWait, hooks) ? 0 : 1;
        }

        var desktop = hooks.CurrentDesktop();
        var onDefaultDesktop = SessionDesktop.IsInteractiveDefault(desktop);

        var taskLaunched = false;
        if (hooks.Task.IsRegisteredFor(exePath))
        {
            taskLaunched = hooks.Task.TryStart(out _);
        }
        else if (!onDefaultDesktop && hooks.Task.TryRegister(exePath, out _))
        {
            // Seamless upgrade path when ~/.ssh/config was enabled before the scheduled task existed.
            taskLaunched = hooks.Task.TryStart(out _);
        }

        if (taskLaunched)
        {
            if (WaitForPipe(pipeName, hooks.TaskWait, hooks))
            {
                return 0;
            }
            Log.Warn("On-demand scheduled task started, but bwssh agent pipe did not open in time.");
            if (hooks.IsMutexRunning())
            {
                return 1;
            }
        }

        if (onDefaultDesktop)
        {
            if (!hooks.DirectLaunch(exePath, "--background"))
            {
                return 1;
            }
            return WaitForPipe(pipeName, hooks.LaunchWait, hooks) ? 0 : 1;
        }

        // Never spawn a GUI instance directly inside a hidden desktop (e.g. WinSta0\exebox-*): its tray icon and
        // windows are invisible, DCOM toast callbacks miss it, and it hijacks the session-wide single-instance key.
        var waitSeconds = Math.Clamp(Math.Max(timeoutSeconds, 120), 30, 300);
        Log.Warn($"Skipping direct UI launch on non-default desktop '{desktop}' because the on-demand scheduled task was unavailable.");
        if (hooks.PromptLaunch != null && hooks.PromptLaunch(waitSeconds))
        {
            hooks.Stderr.WriteLine($"bwssh: waiting up to {waitSeconds}s for bwssh to start on {SessionDesktop.InteractiveDefault} (click the notification or open bwssh).");
            var promptWait = hooks.PromptWaitOverride ?? TimeSpan.FromSeconds(waitSeconds);
            return WaitForPipe(pipeName, promptWait, hooks) ? 0 : 1;
        }

        hooks.Stderr.WriteLine($"bwssh: terminal runs on isolated desktop ({desktop}); start bwssh from the desktop or Start menu and retry.");
        return 1;
    }

    private static bool WaitForPipe(string pipeName, TimeSpan timeout, EnsureHooks hooks)
    {
        if (hooks.PipeExists(pipeName))
        {
            return true;
        }
        var deadline = Stopwatch.StartNew();
        while (deadline.Elapsed < timeout)
        {
            hooks.Sleep(hooks.PollIntervalMs);
            if (hooks.PipeExists(pipeName))
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>True when a server has created the pipe; unlike opening it, this doesn't use up a pipe instance.</summary>
    public static bool PipeExists(string pipeName) =>
        WaitNamedPipeW(@"\\.\pipe\" + pipeName, 1) || Marshal.GetLastPInvokeError() != ERROR_FILE_NOT_FOUND;

    private static string ShortPath(string path)
    {
        var buffer = new StringBuilder(1024);
        var length = GetShortPathNameW(path, buffer, buffer.Capacity);
        return length > 0 && length < buffer.Capacity ? buffer.ToString() : path;
    }

    private const int ERROR_FILE_NOT_FOUND = 2;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool WaitNamedPipeW(string name, uint timeout);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetShortPathNameW(string longPath, StringBuilder shortPath, int bufferLength);
}
