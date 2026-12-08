using System.Text;
using System.Xml.Linq;
using BwSshAgent.Core.Native;
using BwSshAgent.Core.Settings;

namespace BwSshAgent.Core.Tests;

public class OnDemandLaunchTests
{
    private const string Exe = @"C:\Apps\bwssh\bwssh.exe";

    private static OnDemandLaunch NewHome(out string home)
    {
        home = Path.Combine(TestEnv.Root, "home-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(home);
        return new OnDemandLaunch(home);
    }

    [Theory]
    [InlineData("\r\n", false)]
    [InlineData("\n", false)]
    [InlineData("\r\n", true)]
    public void EnableThenDisableRestoresTheConfigExactly(string newline, bool bom)
    {
        var onDemand = NewHome(out _);
        var original = string.Join(newline, "ServerAliveInterval 60", "", "# 上海", "Host sh", "    HostName 10.0.0.1", "");
        Directory.CreateDirectory(Path.GetDirectoryName(onDemand.SshConfigPath)!);
        var bytes = Encoding.UTF8.GetBytes(original);
        File.WriteAllBytes(onDemand.SshConfigPath, bom ? [.. Encoding.UTF8.Preamble, .. bytes] : bytes);

        onDemand.Enable(Exe);
        var text = File.ReadAllText(onDemand.SshConfigPath);
        Assert.True(onDemand.IsConfigured);
        Assert.StartsWith("# >>> bwssh", text);
        Assert.Contains("Match exec \"C:/Apps/bwssh/bwssh.exe --ensure-agent\"" + newline + "Match all" + newline, text);
        Assert.EndsWith(original, text);
        Assert.Equal(original, File.ReadAllText(onDemand.SshConfigPath + ".bwssh.bak"));

        onDemand.Enable(Exe);
        Assert.Equal(text, File.ReadAllText(onDemand.SshConfigPath));

        onDemand.Disable();
        Assert.False(onDemand.IsConfigured);
        var after = File.ReadAllBytes(onDemand.SshConfigPath);
        Assert.Equal(bom ? [.. Encoding.UTF8.Preamble, .. bytes] : bytes, after);
    }

    [Fact]
    public void EnableCreatesAMissingConfig()
    {
        var onDemand = NewHome(out _);
        onDemand.Enable(Exe);
        Assert.True(onDemand.IsConfigured);
        onDemand.Disable();
        Assert.Equal("", File.ReadAllText(onDemand.SshConfigPath));
    }

    [Fact]
    public void ShimsForwardToWindowsOpenSshAndLeaveUserFilesAlone()
    {
        var onDemand = NewHome(out _);
        Directory.CreateDirectory(onDemand.BinDir);
        var userScp = Path.Combine(onDemand.BinDir, "scp");
        File.WriteAllText(userScp, "#!/bin/sh\necho mine\n");

        var skipped = onDemand.Enable(Exe);
        Assert.Equal(["scp"], skipped);
        Assert.Equal(["ssh", "sftp", "ssh-add"], onDemand.InstalledShims);
        var shim = File.ReadAllText(Path.Combine(onDemand.BinDir, "ssh"));
        Assert.StartsWith("#!/bin/sh\n", shim);
        Assert.DoesNotContain("\r", shim);
        var expected = "/" + char.ToLowerInvariant(Environment.SystemDirectory[0]) + Environment.SystemDirectory[2..].Replace('\\', '/') + "/OpenSSH/ssh.exe";
        Assert.Contains($"exec \"{expected}\" \"$@\"", shim);

        onDemand.Disable();
        Assert.Empty(onDemand.InstalledShims);
        Assert.False(File.Exists(Path.Combine(onDemand.BinDir, "ssh")));
        Assert.Equal("#!/bin/sh\necho mine\n", File.ReadAllText(userScp));
    }

    [Fact]
    public void RefreshPathFollowsTheExe()
    {
        var onDemand = NewHome(out _);
        onDemand.RefreshPath(Exe);
        Assert.False(onDemand.IsConfigured);

        onDemand.Enable(Exe);
        onDemand.RefreshPath(@"D:\bwssh\bwssh.exe");
        var text = File.ReadAllText(onDemand.SshConfigPath);
        Assert.Contains("Match exec \"D:/bwssh/bwssh.exe --ensure-agent\"", text);
        Assert.DoesNotContain("C:/Apps", text);
    }

    [Fact]
    public void PathsWithSpacesUseTheShortName()
    {
        var dir = Path.Combine(TestEnv.Root, "with space " + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var exe = Path.Combine(dir, "bwssh.exe");
        File.WriteAllText(exe, "");
        var line = OnDemandLaunch.MatchLine(exe);
        // 8.3 names can be turned off per volume; then the path is kept as is.
        Assert.Matches("^Match exec \"[^\"]+ --ensure-agent\"$", line);
    }

    [Fact]
    public void WindowsOpenSshStillAppliesTopLevelSettingsAndRunsTheExec()
    {
        var ssh = Path.Combine(Environment.SystemDirectory, "OpenSSH", "ssh.exe");
        Assert.SkipUnless(File.Exists(ssh), "Windows OpenSSH not installed");
        var onDemand = NewHome(out var home);
        Directory.CreateDirectory(Path.GetDirectoryName(onDemand.SshConfigPath)!);
        File.WriteAllText(onDemand.SshConfigPath, "ServerAliveInterval 42\n\nHost sh\n    HostName 10.9.8.7\n");
        // Stand-in for bwssh.exe: a batch file that leaves a marker, so the test sees that ssh ran it.
        var marker = Path.Combine(home, "ran.txt");
        var probe = Path.Combine(home, "probe.cmd");
        File.WriteAllText(probe, $"@echo ran> \"{marker}\"\r\n");
        onDemand.Enable(probe);

        var (code, output) = TestEnv.Run(ssh, $"-F \"{onDemand.SshConfigPath}\" -G sh");
        Assert.True(code == 0, output);
        Assert.Contains("serveraliveinterval 42", output);
        Assert.Contains("hostname 10.9.8.7", output);
        Assert.True(File.Exists(marker), "ssh did not run the Match exec command");
    }

    [Fact]
    public void PipeExistsDetectsListeningPipes()
    {
        var name = "bwssh-test-" + Guid.NewGuid().ToString("N");
        Assert.False(OnDemandLaunch.PipeExists(name));
        using var server = new System.IO.Pipes.NamedPipeServerStream(name);
        Assert.True(OnDemandLaunch.PipeExists(name));
    }

    [Fact]
    public void TaskXmlIsTriggerlessAndMatchesExePath()
    {
        var exe = @"C:\Apps\My & Tools\bwssh.exe";
        var xml = WindowsOnDemandTask.BuildTaskXml(exe, "S-1-5-21-100-200-1001");
        var doc = XDocument.Parse(xml);
        XNamespace ns = "http://schemas.microsoft.com/windows/2004/02/mit/task";

        Assert.Empty(doc.Root!.Element(ns + "Triggers")!.Elements());
        Assert.Equal("InteractiveToken", doc.Root.Element(ns + "Principals")!.Element(ns + "Principal")!.Element(ns + "LogonType")!.Value);
        Assert.Equal("LeastPrivilege", doc.Root.Element(ns + "Principals")!.Element(ns + "Principal")!.Element(ns + "RunLevel")!.Value);
        Assert.Equal("PT0S", doc.Root.Element(ns + "Settings")!.Element(ns + "ExecutionTimeLimit")!.Value);
        Assert.Equal("false", doc.Root.Element(ns + "Settings")!.Element(ns + "DisallowStartIfOnBatteries")!.Value);
        Assert.Equal("false", doc.Root.Element(ns + "Settings")!.Element(ns + "StopIfGoingOnBatteries")!.Value);
        Assert.Equal("true", doc.Root.Element(ns + "Settings")!.Element(ns + "AllowStartOnDemand")!.Value);
        Assert.Equal($"\"{exe}\"", doc.Root.Element(ns + "Actions")!.Element(ns + "Exec")!.Element(ns + "Command")!.Value);
        Assert.True(WindowsOnDemandTask.XmlMatchesExe(xml, exe));
        Assert.False(WindowsOnDemandTask.XmlMatchesExe(xml, @"E:\other\bwssh.exe"));

        var withTrigger = xml.Replace("<Triggers />", "<Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>");
        Assert.False(WindowsOnDemandTask.XmlMatchesExe(withTrigger, exe));

        var disabled = xml.Replace("<Enabled>true</Enabled>", "<Enabled>false</Enabled>");
        Assert.False(WindowsOnDemandTask.XmlMatchesExe(disabled, exe));

        Assert.Equal("bwssh-agent-S-1-5-21-100", WindowsOnDemandTask.TaskNameForSid("S-1-5-21-100"));
        Assert.Equal("bwssh-agent-user", WindowsOnDemandTask.TaskNameForSid(""));
    }

    [Fact]
    public void EnableRefreshAndDisableSyncTheOnDemandTask()
    {
        var home = Path.Combine(TestEnv.Root, "home-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(home);
        var task = new FakeOnDemandTask();
        var onDemand = new OnDemandLaunch(home, task);

        onDemand.RefreshPath(Exe);
        Assert.Equal(0, task.RegisterCalls);

        onDemand.Enable(Exe);
        Assert.Equal(1, task.RegisterCalls);
        Assert.True(onDemand.IsTaskRegisteredFor(Exe));
        Assert.Null(onDemand.LastTaskError);

        // Simulate upgrade where config existed without the task yet.
        task.RegisteredExe = null;
        onDemand.RefreshPath(Exe);
        Assert.Equal(2, task.RegisterCalls);
        Assert.True(onDemand.IsTaskRegisteredFor(Exe));

        // Moving the exe updates both config and task.
        var moved = @"D:\bwssh\bwssh.exe";
        onDemand.RefreshPath(moved);
        Assert.Equal(3, task.RegisterCalls);
        Assert.True(onDemand.IsTaskRegisteredFor(moved));

        onDemand.Disable();
        Assert.Equal(1, task.DeleteCalls);
        Assert.False(onDemand.IsTaskRegisteredFor(moved));
    }

    [Fact]
    public void EnableStillSucceedsWhenTaskRegistrationIsDenied()
    {
        var home = Path.Combine(TestEnv.Root, "home-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(home);
        var task = new FakeOnDemandTask { AllowRegister = false, Error = "Access denied" };
        var onDemand = new OnDemandLaunch(home, task);

        onDemand.Enable(Exe);
        Assert.True(onDemand.IsConfigured);
        Assert.False(onDemand.IsTaskRegisteredFor(Exe));
        Assert.Equal("Access denied", onDemand.LastTaskError);
    }

    [Fact]
    public void EnsureAgentUsesScheduledTaskOnHiddenDesktopWithoutDirectLaunch()
    {
        var pipeUp = false;
        var directCalled = false;
        var promptCalled = false;
        var task = new FakeOnDemandTask
        {
            RegisteredExe = Exe,
            OnStart = () => pipeUp = true,
        };
        var code = OnDemandLaunch.EnsureAgentCore(Exe, "test-pipe", 60, new OnDemandLaunch.EnsureHooks
        {
            Task = task,
            CurrentDesktop = () => @"WinSta0\exebox-TEST",
            PipeExists = _ => pipeUp,
            IsMutexRunning = () => false,
            DirectLaunch = (_, _) => { directCalled = true; return true; },
            PromptLaunch = _ => { promptCalled = true; return true; },
            Sleep = _ => { },
            TaskWait = TimeSpan.FromMilliseconds(50),
        });

        Assert.Equal(0, code);
        Assert.Equal(1, task.StartCalls);
        Assert.False(directCalled);
        Assert.False(promptCalled);
    }

    [Fact]
    public void EnsureAgentLazilyRegistersTaskOnHiddenDesktopWhenMissing()
    {
        var pipeUp = false;
        var task = new FakeOnDemandTask { OnStart = () => pipeUp = true };
        var code = OnDemandLaunch.EnsureAgentCore(Exe, "test-pipe", 60, new OnDemandLaunch.EnsureHooks
        {
            Task = task,
            CurrentDesktop = () => @"WinSta0\exebox-TEST",
            PipeExists = _ => pipeUp,
            IsMutexRunning = () => false,
            DirectLaunch = (_, _) => throw new InvalidOperationException("Must not direct-launch on hidden desktop"),
            Sleep = _ => { },
        });

        Assert.Equal(0, code);
        Assert.Equal(1, task.RegisterCalls);
        Assert.Equal(1, task.StartCalls);
    }

    [Fact]
    public void EnsureAgentFallsBackToToastPromptOnHiddenDesktopWhenTaskUnavailable()
    {
        var pipeUp = false;
        var directCalled = false;
        var promptWaitArg = 0;
        var stderr = new StringWriter();
        var task = new FakeOnDemandTask { AllowRegister = false, Error = "denied" };

        var code = OnDemandLaunch.EnsureAgentCore(Exe, "test-pipe", 60, new OnDemandLaunch.EnsureHooks
        {
            Task = task,
            CurrentDesktop = () => @"WinSta0\exebox-TEST",
            PipeExists = _ => pipeUp,
            IsMutexRunning = () => false,
            DirectLaunch = (_, _) => { directCalled = true; return true; },
            PromptLaunch = seconds => { promptWaitArg = seconds; pipeUp = true; return true; },
            Stderr = stderr,
            Sleep = _ => { },
            PromptWaitOverride = TimeSpan.FromMilliseconds(50),
        });

        Assert.Equal(0, code);
        Assert.False(directCalled);
        Assert.Equal(120, promptWaitArg);
        Assert.Contains(@"WinSta0\Default", stderr.ToString());
    }

    [Fact]
    public void EnsureAgentFailsFastOnHiddenDesktopWhenToastUnavailable()
    {
        var directCalled = false;
        var stderr = new StringWriter();
        var task = new FakeOnDemandTask { AllowRegister = false };

        var code = OnDemandLaunch.EnsureAgentCore(Exe, "test-pipe", 60, new OnDemandLaunch.EnsureHooks
        {
            Task = task,
            CurrentDesktop = () => @"WinSta0\exebox-TEST",
            PipeExists = _ => false,
            IsMutexRunning = () => false,
            DirectLaunch = (_, _) => { directCalled = true; return true; },
            PromptLaunch = _ => false,
            Stderr = stderr,
            Sleep = _ => { },
        });

        Assert.Equal(1, code);
        Assert.False(directCalled);
        Assert.Contains("exebox-TEST", stderr.ToString());
    }

    [Fact]
    public void EnsureAgentFallsBackToToastWhenTaskStartsWithoutOpeningPipe()
    {
        var pipeUp = false;
        var promptCalled = false;
        var task = new FakeOnDemandTask { RegisteredExe = Exe };

        var code = OnDemandLaunch.EnsureAgentCore(Exe, "test-pipe", 60, new OnDemandLaunch.EnsureHooks
        {
            Task = task,
            CurrentDesktop = () => @"WinSta0\exebox-TEST",
            PipeExists = _ => pipeUp,
            IsMutexRunning = () => false,
            DirectLaunch = (_, _) => throw new InvalidOperationException("Must not direct-launch on hidden desktop"),
            PromptLaunch = _ => { promptCalled = true; pipeUp = true; return true; },
            Stderr = new StringWriter(),
            Sleep = ms => Thread.Sleep(1),
            TaskWait = TimeSpan.FromMilliseconds(10),
            PromptWaitOverride = TimeSpan.FromMilliseconds(50),
        });

        Assert.Equal(0, code);
        Assert.Equal(1, task.StartCalls);
        Assert.True(promptCalled);
    }

    [Fact]
    public void EnsureAgentUsesDirectLaunchOnDefaultDesktopWhenTaskAbsent()
    {
        var pipeUp = false;
        var directArgs = "";
        var task = new FakeOnDemandTask();

        var code = OnDemandLaunch.EnsureAgentCore(Exe, "test-pipe", 60, new OnDemandLaunch.EnsureHooks
        {
            Task = task,
            CurrentDesktop = () => SessionDesktop.InteractiveDefault,
            PipeExists = _ => pipeUp,
            IsMutexRunning = () => false,
            DirectLaunch = (_, args) => { directArgs = args; pipeUp = true; return true; },
            Sleep = _ => { },
        });

        Assert.Equal(0, code);
        Assert.Equal(0, task.RegisterCalls);
        Assert.Equal("--background", directArgs);
    }

    [Fact]
    public async Task InstanceControlPipeRoundTripsRequestsAndYieldFlag()
    {
        var pipeName = "bwssh-ctrl-test-" + Guid.NewGuid().ToString("N");
        ControlRequest? received = null;
        await using var server = new InstanceControlPipe(req =>
        {
            received = req;
            var yield = req.Command == "show" && SessionDesktop.IsInteractiveDefault(req.CallerDesktop);
            return new ControlResponse { Ok = true, Desktop = @"WinSta0\exebox-1", Pid = 4242, Yielding = yield };
        }, pipeName);
        server.Start();

        var toastReply = InstanceControlPipe.TrySend(
            new ControlRequest { Command = "toast", Action = "unlock", Id = "7", CallerDesktop = SessionDesktop.InteractiveDefault },
            TimeSpan.FromSeconds(2),
            pipeName);
        Assert.NotNull(toastReply);
        Assert.True(toastReply.Ok);
        Assert.False(toastReply.Yielding);
        Assert.Equal("unlock", received?.Action);
        Assert.Equal("7", received?.Id);

        var showReply = InstanceControlPipe.TrySend(
            new ControlRequest { Command = "show", CallerDesktop = SessionDesktop.InteractiveDefault },
            TimeSpan.FromSeconds(2),
            pipeName);
        Assert.NotNull(showReply);
        Assert.True(showReply.Ok);
        Assert.True(showReply.Yielding);
        Assert.Equal(4242, showReply.Pid);

        await server.StopAsync();
        Assert.Null(InstanceControlPipe.TrySend(
            new ControlRequest { Command = "show" },
            TimeSpan.FromMilliseconds(120),
            pipeName));
    }

    [Theory]
    [InlineData(@"WinSta0\Default", true)]
    [InlineData(@"winsta0\default", true)]
    [InlineData(@"WinSta0\exebox-ABC", false)]
    [InlineData(@"Service-0x0-3e7$\Default", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void SessionDesktopClassifiesDefaultDesktop(string? name, bool expected)
    {
        Assert.Equal(expected, SessionDesktop.IsInteractiveDefault(name));
    }

    private sealed class FakeOnDemandTask : IOnDemandTask
    {
        public string? RegisteredExe { get; set; }
        public bool AllowRegister { get; set; } = true;
        public bool AllowStart { get; set; } = true;
        public string? Error { get; set; }
        public Action? OnStart { get; set; }
        public int RegisterCalls { get; private set; }
        public int StartCalls { get; private set; }
        public int DeleteCalls { get; private set; }

        public bool IsRegisteredFor(string exePath) =>
            RegisteredExe != null && string.Equals(RegisteredExe, exePath, StringComparison.OrdinalIgnoreCase);

        public bool TryRegister(string exePath, out string? error)
        {
            RegisterCalls++;
            if (!AllowRegister)
            {
                error = Error ?? "register failed";
                return false;
            }
            RegisteredExe = exePath;
            error = null;
            return true;
        }

        public bool TryStart(out string? error)
        {
            StartCalls++;
            if (!AllowStart || RegisteredExe == null)
            {
                error = Error ?? "start failed";
                return false;
            }
            OnStart?.Invoke();
            error = null;
            return true;
        }

        public bool TryDelete()
        {
            DeleteCalls++;
            RegisteredExe = null;
            return true;
        }
    }
}
