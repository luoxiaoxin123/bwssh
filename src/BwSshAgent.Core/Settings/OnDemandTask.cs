using System.Reflection;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Principal;
using System.Xml.Linq;

namespace BwSshAgent.Core.Settings;

/// <summary>
/// Manages a trigger-less per-user Windows Task Scheduler task (<c>InteractiveToken</c>, <c>LeastPrivilege</c>)
/// so <c>bwssh --ensure-agent</c> can ask the OS to start <c>bwssh --background</c> on <c>WinSta0\Default</c>
/// outside the caller's hidden desktop and transient Job Object, without starting at boot or logon.
/// </summary>
public interface IOnDemandTask
{
    bool IsRegisteredFor(string exePath);
    bool TryRegister(string exePath, out string? error);
    bool TryStart(out string? error);
    bool TryDelete();
}

internal sealed class NullOnDemandTask : IOnDemandTask
{
    public static readonly NullOnDemandTask Instance = new();
    public bool IsRegisteredFor(string exePath) => false;
    public bool TryRegister(string exePath, out string? error) { error = null; return false; }
    public bool TryStart(out string? error) { error = null; return false; }
    public bool TryDelete() => true;
}

public sealed class WindowsOnDemandTask : IOnDemandTask
{
    private static readonly Guid TaskSchedulerClsid = new("0F87369F-A4E5-4CFC-BD3E-73E6154572DD");
    private const int TASK_CREATE_OR_UPDATE = 6;
    private const int TASK_LOGON_INTERACTIVE_TOKEN = 3;
    private const int HR_FILE_NOT_FOUND = unchecked((int)0x80070002);
    private const int HR_PATH_NOT_FOUND = unchecked((int)0x80070003);
    private const int HR_SCHED_ALREADY_RUNNING = unchecked((int)0x8004131F);
    private const string TaskNs = "http://schemas.microsoft.com/windows/2004/02/mit/task";

    public static readonly WindowsOnDemandTask Instance = new();

    public static string CurrentUserSid() =>
        WindowsIdentity.GetCurrent().User?.Value ?? throw new InvalidOperationException("Cannot determine current user SID.");

    public static string TaskNameForSid(string sid)
    {
        var safe = new string(sid.Where(c => char.IsAsciiLetterOrDigit(c) || c == '-').ToArray());
        return "bwssh-agent-" + (safe.Length > 0 ? safe : "user");
    }

    public static string BuildTaskXml(string exePath, string userSid)
    {
        var fullPath = Path.GetFullPath(exePath);
        var command = fullPath.Contains(' ') ? $"\"{fullPath}\"" : fullPath;
        var workDir = Path.GetDirectoryName(fullPath) ?? "";
        var escapedSid = SecurityElement.Escape(userSid);
        var escapedCmd = SecurityElement.Escape(command);
        var escapedDir = SecurityElement.Escape(workDir);
        return $"""
            <?xml version="1.0" encoding="UTF-16"?>
            <Task version="1.2" xmlns="{TaskNs}">
              <RegistrationInfo>
                <Description>Starts bwssh SSH agent in the interactive desktop session on demand when ssh runs. Contains no boot or logon trigger.</Description>
              </RegistrationInfo>
              <Triggers />
              <Principals>
                <Principal id="Author">
                  <UserId>{escapedSid}</UserId>
                  <LogonType>InteractiveToken</LogonType>
                  <RunLevel>LeastPrivilege</RunLevel>
                </Principal>
              </Principals>
              <Settings>
                <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
                <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
                <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
                <AllowHardTerminate>true</AllowHardTerminate>
                <StartWhenAvailable>false</StartWhenAvailable>
                <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
                <IdleSettings>
                  <StopOnIdleEnd>false</StopOnIdleEnd>
                  <RestartOnIdle>false</RestartOnIdle>
                </IdleSettings>
                <AllowStartOnDemand>true</AllowStartOnDemand>
                <Enabled>true</Enabled>
                <Hidden>false</Hidden>
                <RunOnlyIfIdle>false</RunOnlyIfIdle>
                <WakeToRun>false</WakeToRun>
                <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
                <Priority>7</Priority>
              </Settings>
              <Actions Context="Author">
                <Exec>
                  <Command>{escapedCmd}</Command>
                  <Arguments>--background</Arguments>
                  <WorkingDirectory>{escapedDir}</WorkingDirectory>
                </Exec>
              </Actions>
            </Task>
            """;
    }

    /// <summary>Verifies a task XML has no triggers, is enabled for on-demand launch, and runs <paramref name="exePath"/>.</summary>
    internal static bool XmlMatchesExe(string xml, string exePath)
    {
        try
        {
            var doc = XDocument.Parse(xml);
            XNamespace ns = TaskNs;
            var triggers = doc.Root?.Element(ns + "Triggers");
            if (triggers != null && triggers.HasElements)
            {
                return false;
            }
            var settings = doc.Root?.Element(ns + "Settings");
            if (string.Equals(settings?.Element(ns + "Enabled")?.Value, "false", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(settings?.Element(ns + "AllowStartOnDemand")?.Value, "false", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
            var exec = doc.Root?.Element(ns + "Actions")?.Element(ns + "Exec");
            var cmd = exec?.Element(ns + "Command")?.Value.Trim().Trim('"');
            var args = exec?.Element(ns + "Arguments")?.Value.Trim();
            if (string.IsNullOrEmpty(cmd) || !string.Equals(args, "--background", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
            return string.Equals(Path.GetFullPath(cmd), Path.GetFullPath(exePath), StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception)
        {
            return false;
        }
    }

    public bool IsRegisteredFor(string exePath)
    {
        try
        {
            var taskName = TaskNameForSid(CurrentUserSid());
            return WithRootFolder(folder =>
            {
                object? task = null;
                try
                {
                    task = InvokeMethod(folder, "GetTask", taskName);
                    if (task == null)
                    {
                        return false;
                    }
                    var xml = GetProperty(task, "Xml") as string;
                    return xml != null && XmlMatchesExe(xml, exePath);
                }
                catch (Exception ex) when (IsNotFound(Unwrap(ex)))
                {
                    return false;
                }
                finally
                {
                    ReleaseCom(task);
                }
            });
        }
        catch (Exception)
        {
            return false;
        }
    }

    public bool TryRegister(string exePath, out string? error)
    {
        try
        {
            var sid = CurrentUserSid();
            var taskName = TaskNameForSid(sid);
            var xml = BuildTaskXml(exePath, sid);
            WithRootFolder(folder =>
            {
                object? registered = null;
                try
                {
                    registered = InvokeMethod(
                        folder,
                        "RegisterTask",
                        taskName,
                        xml,
                        TASK_CREATE_OR_UPDATE,
                        null,
                        null,
                        TASK_LOGON_INTERACTIVE_TOKEN,
                        null);
                    return true;
                }
                finally
                {
                    ReleaseCom(registered);
                }
            });
            error = null;
            return true;
        }
        catch (Exception ex)
        {
            var inner = Unwrap(ex);
            error = FormatError(inner);
            Log.Warn($"Registering on-demand scheduled task failed: {error}");
            return false;
        }
    }

    public bool TryStart(out string? error)
    {
        try
        {
            var taskName = TaskNameForSid(CurrentUserSid());
            WithRootFolder(folder =>
            {
                object? task = null;
                object? running = null;
                try
                {
                    task = InvokeMethod(folder, "GetTask", taskName);
                    if (task == null)
                    {
                        throw new FileNotFoundException("Scheduled task not found.");
                    }
                    running = InvokeMethod(task, "Run", new object?[] { null });
                    return true;
                }
                finally
                {
                    ReleaseCom(running);
                    ReleaseCom(task);
                }
            });
            error = null;
            return true;
        }
        catch (Exception ex)
        {
            var inner = Unwrap(ex);
            if (inner.HResult == HR_SCHED_ALREADY_RUNNING)
            {
                error = null;
                return true;
            }
            error = FormatError(inner);
            if (!IsNotFound(inner))
            {
                Log.Warn($"Starting on-demand scheduled task failed: {error}");
            }
            return false;
        }
    }

    public bool TryDelete()
    {
        try
        {
            var taskName = TaskNameForSid(CurrentUserSid());
            return WithRootFolder(folder =>
            {
                try
                {
                    InvokeMethod(folder, "DeleteTask", taskName, 0);
                    return true;
                }
                catch (Exception ex) when (IsNotFound(Unwrap(ex)))
                {
                    return true;
                }
            });
        }
        catch (Exception ex)
        {
            Log.Warn($"Deleting on-demand scheduled task failed: {FormatError(Unwrap(ex))}");
            return false;
        }
    }

    private static T WithRootFolder<T>(Func<object, T> action)
    {
        var type = Type.GetTypeFromCLSID(TaskSchedulerClsid, throwOnError: true)!;
        var service = Activator.CreateInstance(type) ?? throw new InvalidOperationException("Failed to create TaskScheduler COM object.");
        object? folder = null;
        try
        {
            InvokeMethod(service, "Connect", null, null, null, null);
            folder = InvokeMethod(service, "GetFolder", @"\") ?? throw new InvalidOperationException("Failed to open root task folder.");
            return action(folder);
        }
        finally
        {
            ReleaseCom(folder);
            ReleaseCom(service);
        }
    }

    private static object? InvokeMethod(object target, string name, params object?[] args) =>
        target.GetType().InvokeMember(name, BindingFlags.InvokeMethod, null, target, args);

    private static object? GetProperty(object target, string name) =>
        target.GetType().InvokeMember(name, BindingFlags.GetProperty, null, target, null);

    private static void ReleaseCom(object? obj)
    {
        if (obj != null && Marshal.IsComObject(obj))
        {
            Marshal.FinalReleaseComObject(obj);
        }
    }

    private static Exception Unwrap(Exception ex) =>
        ex is TargetInvocationException { InnerException: { } inner } ? inner : ex;

    private static bool IsNotFound(Exception ex) =>
        ex is FileNotFoundException || ex.HResult is HR_FILE_NOT_FOUND or HR_PATH_NOT_FOUND;

    private static string FormatError(Exception ex) =>
        $"{ex.GetType().Name} (0x{ex.HResult:X8}): {ex.Message}";
}
