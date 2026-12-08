using System.Diagnostics;
using System.Runtime.InteropServices;
using BwSshAgent.App.Services;
using BwSshAgent.Core;
using BwSshAgent.Core.Native;
using BwSshAgent.Core.Settings;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.Windows.AppLifecycle;
using Microsoft.Windows.AppNotifications;
using Windows.Foundation;

namespace BwSshAgent.App;

public static class Program
{
    private const string MainInstanceKey = "BwSshAgent.Main";
    private const string RunningMutexName = "BwSshAgent-AppMutex";
    private const string ToastActivationPrefix = "----AppNotificationActivated:";
    private const int HR_ERROR_TIMEOUT = unchecked((int)0x800705B4);

    /// <summary>Held for the process lifetime so the installer can detect a running instance.</summary>
    private static Mutex? _runningMutex;
    private static readonly Lock PendingLock = new();
    private static readonly List<(string? Action, string? Id)> PendingActivations = [];
    private static AppHost? _activeHost;

    [STAThread]
    private static int Main(string[] args)
    {
        // Run by ssh before every connection (Match exec in ~/.ssh/config), so it returns before any WinUI setup.
        if (args.Contains(OnDemandLaunch.EnsureArg, StringComparer.OrdinalIgnoreCase))
        {
            var settings = AppSettings.Load();
            return OnDemandLaunch.EnsureAgent(
                Environment.ProcessPath!,
                settings.PipeName,
                RunningMutexName,
                settings.ApprovalTimeoutSeconds,
                ToastPresenter.TryShowLaunchPrompt);
        }

        WinRT.ComWrappersSupport.InitializeComWrappers();

        if (args.Contains("--uninstall-cleanup", StringComparer.OrdinalIgnoreCase))
        {
            return UninstallCleanup(purge: args.Contains("--purge", StringComparer.OrdinalIgnoreCase));
        }

        var launchedByToast = IsToastActivation(args);
        (string? Action, string Id)? capturedToast = null;
        var currentDesktop = SessionDesktop.Current();

        var mainInstance = AppInstance.FindOrRegisterForKey(MainInstanceKey);
        if (!mainInstance.IsCurrent)
        {
            if (launchedByToast)
            {
                // Must call AppNotificationManager.Register() BEFORE GetActivatedEventArgs(), otherwise
                // Windows App Runtime 1.8 waits on a NULL handle and raises 0xc0000409 FailFast.
                capturedToast = CaptureToastActivationOnMta();
                var (action, id) = capturedToast ?? ("open", "");
                AllowSetForegroundWindow(mainInstance.ProcessId);
                var response = InstanceControlPipe.TrySend(
                    new ControlRequest { Command = "toast", Action = action, Id = id, CallerDesktop = currentDesktop },
                    TimeSpan.FromSeconds(3));
                if (response is { Yielding: true } && TryTakeOver(response.Pid, out mainInstance))
                {
                    capturedToast = (action, id);
                }
                else
                {
                    if (response is not { Ok: true })
                    {
                        Log.Warn($"Failed to forward toast activation (action='{action}') to primary PID {mainInstance.ProcessId}");
                    }
                    return 0;
                }
            }
            else
            {
                AllowSetForegroundWindow(mainInstance.ProcessId);
                var response = InstanceControlPipe.TrySend(
                    new ControlRequest { Command = "show", CallerDesktop = currentDesktop },
                    TimeSpan.FromSeconds(3));
                if (response is { Yielding: true } && TryTakeOver(response.Pid, out mainInstance))
                {
                    // Primary instance on a non-default desktop yielded; continue starting on WinSta0\Default.
                }
                else
                {
                    if (response is not { Ok: true })
                    {
                        Log.Warn($"Control pipe show request failed for PID {mainInstance.ProcessId}; falling back to RedirectActivationToAsync");
                        TryRedirectFallback(mainInstance);
                    }
                    return 0;
                }
            }
        }

        _runningMutex = new Mutex(false, RunningMutexName);
        mainInstance.Activated += (_, e) => QueueOrDispatchActivation(e);

        // Keep window hidden initially when launched via Toast so actions like "update", "start", or
        // Windows Hello "start-unlock" do not flash MainWindow unnecessarily.
        var background = launchedByToast || args.Contains("--background", StringComparer.OrdinalIgnoreCase);

        Application.Start(p =>
        {
            var context = new DispatcherQueueSynchronizationContext(DispatcherQueue.GetForCurrentThread());
            SynchronizationContext.SetSynchronizationContext(context);
            _ = new App(background, launchedByToast, capturedToast);
        });
        GC.KeepAlive(_runningMutex);
        return 0;
    }

    internal static bool IsToastActivation(string[] args) =>
        args.Any(a => a.StartsWith(ToastActivationPrefix, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Reads the initial Toast activation args ONLY after <see cref="AppNotificationManager.Register"/> has succeeded.
    /// Retries briefly on <c>ERROR_TIMEOUT</c> (0x800705B4) in case COM activation is still in flight.
    /// </summary>
    internal static (string? Action, string Id)? TryReadToastActivatedArgs(Func<bool>? alreadyHandled = null, int attempts = 3)
    {
        for (var i = 0; i < attempts; i++)
        {
            if (alreadyHandled?.Invoke() == true)
            {
                return null;
            }
            try
            {
                var activated = AppInstance.GetCurrent().GetActivatedEventArgs();
                if (activated.Kind == ExtendedActivationKind.AppNotification &&
                    activated.Data is AppNotificationActivatedEventArgs data)
                {
                    return ToastPresenter.ExtractAction(data);
                }
                return null;
            }
            catch (COMException ex) when (ex.HResult == HR_ERROR_TIMEOUT && i + 1 < attempts)
            {
            }
            catch (Exception ex)
            {
                Log.Warn($"Reading toast activation arguments failed: {ex.GetType().Name}: {ex.Message}");
                return null;
            }
        }
        Log.Warn("Timed out waiting for toast activation arguments from COM.");
        return null;
    }

    /// <summary>
    /// Registers <see cref="AppNotificationManager"/> on a dedicated MTA thread so COM can deliver
    /// <c>INotificationActivationCallback</c> without a Win32 STA message pump, captures the payload,
    /// and revokes only this short-lived process's COM class object via <c>Unregister()</c>.
    /// </summary>
    private static (string? Action, string Id)? CaptureToastActivationOnMta()
    {
        (string? Action, string Id)? result = null;
        var thread = new Thread(() =>
        {
            var manager = AppNotificationManager.Default;
            using var invoked = new ManualResetEventSlim(false);
            TypedEventHandler<AppNotificationManager, AppNotificationActivatedEventArgs> handler = (_, a) =>
            {
                result ??= ToastPresenter.ExtractAction(a);
                invoked.Set();
            };
            var registered = false;
            try
            {
                manager.NotificationInvoked += handler;
                manager.Register("bwssh", ToastPresenter.IconUri);
                registered = true;
                var fromArgs = TryReadToastActivatedArgs(() => invoked.IsSet);
                if (fromArgs != null)
                {
                    result = fromArgs;
                }
                else
                {
                    invoked.Wait(TimeSpan.FromMilliseconds(500));
                }
            }
            catch (Exception ex)
            {
                Log.Error("Secondary toast activation registration failed", ex);
            }
            finally
            {
                manager.NotificationInvoked -= handler;
                if (registered)
                {
                    try
                    {
                        manager.Unregister();
                    }
                    catch (Exception)
                    {
                    }
                }
            }
        })
        {
            IsBackground = true,
            Name = "ToastActivation",
        };
        thread.SetApartmentState(ApartmentState.MTA);
        thread.Start();
        if (!thread.Join(TimeSpan.FromSeconds(8)))
        {
            Log.Warn("Secondary toast activation thread timed out.");
        }
        return result;
    }

    private static bool TryTakeOver(int oldPid, out AppInstance instance)
    {
        try
        {
            using var old = Process.GetProcessById(oldPid);
            old.WaitForExit(5000);
        }
        catch (Exception)
        {
        }

        var deadline = Stopwatch.StartNew();
        while (deadline.Elapsed < TimeSpan.FromSeconds(5))
        {
            instance = AppInstance.FindOrRegisterForKey(MainInstanceKey);
            if (instance.IsCurrent)
            {
                return true;
            }
            Thread.Sleep(100);
        }
        instance = AppInstance.FindOrRegisterForKey(MainInstanceKey);
        Log.Warn($"Timed out taking over primary instance from PID {oldPid} (current owner PID {instance.ProcessId})");
        return instance.IsCurrent;
    }

    private static void TryRedirectFallback(AppInstance mainInstance)
    {
        try
        {
            var activation = AppInstance.GetCurrent().GetActivatedEventArgs();
            if (!Task.Run(() => mainInstance.RedirectActivationToAsync(activation).AsTask()).Wait(TimeSpan.FromSeconds(5)))
            {
                Log.Warn($"RedirectActivationToAsync to PID {mainInstance.ProcessId} timed out.");
            }
        }
        catch (Exception ex)
        {
            Log.Warn($"RedirectActivationToAsync to PID {mainInstance.ProcessId} failed: {ex.Message}");
        }
    }

    private static void QueueOrDispatchActivation(AppActivationArguments e)
    {
        string? action = null;
        string? id = null;
        if (e.Kind == ExtendedActivationKind.AppNotification && e.Data is AppNotificationActivatedEventArgs toastArgs)
        {
            (action, id) = ToastPresenter.ExtractAction(toastArgs);
        }

        AppHost? host;
        lock (PendingLock)
        {
            host = _activeHost;
            if (host == null)
            {
                PendingActivations.Add((action, id));
                return;
            }
        }
        host.OnRedirectedActivation(action, id);
    }

    internal static void DrainPendingActivations(AppHost host)
    {
        List<(string? Action, string? Id)> pending;
        lock (PendingLock)
        {
            _activeHost = host;
            if (PendingActivations.Count == 0)
            {
                return;
            }
            pending = [.. PendingActivations];
            PendingActivations.Clear();
        }
        foreach (var (action, id) in pending)
        {
            host.OnRedirectedActivation(action, id);
        }
    }

    /// <summary>
    /// Called by the uninstaller: removes the toast registration, the autostart entry and the on-demand start
    /// setup (~/.ssh/config block, Git Bash scripts, scheduled task), and with --purge
    /// also deletes local data (cached vault, settings, audit log) and the Windows Hello credential.
    /// </summary>
    private static int UninstallCleanup(bool purge)
    {
        try
        {
            AppNotificationManager.Default.UnregisterAll();
        }
        catch (Exception)
        {
        }
        try
        {
            AutoStart.Set(false);
        }
        catch (Exception)
        {
        }
        try
        {
            new OnDemandLaunch().Disable();
        }
        catch (Exception)
        {
        }
        if (purge)
        {
            try
            {
                new BwSshAgent.Core.Security.HelloProtector().DisableAsync().Wait(TimeSpan.FromSeconds(10));
            }
            catch (Exception)
            {
            }
            try
            {
                var root = BwSshAgent.Core.Storage.AppPaths.Root;
                if (Directory.Exists(root))
                {
                    Directory.Delete(root, recursive: true);
                }
            }
            catch (Exception)
            {
            }
        }
        return 0;
    }

    [DllImport("user32.dll")]
    private static extern bool AllowSetForegroundWindow(uint processId);
}
