using System.Runtime.InteropServices;
using System.Diagnostics;
using BwSshAgent.Core.Updates;
using BwSshAgent.Core;
using BwSshAgent.Core.Approval;
using BwSshAgent.Core.Audit;
using BwSshAgent.Core.Native;
using BwSshAgent.Core.Security;
using BwSshAgent.Core.Settings;
using BwSshAgent.Core.Ssh;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;

namespace BwSshAgent.App.Services;

/// <summary>Owns all long-lived services. Lives on the UI thread; the window is created on demand.</summary>
public sealed class AppHost
{
    private readonly InstanceControlPipe _controlPipe;
    private MainWindow? _mainWindow;
    private Timer? _minuteTimer;
    private DateTimeOffset _lastSyncAttempt = DateTimeOffset.MinValue;
    private long _reloginStartGeneration;
    private bool _syncCanceledForRelogin;
    private bool _exiting;

    private AppHost(DispatcherQueue dispatcher)
    {
        Dispatcher = dispatcher;
        Desktop = SessionDesktop.Current();
        Settings = AppSettings.Load();
        Session = new VaultSession();
        Accounts = new AccountManager(Session);
        Audit = new AuditLog();
        Agent = new AgentService(Session, () => Settings, Audit);
        Pipe = new AgentPipeServer(Agent, Settings.PipeName);
        OnDemand = new OnDemandLaunch();
        Toasts = new ToastPresenter(this);
        Tray = new TrayIcon(this);
        _controlPipe = new InstanceControlPipe(HandleControlRequest);
    }

    public static AppHost? Current { get; private set; }

    public DispatcherQueue Dispatcher { get; }
    public string Desktop { get; }
    public AppSettings Settings { get; }
    public VaultSession Session { get; }
    public AccountManager Accounts { get; }
    public AuditLog Audit { get; }
    public AgentService Agent { get; }
    public AgentPipeServer Pipe { get; }
    public OnDemandLaunch OnDemand { get; }
    public ToastPresenter Toasts { get; }
    public TrayIcon Tray { get; }
    public ReleaseUpdate? AvailableUpdate { get; private set; }

    /// <summary>Raised on the UI thread whenever anything shown in the UI may have changed.</summary>
    public event Action? StateChanged;

    public static void Start(bool background, bool launchedByToast = false, (string? Action, string Id)? initialToast = null)
    {
        var host = new AppHost(DispatcherQueue.GetForCurrentThread());
        host.Initialize(background, launchedByToast, initialToast);
        Current = host;
        Program.DrainPendingActivations(host);
    }

    private void Initialize(bool background, bool launchedByToast, (string? Action, string Id)? initialToast)
    {
        Log.Info($"Starting bwssh (background={background}, toast={launchedByToast}, desktop={Desktop})");
        if (!SessionDesktop.IsInteractiveDefault(Desktop))
        {
            Log.Warn($"Running on non-default desktop '{Desktop}'; windows and tray icon will not be visible on {SessionDesktop.InteractiveDefault}.");
        }
        Session.Initialize();
        Audit.Cleanup();
        Agent.Presenter = Toasts;
        Toasts.Register();
        Tray.Create();
        _controlPipe.Start();

        Session.Changed += RaiseStateChanged;
        Session.Unlocked += OnUnlocked;
        Session.Pin.Changed += RaiseStateChanged;
        Session.Hello.Changed += RaiseStateChanged;
        Accounts.SyncStateChanged += RaiseStateChanged;
        Agent.GrantsChanged += RaiseStateChanged;
        Pipe.StateChanged += RaiseStateChanged;
        Tray.SessionLocked += () => LockIf(Settings.LockOnSystemLock, L.T("系统锁屏", "system lock"));
        Tray.Suspending += () => LockIf(Settings.LockOnSleep, L.T("系统睡眠", "system sleep"));

        Pipe.Start();
        try
        {
            AutoStart.RefreshPath();
        }
        catch (Exception ex)
        {
            Log.Error("Auto start refresh failed", ex);
        }
        try
        {
            OnDemand.RefreshPath(Environment.ProcessPath!);
        }
        catch (Exception ex)
        {
            Log.Error("Start on demand refresh failed", ex);
        }

        _ = CheckForUpdatesAsync();
        _minuteTimer = new Timer(_ => Dispatcher.TryEnqueue(OnTimer), null, TimeSpan.FromSeconds(20), TimeSpan.FromSeconds(30));
        if (Session.State != VaultState.LoggedOut)
        {
            _ = SyncNowAsync();
        }

        if (initialToast is { } toast)
        {
            Toasts.HandleAction(toast.Action, toast.Id);
            if (background)
            {
                _ = TrimMemoryLaterAsync();
            }
        }
        else if (launchedByToast)
        {
            _ = HandleColdStartToastAsync();
            _ = TrimMemoryLaterAsync();
        }
        else if (background)
        {
            _ = TrimMemoryLaterAsync();
        }
        else
        {
            ShowMainWindow();
        }
    }

    private async Task HandleColdStartToastAsync()
    {
        if (!Toasts.IsRegistered)
        {
            ShowMainWindow();
            return;
        }
        var captured = await Task.Run(() => Program.TryReadToastActivatedArgs(() => Toasts.HasReceivedInvocation));
        if (_exiting || Toasts.HasReceivedInvocation)
        {
            return;
        }
        if (captured is { } toast)
        {
            Toasts.HandleAction(toast.Action, toast.Id);
        }
        else
        {
            Dispatcher.TryEnqueue(ShowMainWindow);
        }
    }

    private async Task CheckForUpdatesAsync()
    {
        try
        {
            var version = typeof(AppHost).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";
            var update = await ReleaseChecker.CheckAsync(version);
            if (update == null) { return; }
            Dispatcher.TryEnqueue(() =>
            {
                if (_exiting) { return; }
                AvailableUpdate = update;
                RaiseStateChanged();
                Toasts.ShowUpdate(update);
            });
        }
        catch (Exception ex) { Log.Error("Update check failed", ex); }
    }

    public void OpenUpdateRelease()
    {
        try { Process.Start(new ProcessStartInfo((AvailableUpdate?.Url ?? ReleaseUpdate.LatestUrl).AbsoluteUri) { UseShellExecute = true }); }
        catch (Exception ex) { Log.Error("Opening release page failed", ex); }
    }

    public void OnRedirectedActivation(string? action = null, string? id = null)
    {
        if (action != null)
        {
            Toasts.HandleAction(action, id);
            return;
        }
        Dispatcher.TryEnqueue(ShowMainWindow);
    }

    private ControlResponse HandleControlRequest(ControlRequest request)
    {
        var pid = Environment.ProcessId;
        var isHidden = !SessionDesktop.IsInteractiveDefault(Desktop);
        var callerIsDefault = SessionDesktop.IsInteractiveDefault(request.CallerDesktop);

        if (string.Equals(request.Command, "show", StringComparison.OrdinalIgnoreCase))
        {
            if (isHidden && callerIsDefault)
            {
                Log.Warn($"Yielding hidden-desktop instance ({Desktop}) to {request.CallerDesktop}");
                Dispatcher.TryEnqueue(Exit);
                return new ControlResponse { Ok = true, Desktop = Desktop, Pid = pid, Yielding = true };
            }
            Dispatcher.TryEnqueue(ShowMainWindow);
            return new ControlResponse { Ok = true, Desktop = Desktop, Pid = pid };
        }

        if (string.Equals(request.Command, "toast", StringComparison.OrdinalIgnoreCase))
        {
            if (isHidden && callerIsDefault && Agent.Pending.Count == 0 &&
                request.Action is null or "" or "open" or "start" or "start-unlock")
            {
                Log.Warn($"Yielding idle hidden-desktop instance ({Desktop}) for toast action '{request.Action}' on {request.CallerDesktop}");
                Dispatcher.TryEnqueue(Exit);
                return new ControlResponse { Ok = true, Desktop = Desktop, Pid = pid, Yielding = true };
            }
            Toasts.HandleAction(request.Action, request.Id);
            return new ControlResponse { Ok = true, Desktop = Desktop, Pid = pid };
        }

        return new ControlResponse { Ok = false, Desktop = Desktop, Pid = pid };
    }

    public void ShowMainWindow()
    {
        if (_exiting)
        {
            return;
        }
        if (_mainWindow == null)
        {
            _mainWindow = new MainWindow(this);
            _mainWindow.Closed += (_, _) =>
            {
                _mainWindow = null;
                _ = TrimMemoryLaterAsync();
            };
        }
        _mainWindow.BringToFront();
    }

    public void SaveSettings()
    {
        try
        {
            Settings.Save();
        }
        catch (Exception ex)
        {
            Log.Error("Saving settings failed", ex);
        }
        RaiseStateChanged();
    }

    public async Task ApplyPipeNameAsync(string pipeName)
    {
        Settings.PipeName = pipeName;
        SaveSettings();
        await Pipe.RestartAsync(Settings.PipeName);
    }

    public void BeginRelogin()
    {
        _reloginStartGeneration = Session.AccountGeneration;
        if (Accounts.BeginRelogin())
        {
            _syncCanceledForRelogin = true;
        }
    }

    public void EndRelogin()
    {
        Accounts.EndRelogin();
        var reloginSucceeded = Session.AccountGeneration != _reloginStartGeneration;
        var shouldResumeSync = _syncCanceledForRelogin;
        _syncCanceledForRelogin = false;

        if (_exiting || Session.State == VaultState.LoggedOut)
        {
            return;
        }
        if (reloginSucceeded)
        {
            _lastSyncAttempt = DateTimeOffset.Now;
            return;
        }
        if (Session.Account?.NeedsReauth == true)
        {
            return;
        }
        if (shouldResumeSync ||
            (Settings.SyncIntervalMinutes > 0 &&
             DateTimeOffset.Now - _lastSyncAttempt >= TimeSpan.FromMinutes(Settings.SyncIntervalMinutes)))
        {
            _ = SyncNowAsync();
        }
    }

    public void Logout()
    {
        _syncCanceledForRelogin = false;
        _lastSyncAttempt = DateTimeOffset.MinValue;
        Accounts.Logout();
    }

    public async Task<bool> SyncNowAsync()
    {
        if (_exiting || Session.State == VaultState.LoggedOut || Accounts.IsSyncPaused)
        {
            return false;
        }
        _lastSyncAttempt = DateTimeOffset.Now;
        return await Accounts.SyncAsync();
    }

    public void Lock(string reason) => Session.Lock(reason);

    private void LockIf(bool enabled, string reason)
    {
        if (enabled)
        {
            Session.Lock(reason);
        }
    }

    private void OnUnlocked()
    {
        RaiseStateChanged();
        Dispatcher.TryEnqueue(() =>
        {
            if (_exiting || Accounts.IsSyncPaused)
            {
                return;
            }
            if (Accounts.LastSync is { } lastSync && DateTimeOffset.UtcNow - lastSync <= TimeSpan.FromMinutes(1))
            {
                _lastSyncAttempt = DateTimeOffset.Now;
                return;
            }
            if (DateTimeOffset.Now - _lastSyncAttempt > TimeSpan.FromMinutes(1))
            {
                _ = SyncNowAsync();
            }
        });
    }

    private void OnTimer()
    {
        if (Settings.LockAfterIdleMinutes > 0 && Session.State == VaultState.Unlocked &&
            IdleTime() >= TimeSpan.FromMinutes(Settings.LockAfterIdleMinutes))
        {
            Session.Lock(L.T($"空闲 {Settings.LockAfterIdleMinutes} 分钟", $"idle for {Settings.LockAfterIdleMinutes} min"));
        }

        if (Settings.SyncIntervalMinutes > 0 && Session.State != VaultState.LoggedOut &&
            !Accounts.Syncing && !Accounts.IsSyncPaused &&
            DateTimeOffset.Now - _lastSyncAttempt >= TimeSpan.FromMinutes(Settings.SyncIntervalMinutes))
        {
            _ = SyncNowAsync();
        }

        // Keeps grant countdowns fresh in the UI.
        if (_mainWindow != null && Agent.ActiveGrants.Count > 0)
        {
            RaiseStateChanged();
        }
    }

    private void RaiseStateChanged()
    {
        if (Dispatcher.HasThreadAccess)
        {
            Tray.Update();
            StateChanged?.Invoke();
        }
        else
        {
            Dispatcher.TryEnqueue(RaiseStateChanged);
        }
    }

    public async void Exit()
    {
        if (_exiting)
        {
            return;
        }
        _exiting = true;
        Log.Info("Exiting");
        _minuteTimer?.Dispose();
        _mainWindow?.Close();
        Session.Lock(L.T("退出", "Exit"));
        try
        {
            await _controlPipe.StopAsync().WaitAsync(TimeSpan.FromSeconds(1));
        }
        catch (Exception)
        {
        }
        try
        {
            await Pipe.StopAsync().WaitAsync(TimeSpan.FromSeconds(3));
        }
        catch (Exception)
        {
        }
        Accounts.Dispose();
        Toasts.Unregister();
        Tray.Dispose();
        Application.Current.Exit();
    }

    private static async Task TrimMemoryLaterAsync()
    {
        await Task.Delay(TimeSpan.FromSeconds(5));
        GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);
        GC.WaitForPendingFinalizers();
        EmptyWorkingSet(GetCurrentProcess());
    }

    private static TimeSpan IdleTime()
    {
        var info = new LASTINPUTINFO { cbSize = (uint)Marshal.SizeOf<LASTINPUTINFO>() };
        if (!GetLastInputInfo(ref info))
        {
            return TimeSpan.Zero;
        }
        return TimeSpan.FromMilliseconds(unchecked((uint)Environment.TickCount - info.dwTime));
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct LASTINPUTINFO
    {
        public uint cbSize;
        public uint dwTime;
    }

    [DllImport("user32.dll")]
    private static extern bool GetLastInputInfo(ref LASTINPUTINFO info);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("psapi.dll")]
    private static extern bool EmptyWorkingSet(IntPtr process);
}
