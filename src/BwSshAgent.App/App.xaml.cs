using BwSshAgent.App.Services;
using BwSshAgent.Core;
using Microsoft.UI.Xaml;

namespace BwSshAgent.App;

public partial class App : Application
{
    private readonly bool _background;
    private readonly bool _launchedByToast;
    private readonly (string? Action, string Id)? _initialToast;

    public App(bool background, bool launchedByToast = false, (string? Action, string Id)? initialToast = null)
    {
        _background = background;
        _launchedByToast = launchedByToast;
        _initialToast = initialToast;
        InitializeComponent();
        // The app lives in the tray; closing the window must not end the process.
        DispatcherShutdownMode = DispatcherShutdownMode.OnExplicitShutdown;
        UnhandledException += (_, e) =>
        {
            Log.Error("Unhandled UI exception", e.Exception);
            e.Handled = true;
        };
        AppDomain.CurrentDomain.UnhandledException += (_, e) => Log.Error("Unhandled exception", e.ExceptionObject as Exception);
        TaskScheduler.UnobservedTaskException += (_, e) =>
        {
            Log.Error("Unobserved task exception", e.Exception);
            e.SetObserved();
        };
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        AppHost.Start(_background, _launchedByToast, _initialToast);
    }
}
