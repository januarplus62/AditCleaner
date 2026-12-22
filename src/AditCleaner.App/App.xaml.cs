using System.Windows;
using System.Windows.Threading;
using AditCleaner.App.Services;
using AditCleaner.App.ViewModels;

namespace AditCleaner.App;

public partial class App : Application
{
    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        DispatcherUnhandledException += OnDispatcherUnhandledException;
        TaskScheduler.UnobservedTaskException += (_, args) =>
        {
            AppServices.Current?.Log.Error("Unobserved task exception", args.Exception);
            args.SetObserved();
        };
        AppDomain.CurrentDomain.UnhandledException += (_, args) =>
            AppServices.Current?.Log.Error("Fatal unhandled exception", args.ExceptionObject as Exception);

        // Scheduled background run (Task Scheduler): no window, no splash.
        if (AditCleaner.Core.Scheduling.ScheduleInfo.TryParseArgs(e.Args, out var job))
        {
            ShutdownMode = ShutdownMode.OnExplicitShutdown;
            int code = 2;
            try
            {
                var bg = await AppServices.CreateAsync();
                code = await ScheduledRunner.RunAsync(bg, job);
            }
            catch (Exception ex)
            {
                AppServices.Current?.Log.Error("Scheduled start failed", ex);
            }
            AppServices.Current?.Log.Dispose();
            Shutdown(code);
            return;
        }

        // Background real-time monitor (started at logon by Task Scheduler or from the app): no window.
        if (e.Args.Any(a => a.Equals(AditCleaner.Core.Scheduling.ScheduleInfo.MonitorArgument, StringComparison.OrdinalIgnoreCase)))
        {
            ShutdownMode = ShutdownMode.OnExplicitShutdown;
            int code = 2;
            try { code = await BackgroundMonitor.RunAsync(); }
            catch (Exception ex) { AppServices.Current?.Log.Error("Monitor failed", ex); }
            AppServices.Current?.Log.Dispose();
            Shutdown(code);
            return;
        }

        new SplashScreen("Assets/splash.png").Show(autoClose: true);

        AppServices services;
        try
        {
            services = await AppServices.CreateAsync();
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Adit Cleaner gagal dimulai:\n\n{ex.Message}", "Adit Cleaner", MessageBoxButton.OK, MessageBoxImage.Error);
            Shutdown(1);
            return;
        }

        var window = new MainWindow { DataContext = new MainViewModel(services) };
        MainWindow = window;
        window.Show();
        services.License.StartAutoRefresh(() => Dispatcher.InvokeAsync(services.NotifyDataChanged));

        if (services.SignatureLoadError is not null)
            Dialogs.Error($"Database signature tidak dapat dimuat: {services.SignatureLoadError}\n\nDeteksi berbasis signature dinonaktifkan sampai masalah ini diperbaiki. Heuristik dan Script Analyzer tetap berjalan.");
    }

    private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        AppServices.Current?.Log.Error("UI exception", e.Exception);
        MessageBox.Show($"Terjadi kesalahan tak terduga:\n\n{e.Exception.Message}\n\nDetail tersimpan di log.", "Adit Cleaner",
            MessageBoxButton.OK, MessageBoxImage.Error);
        e.Handled = true;
    }

    protected override void OnExit(ExitEventArgs e)
    {
        AppServices.Current?.Log.Info("Adit Cleaner exiting");
        AppServices.Current?.Log.Dispose();
        base.OnExit(e);
    }
}
