using System.IO;
using System.Windows;
using System.Windows.Threading;
using Microsoft.Data.Sqlite;
using NetRecon.App.Services;
using NetRecon.App.ViewModels;
using NetRecon.Core.Data;
using Serilog;

namespace NetRecon.App;

public partial class App : Application
{
    private Database? _db;
    private SingleInstance? _instance;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        // 1. Data folder: next to the exe in portable mode.
        DataLocation location;
        try
        {
            location = DataLocation.Resolve(AppContext.BaseDirectory);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            MessageBox.Show(
                $"dNetRecon keeps its data in a folder next to the program, and could not create it:\n\n{ex.Message}\n\n" +
                "Move dNetRecon.exe to a folder you can write to (for example Documents or a USB drive) and start it again.",
                "dNetRecon cannot start", MessageBoxButton.OK, MessageBoxImage.Error);
            Shutdown(1);
            return;
        }

        // One copy per data folder: a second launch brings the first window forward.
        _instance = SingleInstance.TryAcquire(location.Root, () => SingleInstance.BringForward(MainWindow));
        if (_instance is null)
        {
            Shutdown(0);
            return;
        }

        // 2. Logging, before anything else can fail.
        var config = new LoggerConfiguration()
            .MinimumLevel.Debug()
            .Enrich.WithProperty("App", "dNetRecon")
            .WriteTo.File(Path.Combine(location.LogDirectory, "netrecon-.log"),
                rollingInterval: RollingInterval.Day, retainedFileCountLimit: 30,
                outputTemplate: "{Timestamp:yyyy-MM-dd HH:mm:ss.fff zzz} [{Level:u3}] {Message:lj}{NewLine}{Exception}");
#if DEBUG
        config = config.WriteTo.Debug();
#endif
        Log.Logger = config.CreateLogger();
        Log.Information("dNetRecon starting. Data folder {Root} (portable={Portable})", location.Root, location.IsPortable);

        // 3. Global handlers: never die with a raw stack trace.
        DispatcherUnhandledException += OnDispatcherUnhandledException;
        AppDomain.CurrentDomain.UnhandledException += (_, args) =>
            Log.Fatal(args.ExceptionObject as Exception, "Unhandled exception (terminating={Terminating})", args.IsTerminating);
        TaskScheduler.UnobservedTaskException += (_, args) =>
        {
            Log.Error(args.Exception, "Unobserved task exception");
            args.SetObserved();
        };

        // 4. Database.
        try
        {
            _db = Database.Open(location.DatabasePath);
        }
        catch (SqliteException ex)
        {
            Log.Fatal(ex, "Could not open database {Path}", location.DatabasePath);
            MessageBox.Show(
                $"The device database could not be opened:\n{location.DatabasePath}\n\n{ex.Message}\n\n" +
                "If another copy of dNetRecon is running, close it. If the file is damaged, move it aside and a new one will be created.",
                "dNetRecon cannot start", MessageBoxButton.OK, MessageBoxImage.Error);
            Shutdown(1);
            return;
        }

        var settings = AppSettings.Load(location.SettingsPath);
        var vm = new MainViewModel(_db, location, settings, new WpfDialogs());
        var window = new MainWindow { DataContext = vm };
        MainWindow = window;
        window.Show();
        vm.Initialize();
    }

    private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        Log.Error(e.Exception, "Unhandled UI exception");
        MessageBox.Show(
            $"Something went wrong that dNetRecon did not expect:\n\n{e.Exception.Message}\n\n" +
            "Your data is safe. The details were written to the log in the data folder's logs directory.",
            "Unexpected error", MessageBoxButton.OK, MessageBoxImage.Error);
        e.Handled = true;
    }

    protected override void OnExit(ExitEventArgs e)
    {
        Log.Information("dNetRecon exiting");
        _db?.Dispose();
        _instance?.Dispose();
        Log.CloseAndFlush();
        base.OnExit(e);
    }
}
