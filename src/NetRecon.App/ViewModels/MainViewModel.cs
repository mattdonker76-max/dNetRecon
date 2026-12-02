using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Net.Http;
using System.Windows.Data;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetRecon.App.Services;
using NetRecon.Core.Data;
using NetRecon.Core.Model;
using NetRecon.Core.Reconciliation;
using NetRecon.Core.Vendors;
using NetRecon.Ingest;
using NetRecon.Ingest.Nmap;
using NetRecon.Ingest.Sweep;
using Serilog;

namespace NetRecon.App.ViewModels;

/// <summary>
/// The main screen. Calls Core and Ingest services; holds no business logic
/// of its own beyond sequencing (scan, preserve evidence, reconcile, refresh).
/// </summary>
public sealed partial class MainViewModel : ObservableObject
{
    private readonly Database _db;
    private readonly DataLocation _location;
    private readonly AppSettings _settings;
    private readonly IDialogs _dialogs;
    private OuiDatabase _vendors = OuiDatabase.Empty;
    private NmapInstall? _nmap;
    private CancellationTokenSource? _cts;

    // One SQLite connection is shared by the UI thread (reads) and the
    // background reconcile (writes). It is not thread-safe, so every use goes
    // through this gate.
    private readonly object _dbGate = new();

    public MainViewModel(Database db, DataLocation location, AppSettings settings, IDialogs dialogs)
    {
        _db = db;
        _location = location;
        _settings = settings;
        _dialogs = dialogs;

        _networkLabel = settings.NetworkLabel;
        _checkPorts = settings.CheckPorts;

        DevicesView = CollectionViewSource.GetDefaultView(Devices);
        DevicesView.Filter = o => string.IsNullOrWhiteSpace(SearchText) || ((DeviceRow)o).Matches(SearchText.Trim());

        DataFolderText = $"{(location.IsPortable ? "Portable" : "Installed")} mode  ·  data in {location.Root}";
    }

    // ----- State -----

    public ObservableCollection<LocalNetwork> LocalNetworks { get; } = [];
    public ObservableCollection<DeviceRow> Devices { get; } = [];
    public ICollectionView DevicesView { get; }

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(QuickScanCommand), nameof(NmapScanCommand))]
    private LocalNetwork? _selectedLocalNetwork;

    [ObservableProperty]
    private string _networkLabel;

    [ObservableProperty]
    private bool _checkPorts;

    [ObservableProperty]
    private string _searchText = "";

    [ObservableProperty]
    private DeviceRow? _selectedDevice;

    [ObservableProperty]
    private DeviceDetailView? _detail;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(QuickScanCommand), nameof(NmapScanCommand), nameof(ImportNmapCommand),
        nameof(DownloadVendorsCommand), nameof(CancelCommand))]
    private bool _isBusy;

    [ObservableProperty] private string _statusText = "Ready.";
    [ObservableProperty] private double _progressValue;
    [ObservableProperty] private double _progressMaximum = 1;
    [ObservableProperty] private bool _progressIndeterminate;

    [ObservableProperty] private int _totalDevices;
    [ObservableProperty] private int _activeDevices;
    [ObservableProperty] private int _staleDevices;
    [ObservableProperty] private int _devicesWithOpenPorts;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(NmapScanCommand))]
    private bool _nmapAvailable;

    [ObservableProperty] private string _nmapStatusText = "";
    [ObservableProperty] private bool _vendorListMissing;
    [ObservableProperty] private string _sweepNote = "";

    public string DataFolderText { get; }

    // ----- Startup -----

    public void Initialize()
    {
        LoadVendors();
        DetectNmap();
        LoadLocalNetworks();
        Refresh();
    }

    private void LoadVendors()
    {
        if (!File.Exists(_location.OuiPath))
        {
            VendorListMissing = true;
            return;
        }
        try
        {
            _vendors = OuiDatabase.LoadFile(_location.OuiPath);
            VendorListMissing = _vendors.Count == 0;
            Log.Information("Loaded {Count} MAC vendor prefixes", _vendors.Count);
        }
        catch (IOException ex)
        {
            Log.Warning(ex, "Could not read the vendor list at {Path}", _location.OuiPath);
            VendorListMissing = true;
        }
    }

    private void DetectNmap()
    {
        _nmap = NmapRunner.Locate(_settings.NmapPath);
        NmapAvailable = _nmap is not null;
        NmapStatusText = _nmap is null
            ? "nmap not found. Quick scan and nmap XML import still work. Install nmap from nmap.org, or point the app at nmap.exe."
            : $"nmap {_nmap.Version ?? ""} at {_nmap.Path}";
        Log.Information("nmap: {Status}", NmapStatusText);
    }

    private void LoadLocalNetworks()
    {
        LocalNetworks.Clear();
        foreach (var n in Ingest.Sweep.LocalNetworks.Discover())
            LocalNetworks.Add(n);
        SelectedLocalNetwork = LocalNetworks.FirstOrDefault(n => n.IsPrivate) ?? LocalNetworks.FirstOrDefault();
        if (LocalNetworks.Count == 0)
            StatusText = "No connected IPv4 network found. Connect to a network to scan, or import an nmap XML file.";
    }

    partial void OnSelectedLocalNetworkChanged(LocalNetwork? value)
    {
        SweepNote = value switch
        {
            null => "",
            _ when SweepScanner.Refusal(value) is { } refusal => refusal,
            { IsClamped: true } => $"{value.Attached} is large; the scan covers this PC's {value.SweepTarget} only.",
            _ => $"{value.SweepTarget.HostCount} addresses on {value.InterfaceDescription}",
        };
    }

    partial void OnNetworkLabelChanged(string value)
    {
        var label = value.Trim();
        if (label.Length == 0)
            return;
        _settings.NetworkLabel = label;
        _settings.Save(_location.SettingsPath);
        Refresh();
    }

    partial void OnCheckPortsChanged(bool value)
    {
        _settings.CheckPorts = value;
        _settings.Save(_location.SettingsPath);
    }

    partial void OnSearchTextChanged(string value) => DevicesView.Refresh();

    partial void OnSelectedDeviceChanged(DeviceRow? value)
    {
        if (value is null)
        {
            Detail = null;
            return;
        }
        DeviceDetail? detail;
        lock (_dbGate)
            detail = DeviceQueries.Detail(_db, value.DeviceId);
        Detail = detail is null ? null : new DeviceDetailView(detail);
    }

    // ----- Commands -----

    private bool CanScan() => !IsBusy && SelectedLocalNetwork is not null;

    [RelayCommand(CanExecute = nameof(CanScan))]
    private async Task QuickScanAsync()
    {
        var target = SelectedLocalNetwork!;
        if (SweepScanner.Refusal(target) is { } refusal)
        {
            _dialogs.Error("Scan not allowed", refusal);
            return;
        }

        await RunBusyAsync($"Scanning {target.SweepTarget}...", async ct =>
        {
            var progress = new Progress<SweepProgress>(p =>
            {
                ProgressIndeterminate = false;
                ProgressMaximum = Math.Max(1, p.Total);
                ProgressValue = p.Done;
                StatusText = $"{p.Phase}: {p.Done} of {p.Total}";
            });

            var scanner = new SweepScanner(_vendors);
            var result = await scanner.ScanAsync(target, CheckPorts, progress, ct);

            StatusText = "Saving evidence and reconciling...";
            ProgressIndeterminate = true;
            return await Task.Run(() =>
            {
                var artifact = Artifacts.WriteSweep(result, _location.ArtifactDirectory);
                return Reconcile(result, artifact);
            }, ct);
        });
    }

    private bool CanNmapScan() => CanScan() && NmapAvailable;

    [RelayCommand(CanExecute = nameof(CanNmapScan))]
    private async Task NmapScanAsync()
    {
        var target = SelectedLocalNetwork!;
        if (SweepScanner.Refusal(target) is { } refusal)
        {
            _dialogs.Error("Scan not allowed", refusal);
            return;
        }

        var nmap = _nmap!;
        await RunBusyAsync($"Running nmap against {target.SweepTarget}...", async ct =>
        {
            ProgressIndeterminate = true;
            Directory.CreateDirectory(_location.ArtifactDirectory);
            var xmlPath = Path.Combine(_location.ArtifactDirectory, $"{DateTime.UtcNow:yyyyMMdd-HHmmss}-nmap.xml");
            var progress = new Progress<string>(line => StatusText = "nmap: " + line);

            await NmapRunner.RunAsync(nmap, target.SweepTarget.ToString(), xmlPath, progress, ct);

            StatusText = "Parsing and reconciling nmap results...";
            return await Task.Run(() =>
            {
                var result = NmapXmlParser.ParseFile(xmlPath);
                return Reconcile(result, new RawArtifact(xmlPath, Artifacts.Sha256(xmlPath)));
            }, ct);
        });
    }

    [RelayCommand(CanExecute = nameof(NotBusy))]
    private async Task ImportNmapAsync()
    {
        var path = _dialogs.OpenFile("Import nmap XML", "nmap XML output (*.xml)|*.xml|All files (*.*)|*.*");
        if (path is null)
            return;

        await RunBusyAsync($"Importing {Path.GetFileName(path)}...", ct => Task.Run(() =>
        {
            var result = NmapXmlParser.ParseFile(path);
            var artifact = Artifacts.Preserve(path, _location.ArtifactDirectory);
            return Reconcile(result, artifact);
        }, ct));
    }

    private bool NotBusy() => !IsBusy;

    [RelayCommand(CanExecute = nameof(IsBusy))]
    private void Cancel()
    {
        _cts?.Cancel();
        StatusText = "Cancelling...";
    }

    [RelayCommand]
    private void SetNmapPath()
    {
        var path = _dialogs.OpenFile("Locate nmap.exe", "nmap.exe|nmap.exe|Programs (*.exe)|*.exe");
        if (path is null)
            return;
        _settings.NmapPath = path;
        _settings.Save(_location.SettingsPath);
        DetectNmap();
        if (!NmapAvailable)
            _dialogs.Error("nmap not usable", $"{path} could not be run as nmap. Check it is nmap.exe from nmap.org.");
    }

    [RelayCommand(CanExecute = nameof(NotBusy))]
    private async Task DownloadVendorsAsync()
    {
        await RunBusyAsync("Downloading the IEEE MAC vendor list...", async ct =>
        {
            ProgressIndeterminate = true;
            _vendors = await Artifacts.DownloadOuiAsync(_location.OuiPath, ct);
            VendorListMissing = false;
            return $"Vendor list updated: {_vendors.Count:N0} manufacturers. New scans will show vendors.";
        });
    }

    [RelayCommand]
    private void OpenDataFolder() => _dialogs.OpenFolder(_location.Root);

    [RelayCommand]
    private void RefreshNetworks() => LoadLocalNetworks();

    // ----- Plumbing -----

    private string Reconcile(IngestResult result, RawArtifact artifact)
    {
        ReconcileSummary summary;
        lock (_dbGate)
            summary = new Reconciler(_db).Ingest(result, NetworkLabel.Trim(), Environment.UserName, artifact.Path, artifact.Sha256);
        return summary.Describe();
    }

    /// <summary>
    /// Runs one long operation with progress, cancellation and error
    /// handling, then refreshes the list. Expected failures get a specific,
    /// actionable message; anything else is logged and reported as a bug.
    /// </summary>
    private async Task RunBusyAsync(string startText, Func<CancellationToken, Task<string>> work)
    {
        _cts = new CancellationTokenSource();
        IsBusy = true;
        StatusText = startText;
        ProgressIndeterminate = true;
        ProgressValue = 0;
        try
        {
            StatusText = await work(_cts.Token);
        }
        catch (OperationCanceledException)
        {
            StatusText = "Cancelled. Nothing was saved from the cancelled run.";
        }
        catch (InvalidDataException ex)
        {
            StatusText = "Import failed.";
            _dialogs.Error("Could not read that file", ex.Message);
        }
        catch (FileNotFoundException ex)
        {
            StatusText = "File not found.";
            _dialogs.Error("File not found", ex.Message);
        }
        catch (IOException ex)
        {
            Log.Warning(ex, "File error");
            StatusText = "File error.";
            _dialogs.Error("File error", $"{ex.Message}\n\nIf another program has the file open, close it and try again.");
        }
        catch (HttpRequestException ex)
        {
            Log.Warning(ex, "Download failed");
            StatusText = "Download failed.";
            _dialogs.Error("Download failed", $"Could not reach the IEEE registry: {ex.Message}\n\nCheck the internet connection and try again.");
        }
        catch (InvalidOperationException ex)
        {
            Log.Warning(ex, "Operation failed");
            StatusText = "Failed.";
            _dialogs.Error("Operation failed", ex.Message);
        }
        finally
        {
            IsBusy = false;
            ProgressIndeterminate = false;
            ProgressValue = 0;
            _cts.Dispose();
            _cts = null;
            Refresh();
        }
    }

    public void Refresh()
    {
        var selectedId = SelectedDevice?.DeviceId;
        var label = NetworkLabel.Trim();
        IReadOnlyList<DeviceSummary> list;
        lock (_dbGate)
            list = label.Length == 0 ? [] : DeviceQueries.List(_db, label);

        Devices.Clear();
        foreach (var d in list)
            Devices.Add(new DeviceRow(d));

        TotalDevices = list.Count;
        ActiveDevices = list.Count(d => d.Status == DeviceStatus.Active);
        StaleDevices = list.Count(d => d.Status == DeviceStatus.Stale);
        DevicesWithOpenPorts = list.Count(d => d.OpenPortCount > 0);

        SelectedDevice = selectedId is null ? null : Devices.FirstOrDefault(d => d.DeviceId == selectedId);
    }
}
