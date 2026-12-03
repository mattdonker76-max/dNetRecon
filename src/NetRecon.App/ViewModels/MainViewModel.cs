using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Net.Http;
using System.Windows.Data;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetRecon.App.Services;
using NetRecon.Core.Analysis;
using NetRecon.Core.Data;
using NetRecon.Core.Exports;
using NetRecon.Core.Inventory;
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
    private readonly DbAccess _access;
    private readonly DataLocation _location;
    private readonly AppSettings _settings;
    private readonly IDialogs _dialogs;
    private OuiDatabase _vendors = OuiDatabase.Empty;
    private NmapInstall? _nmap;
    private CancellationTokenSource? _cts;

    // One SQLite connection is shared by the UI thread (reads) and the
    // background reconcile (writes). It is not thread-safe, so every use goes
    // through this gate.
    private readonly object _dbGate;

    public MainViewModel(Database db, DataLocation location, AppSettings settings, IDialogs dialogs)
    {
        _db = db;
        _access = new DbAccess(db);
        _dbGate = _access.Gate;
        _location = location;
        _settings = settings;
        _dialogs = dialogs;

        _networkLabel = settings.NetworkLabel;
        _checkPorts = settings.CheckPorts;
        _customTargetText = settings.CustomTarget ?? "";
        _isCustomTarget = settings.UseCustomTarget;
        _freshnessDays = FreshnessCalculator.WindowChoices.Contains(settings.FreshnessDays)
            ? settings.FreshnessDays : FreshnessCalculator.DefaultWindowDays;
        _groupBySubnet = settings.GroupBySubnet;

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

    /// <summary>True when scanning a typed target instead of a connected network.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsConnectedTarget))]
    [NotifyCanExecuteChangedFor(nameof(QuickScanCommand), nameof(NmapScanCommand))]
    private bool _isCustomTarget;

    public bool IsConnectedTarget
    {
        get => !IsCustomTarget;
        set => IsCustomTarget = !value;
    }

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(QuickScanCommand), nameof(NmapScanCommand))]
    private string _customTargetText;

    /// <summary>
    /// "I am authorized to assess this target". Never remembered: unticked at
    /// start-up and whenever the target text changes. Recorded with each scan.
    /// </summary>
    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(QuickScanCommand), nameof(NmapScanCommand))]
    private bool _authorizedToAssess;

    [ObservableProperty] private string _customTargetNote = "";
    [ObservableProperty] private bool _customTargetNoteIsWarning;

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
        nameof(DownloadVendorsCommand), nameof(CancelCommand), nameof(EditDeviceCommand), nameof(ExportCommand),
        nameof(CompareScansCommand), nameof(ApprovedDevicesCommand), nameof(ApproveSelectedCommand))]
    private bool _isBusy;

    [ObservableProperty] private string _statusText = "Ready.";
    [ObservableProperty] private double _progressValue;
    [ObservableProperty] private double _progressMaximum = 1;
    [ObservableProperty] private bool _progressIndeterminate;

    [ObservableProperty] private int _totalDevices;
    [ObservableProperty] private int _newDevices;
    [ObservableProperty] private int _activeDevices;
    [ObservableProperty] private int _staleDevices;
    [ObservableProperty] private int _missingDevices;
    [ObservableProperty] private string _notApprovedText = "-";
    [ObservableProperty] private bool _hasNotApproved;

    /// <summary>Freshness window in days (7, 30 or 90).</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsWindow7), nameof(IsWindow30), nameof(IsWindow90))]
    private int _freshnessDays;

    public bool IsWindow7 { get => FreshnessDays == 7; set { if (value) FreshnessDays = 7; } }
    public bool IsWindow30 { get => FreshnessDays == 30; set { if (value) FreshnessDays = 30; } }
    public bool IsWindow90 { get => FreshnessDays == 90; set { if (value) FreshnessDays = 90; } }

    [ObservableProperty] private bool _groupBySubnet;

    partial void OnFreshnessDaysChanged(int value)
    {
        _settings.FreshnessDays = value;
        _settings.Save(_location.SettingsPath);
        Refresh();
    }

    partial void OnGroupBySubnetChanged(bool value)
    {
        _settings.GroupBySubnet = value;
        _settings.Save(_location.SettingsPath);
        ApplyGrouping();
    }

    private void ApplyGrouping()
    {
        DevicesView.GroupDescriptions.Clear();
        if (GroupBySubnet)
            DevicesView.GroupDescriptions.Add(new PropertyGroupDescription(nameof(DeviceRow.Subnet)));
    }

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(NmapScanCommand))]
    private bool _nmapAvailable;

    [ObservableProperty] private string _nmapStatusText = "";
    [ObservableProperty] private bool _vendorListMissing;
    [ObservableProperty] private string _sweepNote = "";

    public string DataFolderText { get; }

    public string FooterText => Windows.AppInfo.Footer;

    // ----- Startup -----

    public void Initialize()
    {
        LoadVendors();
        DetectNmap();
        LoadLocalNetworks();
        UpdateCustomTargetNote();
        Refresh();

        // Grouping must start after the grid's first layout: applied earlier, WPF leaves
        // star-sized DataGrid columns at zero width and the rows render blank.
        System.Windows.Application.Current?.Dispatcher.BeginInvoke(ApplyGrouping, System.Windows.Threading.DispatcherPriority.ContextIdle);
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
        UpdateCustomTargetNote();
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

    partial void OnIsCustomTargetChanged(bool value)
    {
        _settings.UseCustomTarget = value;
        _settings.Save(_location.SettingsPath);
        UpdateCustomTargetNote();
    }

    partial void OnCustomTargetTextChanged(string value)
    {
        AuthorizedToAssess = false;
        _settings.CustomTarget = value.Trim();
        _settings.Save(_location.SettingsPath);
        UpdateCustomTargetNote();
    }

    partial void OnAuthorizedToAssessChanged(bool value) => UpdateCustomTargetNote();

    /// <summary>Parses the typed target for the scan type about to run; null with a note when it cannot be used.</summary>
    private ScanTarget? ParseCustomTarget(int maxAddresses, out string problem)
    {
        if (!ScanTarget.TryParse(CustomTargetText, maxAddresses, out var target, out problem))
            return null;
        if (target!.HasPublic && !AuthorizedToAssess)
        {
            problem = "Includes public addresses: tick the authorization box to scan them.";
            return null;
        }
        return target;
    }

    private void UpdateCustomTargetNote()
    {
        if (string.IsNullOrWhiteSpace(CustomTargetText))
        {
            CustomTargetNote = "An address (10.20.0.5), a network (10.20.0.0/24) or a range (10.20.0.1-50). Separate several with commas.";
            CustomTargetNoteIsWarning = false;
            return;
        }

        var target = ParseCustomTarget(ScanTarget.NmapMaxAddresses, out var problem);
        if (target is null)
        {
            CustomTargetNote = problem;
            CustomTargetNoteIsWarning = true;
            return;
        }

        var attached = LocalNetworks.Where(n => target.Addresses.Any(n.Attached.Contains)).ToList();
        var routed = target.Addresses.Count(a => !attached.Any(n => n.Attached.Contains(a)));
        var parts = new List<string> { $"{target.Count:N0} address{(target.Count == 1 ? "" : "es")}" };
        if (routed > 0)
            parts.Add(routed == target.Count
                ? "routed network: ping and port checks only, no MAC addresses"
                : $"{routed:N0} routed (no MAC addresses)");
        if (target.HasPublic)
            parts.Add("includes public addresses, authorization recorded");
        if (target.Count > ScanTarget.SweepMaxAddresses)
            parts.Add($"over {ScanTarget.SweepMaxAddresses:N0}: nmap only");
        CustomTargetNote = string.Join("  ·  ", parts);
        CustomTargetNoteIsWarning = target.Count > ScanTarget.SweepMaxAddresses;
    }

    partial void OnCheckPortsChanged(bool value)
    {
        _settings.CheckPorts = value;
        _settings.Save(_location.SettingsPath);
    }

    partial void OnSearchTextChanged(string value) => DevicesView.Refresh();

    partial void OnSelectedDeviceChanged(DeviceRow? value)
    {
        EditDeviceCommand.NotifyCanExecuteChanged();
        if (value is null)
        {
            Detail = null;
            return;
        }
        DeviceDetail? detail;
        lock (_dbGate)
            detail = DeviceQueries.Detail(_db, value.DeviceId);
        Detail = detail is null ? null : new DeviceDetailView(detail, value.Freshness, value.Approval);
        ApproveSelectedCommand.NotifyCanExecuteChanged();
    }

    // ----- Commands -----

    private bool CanScan() => !IsBusy && (IsCustomTarget
        ? ParseCustomTarget(ScanTarget.SweepMaxAddresses, out _) is not null
        : SelectedLocalNetwork is not null);

    [RelayCommand(CanExecute = nameof(CanScan))]
    private async Task QuickScanAsync()
    {
        if (IsCustomTarget)
        {
            await QuickScanCustomAsync();
            return;
        }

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

    private async Task QuickScanCustomAsync()
    {
        var target = ParseCustomTarget(ScanTarget.SweepMaxAddresses, out var problem);
        if (target is null)
        {
            _dialogs.Error("Cannot scan that target", problem);
            return;
        }

        var attested = AuthorizedToAssess;
        var attached = LocalNetworks.ToList();
        await RunBusyAsync($"Scanning {target.Text}...", async ct =>
        {
            var progress = new Progress<SweepProgress>(p =>
            {
                ProgressIndeterminate = false;
                ProgressMaximum = Math.Max(1, p.Total);
                ProgressValue = p.Done;
                StatusText = $"{p.Phase}: {p.Done} of {p.Total}";
            });

            var result = await new SweepScanner(_vendors).ScanTargetAsync(target, attached, CheckPorts, attested, progress, ct);

            StatusText = "Saving evidence and reconciling...";
            ProgressIndeterminate = true;
            return await Task.Run(() => Reconcile(result, Artifacts.WriteSweep(result, _location.ArtifactDirectory)), ct);
        });
    }

    private bool CanNmapScan() => NmapAvailable && !IsBusy && (IsCustomTarget
        ? ParseCustomTarget(ScanTarget.NmapMaxAddresses, out _) is not null
        : SelectedLocalNetwork is not null);

    [RelayCommand(CanExecute = nameof(CanNmapScan))]
    private async Task NmapScanAsync()
    {
        if (IsCustomTarget)
        {
            await NmapScanCustomAsync();
            return;
        }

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

    private async Task NmapScanCustomAsync()
    {
        var target = ParseCustomTarget(ScanTarget.NmapMaxAddresses, out var problem);
        if (target is null)
        {
            _dialogs.Error("Cannot scan that target", problem);
            return;
        }

        var attested = AuthorizedToAssess;
        var nmap = _nmap!;
        await RunBusyAsync($"Running nmap against {target.Text}...", async ct =>
        {
            ProgressIndeterminate = true;
            Directory.CreateDirectory(_location.ArtifactDirectory);
            var stamp = $"{DateTime.UtcNow:yyyyMMdd-HHmmss}";
            var listPath = Path.Combine(_location.ArtifactDirectory, $"{stamp}-nmap-targets.txt");
            var xmlPath = Path.Combine(_location.ArtifactDirectory, $"{stamp}-nmap.xml");
            await File.WriteAllLinesAsync(listPath, target.Specs, ct);
            var progress = new Progress<string>(line => StatusText = "nmap: " + line);

            await NmapRunner.RunListAsync(nmap, listPath, xmlPath, progress, ct);

            StatusText = "Parsing and reconciling nmap results...";
            return await Task.Run(() =>
            {
                var parsed = NmapXmlParser.ParseFile(xmlPath);
                var result = parsed with { Run = parsed.Run with { TargetScope = target.Text, AuthorizationAttested = attested } };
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
    private void About() => _dialogs.About();

    private bool CanEditDevice() => !IsBusy && SelectedDevice is not null;

    [RelayCommand(CanExecute = nameof(CanEditDevice))]
    private void EditDevice()
    {
        var deviceId = SelectedDevice!.DeviceId;
        DeviceDetail? detail;
        lock (_dbGate)
            detail = DeviceQueries.Detail(_db, deviceId);
        if (detail is null)
            return;

        var vm = new EditDeviceViewModel(detail, changes =>
        {
            lock (_dbGate)
                return new DeviceEditor(_db).Save(deviceId, changes, Environment.UserName);
        });

        if (_dialogs.EditDevice(vm))
        {
            Refresh();
            StatusText = $"Saved changes to {vm.Title}.";
        }
    }

    private bool CanExportTargets() => !IsBusy && Devices.Count > 0;

    [RelayCommand(CanExecute = nameof(CanExportTargets))]
    private void Export()
    {
        var network = NetworkLabel.Trim();
        var choice = new ExportViewModel(network);
        if (!_dialogs.Export(choice))
            return;
        if (choice.InventoryFormat is not { } format)
        {
            ExportTargets();
            return;
        }

        var path = _dialogs.SaveFile("Export", format == InventoryFormat.HtmlReport ? "Web page (*.html)|*.html" : "Excel workbook (*.xlsx)|*.xlsx",
            $"{network}-{InventoryExports.Kind(format).Replace('_', '-')}-{DateTime.Now:yyyyMMdd}{InventoryExports.Extension(format)}");
        if (path is null)
            return;

        var options = new InventoryExportOptions(choice.IncludeActive, choice.IncludeStale, choice.IncludeMissing,
            choice.IncludeNotApproved, string.IsNullOrWhiteSpace(choice.Boundary) ? null : choice.Boundary.Trim(), FreshnessDays);
        try
        {
            var now = DateTimeOffset.UtcNow;
            var result = _access.Run(d =>
            {
                var rows = InventoryExports.Load(d, network, options, now);
                return InventoryExports.Export(d, format, rows, new ExportContext(network, Environment.UserName, now, Windows.AppInfo.Version), options, path);
            });
            StatusText = result.Describe();
            if (format == InventoryFormat.HtmlReport)
                _dialogs.OpenFolder(Path.GetDirectoryName(path)!);
            if (result.DeviceCount == 0)
                _dialogs.Info("Nothing exported", "No devices matched the options, so the file has headers only.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Log.Warning(ex, "Export failed");
            _dialogs.Error("Could not write the file", $"{ex.Message}\n\nIf the file is open in Excel, close it and try again.");
        }
    }

    [RelayCommand(CanExecute = nameof(NotBusy))]
    private void CompareScans() => _dialogs.CompareScans(new CompareViewModel(_access, _dialogs, NetworkLabel.Trim()));

    [RelayCommand(CanExecute = nameof(NotBusy))]
    private void ApprovedDevices()
    {
        var vm = new ApprovedViewModel(_access, _dialogs, NetworkLabel.Trim(), () => Devices.Select(d => d.DeviceId).ToList());
        _dialogs.ApprovedDevices(vm);
        if (vm.Changed)
            Refresh();
    }

    private bool CanApproveSelected() => !IsBusy && SelectedDevice is { IsNotApproved: true };

    [RelayCommand(CanExecute = nameof(CanApproveSelected))]
    private void ApproveSelected()
    {
        var row = SelectedDevice!;
        var result = _access.Run(d => ApprovedList.ApproveDevices(d, NetworkLabel.Trim(), [row.DeviceId], Environment.UserName));
        if (result.Problems.Count > 0)
            _dialogs.Info("Could not approve this device", string.Join("\n", result.Problems));
        else
            StatusText = $"Approved {row.Name.Replace(Fmt.Edited, "")} {row.Ip}".Trim() + ".";
        Refresh();
    }

    private void ExportTargets()
    {
        var shown = DevicesView.Cast<DeviceRow>().Select(r => r.Summary).ToList();
        var all = Devices.Select(r => r.Summary).ToList();
        var network = NetworkLabel.Trim();
        var options = new ExportTargetsViewModel(shown.Count, all.Count, network);
        if (!_dialogs.ExportTargets(options))
            return;

        var path = _dialogs.SaveFile("Export scan targets", "Text file (*.txt)|*.txt",
            $"{network}-scan-targets-{DateTime.Now:yyyyMMdd}.txt");
        if (path is null)
            return;

        var roles = new HashSet<string>();
        if (options.ExcludePrinters) roles.Add(DeviceRole.Printer);
        if (options.ExcludeNetwork) roles.Add(DeviceRole.Network);
        if (options.ExcludeUnknown) roles.Add(DeviceRole.Unknown);

        var filter = new TargetListOptions(options.ActiveOnly, options.ExcludeThisPc, roles, options.WriteHostnames,
            options.ShownOnly
                ? (string.IsNullOrWhiteSpace(SearchText) ? "devices shown" : $"devices matching \"{SearchText.Trim()}\"")
                : "all devices");
        try
        {
            TargetListResult result;
            lock (_dbGate)
                result = TargetListExport.Write(_db, network, options.ShownOnly ? shown : all, filter, path, Environment.UserName);
            StatusText = result.Describe();
            if (result.AddressCount == 0)
                _dialogs.Info("Nothing exported", "No devices matched the filter, so the file is empty. Try including stale devices or all devices.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Log.Warning(ex, "Target export failed");
            _dialogs.Error("Could not write the file", ex.Message);
        }
    }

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
        IReadOnlyDictionary<string, FreshnessInfo> freshness;
        IReadOnlyDictionary<string, ApprovalInfo> approval;
        lock (_dbGate)
        {
            list = label.Length == 0 ? [] : DeviceQueries.List(_db, label);
            freshness = label.Length == 0 ? new Dictionary<string, FreshnessInfo>()
                : FreshnessCalculator.Compute(_db, label, list, TimeSpan.FromDays(FreshnessDays), DateTimeOffset.UtcNow);
            approval = label.Length == 0 ? new Dictionary<string, ApprovalInfo>() : ApprovedList.Evaluate(_db, label);
        }

        Devices.Clear();
        foreach (var d in list)
            Devices.Add(new DeviceRow(d, freshness.GetValueOrDefault(d.DeviceId), approval.GetValueOrDefault(d.DeviceId)));

        TotalDevices = list.Count;
        int Count(FreshnessStatus s) => freshness.Values.Count(f => f.Status == s);
        NewDevices = Count(FreshnessStatus.New);
        ActiveDevices = Count(FreshnessStatus.Active);
        StaleDevices = Count(FreshnessStatus.Stale);
        MissingDevices = Count(FreshnessStatus.Missing);
        var hasList = approval.Values.Any(a => a.State != ApprovalState.NoList);
        var notApproved = approval.Values.Count(a => a.State == ApprovalState.NotApproved);
        NotApprovedText = hasList ? notApproved.ToString(System.Globalization.CultureInfo.CurrentCulture) : "-";
        HasNotApproved = notApproved > 0;

        SelectedDevice = selectedId is null ? null : Devices.FirstOrDefault(d => d.DeviceId == selectedId);
        ExportCommand.NotifyCanExecuteChanged();
    }
}
