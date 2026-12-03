using System.Collections.ObjectModel;
using System.IO;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetRecon.App.Services;
using NetRecon.Core.Analysis;
using NetRecon.Core.Exports;
using NetRecon.Core.Inventory;
using Serilog;

namespace NetRecon.App.ViewModels;

// ===== Compare scans =====

public sealed record ChangeRow(string Kind, string Ip, string Name, string Detail);

public sealed partial class CompareViewModel : ObservableObject
{
    private readonly DbAccess _db;
    private readonly IDialogs _dialogs;
    private ScanComparisonResult? _result;

    public CompareViewModel(DbAccess db, IDialogs dialogs, string network)
    {
        _db = db;
        _dialogs = dialogs;
        Network = network;
        Runs = db.Run(d => ScanComparer.Runs(d, network));
        // Default: the latest scan against the one before it.
        _later = Runs.FirstOrDefault();
        _baseline = Runs.Skip(1).FirstOrDefault();
        Compare();
    }

    public string Network { get; }
    public IReadOnlyList<ScanRunSummary> Runs { get; }
    public bool HasEnoughScans => Runs.Count >= 2;

    [ObservableProperty] private ScanRunSummary? _baseline;
    [ObservableProperty] private ScanRunSummary? _later;
    [ObservableProperty] private string _filter = "all";
    [ObservableProperty] private IReadOnlyList<ChangeRow> _rows = [];
    [ObservableProperty] private string _summary = "";
    [ObservableProperty] private string _note = "";
    [ObservableProperty] private string _allText = "All changes";
    [ObservableProperty] private string _newText = "New";
    [ObservableProperty] private string _missingText = "Missing";
    [ObservableProperty] private string _changedText = "Changed";

    public bool FilterAll { get => Filter == "all"; set { if (value) Filter = "all"; } }
    public bool FilterNew { get => Filter == "new"; set { if (value) Filter = "new"; } }
    public bool FilterMissing { get => Filter == "missing"; set { if (value) Filter = "missing"; } }
    public bool FilterChanged { get => Filter == "changed"; set { if (value) Filter = "changed"; } }

    partial void OnBaselineChanged(ScanRunSummary? value) => Compare();
    partial void OnLaterChanged(ScanRunSummary? value) => Compare();

    partial void OnFilterChanged(string value)
    {
        OnPropertyChanged(nameof(FilterAll));
        OnPropertyChanged(nameof(FilterNew));
        OnPropertyChanged(nameof(FilterMissing));
        OnPropertyChanged(nameof(FilterChanged));
        ApplyFilter();
    }

    private void Compare()
    {
        _result = null;
        if (Baseline is null || Later is null)
        {
            Note = HasEnoughScans ? "Choose two scans." : $"{Network} needs at least two scans to compare. Run another scan first.";
            Rows = [];
            ExportCsvCommand.NotifyCanExecuteChanged();
            return;
        }
        if (Baseline.Id == Later.Id)
        {
            Note = "Choose two different scans.";
            Rows = [];
            ExportCsvCommand.NotifyCanExecuteChanged();
            return;
        }

        _result = _db.Run(d => ScanComparer.Compare(d, Baseline.Id, Later.Id));
        AllText = $"All changes ({_result.Changes.Count})";
        NewText = $"New ({_result.Count(ChangeKind.New)})";
        MissingText = $"Missing ({_result.Count(ChangeKind.Missing)})";
        ChangedText = $"Changed ({_result.Count(ChangeKind.Changed)})";
        Summary = $"{_result.Unchanged} unchanged";
        Note = _result.ScopesKnown
            ? "Only devices inside both scans' targets are compared, so a smaller scan never makes devices look missing."
            : "One of these scans has no plain address target (for example an imported file), so every device it saw is compared.";
        ApplyFilter();
        ExportCsvCommand.NotifyCanExecuteChanged();
    }

    private void ApplyFilter()
    {
        if (_result is null)
            return;
        Rows = _result.Changes
            .Where(c => Filter == "all" || c.Kind.ToString().Equals(Filter, StringComparison.OrdinalIgnoreCase))
            .Select(c => new ChangeRow(c.Kind.ToString().ToUpperInvariant(), c.Ip ?? "", c.Name ?? "", c.Detail))
            .ToList();
    }

    private bool CanExport() => _result is not null;

    [RelayCommand(CanExecute = nameof(CanExport))]
    private void ExportCsv()
    {
        var path = _dialogs.SaveFile("Export comparison", "CSV file (*.csv)|*.csv", $"{Network}-scan-comparison-{DateTime.Now:yyyyMMdd}.csv");
        if (path is null)
            return;
        try
        {
            ScanComparer.WriteCsv(_result!, path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _dialogs.Error("Could not write the file", ex.Message);
        }
    }
}

// ===== Approved devices =====

public sealed partial class BaselineRow(BaselineEntry e) : ObservableObject
{
    public BaselineEntry Entry => e;
    public string Type => e.IdType switch
    {
        "serial" => "Serial",
        "asset_tag" => "Asset tag",
        "mac" => "MAC",
        "fqdn" => "FQDN",
        _ => "Hostname",
    };
    public string Value => e.Value;
    public string Label => e.Label ?? "";
    public string Source => e.Source ?? "";
    public string Added => $"{Fmt.When(e.AddedAt)}{(e.AddedBy is null ? "" : " · " + e.AddedBy)}";

    [ObservableProperty] private bool _isSelected;
}

public sealed partial class ApprovedViewModel : ObservableObject
{
    private readonly DbAccess _db;
    private readonly IDialogs _dialogs;
    private readonly Func<IReadOnlyList<string>> _currentDeviceIds;

    public ApprovedViewModel(DbAccess db, IDialogs dialogs, string network, Func<IReadOnlyList<string>> currentDeviceIds)
    {
        _db = db;
        _dialogs = dialogs;
        _currentDeviceIds = currentDeviceIds;
        Network = network;
        Load();
    }

    public string Network { get; }
    public ObservableCollection<BaselineRow> Entries { get; } = [];

    [ObservableProperty] private int _approvedCount;
    [ObservableProperty] private int _notApprovedCount;
    [ObservableProperty] private string _status = "";

    /// <summary>True when anything was added or removed, so the main window refreshes.</summary>
    public bool Changed { get; private set; }

    private void Load()
    {
        var (entries, approval) = _db.Run(d => (ApprovedList.List(d, Network), ApprovedList.Evaluate(d, Network)));
        Entries.Clear();
        foreach (var e in entries)
            Entries.Add(new BaselineRow(e));
        ApprovedCount = entries.Count;
        NotApprovedCount = approval.Values.Count(a => a.State == ApprovalState.NotApproved);
    }

    private void Report(BaselineImportResult r)
    {
        Changed |= r.Added > 0;
        Load();
        Status = r.Describe();
        if (r.Problems.Count > 0)
            _dialogs.Info("Some entries were not added", string.Join("\n", r.Problems.Take(20)) + (r.Problems.Count > 20 ? $"\n... and {r.Problems.Count - 20} more" : ""));
    }

    [RelayCommand]
    private void ImportCsv()
    {
        var path = _dialogs.OpenFile("Import approved devices", "Approved list (*.csv)|*.csv|All files (*.*)|*.*");
        if (path is null)
            return;
        Import(() => _db.Run(d => ApprovedList.ImportCsv(d, Network, path, Environment.UserName)));
    }

    [RelayCommand]
    private void ImportEmass()
    {
        var path = _dialogs.OpenFile("Import an eMASS hardware list", "Excel workbook (*.xlsx)|*.xlsx");
        if (path is null)
            return;
        Import(() => _db.Run(d => ApprovedList.ImportEmassHardware(d, Network, path, Environment.UserName)));
    }

    private void Import(Func<BaselineImportResult> work)
    {
        try
        {
            Report(work());
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or ArgumentException)
        {
            Log.Warning(ex, "Approved list import failed");
            _dialogs.Error("Could not import that file", ex.Message + "\n\nIf the file is open in Excel, close it and try again.");
        }
    }

    [RelayCommand]
    private void ApproveAll()
    {
        var ids = _currentDeviceIds();
        if (ids.Count == 0)
            return;
        Report(_db.Run(d => ApprovedList.ApproveDevices(d, Network, ids, Environment.UserName)));
    }

    [RelayCommand]
    private void RemoveSelected()
    {
        var chosen = Entries.Where(e => e.IsSelected).Select(e => e.Entry.Id).ToList();
        if (chosen.Count == 0)
        {
            Status = "Tick the entries to remove first.";
            return;
        }
        var removed = _db.Run(d => ApprovedList.Remove(d, Network, chosen, Environment.UserName));
        Changed |= removed > 0;
        Load();
        Status = $"Removed {removed} entr{(removed == 1 ? "y" : "ies")}.";
    }
}

// ===== Export =====

public sealed partial class FormatOption(string key, string name, string detail) : ObservableObject
{
    public string Key => key;
    public string Name => name;
    public string Detail => detail;

    [ObservableProperty] private bool _isSelected;
}

public sealed partial class ExportViewModel : ObservableObject
{
    public ExportViewModel(string network)
    {
        Network = network;
        Formats =
        [
            new("fedramp", "FedRAMP Integrated Inventory Workbook (.xlsx)", "SSP Appendix M, all 25 columns. Software columns stay blank until software inventory exists.") { IsSelected = true },
            new("emass-hw", "eMASS hardware list (.xlsx)", "Your template's 21 columns, in its order, on the HW Baseline sheet."),
            new("emass-sw", "eMASS software list (.xlsx)", "One row per operating system found; licence columns left for the owner."),
            new("report", "Inventory report (HTML, prints to PDF)", "Summary, freshness, not-approved devices and the device table, with the Donker Cyber Works footer."),
            new("targets", "Scan targets (.txt)", "One IP per line for Nessus, ACAS, OpenVAS or Qualys."),
        ];
    }

    public string Network { get; }
    public IReadOnlyList<FormatOption> Formats { get; }

    [ObservableProperty] private bool _includeActive = true;
    [ObservableProperty] private bool _includeStale = true;
    [ObservableProperty] private bool _includeMissing;
    [ObservableProperty] private bool _includeNotApproved = true;
    [ObservableProperty] private string _boundary = "";

    public string SelectedKey => Formats.FirstOrDefault(f => f.IsSelected)?.Key ?? "fedramp";

    public InventoryFormat? InventoryFormat => SelectedKey switch
    {
        "fedramp" => Core.Exports.InventoryFormat.FedRampWorkbook,
        "emass-hw" => Core.Exports.InventoryFormat.EmassHardware,
        "emass-sw" => Core.Exports.InventoryFormat.EmassSoftware,
        "report" => Core.Exports.InventoryFormat.HtmlReport,
        _ => null,
    };
}
