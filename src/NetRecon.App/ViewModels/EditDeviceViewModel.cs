using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetRecon.Core.Data;
using NetRecon.Core.Inventory;

namespace NetRecon.App.ViewModels;

/// <summary>One editable field on the edit screen.</summary>
public sealed partial class FieldEditor : ObservableObject
{
    private readonly string? _original;

    public FieldEditor(InventoryField field, ManualValue? current, string? scanned)
    {
        Field = field;
        _original = current?.Value;
        _value = current?.Value ?? "";
        Scanned = scanned;
        SetBy = current is null ? null : $"✎ Set by {current.SetBy ?? "unknown"} on {Fmt.When(current.SetAt)}";
    }

    public InventoryField Field { get; }
    public string Key => Field.Key;
    public string Label => Field.Label;

    public bool IsText => Field.Kind is FieldKind.Text or FieldKind.Number or FieldKind.Date;
    public bool IsMultiLine => Field.Kind == FieldKind.MultiLine;
    public bool IsChoice => Field.Kind is FieldKind.Choice or FieldKind.YesNo;

    /// <summary>Choices for a drop-down; the empty first entry means "not set".</summary>
    public IReadOnlyList<string> Choices => Field.Kind == FieldKind.YesNo
        ? ["", "Yes", "No"]
        : ["", .. Field.Choices ?? []];

    /// <summary>What the scanners report, shown so the analyst knows what a blank falls back to.</summary>
    public string? Scanned { get; }

    public string? SetBy { get; }

    public string Hint => string.Join("  ·  ", new[]
    {
        Field.Kind == FieldKind.Date ? "yyyy-mm-dd" : null,
        Field.Hint,
        Scanned is null ? null : $"Scanned: {Scanned}",
    }.Where(s => !string.IsNullOrEmpty(s)));

    public bool HasHint => Hint.Length > 0;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsChanged), nameof(CanRevert))]
    private string _value;

    [ObservableProperty] private string? _error;

    public bool IsManual => _original is not null;

    public bool IsChanged => Field.Normalize(Value) != _original;

    /// <summary>Revert is offered while a manual value exists and has not already been cleared.</summary>
    public bool CanRevert => _original is not null && !string.IsNullOrWhiteSpace(Value);

    [RelayCommand]
    private void Revert() => Value = "";

    partial void OnValueChanged(string value) => Error = Field.Validate(value);
}

public sealed record FieldGroup(string Name, IReadOnlyList<FieldEditor> Fields);

/// <summary>The edit screen for one device's inventory metadata.</summary>
public sealed partial class EditDeviceViewModel : ObservableObject
{
    private readonly Func<IReadOnlyDictionary<string, string?>, int> _save;

    public EditDeviceViewModel(DeviceDetail detail, Func<IReadOnlyDictionary<string, string?>, int> save)
    {
        _save = save;
        var d = detail.Device;
        Title = d.AssetName ?? d.BestHostname ?? d.BestFqdn ?? d.BestPrimaryIp ?? "Device";
        Subtitle = string.Join("  ·  ", new[] { d.BestPrimaryIp, d.BestMac, d.Network }.Where(s => !string.IsNullOrEmpty(s)));

        var netbios = detail.Identifiers.FirstOrDefault(i => i.IdType == Core.Model.IdType.Netbios && i.SourceType != "manual")?.Value;
        var macVendor = detail.Observations.FirstOrDefault(o => o.Attribute == Core.Model.Attr.MacVendor)?.Value;
        string? Scanned(string key) => key switch
        {
            InventoryFields.Manufacturer => macVendor,
            InventoryFields.Netbios => netbios,
            InventoryFields.Os when !d.IsEdited(key) => d.BestOs,
            InventoryFields.Role when !d.IsEdited(key) => d.DeviceRole,
            InventoryFields.Virtual when !d.IsEdited(key) => d.IsVirtual ? "Yes" : "No",
            _ => null,
        };

        Groups = InventoryFields.All
            .GroupBy(f => f.Group)
            .Select(g => new FieldGroup(g.Key, g.Select(f =>
            {
                var editor = new FieldEditor(f, detail.Manual.GetValueOrDefault(f.Key), Scanned(f.Key));
                editor.PropertyChanged += (_, _) => OnPropertyChanged(nameof(ChangeCount));
                return editor;
            }).ToList()))
            .ToList();
    }

    public string Title { get; }
    public string Subtitle { get; }
    public IReadOnlyList<FieldGroup> Groups { get; }

    private IEnumerable<FieldEditor> AllFields => Groups.SelectMany(g => g.Fields);

    public int ChangeCount => AllFields.Count(f => f.IsChanged);

    [ObservableProperty] private string? _saveError;

    /// <summary>Set when the dialog should close; true when something was saved.</summary>
    public event Action<bool>? Closed;

    [RelayCommand]
    private void Save()
    {
        var invalid = AllFields.Where(f => f.Error is not null).ToList();
        if (invalid.Count > 0)
        {
            SaveError = string.Join("\n", invalid.Select(f => f.Error));
            return;
        }

        var changes = AllFields.Where(f => f.IsChanged).ToDictionary(f => f.Key, f => (string?)f.Value);
        if (changes.Count == 0)
        {
            Closed?.Invoke(false);
            return;
        }

        try
        {
            _save(changes);
            Closed?.Invoke(true);
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
        {
            SaveError = ex.Message;
        }
    }

    [RelayCommand]
    private void Cancel() => Closed?.Invoke(false);
}

/// <summary>The options dialog for "Export scan targets".</summary>
public sealed partial class ExportTargetsViewModel(int shownCount, int allCount, string network) : ObservableObject
{
    public string ShownText => $"Devices shown in the list ({shownCount})";
    public string AllText => $"All devices in {network} ({allCount})";

    [ObservableProperty] private bool _shownOnly = shownCount != allCount;
    [ObservableProperty] private bool _activeOnly = true;
    [ObservableProperty] private bool _excludeThisPc = true;
    [ObservableProperty] private bool _excludePrinters;
    [ObservableProperty] private bool _excludeNetwork;
    [ObservableProperty] private bool _excludeUnknown;
    [ObservableProperty] private bool _writeHostnames;

    public bool AllDevices
    {
        get => !ShownOnly;
        set => ShownOnly = !value;
    }

    partial void OnShownOnlyChanged(bool value) => OnPropertyChanged(nameof(AllDevices));
}
