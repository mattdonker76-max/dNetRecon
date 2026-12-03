using System.Diagnostics;
using System.Windows;
using Microsoft.Win32;
using NetRecon.App.ViewModels;
using NetRecon.App.Windows;

namespace NetRecon.App.Services;

/// <summary>
/// Everything the view model needs from the screen, behind an interface so
/// the view model holds no WPF types and stays testable.
/// </summary>
public interface IDialogs
{
    string? OpenFile(string title, string filter);
    string? SaveFile(string title, string filter, string defaultName);
    void Info(string title, string message);
    void Error(string title, string message);
    void OpenFolder(string path);

    /// <summary>Shows the edit screen; true when something was saved.</summary>
    bool EditDevice(EditDeviceViewModel vm);

    /// <summary>Shows the scan-target export options; true when the user chose Export.</summary>
    bool ExportTargets(ExportTargetsViewModel vm);

    void About();

    void CompareScans(CompareViewModel vm);

    void ApprovedDevices(ApprovedViewModel vm);

    /// <summary>Shows the export options; true when the user chose Export.</summary>
    bool Export(ExportViewModel vm);
}

public sealed class WpfDialogs : IDialogs
{
    private static Window Owner => Application.Current.MainWindow!;

    public string? OpenFile(string title, string filter)
    {
        var dlg = new OpenFileDialog { Title = title, Filter = filter, CheckFileExists = true };
        return dlg.ShowDialog(Owner) == true ? dlg.FileName : null;
    }

    public string? SaveFile(string title, string filter, string defaultName)
    {
        var dlg = new SaveFileDialog { Title = title, Filter = filter, FileName = defaultName, OverwritePrompt = true, AddExtension = true };
        return dlg.ShowDialog(Owner) == true ? dlg.FileName : null;
    }

    public void Info(string title, string message) =>
        MessageBox.Show(Owner, message, title, MessageBoxButton.OK, MessageBoxImage.Information);

    public void Error(string title, string message) =>
        MessageBox.Show(Owner, message, title, MessageBoxButton.OK, MessageBoxImage.Warning);

    public void OpenFolder(string path) =>
        Process.Start(new ProcessStartInfo("explorer.exe", $"\"{path}\"") { UseShellExecute = true });

    public bool EditDevice(EditDeviceViewModel vm)
    {
        var window = new EditDeviceWindow { Owner = Owner, DataContext = vm };
        vm.Closed += saved =>
        {
            window.DialogResult = saved;
        };
        return window.ShowDialog() == true;
    }

    public bool ExportTargets(ExportTargetsViewModel vm) =>
        new ExportTargetsWindow { Owner = Owner, DataContext = vm }.ShowDialog() == true;

    public void About() => new AboutWindow { Owner = Owner }.ShowDialog();

    public void CompareScans(CompareViewModel vm) => new CompareWindow { Owner = Owner, DataContext = vm }.ShowDialog();

    public void ApprovedDevices(ApprovedViewModel vm) => new ApprovedWindow { Owner = Owner, DataContext = vm }.ShowDialog();

    public bool Export(ExportViewModel vm) => new ExportWindow { Owner = Owner, DataContext = vm }.ShowDialog() == true;
}
