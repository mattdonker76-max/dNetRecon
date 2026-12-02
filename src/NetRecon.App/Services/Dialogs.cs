using System.Diagnostics;
using System.Windows;
using Microsoft.Win32;

namespace NetRecon.App.Services;

/// <summary>
/// Everything the view model needs from the screen, behind an interface so
/// the view model holds no WPF types and stays testable.
/// </summary>
public interface IDialogs
{
    string? OpenFile(string title, string filter);
    void Info(string title, string message);
    void Error(string title, string message);
    void OpenFolder(string path);
}

public sealed class WpfDialogs : IDialogs
{
    public string? OpenFile(string title, string filter)
    {
        var dlg = new OpenFileDialog { Title = title, Filter = filter, CheckFileExists = true };
        return dlg.ShowDialog(Application.Current.MainWindow) == true ? dlg.FileName : null;
    }

    public void Info(string title, string message) =>
        MessageBox.Show(Application.Current.MainWindow!, message, title, MessageBoxButton.OK, MessageBoxImage.Information);

    public void Error(string title, string message) =>
        MessageBox.Show(Application.Current.MainWindow!, message, title, MessageBoxButton.OK, MessageBoxImage.Warning);

    public void OpenFolder(string path) =>
        Process.Start(new ProcessStartInfo("explorer.exe", $"\"{path}\"") { UseShellExecute = true });
}
