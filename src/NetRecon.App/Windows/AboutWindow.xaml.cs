using System.IO;
using System.Reflection;
using System.Windows;
using System.Windows.Controls;
using NetRecon.App.Services;

namespace NetRecon.App.Windows;

public partial class AboutWindow : Window
{
    public AboutWindow()
    {
        InitializeComponent();
        DarkTitleBar.Apply(this);
        VersionText.Text = $"Version {AppInfo.Version}  ·  Network discovery and device correlation";
    }

    private void OnLink(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string url })
            DarkTitleBar.OpenLink(url);
    }

    private void OnNotices(object sender, RoutedEventArgs e)
    {
        // The notices are long (full MIT, Apache-2.0 and OFL texts), so they open in
        // Notepad from a temporary copy rather than in a message box.
        var text = ReadResource("Assets/ThirdPartyNotices.txt")
            + "\r\n\r\n## SIL Open Font License 1.1 (Tektur)\r\n\r\n" + ReadResource("Assets/Fonts/OFL.txt");
        var path = Path.Combine(Path.GetTempPath(), "dScout-third-party-notices.txt");
        File.WriteAllText(path, text);
        System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("notepad.exe", $"\"{path}\"") { UseShellExecute = true });
    }

    private static string ReadResource(string path)
    {
        var info = Application.GetResourceStream(new Uri($"pack://application:,,,/{path}"));
        using var reader = new StreamReader(info!.Stream);
        return reader.ReadToEnd();
    }
}

/// <summary>Product facts shown in the About window and status bar.</summary>
public static class AppInfo
{
    /// <summary>Major.minor.patch from the assembly (the csproj Version).</summary>
    public static string Version { get; } =
        Assembly.GetExecutingAssembly().GetName().Version is { } v ? $"{v.Major}.{v.Minor}.{v.Build}" : "";

    public static string Footer => $"dScout {Version}  ·  © 2026 Donker Cyber Works  ·  ";
}
