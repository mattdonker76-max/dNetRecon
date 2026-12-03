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
        var info = Application.GetResourceStream(new Uri("pack://application:,,,/Assets/Fonts/OFL.txt"));
        string licence;
        using (var reader = new StreamReader(info!.Stream))
            licence = reader.ReadToEnd();
        MessageBox.Show(this,
            "The dNetRecon wordmark is set in Tektur, used under the SIL Open Font License 1.1:\n\n" + licence,
            "Third-party notices", MessageBoxButton.OK, MessageBoxImage.None);
    }
}

/// <summary>Product facts shown in the About window and status bar.</summary>
public static class AppInfo
{
    /// <summary>Major.minor.patch from the assembly (the csproj Version).</summary>
    public static string Version { get; } =
        Assembly.GetExecutingAssembly().GetName().Version is { } v ? $"{v.Major}.{v.Minor}.{v.Build}" : "";

    public static string Footer => $"dNetRecon {Version}  ·  © 2026 Donker Cyber Works  ·  ";
}
