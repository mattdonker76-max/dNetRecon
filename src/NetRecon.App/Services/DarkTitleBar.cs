using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;

namespace NetRecon.App.Services;

/// <summary>
/// Matches a window's title bar to the dark theme (DWMWA_USE_IMMERSIVE_DARK_MODE,
/// Windows 10 20H1 and later; older builds ignore it harmlessly).
/// </summary>
internal static class DarkTitleBar
{
    private const int DwmUseImmersiveDarkMode = 20;

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);

    public static void Apply(Window window) =>
        window.SourceInitialized += (_, _) =>
        {
            var hwnd = new WindowInteropHelper(window).Handle;
            var enabled = 1;
            _ = DwmSetWindowAttribute(hwnd, DwmUseImmersiveDarkMode, ref enabled, sizeof(int));
        };

    /// <summary>Opens a web or mailto link in the user's default handler.</summary>
    public static void OpenLink(string url) =>
        System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(url) { UseShellExecute = true });
}
