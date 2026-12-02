using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;

namespace NetRecon.App;

/// <summary>
/// The main window. View only: all behaviour lives in MainViewModel.
/// </summary>
public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        SourceInitialized += (_, _) => UseDarkTitleBar();
    }

    // DWMWA_USE_IMMERSIVE_DARK_MODE: matches the title bar to the dark theme
    // on Windows 10 20H1 and later; older builds ignore it harmlessly.
    private const int DwmUseImmersiveDarkMode = 20;

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);

    private void UseDarkTitleBar()
    {
        var hwnd = new WindowInteropHelper(this).Handle;
        var enabled = 1;
        _ = DwmSetWindowAttribute(hwnd, DwmUseImmersiveDarkMode, ref enabled, sizeof(int));
    }
}
