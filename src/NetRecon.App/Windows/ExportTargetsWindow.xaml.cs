using System.Windows;
using NetRecon.App.Services;

namespace NetRecon.App.Windows;

public partial class ExportTargetsWindow : Window
{
    public ExportTargetsWindow()
    {
        InitializeComponent();
        DarkTitleBar.Apply(this);
    }

    private void OnExport(object sender, RoutedEventArgs e) => DialogResult = true;
}
