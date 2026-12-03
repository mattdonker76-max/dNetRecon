using System.Windows;
using NetRecon.App.Services;

namespace NetRecon.App.Windows;

public partial class ExportWindow : Window
{
    public ExportWindow()
    {
        InitializeComponent();
        DarkTitleBar.Apply(this);
    }

    private void OnExport(object sender, RoutedEventArgs e) => DialogResult = true;
}
