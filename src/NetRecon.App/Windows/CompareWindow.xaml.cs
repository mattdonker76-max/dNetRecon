using System.Windows;
using NetRecon.App.Services;

namespace NetRecon.App.Windows;

public partial class CompareWindow : Window
{
    public CompareWindow()
    {
        InitializeComponent();
        DarkTitleBar.Apply(this);
    }

    private void OnClose(object sender, RoutedEventArgs e) => Close();
}
