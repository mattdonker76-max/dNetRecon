using System.Windows;
using System.Windows.Input;
using NetRecon.App.Services;
using NetRecon.App.ViewModels;

namespace NetRecon.App;

/// <summary>
/// The main window. View only: all behaviour lives in MainViewModel.
/// </summary>
public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        DarkTitleBar.Apply(this);
    }

    private void OnDeviceDoubleClick(object sender, MouseButtonEventArgs e)
    {
        // Only a double-click on a row edits; a double-click on a header sorts.
        if (e.OriginalSource is DependencyObject source && FindRow(source) && DataContext is MainViewModel vm
            && vm.EditDeviceCommand.CanExecute(null))
            vm.EditDeviceCommand.Execute(null);
    }

    private static bool FindRow(DependencyObject? d)
    {
        while (d is not null)
        {
            if (d is System.Windows.Controls.DataGridRow)
                return true;
            d = System.Windows.Media.VisualTreeHelper.GetParent(d);
        }
        return false;
    }

    private void OnWebsite(object sender, RoutedEventArgs e) => DarkTitleBar.OpenLink("https://donkercw.com");
}
