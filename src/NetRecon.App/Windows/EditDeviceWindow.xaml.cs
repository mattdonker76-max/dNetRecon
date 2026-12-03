using System.Windows;
using NetRecon.App.Services;

namespace NetRecon.App.Windows;

public partial class EditDeviceWindow : Window
{
    public EditDeviceWindow()
    {
        InitializeComponent();
        DarkTitleBar.Apply(this);
    }
}
