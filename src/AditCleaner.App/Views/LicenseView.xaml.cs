using System.Windows.Controls;
using AditCleaner.App.ViewModels;

namespace AditCleaner.App.Views;

public partial class LicenseView : UserControl
{
    public LicenseView() => InitializeComponent();

    private async void LoginButton_Click(object sender, System.Windows.RoutedEventArgs e)
    {
        if (DataContext is LicenseViewModel vm)
        {
            await vm.LoginAsync(PasswordBox.Password);
            PasswordBox.Clear();   // never keep the password around
        }
    }
}
