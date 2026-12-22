using System.Windows.Controls;
using AditCleaner.App.ViewModels;

namespace AditCleaner.App.Views;

public partial class LicenseView : UserControl
{
    public LicenseView() => InitializeComponent();

    private async void LoginButton_Click(object sender, System.Windows.RoutedEventArgs e) => await SubmitAsync(register: false);

    private async void RegisterButton_Click(object sender, System.Windows.RoutedEventArgs e) => await SubmitAsync(register: true);

    private async Task SubmitAsync(bool register)
    {
        if (DataContext is not LicenseViewModel vm) return;
        string password = PasswordBox.Password;
        await (register ? vm.RegisterAsync(password) : vm.LoginAsync(password));
        PasswordBox.Clear();   // never keep the password around
    }
}
