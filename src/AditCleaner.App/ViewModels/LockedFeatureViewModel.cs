using AditCleaner.App.Mvvm;
using AditCleaner.App.Services;

namespace AditCleaner.App.ViewModels;

/// <summary>Shown instead of a premium page when the current license does not cover it.</summary>
public sealed class LockedFeatureViewModel(string feature, string licenseStatus, Action openLicense) : PageViewModel
{
    public override string Title => feature;
    public string Message { get; } = LicenseGate.LockedMessage(feature);
    public string LicenseStatus { get; } = "Status lisensi: " + licenseStatus;
    public RelayCommand OpenLicenseCommand { get; } = new(openLicense);
}
