using AditCleaner.App.Mvvm;
using AditCleaner.App.Services;
using AditCleaner.Licensing;

namespace AditCleaner.App.ViewModels;

public sealed class LicenseViewModel : PageViewModel
{
    private readonly AppServices _s;
    private string? _email, _licenseIdInput;
    private string _message = "";
    private bool _busy;
    private LicenseEvaluation _eval;

    public LicenseViewModel(AppServices services)
    {
        _s = services;
        _email = Manager.Email;
        _licenseIdInput = Manager.LicenseId;
        _eval = Manager.Evaluate();
        ActivateCommand = new AsyncRelayCommand(ActivateAsync, () => !IsBusy);
        ValidateCommand = new AsyncRelayCommand(ValidateAsync, () => !IsBusy);
        DeactivateCommand = new AsyncRelayCommand(DeactivateAsync, () => !IsBusy && Manager.LicenseId is not null);
        ReplacementCommand = new AsyncRelayCommand(ReplacementAsync, () => !IsBusy);
        SignOutCommand = new AsyncRelayCommand(SignOutAsync, () => !IsBusy);
    }

    private LicenseManager Manager => _s.License.Manager;

    public override string Title => "Lisensi";

    public string? Email { get => _email; set => Set(ref _email, value); }
    public string? LicenseIdInput { get => _licenseIdInput; set => Set(ref _licenseIdInput, value); }
    public string Message { get => _message; private set => Set(ref _message, value); }
    public bool IsBusy { get => _busy; private set => Set(ref _busy, value); }

    public bool LoggedIn => Manager.LoggedIn;
    public bool KeysConfigured => Manager.KeysConfigured;
    public bool Enforced => _s.License.Enforced;
    public string HardwareId => Manager.HardwareId;
    public string PlanText => _eval.Token is { } t ? (t.PlanCode == "VVIP" ? "VVIP" : "Professional") : "-";
    public string StatusText => _eval.Status.ToIndonesian();
    public bool PremiumOn => _eval.PremiumEnabled;
    public string RemainingText => _eval.Token is null ? "-"
        : _eval.Status == LicenseStatus.Expired ? "Kedaluwarsa"
        : $"{_eval.RemainingDays} hari tersisa (berakhir {_eval.ExpiresAt:dd MMM yyyy})";
    public string FeaturesText => _eval.Features.Count == 0 ? "-" : string.Join(", ", _eval.Features);
    public string SetupNote => KeysConfigured ? "" :
        "Build ini belum menanam kunci publik server, jadi lisensi belum diberlakukan. Jalankan tools/AditCleaner.KeyGen di server, lalu tanam kunci publiknya di AditCleaner.Licensing/TrustedKeys.cs dan build ulang.";

    public AsyncRelayCommand ActivateCommand { get; }
    public AsyncRelayCommand ValidateCommand { get; }
    public AsyncRelayCommand DeactivateCommand { get; }
    public AsyncRelayCommand ReplacementCommand { get; }
    public AsyncRelayCommand SignOutCommand { get; }

    public override Task OnNavigatedToAsync()
    {
        Refresh();
        return Task.CompletedTask;
    }

    private async Task SignOutAsync()
    {
        if (Manager.IsPremium && !Dialogs.Confirm("Keluar dari akun?\n\nTanpa akun, lisensi tidak bisa divalidasi otomatis dan fitur premium berhenti paling lama 72 jam setelah validasi terakhir.", "Keluar", warning: false)) return;
        await RunAsync(async () => { await Manager.SignOutAsync(); Message = "Keluar dari akun."; });
    }

    /// <summary>Called from the view's code-behind with the PasswordBox value (never stored in the VM).</summary>
    public Task LoginAsync(string password) => SignInAsync(password, register: false);

    public Task RegisterAsync(string password) => SignInAsync(password, register: true);

    private async Task SignInAsync(string password, bool register)
    {
        if (IsBusy) return;
        if (string.IsNullOrWhiteSpace(Email) || string.IsNullOrEmpty(password)) { Message = "Isi email dan kata sandi."; return; }
        await RunAsync(async () =>
        {
            var r = register ? await Manager.RegisterAsync(Email!.Trim(), password) : await Manager.LoginAsync(Email!.Trim(), password);
            Message = r.Message;
        });
    }

    private async Task ActivateAsync()
    {
        if (string.IsNullOrWhiteSpace(LicenseIdInput)) { Message = "Masukkan ID lisensi."; return; }
        await RunAsync(async () =>
        {
            var r = await Manager.ActivateAsync(LicenseIdInput!, Environment.MachineName);
            Message = r.Message;
            if (!r.Ok && r.Message.Contains("perangkat lain", StringComparison.OrdinalIgnoreCase)
                && Dialogs.Confirm(r.Message + "\n\nKirim permintaan penggantian perangkat ke admin?", "Penggantian perangkat", warning: false))
            {
                var rr = await Manager.RequestReplacementAsync(LicenseIdInput!, Environment.MachineName);
                Message = rr.Message;
            }
        });
    }

    private async Task ValidateAsync() => await RunAsync(async () => Message = (await Manager.ValidateAsync()).Message);

    private async Task DeactivateAsync()
    {
        if (!Dialogs.Confirm("Lepaskan lisensi dari perangkat ini? Anda bisa mengaktifkannya lagi nanti atau di perangkat lain.", "Lepaskan lisensi", warning: false)) return;
        await RunAsync(async () => Message = await Manager.DeactivateAsync() ? "Lisensi dilepaskan dari perangkat ini." : "Gagal melepaskan lisensi.");
    }

    private async Task ReplacementAsync()
    {
        if (string.IsNullOrWhiteSpace(LicenseIdInput)) { Message = "Masukkan ID lisensi."; return; }
        await RunAsync(async () => Message = (await Manager.RequestReplacementAsync(LicenseIdInput!, Environment.MachineName)).Message);
    }

    private async Task RunAsync(Func<Task> action)
    {
        IsBusy = true;
        try { await action(); }
        finally { IsBusy = false; Refresh(); }
    }

    private void Refresh(string? message = null)
    {
        _eval = Manager.Evaluate();
        if (message is not null) Message = message;
        foreach (var p in new[] { nameof(LoggedIn), nameof(Enforced), nameof(KeysConfigured), nameof(PlanText), nameof(StatusText),
            nameof(PremiumOn), nameof(RemainingText), nameof(FeaturesText), nameof(SetupNote), nameof(HardwareId) })
            OnPropertyChanged(p);
        _s.NotifyDataChanged();
    }
}
