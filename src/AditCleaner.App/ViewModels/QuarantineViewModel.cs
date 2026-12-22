using System.Collections.ObjectModel;
using AditCleaner.App.Mvvm;
using AditCleaner.App.Services;
using AditCleaner.Core.Models;
using AditCleaner.Core.Quarantine;

namespace AditCleaner.App.ViewModels;

public sealed class QuarantineItem(QuarantineRecord record, bool signatureValid)
{
    public QuarantineRecord Record { get; } = record;
    public string FileName => Record.FileName;
    public string OriginalPath => Record.OriginalPath;
    public string Reason => Record.DetectionReason;
    public string? ThreatName => Record.ThreatName;
    public RiskLevel Risk => Record.Risk;
    public string Sha256 => Record.Sha256;
    public string When => Record.QuarantinedAt.ToString("dd MMM yyyy HH:mm");
    public long Size => Record.SizeBytes;
    public bool SignatureValid { get; } = signatureValid;
    public string Integrity => SignatureValid ? "Terverifikasi" : "RUSAK / dimodifikasi";
}

public sealed class QuarantineViewModel : PageViewModel
{
    private readonly AppServices _s;
    private QuarantineItem? _selected;

    public QuarantineViewModel(AppServices services)
    {
        _s = services;
        RefreshCommand = new AsyncRelayCommand(LoadAsync);
        RestoreCommand = new AsyncRelayCommand(RestoreAsync, () => Selected is { SignatureValid: true });
        DeleteCommand = new AsyncRelayCommand(DeleteAsync, () => Selected is not null);
        services.DataChanged += async (_, _) => { try { await LoadAsync(); } catch { } };
    }

    public override string Title => "Karantina";
    public ObservableCollection<QuarantineItem> Items { get; } = new();
    public QuarantineItem? Selected { get => _selected; set => Set(ref _selected, value); }
    public string Location => _s.Quarantine.Directory;
    public int Count => Items.Count;

    public AsyncRelayCommand RefreshCommand { get; }
    public AsyncRelayCommand RestoreCommand { get; }
    public AsyncRelayCommand DeleteCommand { get; }

    public override Task OnNavigatedToAsync() => LoadAsync();

    private async Task LoadAsync()
    {
        var records = await Task.Run(() => _s.Quarantine.List().Select(r => new QuarantineItem(r, _s.Quarantine.VerifyRecord(r))).ToList());
        Items.Clear();
        foreach (var r in records) Items.Add(r);
        OnPropertyChanged(nameof(Count));
    }

    private async Task RestoreAsync()
    {
        var item = Selected!;
        if (!Dialogs.Confirm($"Pulihkan file ini ke lokasi asalnya?\n\n{item.OriginalPath}\n\nFile ini dikarantina karena: {item.Reason}\nHanya pulihkan jika Anda yakin file ini aman.", "Pulihkan dari karantina"))
            return;
        try
        {
            string restoredTo = await Task.Run(() => _s.Quarantine.Restore(item.Record.Id));
            await _s.Store.UpsertQuarantineAsync(item.Record, "Restored");
            await _s.Store.AddAuditAsync("Restore", restoredTo, $"sha256={item.Sha256}");
            Dialogs.Info(restoredTo == item.OriginalPath
                ? $"File dipulihkan ke:\n{restoredTo}"
                : $"Lokasi asal sudah berisi file lain, jadi file dipulihkan sebagai:\n{restoredTo}");
            _s.NotifyDataChanged();
        }
        catch (QuarantineException ex) { Dialogs.Error(ex.Message); }
        catch (UnauthorizedAccessException) { Dialogs.Error("Akses ditolak saat memulihkan. Coba jalankan sebagai Administrator."); }
    }

    private async Task DeleteAsync()
    {
        var item = Selected!;
        if (!Dialogs.Confirm($"Hapus permanen item karantina ini?\n\n{item.OriginalPath}\n\nFile tidak dapat dipulihkan lagi.", "Hapus permanen"))
            return;
        await Task.Run(() => _s.Quarantine.DeletePermanently(item.Record.Id));
        await _s.Store.UpsertQuarantineAsync(item.Record, "Deleted");
        await _s.Store.AddAuditAsync("QuarantineDelete", item.OriginalPath, $"sha256={item.Sha256}");
        _s.NotifyDataChanged();
    }
}
