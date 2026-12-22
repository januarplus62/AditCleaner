namespace AditCleaner.Licensing;

/// <summary>License states shown to the customer and used to gate premium features.</summary>
public enum LicenseStatus
{
    /// <summary>Never activated on this device.</summary>
    PendingActivation,
    /// <summary>Valid and within subscription; premium features on.</summary>
    Active,
    /// <summary>Active but close to the subscription end date.</summary>
    ExpiringSoon,
    /// <summary>Subscription end date has passed.</summary>
    Expired,
    /// <summary>Administrator suspended the license (temporary).</summary>
    Suspended,
    /// <summary>License revoked (permanent) by the server.</summary>
    Revoked,
    /// <summary>Within the 72h offline window since the last successful validation; premium still on.</summary>
    OfflineGrace,
    /// <summary>Offline window elapsed (or clock rollback suspected); must validate online to restore premium.</summary>
    ValidationRequired,
}

public static class LicenseStatuses
{
    /// <summary>Whether premium features are allowed in this state. Basic/local functions always run.</summary>
    public static bool PremiumEnabled(this LicenseStatus s) =>
        s is LicenseStatus.Active or LicenseStatus.ExpiringSoon or LicenseStatus.OfflineGrace;

    public static string ToIndonesian(this LicenseStatus s) => s switch
    {
        LicenseStatus.PendingActivation => "Belum diaktivasi",
        LicenseStatus.Active => "Aktif",
        LicenseStatus.ExpiringSoon => "Akan segera berakhir",
        LicenseStatus.Expired => "Kedaluwarsa",
        LicenseStatus.Suspended => "Ditangguhkan",
        LicenseStatus.Revoked => "Dicabut",
        LicenseStatus.OfflineGrace => "Masa tenggang offline",
        LicenseStatus.ValidationRequired => "Perlu validasi online",
        _ => s.ToString(),
    };
}
