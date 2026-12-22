namespace AditCleaner.Licensing;

/// <summary>The two sellable plans. Prices/durations here are defaults; the server treats the
/// database (admin-configurable) as authoritative and never trusts values sent by the client.</summary>
public enum SubscriptionPlan
{
    Professional,
    Vvip,
}

/// <summary>Named premium capabilities the desktop client gates on. Kept as stable string ids in tokens.</summary>
public static class Features
{
    public const string RealtimeProtection = "realtime_protection";
    public const string ScheduledTasks = "scheduled_tasks";
    public const string UpdateCenter = "update_center";
    public const string HardwareHealth = "hardware_health";
    public const string InterceptionDetection = "interception_detection";
    public const string SystemChanges = "system_changes";
    public const string PriorityRules = "priority_rules";          // VVIP: faster/extended rule feeds
    public const string PrioritySupport = "priority_support";      // VVIP
}

public sealed record PlanDefinition(
    SubscriptionPlan Plan,
    string Code,
    string DisplayName,
    long SalePriceIdr,
    long OriginalPriceIdr,
    int DurationDays,
    int DeviceLimit,
    IReadOnlyList<string> Features);

/// <summary>Default plan catalog. The backend loads overrides from the database at runtime;
/// these constants are the seed values and the single place the defaults are written down.</summary>
public static class PlanCatalog
{
    public static readonly PlanDefinition Professional = new(
        SubscriptionPlan.Professional, "PRO", "Professional",
        SalePriceIdr: 150_000, OriginalPriceIdr: 250_000, DurationDays: 30, DeviceLimit: 1,
        Features:
        [
            Features.RealtimeProtection, Features.ScheduledTasks, Features.UpdateCenter,
            Features.HardwareHealth, Features.InterceptionDetection, Features.SystemChanges,
        ]);

    public static readonly PlanDefinition Vvip = new(
        SubscriptionPlan.Vvip, "VVIP", "VVIP",
        SalePriceIdr: 1_250_000, OriginalPriceIdr: 2_500_000, DurationDays: 365, DeviceLimit: 1,
        // VVIP includes everything Professional has, plus its own extras.
        Features: [.. Professional.Features, Features.PriorityRules, Features.PrioritySupport]);

    public static IReadOnlyList<PlanDefinition> All => [Professional, Vvip];

    public static PlanDefinition Get(SubscriptionPlan plan) => plan switch
    {
        SubscriptionPlan.Professional => Professional,
        SubscriptionPlan.Vvip => Vvip,
        _ => throw new ArgumentOutOfRangeException(nameof(plan)),
    };

    public static bool TryParseCode(string? code, out SubscriptionPlan plan)
    {
        switch (code?.Trim().ToUpperInvariant())
        {
            case "PRO": case "PROFESSIONAL": plan = SubscriptionPlan.Professional; return true;
            case "VVIP": plan = SubscriptionPlan.Vvip; return true;
            default: plan = default; return false;
        }
    }
}
