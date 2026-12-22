using AditCleaner.Core.Models;

namespace AditCleaner.Core;

/// <summary>
/// Turns a list of findings into a verdict. Key principle: only signature/hash/Defender/YARA matches can make
/// a file "Malicious". Heuristics and script rules can at most make it "Suspicious", because a single
/// suspicious-looking line is common in legitimate admin scripts and installers.
/// </summary>
public static class RiskEvaluator
{
    public static int Weight(RiskLevel r) => r switch
    {
        RiskLevel.Low => 1,
        RiskLevel.Medium => 3,
        RiskLevel.High => 6,
        RiskLevel.Critical => 10,
        _ => 0,
    };

    /// <summary>Score with diminishing returns for repeated hits of the same rule.</summary>
    public static int Score(IEnumerable<Finding> findings) =>
        findings.GroupBy(f => f.RuleId).Sum(g => Weight(g.Max(f => f.Risk)) + Math.Min(g.Count() - 1, 2));

    public static bool IsConclusive(DetectionSource s) =>
        s is DetectionSource.Hash or DetectionSource.ContentSignature or DetectionSource.MicrosoftDefender or DetectionSource.Yara;

    /// <summary>
    /// A finding that proves a file is known-bad. YARA matches only count when the rule's own score is high
    /// (YARA Forge score ≥ 70 → High/Critical); lower-scored YARA rules are hunting rules and stay indicators.
    /// </summary>
    public static bool IsConclusive(Finding f) =>
        IsConclusive(f.Source) && (f.Source != DetectionSource.Yara || f.Risk >= RiskLevel.High);

    public static Verdict Verdict(IReadOnlyCollection<Finding> findings)
    {
        if (findings.Count == 0) return Models.Verdict.Clean;
        if (findings.Any(IsConclusive)) return Models.Verdict.Malicious;
        int score = Score(findings);
        bool anyCritical = findings.Any(f => f.Risk == RiskLevel.Critical);
        return score >= 6 || anyCritical ? Models.Verdict.Suspicious : Models.Verdict.Informational;
    }

    public static RiskLevel FileRisk(IReadOnlyCollection<Finding> findings)
    {
        if (findings.Count == 0) return RiskLevel.None;
        var max = findings.Max(f => f.Risk);
        // Several independent medium/high indicators together are worse than any one of them.
        int distinctCategories = findings.Where(f => f.Risk >= RiskLevel.Medium).Select(f => f.Category).Distinct().Count();
        if (distinctCategories >= 3 && max < RiskLevel.Critical) max++;
        return max;
    }

    public static void Apply(FileScanResult r)
    {
        r.Verdict = Verdict(r.Findings);
        r.Risk = FileRisk(r.Findings);
    }
}

/// <summary>
/// Device-level security score (0–100, higher is safer) for the dashboard. Every input is a real
/// measurement; unknown inputs are reported as unknown rather than assumed good.
/// </summary>
public static class SecurityScore
{
    public sealed record Inputs(
        bool? AntivirusActive,
        bool? RealTimeProtection,
        bool? FirewallAllProfilesOn,
        int? SignatureAgeDays,
        int OpenThreats,
        int SuspiciousScripts,
        int? DaysSinceLastScan,
        RiskLevel? LastAuditRisk = null);

    public sealed record Result(int Score, RiskLevel Level, IReadOnlyList<string> Reasons, int UnknownInputs);

    public static Result Compute(Inputs i)
    {
        int score = 100, unknown = 0;
        var reasons = new List<string>();

        void Check(bool? ok, int penalty, string reason)
        {
            if (ok is null) { unknown++; return; }
            if (ok == false) { score -= penalty; reasons.Add(reason); }
        }

        Check(i.AntivirusActive, 30, "Tidak ada antivirus aktif");
        Check(i.RealTimeProtection, 20, "Perlindungan real-time mati");
        Check(i.FirewallAllProfilesOn, 15, "Firewall mati pada satu atau lebih profil");

        if (i.SignatureAgeDays is null) unknown++;
        else if (i.SignatureAgeDays > 7) { score -= 10; reasons.Add($"Signature antivirus berumur {i.SignatureAgeDays} hari"); }

        if (i.OpenThreats > 0) { score -= Math.Min(40, 20 + 5 * i.OpenThreats); reasons.Add($"{i.OpenThreats} ancaman belum ditangani"); }
        if (i.SuspiciousScripts > 0) { score -= Math.Min(15, 5 * i.SuspiciousScripts); reasons.Add($"{i.SuspiciousScripts} script mencurigakan"); }

        if (i.DaysSinceLastScan is null) { score -= 5; reasons.Add("Belum pernah melakukan scan dengan Adit Cleaner"); }
        else if (i.DaysSinceLastScan > 14) { score -= 5; reasons.Add($"Scan terakhir {i.DaysSinceLastScan} hari lalu"); }

        if (i.LastAuditRisk is { } ar && ar >= RiskLevel.Medium)
        {
            score -= ar switch { RiskLevel.Medium => 5, RiskLevel.High => 15, _ => 25 };
            reasons.Add(ar >= RiskLevel.High ? "Audit keamanan terakhir menemukan indikator berisiko tinggi" : "Audit keamanan terakhir menemukan beberapa temuan");
        }

        score = Math.Clamp(score, 0, 100);
        var level = score switch
        {
            >= 85 => RiskLevel.None,
            >= 70 => RiskLevel.Low,
            >= 50 => RiskLevel.Medium,
            >= 30 => RiskLevel.High,
            _ => RiskLevel.Critical,
        };
        return new Result(score, level, reasons, unknown);
    }
}
