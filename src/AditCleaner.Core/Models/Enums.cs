namespace AditCleaner.Core.Models;

/// <summary>Risk levels, ordered. Colors in the UI: Safe=green, Low/Medium=yellow, High=orange, Critical=red.</summary>
public enum RiskLevel
{
    None = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}

/// <summary>Which detection method produced a finding. Used to decide how much trust to put in it.</summary>
public enum DetectionSource
{
    /// <summary>Exact SHA-256 match against the local signature database.</summary>
    Hash,
    /// <summary>Byte-pattern signature match (e.g. EICAR test string).</summary>
    ContentSignature,
    /// <summary>Static heuristic on file structure or name. Never sufficient on its own to call a file malware.</summary>
    Heuristic,
    /// <summary>Static script analysis rule.</summary>
    ScriptRule,
    /// <summary>Microsoft Defender (MpCmdRun) reported a threat.</summary>
    MicrosoftDefender,
    /// <summary>YARA rule match (requires an external YARA engine; see IYaraEngine).</summary>
    Yara,
}

public enum ThreatCategory
{
    Unknown,
    TestFile,
    Trojan,
    Worm,
    Ransomware,
    Spyware,
    Adware,
    Rootkit,
    Keylogger,
    Backdoor,
    Botnet,
    BrowserHijacker,
    PotentiallyUnwanted,
    MaliciousScript,
    Obfuscation,
    DownloadExecute,
    CredentialTheft,
    Persistence,
    ProcessInjection,
    DefenseEvasion,
    PrivilegeEscalation,
    Exfiltration,
    SuspiciousNetwork,
    Webshell,
    MasqueradingFile,
    PackedExecutable,
    SuspiciousDocument,
}

/// <summary>
/// Overall verdict for a scanned item. Separates "confirmed by a signature" from "has suspicious traits",
/// because a heuristic hit is not proof of malware.
/// </summary>
public enum Verdict
{
    Clean = 0,
    /// <summary>Some weak indicators; informational, user may review.</summary>
    Informational = 1,
    /// <summary>Multiple or strong heuristic indicators. Review recommended.</summary>
    Suspicious = 2,
    /// <summary>Matched a known-malware signature/hash or Microsoft Defender detection.</summary>
    Malicious = 3,
}

public enum ScanMode
{
    Quick,
    Full,
    Custom,
    Deep,
}

public enum ScanStatus
{
    NotStarted,
    Running,
    Completed,
    Cancelled,
    Failed,
}

public enum SkipReason
{
    AccessDenied,
    FileLocked,
    TooLarge,
    PathTooLong,
    IoError,
    EncryptedArchiveEntry,
    UnsupportedArchiveFormat,
    ArchiveLimitExceeded,
    CorruptedFile,
    ReparsePoint,
    BlockedBySecurityProduct,
    ExcludedByPolicy,
}

public enum UserAction
{
    None,
    Ignored,
    Quarantined,
    Restored,
    DeletedPermanently,
}
