using AditCleaner.Core.Abstractions;
using AditCleaner.Core.Models;
using AditCleaner.Core.Scripts;

namespace AditCleaner.Core.Detection;

/// <summary>Builds the standard detector set.</summary>
public static class DetectionPipeline
{
    public static IReadOnlyList<IFileDetector> CreateDefault(SignatureDatabase signatures, IYaraEngine? yara = null, HashFeedDetector? hashFeed = null)
    {
        var scripts = new ScriptAnalyzer();
        var list = new List<IFileDetector>
        {
            new SignatureDetector(signatures),
            new HeuristicDetector(scripts),
            scripts,
        };
        if (hashFeed is not null) list.Add(hashFeed);
        // A switchable engine is always added: it reports nothing until rules are loaded.
        if (yara is SwitchableYaraEngine || yara is { IsAvailable: true }) list.Add(yara);
        return list;
    }
}

/// <summary>
/// Placeholder that honestly reports YARA as unavailable. Replace with a libyara-backed implementation
/// (see docs/DEVELOPER.md, "YARA integration") — the engine picks it up automatically when IsAvailable is true.
/// </summary>
public sealed class UnavailableYaraEngine : IYaraEngine
{
    public string Name => "YARA (tidak terpasang)";
    public bool IsAvailable => false;
    public int LoadedRuleCount => 0;
    public IEnumerable<Finding> Inspect(FileContext context) => [];
}
