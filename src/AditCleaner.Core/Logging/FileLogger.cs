using System.Text.Json;
using AditCleaner.Core.Abstractions;

namespace AditCleaner.Core.Logging;

/// <summary>
/// Structured JSON-lines logger with size-based rotation (keeps the newest N files).
/// Thread-safe; failures to write a log line never crash the application.
/// </summary>
public sealed class FileLogger : IAppLogger, IDisposable
{
    private readonly string _path;
    private readonly long _maxBytes;
    private readonly int _keep;
    private readonly object _lock = new();
    private StreamWriter? _writer;

    public string LogPath => _path;

    public FileLogger(string directory, string baseName = "adit-cleaner", long maxBytes = 5 * 1024 * 1024, int keep = 5)
    {
        Directory.CreateDirectory(directory);
        _path = Path.Combine(directory, baseName + ".log");
        _maxBytes = maxBytes;
        _keep = keep;
    }

    public void Info(string message, object? data = null) => Write("INFO", message, data, null);
    public void Warn(string message, object? data = null) => Write("WARN", message, data, null);
    public void Error(string message, Exception? ex = null, object? data = null) => Write("ERROR", message, data, ex);

    private void Write(string level, string message, object? data, Exception? ex)
    {
        try
        {
            var line = JsonSerializer.Serialize(new
            {
                ts = DateTimeOffset.Now.ToString("O"),
                level,
                msg = message,
                data,
                error = ex?.ToString(),
                thread = Environment.CurrentManagedThreadId,
            });
            lock (_lock)
            {
                RotateIfNeeded();
                _writer ??= new StreamWriter(new FileStream(_path, FileMode.Append, FileAccess.Write, FileShare.Read)) { AutoFlush = true };
                _writer.WriteLine(line);
            }
        }
        catch { /* logging must never take the app down */ }
    }

    private void RotateIfNeeded()
    {
        var fi = new FileInfo(_path);
        if (!fi.Exists || fi.Length < _maxBytes) return;
        _writer?.Dispose();
        _writer = null;
        for (int i = _keep - 1; i >= 1; i--)
        {
            string src = $"{_path}.{i}", dst = $"{_path}.{i + 1}";
            if (File.Exists(src)) File.Move(src, dst, overwrite: true);
        }
        File.Move(_path, _path + ".1", overwrite: true);
        string oldest = $"{_path}.{_keep + 1}";
        if (File.Exists(oldest)) File.Delete(oldest);
    }

    public void Dispose()
    {
        lock (_lock) { _writer?.Dispose(); _writer = null; }
    }
}
