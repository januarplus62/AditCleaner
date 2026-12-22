using System.Globalization;
using AditCleaner.Core.Abstractions;
using AditCleaner.Core.Models;
using AditCleaner.Core.Settings;
using Microsoft.Data.Sqlite;

namespace AditCleaner.Data;

/// <summary>
/// SQLite persistence for scan history, detections, quarantine mirror, settings and audit trail.
/// One short-lived connection per operation (SQLite pools them), WAL mode for concurrent UI reads.
/// </summary>
public sealed class SqliteStore : IScanHistoryStore
{
    private const int SchemaVersion = 1;
    private readonly string _connectionString;
    private readonly IAppLogger _log;

    public string DatabasePath { get; }

    public SqliteStore(string databasePath, IAppLogger? log = null)
    {
        DatabasePath = databasePath;
        _log = log ?? NullLogger.Instance;
        Directory.CreateDirectory(Path.GetDirectoryName(databasePath)!);
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = databasePath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = true,
        }.ToString();
    }

    public async Task InitializeAsync(CancellationToken ct = default)
    {
        await using var c = await OpenAsync(ct);
        string schema;
        await using (var s = typeof(SqliteStore).Assembly.GetManifestResourceStream("AditCleaner.Data.Schema.sql")
                             ?? throw new InvalidOperationException("Schema resource missing"))
        using (var reader = new StreamReader(s))
            schema = await reader.ReadToEndAsync(ct);

        await using (var cmd = c.CreateCommand())
        {
            cmd.CommandText = schema;
            await cmd.ExecuteNonQueryAsync(ct);
        }
        await using (var cmd = c.CreateCommand())
        {
            cmd.CommandText = "SELECT COALESCE(MAX(version),0) FROM schema_info";
            var v = Convert.ToInt32(await cmd.ExecuteScalarAsync(ct), CultureInfo.InvariantCulture);
            if (v < SchemaVersion)
            {
                cmd.CommandText = "INSERT INTO schema_info(version, applied_at) VALUES ($v, $t)";
                cmd.Parameters.AddWithValue("$v", SchemaVersion);
                cmd.Parameters.AddWithValue("$t", Now());
                await cmd.ExecuteNonQueryAsync(ct);
            }
        }
    }

    // ---------------- Scan history ----------------

    public async Task SaveSessionAsync(ScanSession s, CancellationToken ct = default)
    {
        await using var c = await OpenAsync(ct);
        await using var tx = (SqliteTransaction)await c.BeginTransactionAsync(ct);

        await using (var cmd = Cmd(c, tx, """
            INSERT OR REPLACE INTO scan_sessions
              (id, mode, started_at, finished_at, status, files_inspected, bytes_inspected, files_skipped,
               threats_found, elevated, defender_used, coverage, error)
            VALUES ($id,$mode,$start,$end,$status,$fi,$bi,$fs,$tf,$el,$def,$cov,$err)
            """))
        {
            cmd.Parameters.AddWithValue("$id", s.Id.ToString());
            cmd.Parameters.AddWithValue("$mode", s.Mode.ToString());
            cmd.Parameters.AddWithValue("$start", s.StartedAt.ToString("O"));
            cmd.Parameters.AddWithValue("$end", (object?)s.FinishedAt?.ToString("O") ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$status", s.Status.ToString());
            cmd.Parameters.AddWithValue("$fi", s.FilesInspected);
            cmd.Parameters.AddWithValue("$bi", s.BytesInspected);
            cmd.Parameters.AddWithValue("$fs", s.Skipped.Count);
            cmd.Parameters.AddWithValue("$tf", s.ThreatCount);
            cmd.Parameters.AddWithValue("$el", s.RanWithoutElevation ? 0 : 1);
            cmd.Parameters.AddWithValue("$def", s.DefenderAvailable ? 1 : 0);
            cmd.Parameters.AddWithValue("$cov", s.CoverageStatement);
            cmd.Parameters.AddWithValue("$err", (object?)s.Error ?? DBNull.Value);
            await cmd.ExecuteNonQueryAsync(ct);
        }

        foreach (var d in s.Detections)
        {
            long detId;
            await using (var cmd = Cmd(c, tx, """
                INSERT INTO detections (session_id, path, container_path, sha256, size_bytes, verdict, risk, category,
                                        language, summary, second_opinion, detected_at, user_action)
                VALUES ($sid,$p,$cp,$sha,$size,$v,$r,$cat,$lang,$sum,$so,$at,$ua);
                SELECT last_insert_rowid();
                """))
            {
                cmd.Parameters.AddWithValue("$sid", s.Id.ToString());
                cmd.Parameters.AddWithValue("$p", d.Path);
                cmd.Parameters.AddWithValue("$cp", (object?)d.ContainerPath ?? DBNull.Value);
                cmd.Parameters.AddWithValue("$sha", (object?)d.Sha256 ?? DBNull.Value);
                cmd.Parameters.AddWithValue("$size", d.SizeBytes);
                cmd.Parameters.AddWithValue("$v", d.Verdict.ToString());
                cmd.Parameters.AddWithValue("$r", d.Risk.ToString());
                cmd.Parameters.AddWithValue("$cat", d.PrimaryCategory);
                cmd.Parameters.AddWithValue("$lang", (object?)d.DetectedLanguage ?? DBNull.Value);
                cmd.Parameters.AddWithValue("$sum", d.Summary);
                cmd.Parameters.AddWithValue("$so", (object?)d.SecondOpinion ?? DBNull.Value);
                cmd.Parameters.AddWithValue("$at", d.DetectedAt.ToString("O"));
                cmd.Parameters.AddWithValue("$ua", d.Action.ToString());
                detId = Convert.ToInt64(await cmd.ExecuteScalarAsync(ct), CultureInfo.InvariantCulture);
            }

            foreach (var f in d.Findings)
            {
                await using var cmd = Cmd(c, tx, """
                    INSERT INTO detection_findings (detection_id, rule_id, title, source, risk, category, line, excerpt)
                    VALUES ($d,$rid,$t,$src,$r,$cat,$line,$ex)
                    """);
                cmd.Parameters.AddWithValue("$d", detId);
                cmd.Parameters.AddWithValue("$rid", f.RuleId);
                cmd.Parameters.AddWithValue("$t", f.Title);
                cmd.Parameters.AddWithValue("$src", f.Source.ToString());
                cmd.Parameters.AddWithValue("$r", f.Risk.ToString());
                cmd.Parameters.AddWithValue("$cat", f.Category.ToString());
                cmd.Parameters.AddWithValue("$line", (object?)f.Line ?? DBNull.Value);
                cmd.Parameters.AddWithValue("$ex", (object?)f.Excerpt ?? DBNull.Value);
                await cmd.ExecuteNonQueryAsync(ct);
            }
        }

        // Keep at most 5,000 skipped rows per session; the count is stored on the session anyway.
        foreach (var sk in s.Skipped.Take(5000))
        {
            await using var cmd = Cmd(c, tx, "INSERT INTO skipped_items (session_id, path, reason, detail) VALUES ($s,$p,$r,$d)");
            cmd.Parameters.AddWithValue("$s", s.Id.ToString());
            cmd.Parameters.AddWithValue("$p", sk.Path);
            cmd.Parameters.AddWithValue("$r", sk.Reason.ToString());
            cmd.Parameters.AddWithValue("$d", (object?)sk.Detail ?? DBNull.Value);
            await cmd.ExecuteNonQueryAsync(ct);
        }

        await tx.CommitAsync(ct);
    }

    public async Task<DateTimeOffset?> GetLastScanTimeAsync(CancellationToken ct = default)
    {
        await using var c = await OpenAsync(ct);
        await using var cmd = Cmd(c, null, "SELECT MAX(finished_at) FROM scan_sessions WHERE status = 'Completed'");
        var v = await cmd.ExecuteScalarAsync(ct);
        return v is string s && DateTimeOffset.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var d) ? d : null;
    }

    public async Task<IReadOnlyList<ScanSessionSummary>> GetRecentSessionsAsync(int count, CancellationToken ct = default)
    {
        var list = new List<ScanSessionSummary>();
        await using var c = await OpenAsync(ct);
        await using var cmd = Cmd(c, null, """
            SELECT id, mode, started_at, finished_at, status, files_inspected, files_skipped, threats_found
            FROM scan_sessions ORDER BY started_at DESC LIMIT $n
            """);
        cmd.Parameters.AddWithValue("$n", count);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            var start = DateTimeOffset.Parse(r.GetString(2), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind);
            var end = r.IsDBNull(3) ? start : DateTimeOffset.Parse(r.GetString(3), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind);
            list.Add(new ScanSessionSummary(
                Guid.Parse(r.GetString(0)),
                Enum.Parse<ScanMode>(r.GetString(1)),
                start, end - start,
                Enum.Parse<ScanStatus>(r.GetString(4)),
                r.GetInt64(5), r.GetInt32(6), r.GetInt32(7)));
        }
        return list;
    }

    /// <summary>Suspicious/malicious detections the user has not acted on, counted once per unique file.</summary>
    public async Task<int> CountOpenThreatsAsync(CancellationToken ct = default) =>
        await ScalarIntAsync("""
            SELECT COUNT(DISTINCT COALESCE(sha256, path)) FROM detections
            WHERE verdict IN ('Suspicious','Malicious') AND user_action = 'None'
              AND session_id = (SELECT id FROM scan_sessions WHERE status='Completed' ORDER BY started_at DESC LIMIT 1)
            """, ct);

    public async Task<int> CountSuspiciousScriptsAsync(CancellationToken ct = default) =>
        await ScalarIntAsync("""
            SELECT COUNT(DISTINCT COALESCE(sha256, path)) FROM detections
            WHERE verdict IN ('Suspicious','Malicious') AND language IS NOT NULL AND user_action = 'None'
              AND session_id = (SELECT id FROM scan_sessions WHERE status='Completed' ORDER BY started_at DESC LIMIT 1)
            """, ct);

    public async Task UpdateDetectionActionAsync(Guid sessionId, string path, UserAction action, CancellationToken ct = default)
    {
        await using var c = await OpenAsync(ct);
        await using var cmd = Cmd(c, null, "UPDATE detections SET user_action = $a WHERE session_id = $s AND path = $p");
        cmd.Parameters.AddWithValue("$a", action.ToString());
        cmd.Parameters.AddWithValue("$s", sessionId.ToString());
        cmd.Parameters.AddWithValue("$p", path);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    /// <summary>Marks every open detection of this file (by path or hash) with the user's action.</summary>
    public async Task UpdateActionForFileAsync(string path, string? sha256, UserAction action, CancellationToken ct = default)
    {
        await using var c = await OpenAsync(ct);
        await using var cmd = Cmd(c, null, "UPDATE detections SET user_action = $a WHERE user_action = 'None' AND (path = $p OR ($h IS NOT NULL AND sha256 = $h))");
        cmd.Parameters.AddWithValue("$a", action.ToString());
        cmd.Parameters.AddWithValue("$p", path);
        cmd.Parameters.AddWithValue("$h", (object?)sha256 ?? DBNull.Value);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    // ---------------- Quarantine mirror ----------------

    public async Task UpsertQuarantineAsync(QuarantineRecord q, string state, CancellationToken ct = default)
    {
        await using var c = await OpenAsync(ct);
        await using var cmd = Cmd(c, null, """
            INSERT INTO quarantine_records (id, original_path, sha256, size_bytes, quarantined_at, reason, threat_name, risk, state, state_changed_at)
            VALUES ($id,$p,$sha,$size,$at,$reason,$tn,$risk,$state,$now)
            ON CONFLICT(id) DO UPDATE SET state = excluded.state, state_changed_at = excluded.state_changed_at
            """);
        cmd.Parameters.AddWithValue("$id", q.Id.ToString());
        cmd.Parameters.AddWithValue("$p", q.OriginalPath);
        cmd.Parameters.AddWithValue("$sha", q.Sha256);
        cmd.Parameters.AddWithValue("$size", q.SizeBytes);
        cmd.Parameters.AddWithValue("$at", q.QuarantinedAt.ToString("O"));
        cmd.Parameters.AddWithValue("$reason", q.DetectionReason);
        cmd.Parameters.AddWithValue("$tn", (object?)q.ThreatName ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$risk", q.Risk.ToString());
        cmd.Parameters.AddWithValue("$state", state);
        cmd.Parameters.AddWithValue("$now", Now());
        await cmd.ExecuteNonQueryAsync(ct);
    }

    // ---------------- Security audit ----------------

    /// <summary>Stores an audit run and its indicators (as security_alerts rows).</summary>
    public async Task SaveAuditAsync(AditCleaner.Core.Audit.AuditReport report, int days, CancellationToken ct = default)
    {
        await using var c = await OpenAsync(ct);
        await using var tx = (SqliteTransaction)await c.BeginTransactionAsync(ct);
        await using (var cmd = Cmd(c, tx, """
            INSERT INTO audit_runs (run_at, days, overall_risk, indicators, unreadable, duration_ms)
            VALUES ($at,$d,$r,$n,$u,$ms)
            """))
        {
            cmd.Parameters.AddWithValue("$at", report.StartedAt.ToString("O"));
            cmd.Parameters.AddWithValue("$d", days);
            cmd.Parameters.AddWithValue("$r", report.Overall.ToString());
            cmd.Parameters.AddWithValue("$n", report.Indicators.Count);
            cmd.Parameters.AddWithValue("$u", string.Join("; ", report.UnreadableSources));
            cmd.Parameters.AddWithValue("$ms", (long)report.Duration.TotalMilliseconds);
            await cmd.ExecuteNonQueryAsync(ct);
        }
        foreach (var i in report.Indicators)
        {
            await using var cmd = Cmd(c, tx, """
                INSERT INTO security_alerts (created_at, module, risk, title, evidence) VALUES ($at,$m,$r,$t,$e)
                """);
            cmd.Parameters.AddWithValue("$at", i.ObservedAt.ToString("O"));
            cmd.Parameters.AddWithValue("$m", i.Module);
            cmd.Parameters.AddWithValue("$r", i.Risk.ToString());
            cmd.Parameters.AddWithValue("$t", i.Title);
            cmd.Parameters.AddWithValue("$e", i.EvidenceText);
            await cmd.ExecuteNonQueryAsync(ct);
        }
        await tx.CommitAsync(ct);
    }

    public sealed record AuditRunSummary(DateTimeOffset RunAt, RiskLevel Overall, int Indicators);

    public async Task<AuditRunSummary?> GetLastAuditAsync(CancellationToken ct = default)
    {
        await using var c = await OpenAsync(ct);
        await using var cmd = Cmd(c, null, "SELECT run_at, overall_risk, indicators FROM audit_runs ORDER BY run_at DESC LIMIT 1");
        await using var r = await cmd.ExecuteReaderAsync(ct);
        if (!await r.ReadAsync(ct)) return null;
        return new AuditRunSummary(
            DateTimeOffset.Parse(r.GetString(0), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind),
            Enum.TryParse<RiskLevel>(r.GetString(1), out var risk) ? risk : RiskLevel.None,
            r.GetInt32(2));
    }

    // ---------------- Cleaning & software inventory ----------------

    public async Task SaveCleaningAsync(IEnumerable<(string Category, int Files, long Bytes)> rows, CancellationToken ct = default)
    {
        await using var c = await OpenAsync(ct);
        await using var tx = (SqliteTransaction)await c.BeginTransactionAsync(ct);
        foreach (var (cat, files, bytes) in rows)
        {
            await using var cmd = Cmd(c, tx, "INSERT INTO cleaning_history (cleaned_at, category, files_removed, bytes_recovered) VALUES ($at,$c,$f,$b)");
            cmd.Parameters.AddWithValue("$at", Now());
            cmd.Parameters.AddWithValue("$c", cat);
            cmd.Parameters.AddWithValue("$f", files);
            cmd.Parameters.AddWithValue("$b", bytes);
            await cmd.ExecuteNonQueryAsync(ct);
        }
        await tx.CommitAsync(ct);
    }

    public sealed record CleaningHistoryRow(DateTimeOffset At, string Category, int Files, long Bytes);

    public async Task<IReadOnlyList<CleaningHistoryRow>> GetCleaningHistoryAsync(int count, CancellationToken ct = default)
    {
        var list = new List<CleaningHistoryRow>();
        await using var c = await OpenAsync(ct);
        await using var cmd = Cmd(c, null, "SELECT cleaned_at, category, files_removed, bytes_recovered FROM cleaning_history ORDER BY cleaned_at DESC LIMIT $n");
        cmd.Parameters.AddWithValue("$n", count);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
            list.Add(new CleaningHistoryRow(DateTimeOffset.Parse(r.GetString(0), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind),
                r.GetString(1), r.GetInt32(2), r.GetInt64(3)));
        return list;
    }

    /// <summary>Replaces the stored software inventory snapshot.</summary>
    public async Task SaveSoftwareInventoryAsync(IEnumerable<AditCleaner.Core.Software.InstalledApp> apps, CancellationToken ct = default)
    {
        await using var c = await OpenAsync(ct);
        await using var tx = (SqliteTransaction)await c.BeginTransactionAsync(ct);
        await using (var del = Cmd(c, tx, "DELETE FROM software_inventory")) await del.ExecuteNonQueryAsync(ct);
        string now = Now();
        foreach (var a in apps)
        {
            await using var cmd = Cmd(c, tx, """
                INSERT INTO software_inventory (captured_at, name, publisher, version, install_date, install_dir, size_bytes, architecture, signed)
                VALUES ($at,$n,$p,$v,$d,$dir,$s,$arch,$sig)
                """);
            cmd.Parameters.AddWithValue("$at", now);
            cmd.Parameters.AddWithValue("$n", a.Name);
            cmd.Parameters.AddWithValue("$p", (object?)a.Publisher ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$v", (object?)a.Version ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$d", (object?)a.InstallDate?.ToString("yyyy-MM-dd") ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$dir", (object?)a.InstallLocation ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$s", (object?)a.SizeBytes ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$arch", a.Architecture);
            cmd.Parameters.AddWithValue("$sig", a.Signature switch
            {
                AditCleaner.Core.Audit.SignatureStatus.Signed or AditCleaner.Core.Audit.SignatureStatus.SystemCatalog => 1,
                AditCleaner.Core.Audit.SignatureStatus.Unknown => (object)DBNull.Value,
                _ => 0,
            });
            await cmd.ExecuteNonQueryAsync(ct);
        }
        await tx.CommitAsync(ct);
    }

    // ---------------- Last scan session (for reports) ----------------

    /// <summary>Rebuilds the most recent scan session, with detections, evidence and skipped items, from the database.</summary>
    public async Task<ScanSession?> LoadLastSessionAsync(CancellationToken ct = default)
    {
        await using var c = await OpenAsync(ct);
        ScanSession session;
        await using (var cmd = Cmd(c, null, """
            SELECT id, mode, started_at, finished_at, status, files_inspected, bytes_inspected, elevated, defender_used, error
            FROM scan_sessions ORDER BY started_at DESC LIMIT 1
            """))
        await using (var r = await cmd.ExecuteReaderAsync(ct))
        {
            if (!await r.ReadAsync(ct)) return null;
            session = new ScanSession
            {
                Id = Guid.Parse(r.GetString(0)),
                Mode = Enum.Parse<ScanMode>(r.GetString(1)),
                StartedAt = DateTimeOffset.Parse(r.GetString(2), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind),
            };
            session.FinishedAt = r.IsDBNull(3) ? null : DateTimeOffset.Parse(r.GetString(3), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind);
            session.Status = Enum.Parse<ScanStatus>(r.GetString(4));
            session.FilesInspected = r.GetInt64(5);
            session.BytesInspected = r.GetInt64(6);
            session.RanWithoutElevation = r.GetInt32(7) == 0;
            session.DefenderAvailable = r.GetInt32(8) == 1;
            session.Error = r.IsDBNull(9) ? null : r.GetString(9);
        }

        var byId = new Dictionary<long, FileScanResult>();
        await using (var cmd = Cmd(c, null, """
            SELECT id, path, container_path, sha256, size_bytes, verdict, risk, language, second_opinion, detected_at, user_action
            FROM detections WHERE session_id = $s
            """))
        {
            cmd.Parameters.AddWithValue("$s", session.Id.ToString());
            await using var r = await cmd.ExecuteReaderAsync(ct);
            while (await r.ReadAsync(ct))
            {
                var d = new FileScanResult
                {
                    Path = r.GetString(1),
                    ContainerPath = r.IsDBNull(2) ? null : r.GetString(2),
                    SizeBytes = r.IsDBNull(4) ? 0 : r.GetInt64(4),
                    DetectedAt = DateTimeOffset.Parse(r.GetString(9), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind),
                };
                d.Sha256 = r.IsDBNull(3) ? null : r.GetString(3);
                d.Verdict = Enum.Parse<Verdict>(r.GetString(5));
                d.Risk = Enum.Parse<RiskLevel>(r.GetString(6));
                d.DetectedLanguage = r.IsDBNull(7) ? null : r.GetString(7);
                d.SecondOpinion = r.IsDBNull(8) ? null : r.GetString(8);
                d.Action = Enum.TryParse<UserAction>(r.GetString(10), out var ua) ? ua : UserAction.None;
                byId[r.GetInt64(0)] = d;
                session.Detections.Add(d);
            }
        }

        await using (var cmd = Cmd(c, null, """
            SELECT f.detection_id, f.rule_id, f.title, f.source, f.risk, f.category, f.line, f.excerpt
            FROM detection_findings f JOIN detections d ON d.id = f.detection_id WHERE d.session_id = $s
            """))
        {
            cmd.Parameters.AddWithValue("$s", session.Id.ToString());
            await using var r = await cmd.ExecuteReaderAsync(ct);
            while (await r.ReadAsync(ct))
            {
                if (!byId.TryGetValue(r.GetInt64(0), out var d)) continue;
                d.Findings.Add(new Finding
                {
                    RuleId = r.GetString(1),
                    Title = r.GetString(2),
                    Explanation = r.GetString(2),
                    Source = Enum.Parse<DetectionSource>(r.GetString(3)),
                    Risk = Enum.Parse<RiskLevel>(r.GetString(4)),
                    Category = Enum.TryParse<ThreatCategory>(r.IsDBNull(5) ? "" : r.GetString(5), out var cat) ? cat : ThreatCategory.Unknown,
                    Line = r.IsDBNull(6) ? null : r.GetInt32(6),
                    Excerpt = r.IsDBNull(7) ? null : r.GetString(7),
                });
            }
        }

        await using (var cmd = Cmd(c, null, "SELECT path, reason, detail FROM skipped_items WHERE session_id = $s"))
        {
            cmd.Parameters.AddWithValue("$s", session.Id.ToString());
            await using var r = await cmd.ExecuteReaderAsync(ct);
            while (await r.ReadAsync(ct))
                session.Skipped.Add(new SkippedItem(r.GetString(0), Enum.TryParse<SkipReason>(r.GetString(1), out var sr) ? sr : SkipReason.IoError,
                    r.IsDBNull(2) ? null : r.GetString(2)));
        }
        return session;
    }

    // ---------------- Update history & notifications ----------------

    public async Task AddUpdateHistoryAsync(AditCleaner.Core.Updates.UpdateResult r, CancellationToken ct = default)
    {
        await using var c = await OpenAsync(ct);
        await using var cmd = Cmd(c, null, """
            INSERT INTO update_history (updated_at, component, from_version, to_version, sha256, verified, result)
            VALUES ($at,$c,$f,$t,$s,$v,$r)
            """);
        cmd.Parameters.AddWithValue("$at", Now());
        cmd.Parameters.AddWithValue("$c", r.SourceId);
        cmd.Parameters.AddWithValue("$f", (object?)r.FromVersion ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$t", r.ToVersion ?? "-");
        cmd.Parameters.AddWithValue("$s", (object?)r.Sha256 ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$v", r.ContentVerified ? 1 : 0);
        cmd.Parameters.AddWithValue("$r", $"{r.Status}: {r.Message}");
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public sealed record UpdateHistoryRow(DateTimeOffset At, string Component, string? From, string To, string? Sha256, bool Verified, string Result);

    public async Task<IReadOnlyList<UpdateHistoryRow>> GetUpdateHistoryAsync(int count, CancellationToken ct = default)
    {
        var list = new List<UpdateHistoryRow>();
        await using var c = await OpenAsync(ct);
        await using var cmd = Cmd(c, null, "SELECT updated_at, component, from_version, to_version, sha256, verified, result FROM update_history ORDER BY id DESC LIMIT $n");
        cmd.Parameters.AddWithValue("$n", count);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
            list.Add(new UpdateHistoryRow(DateTimeOffset.Parse(r.GetString(0), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind),
                r.GetString(1), r.IsDBNull(2) ? null : r.GetString(2), r.GetString(3), r.IsDBNull(4) ? null : r.GetString(4), r.GetInt32(5) == 1, r.GetString(6)));
        return list;
    }

    public sealed record NotificationRow(long Id, DateTimeOffset At, string Source, RiskLevel Risk, string Title, string? Body, bool IsRead);

    public async Task AddNotificationAsync(string source, RiskLevel risk, string title, string? body, CancellationToken ct = default)
    {
        await using var c = await OpenAsync(ct);
        await using var cmd = Cmd(c, null, "INSERT INTO notifications (created_at, source, risk, title, body) VALUES ($at,$s,$r,$t,$b)");
        cmd.Parameters.AddWithValue("$at", Now());
        cmd.Parameters.AddWithValue("$s", source);
        cmd.Parameters.AddWithValue("$r", risk.ToString());
        cmd.Parameters.AddWithValue("$t", title);
        cmd.Parameters.AddWithValue("$b", (object?)body ?? DBNull.Value);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<IReadOnlyList<NotificationRow>> GetNotificationsBySourceAsync(string source, int count, CancellationToken ct = default)
    {
        var list = new List<NotificationRow>();
        await using var c = await OpenAsync(ct);
        await using var cmd = Cmd(c, null, "SELECT id, created_at, source, risk, title, body, is_read FROM notifications WHERE source = $s ORDER BY id DESC LIMIT $n");
        cmd.Parameters.AddWithValue("$s", source);
        cmd.Parameters.AddWithValue("$n", count);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
            list.Add(new NotificationRow(r.GetInt64(0), DateTimeOffset.Parse(r.GetString(1), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind),
                r.GetString(2), Enum.TryParse<RiskLevel>(r.GetString(3), out var rk) ? rk : RiskLevel.None, r.GetString(4),
                r.IsDBNull(5) ? null : r.GetString(5), r.GetInt32(6) == 1));
        return list;
    }

    public async Task<IReadOnlyList<NotificationRow>> GetNotificationsAsync(bool unreadOnly, int count, CancellationToken ct = default)
    {
        var list = new List<NotificationRow>();
        await using var c = await OpenAsync(ct);
        await using var cmd = Cmd(c, null, $"SELECT id, created_at, source, risk, title, body, is_read FROM notifications {(unreadOnly ? "WHERE is_read = 0" : "")} ORDER BY id DESC LIMIT $n");
        cmd.Parameters.AddWithValue("$n", count);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
            list.Add(new NotificationRow(r.GetInt64(0), DateTimeOffset.Parse(r.GetString(1), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind),
                r.GetString(2), Enum.TryParse<RiskLevel>(r.GetString(3), out var rk) ? rk : RiskLevel.None, r.GetString(4),
                r.IsDBNull(5) ? null : r.GetString(5), r.GetInt32(6) == 1));
        return list;
    }

    public async Task MarkNotificationsReadAsync(CancellationToken ct = default)
    {
        await using var c = await OpenAsync(ct);
        await using var cmd = Cmd(c, null, "UPDATE notifications SET is_read = 1 WHERE is_read = 0");
        await cmd.ExecuteNonQueryAsync(ct);
    }

    // ---------------- Settings ----------------

    public async Task<AppSettings> LoadSettingsAsync(CancellationToken ct = default)
    {
        await using var c = await OpenAsync(ct);
        await using var cmd = Cmd(c, null, "SELECT value FROM app_settings WHERE key = 'settings'");
        return AppSettings.FromJson(await cmd.ExecuteScalarAsync(ct) as string);
    }

    public async Task SaveSettingsAsync(AppSettings settings, CancellationToken ct = default)
    {
        await using var c = await OpenAsync(ct);
        await using var cmd = Cmd(c, null, """
            INSERT INTO app_settings (key, value, updated_at) VALUES ('settings', $v, $t)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
            """);
        cmd.Parameters.AddWithValue("$v", settings.ToJson());
        cmd.Parameters.AddWithValue("$t", Now());
        await cmd.ExecuteNonQueryAsync(ct);
    }

    /// <summary>Reads one named value from app_settings (separate from the main settings JSON).</summary>
    public async Task<string?> GetValueAsync(string key, CancellationToken ct = default)
    {
        await using var c = await OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = Cmd(c, null, "SELECT value FROM app_settings WHERE key = $k");
        cmd.Parameters.AddWithValue("$k", key);
        return await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false) as string;
    }

    public async Task SetValueAsync(string key, string value, CancellationToken ct = default)
    {
        await using var c = await OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = Cmd(c, null, """
            INSERT INTO app_settings (key, value, updated_at) VALUES ($k, $v, $t)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
            """);
        cmd.Parameters.AddWithValue("$k", key);
        cmd.Parameters.AddWithValue("$v", value);
        cmd.Parameters.AddWithValue("$t", Now());
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    // ---------------- Audit ----------------

    public async Task AddAuditAsync(string action, string target, string? detail, CancellationToken ct = default)
    {
        try
        {
            await using var c = await OpenAsync(ct);
            await using var cmd = Cmd(c, null, "INSERT INTO audit_log (at, user_name, action, target, detail) VALUES ($at,$u,$a,$t,$d)");
            cmd.Parameters.AddWithValue("$at", Now());
            cmd.Parameters.AddWithValue("$u", Environment.UserName);
            cmd.Parameters.AddWithValue("$a", action);
            cmd.Parameters.AddWithValue("$t", target);
            cmd.Parameters.AddWithValue("$d", (object?)detail ?? DBNull.Value);
            await cmd.ExecuteNonQueryAsync(ct);
        }
        catch (Exception ex) { _log.Error("Audit write failed", ex, new { action, target }); }
    }

    // ---------------- Maintenance ----------------

    /// <summary>Runs PRAGMA integrity_check. Returns "ok" when healthy.</summary>
    public async Task<string> IntegrityCheckAsync(CancellationToken ct = default)
    {
        await using var c = await OpenAsync(ct);
        await using var cmd = Cmd(c, null, "PRAGMA integrity_check");
        return (await cmd.ExecuteScalarAsync(ct))?.ToString() ?? "unknown";
    }

    /// <summary>Online backup to a timestamped file using SQLite's backup API. Keeps the newest <paramref name="keep"/> backups.</summary>
    public async Task<string> BackupAsync(string backupDirectory, int keep = 5, CancellationToken ct = default)
    {
        Directory.CreateDirectory(backupDirectory);
        string target = Path.Combine(backupDirectory, $"aditcleaner-{DateTime.Now:yyyyMMdd-HHmmss}.db");
        await using (var src = await OpenAsync(ct))
        await using (var dst = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = target, Pooling = false }.ToString()))
        {
            await dst.OpenAsync(ct);
            src.BackupDatabase(dst);
        }
        foreach (var old in new DirectoryInfo(backupDirectory).GetFiles("aditcleaner-*.db")
                     .OrderByDescending(f => f.CreationTimeUtc).Skip(keep))
        {
            try { old.Delete(); } catch { }
        }
        return target;
    }

    /// <summary>Restores a backup: the current database is closed and replaced. Caller must restart the app.</summary>
    public void RestoreFromBackup(string backupFile)
    {
        SqliteConnection.ClearAllPools();
        File.Copy(backupFile, DatabasePath, overwrite: true);
        foreach (var ext in new[] { "-wal", "-shm" })
            if (File.Exists(DatabasePath + ext)) File.Delete(DatabasePath + ext);
    }

    // ---------------- helpers ----------------

    private async Task<SqliteConnection> OpenAsync(CancellationToken ct)
    {
        var c = new SqliteConnection(_connectionString);
        await c.OpenAsync(ct);
        return c;
    }

    private static SqliteCommand Cmd(SqliteConnection c, SqliteTransaction? tx, string sql)
    {
        var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        cmd.Transaction = tx;
        return cmd;
    }

    private async Task<int> ScalarIntAsync(string sql, CancellationToken ct)
    {
        await using var c = await OpenAsync(ct);
        await using var cmd = Cmd(c, null, sql);
        return Convert.ToInt32(await cmd.ExecuteScalarAsync(ct) ?? 0, CultureInfo.InvariantCulture);
    }

    // ---- Snapshots (v0.5): hardware readings, network baselines, system snapshots ----

    public sealed record SnapshotRow(long Id, DateTimeOffset At, string Json);

    /// <summary>Stores a snapshot and keeps only the newest <paramref name="keep"/> of that kind.</summary>
    public async Task AddSnapshotAsync(string kind, string json, int keep, CancellationToken ct = default)
    {
        await using var c = await OpenAsync(ct);
        await using (var cmd = Cmd(c, null, "INSERT INTO snapshots (kind, taken_at, json) VALUES ($k,$at,$j)"))
        {
            cmd.Parameters.AddWithValue("$k", kind);
            cmd.Parameters.AddWithValue("$at", Now());
            cmd.Parameters.AddWithValue("$j", json);
            await cmd.ExecuteNonQueryAsync(ct);
        }
        await using (var del = Cmd(c, null, "DELETE FROM snapshots WHERE kind = $k AND id NOT IN (SELECT id FROM snapshots WHERE kind = $k ORDER BY id DESC LIMIT $n)"))
        {
            del.Parameters.AddWithValue("$k", kind);
            del.Parameters.AddWithValue("$n", keep);
            await del.ExecuteNonQueryAsync(ct);
        }
    }

    /// <summary>Newest first.</summary>
    public async Task<IReadOnlyList<SnapshotRow>> GetSnapshotsAsync(string kind, int count, CancellationToken ct = default)
    {
        var list = new List<SnapshotRow>();
        await using var c = await OpenAsync(ct);
        await using var cmd = Cmd(c, null, "SELECT id, taken_at, json FROM snapshots WHERE kind = $k ORDER BY id DESC LIMIT $n");
        cmd.Parameters.AddWithValue("$k", kind);
        cmd.Parameters.AddWithValue("$n", count);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
            list.Add(new SnapshotRow(r.GetInt64(0), DateTimeOffset.Parse(r.GetString(1), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind), r.GetString(2)));
        return list;
    }

    private static string Now() => DateTimeOffset.Now.ToString("O");
}
