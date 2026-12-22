using System.Net;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using AditCleaner.Core.Reporting;
using QuestPDF.Fluent;
using QuestPDF.Helpers;
using QuestPDF.Infrastructure;

namespace AditCleaner.Reports;

public enum ReportFormat { Pdf, Html, Csv, Json }

public static class ReportWriter
{
    public static string Extension(ReportFormat f) => f switch
    {
        ReportFormat.Pdf => ".pdf",
        ReportFormat.Html => ".html",
        ReportFormat.Csv => ".csv",
        _ => ".json",
    };

    public static void Write(Report r, ReportFormat format, string path)
    {
        switch (format)
        {
            case ReportFormat.Pdf: PdfReportWriter.Write(r, path); break;
            case ReportFormat.Html: File.WriteAllText(path, HtmlReportWriter.Render(r), new UTF8Encoding(true)); break;
            case ReportFormat.Csv: File.WriteAllText(path, CsvReportWriter.Render(r), new UTF8Encoding(true)); break;
            default: File.WriteAllText(path, JsonReportWriter.Render(r), new UTF8Encoding(false)); break;
        }
    }

    public static string SuggestedFileName(Report r, ReportFormat f) =>
        $"AditCleaner_{r.Kind}_{r.GeneratedAt:yyyyMMdd_HHmmss}{Extension(f)}";
}

// ------------------------------------------------------------------------------------ HTML

public static class HtmlReportWriter
{
    private static string E(string? s) => WebUtility.HtmlEncode(s ?? "");

    /// <summary>Self-contained HTML (inline CSS, no scripts, no external resources).</summary>
    public static string Render(Report r)
    {
        var sb = new StringBuilder();
        sb.Append("<!DOCTYPE html><html lang=\"id\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">");
        sb.Append("<title>").Append(E(r.Title)).Append(" — ").Append(E(r.Application)).Append("</title><style>")
          .Append("body{font-family:'Segoe UI',system-ui,sans-serif;margin:0;background:#f4f6fa;color:#0f172a}")
          .Append("header{background:#0a0f1c;color:#e2e8f0;padding:28px 40px;border-bottom:3px solid #22d3ee}")
          .Append("header h1{margin:0;font-size:24px}header p{margin:6px 0 0;color:#22d3ee}")
          .Append("main{max-width:1100px;margin:24px auto;padding:0 24px}")
          .Append("section{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:18px 22px;margin-bottom:18px}")
          .Append("h2{font-size:17px;margin:0 0 12px;color:#0b1f44}table{border-collapse:collapse;width:100%;font-size:13px}")
          .Append("th{background:#0d1426;color:#e2e8f0;text-align:left;padding:7px 9px}td{border-bottom:1px solid #e5e7eb;padding:6px 9px;vertical-align:top;word-break:break-word}")
          .Append("tr:nth-child(even) td{background:#f8fafc}.kv td:first-child{width:220px;color:#475569;font-weight:600}")
          .Append("ul{margin:6px 0 0 18px}footer{color:#64748b;font-size:12px;text-align:center;margin:20px 0 40px}")
          .Append(".risk-Kritis,.risk-Critical{color:#b91c1c;font-weight:700}.risk-Tinggi,.risk-High{color:#c2410c;font-weight:700}.risk-Sedang,.risk-Medium{color:#a16207;font-weight:600}")
          .Append("</style></head><body>");
        sb.Append("<header><h1>").Append(E(r.Title)).Append("</h1><p>").Append(E(r.Application)).Append(" — Professional System Security &amp; Optimization</p></header><main>");

        sb.Append("<section><h2>Ringkasan</h2><table class=\"kv\">");
        foreach (var kv in r.Summary) sb.Append("<tr><td>").Append(E(kv.Key)).Append("</td><td>").Append(E(kv.Value)).Append("</td></tr>");
        sb.Append("</table></section>");

        if (r.Device.Count > 0)
        {
            sb.Append("<section><h2>Informasi perangkat</h2><table class=\"kv\">");
            foreach (var kv in r.Device) sb.Append("<tr><td>").Append(E(kv.Key)).Append("</td><td>").Append(E(kv.Value)).Append("</td></tr>");
            sb.Append("</table></section>");
        }

        foreach (var s in r.Sections)
        {
            sb.Append("<section><h2>").Append(E(s.Heading)).Append("</h2>");
            if (s.Text is not null) sb.Append("<p>").Append(E(s.Text)).Append("</p>");
            if (s.Bullets.Count > 0)
            {
                sb.Append("<ul>");
                foreach (var b in s.Bullets) sb.Append("<li>").Append(E(b)).Append("</li>");
                sb.Append("</ul>");
            }
            if (s.Table is { } t)
            {
                if (t.Rows.Count == 0) sb.Append("<p><em>Tidak ada data.</em></p>");
                else
                {
                    int riskCol = t.Columns.ToList().FindIndex(c => c is "Risiko" or "Risk");
                    sb.Append("<table><tr>");
                    foreach (var c in t.Columns) sb.Append("<th>").Append(E(c)).Append("</th>");
                    sb.Append("</tr>");
                    foreach (var row in t.Rows)
                    {
                        sb.Append("<tr>");
                        for (int i = 0; i < row.Count; i++)
                        {
                            if (i == riskCol) sb.Append("<td class=\"risk-").Append(E(row[i])).Append("\">");
                            else sb.Append("<td>");
                            sb.Append(E(row[i]).Replace("\n", "<br>")).Append("</td>");
                        }
                        sb.Append("</tr>");
                    }
                    sb.Append("</table>");
                }
            }
            sb.Append("</section>");
        }

        if (r.Recommendations.Count > 0)
        {
            sb.Append("<section><h2>Rekomendasi keamanan</h2><ul>");
            foreach (var rec in r.Recommendations) sb.Append("<li>").Append(E(rec)).Append("</li>");
            sb.Append("</ul></section>");
        }
        sb.Append("</main><footer>Dibuat oleh ").Append(E(r.Application)).Append(" pada ").Append(E(r.GeneratedAt.ToString("dd MMM yyyy HH:mm:ss")))
          .Append(". Pemeriksaan lokal tidak dapat menjamin sistem 100% bebas ancaman.</footer></body></html>");
        return sb.ToString();
    }
}

// ------------------------------------------------------------------------------------ CSV

public static class CsvReportWriter
{
    /// <summary>RFC 4180 quoting. Cells starting with = + - @ are prefixed with ' so spreadsheets do not run them as formulas.</summary>
    public static string Cell(string? v)
    {
        v ??= "";
        if (v.Length > 0 && v[0] is '=' or '+' or '-' or '@' or '\t' or '\r') v = "'" + v;
        return v.IndexOfAny([',', '"', '\n', '\r', ';']) >= 0 ? "\"" + v.Replace("\"", "\"\"") + "\"" : v;
    }

    public static string Render(Report r)
    {
        var sb = new StringBuilder();
        void Line(IEnumerable<string?> cells) => sb.Append(string.Join(",", cells.Select(Cell))).Append("\r\n");

        Line(["Bagian", "Kunci", "Nilai"]);
        foreach (var kv in r.Summary) Line(["Ringkasan", kv.Key, kv.Value]);
        foreach (var kv in r.Device) Line(["Perangkat", kv.Key, kv.Value]);
        foreach (var rec in r.Recommendations) Line(["Rekomendasi", "", rec]);

        foreach (var s in r.Sections)
        {
            if (s.Table is null) continue;
            sb.Append("\r\n");
            Line([s.Heading]);
            Line(s.Table.Columns);
            foreach (var row in s.Table.Rows) Line(row.Select(c => c.Replace("\n", " | ")));
        }
        return sb.ToString();
    }
}

// ------------------------------------------------------------------------------------ JSON

public static class JsonReportWriter
{
    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() },
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    public static string Render(Report r) => JsonSerializer.Serialize(new
    {
        r.Application,
        r.ApplicationVersion,
        r.Kind,
        r.Title,
        r.GeneratedAt,
        Summary = r.Summary.ToDictionary(k => k.Key, k => k.Value),
        Device = r.Device.ToDictionary(k => k.Key, k => k.Value),
        r.ActionsPerformed,
        r.Recommendations,
        Sections = r.Sections.Select(s => new
        {
            s.Heading,
            s.Text,
            Bullets = s.Bullets.Count == 0 ? null : s.Bullets,
            Rows = s.Table?.Rows.Select(row => s.Table.Columns.Zip(row).ToDictionary(p => p.First, p => p.Second)).ToList(),
        }),
    }, Options);
}

// ------------------------------------------------------------------------------------ PDF

public static class PdfReportWriter
{
    private static readonly string Navy = "#0A0F1C", Cyan = "#0891B2", Muted = "#64748B", Line = "#E2E8F0";

    static PdfReportWriter()
    {
        QuestPDF.Settings.License = LicenseType.Community;
    }

    public static void Write(Report r, string path) => Build(r).GeneratePdf(path);

    public static byte[] Render(Report r) => Build(r).GeneratePdf();

    private static Document Build(Report r) => Document.Create(doc =>
    {
        doc.Page(page =>
        {
            bool wide = r.Sections.Any(s => s.Table is { Columns.Count: > 6 });
            page.Size(wide ? PageSizes.A4.Landscape() : PageSizes.A4);
            page.Margin(1.6f, Unit.Centimetre);
            page.DefaultTextStyle(t => t.FontSize(9.5f).FontColor("#0F172A"));

            page.Header().PaddingBottom(10).Column(h =>
            {
                h.Item().Background(Navy).Padding(12).Column(c =>
                {
                    c.Item().Text(r.Title).FontSize(17).Bold().FontColor("#E2E8F0");
                    c.Item().Text($"{r.Application} {r.ApplicationVersion} — Professional System Security & Optimization").FontSize(9).FontColor("#22D3EE");
                });
            });

            page.Content().Column(col =>
            {
                col.Spacing(10);
                col.Item().Element(c => KeyValues(c, "Ringkasan", r.Summary));
                if (r.Device.Count > 0) col.Item().Element(c => KeyValues(c, "Informasi perangkat", r.Device));

                foreach (var s in r.Sections)
                {
                    col.Item().Column(sec =>
                    {
                        sec.Item().PaddingBottom(4).Text(s.Heading).FontSize(12).Bold().FontColor(Cyan);
                        if (s.Text is not null) sec.Item().PaddingBottom(4).Text(s.Text);
                        foreach (var b in s.Bullets) sec.Item().Text("• " + b);
                        if (s.Table is { } t)
                        {
                            if (t.Rows.Count == 0) sec.Item().Text("Tidak ada data.").Italic().FontColor(Muted);
                            else sec.Item().Element(c => Table(c, t));
                        }
                    });
                }

                if (r.Recommendations.Count > 0)
                    col.Item().Column(sec =>
                    {
                        sec.Item().PaddingBottom(4).Text("Rekomendasi keamanan").FontSize(12).Bold().FontColor(Cyan);
                        foreach (var rec in r.Recommendations) sec.Item().Text("• " + rec);
                    });
            });

            page.Footer().AlignCenter().Text(t =>
            {
                t.DefaultTextStyle(s => s.FontSize(8).FontColor(Muted));
                t.Span($"{r.Application} • {r.GeneratedAt:dd MMM yyyy HH:mm} • halaman ");
                t.CurrentPageNumber();
                t.Span(" / ");
                t.TotalPages();
            });
        });
    });

    private static void KeyValues(IContainer c, string title, IReadOnlyList<KeyValuePair<string, string>> kv) => c.Column(col =>
    {
        col.Item().PaddingBottom(4).Text(title).FontSize(12).Bold().FontColor(Cyan);
        col.Item().Table(t =>
        {
            t.ColumnsDefinition(d => { d.ConstantColumn(150); d.RelativeColumn(); });
            foreach (var (k, v) in kv)
            {
                t.Cell().BorderBottom(0.5f).BorderColor(Line).PaddingVertical(3).Text(k).SemiBold().FontColor(Muted);
                t.Cell().BorderBottom(0.5f).BorderColor(Line).PaddingVertical(3).Text(v);
            }
        });
    });

    private static void Table(IContainer c, ReportTable table) => c.Table(t =>
    {
        int riskCol = table.Columns.ToList().FindIndex(x => x is "Risiko" or "Risk");
        t.ColumnsDefinition(d =>
        {
            for (int i = 0; i < table.Columns.Count; i++)
            {
                if (i == riskCol) d.ConstantColumn(52);
                else d.RelativeColumn();
            }
        });
        t.Header(h =>
        {
            foreach (var col in table.Columns)
                h.Cell().Background(Navy).Padding(4).Text(col).FontColor("#E2E8F0").FontSize(8.5f).Bold();
        });
        int n = 0;
        foreach (var row in table.Rows)
        {
            string bg = n++ % 2 == 0 ? "#FFFFFF" : "#F8FAFC";
            for (int i = 0; i < table.Columns.Count; i++)
            {
                string v = i < row.Count ? row[i] : "";
                var text = t.Cell().Background(bg).BorderBottom(0.5f).BorderColor(Line).Padding(3).Text(v).FontSize(8.5f);
                if (i == riskCol) text.Bold().FontColor(v switch
                {
                    "Kritis" or "Critical" => "#B91C1C",
                    "Tinggi" or "High" => "#C2410C",
                    "Sedang" or "Medium" => "#A16207",
                    _ => "#0F172A",
                });
            }
        }
    });
}
