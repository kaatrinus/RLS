using System.Text.Json;
using System.Text.Json.Serialization;
using RlsAnalyzer.Models;

namespace RlsAnalyzer.Reporting; //формирует отчёт для анализатора RLS-политик

public class ReportGenerator
{
    private static readonly Dictionary<Severity, ConsoleColor> SeverityColors = new()
    {
        [Severity.CRITICAL] = ConsoleColor.Red,
        [Severity.HIGH]     = ConsoleColor.DarkRed,
        [Severity.MEDIUM]   = ConsoleColor.Yellow,
        [Severity.LOW]      = ConsoleColor.Cyan,
    };

    public void PrintConsole(List<Issue> issues)
    {
        Console.WriteLine();
        Console.WriteLine("╔══════════════════════════════════════════════════════╗");
        Console.WriteLine("║           RLS Policy Analyzer — Report              ║");
        Console.WriteLine("╚══════════════════════════════════════════════════════╝");
        Console.WriteLine();

        if (issues.Count == 0)
        {
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine("  No heuristic issues found.");
            Console.ResetColor();
        }
        else
        {
            var bySeverity = issues
                .OrderByDescending(i => i.Severity)
                .GroupBy(i => i.Severity);

            foreach (var group in bySeverity)
            {
                Console.ForegroundColor = SeverityColors[group.Key];
                Console.WriteLine($"  [{group.Key}] — {group.Count()} issue(s)");
                Console.ResetColor();

                foreach (var issue in group)
                {
                    Console.WriteLine($"    Rule     : {issue.Rule}");
                    Console.WriteLine($"    Table    : {issue.TableName}");
                    if (issue.PolicyName is not null)
                        Console.WriteLine($"    Policy   : {issue.PolicyName}");
                    if (issue.RoleName is not null)
                        Console.WriteLine($"    Role     : {issue.RoleName}");
                    Console.WriteLine($"    Message  : {issue.Message}");
                    if (issue.Detail is not null)
                        Console.WriteLine($"    Detail   : {issue.Detail}");
                    Console.WriteLine();
                }
            }
        }

        // Summary
        var counts = Enum.GetValues<Severity>()
            .Select(s => (s, count: issues.Count(i => i.Severity == s)))
            .Where(x => x.count > 0);

        Console.WriteLine("── Summary ──────────────────────────────────────────────");
        foreach (var (sev, count) in counts.OrderByDescending(x => x.s))
        {
            Console.ForegroundColor = SeverityColors[sev];
            Console.WriteLine($"  {sev,-10} {count,3}");
            Console.ResetColor();
        }
        Console.WriteLine($"  {"TOTAL",-10} {issues.Count,3}");
    }

    public void SaveJson(List<Issue> issues, string path)
    {
        var report = new
        {
            GeneratedAt = DateTime.UtcNow,
            TotalIssues = issues.Count,
            Issues      = issues,
        };

        var json = JsonSerializer.Serialize(report, new JsonSerializerOptions
        {
            WriteIndented = true,
            Converters    = { new JsonStringEnumConverter() },
        });

        File.WriteAllText(path, json);
        Console.WriteLine($"  Report saved → {path}");
    }
}
