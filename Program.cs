using System.Text.Json;
using System.Text.Json.Serialization;
using RlsAnalyzer.Analysis;
using RlsAnalyzer.Connector;
using RlsAnalyzer.Models;

// Сервис анализирует RLS-политики по 4 требованиям безопасности.
// Возвращает индекс защищённости I = 100 - min(S, 100).

var builder = WebApplication.CreateBuilder(args);
builder.Services.ConfigureHttpJsonOptions(o =>
{
    o.SerializerOptions.Converters.Add(new JsonStringEnumConverter());
    o.SerializerOptions.PropertyNamingPolicy = JsonNamingPolicy.CamelCase;
});

var app = builder.Build();
app.UseDefaultFiles();
app.UseStaticFiles();

// POST /api/analyze  { "connectionString": "Host=..." }
app.MapPost("/api/analyze", async (AnalyzeRequest req) =>
{
    if (string.IsNullOrWhiteSpace(req.ConnectionString))
        return Results.BadRequest(new { error = "connectionString is required" });

    var connector = new DatabaseConnector(req.ConnectionString);

    if (!await connector.TestConnectionAsync())
        return Results.Json(new { error = "Cannot connect to the database. Check the connection string." },
            statusCode: 400);

    var metadata = await connector.ExtractMetadataAsync();

    var graph = new AccessGraph(metadata);
    graph.Build();

    var checker = new HeuristicChecker(metadata, graph);
    var issues  = checker.RunAllChecks();

    // Расчёт индекса защищённости I = 100 - min(S, 100)
    // Веса: CRITICAL=10, HIGH=5, MEDIUM=2, LOW=1, INFO=0
    int penaltyScore = issues.Sum(i => i.Severity switch
    {
        Severity.CRITICAL => 10,
        Severity.HIGH     => 5,
        Severity.MEDIUM   => 2,
        Severity.LOW      => 1,
        _                 => 0,
    });
    int securityIndex = 100 - Math.Min(penaltyScore, 100);

    var countsBySeverity = Enum.GetValues<Severity>()
        .ToDictionary(s => s.ToString(), s => issues.Count(i => i.Severity == s));

    return Results.Json(new
    {
        stats = new
        {
            policies = metadata.Policies.Count,
            tables   = metadata.Tables.Count,
            roles    = metadata.Roles.Count(r => !r.RoleName.StartsWith("pg_")),
        },
        securityIndex,
        penaltyScore,
        countsBySeverity,
        // Реальные объекты БД для отображения в статистике
        dbObjects = new
        {
            tables = metadata.Tables.Select(t => new
            {
                schema     = t.SchemaName,
                table      = t.TableName,
                rlsEnabled = t.RlsEnabled,
                rlsForced  = t.RlsForced,
                owner      = t.Owner ?? "—",
            }),
            policies = metadata.Policies.Select(p => new
            {
                table      = p.FullTableName,
                policy     = p.PolicyName,
                command    = p.Command,
                permissive = p.Permissive,
                roles      = p.Roles.Length == 0 ? new[] { "public" } : p.Roles,
                hasUsing   = p.Qual is not null,
                hasCheck   = p.WithCheck is not null,
            }),
            roles = metadata.Roles
                .Where(r => !r.RoleName.StartsWith("pg_"))
                .Select(r => new
                {
                    name       = r.RoleName,
                    superuser  = r.IsSuperuser,
                    bypassRls  = r.CanBypassRls,
                    createRole = r.CanCreateRole,
                    memberOf   = r.MemberOf,
                }),
        },
        issues,
    });
});

app.Run("http://localhost:5001");

record AnalyzeRequest(string ConnectionString);
