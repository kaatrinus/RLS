using RlsAnalyzer.Models; // Проверка безопасности RLS-политик по 4 требованиям из методологии

namespace RlsAnalyzer.Analysis;

public class HeuristicChecker
{
    private readonly RlsMetadata _meta;
    private readonly AccessGraph _graph;

    private static readonly HashSet<string> SystemRoles = new(StringComparer.OrdinalIgnoreCase)
    {
        "postgres", "pg_monitor", "pg_read_all_data", "pg_write_all_data",
        "pg_read_all_settings", "pg_read_server_files", "pg_write_server_files",
        "pg_execute_server_program", "pg_signal_backend", "pg_checkpoint",
        "pg_database_owner", "rds_superuser", "rds_replication", "rds_iam",
        "cloudsqlsuperuser",
    };

    public HeuristicChecker(RlsMetadata meta, AccessGraph graph)
    {
        _meta  = meta;
        _graph = graph;
    }

    public List<Issue> RunAllChecks()
    {
        var issues = new List<Issue>();
        issues.AddRange(R1_PolicyCompleteness());
        issues.AddRange(R2_UsingWithCheckConsistency());
        issues.AddRange(R3_PrivilegedRoles());
        issues.AddRange(R4_DirectAccessProtection());
        return issues;
    }

    // Правило 1: Требование полноты политики
    // Каждая таблица с включённым RLS обязана иметь политики для всех допустимых операций.
    private IEnumerable<Issue> R1_PolicyCompleteness()
    {
        var commands = new[] { "SELECT", "INSERT", "UPDATE", "DELETE" };

        foreach (var table in _meta.Tables.Where(t => t.RlsEnabled))
        {
            var tablePolicies = _meta.Policies
                .Where(p => p.FullTableName == table.FullTableName)
                .ToList();

            if (tablePolicies.Count == 0)
            {
                yield return new Issue
                {
                    Severity   = Severity.HIGH,
                    Rule       = "R1 — Отсутствие политик при включённом RLS",
                    TableName  = table.FullTableName,
                    Message    = "RLS включён, но ни одной политики не создано. Все операции заблокированы для обычных пользователей. " +
                                 "Такое поведение должно быть результатом преднамеренного выбора, а не случайной упущенной настройки.",
                    Detail     = $"Исправление: создайте политики или отключите RLS:\n" +
                                 $"ALTER TABLE {table.FullTableName} DISABLE ROW LEVEL SECURITY;",
                    SourceFile = "pg_class (relrowsecurity), pg_policies",
                };
                continue;
            }

            foreach (var cmd in commands)
            {
                bool covered = tablePolicies.Any(p => p.Command == cmd || p.Command == "ALL");
                if (!covered)
                {
                    yield return new Issue
                    {
                        Severity   = Severity.MEDIUM,
                        Rule       = "R1 — Неполное покрытие операций политиками",
                        TableName  = table.FullTableName,
                        Message    = $"При включённом RLS отсутствует политика для операции {cmd}. " +
                                     $"Это блокирует все {cmd}-запросы от обычных пользователей. " +
                                     "Если RLS активирован, отсутствие политики должно быть намеренным решением.",
                        Detail     = $"Таблица: {table.FullTableName} | Операция без политики: {cmd}",
                        SourceFile = "pg_class (relrowsecurity), pg_policies",
                    };
                }
            }
        }
    }

    // Правило 2: Требование согласованности USING и WITH CHECK
    // Для UPDATE: WITH CHECK не должно быть шире USING — пользователь не должен
    // иметь возможность создать строку, которую сам не увидит.
    private IEnumerable<Issue> R2_UsingWithCheckConsistency()
    {
        foreach (var p in _meta.Policies)
        {
            if (p.Command is not ("UPDATE" or "ALL")) continue;

            if (p.WithCheck is null)
            {
                // NULL означает, что PostgreSQL подставляет USING — безопасно по умолчанию,
                // но неявно. Сигнализируем как LOW для повышения прозрачности.
                yield return new Issue
                {
                    Severity   = Severity.LOW,
                    Rule       = "R2 — WITH CHECK не задан явно (используется USING по умолчанию)",
                    TableName  = p.FullTableName,
                    PolicyName = p.PolicyName,
                    Message    = "Политика UPDATE не содержит явного WITH CHECK. PostgreSQL автоматически подставляет выражение USING — " +
                                 "это безопасное поведение, однако его рекомендуется фиксировать явно для прозрачности и предотвращения регрессий.",
                    Detail     = $"USING: {p.Qual}",
                    SourceFile = "pg_policies (qual, with_check)",
                };
            }
            else if (PolicyParser.UsingDiffersFromCheck(p.Qual, p.WithCheck))
            {
                yield return new Issue
                {
                    Severity   = Severity.CRITICAL,
                    Rule       = "R2 — WITH CHECK шире USING (нарушение согласованности доступа)",
                    TableName  = p.FullTableName,
                    PolicyName = p.PolicyName,
                    Message    = "Выражение WITH CHECK отличается от USING. Пользователь может обновить строку так, что она " +
                                 "выйдет за рамки его видимости — он создаст данные, которые сам не сможет прочитать. " +
                                 "WITH CHECK должен быть подмножеством USING или равным ему.",
                    Detail     = $"USING:      {p.Qual}\nWITH CHECK: {p.WithCheck}",
                    SourceFile = "pg_policies (qual, with_check)",
                };
            }
        }
    }

    // Правило 3: Требование контроля привилегированных ролей
    // BYPASSRLS и SUPERUSER — только у минимально необходимых служебных ролей.
    // Прикладным пользователям не выдаются.
    private IEnumerable<Issue> R3_PrivilegedRoles()
    {
        foreach (var role in _meta.Roles)
        {
            bool isSystem = SystemRoles.Contains(role.RoleName) ||
                            role.RoleName.StartsWith("pg_",       StringComparison.OrdinalIgnoreCase) ||
                            role.RoleName.StartsWith("rds_",      StringComparison.OrdinalIgnoreCase) ||
                            role.RoleName.StartsWith("cloudsql",  StringComparison.OrdinalIgnoreCase);

            if (isSystem) continue;

            if (role.IsSuperuser)
            {
                yield return new Issue
                {
                    Severity   = Severity.CRITICAL,
                    Rule       = "R3 — Прикладная роль с атрибутом SUPERUSER",
                    RoleName   = role.RoleName,
                    TableName  = "",
                    Message    = $"Роль '{role.RoleName}' имеет атрибут SUPERUSER. Суперпользователь обходит все проверки безопасности, " +
                                 "включая RLS-политики. SUPERUSER должен быть только у минимально необходимых служебных ролей с обоснованием и периодическим пересмотром.",
                    Detail     = $"Роль: {role.RoleName} | Атрибут: SUPERUSER\n" +
                                 $"Отзыв привилегии: ALTER ROLE {role.RoleName} NOSUPERUSER;",
                    SourceFile = "pg_roles (rolsuper)",
                };
            }

            if (role.CanBypassRls)
            {
                yield return new Issue
                {
                    Severity   = Severity.CRITICAL,
                    Rule       = "R3 — Прикладная роль с атрибутом BYPASSRLS",
                    RoleName   = role.RoleName,
                    TableName  = "",
                    Message    = $"Роль '{role.RoleName}' имеет атрибут BYPASSRLS. Она полностью игнорирует все RLS-политики. " +
                                 "BYPASSRLS должен быть только у минимально необходимых служебных ролей с обоснованием и периодическим пересмотром.",
                    Detail     = $"Роль: {role.RoleName} | Атрибут: BYPASSRLS\n" +
                                 $"Отзыв привилегии: ALTER ROLE {role.RoleName} NOBYPASSRLS;",
                    SourceFile = "pg_roles (rolbypassrls)",
                };
            }

            if (role.CanCreateRole)
            {
                yield return new Issue
                {
                    Severity   = Severity.HIGH,
                    Rule       = "R3 — Прикладная роль с правом CREATEROLE",
                    RoleName   = role.RoleName,
                    TableName  = "",
                    Message    = $"Роль '{role.RoleName}' имеет атрибут CREATEROLE. Это позволяет создавать новые роли с атрибутами BYPASSRLS или SUPERUSER — " +
                                 "косвенный способ обойти RLS. Прикладным пользователям право CREATEROLE не должно выдаваться.",
                    Detail     = $"Роль: {role.RoleName} | Атрибут: CREATEROLE\n" +
                                 $"Отзыв привилегии: ALTER ROLE {role.RoleName} NOCREATEROLE;",
                    SourceFile = "pg_roles (rolcreaterole)",
                };
            }
        }
    }

    // Правило 4: Требование защиты от прямого доступа
    // Пользователи под RLS не должны иметь возможность обойти ограничения через:
    // функции SECURITY DEFINER, манипуляции сессионными переменными,
    // доступ к файловой системе сервера.
    private IEnumerable<Issue> R4_DirectAccessProtection()
    {
        var secDefFuncs = _meta.SecurityDefinerFunctions
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var knownSafeFunctions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "current_user", "session_user", "now", "clock_timestamp",
            "array_agg", "coalesce", "nullif", "lower", "upper", "trim", "length",
            "current_date", "current_timestamp", "localtime", "localtimestamp",
            "exists", "not", "and", "or", "in", "like", "ilike",
        };

        var dangerousSystemRoles = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "pg_read_server_files", "pg_write_server_files", "pg_execute_server_program",
        };

        // Проверяем каждую политику на использование опасных функций
        foreach (var p in _meta.Policies)
        {
            // current_setting() — клиент может подменить значение через SET
            bool hasUnsafeSetting = PolicyParser.HasUnsafeCurrentSetting(p.Qual) ||
                                    PolicyParser.HasUnsafeCurrentSetting(p.WithCheck);
            if (hasUnsafeSetting)
            {
                yield return new Issue
                {
                    Severity   = Severity.HIGH,
                    Rule       = "R4 — Небезопасная сессионная переменная в политике",
                    TableName  = p.FullTableName,
                    PolicyName = p.PolicyName,
                    Message    = "Политика использует current_setting() для определения прав пользователя. " +
                                 "Злоумышленник может выполнить SET app.user_id = '1' до запроса и получить доступ к чужим данным. " +
                                 "Вместо этого следует использовать current_user или session_user.",
                    Detail     = $"USING: {p.Qual}\nWITH CHECK: {p.WithCheck}",
                    SourceFile = "pg_policies (qual, with_check)",
                };
            }

            // Пользовательские функции в политике
            var funcs = PolicyParser.ExtractFunctionCalls(p.Qual)
                .Concat(PolicyParser.ExtractFunctionCalls(p.WithCheck))
                .Where(f => !knownSafeFunctions.Contains(f))
                .Distinct()
                .ToList();

            var secDefUsed    = funcs.Where(f =>  secDefFuncs.Contains(f)).ToList();
            var unknownFuncs  = funcs.Where(f => !secDefFuncs.Contains(f)).ToList();

            if (secDefUsed.Count > 0)
            {
                yield return new Issue
                {
                    Severity   = Severity.CRITICAL,
                    Rule       = "R4 — Функция SECURITY DEFINER в политике RLS",
                    TableName  = p.FullTableName,
                    PolicyName = p.PolicyName,
                    Message    = $"Политика вызывает функции с атрибутом SECURITY DEFINER: {string.Join(", ", secDefUsed)}. " +
                                 "Такие функции выполняются с привилегиями их владельца и могут полностью обойти RLS других таблиц — " +
                                 "прямое нарушение требования защиты от прямого доступа.",
                    Detail     = $"USING: {p.Qual}\nWITH CHECK: {p.WithCheck}\n" +
                                 $"Функции SECURITY DEFINER: {string.Join(", ", secDefUsed)}",
                    SourceFile = "pg_proc (prosecdef), pg_policies",
                };
            }
            else if (unknownFuncs.Count > 0)
            {
                yield return new Issue
                {
                    Severity   = Severity.HIGH,
                    Rule       = "R4 — Пользовательские функции в политике (требуют проверки)",
                    TableName  = p.FullTableName,
                    PolicyName = p.PolicyName,
                    Message    = $"Политика вызывает пользовательские функции: {string.Join(", ", unknownFuncs)}. " +
                                 "Если они объявлены как SECURITY DEFINER, они обходят RLS и выполняются с правами владельца функции. " +
                                 "Убедитесь, что эти функции не дают привилегированного доступа.",
                    Detail     = $"USING: {p.Qual}\nWITH CHECK: {p.WithCheck}",
                    SourceFile = "pg_proc, pg_policies",
                };
            }
        }

        // Проверяем роли на наличие доступа к файловой системе сервера
        foreach (var role in _meta.Roles)
        {
            bool isSystem = role.RoleName.StartsWith("pg_", StringComparison.OrdinalIgnoreCase) ||
                            role.RoleName == "postgres";
            if (isSystem) continue;

            var dangerousMemberships = role.MemberOf
                .Where(m => dangerousSystemRoles.Contains(m))
                .ToList();

            if (dangerousMemberships.Count > 0)
            {
                yield return new Issue
                {
                    Severity   = Severity.HIGH,
                    Rule       = "R4 — Роль имеет доступ к файловой системе сервера",
                    RoleName   = role.RoleName,
                    TableName  = "",
                    Message    = $"Роль '{role.RoleName}' является членом: {string.Join(", ", dangerousMemberships)}. " +
                                 "Это открывает прямой доступ к файловой системе PostgreSQL-сервера через COPY FROM/TO, " +
                                 "что позволяет обойти RLS на уровне ОС.",
                    Detail     = $"Опасные членства: {string.Join(", ", dangerousMemberships)}\n" +
                                 $"Отзыв: REVOKE {string.Join(", ", dangerousMemberships)} FROM {role.RoleName};",
                    SourceFile = "pg_auth_members, pg_roles",
                };
            }
        }
    }
}
