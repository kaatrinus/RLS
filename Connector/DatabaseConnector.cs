using Npgsql;
using RlsAnalyzer.Models; // Подключаемся к PostgreSQL и вытаскиваем всю информацию о RLS политиках, таблицах и ролях для последующего анализа

namespace RlsAnalyzer.Connector;

public class DatabaseConnector
{
    private readonly string _connectionString;

    public DatabaseConnector(string connectionString)
    {
        _connectionString = connectionString;
    }

    public async Task<RlsMetadata> ExtractMetadataAsync()
    {
        await using var conn = new NpgsqlConnection(_connectionString);
        await conn.OpenAsync();

        var metadata = new RlsMetadata
        {
            Policies                 = await ExtractPoliciesAsync(conn),
            Tables                   = await ExtractTablesAsync(conn),
            Roles                    = await ExtractRolesAsync(conn),
            SecurityDefinerFunctions = await ExtractSecurityDefinerFunctionsAsync(conn),
        };

        return metadata;
    }

    private static async Task<List<PolicyInfo>> ExtractPoliciesAsync(NpgsqlConnection conn)
    {
        var policies = new List<PolicyInfo>();

        const string sql = """
            SELECT schemaname, tablename, policyname,
                   permissive,
                   ARRAY(SELECT unnest(roles)::text) AS roles,
                   cmd, qual, with_check
            FROM pg_policies
            ORDER BY schemaname, tablename, policyname
            """;

        await using var cmd = new NpgsqlCommand(sql, conn);
        await using var reader = await cmd.ExecuteReaderAsync();

        while (await reader.ReadAsync())
        {
            var rolesArr = reader.IsDBNull(4) ? [] : reader.GetFieldValue<string[]>(4);
            policies.Add(new PolicyInfo
            {
                SchemaName = reader.GetString(0),
                TableName  = reader.GetString(1),
                PolicyName = reader.GetString(2),
                Permissive = reader.GetString(3).Equals("PERMISSIVE", StringComparison.OrdinalIgnoreCase),
                Roles      = rolesArr,
                Command    = reader.IsDBNull(5) ? "ALL" : reader.GetString(5),
                Qual       = reader.IsDBNull(6) ? null : reader.GetString(6),
                WithCheck  = reader.IsDBNull(7) ? null : reader.GetString(7),
            });
        }

        return policies;
    }

    private static async Task<List<TableInfo>> ExtractTablesAsync(NpgsqlConnection conn)
    {
        var tables = new List<TableInfo>();

        const string sql = """
            SELECT n.nspname, c.relname,
                   c.relrowsecurity, c.relforcerowsecurity,
                   pg_get_userbyid(c.relowner) AS owner
            FROM pg_class c
            JOIN pg_namespace n ON c.relnamespace = n.oid
            WHERE c.relkind = 'r'
              AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
            ORDER BY n.nspname, c.relname
            """;

        await using var cmd = new NpgsqlCommand(sql, conn);
        await using var reader = await cmd.ExecuteReaderAsync();

        while (await reader.ReadAsync())
        {
            tables.Add(new TableInfo
            {
                SchemaName = reader.GetString(0),
                TableName  = reader.GetString(1),
                RlsEnabled = reader.GetBoolean(2),
                RlsForced  = reader.GetBoolean(3),
                Owner      = reader.IsDBNull(4) ? null : reader.GetString(4),
            });
        }

        return tables;
    }

    private static async Task<List<RoleInfo>> ExtractRolesAsync(NpgsqlConnection conn)
    {
        var roles = new List<RoleInfo>();

        const string sql = """
            WITH db_grantees AS (
                SELECT (aclexplode(c.relacl)).grantee AS oid
                FROM pg_class c
                JOIN pg_namespace n ON c.relnamespace = n.oid
                WHERE c.relkind = 'r'
                  AND n.nspname NOT IN ('pg_catalog','information_schema','pg_toast')
                  AND n.nspname NOT LIKE 'pg_%'
                  AND c.relacl IS NOT NULL
                UNION
                SELECT (aclexplode(n.nspacl)).grantee AS oid
                FROM pg_namespace n
                WHERE n.nspname NOT IN ('pg_catalog','information_schema','pg_toast')
                  AND n.nspname NOT LIKE 'pg_%'
                  AND n.nspacl IS NOT NULL
                UNION
                SELECT c.relowner AS oid
                FROM pg_class c
                JOIN pg_namespace n ON c.relnamespace = n.oid
                WHERE c.relkind = 'r'
                  AND n.nspname NOT IN ('pg_catalog','information_schema','pg_toast')
                  AND n.nspname NOT LIKE 'pg_%'
            )
            SELECT r.rolname,
                   COALESCE(
                       ARRAY_AGG(m.rolname::text) FILTER (WHERE m.rolname IS NOT NULL),
                       '{}'::text[]
                   ) AS member_of,
                   r.rolsuper,
                   r.rolbypassrls,
                   r.rolcreaterole
            FROM pg_roles r
            JOIN db_grantees ag ON r.oid = ag.oid
            LEFT JOIN pg_auth_members am ON r.oid = am.member
            LEFT JOIN pg_roles m         ON am.roleid = m.oid
            WHERE r.oid != 0
            GROUP BY r.rolname, r.rolsuper, r.rolbypassrls, r.rolcreaterole
            ORDER BY r.rolname
            """;

        await using var cmd = new NpgsqlCommand(sql, conn);
        await using var reader = await cmd.ExecuteReaderAsync();

        while (await reader.ReadAsync())
        {
            var memberArray = reader.GetFieldValue<string[]>(1);
            roles.Add(new RoleInfo
            {
                RoleName      = reader.GetString(0),
                MemberOf      = memberArray,
                IsSuperuser   = reader.GetBoolean(2),
                CanBypassRls  = reader.GetBoolean(3),
                CanCreateRole = reader.GetBoolean(4),
            });
        }

        return roles;
    }

    private static async Task<List<string>> ExtractSecurityDefinerFunctionsAsync(NpgsqlConnection conn)
    {
        var funcs = new List<string>();

        const string sql = """
            SELECT DISTINCT p.proname::text AS proname
            FROM pg_proc p
            JOIN pg_namespace n ON p.pronamespace = n.oid
            WHERE p.prosecdef = true
              AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
            ORDER BY 1
            """;

        await using var cmd = new NpgsqlCommand(sql, conn);
        await using var reader = await cmd.ExecuteReaderAsync();

        while (await reader.ReadAsync())
            funcs.Add(reader.GetString(0));

        return funcs;
    }

    // Разбирает текстовое фиксированное значение массива PostgreSQL: {role1,role2} → string[]
    private static string[] ParsePgArray(string raw)
    {
        raw = raw.Trim('{', '}');
        if (string.IsNullOrWhiteSpace(raw)) return [];
        return raw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
    }

    public async Task<bool> TestConnectionAsync()
    {
        try
        {
            await using var conn = new NpgsqlConnection(_connectionString);
            await conn.OpenAsync();
            return true;
        }
        catch
        {
            return false;
        }
    }
}
