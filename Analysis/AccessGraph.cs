using RlsAnalyzer.Models; //иерархия доступа для анализа того, какие RLS политики применяются к каждой роли для каждой таблицы.
                          // Если роль A входит в B, а B входит в C, то A входит в C
namespace RlsAnalyzer.Analysis;

// role → table → list of policies
public class AccessGraph
{
    private readonly RlsMetadata _meta;

    // graph[roleName][fullTableName] = list of policies
    public Dictionary<string, Dictionary<string, List<PolicyInfo>>> Graph { get; } = new();

    // Convenience: table name → its info
    public Dictionary<string, TableInfo> TableLookup { get; } = new();

    // role membership: role → set of roles it belongs to (transitive)
    public Dictionary<string, HashSet<string>> EffectiveMembership { get; } = new();

    public AccessGraph(RlsMetadata meta)
    {
        _meta = meta;
    }

    public void Build()
    {
        foreach (var t in _meta.Tables)
            TableLookup[t.FullTableName] = t;

        BuildMembership();

        foreach (var policy in _meta.Policies)
        {
            var targetRoles = policy.Roles.Length == 0
                ? new[] { "public" }
                : policy.Roles;

            foreach (var role in targetRoles)
            {
                if (!Graph.TryGetValue(role, out var tableMap))
                {
                    tableMap = new Dictionary<string, List<PolicyInfo>>();
                    Graph[role] = tableMap;
                }

                if (!tableMap.TryGetValue(policy.FullTableName, out var list))
                {
                    list = [];
                    tableMap[policy.FullTableName] = list;
                }

                list.Add(policy);
            }
        }
    }

    private void BuildMembership()
    {
        foreach (var role in _meta.Roles)
            EffectiveMembership[role.RoleName] = new HashSet<string>(role.MemberOf);

        // Transitive closure (simple fixed-point)
        bool changed = true;
        while (changed)
        {
            changed = false;
            foreach (var (roleName, members) in EffectiveMembership)
            {
                var toAdd = members
                    .Where(m => EffectiveMembership.ContainsKey(m))
                    .SelectMany(m => EffectiveMembership[m])
                    .Where(r => !members.Contains(r))
                    .ToList();

                if (toAdd.Count > 0)
                {
                    foreach (var r in toAdd) members.Add(r);
                    changed = true;
                }
            }
        }
    }

    public IEnumerable<PolicyInfo> PoliciesForRole(string role, string fullTableName)
    {
        var result = new List<PolicyInfo>();

        // Direct match
        if (Graph.TryGetValue(role, out var tableMap) &&
            tableMap.TryGetValue(fullTableName, out var direct))
            result.AddRange(direct);

        // Via "public" (applies to everyone)
        if (Graph.TryGetValue("public", out var pubMap) &&
            pubMap.TryGetValue(fullTableName, out var pub))
            result.AddRange(pub);

        return result.DistinctBy(p => p.PolicyName);
    }
}
