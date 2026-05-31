namespace RlsAnalyzer.Models;

public class RlsMetadata
{
    public List<PolicyInfo> Policies                 { get; set; } = [];
    public List<TableInfo>  Tables                   { get; set; } = [];
    public List<RoleInfo>   Roles                    { get; set; } = [];
    public List<string>     SecurityDefinerFunctions { get; set; } = [];
}
