namespace RlsAnalyzer.Models; //описывает информацию о политике разделения доступа к данным в базе данных

public class PolicyInfo
{
    public string SchemaName { get; set; } = "";
    public string TableName  { get; set; } = "";
    public string PolicyName { get; set; } = "";
    public bool   Permissive { get; set; }
    public string[] Roles    { get; set; } = [];
    public string Command    { get; set; } = "";  // SELECT | INSERT | UPDATE | DELETE | ALL
    public string? Qual      { get; set; }         // USING expression
    public string? WithCheck { get; set; }         // WITH CHECK expression

    public string FullTableName => $"{SchemaName}.{TableName}";
}
