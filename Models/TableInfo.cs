namespace RlsAnalyzer.Models;

public class TableInfo
{
    public string SchemaName         { get; set; } = "";
    public string TableName          { get; set; } = "";
    public bool   RlsEnabled         { get; set; }
    public bool   RlsForced          { get; set; }
    public string? Owner             { get; set; }

    public string FullTableName => $"{SchemaName}.{TableName}";
}
