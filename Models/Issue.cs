namespace RlsAnalyzer.Models; //Структура для хранения найденных уязвимостей

public enum Severity { INFO, LOW, MEDIUM, HIGH, CRITICAL }

public class Issue
{
    public Severity Severity   { get; set; }
    public string   Rule       { get; set; } = "";
    public string   TableName  { get; set; } = "";
    public string?  PolicyName { get; set; }
    public string?  RoleName   { get; set; }
    public string   Message    { get; set; } = "";
    public string?  Detail     { get; set; }
    public string?  SourceFile { get; set; }
}
