namespace RlsAnalyzer.Models;

public class RoleInfo
{
    public string   RoleName      { get; set; } = "";
    public string[] MemberOf      { get; set; } = [];
    public bool     IsSuperuser   { get; set; }
    public bool     CanBypassRls  { get; set; }
    public bool     CanCreateRole { get; set; }
}
