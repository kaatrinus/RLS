using System.Text.RegularExpressions; //Анализирует текст RLS политик — извлекает функции, столбцы, подзапросы и конструкции через regex

namespace RlsAnalyzer.Analysis;

public static partial class PolicyParser
{
    // Checks if expression references current_setting() without is_local
    public static bool HasUnsafeCurrentSetting(string? expr)
    {
        if (expr is null) return false;
        var matches = CurrentSettingRegex().Matches(expr);
        foreach (Match m in matches)
        {
                 //current_setting('x', true) — это безопасно, так как второй аргумент означает 
                 // missing_ok (пропустить, если параметр отсутствует). Однако is_local — это параметр SET, а не аргумент функции. 
                 // Небезопасный паттерн — это использование current_setting('app.xxx') в качестве идентификатора без установки значения через SET внутри транзакции. Помечайте (флагуйте) любой вызов current_setting, который выполняется вне контекста SECURITY DEFINER.
            return true;
        }
        return false;
    }

    // Проверяет, содержит ли выражение подзапрос (SELECT внутри скобок)
    public static bool HasSubquery(string? expr)
    {
        if (expr is null) return false;
        return SubqueryRegex().IsMatch(expr);
    }

    // Возвращает все ссылки на столбцы в выражении (простая эвристика) = догадка
    public static IEnumerable<string> ExtractColumnRefs(string? expr)
    {
        if (expr is null) return [];
        return ColumnRefRegex().Matches(expr)
            .Select(m => m.Groups[1].Value)
            .Distinct(StringComparer.OrdinalIgnoreCase);
    }

    // Возвращает имена функций, вызываемых в выражении
    public static IEnumerable<string> ExtractFunctionCalls(string? expr)
    {
        if (expr is null) return [];
        return FunctionCallRegex().Matches(expr)
            .Select(m => m.Groups[1].Value.ToLowerInvariant())
            .Distinct();
    }

    // Проверка различия выражений USING и WITH CHECK через нормализованное сравнение
    public static bool UsingDiffersFromCheck(string? qual, string? withCheck)
    {
        if (qual is null || withCheck is null) return false;
        return !string.Equals(
            NormalizeWhitespace(qual),
            NormalizeWhitespace(withCheck),
            StringComparison.OrdinalIgnoreCase);
    }

    private static string NormalizeWhitespace(string s) =>
        WhitespaceRegex().Replace(s.Trim(), " ");

    [GeneratedRegex(@"\bcurrent_setting\s*\(", RegexOptions.IgnoreCase)]
    private static partial Regex CurrentSettingRegex();

    [GeneratedRegex(@"\(\s*SELECT\b", RegexOptions.IgnoreCase)]
    private static partial Regex SubqueryRegex();

    // Matches identifiers followed by ( to detect function calls
    [GeneratedRegex(@"\b([a-z_][a-z0-9_]*)\s*\(", RegexOptions.IgnoreCase)]
    private static partial Regex FunctionCallRegex();

    // Matches simple column references (word.word or just word before operator)
    [GeneratedRegex(@"\b([a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*)\b", RegexOptions.IgnoreCase)]
    private static partial Regex ColumnRefRegex();

    [GeneratedRegex(@"\s+")]
    private static partial Regex WhitespaceRegex();
}
