using System.ComponentModel;
using System.Text.RegularExpressions;
using Spectre.Console;
using Spectre.Console.Cli;

namespace CorsicaStudiosFS;

/// <summary>
/// Settings for the <c>audit</c> subcommand.
/// </summary>
public sealed class AuditSettings : CommandSettings
{
    [CommandArgument(0, "<path>")]
    [Description("Root directory to recursively audit for accidentally exposed secrets.")]
    public string TargetPath { get; init; } = ".";

    [CommandOption("--include-build")]
    [Description("Include build/dependency folders (bin, obj, node_modules, .git) in the audit.")]
    [DefaultValue(false)]
    public bool IncludeBuildDirs { get; init; }
}

/// <summary>
/// Recursively audits code and configuration files (.cs, .js, .ts, .json, .env, .txt) using
/// compiled Regex detectors for API keys, Bearer tokens, private keys, and hardcoded credentials.
/// Prints exact file paths, line numbers, and safely redacted matches in a warning table.
/// </summary>
public sealed class AuditCommand : Command<AuditSettings>
{
    private sealed record SecretRule(
        string Name,
        string Severity,
        Regex Pattern,
        int SecretGroupIndex = 0);

    private sealed record SecretFinding(
        string FilePath,
        int LineNumber,
        string RuleName,
        string Severity,
        string RedactedMatch);

    // Extensions targeted by the security audit (plus .env.* files handled separately)
    private static readonly HashSet<string> TargetExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".cs",
        ".js",
        ".ts",
        ".tsx",
        ".jsx",
        ".json",
        ".env",
        ".txt"
    };

    // Real compiled Regex detectors for common credential leaks
    private static readonly SecretRule[] Rules =
    [
        new(
            "Private Key Header",
            "CRITICAL",
            new Regex(@"-----BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+|PGP\s+)?PRIVATE\s+KEY-----", RegexOptions.Compiled)),
        new(
            "AWS Access Key ID",
            "CRITICAL",
            new Regex(@"\b(AKIA[0-9A-Z]{16})\b", RegexOptions.Compiled),
            SecretGroupIndex: 1),
        new(
            "GitHub Token",
            "CRITICAL",
            new Regex(@"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}|github_pat_[A-Za-z0-9_]{22,})\b", RegexOptions.Compiled),
            SecretGroupIndex: 1),
        new(
            "Google API Key",
            "HIGH",
            new Regex(@"\b(AIza[0-9A-Za-z\-_]{35})\b", RegexOptions.Compiled),
            SecretGroupIndex: 1),
        new(
            "Stripe / OpenAI / Anthropic Key",
            "CRITICAL",
            new Regex(@"\b((?:sk_live|rk_live|sk-proj|sk-ant)-[A-Za-z0-9_\-]{20,}|sk-[A-Za-z0-9]{24,})\b", RegexOptions.Compiled),
            SecretGroupIndex: 1),
        new(
            "Slack Token",
            "HIGH",
            new Regex(@"\b(xox[baprs]-[0-9A-Za-z\-]{10,})\b", RegexOptions.Compiled),
            SecretGroupIndex: 1),
        new(
            "Bearer Token",
            "HIGH",
            new Regex(@"\bBearer\s+([A-Za-z0-9\-._~+/]{16,}=*)\b", RegexOptions.Compiled),
            SecretGroupIndex: 1),
        new(
            "Connection String Password",
            "HIGH",
            new Regex(@";\s*(?:Password|Pwd)\s*=\s*([^;\r\n""'()\s]{6,})", RegexOptions.Compiled | RegexOptions.IgnoreCase),
            SecretGroupIndex: 1),
        new(
            "Hardcoded Secret / Password",
            "MEDIUM",
            new Regex(
                @"(?i)(?:password|passwd|pwd|api[_\-]?key|secret[_\-]?key|client[_\-]?secret|access[_\-]?token|auth[_\-]?token|private[_\-]?key)\s*[:=]\s*[""']([^""'\r\n\s]{8,})[""']",
                RegexOptions.Compiled),
            SecretGroupIndex: 1)
    ];

    public override int Execute(
        CommandContext context,
        AuditSettings settings,
        CancellationToken cancellationToken)
    {
        var fullPath = Path.GetFullPath(settings.TargetPath);
        if (!Directory.Exists(fullPath))
        {
            TerminalUI.WriteError("Directory Not Found", $"Cannot audit '{fullPath}' because the directory does not exist.");
            return 1;
        }

        TerminalUI.WriteBanner("audit", fullPath);

        var skipDirs = settings.IncludeBuildDirs
            ? null
            : new HashSet<string>(TerminalUI.IgnoredBuildDirs, StringComparer.OrdinalIgnoreCase);

        var allFiles = TerminalUI.SafeEnumerateFiles(fullPath, skipDirs);
        var auditFiles = allFiles.Where(IsAuditTargetFile).ToList();

        var findings = new List<SecretFinding>();
        long totalLinesScanned = 0;
        int unreadableFiles = 0;

        AnsiConsole.Progress()
            .AutoClear(false)
            .HideCompleted(false)
            .Columns(
                new TaskDescriptionColumn(),
                new ProgressBarColumn
                {
                    CompletedStyle = new Style(Color.Gold1),
                    FinishedStyle = new Style(Color.SpringGreen2),
                    RemainingStyle = new Style(Color.Grey27)
                },
                new PercentageColumn(),
                new SpinnerColumn(Spinner.Known.Dots))
            .Start(ctx =>
            {
                var task = ctx.AddTask(
                    $"[yellow]Auditing {auditFiles.Count:N0} code & config files...[/]",
                    maxValue: Math.Max(1, auditFiles.Count));

                foreach (var file in auditFiles)
                {
                    cancellationToken.ThrowIfCancellationRequested();

                    try
                    {
                        // Guard against massive minified/binary-disguised files (> 25 MB)
                        if (file.Length > 25 * 1024 * 1024)
                        {
                            task.Increment(1);
                            continue;
                        }

                        int lineNum = 0;
                        foreach (var line in File.ReadLines(file.FullName))
                        {
                            lineNum++;
                            totalLinesScanned++;

                            if (string.IsNullOrWhiteSpace(line))
                                continue;

                            foreach (var rule in Rules)
                            {
                                var match = rule.Pattern.Match(line);
                                if (!match.Success)
                                    continue;

                                var rawSecret = rule.SecretGroupIndex > 0 && rule.SecretGroupIndex < match.Groups.Count
                                    ? match.Groups[rule.SecretGroupIndex].Value
                                    : match.Value;

                                // Skip obvious Regex/placeholder literals (e.g., "${API_KEY}", "your-api-key-here")
                                if (IsObviousPlaceholder(rawSecret))
                                    continue;

                                findings.Add(new SecretFinding(
                                    TerminalUI.ToDisplayPath(fullPath, file.FullName),
                                    lineNum,
                                    rule.Name,
                                    rule.Severity,
                                    RedactSecret(rawSecret)));
                            }
                        }
                    }
                    catch
                    {
                        unreadableFiles++;
                    }

                    task.Increment(1);
                }

                if (auditFiles.Count == 0)
                {
                    task.Value = task.MaxValue;
                }

                task.Description = $"[green]Audited {auditFiles.Count:N0} files ({totalLinesScanned:N0} lines)[/]";
                task.StopTask();
            });

        AnsiConsole.WriteLine();

        // Print summary KPIs
        int criticalCount = findings.Count(f => f.Severity == "CRITICAL");
        int highCount = findings.Count(f => f.Severity == "HIGH");
        int mediumCount = findings.Count(f => f.Severity == "MEDIUM");

        var summaryGrid = new Grid()
            .AddColumn(new GridColumn().NoWrap().PadRight(3))
            .AddColumn(new GridColumn().NoWrap().PadRight(6))
            .AddColumn(new GridColumn().NoWrap().PadRight(3))
            .AddColumn();

        summaryGrid.AddRow(
            "[cyan]Files Audited[/]", $"[bold white]{auditFiles.Count:N0}[/]",
            "[cyan]Findings[/]", findings.Count > 0 ? $"[bold red]{findings.Count:N0}[/]" : "[bold green]0[/]");
        summaryGrid.AddRow(
            "[cyan]Lines Scanned[/]", $"[bold white]{totalLinesScanned:N0}[/]",
            "[cyan]Severity Split[/]",
            $"[red]CRIT:{criticalCount}[/] [grey]|[/] [yellow]HIGH:{highCount}[/] [grey]|[/] [cyan]MED:{mediumCount}[/]");
        if (unreadableFiles > 0)
        {
            summaryGrid.AddRow("[cyan]Skipped / Unreadable[/]", $"[yellow]{unreadableFiles}[/]", "", "");
        }

        AnsiConsole.Write(
            new Panel(summaryGrid)
                .Header("[bold yellow] Secret & Credential Security Audit [/]")
                .Border(BoxBorder.Rounded)
                .BorderStyle(Style.Parse(findings.Count > 0 ? "red" : "green")));
        AnsiConsole.WriteLine();

        if (findings.Count == 0)
        {
            TerminalUI.WriteSuccess(
                "Audit Passed — Clean Workspace",
                "[green]Zero accidentally exposed API keys, tokens, private keys, or hardcoded passwords detected.[/]");
            return 0;
        }

        // Render dense warning table of every finding
        var table = TerminalUI.CreateTable("Exposed Secret Warnings");
        table.BorderStyle(Style.Parse("yellow"));
        table.AddColumn(new TableColumn("[yellow]Sev[/]").NoWrap());
        table.AddColumn("[yellow]Rule[/]");
        table.AddColumn("[cyan]File Path[/]");
        table.AddColumn(new TableColumn("[cyan]Line[/]").RightAligned().NoWrap());
        table.AddColumn("[red]Redacted Match[/]");

        foreach (var finding in findings
            .OrderBy(f => SeverityOrder(f.Severity))
            .ThenBy(f => f.FilePath, StringComparer.OrdinalIgnoreCase)
            .ThenBy(f => f.LineNumber))
        {
            var sevMarkup = finding.Severity switch
            {
                "CRITICAL" => "[bold white on red] CRIT [/]",
                "HIGH" => "[bold black on yellow] HIGH [/]",
                _ => "[bold cyan] MED  [/]"
            };

            table.AddRow(
                sevMarkup,
                $"[yellow]{Markup.Escape(finding.RuleName)}[/]",
                $"[white]{Markup.Escape(finding.FilePath)}[/]",
                $"[cyan]{finding.LineNumber}[/]",
                $"[red]{Markup.Escape(finding.RedactedMatch)}[/]");
        }

        AnsiConsole.Write(table);
        AnsiConsole.WriteLine();
        TerminalUI.WriteWarning(
            "Action Recommended",
            $"[yellow]{findings.Count} potential secret(s) detected.[/] Rotate any real credentials and move them to environment variables or a secret manager.");

        // Non-zero exit code when secrets are found so `audit` can also be used in CI scripts
        return 2;
    }

    private static bool IsAuditTargetFile(FileInfo file)
    {
        if (TargetExtensions.Contains(file.Extension))
            return true;

        // Also match dotfiles like ".env", ".env.local", ".env.production"
        return file.Name.Equals(".env", StringComparison.OrdinalIgnoreCase) ||
               file.Name.StartsWith(".env.", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Filters out common template placeholders (like YOUR_API_KEY, ${SECRET}, regex patterns)
    /// while preserving real hardcoded secrets.
    /// </summary>
    private static bool IsObviousPlaceholder(string value)
    {
        var trimmed = value.Trim();
        if (trimmed.StartsWith("${", StringComparison.Ordinal) ||
            trimmed.StartsWith("<", StringComparison.Ordinal) ||
            trimmed.Contains("your_", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("your-", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("example", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("placeholder", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("changeme", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("xxxxxxx", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return false;
    }

    /// <summary>
    /// Safely redacts a matched secret so terminal output shows enough context to locate it
    /// without exposing the full credential in logs or screenshots.
    /// </summary>
    private static string RedactSecret(string secret)
    {
        if (secret.StartsWith("-----BEGIN", StringComparison.Ordinal))
            return "-----BEGIN [REDACTED PRIVATE KEY]-----";

        if (secret.Length <= 8)
            return new string('*', secret.Length);

        return $"{secret[..4]}****{secret[^4..]} ({secret.Length} chars)";
    }

    private static int SeverityOrder(string severity) => severity switch
    {
        "CRITICAL" => 0,
        "HIGH" => 1,
        _ => 2
    };
}
