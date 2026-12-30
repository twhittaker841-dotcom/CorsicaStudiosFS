using Spectre.Console;

namespace CorsicaStudiosFS;

/// <summary>
/// Shared dark-terminal styling, banner rendering, safe filesystem enumeration,
/// and byte-size formatting helpers used across every CorsicaStudiosFS command.
/// </summary>
internal static class TerminalUI
{
    public static readonly string[] IgnoredBuildDirs =
    [
        "bin",
        "obj",
        ".git",
        "node_modules",
        ".vs",
        ".idea"
    ];

    /// <summary>
    /// Prints a compact dark-terminal header identifying the active command.
    /// </summary>
    public static void WriteBanner(string commandName, string targetInfo)
    {
        var rule = new Rule(
            $"[bold cyan]CORSICA STUDIOS[/] [grey]//[/] [bold green]FS[/] [grey]::[/] [bold yellow]{Markup.Escape(commandName.ToUpperInvariant())}[/]")
        {
            Justification = Justify.Left,
            Style = Style.Parse("cyan dim")
        };

        AnsiConsole.Write(rule);
        AnsiConsole.MarkupLine($"[grey]Target:[/] [white]{Markup.Escape(targetInfo)}[/]");
        AnsiConsole.WriteLine();
    }

    /// <summary>
    /// Creates a dense dark-terminal Spectre.Console table with consistent borders and cyan headers.
    /// </summary>
    public static Table CreateTable(string title)
    {
        return new Table()
            .Title($"[bold cyan]{Markup.Escape(title)}[/]")
            .Border(TableBorder.Rounded)
            .BorderStyle(Style.Parse("grey35"))
            .Expand();
    }

    /// <summary>
    /// Displays a sharp red error panel.
    /// </summary>
    public static void WriteError(string title, string message)
    {
        var panel = new Panel($"[red]{Markup.Escape(message)}[/]")
            .Header($"[bold red] {Markup.Escape(title)} [/]")
            .Border(BoxBorder.Rounded)
            .BorderStyle(Style.Parse("red"));
        AnsiConsole.Write(panel);
    }

    /// <summary>
    /// Displays a sharp green success panel.
    /// </summary>
    public static void WriteSuccess(string title, string markupBody)
    {
        var panel = new Panel(markupBody)
            .Header($"[bold green] {Markup.Escape(title)} [/]")
            .Border(BoxBorder.Rounded)
            .BorderStyle(Style.Parse("green"));
        AnsiConsole.Write(panel);
    }

    /// <summary>
    /// Displays an amber warning/notice panel.
    /// </summary>
    public static void WriteWarning(string title, string markupBody)
    {
        var panel = new Panel(markupBody)
            .Header($"[bold yellow] {Markup.Escape(title)} [/]")
            .Border(BoxBorder.Rounded)
            .BorderStyle(Style.Parse("yellow"));
        AnsiConsole.Write(panel);
    }

    /// <summary>
    /// Formats a byte count into a clean human-readable string (B, KB, MB, GB, TB).
    /// </summary>
    public static string FormatBytes(long bytes)
    {
        if (bytes < 0) return "0 B";
        string[] units = ["B", "KB", "MB", "GB", "TB"];
        double value = bytes;
        int unitIndex = 0;

        while (value >= 1024.0 && unitIndex < units.Length - 1)
        {
            value /= 1024.0;
            unitIndex++;
        }

        return unitIndex == 0
            ? $"{bytes} B"
            : $"{value:0.##} {units[unitIndex]}";
    }

    /// <summary>
    /// Recursively enumerates all accessible files under <paramref name="rootDir"/> without crashing
    /// on permission errors, broken symlinks, or transient I/O errors.
    /// </summary>
    public static List<FileInfo> SafeEnumerateFiles(
        string rootDir,
        HashSet<string>? skipDirectoryNames = null,
        Action<int>? onDiscoveredCount = null)
    {
        var results = new List<FileInfo>();
        var pending = new Stack<DirectoryInfo>();
        pending.Push(new DirectoryInfo(rootDir));

        while (pending.Count > 0)
        {
            var current = pending.Pop();

            // Enumerate subdirectories first
            try
            {
                foreach (var subDir in current.EnumerateDirectories())
                {
                    // Skip reparse points / symlinks to avoid infinite directory loops
                    if ((subDir.Attributes & FileAttributes.ReparsePoint) != 0)
                        continue;

                    if (skipDirectoryNames != null && skipDirectoryNames.Contains(subDir.Name))
                        continue;

                    pending.Push(subDir);
                }
            }
            catch (UnauthorizedAccessException) { }
            catch (IOException) { }

            // Enumerate files in the current directory
            try
            {
                foreach (var file in current.EnumerateFiles())
                {
                    if ((file.Attributes & FileAttributes.ReparsePoint) != 0)
                        continue;

                    results.Add(file);
                    onDiscoveredCount?.Invoke(results.Count);
                }
            }
            catch (UnauthorizedAccessException) { }
            catch (IOException) { }
        }

        return results;
    }

    /// <summary>
    /// Shortens long paths cleanly relative to a root directory for dense table display.
    /// </summary>
    public static string ToDisplayPath(string rootDir, string fullPath)
    {
        try
        {
            return Path.GetRelativePath(rootDir, fullPath);
        }
        catch
        {
            return fullPath;
        }
    }
}
