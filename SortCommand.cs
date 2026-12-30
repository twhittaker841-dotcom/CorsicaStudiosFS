using System.ComponentModel;
using Spectre.Console;
using Spectre.Console.Cli;

namespace CorsicaStudiosFS;

/// <summary>
/// Settings for the <c>sort</c> subcommand.
/// </summary>
public sealed class SortSettings : CommandSettings
{
    [CommandArgument(0, "<path>")]
    [Description("Target directory whose top-level files will be grouped by type.")]
    public string TargetPath { get; init; } = ".";

    [CommandOption("--apply")]
    [Description("Actually create category folders and move files (default is a safe dry-run preview).")]
    [DefaultValue(false)]
    public bool Apply { get; init; }
}

/// <summary>
/// Categorizes files in a target folder into Images, Videos, Audio, Code, Archives, and Docs.
/// Displays a Spectre.Console Tree + Preview Table by default without touching the disk;
/// only moves files when <c>--apply</c> is explicitly passed.
/// </summary>
public sealed class SortCommand : Command<SortSettings>
{
    private sealed record SortPlanItem(
        FileInfo SourceFile,
        string Category,
        string DestinationPath,
        long SizeBytes);

    // Real extension-to-category mapping for smart file sorting
    private static readonly Dictionary<string, string> ExtensionMap = new(StringComparer.OrdinalIgnoreCase)
    {
        // Images
        [".png"] = "Images", [".jpg"] = "Images", [".jpeg"] = "Images", [".gif"] = "Images",
        [".webp"] = "Images", [".svg"] = "Images", [".bmp"] = "Images", [".ico"] = "Images",
        [".tif"] = "Images", [".tiff"] = "Images", [".heic"] = "Images", [".avif"] = "Images",

        // Videos
        [".mp4"] = "Videos", [".mov"] = "Videos", [".mkv"] = "Videos", [".avi"] = "Videos",
        [".webm"] = "Videos", [".flv"] = "Videos", [".wmv"] = "Videos", [".m4v"] = "Videos",

        // Audio
        [".mp3"] = "Audio", [".wav"] = "Audio", [".flac"] = "Audio", [".m4a"] = "Audio",
        [".ogg"] = "Audio", [".aac"] = "Audio", [".wma"] = "Audio", [".opus"] = "Audio",

        // Code
        [".cs"] = "Code", [".csproj"] = "Code", [".sln"] = "Code", [".js"] = "Code",
        [".ts"] = "Code", [".tsx"] = "Code", [".jsx"] = "Code", [".py"] = "Code",
        [".go"] = "Code", [".rs"] = "Code", [".java"] = "Code", [".cpp"] = "Code",
        [".c"] = "Code", [".h"] = "Code", [".hpp"] = "Code", [".html"] = "Code",
        [".css"] = "Code", [".scss"] = "Code", [".json"] = "Code", [".xml"] = "Code",
        [".yaml"] = "Code", [".yml"] = "Code", [".sql"] = "Code", [".sh"] = "Code",
        [".ps1"] = "Code", [".md"] = "Code", [".env"] = "Code",

        // Archives
        [".zip"] = "Archives", [".tar"] = "Archives", [".gz"] = "Archives", [".tgz"] = "Archives",
        [".7z"] = "Archives", [".rar"] = "Archives", [".bz2"] = "Archives", [".xz"] = "Archives",
        [".iso"] = "Archives",

        // Docs
        [".pdf"] = "Docs", [".doc"] = "Docs", [".docx"] = "Docs", [".xls"] = "Docs",
        [".xlsx"] = "Docs", [".ppt"] = "Docs", [".pptx"] = "Docs", [".txt"] = "Docs",
        [".rtf"] = "Docs", [".csv"] = "Docs", [".odt"] = "Docs", [".epub"] = "Docs"
    };

    public override int Execute(
        CommandContext context,
        SortSettings settings,
        CancellationToken cancellationToken)
    {
        var fullPath = Path.GetFullPath(settings.TargetPath);
        if (!Directory.Exists(fullPath))
        {
            TerminalUI.WriteError("Directory Not Found", $"Cannot sort '{fullPath}' because the directory does not exist.");
            return 1;
        }

        TerminalUI.WriteBanner(settings.Apply ? "sort (apply)" : "sort (preview)", fullPath);

        // Scan top-level files only so nested subdirectories remain intact
        var dirInfo = new DirectoryInfo(fullPath);
        var files = dirInfo
            .EnumerateFiles()
            .Where(f => (f.Attributes & FileAttributes.ReparsePoint) == 0)
            .OrderBy(f => f.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var plan = new List<SortPlanItem>();
        var skipped = new List<FileInfo>();
        var reservedDestinations = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var file in files)
        {
            if (!TryResolveCategory(file, out var category))
            {
                skipped.Add(file);
                continue;
            }

            var categoryDir = Path.Combine(fullPath, category);
            var destPath = ResolveUniqueDestination(categoryDir, file.Name, reservedDestinations);
            reservedDestinations.Add(destPath);

            plan.Add(new SortPlanItem(file, category, destPath, file.Length));
        }

        if (plan.Count == 0)
        {
            TerminalUI.WriteSuccess(
                "Nothing to Sort",
                skipped.Count > 0
                    ? $"[green]No matching sortable files found in the top level.[/] [grey]({skipped.Count} uncategorized file(s) left untouched.)[/]"
                    : "[green]This directory has no top-level files to sort.[/]");
            return 0;
        }

        // 1. Spectre.Console Tree preview of the organized folder structure
        var rootTree = new Tree($"[bold cyan]{Markup.Escape(dirInfo.Name)}/[/]")
            .Style(Style.Parse("grey35"));

        foreach (var group in plan.GroupBy(p => p.Category).OrderBy(g => g.Key))
        {
            long groupSize = group.Sum(x => x.SizeBytes);
            var catColor = GetCategoryColor(group.Key);
            var branch = rootTree.AddNode(
                $"[{catColor}]{group.Key}/[/] [grey]({group.Count()} file(s), {TerminalUI.FormatBytes(groupSize)})[/]");

            foreach (var item in group.Take(8))
            {
                branch.AddNode(
                    $"[white]{Markup.Escape(Path.GetFileName(item.DestinationPath))}[/] [grey]({TerminalUI.FormatBytes(item.SizeBytes)})[/]");
            }

            if (group.Count() > 8)
            {
                branch.AddNode($"[grey italic]... and {group.Count() - 8} more[/]");
            }
        }

        AnsiConsole.Write(
            new Panel(rootTree)
                .Header("[bold cyan] Planned Directory Layout [/]")
                .Border(BoxBorder.Rounded)
                .BorderStyle(Style.Parse("cyan dim")));
        AnsiConsole.WriteLine();

        // 2. Detailed Preview Table showing every planned file move
        var table = TerminalUI.CreateTable(settings.Apply ? "Files Scheduled to Move" : "Sort Preview (Dry Run)");
        table.AddColumn("[cyan]File[/]");
        table.AddColumn(new TableColumn("[cyan]Category[/]").NoWrap());
        table.AddColumn(new TableColumn("[cyan]Size[/]").RightAligned().NoWrap());
        table.AddColumn("[green]Destination[/]");

        foreach (var item in plan)
        {
            var color = GetCategoryColor(item.Category);
            table.AddRow(
                $"[white]{Markup.Escape(item.SourceFile.Name)}[/]",
                $"[{color}]{item.Category}[/]",
                $"[grey78]{TerminalUI.FormatBytes(item.SizeBytes)}[/]",
                $"[green]{Markup.Escape(TerminalUI.ToDisplayPath(fullPath, item.DestinationPath))}[/]");
        }

        AnsiConsole.Write(table);
        AnsiConsole.WriteLine();

        if (skipped.Count > 0)
        {
            AnsiConsole.MarkupLine(
                $"[grey]Note: {skipped.Count} uncategorized file(s) will remain untouched in the root folder.[/]");
            AnsiConsole.WriteLine();
        }

        // Safe default: stop here unless --apply was explicitly supplied
        if (!settings.Apply)
        {
            TerminalUI.WriteWarning(
                "Dry Run — No Files Moved",
                $"Previewed [bold white]{plan.Count}[/] file move(s) across [bold cyan]{plan.Select(p => p.Category).Distinct().Count()}[/] categories.\n" +
                "Re-run with [bold green]--apply[/] to execute these moves.");
            return 0;
        }

        // Execute real moves with a Spectre.Console progress bar
        int moved = 0;
        int failed = 0;

        AnsiConsole.Progress()
            .AutoClear(false)
            .Columns(
                new TaskDescriptionColumn(),
                new ProgressBarColumn
                {
                    CompletedStyle = new Style(Color.SpringGreen2),
                    FinishedStyle = new Style(Color.SpringGreen2),
                    RemainingStyle = new Style(Color.Grey27)
                },
                new PercentageColumn(),
                new SpinnerColumn(Spinner.Known.Dots))
            .Start(ctx =>
            {
                var task = ctx.AddTask("[green]Moving files into category folders...[/]", maxValue: plan.Count);

                foreach (var item in plan)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    try
                    {
                        var destDir = Path.GetDirectoryName(item.DestinationPath)!;
                        Directory.CreateDirectory(destDir);
                        File.Move(item.SourceFile.FullName, item.DestinationPath);
                        moved++;
                    }
                    catch (Exception ex)
                    {
                        failed++;
                        AnsiConsole.MarkupLine(
                            $"[red]Failed to move {Markup.Escape(item.SourceFile.Name)}: {Markup.Escape(ex.Message)}[/]");
                    }
                    task.Increment(1);
                }

                task.Description = $"[green]Moved {moved}/{plan.Count} files[/]";
                task.StopTask();
            });

        AnsiConsole.WriteLine();

        if (failed == 0)
        {
            TerminalUI.WriteSuccess(
                "Sort Complete",
                $"Successfully organized [bold white]{moved}[/] file(s) into [bold cyan]{plan.Select(p => p.Category).Distinct().Count()}[/] category folders.");
            return 0;
        }

        TerminalUI.WriteWarning(
            "Sort Completed with Errors",
            $"Moved [bold green]{moved}[/] file(s), but [bold red]{failed}[/] file(s) could not be moved.");
        return 1;
    }

    private static bool TryResolveCategory(FileInfo file, out string category)
    {
        if (ExtensionMap.TryGetValue(file.Extension, out var mapped))
        {
            category = mapped;
            return true;
        }

        // Treat dotfiles like .env.local as Code
        if (file.Name.StartsWith(".env.", StringComparison.OrdinalIgnoreCase))
        {
            category = "Code";
            return true;
        }

        category = string.Empty;
        return false;
    }

    /// <summary>
    /// Prevents accidentally overwriting an existing file in the destination folder by appending " (1)", " (2)", etc.
    /// </summary>
    private static string ResolveUniqueDestination(
        string categoryDir,
        string fileName,
        HashSet<string> reservedPaths)
    {
        var candidate = Path.Combine(categoryDir, fileName);
        if (!File.Exists(candidate) && !reservedPaths.Contains(candidate))
            return candidate;

        var baseName = Path.GetFileNameWithoutExtension(fileName);
        var ext = Path.GetExtension(fileName);
        int suffix = 1;

        while (true)
        {
            candidate = Path.Combine(categoryDir, $"{baseName} ({suffix}){ext}");
            if (!File.Exists(candidate) && !reservedPaths.Contains(candidate))
                return candidate;
            suffix++;
        }
    }

    private static string GetCategoryColor(string category) => category switch
    {
        "Images" => "bold magenta",
        "Videos" => "bold orange1",
        "Audio" => "bold cyan",
        "Code" => "bold green",
        "Archives" => "bold yellow",
        "Docs" => "bold deepskyblue1",
        _ => "white"
    };
}
