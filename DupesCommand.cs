using System.ComponentModel;
using System.Security.Cryptography;
using Spectre.Console;
using Spectre.Console.Cli;

namespace CorsicaStudiosFS;

/// <summary>
/// Settings for the <c>dupes</c> subcommand.
/// </summary>
public sealed class DupesSettings : CommandSettings
{
    [CommandArgument(0, "<path>")]
    [Description("Root directory to recursively scan for duplicate files and largest files.")]
    public string TargetPath { get; init; } = ".";

    [CommandOption("--skip-build")]
    [Description("Skip common build/dependency folders (bin, obj, .git, node_modules).")]
    [DefaultValue(false)]
    public bool SkipBuildDirs { get; init; }
}

/// <summary>
/// Recursively scans a directory with a live Spectre.Console progress bar, computes real SHA256
/// hashes to identify exact duplicate files, calculates wasted storage, and renders both a
/// Duplicate Files table and a Top 10 Largest Files BreakdownChart.
/// </summary>
public sealed class DupesCommand : Command<DupesSettings>
{
    private sealed record DuplicateGroup(string Sha256Hex, long FileSize, List<FileInfo> Files)
    {
        public long WastedBytes => FileSize * (Files.Count - 1);
    }

    // Sharp dark-terminal palette for the Top 10 Largest Files breakdown chart
    private static readonly Color[] ChartColors =
    [
        Color.Cyan1,
        Color.SpringGreen2,
        Color.Gold1,
        Color.DeepSkyBlue1,
        Color.MediumPurple2,
        Color.Orange1,
        Color.Turquoise2,
        Color.Chartreuse2,
        Color.HotPink,
        Color.LightSlateGrey
    ];

    public override int Execute(
        CommandContext context,
        DupesSettings settings,
        CancellationToken cancellationToken)
    {
        var fullPath = Path.GetFullPath(settings.TargetPath);
        if (!Directory.Exists(fullPath))
        {
            TerminalUI.WriteError("Directory Not Found", $"Cannot scan '{fullPath}' because the directory does not exist.");
            return 1;
        }

        TerminalUI.WriteBanner("dupes", fullPath);

        var skipDirs = settings.SkipBuildDirs
            ? new HashSet<string>(TerminalUI.IgnoredBuildDirs, StringComparer.OrdinalIgnoreCase)
            : null;

        List<FileInfo> allFiles = [];
        List<DuplicateGroup> duplicateGroups = [];
        int hashErrors = 0;

        // Run discovery + real SHA256 hashing inside a Spectre.Console multi-task progress bar
        AnsiConsole.Progress()
            .AutoClear(false)
            .HideCompleted(false)
            .Columns(
                new TaskDescriptionColumn(),
                new ProgressBarColumn
                {
                    CompletedStyle = new Style(Color.Cyan1),
                    FinishedStyle = new Style(Color.SpringGreen2),
                    RemainingStyle = new Style(Color.Grey27)
                },
                new PercentageColumn(),
                new RemainingTimeColumn(),
                new SpinnerColumn(Spinner.Known.Dots))
            .Start(ctx =>
            {
                // Phase 1: Recursive directory crawl
                var scanTask = ctx.AddTask("[cyan]Discovering files...[/]", autoStart: true);
                scanTask.IsIndeterminate = true;

                allFiles = TerminalUI.SafeEnumerateFiles(
                    fullPath,
                    skipDirs,
                    count => scanTask.Description = $"[cyan]Discovering files...[/] [grey]({count:N0} found)[/]");

                scanTask.IsIndeterminate = false;
                scanTask.MaxValue = Math.Max(1, allFiles.Count);
                scanTask.Value = scanTask.MaxValue;
                scanTask.Description = $"[green]Discovered {allFiles.Count:N0} files[/]";
                scanTask.StopTask();

                // Phase 2: Pre-group by exact byte size (files with unique sizes can never have identical SHA256 hashes)
                var sizeBuckets = allFiles
                    .Where(f => TryGetLength(f) > 0)
                    .GroupBy(TryGetLength)
                    .Where(g => g.Count() > 1)
                    .ToList();

                var candidates = sizeBuckets.SelectMany(g => g).ToList();

                var hashTask = ctx.AddTask(
                    $"[yellow]Computing SHA256 hashes ({candidates.Count:N0} candidates)...[/]",
                    maxValue: Math.Max(1, candidates.Count));

                var hashMap = new Dictionary<string, List<FileInfo>>(StringComparer.OrdinalIgnoreCase);

                foreach (var file in candidates)
                {
                    cancellationToken.ThrowIfCancellationRequested();

                    try
                    {
                        var hex = ComputeSha256Hex(file.FullName);
                        if (!hashMap.TryGetValue(hex, out var list))
                        {
                            list = [];
                            hashMap[hex] = list;
                        }
                        list.Add(file);
                    }
                    catch
                    {
                        hashErrors++;
                    }

                    hashTask.Increment(1);
                }

                if (candidates.Count == 0)
                {
                    hashTask.Value = hashTask.MaxValue;
                }

                hashTask.Description = $"[green]Hashed {candidates.Count:N0} candidate files (SHA256)[/]";
                hashTask.StopTask();

                duplicateGroups = hashMap
                    .Where(kvp => kvp.Value.Count > 1)
                    .Select(kvp => new DuplicateGroup(kvp.Key, TryGetLength(kvp.Value[0]), kvp.Value))
                    .OrderByDescending(g => g.WastedBytes)
                    .ToList();
            });

        AnsiConsole.WriteLine();

        // Calculate real aggregate metrics
        long totalBytes = allFiles.Sum(TryGetLength);
        int duplicateFileCopies = duplicateGroups.Sum(g => g.Files.Count - 1);
        long wastedBytes = duplicateGroups.Sum(g => g.WastedBytes);
        double wastedPct = totalBytes > 0 ? (double)wastedBytes / totalBytes * 100.0 : 0.0;

        // 1. Forensics Summary Panel
        var summaryGrid = new Grid()
            .AddColumn(new GridColumn().NoWrap().PadRight(3))
            .AddColumn(new GridColumn().NoWrap().PadRight(6))
            .AddColumn(new GridColumn().NoWrap().PadRight(3))
            .AddColumn();

        summaryGrid.AddRow(
            "[cyan]Files Scanned[/]", $"[bold white]{allFiles.Count:N0}[/]",
            "[cyan]Duplicate Groups[/]", duplicateGroups.Count > 0 ? $"[bold yellow]{duplicateGroups.Count:N0}[/]" : "[bold green]0[/]");
        summaryGrid.AddRow(
            "[cyan]Total Size[/]", $"[bold white]{TerminalUI.FormatBytes(totalBytes)}[/]",
            "[cyan]Extra Copies[/]", duplicateFileCopies > 0 ? $"[bold yellow]{duplicateFileCopies:N0}[/]" : "[bold green]0[/]");
        summaryGrid.AddRow(
            "[cyan]Wasted Space[/]",
            wastedBytes > 0
                ? $"[bold red]{TerminalUI.FormatBytes(wastedBytes)}[/] [grey]({wastedPct:0.0}%)[/]"
                : "[bold green]0 B (0.0%)[/]",
            "[cyan]Read Errors[/]",
            hashErrors > 0 ? $"[yellow]{hashErrors}[/]" : "[grey]0[/]");

        AnsiConsole.Write(
            new Panel(summaryGrid)
                .Header("[bold cyan] SHA256 Duplicate Forensics Summary [/]")
                .Border(BoxBorder.Rounded)
                .BorderStyle(Style.Parse(duplicateGroups.Count > 0 ? "yellow" : "green")));
        AnsiConsole.WriteLine();

        // 2. Duplicate Files Table
        if (duplicateGroups.Count == 0)
        {
            TerminalUI.WriteSuccess(
                "Zero Exact Duplicates",
                "[green]No byte-identical duplicate files were detected across the scanned directory.[/]");
        }
        else
        {
            var dupeTable = TerminalUI.CreateTable("Duplicate Files (Exact SHA256 Matches)");
            dupeTable.AddColumn(new TableColumn("[cyan]#[/]").RightAligned());
            dupeTable.AddColumn(new TableColumn("[cyan]SHA256[/]").NoWrap());
            dupeTable.AddColumn(new TableColumn("[cyan]Each[/]").RightAligned().NoWrap());
            dupeTable.AddColumn(new TableColumn("[yellow]Wasted[/]").RightAligned().NoWrap());
            dupeTable.AddColumn("[cyan]Matching File Paths[/]");

            for (int i = 0; i < duplicateGroups.Count; i++)
            {
                var group = duplicateGroups[i];
                var pathLines = string.Join(
                    "\n",
                    group.Files.Select((f, idx) =>
                    {
                        var rel = Markup.Escape(TerminalUI.ToDisplayPath(fullPath, f.FullName));
                        return idx == 0 ? $"[green]●[/] [white]{rel}[/]" : $"[yellow]↳[/] [grey78]{rel}[/]";
                    }));

                dupeTable.AddRow(
                    $"[grey]{i + 1}[/]",
                    $"[cyan]{group.Sha256Hex[..12]}[/]",
                    $"[white]{TerminalUI.FormatBytes(group.FileSize)}[/]",
                    $"[bold yellow]{TerminalUI.FormatBytes(group.WastedBytes)}[/]",
                    pathLines);
            }

            AnsiConsole.Write(dupeTable);
        }

        AnsiConsole.WriteLine();

        // 3. Top 10 Largest Files BreakdownChart + Compact Table
        var topLargest = allFiles
            .Select(f => new { File = f, Size = TryGetLength(f) })
            .Where(x => x.Size > 0)
            .OrderByDescending(x => x.Size)
            .Take(10)
            .ToList();

        if (topLargest.Count > 0)
        {
            var chart = new BreakdownChart()
                .FullSize()
                .UseValueFormatter((value, _) => TerminalUI.FormatBytes((long)value));

            for (int i = 0; i < topLargest.Count; i++)
            {
                var item = topLargest[i];
                var shortLabel = item.File.Name.Length > 28
                    ? item.File.Name[..25] + "..."
                    : item.File.Name;
                chart.AddItem(shortLabel, item.Size, ChartColors[i % ChartColors.Length]);
            }

            AnsiConsole.Write(
                new Panel(chart)
                    .Header("[bold cyan] Top 10 Largest Files Breakdown [/]")
                    .Border(BoxBorder.Rounded)
                    .BorderStyle(Style.Parse("cyan dim")));
            AnsiConsole.WriteLine();

            var topTable = TerminalUI.CreateTable("Top 10 Largest Files");
            topTable.AddColumn(new TableColumn("[cyan]Rank[/]").RightAligned());
            topTable.AddColumn(new TableColumn("[cyan]Size[/]").RightAligned().NoWrap());
            topTable.AddColumn(new TableColumn("[cyan]% Total[/]").RightAligned().NoWrap());
            topTable.AddColumn("[cyan]Relative Path[/]");

            for (int i = 0; i < topLargest.Count; i++)
            {
                var item = topLargest[i];
                double pct = totalBytes > 0 ? (double)item.Size / totalBytes * 100.0 : 0.0;
                topTable.AddRow(
                    $"[grey]{i + 1}[/]",
                    $"[bold green]{TerminalUI.FormatBytes(item.Size)}[/]",
                    $"[grey78]{pct:0.0}%[/]",
                    $"[white]{Markup.Escape(TerminalUI.ToDisplayPath(fullPath, item.File.FullName))}[/]");
            }

            AnsiConsole.Write(topTable);
        }

        return 0;
    }

    /// <summary>
    /// Computes the real SHA256 hex digest of a file using streaming I/O so large files stay memory-safe.
    /// </summary>
    private static string ComputeSha256Hex(string filePath)
    {
        using var stream = new FileStream(
            filePath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite,
            bufferSize: 81920);
        using var sha = SHA256.Create();
        var hashBytes = sha.ComputeHash(stream);
        return Convert.ToHexString(hashBytes).ToLowerInvariant();
    }

    private static long TryGetLength(FileInfo file)
    {
        try
        {
            return file.Length;
        }
        catch
        {
            return 0;
        }
    }
}
