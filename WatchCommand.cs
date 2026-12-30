using System.ComponentModel;
using Spectre.Console;
using Spectre.Console.Cli;

namespace CorsicaStudiosFS;

/// <summary>
/// Settings for the <c>watch</c> subcommand.
/// </summary>
public sealed class WatchSettings : CommandSettings
{
    [CommandArgument(0, "<path>")]
    [Description("Target directory to monitor recursively for live file events.")]
    public string TargetPath { get; init; } = ".";

    [CommandOption("-f|--filter")]
    [Description("Optional filename filter pattern (default: *).")]
    [DefaultValue("*")]
    public string Filter { get; init; } = "*";
}

/// <summary>
/// Live filesystem event monitor using <see cref="FileSystemWatcher"/> with subdirectory tracking.
/// Streams real Created, Changed, Renamed, and Deleted events with timestamps and file sizes.
/// </summary>
public sealed class WatchCommand : AsyncCommand<WatchSettings>
{
    private readonly object _consoleLock = new();
    private int _createdCount;
    private int _changedCount;
    private int _renamedCount;
    private int _deletedCount;

    public override async Task<int> ExecuteAsync(
        CommandContext context,
        WatchSettings settings,
        CancellationToken cancellationToken)
    {
        var fullPath = Path.GetFullPath(settings.TargetPath);
        if (!Directory.Exists(fullPath))
        {
            TerminalUI.WriteError("Directory Not Found", $"Cannot watch '{fullPath}' because the directory does not exist.");
            return 1;
        }

        TerminalUI.WriteBanner("watch", fullPath);

        // Display live monitor configuration panel
        var infoGrid = new Grid()
            .AddColumn(new GridColumn().NoWrap().PadRight(3))
            .AddColumn();
        infoGrid.AddRow("[cyan]Filter[/]", $"[white]{Markup.Escape(settings.Filter)}[/]");
        infoGrid.AddRow("[cyan]Subdirectories[/]", "[green]Enabled (IncludeSubdirectories = true)[/]");
        infoGrid.AddRow("[cyan]Controls[/]", "[yellow]Press Ctrl+C to stop monitoring and print summary[/]");

        AnsiConsole.Write(
            new Panel(infoGrid)
                .Header("[bold cyan] Live FileSystemWatcher Active [/]")
                .Border(BoxBorder.Rounded)
                .BorderStyle(Style.Parse("cyan dim")));
        AnsiConsole.WriteLine();

        // Column header for the live event stream
        AnsiConsole.MarkupLine("[grey]TIMESTAMP    │ EVENT    │ SIZE       │ PATH[/]");
        AnsiConsole.MarkupLine("[grey35]─────────────┼──────────┼────────────┼──────────────────────────────────────────────[/]");

        using var stopSignal = new ManualResetEventSlim(false);
        ConsoleCancelEventHandler cancelHandler = (_, e) =>
        {
            e.Cancel = true; // Handle Ctrl+C gracefully so we can print the session summary
            stopSignal.Set();
        };
        Console.CancelKeyPress += cancelHandler;

        using var watcher = new FileSystemWatcher(fullPath, settings.Filter)
        {
            IncludeSubdirectories = true,
            InternalBufferSize = 64 * 1024, // 64 KB buffer to reduce dropped bursts
            NotifyFilter =
                NotifyFilters.FileName |
                NotifyFilters.DirectoryName |
                NotifyFilters.Size |
                NotifyFilters.LastWrite |
                NotifyFilters.CreationTime
        };

        watcher.Created += (_, e) =>
        {
            Interlocked.Increment(ref _createdCount);
            LogEvent("CREATED", "bold green", fullPath, e.FullPath, TryReadSize(e.FullPath));
        };

        watcher.Changed += (_, e) =>
        {
            Interlocked.Increment(ref _changedCount);
            LogEvent("CHANGED", "bold cyan", fullPath, e.FullPath, TryReadSize(e.FullPath));
        };

        watcher.Deleted += (_, e) =>
        {
            Interlocked.Increment(ref _deletedCount);
            LogEvent("DELETED", "bold red", fullPath, e.FullPath, "—");
        };

        watcher.Renamed += (_, e) =>
        {
            Interlocked.Increment(ref _renamedCount);
            var oldRel = TerminalUI.ToDisplayPath(fullPath, e.OldFullPath);
            var newRel = TerminalUI.ToDisplayPath(fullPath, e.FullPath);
            var sizeStr = TryReadSize(e.FullPath);
            LogEvent("RENAMED", "bold yellow", fullPath, $"{oldRel} -> {newRel}", sizeStr, isAlreadyFormattedPath: true);
        };

        watcher.Error += (_, e) =>
        {
            lock (_consoleLock)
            {
                var ts = DateTime.Now.ToString("HH:mm:ss.fff");
                AnsiConsole.MarkupLine(
                    $"[grey]{ts}[/] │ [bold red]{"ERROR",-8}[/] │ [grey]{"—",-10}[/] │ [red]{Markup.Escape(e.GetException().Message)}[/]");
            }
        };

        // Start listening for real OS filesystem notifications
        watcher.EnableRaisingEvents = true;

        try
        {
            await Task.Run(() =>
            {
                WaitHandle.WaitAny([stopSignal.WaitHandle, cancellationToken.WaitHandle]);
            }, CancellationToken.None);
        }
        finally
        {
            watcher.EnableRaisingEvents = false;
            Console.CancelKeyPress -= cancelHandler;
        }

        // Print concise session summary when monitoring stops
        AnsiConsole.WriteLine();
        var summary = TerminalUI.CreateTable("Watch Session Summary");
        summary.AddColumn("[cyan]Event Type[/]");
        summary.AddColumn(new TableColumn("[cyan]Count[/]").RightAligned());

        summary.AddRow("[green]Created[/]", $"[white]{_createdCount}[/]");
        summary.AddRow("[cyan]Changed[/]", $"[white]{_changedCount}[/]");
        summary.AddRow("[yellow]Renamed[/]", $"[white]{_renamedCount}[/]");
        summary.AddRow("[red]Deleted[/]", $"[white]{_deletedCount}[/]");
        summary.AddRow("[bold white]Total[/]", $"[bold cyan]{_createdCount + _changedCount + _renamedCount + _deletedCount}[/]");

        AnsiConsole.Write(summary);
        return 0;
    }

    private void LogEvent(
        string label,
        string colorStyle,
        string rootDir,
        string pathOrDescription,
        string sizeText,
        bool isAlreadyFormattedPath = false)
    {
        var timestamp = DateTime.Now.ToString("HH:mm:ss.fff");
        var displayPath = isAlreadyFormattedPath
            ? pathOrDescription
            : TerminalUI.ToDisplayPath(rootDir, pathOrDescription);

        lock (_consoleLock)
        {
            AnsiConsole.MarkupLine(
                $"[grey]{timestamp}[/] │ [{colorStyle}]{label,-8}[/] │ [grey78]{Markup.Escape(sizeText),-10}[/] │ [white]{Markup.Escape(displayPath)}[/]");
        }
    }

    /// <summary>
    /// Safely reads a file's current byte length. Returns "dir" for directories
    /// or "—" if the file was deleted/locked mid-write.
    /// </summary>
    private static string TryReadSize(string path)
    {
        try
        {
            if (Directory.Exists(path))
                return "<dir>";

            if (!File.Exists(path))
                return "—";

            var info = new FileInfo(path);
            return TerminalUI.FormatBytes(info.Length);
        }
        catch
        {
            return "—";
        }
    }
}
