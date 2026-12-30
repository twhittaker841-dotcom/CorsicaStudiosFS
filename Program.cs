using Spectre.Console;
using Spectre.Console.Cli;

namespace CorsicaStudiosFS;

/// <summary>
/// Entry point for CorsicaStudiosFS — a real file forensics, security auditing,
/// AES-256 encryption, and smart directory management CLI built with .NET & Spectre.Console.
///
/// - Run with arguments (e.g. `corsicafs dupes .`) to execute a subcommand directly.
/// - Double-click the executable (no arguments) to open the interactive dark-terminal launcher menu.
/// </summary>
public static class Program
{
    public static int Main(string[] args)
    {
        Console.Title = "Corsica Studios FS — Forensics & Security Suite";

        var app = BuildCommandApp();

        // If launched with no arguments (e.g. double-clicking CorsicaStudiosFS.exe on Windows),
        // stay open in an interactive dark-terminal menu instead of closing immediately.
        if (args.Length == 0 && !Console.IsInputRedirected)
        {
            return RunInteractiveLauncher(app);
        }

        try
        {
            return app.Run(args);
        }
        catch (Exception ex)
        {
            TerminalUI.WriteError("Unhandled Error", ex.Message);
            return 1;
        }
    }

    private static CommandApp BuildCommandApp()
    {
        var app = new CommandApp();

        app.Configure(config =>
        {
            config.SetApplicationName("corsicafs");
            config.SetApplicationVersion("1.0.0");

            // 1. Live filesystem monitor
            config.AddCommand<WatchCommand>("watch")
                .WithDescription("Watch a directory in real time for Created, Changed, Renamed, and Deleted file events.")
                .WithExample(["watch", "."])
                .WithExample(["watch", "/path/to/project"]);

            // 2. Real SHA256 duplicate finder + largest files breakdown chart
            config.AddCommand<DupesCommand>("dupes")
                .WithDescription("Recursively scan a folder, detect exact SHA256 duplicates, and chart the Top 10 largest files.")
                .WithExample(["dupes", "."])
                .WithExample(["dupes", "/path/to/folder", "--skip-build"]);

            // 3. Real Regex secret & credential security auditor
            config.AddCommand<AuditCommand>("audit")
                .WithDescription("Recursively audit code and text files for exposed API keys, Bearer tokens, private keys, and hardcoded passwords.")
                .WithExample(["audit", "."])
                .WithExample(["audit", "/path/to/repo", "--include-build"]);

            // 4. Real PBKDF2 + AES-256 + HMAC-SHA256 file encryption & decryption
            config.AddCommand<LockCommand>("lock")
                .WithDescription("Encrypt a file into an authenticated AES-256 .crs vault using PBKDF2 + random salt + IV + HMAC-SHA256.")
                .WithExample(["lock", "secrets.txt"])
                .WithExample(["lock", "notes.md", "--delete-original"]);

            config.AddCommand<UnlockCommand>("unlock")
                .WithDescription("Verify integrity and decrypt a .crs file back to its original contents.")
                .WithExample(["unlock", "secrets.txt.crs"])
                .WithExample(["unlock", "secrets.txt.crs", "--out", "restored.txt"]);

            // 5. Smart file organizer (safe preview by default; moves only with --apply)
            config.AddCommand<SortCommand>("sort")
                .WithDescription("Group files by category (Images, Videos, Audio, Code, Archives, Docs). Previews safely by default; pass --apply to move.")
                .WithExample(["sort", "~/Downloads"])
                .WithExample(["sort", "~/Downloads", "--apply"]);
        });

        return app;
    }

    /// <summary>
    /// Interactive menu shown when double-clicking the executable directly on Windows/macOS/Linux.
    /// Supports drag-and-dropping folders or files straight into the terminal prompt.
    /// </summary>
    private static int RunInteractiveLauncher(CommandApp app)
    {
        while (true)
        {
            AnsiConsole.Clear();
            AnsiConsole.Write(
                new FigletText("CORSICA FS")
                    .LeftJustified()
                    .Color(Color.Cyan1));
            AnsiConsole.MarkupLine(
                "[grey]Corsica Studios File Forensics, Security & Vault Suite[/] [cyan]v1.0.0[/]");
            AnsiConsole.MarkupLine(
                "[grey]Tip: You can drag & drop any folder or file straight into the path prompt.[/]");
            AnsiConsole.WriteLine();

            var choice = AnsiConsole.Prompt(
                new SelectionPrompt<string>()
                    .Title("[bold cyan]Choose a tool to run:[/]")
                    .HighlightStyle(Style.Parse("bold black on cyan1"))
                    .AddChoices(
                        "1. Watch Folder Live        (watch)",
                        "2. Find SHA256 Duplicates   (dupes)",
                        "3. Audit Exposed Secrets    (audit)",
                        "4. Lock File (.crs Vault)   (lock)",
                        "5. Unlock .crs Vault File   (unlock)",
                        "6. Sort Folder by Type      (sort)",
                        "0. Exit"));

            if (choice.StartsWith("0."))
            {
                AnsiConsole.MarkupLine("[grey]Goodbye from Corsica Studios FS.[/]");
                return 0;
            }

            AnsiConsole.WriteLine();

            try
            {
                if (choice.StartsWith("1."))
                {
                    var dir = PromptCleanPath("Folder path to watch:", Directory.GetCurrentDirectory());
                    app.Run(["watch", dir]);
                }
                else if (choice.StartsWith("2."))
                {
                    var dir = PromptCleanPath("Folder path to scan for duplicates:", Directory.GetCurrentDirectory());
                    var skipBuild = AnsiConsole.Confirm("Skip build/dependency folders (bin, obj, node_modules, .git)?", defaultValue: false);
                    app.Run(skipBuild ? ["dupes", dir, "--skip-build"] : ["dupes", dir]);
                }
                else if (choice.StartsWith("3."))
                {
                    var dir = PromptCleanPath("Folder path to audit for secrets:", Directory.GetCurrentDirectory());
                    app.Run(["audit", dir]);
                }
                else if (choice.StartsWith("4."))
                {
                    var file = PromptCleanPath("File path to encrypt into .crs:", string.Empty);
                    var delOrig = AnsiConsole.Confirm("Delete original unencrypted file after locking?", defaultValue: false);
                    app.Run(delOrig ? ["lock", file, "--delete-original"] : ["lock", file]);
                }
                else if (choice.StartsWith("5."))
                {
                    var file = PromptCleanPath(".crs file path to unlock:", string.Empty);
                    app.Run(["unlock", file]);
                }
                else if (choice.StartsWith("6."))
                {
                    var dir = PromptCleanPath("Folder path to sort by file type:", Directory.GetCurrentDirectory());
                    app.Run(["sort", dir]);
                    AnsiConsole.WriteLine();
                    if (AnsiConsole.Confirm("[yellow]Apply these moves now?[/]", defaultValue: false))
                    {
                        app.Run(["sort", dir, "--apply"]);
                    }
                }
            }
            catch (Exception ex)
            {
                TerminalUI.WriteError("Command Error", ex.Message);
            }

            AnsiConsole.WriteLine();
            AnsiConsole.MarkupLine("[grey]Press [cyan]Enter[/] to return to the menu...[/]");
            Console.ReadLine();
        }
    }

    /// <summary>
    /// Prompts for a file or folder path and strips quotes added by Windows drag-and-drop.
    /// </summary>
    private static string PromptCleanPath(string label, string defaultPath)
    {
        var prompt = new TextPrompt<string>($"[cyan]{Markup.Escape(label)}[/]")
            .PromptStyle("white");

        if (!string.IsNullOrWhiteSpace(defaultPath))
        {
            prompt.DefaultValue(defaultPath);
        }

        var raw = AnsiConsole.Prompt(prompt);
        return raw.Trim().Trim('"', '\'');
    }
}
