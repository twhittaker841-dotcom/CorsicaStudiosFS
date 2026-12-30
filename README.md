# CorsicaStudiosFS (`corsicafs`)

A real, multi-command C# (.NET) file forensics, security auditing, AES-256 vault encryption, and smart folder organizer CLI built with **Spectre.Console** and **Spectre.Console.Cli** — by **Corsica Studios**.

## Quick Start (Double-Click on Windows)

1. Download **`CorsicaStudiosFS.exe`** from the [Releases](https://github.com/twhittaker841-dotcom/CorsicaStudiosFS/releases) page (no .NET install required — it's self-contained!).
2. Put it on your Desktop (or any folder) and **double-click** it to open the interactive dark-terminal menu.
3. You can **drag & drop** any folder or file straight into the path prompt!

## CLI Commands (PowerShell / Terminal)

```powershell
# 1. Live filesystem monitor (Created, Changed, Renamed, Deleted with timestamps & sizes)
.\CorsicaStudiosFS.exe watch C:\path\to\folder

# 2. Exact SHA256 duplicate detector + wasted space + Top 10 Largest Files chart
.\CorsicaStudiosFS.exe dupes C:\path\to\folder

# 3. Security audit for exposed API keys, Bearer tokens, private keys & hardcoded passwords
.\CorsicaStudiosFS.exe audit C:\path\to\repo

# 4. Lock / unlock files using PBKDF2-SHA256 (600,000 iterations) + AES-256-CBC + HMAC-SHA256
.\CorsicaStudiosFS.exe lock secrets.txt
.\CorsicaStudiosFS.exe unlock secrets.txt.crs

# 5. Smart file sorter (safe dry-run preview by default; pass --apply to move files)
.\CorsicaStudiosFS.exe sort C:\Users\You\Downloads
.\CorsicaStudiosFS.exe sort C:\Users\You\Downloads --apply
```

## Building from Source

```bash
dotnet build
dotnet run -- dupes .
dotnet run -- audit .
```

## Project Structure

- `Program.cs` — CLI command registration & double-click interactive menu launcher
- `TerminalUI.cs` — Dark-terminal Spectre.Console styling, byte formatting & safe recursive traversal
- `WatchCommand.cs` — `watch <path>` live `FileSystemWatcher` stream
- `DupesCommand.cs` — `dupes <path>` streaming SHA256 duplicate scanner & Top 10 BreakdownChart
- `AuditCommand.cs` — `audit <path>` compiled Regex secret auditor with redaction
- `CryptoCommands.cs` — `lock <file>` & `unlock <file>` authenticated `.crs` AES-256 vault
- `SortCommand.cs` — `sort <path> [--apply]` tree preview & collision-safe file organizer
