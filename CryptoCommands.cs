using System.ComponentModel;
using System.Security.Cryptography;
using System.Text;
using Spectre.Console;
using Spectre.Console.Cli;

namespace CorsicaStudiosFS;

/// <summary>
/// Shared binary format and PBKDF2 + AES-256-CBC + HMAC-SHA256 (Encrypt-then-MAC) helpers
/// for CorsicaStudiosFS <c>.crs</c> encrypted vault files.
///
/// File layout of a .crs file:
///   [0..3]   Magic bytes: "CRSF" (4 bytes)
///   [4]      Format version: 0x01 (1 byte)
///   [5..20]  Random PBKDF2 salt (16 bytes)
///   [21..36] Random AES-256 IV (16 bytes)
///   [37..68] HMAC-SHA256 tag over (Magic + Version + Salt + IV + Ciphertext) (32 bytes)
///   [69..]   AES-256-CBC (PKCS7) encrypted payload
/// </summary>
internal static class CrsVaultCrypto
{
    public static readonly byte[] Magic = "CRSF"u8.ToArray();
    public const byte FormatVersion = 0x01;
    public const int SaltSize = 16;
    public const int IvSize = 16;
    public const int HmacSize = 32;
    public const int AesKeySize = 32; // 256-bit AES key
    public const int HmacKeySize = 32; // 256-bit HMAC key
    public const int Pbkdf2Iterations = 600_000;
    public const int HeaderWithoutMacSize = 4 + 1 + SaltSize + IvSize; // 37 bytes
    public const int FullHeaderSize = HeaderWithoutMacSize + HmacSize; // 69 bytes

    /// <summary>
    /// Derives independent 256-bit AES encryption and 256-bit HMAC-SHA256 integrity keys
    /// using <see cref="Rfc2898DeriveBytes"/> (PBKDF2-HMAC-SHA256).
    /// </summary>
    public static (byte[] AesKey, byte[] HmacKey) DeriveKeys(string password, byte[] salt)
    {
        var passwordBytes = Encoding.UTF8.GetBytes(password);
        try
        {
            var keyMaterial = Rfc2898DeriveBytes.Pbkdf2(
                passwordBytes,
                salt,
                Pbkdf2Iterations,
                HashAlgorithmName.SHA256,
                AesKeySize + HmacKeySize);

            var aesKey = keyMaterial[..AesKeySize];
            var hmacKey = keyMaterial[AesKeySize..];
            CryptographicOperations.ZeroMemory(keyMaterial);
            return (aesKey, hmacKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
        }
    }

    /// <summary>
    /// Prompts securely for a masked password using Spectre.Console's Secret('*') mask.
    /// Supports an optional environment variable override for automated scripts without exposing passwords in CLI args.
    /// </summary>
    public static string PromptPassword(string promptTitle, string? passwordEnvVar, bool requireConfirmation)
    {
        if (!string.IsNullOrWhiteSpace(passwordEnvVar))
        {
            var envVal = Environment.GetEnvironmentVariable(passwordEnvVar);
            if (!string.IsNullOrEmpty(envVal))
                return envVal;
        }

        var password = AnsiConsole.Prompt(
            new TextPrompt<string>($"[cyan]{Markup.Escape(promptTitle)}[/]")
                .PromptStyle("green")
                .Secret('*')
                .Validate(input =>
                    string.IsNullOrEmpty(input)
                        ? ValidationResult.Error("[red]Password cannot be empty.[/]")
                        : ValidationResult.Success()));

        if (requireConfirmation)
        {
            var confirm = AnsiConsole.Prompt(
                new TextPrompt<string>("[cyan]Confirm password:[/]")
                    .PromptStyle("green")
                    .Secret('*'));

            if (!string.Equals(password, confirm, StringComparison.Ordinal))
                throw new InvalidOperationException("Passwords do not match. File was not encrypted.");
        }

        return password;
    }

    /// <summary>
    /// Computes HMAC-SHA256 over the immutable prefix (Magic + Version + Salt + IV) followed by the ciphertext bytes.
    /// </summary>
    public static byte[] ComputeFileHmac(byte[] hmacKey, byte[] headerPrefix, Stream ciphertextStream)
    {
        using var hmac = new HMACSHA256(hmacKey);
        hmac.TransformBlock(headerPrefix, 0, headerPrefix.Length, null, 0);

        byte[] buffer = new byte[81920];
        int bytesRead;
        while ((bytesRead = ciphertextStream.Read(buffer, 0, buffer.Length)) > 0)
        {
            hmac.TransformBlock(buffer, 0, bytesRead, null, 0);
        }

        hmac.TransformFinalBlock([], 0, 0);
        return hmac.Hash ?? throw new CryptographicException("Failed to compute HMAC-SHA256 tag.");
    }
}

/// <summary>
/// Settings for the <c>lock</c> subcommand.
/// </summary>
public sealed class LockSettings : CommandSettings
{
    [CommandArgument(0, "<file>")]
    [Description("Path to the file to encrypt into a .crs vault.")]
    public string FilePath { get; init; } = string.Empty;

    [CommandOption("-o|--out")]
    [Description("Optional custom output path (default: <file>.crs).")]
    public string? OutputPath { get; init; }

    [CommandOption("--delete-original")]
    [Description("Delete the unencrypted source file after encryption succeeds.")]
    [DefaultValue(false)]
    public bool DeleteOriginal { get; init; }

    [CommandOption("--password-env")]
    [Description("Optional environment variable name holding the password (otherwise prompts interactively with '*').")]
    public string? PasswordEnvVar { get; init; }
}

/// <summary>
/// Encrypts any file into a real PBKDF2 + AES-256-CBC + HMAC-SHA256 authenticated <c>.crs</c> vault.
/// </summary>
public sealed class LockCommand : Command<LockSettings>
{
    public override int Execute(
        CommandContext context,
        LockSettings settings,
        CancellationToken cancellationToken)
    {
        var inputPath = Path.GetFullPath(settings.FilePath);
        if (!File.Exists(inputPath))
        {
            TerminalUI.WriteError("File Not Found", $"Cannot lock '{inputPath}' because the file does not exist.");
            return 1;
        }

        var outputPath = string.IsNullOrWhiteSpace(settings.OutputPath)
            ? inputPath + ".crs"
            : Path.GetFullPath(settings.OutputPath);

        TerminalUI.WriteBanner("lock", inputPath);

        string password;
        try
        {
            password = CrsVaultCrypto.PromptPassword(
                "Enter vault password:",
                settings.PasswordEnvVar,
                requireConfirmation: true);
        }
        catch (InvalidOperationException ex)
        {
            TerminalUI.WriteError("Password Mismatch", ex.Message);
            return 1;
        }

        byte[] salt = new byte[CrsVaultCrypto.SaltSize];
        byte[] iv = new byte[CrsVaultCrypto.IvSize];
        RandomNumberGenerator.Fill(salt);
        RandomNumberGenerator.Fill(iv);

        byte[]? aesKey = null;
        byte[]? hmacKey = null;
        string tempOutput = outputPath + ".tmp";

        try
        {
            AnsiConsole.Status()
                .Spinner(Spinner.Known.Dots)
                .SpinnerStyle(Style.Parse("cyan"))
                .Start("[cyan]Deriving 256-bit key (PBKDF2-SHA256, 600,000 iterations) & encrypting...[/]", _ =>
                {
                    (aesKey, hmacKey) = CrsVaultCrypto.DeriveKeys(password, salt);

                    // Build immutable 37-byte header prefix: Magic + Version + Salt + IV
                    byte[] headerPrefix = new byte[CrsVaultCrypto.HeaderWithoutMacSize];
                    Buffer.BlockCopy(CrsVaultCrypto.Magic, 0, headerPrefix, 0, 4);
                    headerPrefix[4] = CrsVaultCrypto.FormatVersion;
                    Buffer.BlockCopy(salt, 0, headerPrefix, 5, CrsVaultCrypto.SaltSize);
                    Buffer.BlockCopy(iv, 0, headerPrefix, 21, CrsVaultCrypto.IvSize);

                    using var outFs = new FileStream(tempOutput, FileMode.Create, FileAccess.ReadWrite, FileShare.None);

                    // Write prefix + 32-byte placeholder for HMAC tag (filled in once ciphertext finishes)
                    outFs.Write(headerPrefix, 0, headerPrefix.Length);
                    outFs.Write(new byte[CrsVaultCrypto.HmacSize], 0, CrsVaultCrypto.HmacSize);

                    // Stream-encrypt source file using real AES-256-CBC + PKCS7
                    using (var aes = Aes.Create())
                    {
                        aes.KeySize = 256;
                        aes.Key = aesKey;
                        aes.IV = iv;
                        aes.Mode = CipherMode.CBC;
                        aes.Padding = PaddingMode.PKCS7;

                        using var encryptor = aes.CreateEncryptor();
                        using var cryptoStream = new CryptoStream(outFs, encryptor, CryptoStreamMode.Write, leaveOpen: true);
                        using var inFs = new FileStream(inputPath, FileMode.Open, FileAccess.Read, FileShare.Read);
                        inFs.CopyTo(cryptoStream);
                        cryptoStream.FlushFinalBlock();
                    }

                    // Rewind to start of ciphertext and compute Encrypt-then-MAC HMAC-SHA256
                    outFs.Position = CrsVaultCrypto.FullHeaderSize;
                    byte[] macTag = CrsVaultCrypto.ComputeFileHmac(hmacKey, headerPrefix, outFs);

                    // Write real HMAC-SHA256 tag into bytes [37..68]
                    outFs.Position = CrsVaultCrypto.HeaderWithoutMacSize;
                    outFs.Write(macTag, 0, macTag.Length);
                    outFs.Flush(flushToDisk: true);
                });

            File.Move(tempOutput, outputPath, overwrite: true);

            if (settings.DeleteOriginal)
            {
                File.Delete(inputPath);
            }

            var inSize = File.Exists(inputPath) ? new FileInfo(inputPath).Length : 0;
            var outSize = new FileInfo(outputPath).Length;

            var grid = new Grid()
                .AddColumn(new GridColumn().NoWrap().PadRight(3))
                .AddColumn();
            grid.AddRow("[cyan]Vault File[/]", $"[bold green]{Markup.Escape(outputPath)}[/]");
            grid.AddRow("[cyan]Cipher[/]", "[white]AES-256-CBC + HMAC-SHA256 (Encrypt-then-MAC)[/]");
            grid.AddRow("[cyan]Key Derivation[/]", $"[white]PBKDF2-HMAC-SHA256 ({CrsVaultCrypto.Pbkdf2Iterations:N0} iterations, 128-bit random salt)[/]");
            grid.AddRow("[cyan]Output Size[/]", $"[white]{TerminalUI.FormatBytes(outSize)}[/]" + (inSize > 0 ? $" [grey](source: {TerminalUI.FormatBytes(inSize)})[/]" : ""));
            if (settings.DeleteOriginal)
            {
                grid.AddRow("[yellow]Source File[/]", "[yellow]Deleted (--delete-original)[/]");
            }

            AnsiConsole.Write(
                new Panel(grid)
                    .Header("[bold green] File Locked Successfully [/]")
                    .Border(BoxBorder.Rounded)
                    .BorderStyle(Style.Parse("green")));

            return 0;
        }
        catch (Exception ex)
        {
            if (File.Exists(tempOutput))
            {
                try { File.Delete(tempOutput); } catch { }
            }
            TerminalUI.WriteError("Encryption Failed", ex.Message);
            return 1;
        }
        finally
        {
            if (aesKey != null) CryptographicOperations.ZeroMemory(aesKey);
            if (hmacKey != null) CryptographicOperations.ZeroMemory(hmacKey);
        }
    }
}

/// <summary>
/// Settings for the <c>unlock</c> subcommand.
/// </summary>
public sealed class UnlockSettings : CommandSettings
{
    [CommandArgument(0, "<file>")]
    [Description("Path to the encrypted .crs vault file to verify and decrypt.")]
    public string FilePath { get; init; } = string.Empty;

    [CommandOption("-o|--out")]
    [Description("Optional custom output path (default: strips .crs extension).")]
    public string? OutputPath { get; init; }

    [CommandOption("--password-env")]
    [Description("Optional environment variable name holding the password (otherwise prompts interactively with '*').")]
    public string? PasswordEnvVar { get; init; }
}

/// <summary>
/// Verifies HMAC-SHA256 integrity first (failing cleanly on wrong passwords or tampered bytes)
/// and then decrypts a <c>.crs</c> vault file using real AES-256-CBC.
/// </summary>
public sealed class UnlockCommand : Command<UnlockSettings>
{
    public override int Execute(
        CommandContext context,
        UnlockSettings settings,
        CancellationToken cancellationToken)
    {
        var inputPath = Path.GetFullPath(settings.FilePath);
        if (!File.Exists(inputPath))
        {
            TerminalUI.WriteError("File Not Found", $"Cannot unlock '{inputPath}' because the file does not exist.");
            return 1;
        }

        string outputPath;
        if (!string.IsNullOrWhiteSpace(settings.OutputPath))
        {
            outputPath = Path.GetFullPath(settings.OutputPath);
        }
        else if (inputPath.EndsWith(".crs", StringComparison.OrdinalIgnoreCase))
        {
            outputPath = inputPath[..^4];
        }
        else
        {
            outputPath = inputPath + ".decrypted";
        }

        TerminalUI.WriteBanner("unlock", inputPath);

        // Validate .crs container header before prompting for password
        var fileInfo = new FileInfo(inputPath);
        if (fileInfo.Length < CrsVaultCrypto.FullHeaderSize + 16)
        {
            TerminalUI.WriteError("Invalid .crs File", "File is too small to be a valid CorsicaStudiosFS (.crs) encrypted vault.");
            return 1;
        }

        byte[] headerPrefix = new byte[CrsVaultCrypto.HeaderWithoutMacSize];
        byte[] storedMac = new byte[CrsVaultCrypto.HmacSize];

        using (var probe = new FileStream(inputPath, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            probe.ReadExactly(headerPrefix);
            probe.ReadExactly(storedMac);
        }

        if (!headerPrefix.AsSpan(0, 4).SequenceEqual(CrsVaultCrypto.Magic))
        {
            TerminalUI.WriteError("Invalid .crs Header", "File does not start with the 'CRSF' vault signature.");
            return 1;
        }

        if (headerPrefix[4] != CrsVaultCrypto.FormatVersion)
        {
            TerminalUI.WriteError("Unsupported Version", $"Unsupported .crs vault version: 0x{headerPrefix[4]:X2}.");
            return 1;
        }

        byte[] salt = headerPrefix[5..21];
        byte[] iv = headerPrefix[21..37];

        var password = CrsVaultCrypto.PromptPassword(
            "Enter vault password:",
            settings.PasswordEnvVar,
            requireConfirmation: false);

        byte[]? aesKey = null;
        byte[]? hmacKey = null;
        string tempOutput = outputPath + ".tmp";

        try
        {
            bool integrityValid = false;

            AnsiConsole.Status()
                .Spinner(Spinner.Known.Dots)
                .SpinnerStyle(Style.Parse("cyan"))
                .Start("[cyan]Deriving keys & verifying HMAC-SHA256 integrity...[/]", status =>
                {
                    (aesKey, hmacKey) = CrsVaultCrypto.DeriveKeys(password, salt);

                    using var inFs = new FileStream(inputPath, FileMode.Open, FileAccess.Read, FileShare.Read);
                    inFs.Position = CrsVaultCrypto.FullHeaderSize;

                    // Verify Encrypt-then-MAC tag in constant time BEFORE attempting AES decryption
                    byte[] computedMac = CrsVaultCrypto.ComputeFileHmac(hmacKey, headerPrefix, inFs);
                    integrityValid = CryptographicOperations.FixedTimeEquals(storedMac, computedMac);
                    if (!integrityValid)
                        return;

                    status.Status("[green]Integrity verified! Decrypting AES-256 payload...[/]");
                    inFs.Position = CrsVaultCrypto.FullHeaderSize;

                    using var aes = Aes.Create();
                    aes.KeySize = 256;
                    aes.Key = aesKey;
                    aes.IV = iv;
                    aes.Mode = CipherMode.CBC;
                    aes.Padding = PaddingMode.PKCS7;

                    using var decryptor = aes.CreateDecryptor();
                    using var cryptoStream = new CryptoStream(inFs, decryptor, CryptoStreamMode.Read);
                    using var outFs = new FileStream(tempOutput, FileMode.Create, FileAccess.Write, FileShare.None);
                    cryptoStream.CopyTo(outFs);
                    outFs.Flush(flushToDisk: true);
                });

            if (!integrityValid)
            {
                TerminalUI.WriteError(
                    "Authentication Failed",
                    "Wrong password OR the .crs file was modified/corrupted. Integrity verification rejected decryption cleanly.");
                return 1;
            }

            File.Move(tempOutput, outputPath, overwrite: true);

            var outSize = new FileInfo(outputPath).Length;
            var grid = new Grid()
                .AddColumn(new GridColumn().NoWrap().PadRight(3))
                .AddColumn();
            grid.AddRow("[cyan]Restored File[/]", $"[bold green]{Markup.Escape(outputPath)}[/]");
            grid.AddRow("[cyan]Integrity Check[/]", "[green]HMAC-SHA256 Verified (Authentic)[/]");
            grid.AddRow("[cyan]Restored Size[/]", $"[white]{TerminalUI.FormatBytes(outSize)}[/]");

            AnsiConsole.Write(
                new Panel(grid)
                    .Header("[bold green] File Unlocked Successfully [/]")
                    .Border(BoxBorder.Rounded)
                    .BorderStyle(Style.Parse("green")));

            return 0;
        }
        catch (CryptographicException)
        {
            if (File.Exists(tempOutput))
            {
                try { File.Delete(tempOutput); } catch { }
            }
            TerminalUI.WriteError(
                "Decryption Failed",
                "Cryptographic verification failed. Check your password and ensure the .crs file is intact.");
            return 1;
        }
        catch (Exception ex)
        {
            if (File.Exists(tempOutput))
            {
                try { File.Delete(tempOutput); } catch { }
            }
            TerminalUI.WriteError("Unlock Failed", ex.Message);
            return 1;
        }
        finally
        {
            if (aesKey != null) CryptographicOperations.ZeroMemory(aesKey);
            if (hmacKey != null) CryptographicOperations.ZeroMemory(hmacKey);
        }
    }
}
