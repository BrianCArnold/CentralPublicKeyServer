using System.Text;
using CentralPublicKeyServer.Api.Configuration;
using CentralPublicKeyServer.Api.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace CentralPublicKeyServer.Api.Ssh.Server;

/// <summary>
/// Takes what was piped over the SSH connection and treats it as an authorized_keys file, which
/// is exactly what <c>ssh-copy-id</c> sends.
///
/// Every line goes through the same parser and the same limits as a key pasted into the web
/// page, so arriving this way is not a route around anything.
/// </summary>
internal sealed class SshKeyInstaller(
    AppDbContext db,
    SshPublicKeyParser parser,
    IOptions<AppOptions> appOptions,
    ILogger<SshKeyInstaller> logger)
{
    /// <summary>Far more than an authorized_keys file of any sane size.</summary>
    public const int MaxInputBytes = 64 * 1024;

    public async Task<string> InstallAsync(
        int userId,
        string username,
        string clientDescription,
        string text,
        CancellationToken cancellationToken)
    {
        var lines = text
            .Split('\n')
            .Select(line => line.Trim())
            .Where(line => line.Length > 0 && !line.StartsWith('#'))
            .ToList();

        if (lines.Count == 0)
        {
            return "No public keys arrived. Pipe a .pub file, or use ssh-copy-id.\n";
        }

        var maxKeys = appOptions.Value.MaxKeysPerUser;
        var held = await db.SshPublicKeys
            .Where(k => k.UserId == userId)
            .Select(k => k.Fingerprint)
            .ToListAsync(cancellationToken);

        var seen = new HashSet<string>(held, StringComparer.Ordinal);
        var added = new List<SshPublicKey>();
        var report = new StringBuilder();
        var now = DateTime.UtcNow;

        foreach (var line in lines)
        {
            var parsed = parser.Parse(line);

            if (!parsed.Succeeded)
            {
                // One unusable line does not sink the rest: a .pub file can easily hold a key
                // this server will not publish next to one it will.
                report.Append("skipped: ").Append(parsed.Error).Append('\n');
                continue;
            }

            var key = parsed.Key!;

            if (!seen.Add(key.Fingerprint))
            {
                report.Append("already present: ").Append(key.Fingerprint).Append('\n');
                continue;
            }

            if (held.Count + added.Count >= maxKeys)
            {
                report.Append("skipped: you already have the maximum of ")
                    .Append(maxKeys)
                    .Append(" keys\n");
                continue;
            }

            added.Add(new SshPublicKey
            {
                UserId = userId,
                Name = Name(key.Comment, clientDescription),
                KeyType = key.KeyType,
                KeyData = key.KeyData,
                Comment = key.Comment,
                Fingerprint = key.Fingerprint,
                IsEnabled = true,
                CreatedAtUtc = now,
            });

            report.Append("added: ").Append(key.KeyType).Append(' ').Append(key.Fingerprint).Append('\n');
        }

        if (added.Count > 0)
        {
            db.SshPublicKeys.AddRange(added);

            try
            {
                await db.SaveChangesAsync(cancellationToken);
            }
            catch (DbUpdateException)
            {
                // Two copies at once can race past the check above; the unique index catches it.
                foreach (var entity in added)
                {
                    db.Entry(entity).State = EntityState.Detached;
                }

                return "Those keys changed while they were being added. Try again.\n";
            }

            logger.LogInformation(
                "User {Username} added {Count} key(s) over SSH from {Client}.",
                username,
                added.Count,
                clientDescription);
        }

        report.Append(added.Count)
            .Append(added.Count == 1 ? " key added to " : " keys added to ")
            .Append(username)
            .Append('\n');

        return report.ToString();
    }

    private static string Name(string? comment, string clientDescription)
    {
        // The comment on a .pub file is normally user@host, which is a better label than
        // anything this end could invent. Without one, where it came from will do.
        var name = string.IsNullOrWhiteSpace(comment) ? $"ssh-copy-id from {clientDescription}" : comment.Trim();

        return name.Length <= 100 ? name : name[..100];
    }
}
