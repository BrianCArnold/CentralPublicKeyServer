using System.ComponentModel.DataAnnotations;

namespace CentralPublicKeyServer.Api.Data;

/// <summary>
/// A single OpenSSH public key. The key is stored in its parsed parts rather than as a raw
/// line so that the published file can be rebuilt in a known-good shape.
/// </summary>
public sealed class SshPublicKey
{
    public int Id { get; set; }

    public int UserId { get; set; }

    public AppUser? User { get; set; }

    /// <summary>User supplied label, e.g. "work laptop".</summary>
    [MaxLength(100)]
    public required string Name { get; set; }

    /// <summary>Key algorithm, e.g. "ssh-ed25519".</summary>
    [MaxLength(64)]
    public required string KeyType { get; set; }

    /// <summary>Base64 encoded key blob, exactly as it appears in the middle field of the key line.</summary>
    [MaxLength(16384)]
    public required string KeyData { get; set; }

    /// <summary>Trailing comment from the key line, sanitised to a single line of printable characters.</summary>
    [MaxLength(256)]
    public string? Comment { get; set; }

    /// <summary>OpenSSH style fingerprint, e.g. "SHA256:0Hm...". Unique per user.</summary>
    [MaxLength(64)]
    public required string Fingerprint { get; set; }

    /// <summary>Disabled keys stay on record but are left out of the published file.</summary>
    public bool IsEnabled { get; set; } = true;

    public DateTime CreatedAtUtc { get; set; }

    /// <summary>Renders the key as a single authorized_keys line.</summary>
    public string ToAuthorizedKeysLine() =>
        string.IsNullOrEmpty(Comment) ? $"{KeyType} {KeyData}" : $"{KeyType} {KeyData} {Comment}";
}
