using System.ComponentModel.DataAnnotations;

namespace CentralPublicKeyServer.Api.Data;

/// <summary>
/// Local mirror of a directory account. Rows are created the first time a user signs in;
/// the directory stays the source of truth for credentials and group membership.
/// </summary>
public sealed class AppUser
{
    public int Id { get; set; }

    /// <summary>
    /// Lower-cased login name. This is the value that appears in the public key URL,
    /// so it is the natural key for the whole application.
    /// </summary>
    [MaxLength(256)]
    public required string Username { get; set; }

    [MaxLength(256)]
    public string? DisplayName { get; set; }

    [MaxLength(320)]
    public string? Email { get; set; }

    /// <summary>Distinguished name the user last authenticated as, kept for troubleshooting.</summary>
    [MaxLength(512)]
    public string? DistinguishedName { get; set; }

    public DateTime CreatedAtUtc { get; set; }

    public DateTime LastLoginAtUtc { get; set; }

    public List<SshPublicKey> Keys { get; set; } = [];
}
