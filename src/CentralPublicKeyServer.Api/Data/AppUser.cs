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

    /// <summary>
    /// A disabled account keeps its keys but publishes none of them, and cannot sign in. The
    /// public page answers for it exactly as it does for a name nobody has ever registered, so
    /// disabling someone does not announce that they were ever here.
    /// </summary>
    public bool IsDisabled { get; set; }

    public DateTime? DisabledAtUtc { get; set; }

    /// <summary>Username of the administrator who disabled the account, kept for accountability.</summary>
    [MaxLength(256)]
    public string? DisabledBy { get; set; }

    public DateTime CreatedAtUtc { get; set; }

    public DateTime LastLoginAtUtc { get; set; }

    public List<SshPublicKey> Keys { get; set; } = [];

    /// <summary>Extra names this user's keys are also published under.</summary>
    public List<UserAlias> Aliases { get; set; } = [];
}
