using System.ComponentModel.DataAnnotations;

namespace CentralPublicKeyServer.Api.Data;

/// <summary>
/// An extra name a user's keys are published under. Servers do not always agree on what an
/// account is called — a person may be "brian.arnold" in the directory but "bca" on a handful
/// of hosts — so an administrator can point the second name at the same set of keys.
/// </summary>
/// <remarks>
/// Aliases are administered, never self-served: being able to claim an arbitrary name would let
/// one user publish keys under a name another user's servers already trust.
/// </remarks>
public sealed class UserAlias
{
    public int Id { get; set; }

    public int UserId { get; set; }

    public AppUser? User { get; set; }

    /// <summary>
    /// Lower-cased alternative login name. Held to the same character set as a username because
    /// it appears in exactly the same places: a public URL path and a database lookup.
    /// </summary>
    [MaxLength(256)]
    public required string Alias { get; set; }

    public DateTime CreatedAtUtc { get; set; }

    /// <summary>Username of the administrator who added it, kept so the row can be accounted for.</summary>
    [MaxLength(256)]
    public string? CreatedBy { get; set; }
}
