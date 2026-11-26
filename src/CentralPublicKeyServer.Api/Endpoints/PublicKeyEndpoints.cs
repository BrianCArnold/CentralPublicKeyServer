using System.Text;
using CentralPublicKeyServer.Api.Configuration;
using CentralPublicKeyServer.Api.Data;
using CentralPublicKeyServer.Api.Users;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace CentralPublicKeyServer.Api.Endpoints;

/// <summary>
/// The public face of the service: GET /keys/{username} returns that user's enabled keys as a
/// plain text file, one key per line, in the format sshd expects for authorized_keys.
///
/// The name may be qualified the same ways a login name may be — <c>CORP\alice</c>,
/// <c>alice@CORP</c>, <c>alice@corp.example.com</c> — because the name an SSH server has to hand
/// is whatever its own configuration calls the user, and that is frequently the domain-qualified
/// form. All of them serve the one account's keys.
/// </summary>
public static class PublicKeyEndpoints
{
    public static void MapPublicKeyEndpoints(this IEndpointRouteBuilder routes)
    {
        routes.MapGet("/keys/{username}", GetPublicKeysAsync)
            .AllowAnonymous()
            .WithName("PublicKeys");
    }

    private static async Task<IResult> GetPublicKeysAsync(
        string username,
        AppDbContext db,
        HttpResponse response,
        IOptions<LdapOptions> ldapOptions,
        CancellationToken cancellationToken)
    {
        // Revocation has to take effect straight away: a cached copy of this file is a key that
        // was removed but still opens the door.
        response.Headers.CacheControl = "no-store";

        // A name carrying some other directory's domain is not a name here, so it resolves to
        // nothing rather than having its domain ignored.
        if (!LoginName.TryParse(username, DirectoryDomains.From(ldapOptions.Value), out var login))
        {
            return Empty();
        }

        var owner = await ResolveOwnerAsync(db, login.Account, cancellationToken);

        // An unknown name, a disabled account and a user with no keys all return an empty
        // document rather than a 404. That keeps this endpoint from confirming who does and does
        // not have an account — a disabled user looks exactly like a name nobody ever registered
        // — and means a fetch in AuthorizedKeysCommand has only one success case to handle.
        if (owner is null or { IsDisabled: true })
        {
            return Empty();
        }

        var lines = await db.SshPublicKeys
            .AsNoTracking()
            .Where(k => k.IsEnabled && k.UserId == owner.UserId)
            .OrderBy(k => k.Id)
            .Select(k => k.KeyType + " " + k.KeyData + (k.Comment == null ? "" : " " + k.Comment))
            .ToListAsync(cancellationToken);

        var body = lines.Count == 0 ? string.Empty : string.Join('\n', lines) + "\n";

        return Results.Text(body, "text/plain", Encoding.UTF8);
    }

    /// <summary>
    /// Finds whose keys a name asks for. A real username always wins over an alias, so an
    /// account can never be shadowed by a name pointed at someone else.
    /// </summary>
    private static async Task<KeyOwner?> ResolveOwnerAsync(
        AppDbContext db,
        string normalised,
        CancellationToken cancellationToken)
    {
        var user = await db.Users
            .AsNoTracking()
            .Where(u => u.Username == normalised)
            .Select(u => new KeyOwner(u.Id, u.IsDisabled))
            .FirstOrDefaultAsync(cancellationToken);

        return user ?? await db.UserAliases
            .AsNoTracking()
            .Where(a => a.Alias == normalised)
            .Select(a => new KeyOwner(a.UserId, a.User!.IsDisabled))
            .FirstOrDefaultAsync(cancellationToken);
    }

    private static IResult Empty() => Results.Text(string.Empty, "text/plain", Encoding.UTF8);

    private sealed record KeyOwner(int UserId, bool IsDisabled);
}
