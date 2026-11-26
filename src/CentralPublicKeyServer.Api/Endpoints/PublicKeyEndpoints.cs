using System.Text;
using CentralPublicKeyServer.Api.Data;
using CentralPublicKeyServer.Api.Users;
using Microsoft.EntityFrameworkCore;

namespace CentralPublicKeyServer.Api.Endpoints;

/// <summary>
/// The public face of the service: GET /keys/{username} returns that user's enabled keys as a
/// plain text file, one key per line, in the format sshd expects for authorized_keys.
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
        CancellationToken cancellationToken)
    {
        // Revocation has to take effect straight away: a cached copy of this file is a key that
        // was removed but still opens the door.
        response.Headers.CacheControl = "no-store";

        if (!UsernamePolicy.IsValid(username))
        {
            return Results.Text(string.Empty, "text/plain", Encoding.UTF8);
        }

        var normalised = UsernamePolicy.Normalise(username);

        var lines = await db.SshPublicKeys
            .AsNoTracking()
            .Where(k => k.IsEnabled && k.User!.Username == normalised)
            .OrderBy(k => k.Id)
            .Select(k => k.KeyType + " " + k.KeyData + (k.Comment == null ? "" : " " + k.Comment))
            .ToListAsync(cancellationToken);

        // An unknown user and a user with no keys both return an empty document rather than a
        // 404. That keeps this endpoint from confirming who does and does not have an account,
        // and means a fetch in AuthorizedKeysCommand has only one success case to handle.
        var body = lines.Count == 0 ? string.Empty : string.Join('\n', lines) + "\n";

        return Results.Text(body, "text/plain", Encoding.UTF8);
    }
}
