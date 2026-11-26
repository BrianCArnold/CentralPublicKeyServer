using System.Security.Claims;

namespace CentralPublicKeyServer.Api.Users;

public static class ClaimsPrincipalExtensions
{
    /// <summary>
    /// Reads the signed-in user's database id from the auth cookie. Endpoints that call this are
    /// all behind an authorization requirement, so a missing or unparsable claim means the cookie
    /// was tampered with and the request should not be served.
    /// </summary>
    public static int GetUserId(this ClaimsPrincipal principal)
    {
        var value = principal.FindFirstValue(ClaimTypes.NameIdentifier);

        return int.TryParse(value, out var userId)
            ? userId
            : throw new InvalidOperationException("The authenticated principal has no usable user id.");
    }
}
