using System.Security.Claims;
using CentralPublicKeyServer.Api.Configuration;
using CentralPublicKeyServer.Api.Contracts;
using CentralPublicKeyServer.Api.Data;
using CentralPublicKeyServer.Api.Ldap;
using CentralPublicKeyServer.Api.Users;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace CentralPublicKeyServer.Api.Endpoints;

public static class AuthEndpoints
{
    public static void MapAuthEndpoints(this IEndpointRouteBuilder routes)
    {
        var group = routes.MapGroup("/api/auth").AddEndpointFilter<AntiforgeryValidationFilter>();

        group.MapPost("/login", LoginAsync)
            .AllowAnonymous()
            .RequireRateLimiting(RateLimitPolicies.Login);

        // Cast so the result is written to the response rather than matching the
        // RequestDelegate overload, which would discard it.
        group.MapPost("/logout", (Func<HttpContext, Task<IResult>>)LogoutAsync).RequireAuthorization();

        group.MapGet("/me", GetCurrentUser).RequireAuthorization();
    }

    private static async Task<IResult> LoginAsync(
        LoginRequest request,
        ILdapAuthenticator authenticator,
        AppDbContext db,
        HttpContext httpContext,
        IOptions<AppOptions> appOptions,
        ILogger<Program> logger,
        CancellationToken cancellationToken)
    {
        var username = request.Username?.Trim() ?? string.Empty;

        var result = await authenticator.AuthenticateAsync(username, request.Password ?? string.Empty, cancellationToken);

        switch (result.Status)
        {
            case LdapAuthenticationStatus.InvalidCredentials:
                // Deliberately the same message whether the account is unknown or the password
                // was wrong, so the form cannot be used to enumerate accounts.
                return Results.Json(new ErrorResponse("That username or password was not accepted."), statusCode: 401);

            case LdapAuthenticationStatus.NotAuthorised:
                return Results.Json(
                    new ErrorResponse("Your account is not permitted to use this service."),
                    statusCode: 403);

            case LdapAuthenticationStatus.DirectoryUnavailable:
                return Results.Json(
                    new ErrorResponse("The directory service is not responding. Try again shortly."),
                    statusCode: 503);
        }

        var directoryUser = result.User!;
        var user = await UpsertUserAsync(db, directoryUser, cancellationToken);

        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, user.Id.ToString()),
            new(ClaimTypes.Name, user.Username),
        };

        if (!string.IsNullOrEmpty(user.DisplayName))
        {
            claims.Add(new Claim("display_name", user.DisplayName));
        }

        if (!string.IsNullOrEmpty(user.Email))
        {
            claims.Add(new Claim(ClaimTypes.Email, user.Email));
        }

        var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);

        await httpContext.SignInAsync(
            CookieAuthenticationDefaults.AuthenticationScheme,
            new ClaimsPrincipal(identity),
            new AuthenticationProperties { IsPersistent = false });

        // SignInAsync only writes the cookie; updating the request principal too means the
        // anti-forgery token issued with this response is bound to the newly signed-in user.
        httpContext.User = new ClaimsPrincipal(identity);

        logger.LogInformation("User {Username} signed in.", user.Username);

        return Results.Ok(ToResponse(user, appOptions.Value, httpContext));
    }

    private static async Task<IResult> LogoutAsync(HttpContext httpContext)
    {
        await httpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
        httpContext.User = new ClaimsPrincipal(new ClaimsIdentity());
        return Results.NoContent();
    }

    private static async Task<IResult> GetCurrentUser(
        HttpContext httpContext,
        AppDbContext db,
        IOptions<AppOptions> appOptions,
        CancellationToken cancellationToken)
    {
        var userId = httpContext.User.GetUserId();
        var user = await db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Id == userId, cancellationToken);

        if (user is null)
        {
            // The account was removed between sign-in and now; drop the stale cookie.
            await httpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
            return Results.Unauthorized();
        }

        return Results.Ok(ToResponse(user, appOptions.Value, httpContext));
    }

    private static async Task<AppUser> UpsertUserAsync(
        AppDbContext db,
        DirectoryUser directoryUser,
        CancellationToken cancellationToken)
    {
        var username = UsernamePolicy.Normalise(directoryUser.Username);
        var now = DateTime.UtcNow;

        var user = await db.Users.FirstOrDefaultAsync(u => u.Username == username, cancellationToken);

        if (user is null)
        {
            user = new AppUser
            {
                Username = username,
                CreatedAtUtc = now,
            };

            db.Users.Add(user);
        }

        // The directory is authoritative for these, so refresh them on every sign-in.
        user.DisplayName = directoryUser.DisplayName;
        user.Email = directoryUser.Email;
        user.DistinguishedName = directoryUser.DistinguishedName;
        user.LastLoginAtUtc = now;

        await db.SaveChangesAsync(cancellationToken);
        return user;
    }

    internal static CurrentUserResponse ToResponse(AppUser user, AppOptions options, HttpContext httpContext) =>
        new(
            user.Username,
            user.DisplayName,
            user.Email,
            $"{ResolveBaseUrl(options, httpContext)}/keys/{user.Username}");

    private static string ResolveBaseUrl(AppOptions options, HttpContext httpContext) =>
        string.IsNullOrWhiteSpace(options.PublicBaseUrl)
            ? $"{httpContext.Request.Scheme}://{httpContext.Request.Host}"
            : options.PublicBaseUrl.TrimEnd('/');
}
