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
        DirectorySignIn signIn,
        HttpContext httpContext,
        IOptions<AppOptions> appOptions,
        ILogger<Program> logger,
        CancellationToken cancellationToken)
    {
        var username = request.Username?.Trim() ?? string.Empty;

        var result = await signIn.SignInAsync(username, request.Password ?? string.Empty, cancellationToken);

        switch (result.Outcome)
        {
            case SignInOutcome.InvalidCredentials:
                // Deliberately the same message whether the account is unknown or the password
                // was wrong, so the form cannot be used to enumerate accounts.
                return Results.Json(new ErrorResponse("That username or password was not accepted."), statusCode: 401);

            case SignInOutcome.NotAuthorised:
                return Results.Json(
                    new ErrorResponse("Your account is not permitted to use this service."),
                    statusCode: 403);

            case SignInOutcome.Disabled:
                // The credentials were good, so there is nothing to give away by saying plainly
                // what happened; leaving them at "wrong password" would only send them to a
                // help desk.
                return Results.Json(
                    new ErrorResponse("Your account has been disabled. Contact an administrator."),
                    statusCode: 403);

            case SignInOutcome.DirectoryUnavailable:
                return Results.Json(
                    new ErrorResponse("The directory service is not responding. Try again shortly."),
                    statusCode: 503);
        }

        var user = result.User!;
        var isAdministrator = AdministratorPolicy.IsAdministrator(appOptions.Value, result.Directory!, user.Username);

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

        if (isAdministrator)
        {
            claims.Add(new Claim(ClaimTypes.Role, AdministratorPolicy.RoleName));
        }

        var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);

        await httpContext.SignInAsync(
            CookieAuthenticationDefaults.AuthenticationScheme,
            new ClaimsPrincipal(identity),
            new AuthenticationProperties { IsPersistent = false });

        // SignInAsync only writes the cookie; updating the request principal too means the
        // anti-forgery token issued with this response is bound to the newly signed-in user.
        httpContext.User = new ClaimsPrincipal(identity);

        logger.LogInformation(
            "User {Username} signed in{Administrator}.",
            user.Username,
            isAdministrator ? " as an administrator" : string.Empty);

        return Results.Ok(ToResponse(user, appOptions.Value, httpContext, isAdministrator));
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

        var user = await db.Users
            .AsNoTracking()
            .Include(u => u.Aliases)
            .FirstOrDefaultAsync(u => u.Id == userId, cancellationToken);

        if (user is null || user.IsDisabled)
        {
            // The account was removed or disabled between sign-in and now; drop the stale cookie
            // so the session does not go on being presented.
            await httpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
            return Results.Unauthorized();
        }

        return Results.Ok(ToResponse(user, appOptions.Value, httpContext, httpContext.User.IsAdministrator()));
    }

    internal static CurrentUserResponse ToResponse(
        AppUser user,
        AppOptions options,
        HttpContext httpContext,
        bool isAdministrator) =>
        new(
            user.Username,
            user.DisplayName,
            user.Email,
            PublicUrl.ForName(user.Username, options, httpContext),
            isAdministrator,
            user.Aliases
                .OrderBy(a => a.Alias, StringComparer.Ordinal)
                .Select(a => new AliasResponse(a.Alias, PublicUrl.ForName(a.Alias, options, httpContext)))
                .ToList(),
            options.AllowGitHubImport);
}
