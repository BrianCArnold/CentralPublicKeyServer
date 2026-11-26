using CentralPublicKeyServer.Api.Data;
using CentralPublicKeyServer.Api.Users;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.EntityFrameworkCore;

namespace CentralPublicKeyServer.Api.Endpoints;

/// <summary>
/// Refuses any authenticated API call whose account has since been disabled or removed.
///
/// Disabling writes a database row, but a session lives in a cookie that was handed out before
/// that row changed. Without this check a disabled user would keep full use of the API until
/// their cookie expired, which is hours. The session is signed out as well as refused, so the
/// browser stops presenting a cookie that no longer buys anything.
/// </summary>
public sealed class ActiveUserFilter(AppDbContext db) : IEndpointFilter
{
    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var httpContext = context.HttpContext;
        var userId = httpContext.User.GetUserId();

        var state = await db.Users
            .AsNoTracking()
            .Where(u => u.Id == userId)
            .Select(u => new { u.IsDisabled })
            .FirstOrDefaultAsync(httpContext.RequestAborted);

        if (state is null)
        {
            // The account was removed between sign-in and now; drop the stale cookie.
            await SignOutAsync(httpContext);
            return Results.Json(
                new Contracts.ErrorResponse("Sign in again."),
                statusCode: StatusCodes.Status401Unauthorized);
        }

        if (state.IsDisabled)
        {
            await SignOutAsync(httpContext);
            return Results.Json(
                new Contracts.ErrorResponse("Your account has been disabled. Contact an administrator."),
                statusCode: StatusCodes.Status403Forbidden);
        }

        return await next(context);
    }

    private static async Task SignOutAsync(HttpContext httpContext)
    {
        await httpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
        httpContext.User = new System.Security.Claims.ClaimsPrincipal(new System.Security.Claims.ClaimsIdentity());
    }
}
