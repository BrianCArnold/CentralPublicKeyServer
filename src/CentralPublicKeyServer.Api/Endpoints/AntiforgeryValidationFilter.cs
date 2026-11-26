using Microsoft.AspNetCore.Antiforgery;

namespace CentralPublicKeyServer.Api.Endpoints;

/// <summary>
/// Validates the anti-forgery token on state-changing API calls.
///
/// The session is held in a cookie, so without this a page on another site could cause the
/// browser to submit key changes on the user's behalf. SameSite=Strict on the session cookie
/// already blocks the common cases; this closes the rest.
/// </summary>
public sealed class AntiforgeryValidationFilter(IAntiforgery antiforgery) : IEndpointFilter
{
    private static readonly string[] SafeMethods = ["GET", "HEAD", "OPTIONS", "TRACE"];

    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var httpContext = context.HttpContext;

        if (SafeMethods.Contains(httpContext.Request.Method, StringComparer.OrdinalIgnoreCase))
        {
            return await next(context);
        }

        try
        {
            await antiforgery.ValidateRequestAsync(httpContext);
        }
        catch (AntiforgeryValidationException)
        {
            return Results.Json(
                new Contracts.ErrorResponse("Your session has expired. Reload the page and try again."),
                statusCode: StatusCodes.Status400BadRequest);
        }

        return await next(context);
    }
}
