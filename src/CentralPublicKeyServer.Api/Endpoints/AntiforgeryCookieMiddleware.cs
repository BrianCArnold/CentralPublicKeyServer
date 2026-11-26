using Microsoft.AspNetCore.Antiforgery;

namespace CentralPublicKeyServer.Api.Endpoints;

/// <summary>
/// Publishes the anti-forgery request token in a cookie the browser's JavaScript can read, which
/// the front end then echoes back in the X-XSRF-TOKEN header. Only requests under /api get the
/// cookie: the public key endpoint is fetched by scripts and SSH servers that have no use for it.
/// </summary>
public static class AntiforgeryCookieMiddleware
{
    public const string CookieName = "XSRF-TOKEN";

    public static IApplicationBuilder UseAntiforgeryCookie(this IApplicationBuilder app) =>
        app.UseWhen(
            context => context.Request.Path.StartsWithSegments("/api"),
            branch => branch.Use(async (context, next) =>
            {
                // Generated as the response starts rather than on the way in, because signing in
                // or out changes the identity the token is bound to. Doing it here means the
                // token handed back always matches the identity the response leaves the user with.
                context.Response.OnStarting(static state =>
                {
                    var httpContext = (HttpContext)state;
                    var antiforgery = httpContext.RequestServices.GetRequiredService<IAntiforgery>();
                    var tokens = antiforgery.GetAndStoreTokens(httpContext);

                    if (tokens.RequestToken is not null)
                    {
                        httpContext.Response.Cookies.Append(CookieName, tokens.RequestToken, new CookieOptions
                        {
                            // Readable by the front end by design: it is a CSRF token, not a
                            // secret that grants access on its own.
                            HttpOnly = false,
                            Secure = httpContext.Request.IsHttps,
                            SameSite = SameSiteMode.Strict,
                            Path = "/",
                        });
                    }

                    return Task.CompletedTask;
                }, context);

                await next();
            }));
}
