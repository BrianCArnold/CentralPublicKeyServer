using CentralPublicKeyServer.Api.Configuration;

namespace CentralPublicKeyServer.Api.Endpoints;

/// <summary>
/// Builds the address a name's keys are published at. Shared so the URL a user is shown for
/// their own account, the URL shown for an alias, and the URLs an administrator sees are all
/// produced the same way.
/// </summary>
internal static class PublicUrl
{
    public static string ForName(string name, AppOptions options, HttpContext httpContext) =>
        $"{ResolveBaseUrl(options, httpContext)}/keys/{name}";

    private static string ResolveBaseUrl(AppOptions options, HttpContext httpContext) =>
        string.IsNullOrWhiteSpace(options.PublicBaseUrl)
            ? $"{httpContext.Request.Scheme}://{httpContext.Request.Host}"
            : options.PublicBaseUrl.TrimEnd('/');
}
