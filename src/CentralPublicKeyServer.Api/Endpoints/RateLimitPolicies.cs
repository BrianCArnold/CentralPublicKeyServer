namespace CentralPublicKeyServer.Api.Endpoints;

public static class RateLimitPolicies
{
    /// <summary>Throttles sign-in attempts so the login form cannot be used to guess passwords.</summary>
    public const string Login = "login";

    /// <summary>
    /// Throttles key imports. Each one makes this server fetch a page from somewhere else on the
    /// user's say-so, and an endpoint that does that without a limit is a way to point this
    /// machine's requests at a third party in volume.
    /// </summary>
    public const string Import = "import";
}
