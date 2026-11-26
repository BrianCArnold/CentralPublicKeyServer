namespace CentralPublicKeyServer.Api.Endpoints;

public static class RateLimitPolicies
{
    /// <summary>Throttles sign-in attempts so the login form cannot be used to guess passwords.</summary>
    public const string Login = "login";
}
