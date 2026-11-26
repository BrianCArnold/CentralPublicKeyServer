namespace CentralPublicKeyServer.Api.GitHub;

public enum GitHubKeyFetchStatus
{
    Success,

    /// <summary>The name is not one GitHub could have issued, so no request was made.</summary>
    InvalidUsername,

    /// <summary>GitHub has no such account.</summary>
    NotFound,

    /// <summary>GitHub could not be reached, was too slow, or answered with an error.</summary>
    Unavailable,
}

/// <param name="Lines">
/// The key lines exactly as GitHub published them, in order. An account that exists but has
/// published no keys is a success with none.
/// </param>
public sealed record GitHubKeyFetch(GitHubKeyFetchStatus Status, IReadOnlyList<string> Lines)
{
    public static GitHubKeyFetch Success(IReadOnlyList<string> lines) =>
        new(GitHubKeyFetchStatus.Success, lines);

    public static GitHubKeyFetch Failure(GitHubKeyFetchStatus status) => new(status, []);
}

/// <summary>
/// Reads the public keys GitHub publishes for an account at
/// <c>https://github.com/&lt;username&gt;.keys</c>.
///
/// That document is public and unauthenticated — the same thing anybody could fetch in a
/// browser — so nothing here speaks for the user or carries any credential of theirs.
/// </summary>
public interface IGitHubKeySource
{
    Task<GitHubKeyFetch> FetchAsync(string username, CancellationToken cancellationToken);
}
