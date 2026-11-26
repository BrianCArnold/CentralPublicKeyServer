using System.Net;

namespace CentralPublicKeyServer.Api.GitHub;

/// <summary>
/// Fetches <c>https://github.com/&lt;username&gt;.keys</c> over the registered HttpClient.
/// </summary>
public sealed class GitHubKeySource(
    IHttpClientFactory httpClientFactory,
    ILogger<GitHubKeySource> logger) : IGitHubKeySource
{
    /// <summary>Name of the configured client; see Program.cs for the handler it is given.</summary>
    public const string HttpClientName = "github";

    /// <summary>
    /// A .keys document is a handful of short lines. Anything approaching this is not one, and
    /// reading it to the end would mean letting a remote server decide how much memory to use.
    /// </summary>
    private const int MaxResponseBytes = 256 * 1024;

    /// <summary>Lines in the document; far more keys than any account has.</summary>
    private const int MaxLines = 100;

    public async Task<GitHubKeyFetch> FetchAsync(string username, CancellationToken cancellationToken)
    {
        if (!GitHubUsername.IsValid(username))
        {
            return GitHubKeyFetch.Failure(GitHubKeyFetchStatus.InvalidUsername);
        }

        var client = httpClientFactory.CreateClient(HttpClientName);

        try
        {
            using var response = await GetFollowingOneGitHubRedirectAsync(client, $"{username}.keys", cancellationToken);

            if (response.StatusCode is HttpStatusCode.NotFound)
            {
                return GitHubKeyFetch.Failure(GitHubKeyFetchStatus.NotFound);
            }

            if (!response.IsSuccessStatusCode)
            {
                logger.LogWarning(
                    "GitHub answered {Status} for the keys of {GitHubUsername}.",
                    (int)response.StatusCode,
                    username);
                return GitHubKeyFetch.Failure(GitHubKeyFetchStatus.Unavailable);
            }

            return GitHubKeyFetch.Success(await ReadLinesAsync(response, cancellationToken));
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            logger.LogWarning("Fetching the GitHub keys of {GitHubUsername} timed out.", username);
            return GitHubKeyFetch.Failure(GitHubKeyFetchStatus.Unavailable);
        }
        catch (HttpRequestException ex)
        {
            logger.LogWarning(ex, "Could not reach GitHub for the keys of {GitHubUsername}.", username);
            return GitHubKeyFetch.Failure(GitHubKeyFetchStatus.Unavailable);
        }
    }

    /// <summary>
    /// Renaming a GitHub account leaves the old name redirecting to the new one, so a single hop
    /// is worth following. It is followed by hand, and only to github.com, because the automatic
    /// redirect handling would follow a Location header anywhere at all — which would turn this
    /// endpoint into a way of asking the server to fetch arbitrary addresses.
    /// </summary>
    private static async Task<HttpResponseMessage> GetFollowingOneGitHubRedirectAsync(
        HttpClient client,
        string path,
        CancellationToken cancellationToken)
    {
        var response = await client.GetAsync(path, HttpCompletionOption.ResponseHeadersRead, cancellationToken);

        if (response.StatusCode is not (HttpStatusCode.MovedPermanently
            or HttpStatusCode.Found
            or HttpStatusCode.TemporaryRedirect
            or HttpStatusCode.PermanentRedirect))
        {
            return response;
        }

        var location = response.Headers.Location;

        // Resolved against the base address, so a relative Location is handled the same way.
        var target = location is null
            ? null
            : location.IsAbsoluteUri ? location : new Uri(client.BaseAddress!, location);

        if (target is null
            || target.Scheme != Uri.UriSchemeHttps
            || !string.Equals(target.Host, "github.com", StringComparison.OrdinalIgnoreCase))
        {
            return response;
        }

        response.Dispose();
        return await client.GetAsync(target, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
    }

    private static async Task<List<string>> ReadLinesAsync(
        HttpResponseMessage response,
        CancellationToken cancellationToken)
    {
        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);

        // Bounded rather than ReadAsStringAsync: Content-Length can lie or be absent, so the cap
        // has to be on what is actually read.
        var buffer = new byte[MaxResponseBytes];
        var total = 0;

        while (total < buffer.Length)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(total), cancellationToken);
            if (read == 0)
            {
                break;
            }

            total += read;
        }

        var text = System.Text.Encoding.UTF8.GetString(buffer, 0, total);

        return [.. text
            .Split('\n')
            .Select(line => line.Trim())
            .Where(line => line.Length > 0)
            .Take(MaxLines)];
    }
}
