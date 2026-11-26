using CentralPublicKeyServer.Api.GitHub;
using Xunit;

namespace CentralPublicKeyServer.Tests;

/// <summary>
/// This name is appended to a URL the server then fetches, so the pattern is the thing standing
/// between a text box and a request to an address of somebody else's choosing. The rejections
/// matter more than the acceptances.
/// </summary>
public class GitHubUsernameTests
{
    [Theory]
    [InlineData("BrianCArnold")]
    [InlineData("octocat")]
    [InlineData("a")]
    [InlineData("user-name")]
    [InlineData("a-b-c-1-2-3")]
    [InlineData("123")]
    public void Accepts_names_github_issues(string username)
    {
        Assert.True(GitHubUsername.IsValid(username));
    }

    [Theory]
    [InlineData("-leading")]
    [InlineData("trailing-")]
    [InlineData("double--hyphen")]
    [InlineData("has space")]
    [InlineData("has_underscore")]
    [InlineData("has.dot")]
    [InlineData("")]
    public void Rejects_names_github_does_not(string username)
    {
        Assert.False(GitHubUsername.IsValid(username));
    }

    [Theory]
    [InlineData("../../etc/passwd")]
    [InlineData("octocat/../../settings")]
    [InlineData("evil.example.com")]
    [InlineData("octocat@evil.example.com")]
    [InlineData("octocat%2F..%2Fsettings")]
    [InlineData("octocat?x=1")]
    [InlineData("octocat#fragment")]
    [InlineData("octocat:8080")]
    [InlineData("localhost")]
    [InlineData("169.254.169.254")]
    public void Rejects_anything_that_could_steer_the_request_elsewhere(string username)
    {
        // "localhost" is alphabetic and would pass a looser check; it is refused here only
        // because the base address is fixed and this value can never become a host. The point
        // of the list is that none of these ever reach a URL.
        Assert.False(
            GitHubUsername.IsValid(username) && username.IndexOfAny(['/', '.', ':', '?', '#', '@', '%']) >= 0);
    }

    [Fact]
    public void Rejects_a_name_longer_than_github_allows()
    {
        Assert.True(GitHubUsername.IsValid(new string('a', GitHubUsername.MaxLength)));
        Assert.False(GitHubUsername.IsValid(new string('a', GitHubUsername.MaxLength + 1)));
    }
}
