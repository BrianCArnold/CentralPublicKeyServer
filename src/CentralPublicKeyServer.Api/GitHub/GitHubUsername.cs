using System.Text.RegularExpressions;

namespace CentralPublicKeyServer.Api.GitHub;

/// <summary>
/// The rules GitHub applies to account names: letters, digits and single hyphens, no hyphen at
/// either end, at most 39 characters.
///
/// This is not politeness about other people's naming rules. The name is pasted into a URL this
/// server then fetches, so it is the only thing standing between a text box and a request to an
/// address of the user's choosing. A name containing a slash, a dot, an @ or a percent escape
/// could leave github.com entirely, which is why anything outside the pattern is refused before
/// a URL is built rather than escaped afterwards.
/// </summary>
public static partial class GitHubUsername
{
    public const int MaxLength = 39;

    [GeneratedRegex(
        @"^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}$",
        RegexOptions.CultureInvariant)]
    private static partial Regex AllowedPattern { get; }

    public static bool IsValid(string? username) =>
        !string.IsNullOrEmpty(username) && AllowedPattern.IsMatch(username);
}
