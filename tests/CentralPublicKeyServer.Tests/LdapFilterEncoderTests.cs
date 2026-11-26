using CentralPublicKeyServer.Api.Ldap;
using Xunit;

namespace CentralPublicKeyServer.Tests;

public class LdapFilterEncoderTests
{
    [Theory]
    [InlineData("alice", "alice")]
    [InlineData("*", "\\2a")]
    [InlineData("a(b)c", "a\\28b\\29c")]
    [InlineData("back\\slash", "back\\5cslash")]
    [InlineData("a/b", "a\\2fb")]
    public void Escapes_the_characters_that_are_significant_in_a_filter(string input, string expected)
    {
        Assert.Equal(expected, LdapFilterEncoder.Escape(input));
    }

    [Fact]
    public void Neutralises_an_attempt_to_close_the_filter_early()
    {
        // Left alone, this would turn (uid={username}) into a filter matching every account.
        var escaped = LdapFilterEncoder.Escape("x)(uid=*");

        Assert.DoesNotContain(")", escaped);
        Assert.DoesNotContain("(", escaped);
        Assert.DoesNotContain("*", escaped);
    }
}
