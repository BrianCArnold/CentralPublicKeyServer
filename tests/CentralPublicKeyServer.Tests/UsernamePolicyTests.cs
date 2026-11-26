using CentralPublicKeyServer.Api.Users;
using Xunit;

namespace CentralPublicKeyServer.Tests;

public class UsernamePolicyTests
{
    [Theory]
    [InlineData("alice")]
    [InlineData("a.b-c_d")]
    [InlineData("User123")]
    public void Accepts_ordinary_login_names(string username)
    {
        Assert.True(UsernamePolicy.IsValid(username));
    }

    [Theory]
    [InlineData("")]
    [InlineData(" alice")]
    [InlineData("alice bob")]
    [InlineData("../../etc/passwd")]
    [InlineData("alice*")]
    [InlineData("alice)(uid=*")]
    [InlineData("alice@corp.example.com")]
    public void Rejects_names_that_could_mean_something_elsewhere(string username)
    {
        Assert.False(UsernamePolicy.IsValid(username));
    }

    [Fact]
    public void Rejects_a_name_longer_than_the_limit()
    {
        Assert.False(UsernamePolicy.IsValid(new string('a', UsernamePolicy.MaxLength + 1)));
    }

    [Fact]
    public void Normalises_to_lower_case()
    {
        Assert.Equal("alice", UsernamePolicy.Normalise("ALICE"));
    }
}
