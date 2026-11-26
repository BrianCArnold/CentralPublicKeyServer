using CentralPublicKeyServer.Api.Users;
using Xunit;

namespace CentralPublicKeyServer.Tests;

/// <summary>
/// Active Directory accepts an account under several spellings, and so does this application.
/// What matters most here is not that the forms are understood but that a name carrying somebody
/// else's domain is refused rather than having the domain quietly dropped.
/// </summary>
public class LoginNameTests
{
    private static readonly DirectoryDomains Domains = new("CORP", "corp.example.com", ["example.org"]);

    [Theory]
    [InlineData("alice")]
    [InlineData("CORP\\alice")]
    [InlineData("corp\\alice")]
    [InlineData("alice@CORP")]
    [InlineData("alice@corp")]
    [InlineData("alice@corp.example.com")]
    [InlineData("alice@CORP.EXAMPLE.COM")]
    [InlineData("alice@example.org")]
    [InlineData("corp.example.com\\alice")]
    [InlineData("  CORP\\alice  ")]
    public void Every_accepted_spelling_names_the_same_account(string raw)
    {
        Assert.True(LoginName.TryParse(raw, Domains, out var login));
        Assert.Equal("alice", login.Account);
    }

    [Fact]
    public void A_name_is_normalised_however_it_was_capitalised()
    {
        Assert.True(LoginName.TryParse("CORP\\Alice", Domains, out var login));
        Assert.Equal("alice", login.Account);
    }

    [Theory]
    [InlineData("alice@corp.example.com", "corp.example.com")]
    [InlineData("alice@example.org", "example.org")]
    public void A_user_principal_name_keeps_its_suffix_so_it_can_be_matched_as_one(string raw, string suffix)
    {
        Assert.True(LoginName.TryParse(raw, Domains, out var login));

        Assert.Equal(suffix, login.UpnSuffix);
        Assert.Equal($"alice@{suffix}", login.ToUpn());
    }

    [Theory]
    [InlineData("CORP\\alice")]
    [InlineData("alice@CORP")]
    [InlineData("corp.example.com\\alice")]
    [InlineData("alice")]
    public void Anything_that_is_not_a_user_principal_name_is_matched_on_the_account_name(string raw)
    {
        Assert.True(LoginName.TryParse(raw, Domains, out var login));

        // Null here is what sends the lookup to sAMAccountName rather than userPrincipalName,
        // which matters because a UPN prefix is not obliged to equal the account name.
        Assert.Null(login.UpnSuffix);
    }

    [Theory]
    [InlineData("alice@evil.example")]
    [InlineData("OTHER\\alice")]
    [InlineData("alice@corp.example.com.evil.example")]
    public void A_name_qualified_with_somebody_elses_domain_is_refused(string raw)
    {
        Assert.False(LoginName.TryParse(raw, Domains, out _));
    }

    [Theory]
    [InlineData("CORP\\alice")]
    [InlineData("alice@corp.example.com")]
    public void Qualified_names_are_refused_when_no_domain_is_configured(string raw)
    {
        Assert.False(LoginName.TryParse(raw, DirectoryDomains.None, out _));
    }

    [Fact]
    public void An_unqualified_name_still_works_when_no_domain_is_configured()
    {
        Assert.True(LoginName.TryParse("alice", DirectoryDomains.None, out var login));
        Assert.Equal("alice", login.Account);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("CORP\\")]
    [InlineData("\\alice")]
    [InlineData("@corp.example.com")]
    [InlineData("CORP\\OTHER\\alice")]
    [InlineData("alice bob@corp.example.com")]
    [InlineData("CORP\\alice*")]
    [InlineData("CORP\\alice)(uid=*")]
    [InlineData("../../etc/passwd@corp.example.com")]
    public void Names_that_are_not_names_are_refused(string raw)
    {
        Assert.False(LoginName.TryParse(raw, Domains, out _));
    }

    [Fact]
    public void A_second_at_sign_leaves_an_account_part_the_policy_rejects()
    {
        // Split on the last @, so the account part here is "alice@corp.example.com", which is
        // not a name UsernamePolicy allows.
        Assert.False(LoginName.TryParse("alice@corp.example.com@example.org", Domains, out _));
    }

    [Fact]
    public void A_name_longer_than_the_limit_is_refused()
    {
        var raw = $"CORP\\{new string('a', LoginName.MaxLength)}";

        Assert.False(LoginName.TryParse(raw, Domains, out _));
    }

    [Fact]
    public void A_upn_falls_back_to_the_configured_domain_when_none_was_typed()
    {
        Assert.True(LoginName.TryParse("alice", Domains, out var login));

        Assert.Equal("alice@corp.example.com", login.ToUpn("corp.example.com"));
        Assert.Null(login.ToUpn());
    }
}
