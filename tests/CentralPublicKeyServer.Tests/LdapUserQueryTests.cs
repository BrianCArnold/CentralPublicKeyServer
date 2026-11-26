using CentralPublicKeyServer.Api.Configuration;
using CentralPublicKeyServer.Api.Ldap;
using CentralPublicKeyServer.Api.Users;
using Xunit;

namespace CentralPublicKeyServer.Tests;

/// <summary>
/// The mapping from a typed login name to the directory search that finds it. These are the
/// strings sent to a domain controller, so they are worth pinning down exactly: the defaults
/// here are Active Directory's own shapes.
/// </summary>
public class LdapUserQueryTests
{
    private static LdapOptions AdOptions() => new()
    {
        Host = "dc01.corp.example.com",
        SearchBase = "DC=corp,DC=example,DC=com",
        NetBiosDomain = "CORP",
        DomainName = "corp.example.com",
    };

    private static LoginName Parse(string raw, LdapOptions options)
    {
        Assert.True(LoginName.TryParse(raw, DirectoryDomains.From(options), out var login));
        return login;
    }

    [Theory]
    [InlineData("alice")]
    [InlineData("CORP\\alice")]
    [InlineData("alice@CORP")]
    public void An_account_name_is_matched_on_sam_account_name(string raw)
    {
        var options = AdOptions();

        var query = LdapUserQuery.For(Parse(raw, options), options);

        Assert.Equal(
            "(&(objectCategory=person)(objectClass=user)(sAMAccountName=alice))",
            query.Filter);
    }

    [Fact]
    public void A_user_principal_name_is_matched_on_user_principal_name()
    {
        var options = AdOptions();

        var query = LdapUserQuery.For(Parse("alice@corp.example.com", options), options);

        // Not sAMAccountName: a UPN prefix need not be the account name, so matching the prefix
        // against sAMAccountName could find a different person entirely.
        Assert.Equal(
            "(&(objectCategory=person)(objectClass=user)(userPrincipalName=alice@corp.example.com))",
            query.Filter);
    }

    [Fact]
    public void An_alternative_upn_suffix_is_searched_as_typed()
    {
        var options = AdOptions();
        options.AdditionalUpnSuffixes = ["example.org"];

        var query = LdapUserQuery.For(Parse("alice@example.org", options), options);

        Assert.Equal(
            "(&(objectCategory=person)(objectClass=user)(userPrincipalName=alice@example.org))",
            query.Filter);
    }

    [Fact]
    public void Filter_metacharacters_cannot_reach_the_directory()
    {
        var options = AdOptions();
        options.UserFilter = "(sAMAccountName={username})";

        // UsernamePolicy already refuses these characters, so this is the second of two locks on
        // the same door; the escaping is what keeps the filter safe if that policy ever widens.
        var login = Parse("alice", options);
        var query = LdapUserQuery.For(login, options);

        Assert.Equal("(sAMAccountName=alice)", query.Filter);
        Assert.DoesNotContain("*", query.Filter, StringComparison.Ordinal);
    }

    [Fact]
    public void The_bind_name_defaults_to_the_user_principal_name()
    {
        var options = AdOptions();

        Assert.Equal("alice@corp.example.com", LdapUserQuery.For(Parse("CORP\\alice", options), options).BindName);
    }

    [Fact]
    public void The_bind_name_can_be_a_down_level_logon_name()
    {
        var options = AdOptions();
        options.BindDnFormat = "{domain}\\{username}";

        Assert.Equal("CORP\\alice", LdapUserQuery.For(Parse("alice@corp.example.com", options), options).BindName);
    }

    [Fact]
    public void The_bind_name_keeps_the_suffix_that_was_typed()
    {
        var options = AdOptions();
        options.AdditionalUpnSuffixes = ["example.org"];

        Assert.Equal(
            "alice@example.org",
            LdapUserQuery.For(Parse("alice@example.org", options), options).BindName);
    }

    [Fact]
    public void The_bind_name_falls_back_to_the_account_when_no_domain_is_configured()
    {
        var options = AdOptions();
        options.NetBiosDomain = string.Empty;
        options.DomainName = string.Empty;

        // Better a bare account name than one ending in a stray @, which no directory accepts.
        Assert.Equal("alice", LdapUserQuery.For(Parse("alice", options), options).BindName);
    }
}
