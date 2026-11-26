using CentralPublicKeyServer.Api.Configuration;
using CentralPublicKeyServer.Api.Ssh;
using Microsoft.Extensions.Options;
using Xunit;

namespace CentralPublicKeyServer.Tests;

public class SshPublicKeyParserTests
{
    private static SshPublicKeyParser CreateParser(AppOptions? options = null) =>
        new(Options.Create(options ?? new AppOptions()));

    [Fact]
    public void Parses_an_ed25519_key_and_matches_the_ssh_keygen_fingerprint()
    {
        var result = CreateParser().Parse(TestKeys.Ed25519);

        Assert.True(result.Succeeded, result.Error);
        Assert.Equal("ssh-ed25519", result.Key!.KeyType);
        Assert.Equal(TestKeys.Ed25519Fingerprint, result.Key.Fingerprint);
        Assert.Equal("test@example", result.Key.Comment);
        Assert.Equal(256, result.Key.KeySizeBits);
    }

    [Fact]
    public void Parses_an_rsa_key_and_matches_the_ssh_keygen_fingerprint()
    {
        var result = CreateParser().Parse(TestKeys.Rsa2048);

        Assert.True(result.Succeeded, result.Error);
        Assert.Equal(TestKeys.Rsa2048Fingerprint, result.Key!.Fingerprint);
        Assert.Equal(2048, result.Key.KeySizeBits);
    }

    [Fact]
    public void Parses_an_ecdsa_key_and_matches_the_ssh_keygen_fingerprint()
    {
        var result = CreateParser().Parse(TestKeys.EcdsaP256);

        Assert.True(result.Succeeded, result.Error);
        Assert.Equal(TestKeys.EcdsaP256Fingerprint, result.Key!.Fingerprint);
        Assert.Equal(256, result.Key.KeySizeBits);
    }

    [Fact]
    public void Rejects_an_rsa_key_below_the_configured_minimum_size()
    {
        var result = CreateParser().Parse(TestKeys.Rsa1024);

        Assert.False(result.Succeeded);
        Assert.Contains("2048", result.Error);
    }

    [Fact]
    public void Accepts_a_short_rsa_key_when_the_minimum_is_lowered()
    {
        var parser = CreateParser(new AppOptions { MinimumRsaKeySizeBits = 1024 });

        var result = parser.Parse(TestKeys.Rsa1024);

        Assert.True(result.Succeeded, result.Error);
        Assert.Equal(1024, result.Key!.KeySizeBits);
    }

    [Fact]
    public void Rejects_a_key_type_that_is_not_on_the_allowed_list()
    {
        var parser = CreateParser(new AppOptions { AllowedKeyTypes = ["ssh-ed25519"] });

        var result = parser.Parse(TestKeys.Rsa2048);

        Assert.False(result.Succeeded);
        Assert.Contains("not accepted", result.Error);
    }

    [Fact]
    public void Rejects_authorized_keys_option_fields()
    {
        // Options such as command= would otherwise be served straight back to sshd.
        var result = CreateParser().Parse($"command=\"/bin/sh\",no-pty {TestKeys.Ed25519}");

        Assert.False(result.Succeeded);
        Assert.Contains("without any authorized_keys options", result.Error);
    }

    [Fact]
    public void Rejects_a_private_key()
    {
        var result = CreateParser().Parse(
            "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----");

        Assert.False(result.Succeeded);
        Assert.Contains("private key", result.Error);
    }

    [Fact]
    public void Rejects_more_than_one_key_at_a_time()
    {
        var result = CreateParser().Parse($"{TestKeys.Ed25519}\n{TestKeys.Rsa2048}");

        Assert.False(result.Succeeded);
        Assert.Contains("single key", result.Error);
    }

    [Fact]
    public void Rejects_a_body_that_is_not_base64()
    {
        var result = CreateParser().Parse("ssh-ed25519 not-base64-at-all comment");

        Assert.False(result.Succeeded);
        Assert.Contains("base64", result.Error);
    }

    [Fact]
    public void Rejects_a_line_whose_algorithm_disagrees_with_its_body()
    {
        // The body is a genuine Ed25519 blob, relabelled as RSA.
        var body = TestKeys.Ed25519.Split(' ')[1];

        var result = CreateParser().Parse($"ssh-rsa {body} mislabelled");

        Assert.False(result.Succeeded);
        Assert.Contains("describes a 'ssh-ed25519' key", result.Error);
    }

    [Fact]
    public void Rejects_a_truncated_key_body()
    {
        var result = CreateParser().Parse("ssh-ed25519 AAAA truncated");

        Assert.False(result.Succeeded);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("ssh-ed25519")]
    public void Rejects_input_that_is_not_a_key_line(string input)
    {
        Assert.False(CreateParser().Parse(input).Succeeded);
    }

    [Fact]
    public void Strips_control_characters_from_the_comment()
    {
        // A newline smuggled into the comment would add a line to the published file.
        var body = TestKeys.Ed25519.Split(' ')[1];

        var result = CreateParser().Parse($"ssh-ed25519 {body} first\u0000second");

        Assert.True(result.Succeeded, result.Error);
        Assert.Equal("first second", result.Key!.Comment);
    }

    [Fact]
    public void Treats_a_missing_comment_as_no_comment()
    {
        var body = TestKeys.Ed25519.Split(' ')[1];

        var result = CreateParser().Parse($"ssh-ed25519 {body}");

        Assert.True(result.Succeeded, result.Error);
        Assert.Null(result.Key!.Comment);
    }

    [Fact]
    public void Ignores_surrounding_whitespace()
    {
        var result = CreateParser().Parse($"  \t{TestKeys.Ed25519}\t  ");

        Assert.True(result.Succeeded, result.Error);
        Assert.Equal(TestKeys.Ed25519Fingerprint, result.Key!.Fingerprint);
    }

    [Fact]
    public void Rejects_ssh_dss_by_default()
    {
        // ssh-dss is understood by the parser but is deliberately absent from the allowed list.
        var result = CreateParser().Parse("ssh-dss AAAAB3NzaC1kc3M= legacy");

        Assert.False(result.Succeeded);
        Assert.Contains("not accepted", result.Error);
    }
}
