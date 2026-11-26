using System.Security.Cryptography;
using System.Text;
using CentralPublicKeyServer.Api.Configuration;
using Microsoft.Extensions.Options;

namespace CentralPublicKeyServer.Api.Ssh;

/// <summary>
/// Turns a pasted OpenSSH public key line into validated parts.
///
/// Everything this class accepts is eventually served to SSH servers as an authorized_keys
/// file, so the parse is deliberately strict: the base64 blob must decode, the algorithm name
/// inside the blob must agree with the one on the line, and authorized_keys option fields are
/// refused outright rather than passed through.
/// </summary>
public sealed class SshPublicKeyParser(IOptions<AppOptions> options)
{
    private const int MaxLineLength = 16 * 1024;
    private const int MaxCommentLength = 256;

    /// <summary>
    /// Algorithms this parser knows how to read. Being on this list only means the line can be
    /// understood; whether it is allowed is a separate decision made from configuration.
    /// </summary>
    private static readonly HashSet<string> KnownKeyTypes = new(StringComparer.Ordinal)
    {
        "ssh-rsa",
        "ssh-dss",
        "ssh-ed25519",
        "ssh-ed448",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "sk-ssh-ed25519@openssh.com",
        "sk-ecdsa-sha2-nistp256@openssh.com",
    };

    private readonly AppOptions _options = options.Value;

    public SshKeyParseResult Parse(string? input)
    {
        if (string.IsNullOrWhiteSpace(input))
        {
            return SshKeyParseResult.Failure("Enter a public key.");
        }

        if (input.Length > MaxLineLength)
        {
            return SshKeyParseResult.Failure("That key is too long to be a valid SSH public key.");
        }

        var line = input.Trim();

        if (line.Contains("PRIVATE KEY", StringComparison.OrdinalIgnoreCase))
        {
            return SshKeyParseResult.Failure(
                "That is a private key. Never share it. Upload the matching .pub file instead.");
        }

        if (line.StartsWith("---- BEGIN SSH2 PUBLIC KEY", StringComparison.Ordinal))
        {
            return SshKeyParseResult.Failure(
                "That is an RFC 4716 key. Convert it first with: ssh-keygen -i -f key.pub");
        }

        if (line.AsSpan().ContainsAny('\r', '\n'))
        {
            return SshKeyParseResult.Failure("Enter a single key. Add additional keys one at a time.");
        }

        var parts = line.Split((char[]?)null, 3, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2)
        {
            return SshKeyParseResult.Failure(
                "That does not look like a public key. Expected a line such as: ssh-ed25519 AAAAC3Nz... you@host");
        }

        var keyType = parts[0];
        if (!KnownKeyTypes.Contains(keyType))
        {
            // The usual cause is a line copied straight out of an authorized_keys file, where the
            // first field is a set of options rather than the algorithm name.
            return SshKeyParseResult.Failure(
                $"Unrecognised key algorithm '{Truncate(keyType, 40)}'. " +
                "Paste the contents of a .pub file, without any authorized_keys options in front of it.");
        }

        if (!_options.AllowedKeyTypes.Contains(keyType, StringComparer.Ordinal))
        {
            return SshKeyParseResult.Failure(
                $"Keys of type '{keyType}' are not accepted. Allowed types: {string.Join(", ", _options.AllowedKeyTypes)}.");
        }

        byte[] blob;
        try
        {
            blob = Convert.FromBase64String(parts[1]);
        }
        catch (FormatException)
        {
            return SshKeyParseResult.Failure("The key body is not valid base64. Check that it was copied whole.");
        }

        if (blob.Length == 0)
        {
            return SshKeyParseResult.Failure("The key body is empty.");
        }

        var validation = ValidateBlob(keyType, blob);
        if (validation.Error is not null)
        {
            return SshKeyParseResult.Failure(validation.Error);
        }

        var comment = parts.Length == 3 ? SanitiseComment(parts[2]) : null;

        return SshKeyParseResult.Success(new ParsedSshKey(
            KeyType: keyType,
            // Re-encode rather than keeping the user's text, so the stored value is canonical
            // base64 regardless of how the original was wrapped or padded.
            KeyData: Convert.ToBase64String(blob),
            Comment: comment,
            Fingerprint: ComputeFingerprint(blob),
            KeySizeBits: validation.KeySizeBits));
    }

    /// <summary>OpenSSH style fingerprint: unpadded base64 of the SHA-256 of the key blob.</summary>
    public static string ComputeFingerprint(byte[] blob) =>
        "SHA256:" + Convert.ToBase64String(SHA256.HashData(blob)).TrimEnd('=');

    private (string? Error, int? KeySizeBits) ValidateBlob(string keyType, byte[] blob)
    {
        var reader = new SshBlobReader(blob);

        if (!reader.TryReadString(out var blobKeyType))
        {
            return ("The key body is malformed.", null);
        }

        // Without this check a user could label an arbitrary blob with any algorithm name they
        // liked, and the line served to sshd would disagree with itself.
        if (!string.Equals(blobKeyType, keyType, StringComparison.Ordinal))
        {
            return ($"The key body describes a '{Truncate(blobKeyType, 40)}' key but the line says '{keyType}'.", null);
        }

        switch (keyType)
        {
            case "ssh-rsa":
            {
                if (!reader.TryReadMpintBitLength(out _) || !reader.TryReadMpintBitLength(out var modulusBits))
                {
                    return ("The RSA key body is malformed.", null);
                }

                if (modulusBits < _options.MinimumRsaKeySizeBits)
                {
                    return ($"RSA keys must be at least {_options.MinimumRsaKeySizeBits} bits. This key is {modulusBits} bits.", null);
                }

                return (null, modulusBits);
            }

            case "ecdsa-sha2-nistp256":
            case "ecdsa-sha2-nistp384":
            case "ecdsa-sha2-nistp521":
            case "sk-ecdsa-sha2-nistp256@openssh.com":
            {
                if (!reader.TryReadString(out var curve))
                {
                    return ("The ECDSA key body is malformed.", null);
                }

                var expectedCurve = keyType[(keyType.IndexOf("nistp", StringComparison.Ordinal))..];
                var atIndex = expectedCurve.IndexOf('@');
                if (atIndex >= 0)
                {
                    expectedCurve = expectedCurve[..atIndex];
                }

                if (!string.Equals(curve, expectedCurve, StringComparison.Ordinal))
                {
                    return ($"The key body names curve '{Truncate(curve, 40)}' but the line says '{expectedCurve}'.", null);
                }

                return (null, int.Parse(expectedCurve.AsSpan("nistp".Length)));
            }

            case "ssh-ed25519":
            case "sk-ssh-ed25519@openssh.com":
            {
                if (!reader.TryReadField(out var publicKey) || publicKey.Length != 32)
                {
                    return ("The Ed25519 key body is malformed.", null);
                }

                return (null, 256);
            }

            default:
                return (null, null);
        }
    }

    /// <summary>
    /// Reduces a comment to a single line of printable characters. The comment is echoed into the
    /// published file, so anything that could add a line or introduce an option field is removed.
    /// </summary>
    private static string? SanitiseComment(string comment)
    {
        var builder = new StringBuilder(Math.Min(comment.Length, MaxCommentLength));

        foreach (var c in comment)
        {
            if (builder.Length == MaxCommentLength)
            {
                break;
            }

            if (char.IsControl(c))
            {
                // Tabs and newlines become a space so words do not run together.
                if (builder.Length > 0 && builder[^1] != ' ')
                {
                    builder.Append(' ');
                }

                continue;
            }

            builder.Append(c);
        }

        var result = builder.ToString().Trim();
        return result.Length == 0 ? null : result;
    }

    private static string Truncate(string value, int maxLength) =>
        value.Length <= maxLength ? value : value[..maxLength] + "…";
}
