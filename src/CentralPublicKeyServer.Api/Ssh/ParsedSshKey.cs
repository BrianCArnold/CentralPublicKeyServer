namespace CentralPublicKeyServer.Api.Ssh;

/// <summary>A public key line that has been decoded and checked.</summary>
/// <param name="KeyType">Algorithm name, e.g. "ssh-ed25519".</param>
/// <param name="KeyData">Base64 key blob, re-encoded canonically.</param>
/// <param name="Comment">Sanitised trailing comment, or null when the line had none.</param>
/// <param name="Fingerprint">OpenSSH style fingerprint, e.g. "SHA256:...".</param>
/// <param name="KeySizeBits">Key size where it is meaningful to report, otherwise null.</param>
public sealed record ParsedSshKey(
    string KeyType,
    string KeyData,
    string? Comment,
    string Fingerprint,
    int? KeySizeBits);

/// <summary>Outcome of parsing a user supplied key line.</summary>
public sealed record SshKeyParseResult
{
    private SshKeyParseResult(ParsedSshKey? key, string? error)
    {
        Key = key;
        Error = error;
    }

    public ParsedSshKey? Key { get; }

    public string? Error { get; }

    public bool Succeeded => Key is not null;

    public static SshKeyParseResult Success(ParsedSshKey key) => new(key, null);

    public static SshKeyParseResult Failure(string error) => new(null, error);
}
