using System.Security.Cryptography;

namespace CentralPublicKeyServer.Api.Ssh.Server;

/// <summary>
/// The server's own identity, as an ECDSA P-256 key.
///
/// It has to be the same key every time the server starts. A client remembers the host key it
/// saw and refuses to connect if it changes, so a key regenerated on each restart would greet
/// everybody with the warning that normally means somebody is intercepting the connection —
/// and train them to ignore it.
/// </summary>
public sealed class SshHostKey : IDisposable
{
    public const string Algorithm = "ecdsa-sha2-nistp256";

    private const string CurveName = "nistp256";

    private readonly ECDsa _key;

    private SshHostKey(ECDsa key)
    {
        _key = key;

        var parameters = key.ExportParameters(includePrivateParameters: false);

        var point = new byte[1 + parameters.Q.X!.Length + parameters.Q.Y!.Length];
        point[0] = 0x04; // uncompressed point
        parameters.Q.X.CopyTo(point, 1);
        parameters.Q.Y.CopyTo(point, 1 + parameters.Q.X.Length);

        var blob = new SshWriter();
        blob.String(Algorithm);
        blob.String(CurveName);
        blob.String(point);
        PublicKeyBlob = blob.ToArray();

        Fingerprint = "SHA256:" + Convert.ToBase64String(SHA256.HashData(PublicKeyBlob)).TrimEnd('=');
    }

    /// <summary>The K_S blob sent during key exchange and hashed into the exchange hash.</summary>
    public byte[] PublicKeyBlob { get; }

    /// <summary>The same fingerprint a client shows when it first sees this server.</summary>
    public string Fingerprint { get; }

    /// <summary>
    /// Loads the key from <paramref name="path"/>, creating it if it is not there yet. An empty
    /// path means a throwaway key for this run, which works but makes every restart look like a
    /// different server.
    /// </summary>
    public static SshHostKey Load(string? path, ILogger logger)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            logger.LogWarning(
                "No Ssh:HostKeyPath is set, so a host key has been generated for this run only. "
                + "Clients will warn about a changed host key after every restart. Set a path on "
                + "persistent storage.");

            return new SshHostKey(ECDsa.Create(ECCurve.NamedCurves.nistP256));
        }

        var full = Path.GetFullPath(path);

        if (File.Exists(full))
        {
            var existing = ECDsa.Create();
            existing.ImportECPrivateKey(File.ReadAllBytes(full), out _);

            var loaded = new SshHostKey(existing);
            logger.LogInformation("Using the SSH host key at {Path} ({Fingerprint}).", full, loaded.Fingerprint);
            return loaded;
        }

        var created = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Directory.CreateDirectory(Path.GetDirectoryName(full)!);

        // Written before anybody can read it rather than written and then tightened, so there is
        // no moment where the private key sits on disk world readable.
        var fileOptions = new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.Write,
        };

        if (!OperatingSystem.IsWindows())
        {
            fileOptions.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        using (var file = new FileStream(full, fileOptions))
        {
            file.Write(created.ExportECPrivateKey());
        }

        var key = new SshHostKey(created);
        logger.LogInformation("Generated an SSH host key at {Path} ({Fingerprint}).", full, key.Fingerprint);
        return key;
    }

    /// <summary>Signs the exchange hash, which is how the client knows it reached this server.</summary>
    public byte[] Sign(byte[] exchangeHash)
    {
        // SignData, not SignHash: "the signature on H" means H is the message, so it is hashed
        // again and the signature is over SHA-256(H). Signing H as though it were already the
        // digest produces a well formed signature that no client will accept.
        //
        // .NET hands back r and s concatenated at a fixed width; SSH wants them as two mpints
        // inside a string, so the fixed-width halves are re-encoded rather than passed through.
        var signature = _key.SignData(exchangeHash, HashAlgorithmName.SHA256);
        var half = signature.Length / 2;

        var rs = new SshWriter();
        rs.MpInt(signature.AsSpan(0, half));
        rs.MpInt(signature.AsSpan(half));

        var blob = new SshWriter();
        blob.String(Algorithm);
        blob.String(rs.ToArray());
        return blob.ToArray();
    }

    public void Dispose() => _key.Dispose();
}
