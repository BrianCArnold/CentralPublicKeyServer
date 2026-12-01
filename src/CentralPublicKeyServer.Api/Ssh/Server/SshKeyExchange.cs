using System.Security.Cryptography;
using System.Text;

namespace CentralPublicKeyServer.Api.Ssh.Server;

/// <summary>
/// The key exchange: agree on algorithms, do an ECDH over P-256, prove the server's identity by
/// signing the exchange hash, and derive the six keys the transport then runs on.
///
/// One set of algorithms is offered rather than a menu. Each is in the default list of a current
/// OpenSSH client and each is something .NET provides, so there is no home-made primitive here
/// — only the SSH-shaped plumbing around them.
/// </summary>
internal sealed class SshKeyExchange(SshHostKey hostKey)
{
    public const string KexAlgorithm = "ecdh-sha2-nistp256";
    public const string CipherAlgorithm = "aes256-ctr";
    public const string MacAlgorithm = "hmac-sha2-256-etm@openssh.com";

    /// <summary>
    /// Tells the client this server implements strict key exchange. Agreeing to it means packet
    /// numbering restarts with the new keys, which closes off attacks that insert packets into
    /// the exchange and have them counted afterwards.
    /// </summary>
    private const string StrictKexServer = "kex-strict-s-v00@openssh.com";

    private const string StrictKexClient = "kex-strict-c-v00@openssh.com";

    /// <summary>Set once the client has agreed to strict key exchange.</summary>
    public bool StrictKex { get; private set; }

    /// <summary>The exchange hash of the first key exchange, which identifies this session.</summary>
    public byte[] SessionId { get; private set; } = [];

    public byte[] BuildKexInit()
    {
        var writer = new SshWriter();
        writer.Byte(SshMessage.KexInit);

        var cookie = new byte[16];
        RandomNumberGenerator.Fill(cookie);
        writer.Raw(cookie);

        writer.NameList([KexAlgorithm, StrictKexServer]);
        writer.NameList([SshHostKey.Algorithm]);
        writer.NameList([CipherAlgorithm]);  // client to server
        writer.NameList([CipherAlgorithm]);  // server to client
        writer.NameList([MacAlgorithm]);     // client to server
        writer.NameList([MacAlgorithm]);     // server to client
        writer.NameList(["none"]);           // compression client to server
        writer.NameList(["none"]);           // compression server to client
        writer.NameList([]);                 // languages client to server
        writer.NameList([]);                 // languages server to client
        writer.Boolean(false);               // no guessed packet follows
        writer.UInt32(0);                    // reserved

        return writer.ToArray();
    }

    /// <summary>
    /// Checks the client offered everything this server insists on. Refusing here, by name, is
    /// far kinder than letting the connection fail later with nothing to go on.
    /// </summary>
    public void CheckClientKexInit(byte[] clientKexInit)
    {
        var reader = new SshReader(clientKexInit);
        reader.Byte();
        reader.Skip(16); // cookie

        var kex = reader.NameList();
        var hostKeys = reader.NameList();
        var cipherToServer = reader.NameList();
        var cipherToClient = reader.NameList();
        var macToServer = reader.NameList();
        var macToClient = reader.NameList();

        StrictKex = kex.Contains(StrictKexClient);

        Require(kex, KexAlgorithm, "key exchange");
        Require(hostKeys, SshHostKey.Algorithm, "host key");
        Require(cipherToServer, CipherAlgorithm, "cipher");
        Require(cipherToClient, CipherAlgorithm, "cipher");
        Require(macToServer, MacAlgorithm, "MAC");
        Require(macToClient, MacAlgorithm, "MAC");
    }

    /// <summary>
    /// Completes the exchange from the client's ephemeral public key, producing the reply to
    /// send and the keys to switch to.
    /// </summary>
    public (byte[] Reply, SshKeys Keys) Complete(
        string clientIdentification,
        string serverIdentification,
        byte[] clientKexInit,
        byte[] serverKexInit,
        byte[] clientPublicPoint)
    {
        using var ephemeral = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);

        // The peer key is kept alive for the derivation: a public key taken from a disposed
        // ECDiffieHellman is not guaranteed to stay usable, and on some platforms it quietly
        // produces the wrong secret rather than failing.
        using var peer = ImportPeerKey(clientPublicPoint);
        var sharedSecret = ephemeral.DeriveRawSecretAgreement(peer.PublicKey);
        var serverPoint = ExportPoint(ephemeral);

        var exchangeHash = ComputeExchangeHash(
            clientIdentification,
            serverIdentification,
            clientKexInit,
            serverKexInit,
            clientPublicPoint,
            serverPoint,
            sharedSecret);

        if (SessionId.Length == 0)
        {
            SessionId = exchangeHash;
        }

        var reply = new SshWriter();
        reply.Byte(SshMessage.KexEcdhReply);
        reply.String(hostKey.PublicKeyBlob);
        reply.String(serverPoint);
        reply.String(hostKey.Sign(exchangeHash));

        return (reply.ToArray(), DeriveKeys(sharedSecret, exchangeHash, SessionId));
    }

    /// <summary>
    /// The hash both ends compute independently over everything said so far. Signing it is what
    /// ties the server's identity to this particular exchange rather than to a replayed one.
    /// </summary>
    private byte[] ComputeExchangeHash(
        string clientIdentification,
        string serverIdentification,
        byte[] clientKexInit,
        byte[] serverKexInit,
        byte[] clientPoint,
        byte[] serverPoint,
        byte[] sharedSecret)
    {
        var writer = new SshWriter();
        writer.String(Encoding.UTF8.GetBytes(clientIdentification));
        writer.String(Encoding.UTF8.GetBytes(serverIdentification));
        writer.String(clientKexInit);
        writer.String(serverKexInit);
        writer.String(hostKey.PublicKeyBlob);
        writer.String(clientPoint);
        writer.String(serverPoint);
        writer.MpInt(sharedSecret);

        return SHA256.HashData(writer.ToArray());
    }

    /// <summary>
    /// Six keys from the one secret, each the hash of the secret, the exchange hash, a letter
    /// saying which key this is, and the session id (RFC 4253 section 7.2).
    /// </summary>
    private static SshKeys DeriveKeys(byte[] sharedSecret, byte[] exchangeHash, byte[] sessionId)
    {
        var secret = new SshWriter();
        secret.MpInt(sharedSecret);
        var k = secret.ToArray();

        return new SshKeys(
            Derive(k, exchangeHash, (byte)'A', sessionId),
            Derive(k, exchangeHash, (byte)'B', sessionId),
            Derive(k, exchangeHash, (byte)'C', sessionId),
            Derive(k, exchangeHash, (byte)'D', sessionId),
            Derive(k, exchangeHash, (byte)'E', sessionId),
            Derive(k, exchangeHash, (byte)'F', sessionId));
    }

    private static byte[] Derive(byte[] k, byte[] exchangeHash, byte letter, byte[] sessionId)
    {
        // SHA-256 gives 32 bytes, which covers the longest thing asked of it here: a 32 byte
        // cipher key. The IV only takes the first 16.
        var input = new byte[k.Length + exchangeHash.Length + 1 + sessionId.Length];
        k.CopyTo(input, 0);
        exchangeHash.CopyTo(input, k.Length);
        input[k.Length + exchangeHash.Length] = letter;
        sessionId.CopyTo(input, k.Length + exchangeHash.Length + 1);

        return SHA256.HashData(input);
    }

    private static ECDiffieHellman ImportPeerKey(byte[] point)
    {
        // Uncompressed points only: 0x04 followed by the two coordinates. Anything else is
        // either a compressed point, which is not what SSH sends here, or nonsense.
        if (point.Length != 65 || point[0] != 0x04)
        {
            throw new SshProtocolException("The client's ECDH public key is not an uncompressed P-256 point.");
        }

        var parameters = new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint
            {
                X = point.AsSpan(1, 32).ToArray(),
                Y = point.AsSpan(33, 32).ToArray(),
            },
        };

        // Validates the point is actually on the curve, which is the check that stops a crafted
        // "public key" being used to learn about the server's ephemeral private one.
        parameters.Validate();

        return ECDiffieHellman.Create(parameters);
    }

    private static byte[] ExportPoint(ECDiffieHellman key)
    {
        var parameters = key.ExportParameters(includePrivateParameters: false);

        var point = new byte[65];
        point[0] = 0x04;
        parameters.Q.X!.CopyTo(point, 1);
        parameters.Q.Y!.CopyTo(point, 33);
        return point;
    }

    private static void Require(string[] offered, string needed, string what)
    {
        if (!offered.Contains(needed))
        {
            throw new SshProtocolException(
                $"No shared {what} algorithm: this server speaks only {needed}, and the client "
                + $"offered {string.Join(", ", offered)}.");
        }
    }
}

/// <summary>The six keys a finished exchange produces, named by direction and purpose.</summary>
internal sealed record SshKeys(
    byte[] ClientToServerIv,
    byte[] ServerToClientIv,
    byte[] ClientToServerCipher,
    byte[] ServerToClientCipher,
    byte[] ClientToServerMac,
    byte[] ServerToClientMac);
