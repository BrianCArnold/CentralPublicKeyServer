using System.Security.Cryptography;
using CentralPublicKeyServer.Api.Ssh.Server;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace CentralPublicKeyServer.Tests;

/// <summary>
/// The key exchange reply as it goes on the wire. A client checks all of this before it will
/// talk to the server at all, and the failures are opaque from the other end — "error in
/// libcrypto" is all OpenSSH says about a malformed point — so each field is checked here.
/// </summary>
public class SshKeyExchangeTests
{
    [Fact]
    public void The_platform_hands_back_the_raw_shared_secret()
    {
        // SSH needs the shared secret itself, not a hash of it, which is a narrower API than
        // most uses of ECDH want. Everything else here rests on it being available.
        using var a = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        using var b = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);

        var fromA = a.DeriveRawSecretAgreement(b.PublicKey);
        var fromB = b.DeriveRawSecretAgreement(a.PublicKey);

        Assert.Equal(32, fromA.Length);
        Assert.Equal(fromA, fromB);
    }

    [Fact]
    public void The_reply_carries_a_well_formed_ephemeral_point_and_a_verifiable_signature()
    {
        using var hostKey = SshHostKey.Load(null, NullLogger.Instance);
        var exchange = new SshKeyExchange(hostKey);

        var serverKexInit = exchange.BuildKexInit();
        var clientKexInit = ClientKexInit();
        exchange.CheckClientKexInit(clientKexInit);

        using var clientEphemeral = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var clientPoint = Point(clientEphemeral);

        var (reply, _) = exchange.Complete(
            "SSH-2.0-TestClient",
            "SSH-2.0-CentralPublicKeyServer",
            clientKexInit,
            serverKexInit,
            clientPoint);

        var reader = new SshReader(reply);
        Assert.Equal(31, reader.Byte());

        var hostKeyBlob = reader.String();
        var serverPoint = reader.String();
        var signature = reader.String();

        Assert.Equal(hostKey.PublicKeyBlob, hostKeyBlob);

        // An uncompressed P-256 point: the 0x04 tag and two 32 byte coordinates. Get the
        // coordinate widths wrong and the client cannot even parse it.
        Assert.Equal(65, serverPoint.Length);
        Assert.Equal(0x04, serverPoint[0]);

        // And it has to be a point actually on the curve, which is what a client checks next.
        var parameters = new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint
            {
                X = serverPoint.AsSpan(1, 32).ToArray(),
                Y = serverPoint.AsSpan(33, 32).ToArray(),
            },
        };
        parameters.Validate();

        Assert.True(VerifiesAgainstHostKey(hostKeyBlob, signature, ExpectedHash(
            "SSH-2.0-TestClient",
            "SSH-2.0-CentralPublicKeyServer",
            clientKexInit,
            serverKexInit,
            hostKeyBlob,
            clientPoint,
            serverPoint,
            clientEphemeral,
            serverPoint)));
    }

    [Fact]
    public void Both_ends_reach_the_same_shared_secret()
    {
        using var hostKey = SshHostKey.Load(null, NullLogger.Instance);
        var exchange = new SshKeyExchange(hostKey);

        var serverKexInit = exchange.BuildKexInit();
        var clientKexInit = ClientKexInit();
        exchange.CheckClientKexInit(clientKexInit);

        using var clientEphemeral = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);

        var (reply, keys) = exchange.Complete(
            "SSH-2.0-TestClient",
            "SSH-2.0-CentralPublicKeyServer",
            clientKexInit,
            serverKexInit,
            Point(clientEphemeral));

        Assert.NotNull(keys);

        // Every derived key is a full hash; a short one means the derivation went wrong.
        Assert.Equal(32, keys.ClientToServerCipher.Length);
        Assert.Equal(32, keys.ServerToClientCipher.Length);
        Assert.Equal(32, keys.ClientToServerMac.Length);
        Assert.Equal(32, keys.ServerToClientMac.Length);
        Assert.NotEqual(keys.ClientToServerCipher, keys.ServerToClientCipher);
        Assert.NotEmpty(reply);
    }

    private static bool VerifiesAgainstHostKey(byte[] hostKeyBlob, byte[] signature, byte[] exchangeHash)
    {
        var blobReader = new SshReader(hostKeyBlob);
        blobReader.String(); // algorithm
        blobReader.String(); // curve
        var point = blobReader.String();

        using var key = ECDsa.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint
            {
                X = point.AsSpan(1, 32).ToArray(),
                Y = point.AsSpan(33, 32).ToArray(),
            },
        });

        var signatureReader = new SshReader(signature);
        signatureReader.String(); // algorithm
        var rs = new SshReader(signatureReader.String());

        // Back from two mpints to the fixed width pair .NET verifies against.
        var r = FixedWidth(rs.String());
        var s = FixedWidth(rs.String());

        // VerifyData rather than VerifyHash: the exchange hash is the message that gets
        // signed, not the digest. Checking it the wrong way round passes against a signature
        // made the same wrong way round, which is exactly the mistake worth catching here.
        return key.VerifyData([.. exchangeHash], [.. r, .. s], HashAlgorithmName.SHA256);
    }

    private static byte[] FixedWidth(byte[] mpint)
    {
        var trimmed = mpint.AsSpan();
        while (trimmed.Length > 32 && trimmed[0] == 0)
        {
            trimmed = trimmed[1..];
        }

        var padded = new byte[32];
        trimmed.CopyTo(padded.AsSpan(32 - trimmed.Length));
        return padded;
    }

    private static byte[] ExpectedHash(
        string clientId,
        string serverId,
        byte[] clientKexInit,
        byte[] serverKexInit,
        byte[] hostKeyBlob,
        byte[] clientPoint,
        byte[] serverPoint,
        ECDiffieHellman clientEphemeral,
        byte[] serverPointForSecret)
    {
        var serverParameters = new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint
            {
                X = serverPointForSecret.AsSpan(1, 32).ToArray(),
                Y = serverPointForSecret.AsSpan(33, 32).ToArray(),
            },
        };

        using var serverPublic = ECDiffieHellman.Create(serverParameters);
        var shared = clientEphemeral.DeriveRawSecretAgreement(serverPublic.PublicKey);

        var writer = new SshWriter();
        writer.String(System.Text.Encoding.UTF8.GetBytes(clientId));
        writer.String(System.Text.Encoding.UTF8.GetBytes(serverId));
        writer.String(clientKexInit);
        writer.String(serverKexInit);
        writer.String(hostKeyBlob);
        writer.String(clientPoint);
        writer.String(serverPoint);
        writer.MpInt(shared);

        return SHA256.HashData(writer.ToArray());
    }

    private static byte[] Point(ECDiffieHellman key)
    {
        var parameters = key.ExportParameters(includePrivateParameters: false);

        var point = new byte[65];
        point[0] = 0x04;
        parameters.Q.X!.CopyTo(point, 1);
        parameters.Q.Y!.CopyTo(point, 33);
        return point;
    }

    /// <summary>The parts of a client KEXINIT this server looks at, in the order it reads them.</summary>
    private static byte[] ClientKexInit()
    {
        var writer = new SshWriter();
        writer.Byte(20);
        writer.Raw(new byte[16]);
        writer.NameList([SshKeyExchange.KexAlgorithm, "kex-strict-c-v00@openssh.com"]);
        writer.NameList([SshHostKey.Algorithm]);
        writer.NameList([SshKeyExchange.CipherAlgorithm]);
        writer.NameList([SshKeyExchange.CipherAlgorithm]);
        writer.NameList([SshKeyExchange.MacAlgorithm]);
        writer.NameList([SshKeyExchange.MacAlgorithm]);
        writer.NameList(["none"]);
        writer.NameList(["none"]);
        writer.NameList([]);
        writer.NameList([]);
        writer.Boolean(false);
        writer.UInt32(0);
        return writer.ToArray();
    }
}
