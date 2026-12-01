using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace CentralPublicKeyServer.Api.Ssh.Server;

/// <summary>
/// The binary packet protocol (RFC 4253 section 6): framing, padding, encryption and message
/// authentication. Everything above this layer deals in payloads and never sees a packet.
///
/// The negotiated MAC is an encrypt-then-MAC one, so the length field travels in the clear and
/// the MAC covers the ciphertext. That means a packet's length can be trusted enough to read
/// the rest of it before anything is decrypted, and a tampered packet is rejected without its
/// contents ever being fed to the cipher.
/// </summary>
internal sealed class SshTransport(Stream stream) : IDisposable
{
    public const int MacLength = 32;

    /// <summary>Generous for what this server does, and far below the point of being a lever.</summary>
    private const int MaxPacketLength = 64 * 1024;

    private readonly byte[] _lengthBuffer = new byte[4];

    private uint _sendSequence;
    private uint _receiveSequence;

    private AesCtr? _encryptor;
    private AesCtr? _decryptor;
    private byte[]? _sendMacKey;
    private byte[]? _receiveMacKey;

    /// <summary>Reads the other end's identification line, skipping any banter before it.</summary>
    public async Task<string> ReadIdentificationAsync(CancellationToken cancellationToken)
    {
        // A client may send any number of lines before its version; only the one starting SSH-
        // is the identification string.
        for (var line = 0; line < 64; line++)
        {
            var text = await ReadLineAsync(cancellationToken);

            if (text.StartsWith("SSH-", StringComparison.Ordinal))
            {
                if (!text.StartsWith("SSH-2.0-", StringComparison.Ordinal))
                {
                    throw new SshProtocolException($"Unsupported protocol version: {text}");
                }

                return text;
            }
        }

        throw new SshProtocolException("No identification string arrived.");
    }

    public async Task WriteIdentificationAsync(string identification, CancellationToken cancellationToken)
    {
        await stream.WriteAsync(Encoding.ASCII.GetBytes(identification + "\r\n"), cancellationToken);
        await stream.FlushAsync(cancellationToken);
    }

    public async Task WritePacketAsync(byte[] payload, CancellationToken cancellationToken)
    {
        var encrypted = _encryptor is not null;
        var blockSize = encrypted ? 16 : 8;

        // With the length in the clear it is excluded from the alignment, because only what
        // follows it goes through the cipher.
        var unaligned = encrypted ? 1 + payload.Length : 4 + 1 + payload.Length;
        var padding = blockSize - (unaligned % blockSize);

        if (padding < 4)
        {
            padding += blockSize;
        }

        var packetLength = 1 + payload.Length + padding;
        var packet = new byte[4 + packetLength];

        BinaryPrimitives.WriteUInt32BigEndian(packet, (uint)packetLength);
        packet[4] = (byte)padding;
        payload.CopyTo(packet, 5);
        RandomNumberGenerator.Fill(packet.AsSpan(5 + payload.Length, padding));

        if (encrypted)
        {
            _encryptor!.Transform(packet.AsSpan(4));

            var mac = ComputeMac(_sendMacKey!, _sendSequence, packet);
            await stream.WriteAsync(packet, cancellationToken);
            await stream.WriteAsync(mac, cancellationToken);
        }
        else
        {
            await stream.WriteAsync(packet, cancellationToken);
        }

        await stream.FlushAsync(cancellationToken);
        _sendSequence++;
    }

    public async Task<byte[]> ReadPacketAsync(CancellationToken cancellationToken)
    {
        await stream.ReadExactlyAsync(_lengthBuffer, cancellationToken);
        var packetLength = BinaryPrimitives.ReadUInt32BigEndian(_lengthBuffer);

        if (packetLength is < 8 or > MaxPacketLength)
        {
            throw new SshProtocolException($"A packet claimed to be {packetLength} bytes.");
        }

        var body = new byte[packetLength];
        await stream.ReadExactlyAsync(body, cancellationToken);

        if (_decryptor is not null)
        {
            var mac = new byte[MacLength];
            await stream.ReadExactlyAsync(mac, cancellationToken);

            var framed = new byte[4 + body.Length];
            _lengthBuffer.CopyTo(framed, 0);
            body.CopyTo(framed, 4);

            var expected = ComputeMac(_receiveMacKey!, _receiveSequence, framed);

            // Checked before decrypting, and in fixed time, so neither the contents nor how far
            // the comparison got says anything about the key.
            if (!CryptographicOperations.FixedTimeEquals(expected, mac))
            {
                throw new SshProtocolException("A packet failed its message authentication check.");
            }

            _decryptor.Transform(body);
        }

        _receiveSequence++;

        var padding = body[0];

        if (padding < 4 || padding + 1 > body.Length)
        {
            throw new SshProtocolException($"A packet claimed {padding} bytes of padding.");
        }

        return body[1..^padding];
    }

    /// <summary>
    /// Switches both directions over to the negotiated keys. Called once the key exchange has
    /// finished and NEWKEYS has crossed in both directions.
    /// </summary>
    public void EnableEncryption(
        ReadOnlySpan<byte> clientToServerIv,
        ReadOnlySpan<byte> clientToServerKey,
        ReadOnlySpan<byte> clientToServerMac,
        ReadOnlySpan<byte> serverToClientIv,
        ReadOnlySpan<byte> serverToClientKey,
        ReadOnlySpan<byte> serverToClientMac)
    {
        _decryptor?.Dispose();
        _encryptor?.Dispose();

        _decryptor = new AesCtr(clientToServerKey[..32], clientToServerIv[..16]);
        _encryptor = new AesCtr(serverToClientKey[..32], serverToClientIv[..16]);
        _receiveMacKey = clientToServerMac[..32].ToArray();
        _sendMacKey = serverToClientMac[..32].ToArray();
    }

    /// <summary>
    /// Strict key exchange restarts the packet numbering once the new keys are in use, so that
    /// nothing injected before the exchange can be counted as part of it afterwards.
    /// </summary>
    public void ResetSendSequence() => _sendSequence = 0;

    public void ResetReceiveSequence() => _receiveSequence = 0;

    private static byte[] ComputeMac(byte[] key, uint sequence, ReadOnlySpan<byte> framed)
    {
        Span<byte> prefixed = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(prefixed, sequence);

        using var hmac = new HMACSHA256(key);
        hmac.TransformBlock(prefixed.ToArray(), 0, 4, null, 0);

        var body = framed.ToArray();
        hmac.TransformFinalBlock(body, 0, body.Length);

        return hmac.Hash!;
    }

    private async Task<string> ReadLineAsync(CancellationToken cancellationToken)
    {
        var line = new List<byte>(256);
        var one = new byte[1];

        while (line.Count < 1024)
        {
            await stream.ReadExactlyAsync(one, cancellationToken);

            if (one[0] == (byte)'\n')
            {
                if (line.Count > 0 && line[^1] == (byte)'\r')
                {
                    line.RemoveAt(line.Count - 1);
                }

                return Encoding.UTF8.GetString(line.ToArray());
            }

            line.Add(one[0]);
        }

        throw new SshProtocolException("A line before the identification string was too long.");
    }

    public void Dispose()
    {
        _encryptor?.Dispose();
        _decryptor?.Dispose();
    }
}
