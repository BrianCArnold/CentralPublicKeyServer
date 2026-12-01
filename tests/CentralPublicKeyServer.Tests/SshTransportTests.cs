using System.Security.Cryptography;
using CentralPublicKeyServer.Api.Ssh.Server;
using Xunit;

namespace CentralPublicKeyServer.Tests;

/// <summary>
/// The binary packet protocol: padding, encryption, the message authentication code and the
/// packet numbering underneath it.
///
/// A transport writing into a buffer and another reading it back is not proof that OpenSSH
/// agrees, but it does catch the mistakes that are otherwise invisible — padding that leaves
/// the encrypted part off a block boundary, a sequence number that does not advance, a MAC
/// computed over the wrong bytes.
/// </summary>
public class SshTransportTests
{
    [Fact]
    public async Task A_packet_survives_the_trip_in_the_clear()
    {
        var wire = new MemoryStream();
        using var sender = new SshTransport(wire);

        await sender.WritePacketAsync([1, 2, 3, 4, 5], default);

        wire.Position = 0;
        using var receiver = new SshTransport(wire);

        Assert.Equal<byte[]>([1, 2, 3, 4, 5], await receiver.ReadPacketAsync(default));
    }

    [Fact]
    public async Task An_unencrypted_packet_is_padded_to_a_whole_number_of_blocks()
    {
        var wire = new MemoryStream();
        using var sender = new SshTransport(wire);

        // One byte of payload, which needs the most padding of anything.
        await sender.WritePacketAsync([20], default);

        Assert.Equal(0, wire.Length % 8);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(5)]
    [InlineData(16)]
    [InlineData(31)]
    [InlineData(1000)]
    public async Task Packets_of_any_length_survive_the_trip_encrypted(int payloadLength)
    {
        var payload = new byte[payloadLength];
        RandomNumberGenerator.Fill(payload);

        var wire = new MemoryStream();

        using var sender = new SshTransport(wire);
        Encrypt(sender, outgoing: true);

        await sender.WritePacketAsync(payload, default);

        wire.Position = 0;
        using var receiver = new SshTransport(wire);
        Encrypt(receiver, outgoing: false);

        Assert.Equal(payload, await receiver.ReadPacketAsync(default));
    }

    [Fact]
    public async Task Several_packets_keep_their_order_and_their_numbering()
    {
        var wire = new MemoryStream();

        using var sender = new SshTransport(wire);
        Encrypt(sender, outgoing: true);

        for (var i = 0; i < 10; i++)
        {
            await sender.WritePacketAsync([(byte)i, (byte)(i * 2)], default);
        }

        wire.Position = 0;
        using var receiver = new SshTransport(wire);
        Encrypt(receiver, outgoing: false);

        for (var i = 0; i < 10; i++)
        {
            // The keystream and the sequence number both carry across packets, so getting the
            // second one back proves more than getting the first.
            Assert.Equal<byte[]>([(byte)i, (byte)(i * 2)], await receiver.ReadPacketAsync(default));
        }
    }

    [Fact]
    public async Task A_tampered_packet_is_refused()
    {
        var wire = new MemoryStream();

        using var sender = new SshTransport(wire);
        Encrypt(sender, outgoing: true);

        await sender.WritePacketAsync([9, 9, 9, 9], default);

        var bytes = wire.ToArray();
        bytes[8] ^= 0xFF; // somewhere inside the ciphertext

        using var receiver = new SshTransport(new MemoryStream(bytes));
        Encrypt(receiver, outgoing: false);

        await Assert.ThrowsAsync<SshProtocolException>(async () => await receiver.ReadPacketAsync(default));
    }

    [Fact]
    public async Task A_packet_claiming_an_absurd_length_is_refused()
    {
        // Four bytes saying the packet is enormous, and nothing behind it.
        using var receiver = new SshTransport(new MemoryStream([0xFF, 0xFF, 0xFF, 0xFF]));

        await Assert.ThrowsAsync<SshProtocolException>(async () => await receiver.ReadPacketAsync(default));
    }

    /// <summary>
    /// Both ends get the same key material, mirrored, so that one transport's outgoing
    /// direction is the other's incoming one.
    /// </summary>
    private static void Encrypt(SshTransport transport, bool outgoing)
    {
        var a = new byte[32];
        var b = new byte[32];
        a.AsSpan().Fill(0xA5);
        b.AsSpan().Fill(0x5A);

        if (outgoing)
        {
            transport.EnableEncryption(a, a, a, b, b, b);
        }
        else
        {
            transport.EnableEncryption(b, b, b, a, a, a);
        }
    }
}
