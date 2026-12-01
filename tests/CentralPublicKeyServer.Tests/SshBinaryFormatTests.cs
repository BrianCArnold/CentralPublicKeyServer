using CentralPublicKeyServer.Api.Ssh.Server;
using Xunit;

namespace CentralPublicKeyServer.Tests;

/// <summary>
/// The binary types SSH is made of. Dull on the face of it, but a client rejects a connection
/// outright over any of them and says almost nothing about why, so they are worth pinning down.
/// </summary>
public class SshBinaryFormatTests
{
    [Fact]
    public void Everything_written_reads_back()
    {
        var writer = new SshWriter();
        writer.Byte(42);
        writer.Boolean(true);
        writer.UInt32(123456);
        writer.String("hello");
        writer.NameList(["one", "two", "three"]);

        var reader = new SshReader(writer.ToArray());

        Assert.Equal(42, reader.Byte());
        Assert.True(reader.Boolean());
        Assert.Equal(123456u, reader.UInt32());
        Assert.Equal("hello", reader.Text());
        Assert.Equal(["one", "two", "three"], reader.NameList());
        Assert.Equal(0, reader.Remaining);
    }

    [Fact]
    public void An_empty_name_list_is_no_names_rather_than_one_empty_name()
    {
        var writer = new SshWriter();
        writer.NameList([]);

        Assert.Empty(new SshReader(writer.ToArray()).NameList());
    }

    [Theory]
    // An mpint is two's complement, so a value whose top bit is set needs a leading zero or it
    // would read back as negative. A client refuses a signature carrying a negative r or s.
    [InlineData(new byte[] { 0x80 }, new byte[] { 0, 0, 0, 2, 0x00, 0x80 })]
    [InlineData(new byte[] { 0x7F }, new byte[] { 0, 0, 0, 1, 0x7F })]
    // Leading zeros are not part of the number and must come off; an over-long mpint is
    // rejected outright by OpenSSH rather than quietly accepted.
    [InlineData(new byte[] { 0x00, 0x00, 0x01 }, new byte[] { 0, 0, 0, 1, 0x01 })]
    [InlineData(new byte[] { 0x00, 0x00, 0x00 }, new byte[] { 0, 0, 0, 0 })]
    [InlineData(new byte[] { 0x00, 0xFF }, new byte[] { 0, 0, 0, 2, 0x00, 0xFF })]
    public void Mpints_are_encoded_the_way_the_other_end_expects(byte[] magnitude, byte[] expected)
    {
        var writer = new SshWriter();
        writer.MpInt(magnitude);

        Assert.Equal(expected, writer.ToArray());
    }

    [Fact]
    public void A_string_longer_than_what_arrived_is_refused()
    {
        // Four bytes of attacker-chosen length followed by nothing. Trusting it would read off
        // the end of the packet.
        var reader = new SshReader([0, 0, 0, 16, 1, 2, 3]);

        Assert.Throws<SshProtocolException>(() => reader.String());
    }

    [Fact]
    public void Reading_past_the_end_is_refused()
    {
        var reader = new SshReader([1, 2]);
        reader.Byte();
        reader.Byte();

        Assert.Throws<SshProtocolException>(() => reader.Byte());
        Assert.Throws<SshProtocolException>(() => reader.UInt32());
    }
}
