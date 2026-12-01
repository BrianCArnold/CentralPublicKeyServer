using System.Buffers.Binary;
using System.Text;

namespace CentralPublicKeyServer.Api.Ssh.Server;

/// <summary>
/// Builds the binary types SSH is made of (RFC 4251 section 5). Everything on the wire is one
/// of these, so having them in one place is what keeps the message code readable.
/// </summary>
internal sealed class SshWriter
{
    private readonly MemoryStream _buffer = new();

    public void Byte(byte value) => _buffer.WriteByte(value);

    public void Raw(ReadOnlySpan<byte> value) => _buffer.Write(value);

    public void Boolean(bool value) => _buffer.WriteByte(value ? (byte)1 : (byte)0);

    public void UInt32(uint value)
    {
        Span<byte> four = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(four, value);
        _buffer.Write(four);
    }

    /// <summary>A length-prefixed blob, which is how SSH carries every variable-length value.</summary>
    public void String(ReadOnlySpan<byte> value)
    {
        UInt32((uint)value.Length);
        _buffer.Write(value);
    }

    public void String(string value) => String(Encoding.UTF8.GetBytes(value));

    public void NameList(IEnumerable<string> names) => String(string.Join(',', names));

    /// <summary>
    /// A multiple precision integer, given here as an unsigned big-endian magnitude. SSH mpints
    /// are two's complement, so a leading zero goes in front of anything whose top bit is set —
    /// without it the number would be read back as negative.
    /// </summary>
    public void MpInt(ReadOnlySpan<byte> magnitude)
    {
        var start = 0;
        while (start < magnitude.Length && magnitude[start] == 0)
        {
            start++;
        }

        var trimmed = magnitude[start..];

        if (trimmed.Length == 0)
        {
            UInt32(0);
            return;
        }

        if ((trimmed[0] & 0x80) != 0)
        {
            UInt32((uint)trimmed.Length + 1);
            _buffer.WriteByte(0);
            _buffer.Write(trimmed);
            return;
        }

        String(trimmed);
    }

    public byte[] ToArray() => _buffer.ToArray();
}
