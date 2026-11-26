using System.Buffers.Binary;

namespace CentralPublicKeyServer.Api.Ssh;

/// <summary>
/// Minimal reader for the SSH wire format described in RFC 4251 section 5: every field is
/// a 32-bit big-endian length followed by that many bytes.
/// </summary>
internal ref struct SshBlobReader(ReadOnlySpan<byte> data)
{
    private readonly ReadOnlySpan<byte> _data = data;
    private int _position;

    public readonly bool IsAtEnd => _position >= _data.Length;

    /// <summary>Reads the next length-prefixed field, or returns false if the blob is truncated.</summary>
    public bool TryReadField(out ReadOnlySpan<byte> field)
    {
        field = default;

        if (_data.Length - _position < 4)
        {
            return false;
        }

        var length = BinaryPrimitives.ReadUInt32BigEndian(_data[_position..]);

        // A single field larger than the whole permitted key is malformed by definition; the
        // explicit ceiling also keeps a hostile length from overflowing the arithmetic below.
        if (length > int.MaxValue || _data.Length - _position - 4 < (int)length)
        {
            return false;
        }

        _position += 4;
        field = _data.Slice(_position, (int)length);
        _position += (int)length;
        return true;
    }

    public bool TryReadString(out string value)
    {
        value = string.Empty;

        if (!TryReadField(out var field))
        {
            return false;
        }

        value = System.Text.Encoding.ASCII.GetString(field);
        return true;
    }

    /// <summary>
    /// Reads an mpint and reports its magnitude in bits. Leading zero bytes, which SSH uses to
    /// keep a value positive, do not count towards the size.
    /// </summary>
    public bool TryReadMpintBitLength(out int bitLength)
    {
        bitLength = 0;

        if (!TryReadField(out var field))
        {
            return false;
        }

        var index = 0;
        while (index < field.Length && field[index] == 0)
        {
            index++;
        }

        if (index == field.Length)
        {
            return true;
        }

        var significant = field[index..];
        var topByte = significant[0];
        var topBits = 0;
        while (topByte != 0)
        {
            topBits++;
            topByte >>= 1;
        }

        bitLength = ((significant.Length - 1) * 8) + topBits;
        return true;
    }
}
