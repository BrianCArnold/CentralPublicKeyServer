using System.Buffers.Binary;
using System.Text;

namespace CentralPublicKeyServer.Api.Ssh.Server;

/// <summary>
/// Reads the binary types SSH is made of, from a packet that has already been decrypted and had
/// its padding removed.
///
/// Every read is bounds checked and throws <see cref="SshProtocolException"/> rather than
/// returning something partial: this is parsing attacker-controlled bytes off a socket, so
/// running off the end has to be an error here and not a surprise somewhere later.
///
/// A class over a byte array rather than a ref struct over a span, because the message handling
/// above it is asynchronous and C# does not allow ref structs there.
/// </summary>
internal sealed class SshReader(byte[] payload)
{
    private int _position;

    public int Remaining => payload.Length - _position;

    public byte Byte()
    {
        Require(1);
        return payload[_position++];
    }

    public bool Boolean() => Byte() != 0;

    public uint UInt32()
    {
        Require(4);
        var value = BinaryPrimitives.ReadUInt32BigEndian(payload.AsSpan(_position));
        _position += 4;
        return value;
    }

    public byte[] String()
    {
        var length = UInt32();

        // A length is four bytes of whatever the other end felt like sending, so it is checked
        // against what is actually here before being used to take a slice.
        if (length > (uint)Remaining)
        {
            throw new SshProtocolException($"A string claimed to be {length} bytes with {Remaining} left.");
        }

        var value = payload.AsSpan(_position, (int)length).ToArray();
        _position += (int)length;
        return value;
    }

    public string Text() => Encoding.UTF8.GetString(String());

    public string[] NameList()
    {
        var list = Text();
        return list.Length == 0 ? [] : list.Split(',');
    }

    public void Skip(int bytes)
    {
        Require(bytes);
        _position += bytes;
    }

    private void Require(int bytes)
    {
        if (Remaining < bytes)
        {
            throw new SshProtocolException($"Needed {bytes} more bytes and only {Remaining} were left.");
        }
    }
}

/// <summary>Something arrived that this server cannot make sense of; the connection ends.</summary>
public sealed class SshProtocolException(string message) : Exception(message);
