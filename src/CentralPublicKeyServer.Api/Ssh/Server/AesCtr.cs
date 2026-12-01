using System.Security.Cryptography;

namespace CentralPublicKeyServer.Api.Ssh.Server;

/// <summary>
/// AES in counter mode, which .NET does not offer directly: the counter block is encrypted and
/// the result XORed over the data, with the counter incremented per block.
///
/// One of these covers one direction of one connection for its whole life — the counter carries
/// on across packets, and starting it over would reuse keystream, which for a stream cipher
/// means leaking the XOR of two plaintexts.
/// </summary>
internal sealed class AesCtr : IDisposable
{
    private const int BlockSize = 16;

    private readonly Aes _aes;
    private readonly ICryptoTransform _encryptor;
    private readonly byte[] _counter;
    private readonly byte[] _keyStream = new byte[BlockSize];

    public AesCtr(ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv)
    {
        _aes = Aes.Create();
        _aes.Mode = CipherMode.ECB;
        _aes.Padding = PaddingMode.None;
        _aes.Key = key.ToArray();

        _encryptor = _aes.CreateEncryptor();
        _counter = iv[..BlockSize].ToArray();
    }

    /// <summary>
    /// Transforms in place. Encryption and decryption are the same operation, which is why both
    /// directions use this one method.
    /// </summary>
    public void Transform(Span<byte> data)
    {
        if (data.Length % BlockSize != 0)
        {
            // Every SSH packet is padded to a whole number of blocks, so a partial block here
            // would mean the framing is wrong rather than that a short read needs handling.
            throw new SshProtocolException($"{data.Length} bytes is not a whole number of AES blocks.");
        }

        for (var offset = 0; offset < data.Length; offset += BlockSize)
        {
            _encryptor.TransformBlock(_counter, 0, BlockSize, _keyStream, 0);

            for (var i = 0; i < BlockSize; i++)
            {
                data[offset + i] ^= _keyStream[i];
            }

            Increment();
        }
    }

    /// <summary>The counter is the whole block, big-endian, as SSH specifies.</summary>
    private void Increment()
    {
        for (var i = BlockSize - 1; i >= 0; i--)
        {
            if (++_counter[i] != 0)
            {
                return;
            }
        }
    }

    public void Dispose()
    {
        _encryptor.Dispose();
        _aes.Dispose();
        CryptographicOperations.ZeroMemory(_counter);
        CryptographicOperations.ZeroMemory(_keyStream);
    }
}
