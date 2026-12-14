using System.Buffers.Binary;
using System.Text;
using IT.Cryptography;

namespace IT.Identity;

/// <summary>Strict big-endian writer and reader for signed identity records. Readers throw <see cref="FormatException"/>.</summary>
internal static class RecordCodec
{
    public const int MaxRecordSize = 16 * 1024;

    public static void WriteKey(List<byte> output, IdentityPublicKey key)
    {
        output.Add((byte)key.Suite.Id.Length);
        output.AddRange(Encoding.ASCII.GetBytes(key.Suite.Id));
        WriteUInt16(output, key.Key.Length);
        output.AddRange(key.Key.ToArray());
    }

    public static void WriteUInt16(List<byte> output, int value)
    {
        Span<byte> buffer = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(buffer, checked((ushort)value));
        output.AddRange(buffer.ToArray());
    }

    public static void WriteInt64(List<byte> output, long value)
    {
        Span<byte> buffer = stackalloc byte[8];
        BinaryPrimitives.WriteInt64BigEndian(buffer, value);
        output.AddRange(buffer.ToArray());
    }

    public static void WriteUInt64(List<byte> output, ulong value)
    {
        Span<byte> buffer = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(buffer, value);
        output.AddRange(buffer.ToArray());
    }

    public ref struct Reader(ReadOnlySpan<byte> data)
    {
        private readonly ReadOnlySpan<byte> _data = data;

        public int Position { get; private set; }

        public readonly bool AtEnd => Position == _data.Length;

        public ReadOnlySpan<byte> Bytes(int count)
        {
            if (count < 0 || count > _data.Length - Position)
            {
                throw new FormatException("Record is truncated.");
            }

            var slice = _data.Slice(Position, count);
            Position += count;
            return slice;
        }

        public byte Byte() => Bytes(1)[0];

        public int UInt16() => BinaryPrimitives.ReadUInt16BigEndian(Bytes(2));

        public long Int64() => BinaryPrimitives.ReadInt64BigEndian(Bytes(8));

        public ulong UInt64() => BinaryPrimitives.ReadUInt64BigEndian(Bytes(8));

        public void Magic(ReadOnlySpan<byte> magic, byte version)
        {
            if (!Bytes(magic.Length).SequenceEqual(magic))
            {
                throw new FormatException("Unexpected record type.");
            }

            if (Byte() != version)
            {
                throw new FormatException("Unsupported record version.");
            }
        }

        public IdentityPublicKey Key(IdentitySuiteRegistry registry)
        {
            var id = Bytes(Byte());
            Span<char> chars = stackalloc char[id.Length];
            for (var i = 0; i < id.Length; i++)
            {
                chars[i] = (char)id[i];
            }

            if (!IdentitySuite.IsValidId(chars) || !registry.TryGet(chars.ToString(), out var suite))
            {
                throw new FormatException("Unknown identity suite.");
            }

            var key = Bytes(UInt16());
            if (key.Length != suite.PublicKeySize)
            {
                throw new FormatException("Public key length does not match its suite.");
            }

            return IdentityPublicKey.Create(suite, key);
        }

        public DateTimeOffset Time()
        {
            var seconds = Int64();
            if (seconds < 0 || seconds > DateTimeOffset.MaxValue.ToUnixTimeSeconds())
            {
                throw new FormatException("Timestamp out of range.");
            }

            return DateTimeOffset.FromUnixTimeSeconds(seconds);
        }
    }

    public static DateTimeOffset TruncateToSeconds(DateTimeOffset value) => DateTimeOffset.FromUnixTimeSeconds(value.ToUnixTimeSeconds());

    public static void ThrowIfTooLarge(ReadOnlySpan<byte> data)
    {
        if (data.Length > MaxRecordSize)
        {
            throw new FormatException($"Record exceeds {MaxRecordSize} bytes.");
        }
    }

    public static void VerifySignature(IdentityPublicKey signer, ReadOnlySpan<byte> domain, ReadOnlySpan<byte> body, ReadOnlySpan<byte> signature, CryptoProviderSet? crypto)
    {
        if (!signer.Verify(domain, body, signature, crypto))
        {
            throw new System.Security.Cryptography.CryptographicException("Record signature is invalid.");
        }
    }
}
