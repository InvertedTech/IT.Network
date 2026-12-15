using System.Text;

namespace IT.Network.Multiplexing;

/// <summary>
/// The subset of the JS <c>compact-encoding</c> 3.x format used by Protomux: variable-length unsigned integers
/// (<c>c.uint</c>), length-prefixed buffers and UTF-8 strings. Decoding is strict: integers must use their shortest form,
/// strings must be valid UTF-8 and every length must fit in the input.
/// </summary>
internal static class CompactEncoding
{
    /// <summary>Largest integer JS encodes exactly (2^53 - 1); larger values are rejected.</summary>
    public const ulong MaxSafeInteger = (1UL << 53) - 1;

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public static int UintLength(ulong value) => value <= 0xfc ? 1 : value <= 0xffff ? 3 : value <= 0xffffffff ? 5 : 9;

    public static int WriteUint(Span<byte> destination, ulong value)
    {
        if (value <= 0xfc)
        {
            destination[0] = (byte)value;
            return 1;
        }

        if (value <= 0xffff)
        {
            destination[0] = 0xfd;
            System.Buffers.Binary.BinaryPrimitives.WriteUInt16LittleEndian(destination[1..], (ushort)value);
            return 3;
        }

        if (value <= 0xffffffff)
        {
            destination[0] = 0xfe;
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(destination[1..], (uint)value);
            return 5;
        }

        destination[0] = 0xff;
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(destination[1..], value);
        return 9;
    }

    public static int BufferLength(ReadOnlySpan<byte> value) => UintLength((ulong)value.Length) + value.Length;

    public static int WriteBuffer(Span<byte> destination, ReadOnlySpan<byte> value)
    {
        var n = WriteUint(destination, (ulong)value.Length);
        value.CopyTo(destination[n..]);
        return n + value.Length;
    }

    public static int StringLength(string value)
    {
        var bytes = StrictUtf8.GetByteCount(value);
        return UintLength((ulong)bytes) + bytes;
    }

    public static int WriteString(Span<byte> destination, string value)
    {
        var bytes = StrictUtf8.GetByteCount(value);
        var n = WriteUint(destination, (ulong)bytes);
        return n + StrictUtf8.GetBytes(value, destination[n..]);
    }

    /// <summary>Strict UTF-8 byte count; throws <see cref="ArgumentException"/> for unpaired surrogates.</summary>
    public static int Utf8ByteCount(string value) => StrictUtf8.GetByteCount(value);

    /// <summary>A forward-only decoder over one message.</summary>
    public struct Reader(ReadOnlyMemory<byte> buffer)
    {
        private readonly ReadOnlyMemory<byte> _buffer = buffer;
        private int _position;

        public readonly int Remaining => _buffer.Length - _position;

        public readonly bool End => _position == _buffer.Length;

        public ulong ReadUint()
        {
            var span = _buffer.Span[_position..];
            if (span.IsEmpty)
            {
                throw Malformed("Truncated integer.");
            }

            var prefix = span[0];
            if (prefix <= 0xfc)
            {
                _position += 1;
                return prefix;
            }

            var size = prefix switch { 0xfd => 2, 0xfe => 4, _ => 8 };
            if (span.Length < 1 + size)
            {
                throw Malformed("Truncated integer.");
            }

            var payload = span.Slice(1, size);
            ulong value = size switch
            {
                2 => System.Buffers.Binary.BinaryPrimitives.ReadUInt16LittleEndian(payload),
                4 => System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(payload),
                _ => System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(payload),
            };
            if (UintLength(value) != 1 + size)
            {
                throw Malformed("Non-canonical integer.");
            }

            if (value > MaxSafeInteger)
            {
                throw Malformed("Integer out of range.");
            }

            _position += 1 + size;
            return value;
        }

        /// <summary>Reads an integer that must fit in <paramref name="max"/>.</summary>
        public int ReadInt32(int max)
        {
            var value = ReadUint();
            if (value > (ulong)max)
            {
                throw Malformed("Integer out of range.");
            }

            return (int)value;
        }

        public ReadOnlyMemory<byte> ReadBuffer(int maxLength)
        {
            var length = ReadUint();
            if (length > (ulong)Remaining)
            {
                throw Malformed("Truncated buffer.");
            }

            if (length > (ulong)maxLength)
            {
                throw new MultiplexerException(MultiplexerError.LimitExceeded, "A buffer exceeds the configured limit.");
            }

            var value = _buffer.Slice(_position, (int)length);
            _position += (int)length;
            return value;
        }

        public string ReadString(int maxBytes)
        {
            var bytes = ReadBuffer(maxBytes);
            try
            {
                return StrictUtf8.GetString(bytes.Span);
            }
            catch (DecoderFallbackException ex)
            {
                throw new MultiplexerException(MultiplexerError.ProtocolViolation, "Invalid UTF-8 string.", ex);
            }
        }

        public ReadOnlyMemory<byte> ReadRest()
        {
            var rest = _buffer[_position..];
            _position = _buffer.Length;
            return rest;
        }

        /// <summary>Restricts the reader to the next <paramref name="length"/> bytes and advances past them.</summary>
        public Reader Slice(int length)
        {
            if (length > Remaining)
            {
                throw Malformed("Truncated batch entry.");
            }

            var slice = new Reader(_buffer.Slice(_position, length));
            _position += length;
            return slice;
        }

        private static MultiplexerException Malformed(string message) => new(MultiplexerError.ProtocolViolation, message);
    }
}
