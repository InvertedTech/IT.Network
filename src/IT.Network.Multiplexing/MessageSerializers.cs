using System.Buffers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;

namespace IT.Network.Multiplexing;

/// <summary>Pluggable message payload serialization.</summary>
/// <typeparam name="T">The message type.</typeparam>
public interface IMessageSerializer<T>
{
    /// <summary>Writes <paramref name="value"/> to <paramref name="destination"/>.</summary>
    void Serialize(T value, IBufferWriter<byte> destination);

    /// <summary>Reads a value. Throws <see cref="FormatException"/> (or a serializer-specific exception) for invalid input.</summary>
    T Deserialize(ReadOnlyMemory<byte> payload);
}

/// <summary>Built-in serializers.</summary>
public static class MessageSerializers
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>Payload bytes as is.</summary>
    public static IMessageSerializer<ReadOnlyMemory<byte>> Raw { get; } = new RawSerializer();

    /// <summary>Strict UTF-8 text.</summary>
    public static IMessageSerializer<string> Utf8 { get; } = new Utf8Serializer();

    /// <summary>System.Text.Json with source-generated metadata (trimming and Native AOT safe).</summary>
    public static IMessageSerializer<T> Json<T>(JsonTypeInfo<T> typeInfo)
    {
        ArgumentNullException.ThrowIfNull(typeInfo);
        return new JsonSerializer<T>(typeInfo);
    }

    private sealed class RawSerializer : IMessageSerializer<ReadOnlyMemory<byte>>
    {
        public void Serialize(ReadOnlyMemory<byte> value, IBufferWriter<byte> destination) => destination.Write(value.Span);

        public ReadOnlyMemory<byte> Deserialize(ReadOnlyMemory<byte> payload) => payload;
    }

    private sealed class Utf8Serializer : IMessageSerializer<string>
    {
        public void Serialize(string value, IBufferWriter<byte> destination)
        {
            ArgumentNullException.ThrowIfNull(value);
            var span = destination.GetSpan(StrictUtf8.GetByteCount(value));
            destination.Advance(StrictUtf8.GetBytes(value, span));
        }

        public string Deserialize(ReadOnlyMemory<byte> payload)
        {
            try
            {
                return StrictUtf8.GetString(payload.Span);
            }
            catch (DecoderFallbackException ex)
            {
                throw new FormatException("Invalid UTF-8.", ex);
            }
        }
    }

    private sealed class JsonSerializer<T>(JsonTypeInfo<T> typeInfo) : IMessageSerializer<T>
    {
        public void Serialize(T value, IBufferWriter<byte> destination)
        {
            using var writer = new Utf8JsonWriter(destination);
            JsonSerializer.Serialize(writer, value, typeInfo);
        }

        public T Deserialize(ReadOnlyMemory<byte> payload)
        {
            try
            {
                return JsonSerializer.Deserialize(payload.Span, typeInfo) ?? throw new FormatException("The message is null.");
            }
            catch (JsonException ex)
            {
                throw new FormatException("Invalid JSON message.", ex);
            }
        }
    }
}

/// <summary>A typed message: a Protomux message type number with a serializer.</summary>
/// <typeparam name="T">The payload type.</typeparam>
public sealed class MessageType<T>
{
    /// <summary>Creates a message type.</summary>
    public MessageType(uint type, IMessageSerializer<T> serializer)
    {
        ArgumentNullException.ThrowIfNull(serializer);
        Type = type;
        Serializer = serializer;
    }

    /// <summary>The Protomux message type number.</summary>
    public uint Type { get; }

    /// <summary>The serializer.</summary>
    public IMessageSerializer<T> Serializer { get; }

    /// <summary>Serializes and sends <paramref name="value"/> on <paramref name="channel"/>.</summary>
    public ValueTask SendAsync(MuxChannel channel, T value, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(channel);
        var buffer = new ArrayBufferWriter<byte>();
        Serializer.Serialize(value, buffer);
        return channel.SendAsync(Type, buffer.WrittenMemory, cancellationToken);
    }

    /// <summary>True if <paramref name="message"/> has this type.</summary>
    public bool Matches(MuxMessage message) => message.Type == Type;

    /// <summary>Deserializes <paramref name="message"/>.</summary>
    /// <exception cref="ArgumentException">The message has another type.</exception>
    /// <exception cref="MultiplexerException">The payload is invalid (<see cref="MultiplexerError.ProtocolViolation"/>).</exception>
    public T Decode(MuxMessage message)
    {
        if (message.Type != Type)
        {
            throw new ArgumentException($"Expected message type {Type}, got {message.Type}.", nameof(message));
        }

        try
        {
            return Serializer.Deserialize(message.Payload);
        }
        catch (FormatException ex)
        {
            throw new MultiplexerException(MultiplexerError.ProtocolViolation, "The peer sent an invalid message payload.", ex);
        }
    }
}
