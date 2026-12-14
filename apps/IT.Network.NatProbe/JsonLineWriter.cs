using System.Buffers;
using System.Text;
using System.Text.Json;

namespace IT.Network.NatProbe;

/// <summary>Writes one JSON object per line. Thread-safe; each line is flushed immediately.</summary>
internal sealed class JsonLineWriter(TextWriter output)
{
    private readonly Lock _lock = new();

    public void Write(string eventName, Action<Utf8JsonWriter> build)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteString("event", eventName);
            writer.WriteString("time", DateTimeOffset.UtcNow);
            build(writer);
            writer.WriteEndObject();
        }

        var line = Encoding.UTF8.GetString(buffer.WrittenSpan);
        lock (_lock)
        {
            output.WriteLine(line);
            output.Flush();
        }
    }
}
