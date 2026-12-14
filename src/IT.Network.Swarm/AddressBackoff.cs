using IT.Network.Abstractions;

namespace IT.Network.Swarm;

/// <summary>Per-address exponential backoff with jitter. Not thread-safe; the swarm serializes access.</summary>
internal sealed class AddressBackoff(SwarmOptions options)
{
    private readonly Dictionary<TransportAddress, Entry> _entries = [];

    public int Count => _entries.Count;

    public bool CanDial(TransportAddress address, DateTimeOffset now) =>
        !_entries.TryGetValue(address, out var entry) || entry.NextAttempt <= now;

    public bool IsBlocked(TransportAddress address) => _entries.TryGetValue(address, out var entry) && entry.NextAttempt == DateTimeOffset.MaxValue;

    public DateTimeOffset? NextAttempt(TransportAddress address) => _entries.TryGetValue(address, out var entry) ? entry.NextAttempt : null;

    public int Failures(TransportAddress address) => _entries.TryGetValue(address, out var entry) ? entry.Failures : 0;

    public TimeSpan Failure(TransportAddress address, DateTimeOffset now)
    {
        _entries.TryGetValue(address, out var entry);
        if (entry.NextAttempt == DateTimeOffset.MaxValue)
        {
            return TimeSpan.MaxValue;
        }

        var failures = entry.Failures + 1;
        var exponent = Math.Min(failures - 1, 30);
        var ticks = Math.Min(options.MaxBackoff.Ticks, options.InitialBackoff.Ticks * (double)(1L << exponent));
        ticks *= 1 - (options.BackoffJitter * Random.Shared.NextDouble());
        var delay = TimeSpan.FromTicks((long)ticks);
        Set(address, new Entry(failures, now + delay));
        return delay;
    }

    /// <summary>Never dial the address again (for example it leads back to this swarm).</summary>
    public void Block(TransportAddress address) => Set(address, new Entry(int.MaxValue, DateTimeOffset.MaxValue));

    public void Success(TransportAddress address) => _entries.Remove(address);

    private void Set(TransportAddress address, Entry entry)
    {
        _entries[address] = entry;
        if (_entries.Count > options.MaxTrackedAddresses)
        {
            _entries.Remove(_entries.MinBy(e => e.Value.NextAttempt).Key);
        }
    }

    private readonly record struct Entry(int Failures, DateTimeOffset NextAttempt);
}
