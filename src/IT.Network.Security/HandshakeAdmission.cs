namespace IT.Network.Security;

/// <summary>
/// Inbound handshake admission: a global token bucket, a fixed one-minute window per endpoint and temporary blocks after
/// consecutive failures. Memory is bounded by <see cref="HandshakeLimits.MaxTrackedEndpoints"/>.
/// </summary>
internal sealed class HandshakeAdmission
{
    private static readonly TimeSpan EndpointWindow = TimeSpan.FromMinutes(1);

    private readonly HandshakeLimits _limits;
    private readonly TimeProvider _time;
    private readonly Lock _sync = new();
    private readonly Dictionary<string, EndpointState> _endpoints = new(StringComparer.Ordinal);
    private readonly long _windowTicks;
    private readonly long _blockTicks;
    private readonly long _idleTicks;
    private double _tokens;
    private long _lastRefill;

    public HandshakeAdmission(HandshakeLimits limits, TimeProvider time)
    {
        _limits = limits;
        _time = time;
        _windowTicks = ToTicks(EndpointWindow);
        _blockTicks = ToTicks(limits.EndpointBlockDuration);
        _idleTicks = Math.Max(_windowTicks, _blockTicks);
        _tokens = limits.MaxInboundHandshakesPerSecond;
        _lastRefill = time.GetTimestamp();
    }

    public int TrackedEndpoints
    {
        get
        {
            lock (_sync)
            {
                return _endpoints.Count;
            }
        }
    }

    /// <summary>Returns null if an inbound handshake may start, otherwise the refusal reason.</summary>
    public SecureSessionError? TryAdmit(string? endpoint)
    {
        lock (_sync)
        {
            var now = _time.GetTimestamp();
            EndpointState? state = null;
            if (endpoint is not null && _endpoints.TryGetValue(endpoint, out state) && state.BlockedUntil > now)
            {
                return SecureSessionError.EndpointBlocked;
            }

            var rate = _limits.MaxInboundHandshakesPerSecond;
            _tokens = Math.Min(rate, _tokens + (now - _lastRefill) * (double)rate / _time.TimestampFrequency);
            _lastRefill = now;
            if (_tokens < 1)
            {
                return SecureSessionError.RateLimited;
            }

            if (endpoint is not null)
            {
                if (state is null)
                {
                    if (_endpoints.Count >= _limits.MaxTrackedEndpoints && !Prune(now))
                    {
                        return SecureSessionError.RateLimited;
                    }

                    state = new EndpointState { WindowStart = now };
                    _endpoints.Add(endpoint, state);
                }

                if (now - state.WindowStart >= _windowTicks)
                {
                    state.WindowStart = now;
                    state.WindowCount = 0;
                }

                if (state.WindowCount >= _limits.MaxEndpointHandshakesPerMinute)
                {
                    return SecureSessionError.RateLimited;
                }

                state.WindowCount++;
                state.LastSeen = now;
            }

            _tokens -= 1;
            return null;
        }
    }

    /// <summary>Records the outcome of an admitted handshake; consecutive failures block the endpoint temporarily.</summary>
    public void Report(string? endpoint, bool succeeded)
    {
        if (endpoint is null)
        {
            return;
        }

        lock (_sync)
        {
            if (!_endpoints.TryGetValue(endpoint, out var state))
            {
                return;
            }

            var now = _time.GetTimestamp();
            state.LastSeen = now;
            if (succeeded)
            {
                state.Failures = 0;
                return;
            }

            if (++state.Failures >= _limits.EndpointFailuresBeforeBlock)
            {
                state.Failures = 0;
                state.BlockedUntil = now + _blockTicks;
            }
        }
    }

    // Removes endpoints that are not blocked and have been idle long enough that their window and failure history no
    // longer matter. Returns true if space was freed.
    private bool Prune(long now)
    {
        var before = _endpoints.Count;
        foreach (var (key, state) in _endpoints)
        {
            if (state.BlockedUntil <= now && now - state.LastSeen >= _idleTicks)
            {
                _endpoints.Remove(key);
            }
        }

        return _endpoints.Count < before;
    }

    private long ToTicks(TimeSpan duration) => (long)Math.Min(long.MaxValue / 2, duration.TotalSeconds * _time.TimestampFrequency);

    private sealed class EndpointState
    {
        public long WindowStart;
        public int WindowCount;
        public int Failures;
        public long BlockedUntil;
        public long LastSeen;
    }
}
