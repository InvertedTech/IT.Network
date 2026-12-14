namespace IT.Network.Security;

/// <summary>
/// Provider-wide handshake limits: concurrency, inbound rate and temporary blocking of abusive endpoints. Defaults are
/// conservative starting points, not tuned production thresholds.
/// </summary>
public sealed record HandshakeLimits
{
    /// <summary>Default limits.</summary>
    public static HandshakeLimits Default { get; } = new();

    /// <summary>Concurrent handshakes (both directions); excess attempts fail immediately. Default 64.</summary>
    public int MaxConcurrentHandshakes { get; init; } = 64;

    /// <summary>Inbound handshakes started per second across all endpoints (token bucket, burst equal to the rate). Default 50.</summary>
    public int MaxInboundHandshakesPerSecond { get; init; } = 50;

    /// <summary>Inbound handshakes started per minute from one <see cref="SecureSessionOptions.RemoteEndpoint"/>. Default 30.</summary>
    public int MaxEndpointHandshakesPerMinute { get; init; } = 30;

    /// <summary>Consecutive failed inbound handshakes from one endpoint that trigger a temporary block. Default 5.</summary>
    public int EndpointFailuresBeforeBlock { get; init; } = 5;

    /// <summary>How long an abusive endpoint stays blocked. Default 5 minutes.</summary>
    public TimeSpan EndpointBlockDuration { get; init; } = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Endpoints tracked at once. When full and nothing has expired, inbound handshakes from untracked endpoints are
    /// refused (fail closed). Default 10,000.
    /// </summary>
    public int MaxTrackedEndpoints { get; init; } = 10_000;

    internal void Validate()
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxConcurrentHandshakes, 1, nameof(MaxConcurrentHandshakes));
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxInboundHandshakesPerSecond, 1, nameof(MaxInboundHandshakesPerSecond));
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxEndpointHandshakesPerMinute, 1, nameof(MaxEndpointHandshakesPerMinute));
        ArgumentOutOfRangeException.ThrowIfLessThan(EndpointFailuresBeforeBlock, 1, nameof(EndpointFailuresBeforeBlock));
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(EndpointBlockDuration, TimeSpan.Zero, nameof(EndpointBlockDuration));
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxTrackedEndpoints, 1, nameof(MaxTrackedEndpoints));
    }
}
