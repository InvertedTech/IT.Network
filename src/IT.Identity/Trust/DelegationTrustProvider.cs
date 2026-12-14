using System.Collections.Concurrent;

namespace IT.Identity.Trust;

/// <summary>
/// Trusts devices that present a valid delegation from a trusted primary identity (for example a person's or an
/// organization's primary). A device revoked by a trusted primary is <see cref="TrustLevel.Rejected"/> whether or not it
/// presents its delegation, as is an expired or not-yet-valid delegation from a trusted primary. Other peers are
/// <see cref="TrustLevel.Untrusted"/>.
/// </summary>
/// <remarks>Revocations only take effect once supplied with <see cref="Revoke"/>; offline propagation is not guaranteed.</remarks>
public sealed class DelegationTrustProvider : PeerIdSetTrustProvider
{
    // Revoking primary peer ID -> device peer ID -> revocations of that device's delegations.
    private readonly ConcurrentDictionary<PeerId, ConcurrentDictionary<PeerId, ConcurrentBag<DeviceRevocation>>> _revocations = new();
    private readonly TimeProvider _time;

    /// <summary>Creates the provider.</summary>
    /// <param name="trustedPrimaries">Initially trusted primary peer IDs.</param>
    /// <param name="timeProvider">Clock used for validity checks; defaults to the system clock.</param>
    public DelegationTrustProvider(IEnumerable<PeerId>? trustedPrimaries = null, TimeProvider? timeProvider = null)
        : base(trustedPrimaries)
    {
        _time = timeProvider ?? TimeProvider.System;
    }

    /// <summary>Records a verified revocation. It applies while its primary identity is trusted.</summary>
    public void Revoke(DeviceRevocation revocation)
    {
        ArgumentNullException.ThrowIfNull(revocation);
        _revocations
            .GetOrAdd(revocation.Primary.PeerId, _ => new())
            .GetOrAdd(revocation.Device.PeerId, _ => [])
            .Add(revocation);
    }

    /// <inheritdoc />
    public override ValueTask<PeerTrustResult> EvaluateAsync(AuthenticatedPeer peer, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        foreach (var (primary, devices) in _revocations)
        {
            if (devices.ContainsKey(peer.PeerId) && Contains(primary))
            {
                return ValueTask.FromResult(PeerTrustResult.Rejected("Device was revoked by a trusted primary identity."));
            }
        }

        if (peer.Delegation is not { } delegation || !Contains(delegation.Primary.PeerId))
        {
            return ValueTask.FromResult(PeerTrustResult.Untrusted("No delegation from a trusted primary identity."));
        }

        var status = delegation.Check(_time.GetUtcNow());
        return ValueTask.FromResult(status == DelegationStatus.Valid
            ? PeerTrustResult.Trusted("Valid delegation from a trusted primary identity.")
            : PeerTrustResult.Rejected($"Delegation from a trusted primary identity is {status}."));
    }
}
