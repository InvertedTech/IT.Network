namespace IT.Identity.Trust;

/// <summary>Outcome of a trust evaluation. Authentication is not authorization: an authenticated peer starts as <see cref="Untrusted"/>.</summary>
public enum TrustLevel
{
    /// <summary>The peer must not be allowed to proceed.</summary>
    Rejected,

    /// <summary>The peer is authenticated but no trust was granted; the provider has no objection.</summary>
    Untrusted,

    /// <summary>The peer is trusted.</summary>
    Trusted,
}

/// <summary>A trust decision and a short, non-secret reason suitable for logs.</summary>
/// <param name="Level">The decision.</param>
/// <param name="Reason">Why the decision was made.</param>
public sealed record PeerTrustResult(TrustLevel Level, string Reason)
{
    /// <summary>Creates a <see cref="TrustLevel.Trusted"/> result.</summary>
    public static PeerTrustResult Trusted(string reason) => new(TrustLevel.Trusted, reason);

    /// <summary>Creates a <see cref="TrustLevel.Untrusted"/> result.</summary>
    public static PeerTrustResult Untrusted(string reason) => new(TrustLevel.Untrusted, reason);

    /// <summary>Creates a <see cref="TrustLevel.Rejected"/> result.</summary>
    public static PeerTrustResult Rejected(string reason) => new(TrustLevel.Rejected, reason);
}

/// <summary>
/// A peer whose device identity has been authenticated by a secure session, with an optional delegation from a primary
/// identity. The delegation's signature is verified on decode; its validity period and revocation are evaluated by
/// trust providers.
/// </summary>
public sealed class AuthenticatedPeer
{
    /// <summary>Creates an authenticated peer.</summary>
    /// <param name="identity">The device identity that proved possession of its private key.</param>
    /// <param name="delegation">A delegation to <paramref name="identity"/>, if the peer presented one.</param>
    /// <param name="contactName">
    /// The application-defined name the connection was made for (for example an invite alias), used by
    /// <see cref="TofuTrustProvider"/>. It is not authenticated.
    /// </param>
    /// <exception cref="ArgumentException"><paramref name="delegation"/> is for a different device.</exception>
    public AuthenticatedPeer(IdentityPublicKey identity, DeviceDelegation? delegation = null, string? contactName = null)
    {
        ArgumentNullException.ThrowIfNull(identity);
        if (delegation is not null && !delegation.Device.Equals(identity))
        {
            throw new ArgumentException("The delegation is for a different device identity.", nameof(delegation));
        }

        Identity = identity;
        Delegation = delegation;
        ContactName = contactName;
    }

    /// <summary>The authenticated device identity.</summary>
    public IdentityPublicKey Identity { get; }

    /// <summary>The peer ID of <see cref="Identity"/>.</summary>
    public PeerId PeerId => Identity.PeerId;

    /// <summary>The delegation presented by the peer, if any.</summary>
    public DeviceDelegation? Delegation { get; }

    /// <summary>The application-defined name the connection was made for, if any. Not authenticated.</summary>
    public string? ContactName { get; }
}

/// <summary>
/// Decides whether an authenticated peer is trusted. Implement this to add application authorization; combine
/// providers with <see cref="PeerTrustProviders.Combine"/>.
/// </summary>
/// <remarks>
/// Evaluation must have no lasting side effects, because a later provider may veto the peer. Providers that persist
/// state (such as <see cref="TofuTrustProvider"/>) do so in <see cref="CommitAsync"/>, which consumers call only after
/// accepting the peer. <see cref="PeerTrustProviders.EvaluateAndCommitAsync"/> performs both steps.
/// </remarks>
public interface IPeerTrustProvider
{
    /// <summary>Evaluates <paramref name="peer"/> without lasting side effects.</summary>
    ValueTask<PeerTrustResult> EvaluateAsync(AuthenticatedPeer peer, CancellationToken cancellationToken = default);

    /// <summary>
    /// Persists state after the final decision accepted <paramref name="peer"/>. Returns false if the acceptance must be
    /// withdrawn (for example, a concurrent trust-on-first-use binding won); the consumer must then reject the peer.
    /// Wrapping providers must forward this to the providers they wrap.
    /// </summary>
    ValueTask<bool> CommitAsync(AuthenticatedPeer peer, CancellationToken cancellationToken = default);
}

/// <summary>Built-in trust providers and composition.</summary>
public static class PeerTrustProviders
{
    /// <summary>Accepts every authenticated peer as <see cref="TrustLevel.Untrusted"/>.</summary>
    public static IPeerTrustProvider Open { get; } = new OpenTrustProvider();

    /// <summary>
    /// Evaluates <paramref name="peer"/> and, unless it is rejected, commits the acceptance. Returns
    /// <see cref="TrustLevel.Rejected"/> if the commit is withdrawn.
    /// </summary>
    public static async ValueTask<PeerTrustResult> EvaluateAndCommitAsync(this IPeerTrustProvider provider, AuthenticatedPeer peer, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(provider);
        ArgumentNullException.ThrowIfNull(peer);
        var result = await provider.EvaluateAsync(peer, cancellationToken).ConfigureAwait(false)
            ?? throw new InvalidOperationException("A trust provider returned null.");
        if (result.Level == TrustLevel.Rejected)
        {
            return result;
        }

        return await provider.CommitAsync(peer, cancellationToken).ConfigureAwait(false)
            ? result
            : PeerTrustResult.Rejected("Trust state changed during evaluation.");
    }

    /// <summary>
    /// Evaluates <paramref name="providers"/> in order. Any <see cref="TrustLevel.Rejected"/> result is returned
    /// immediately; otherwise the first <see cref="TrustLevel.Trusted"/> result wins; otherwise the result is
    /// <see cref="TrustLevel.Untrusted"/>. Committing commits every provider in order and fails if any fails.
    /// </summary>
    /// <exception cref="ArgumentException"><paramref name="providers"/> is empty or contains null.</exception>
    public static IPeerTrustProvider Combine(params IPeerTrustProvider[] providers)
    {
        ArgumentNullException.ThrowIfNull(providers);
        if (providers.Length == 0 || providers.Any(p => p is null))
        {
            throw new ArgumentException("At least one non-null provider is required.", nameof(providers));
        }

        return new CombinedTrustProvider([.. providers]);
    }

    /// <summary>Wraps a stateless application authorization callback; committing always succeeds.</summary>
    public static IPeerTrustProvider FromDelegate(Func<AuthenticatedPeer, CancellationToken, ValueTask<PeerTrustResult>> evaluate)
    {
        ArgumentNullException.ThrowIfNull(evaluate);
        return new DelegateTrustProvider(evaluate);
    }

    private sealed class OpenTrustProvider : IPeerTrustProvider
    {
        private static readonly PeerTrustResult Result = PeerTrustResult.Untrusted("Authenticated; no trust granted.");

        public ValueTask<PeerTrustResult> EvaluateAsync(AuthenticatedPeer peer, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(peer);
            return ValueTask.FromResult(Result);
        }

        public ValueTask<bool> CommitAsync(AuthenticatedPeer peer, CancellationToken cancellationToken = default) => ValueTask.FromResult(true);
    }

    private sealed class CombinedTrustProvider(IPeerTrustProvider[] providers) : IPeerTrustProvider
    {
        public async ValueTask<PeerTrustResult> EvaluateAsync(AuthenticatedPeer peer, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(peer);
            PeerTrustResult? trusted = null;
            foreach (var provider in providers)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var result = await provider.EvaluateAsync(peer, cancellationToken).ConfigureAwait(false)
                    ?? throw new InvalidOperationException("A trust provider returned null.");
                if (result.Level == TrustLevel.Rejected)
                {
                    return result;
                }

                if (result.Level == TrustLevel.Trusted)
                {
                    trusted ??= result;
                }
            }

            return trusted ?? PeerTrustResult.Untrusted("No provider granted trust.");
        }

        public async ValueTask<bool> CommitAsync(AuthenticatedPeer peer, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(peer);
            foreach (var provider in providers)
            {
                if (!await provider.CommitAsync(peer, cancellationToken).ConfigureAwait(false))
                {
                    return false;
                }
            }

            return true;
        }
    }

    private sealed class DelegateTrustProvider(Func<AuthenticatedPeer, CancellationToken, ValueTask<PeerTrustResult>> evaluate) : IPeerTrustProvider
    {
        public async ValueTask<PeerTrustResult> EvaluateAsync(AuthenticatedPeer peer, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(peer);
            return await evaluate(peer, cancellationToken).ConfigureAwait(false)
                ?? throw new InvalidOperationException("The trust callback returned null.");
        }

        public ValueTask<bool> CommitAsync(AuthenticatedPeer peer, CancellationToken cancellationToken = default) => ValueTask.FromResult(true);
    }
}
