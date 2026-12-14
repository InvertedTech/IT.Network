using IT.Identity.Trust;

namespace IT.Identity.Tests;

public sealed class PeerTrustTests : IDisposable
{
    private static readonly DateTimeOffset Issued = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);
    private readonly IdentityKey _primary = IdentityKey.Generate();
    private readonly IdentityKey _device = IdentityKey.Generate();
    private readonly IdentityKey _stranger = IdentityKey.Generate();

    public void Dispose()
    {
        _primary.Dispose();
        _device.Dispose();
        _stranger.Dispose();
    }

    [Fact]
    public async Task Open_provider_treats_authenticated_peers_as_untrusted()
    {
        var result = await PeerTrustProviders.Open.EvaluateAsync(new AuthenticatedPeer(_device.PublicKey), TestContext.Current.CancellationToken);
        Assert.Equal(TrustLevel.Untrusted, result.Level);
    }

    [Fact]
    public void Delegation_must_be_for_the_authenticated_device()
    {
        var delegation = DeviceDelegation.Create(_primary, _device.PublicKey, Issued, null);
        Assert.Throws<ArgumentException>(() => new AuthenticatedPeer(_stranger.PublicKey, delegation));
    }

    [Fact]
    public async Task Pinning_trusts_only_pinned_devices_and_can_be_changed()
    {
        var pinned = new PinnedTrustProvider([_device.PeerId]);
        Assert.Equal(TrustLevel.Trusted, (await pinned.EvaluateAsync(new AuthenticatedPeer(_device.PublicKey), TestContext.Current.CancellationToken)).Level);
        Assert.Equal(TrustLevel.Untrusted, (await pinned.EvaluateAsync(new AuthenticatedPeer(_stranger.PublicKey), TestContext.Current.CancellationToken)).Level);

        Assert.True(pinned.Remove(_device.PeerId));
        Assert.Equal(TrustLevel.Untrusted, (await pinned.EvaluateAsync(new AuthenticatedPeer(_device.PublicKey), TestContext.Current.CancellationToken)).Level);
    }

    [Fact]
    public async Task Delegation_trust_follows_validity_and_revocation()
    {
        var clock = new ManualTimeProvider(Issued.AddDays(1));
        var provider = new DelegationTrustProvider([_primary.PeerId], clock);
        var delegation = DeviceDelegation.Create(_primary, _device.PublicKey, Issued, Issued.AddDays(30));
        var peer = new AuthenticatedPeer(_device.PublicKey, delegation);
        var ct = TestContext.Current.CancellationToken;

        Assert.Equal(TrustLevel.Trusted, (await provider.EvaluateAsync(peer, ct)).Level);
        Assert.Equal(TrustLevel.Untrusted, (await provider.EvaluateAsync(new AuthenticatedPeer(_device.PublicKey), ct)).Level);

        clock.Now = Issued.AddDays(31);
        Assert.Equal(TrustLevel.Rejected, (await provider.EvaluateAsync(peer, ct)).Level);

        clock.Now = Issued.AddDays(1);
        provider.Revoke(DeviceRevocation.Create(_primary, delegation, Issued.AddDays(1)));
        Assert.Equal(TrustLevel.Rejected, (await provider.EvaluateAsync(peer, ct)).Level);

        // A revoked device cannot avoid the veto by withholding its delegation, but only while its primary is trusted.
        var withheld = new AuthenticatedPeer(_device.PublicKey);
        Assert.Equal(TrustLevel.Rejected, (await PeerTrustProviders.Combine(provider, new PinnedTrustProvider([_device.PeerId])).EvaluateAsync(withheld, ct)).Level);
        provider.Remove(_primary.PeerId);
        Assert.Equal(TrustLevel.Untrusted, (await provider.EvaluateAsync(withheld, ct)).Level);

        // A delegation from a primary that is not trusted grants nothing.
        var untrustedPrimary = new AuthenticatedPeer(_device.PublicKey, DeviceDelegation.Create(_stranger, _device.PublicKey, Issued, null));
        Assert.Equal(TrustLevel.Untrusted, (await provider.EvaluateAsync(untrustedPrimary, ct)).Level);
    }

    [Fact]
    public async Task Tofu_binds_the_first_accepted_identity_and_rejects_changes_until_removed()
    {
        var store = new InMemoryTofuStore();
        var tofu = new TofuTrustProvider(store);
        var ct = TestContext.Current.CancellationToken;

        Assert.Equal(TrustLevel.Untrusted, (await tofu.EvaluateAndCommitAsync(new AuthenticatedPeer(_device.PublicKey), ct)).Level);

        // Evaluation alone binds nothing and grants no trust.
        Assert.Equal(TrustLevel.Untrusted, (await tofu.EvaluateAsync(new AuthenticatedPeer(_stranger.PublicKey, contactName: "alice"), ct)).Level);
        Assert.Null(await store.GetAsync("alice", ct));

        // First use is accepted as untrusted and binds; later matching connections are trusted.
        Assert.Equal(TrustLevel.Untrusted, (await tofu.EvaluateAndCommitAsync(new AuthenticatedPeer(_device.PublicKey, contactName: "alice"), ct)).Level);
        Assert.Equal(TrustLevel.Trusted, (await tofu.EvaluateAndCommitAsync(new AuthenticatedPeer(_device.PublicKey, contactName: "alice"), ct)).Level);
        Assert.Equal(TrustLevel.Rejected, (await tofu.EvaluateAndCommitAsync(new AuthenticatedPeer(_stranger.PublicKey, contactName: "alice"), ct)).Level);
        Assert.Equal(_device.PeerId, await store.GetAsync("alice", ct));

        Assert.True(await store.RemoveAsync("alice", ct));
        Assert.Equal(TrustLevel.Untrusted, (await tofu.EvaluateAndCommitAsync(new AuthenticatedPeer(_stranger.PublicKey, contactName: "alice"), ct)).Level);
        Assert.Equal(_stranger.PeerId, await store.GetAsync("alice", ct));
    }

    [Fact]
    public async Task Tofu_does_not_bind_vetoed_peers_or_lost_races()
    {
        var store = new InMemoryTofuStore();
        var tofu = new TofuTrustProvider(store);
        var trust = PeerTrustProviders.Combine(tofu, new BlocklistTrustProvider([_stranger.PeerId]));
        var ct = TestContext.Current.CancellationToken;

        Assert.Equal(TrustLevel.Rejected, (await trust.EvaluateAndCommitAsync(new AuthenticatedPeer(_stranger.PublicKey, contactName: "alice"), ct)).Level);
        Assert.Null(await store.GetAsync("alice", ct));
        Assert.Equal(TrustLevel.Untrusted, (await trust.EvaluateAndCommitAsync(new AuthenticatedPeer(_device.PublicKey, contactName: "alice"), ct)).Level);
        Assert.Equal(_device.PeerId, await store.GetAsync("alice", ct));

        // Two first-use evaluations race; only the first commit wins.
        var first = new AuthenticatedPeer(_device.PublicKey, contactName: "bob");
        var second = new AuthenticatedPeer(_primary.PublicKey, contactName: "bob");
        Assert.Equal(TrustLevel.Untrusted, (await tofu.EvaluateAsync(first, ct)).Level);
        Assert.Equal(TrustLevel.Untrusted, (await tofu.EvaluateAsync(second, ct)).Level);
        Assert.True(await trust.CommitAsync(first, ct));
        Assert.False(await trust.CommitAsync(second, ct));
    }

    [Fact]
    public async Task Combined_providers_let_any_rejection_veto_trust()
    {
        var delegation = DeviceDelegation.Create(_primary, _device.PublicKey, Issued, null);
        var peer = new AuthenticatedPeer(_device.PublicKey, delegation);
        var blocklist = new BlocklistTrustProvider();
        var authorizationCalls = 0;
        var authorization = PeerTrustProviders.FromDelegate((_, _) =>
        {
            authorizationCalls++;
            return ValueTask.FromResult(PeerTrustResult.Untrusted("No application role."));
        });
        var trust = PeerTrustProviders.Combine(blocklist, new PinnedTrustProvider([_device.PeerId]), authorization);
        var ct = TestContext.Current.CancellationToken;

        Assert.Equal(TrustLevel.Trusted, (await trust.EvaluateAsync(peer, ct)).Level);
        Assert.Equal(TrustLevel.Untrusted, (await trust.EvaluateAsync(new AuthenticatedPeer(_stranger.PublicKey), ct)).Level);
        Assert.Equal(2, authorizationCalls);

        // Blocking the delegating primary rejects the device even though the device itself is pinned.
        blocklist.Add(_primary.PeerId);
        var blocked = await trust.EvaluateAsync(peer, ct);
        Assert.Equal(TrustLevel.Rejected, blocked.Level);
        Assert.Equal(2, authorizationCalls);

        Assert.Equal(TrustLevel.Rejected, (await PeerTrustProviders.Combine(PeerTrustProviders.FromDelegate((_, _) =>
            ValueTask.FromResult(PeerTrustResult.Rejected("Application denied."))), new PinnedTrustProvider([_stranger.PeerId]))
            .EvaluateAsync(new AuthenticatedPeer(_stranger.PublicKey), ct)).Level);
        Assert.Throws<ArgumentException>(() => PeerTrustProviders.Combine());
    }

    private sealed class ManualTimeProvider(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = now;

        public override DateTimeOffset GetUtcNow() => Now;
    }
}
