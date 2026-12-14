using System.Net;

namespace IT.HyperDHT.Tests;

public sealed class WireFormatTests
{
    private static byte[] Key(byte fill) => Enumerable.Repeat(fill, 32).ToArray();

    [Fact]
    public void Peer_record_with_relays_decodes()
    {
        byte[] value = [.. Key(7), 2, 10, 0, 0, 1, 0x39, 0x30, 127, 0, 0, 1, 0x50, 0x00];

        Assert.True(HyperDhtWireFormat.TryDecodePeerRecord(value, out var record));
        Assert.Equal(Key(7), record!.PublicKey.ToArray());
        Assert.Equal([new IPEndPoint(IPAddress.Parse("10.0.0.1"), 12345), new IPEndPoint(IPAddress.Loopback, 80)], record.RelayAddresses);
    }

    [Fact]
    public void Lookup_value_with_two_peers_and_a_bump_decodes()
    {
        byte[] value = [2, .. Key(1), 0, .. Key(2), 0, 5];

        Assert.True(HyperDhtWireFormat.TryDecodeLookupValue(value, out var peers));
        Assert.Equal(2, peers.Count);
        Assert.Equal(Key(2), peers[1].PublicKey.ToArray());
        Assert.Empty(peers[0].RelayAddresses);
    }

    [Theory]
    [InlineData(new byte[] { })]
    [InlineData(new byte[] { 1, 2, 3 })]
    public void Truncated_peer_record_is_rejected(byte[] value) =>
        Assert.False(HyperDhtWireFormat.TryDecodePeerRecord(value, out _));

    [Fact]
    public void Truncated_relay_address_is_rejected()
    {
        byte[] value = [.. Key(3), 1, 10, 0, 0];
        Assert.False(HyperDhtWireFormat.TryDecodePeerRecord(value, out _));
    }

    [Fact]
    public void Excessive_counts_are_rejected_without_allocating()
    {
        byte[] tooManyPeers = [0xFE, 0xFF, 0xFF, 0xFF, 0x7F];
        byte[] tooManyRelays = [.. Key(4), 0xFD, 0xFF, 0xFF];

        Assert.False(HyperDhtWireFormat.TryDecodeLookupValue(tooManyPeers, out _));
        Assert.False(HyperDhtWireFormat.TryDecodePeerRecord(tooManyRelays, out _));
    }
}

public sealed class OptionsValidationTests
{
    [Fact]
    public async Task Public_network_rejects_private_bootstrap_nodes()
    {
        var options = new HyperDhtNodeOptions { Network = HyperDhtNetwork.Public };
        options.BootstrapNodes.Add(new IPEndPoint(IPAddress.Loopback, 49737));
        await Assert.ThrowsAsync<ArgumentException>(() => HyperDhtNode.CreateAsync(options, cancellationToken: TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Non_ipv4_or_portless_bootstrap_nodes_are_rejected()
    {
        var ipv6 = new HyperDhtNodeOptions();
        ipv6.BootstrapNodes.Add(new IPEndPoint(IPAddress.IPv6Loopback, 49737));
        var portless = new HyperDhtNodeOptions();
        portless.BootstrapNodes.Add(new IPEndPoint(IPAddress.Loopback, 0));

        await Assert.ThrowsAsync<ArgumentException>(() => HyperDhtNode.CreateAsync(ipv6, cancellationToken: TestContext.Current.CancellationToken));
        await Assert.ThrowsAsync<ArgumentException>(() => HyperDhtNode.CreateAsync(portless, cancellationToken: TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Bootstrapper_requires_a_concrete_address_and_port()
    {
        await Assert.ThrowsAsync<ArgumentException>(() => HyperDhtNode.CreateBootstrapperAsync(new IPEndPoint(IPAddress.Any, 49737), cancellationToken: TestContext.Current.CancellationToken));
        await Assert.ThrowsAsync<ArgumentException>(() => HyperDhtNode.CreateBootstrapperAsync(new IPEndPoint(IPAddress.Loopback, 0), cancellationToken: TestContext.Current.CancellationToken));
        await Assert.ThrowsAsync<ArgumentException>(() => HyperDhtNode.CreateBootstrapperAsync(new IPEndPoint(IPAddress.Loopback, 49737), bindAddress: IPAddress.IPv6Any, cancellationToken: TestContext.Current.CancellationToken));
    }
}
