using IT.Identity;
using IT.Network.Abstractions;

namespace IT.Network.Discovery.Tests;

public sealed class DiscoveryTopicsTests
{
    // Independently computed with Python hashlib/hmac (docs/evidence/phase5-topic-vectors.md).
    [Theory]
    [InlineData("example", "434c2fa39231235cc2266c15914b5a2048514174a8230ea20ca8fee69df9927d")]
    [InlineData("caf\u00e9 \u2615", "c6207e38f62d6928b6df468d5bf8800fe615329a99cfb29bdafee2f14f0ed5e2")]
    public void Public_topic_matches_vectors(string name, string expected) =>
        Assert.Equal(expected, DiscoveryTopics.Public(name).ToString());

    [Fact]
    public void Private_topic_matches_vectors()
    {
        Assert.Equal("aadf672695c5008141dce5e40d262ebb6773d7349bbe53e6a2427fb1711648ca", DiscoveryTopics.Private([.. Enumerable.Range(0, 32).Select(i => (byte)i)]).ToString());
        Assert.Equal("b6d42d16548e728b47a696cdc10252d4dc8a32833a1155309225e4112ecb3f85", DiscoveryTopics.Private(Enumerable.Repeat((byte)0x42, 64).ToArray()).ToString());
    }

    [Fact]
    public void Peer_topic_matches_vector()
    {
        var peer = PeerId.Parse("it1:mldsa87-sha512:y3znvlwbfezhuvugfe4bctibbfikzgoqbkojevv5th5quhfyaqam3ehs5ema4mc33b3a5pfmotg2kgrpr36ekybzh5f2lb37flqqnxy");
        Assert.Equal("69ee7d9163c89f374a951fdcbfded48fd528443943073c8239fba8e38bad3610", DiscoveryTopics.ForPeer(peer).ToString());
    }

    [Fact]
    public void Secret_mismatch_yields_an_unrelated_topic()
    {
        var secret = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
        var other = (byte[])secret.Clone();
        other[^1] ^= 0x3f;
        Assert.Equal("74c8e247d27fa0373f450dc48ba551dd1494ce2508d21bf3d9afd1b59b12f453", DiscoveryTopics.Private(other).ToString());
        Assert.NotEqual(DiscoveryTopics.Private(secret), DiscoveryTopics.Private(other));
        Assert.NotEqual(DiscoveryTopics.Private(DiscoveryTopics.GenerateSecret()), DiscoveryTopics.Private(DiscoveryTopics.GenerateSecret()));
    }

    [Fact]
    public void Topic_kinds_are_domain_separated()
    {
        // The same bytes used as a public name, private secret or peer ID text must not produce the same topic.
        var text = new string('a', 40);
        var asPublic = DiscoveryTopics.Public(text);
        var asPrivate = DiscoveryTopics.Private(System.Text.Encoding.UTF8.GetBytes(text));
        Assert.NotEqual(asPublic, asPrivate);
        Assert.NotEqual(DiscoveryTopics.Public("a"), DiscoveryTopics.Public("b"));
    }

    [Fact]
    public void Invalid_inputs_are_rejected()
    {
        Assert.Throws<ArgumentException>(() => DiscoveryTopics.Public(""));
        Assert.Throws<ArgumentException>(() => DiscoveryTopics.Public(new string('x', DiscoveryTopics.MaxNameLength + 1)));
        Assert.Throws<ArgumentException>(() => DiscoveryTopics.Private(new byte[DiscoveryTopics.MinSecretLength - 1]));
        Assert.Throws<ArgumentException>(() => DiscoveryTopics.Private(new byte[DiscoveryTopics.MaxSecretLength + 1]));
        Assert.Throws<ArgumentException>(() => new DiscoveryTopic(new byte[31]));
        Assert.Throws<FormatException>(() => DiscoveryTopic.Parse("zz" + new string('0', 62)));
    }

    [Fact]
    public void Topic_and_address_value_semantics()
    {
        var topic = DiscoveryTopics.Public("example");
        Assert.Equal(topic, DiscoveryTopic.Parse(topic.ToString()));
        Assert.Equal(topic.GetHashCode(), DiscoveryTopic.Parse(topic.ToString()).GetHashCode());

        var address = new TransportAddress("hyperdht", new byte[] { 1, 2 });
        Assert.Equal(address, new TransportAddress("hyperdht", new byte[] { 1, 2 }));
        Assert.NotEqual(address, new TransportAddress("tcp", new byte[] { 1, 2 }));
        Assert.Equal("hyperdht:0102", address.ToString());
        Assert.Throws<ArgumentException>(() => new TransportAddress("Bad Scheme", new byte[] { 1 }));
        Assert.Throws<ArgumentException>(() => new TransportAddress("tcp", ReadOnlySpan<byte>.Empty));
    }
}
