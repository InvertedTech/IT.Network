using System.Security.Cryptography;
using System.Text;
using IT.Identity;
using IT.Network.Abstractions;

namespace IT.Network.Discovery;

/// <summary>
/// Derives static discovery topics. Topics are not secret from discovery infrastructure: DHT nodes see the topics peers
/// announce and query, and the IP addresses involved. Private topics hide the secret, not the fact that a topic is used.
/// </summary>
/// <remarks>
/// <para><b>v1, frozen (owner 2026-12-14).</b> Derivations (labels are ASCII, names UTF-8):</para>
/// <code>
/// public(name)    = SHA-512("IT.Network public topic v1" || 0x00 || name)[0..32]
/// private(secret) = HKDF-SHA-512(ikm = secret, salt = empty, info = "IT.Network private topic v1", length = 32)
/// peer(peerId)    = SHA-512("IT.Network peer topic v1" || 0x00 || canonical peer ID text)[0..32]
/// </code>
/// <para>The labels separate these topics from each other and from Hypercore/Hyperswarm topics (typically a BLAKE2b
/// hash of a name), so IT.Network peers do not collide with legacy swarms by accident. Test vectors are in
/// docs/evidence/phase5-topic-vectors.md. Topics never rotate automatically and carry no membership credential: anyone
/// who knows a private secret can join its topic, and the PQC handshake plus trust policy decide who is admitted.</para>
/// </remarks>
public static class DiscoveryTopics
{
    /// <summary>Minimum private topic secret length (256 bits).</summary>
    public const int MinSecretLength = 32;

    /// <summary>Maximum private topic secret length.</summary>
    public const int MaxSecretLength = 1024;

    /// <summary>Maximum public topic name length in UTF-8 bytes.</summary>
    public const int MaxNameLength = 1024;

    private static readonly byte[] PublicLabel = "IT.Network public topic v1"u8.ToArray();
    private static readonly byte[] PrivateLabel = "IT.Network private topic v1"u8.ToArray();
    private static readonly byte[] PeerLabel = "IT.Network peer topic v1"u8.ToArray();

    /// <summary>Derives a public topic from a well-known name. Anyone who knows the name can find and join the topic.</summary>
    /// <exception cref="ArgumentException">The name is empty or longer than <see cref="MaxNameLength"/> UTF-8 bytes.</exception>
    public static DiscoveryTopic Public(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        var bytes = Encoding.UTF8.GetBytes(name);
        if (bytes.Length is 0 or > MaxNameLength)
        {
            throw new ArgumentException($"A topic name is 1 to {MaxNameLength} UTF-8 bytes.", nameof(name));
        }

        return Labelled(PublicLabel, bytes);
    }

    /// <summary>Derives a private topic from a high-entropy shared secret (see <see cref="GenerateSecret"/>).</summary>
    /// <exception cref="ArgumentException">The secret is shorter than <see cref="MinSecretLength"/> or longer than <see cref="MaxSecretLength"/> bytes.</exception>
    public static DiscoveryTopic Private(ReadOnlySpan<byte> secret)
    {
        if (secret.Length is < MinSecretLength or > MaxSecretLength)
        {
            throw new ArgumentException($"A private topic secret is {MinSecretLength} to {MaxSecretLength} bytes of high-entropy random data.", nameof(secret));
        }

        Span<byte> topic = stackalloc byte[DiscoveryTopic.Size];
        HKDF.DeriveKey(HashAlgorithmName.SHA512, secret, topic, [], PrivateLabel);
        return new DiscoveryTopic(topic);
    }

    /// <summary>Derives the topic under which <paramref name="peer"/> may announce itself for direct lookup.</summary>
    public static DiscoveryTopic ForPeer(PeerId peer)
    {
        ArgumentNullException.ThrowIfNull(peer);
        return Labelled(PeerLabel, Encoding.UTF8.GetBytes(peer.ToString()));
    }

    /// <summary>Generates a new 256-bit private topic secret.</summary>
    public static byte[] GenerateSecret() => RandomNumberGenerator.GetBytes(MinSecretLength);

    private static DiscoveryTopic Labelled(byte[] label, byte[] value)
    {
        var input = new byte[label.Length + 1 + value.Length];
        label.CopyTo(input, 0);
        value.CopyTo(input, label.Length + 1);
        Span<byte> hash = stackalloc byte[SHA512.HashSizeInBytes];
        SHA512.HashData(input, hash);
        return new DiscoveryTopic(hash[..DiscoveryTopic.Size]);
    }
}
