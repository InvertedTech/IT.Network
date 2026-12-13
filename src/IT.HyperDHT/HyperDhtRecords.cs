using System.Buffers.Binary;
using System.Net;

namespace IT.HyperDHT;

/// <summary>A peer announced on the DHT: its public key and optional relay addresses.</summary>
public sealed class HyperDhtPeerRecord
{
    internal HyperDhtPeerRecord(byte[] publicKey, IReadOnlyList<IPEndPoint> relayAddresses)
    {
        PublicKey = publicKey;
        RelayAddresses = relayAddresses;
    }

    /// <summary>The peer's 32-byte public key.</summary>
    public ReadOnlyMemory<byte> PublicKey { get; }

    /// <summary>Relay addresses advertised with the record (often empty).</summary>
    public IReadOnlyList<IPEndPoint> RelayAddresses { get; }
}

/// <summary>One reply to a discovery query.</summary>
/// <param name="From">The DHT node that sent the reply.</param>
/// <param name="Peers">The peer records in the reply.</param>
public sealed record HyperDhtPeerReply(IPEndPoint From, IReadOnlyList<HyperDhtPeerRecord> Peers);

/// <summary>A signed mutable value read from the DHT. The signature has been verified natively.</summary>
/// <param name="Sequence">The sequence number.</param>
/// <param name="Value">The stored value.</param>
/// <param name="Signature">The 64-byte Ed25519 signature.</param>
public sealed record HyperDhtMutableValue(ulong Sequence, ReadOnlyMemory<byte> Value, ReadOnlyMemory<byte> Signature);

/// <summary>Decoders for the compact-encoding reply values passed to <c>hyperdht_peer_cb</c>.</summary>
internal static class HyperDhtWireFormat
{
    /// <summary>Upper bound on peers decoded from one lookup reply (matches the native decoder).</summary>
    public const int MaxPeersPerReply = 1024;

    private const int MaxRelayAddresses = 64;

    /// <summary>Decodes a find_peer reply value: a single peer record.</summary>
    public static bool TryDecodePeerRecord(ReadOnlySpan<byte> value, out HyperDhtPeerRecord? record)
    {
        var reader = new Reader(value);
        return reader.TryReadPeer(out record);
    }

    /// <summary>Decodes a lookup reply value: a count, that many peer records and an optional bump.</summary>
    public static bool TryDecodeLookupValue(ReadOnlySpan<byte> value, out IReadOnlyList<HyperDhtPeerRecord> peers)
    {
        peers = [];
        var reader = new Reader(value);
        if (!reader.TryReadUInt(out var count) || count > MaxPeersPerReply)
        {
            return false;
        }

        var list = new List<HyperDhtPeerRecord>((int)count);
        for (ulong i = 0; i < count; i++)
        {
            if (!reader.TryReadPeer(out var peer))
            {
                return false;
            }

            list.Add(peer!);
        }

        // An optional trailing bump follows; its value is not exposed.
        peers = list;
        return true;
    }

    private ref struct Reader(ReadOnlySpan<byte> data)
    {
        private ReadOnlySpan<byte> _data = data;

        public bool TryReadUInt(out ulong value)
        {
            value = 0;
            if (_data.IsEmpty)
            {
                return false;
            }

            var first = _data[0];
            var size = first switch
            {
                < 0xFD => 0,
                0xFD => 2,
                0xFE => 4,
                _ => 8,
            };
            if (_data.Length < 1 + size)
            {
                return false;
            }

            var body = _data.Slice(1, size);
            value = size switch
            {
                0 => first,
                2 => BinaryPrimitives.ReadUInt16LittleEndian(body),
                4 => BinaryPrimitives.ReadUInt32LittleEndian(body),
                _ => BinaryPrimitives.ReadUInt64LittleEndian(body),
            };
            _data = _data[(1 + size)..];
            return true;
        }

        public bool TryReadPeer(out HyperDhtPeerRecord? record)
        {
            record = null;
            if (_data.Length < HyperDhtKeyPair.PublicKeyLength)
            {
                return false;
            }

            var publicKey = _data[..HyperDhtKeyPair.PublicKeyLength].ToArray();
            _data = _data[HyperDhtKeyPair.PublicKeyLength..];
            if (!TryReadUInt(out var count) || count > MaxRelayAddresses)
            {
                return false;
            }

            var relays = new IPEndPoint[(int)count];
            for (var i = 0; i < relays.Length; i++)
            {
                if (_data.Length < 6)
                {
                    return false;
                }

                relays[i] = new IPEndPoint(new IPAddress(_data[..4]), BinaryPrimitives.ReadUInt16LittleEndian(_data[4..6]));
                _data = _data[6..];
            }

            record = new HyperDhtPeerRecord(publicKey, relays);
            return true;
        }
    }
}
