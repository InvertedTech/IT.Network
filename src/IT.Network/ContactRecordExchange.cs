using System.Security.Cryptography;
using IT.Identity;
using IT.Network.Discovery;
using IT.Network.Multiplexing;

namespace IT.Network;

/// <summary>
/// Serves and fetches signed contact records over a multiplexed RPC channel. The protocol (proposal pending owner approval,
/// docs/STATUS.md, Phase 6) is <see cref="ProtocolName"/> version 1; method <see cref="GetMethod"/> takes a canonical peer
/// ID (UTF-8) and returns the encoded record, or error <see cref="NotFoundCode"/>. Fetched records are verified and checked
/// to belong to the requested peer before they are stored.
/// </summary>
public static class ContactRecordExchange
{
    /// <summary>The Protomux protocol name.</summary>
    public const string ProtocolName = "it.network/contact-record";

    /// <summary>The RPC method.</summary>
    public const string GetMethod = "get";

    /// <summary>Error code: no record is served for the requested peer.</summary>
    public const uint NotFoundCode = (uint)RpcErrorCode.Application;

    /// <summary>The versioned protocol descriptor (version 1, no extensions).</summary>
    public static ProtocolDescriptor Descriptor { get; } = new(ProtocolName, 1, 1);

    /// <summary>
    /// Registers the <see cref="GetMethod"/> handler. <paramref name="provider"/> decides which records are served (for
    /// example only this node's own record); return null for not found.
    /// </summary>
    public static void AddServer(RpcChannel rpc, Func<PeerId, ContactRecord?> provider)
    {
        ArgumentNullException.ThrowIfNull(rpc);
        ArgumentNullException.ThrowIfNull(provider);
        rpc.Register(GetMethod, (payload, _) =>
        {
            if (payload.Length > PeerId.MaxLength)
            {
                throw new RpcException((uint)RpcErrorCode.InvalidRequest, "Invalid peer ID.");
            }

            string text;
            try
            {
                text = MessageSerializers.Utf8.Deserialize(payload);
            }
            catch (FormatException)
            {
                throw new RpcException((uint)RpcErrorCode.InvalidRequest, "Invalid peer ID.");
            }

            if (!PeerId.TryParse(text, out var peer))
            {
                throw new RpcException((uint)RpcErrorCode.InvalidRequest, "Invalid peer ID.");
            }

            var record = provider(peer) ?? throw new RpcException(NotFoundCode, "No contact record.");
            return ValueTask.FromResult<ReadOnlyMemory<byte>>(record.Encode());
        });
    }

    /// <summary>Fetches <paramref name="peer"/>'s record and adds it to <paramref name="store"/>.</summary>
    /// <returns>
    /// The store result, <see cref="ContactRecordAddResult.Invalid"/> if the record is malformed, its signature does not
    /// verify or it belongs to another peer, or null if the peer serves no record for <paramref name="peer"/>.
    /// </returns>
    public static async Task<ContactRecordAddResult?> FetchAsync(RpcChannel rpc, PeerId peer, ContactRecordStore store, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(rpc);
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(store);
        ReadOnlyMemory<byte> response;
        try
        {
            response = await rpc.InvokeAsync(GetMethod, System.Text.Encoding.UTF8.GetBytes(peer.ToString()), cancellationToken).ConfigureAwait(false);
        }
        catch (RpcException ex) when (ex.Remote && ex.Code == NotFoundCode)
        {
            return null;
        }

        ContactRecord record;
        try
        {
            record = ContactRecord.Decode(response.Span);
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException)
        {
            return ContactRecordAddResult.Invalid;
        }

        return record.PeerId.Equals(peer) ? store.Add(record) : ContactRecordAddResult.Invalid;
    }
}
