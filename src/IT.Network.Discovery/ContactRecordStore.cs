using System.Security.Cryptography;
using IT.Identity;
using IT.Network.Abstractions;

namespace IT.Network.Discovery;

/// <summary>Outcome of <see cref="ContactRecordStore.Add(ContactRecord)"/>.</summary>
public enum ContactRecordAddResult
{
    /// <summary>Stored as the first record for its identity.</summary>
    Added,

    /// <summary>Replaced an older record (lower sequence) for the same identity.</summary>
    Updated,

    /// <summary>Identical to the stored record; nothing changed.</summary>
    Duplicate,

    /// <summary>Rejected: its sequence is lower than one already seen for the identity (rollback).</summary>
    Stale,

    /// <summary>Rejected: same sequence as the stored record but different content (equivocation by the publisher).</summary>
    Conflict,

    /// <summary>Rejected: expired.</summary>
    Expired,

    /// <summary>Rejected: issued in the future beyond the allowed clock skew.</summary>
    NotYetValid,

    /// <summary>Rejected by the identity filter.</summary>
    Rejected,

    /// <summary>Rejected: malformed or the signature does not verify (only from <see cref="ContactRecordStore.Add(ReadOnlySpan{byte})"/>).</summary>
    Invalid,
}

/// <summary>Options for <see cref="ContactRecordStore"/>.</summary>
public sealed record ContactRecordStoreOptions
{
    /// <summary>Default options.</summary>
    public static ContactRecordStoreOptions Default { get; } = new();

    /// <summary>Maximum stored records. When full, expired records are pruned and then the record expiring soonest is evicted.</summary>
    public int MaxRecords { get; init; } = 4096;

    /// <summary>
    /// Maximum identities whose highest sequence is remembered for rollback protection, including identities whose record
    /// was evicted or expired. The least recently updated entries are forgotten first. Must be at least <see cref="MaxRecords"/>.
    /// </summary>
    public int MaxSequenceEntries { get; init; } = 16384;

    /// <summary>Tolerated clock difference for records issued slightly in the future.</summary>
    public TimeSpan ClockSkew { get; init; } = TimeSpan.FromMinutes(5);

    /// <summary>Optional filter: identities for which it returns false are not stored (for example a block list).</summary>
    public Func<IdentityPublicKey, bool>? IdentityFilter { get; init; }

    internal void Validate()
    {
        if (MaxRecords < 1 || MaxSequenceEntries < MaxRecords || ClockSkew < TimeSpan.Zero || ClockSkew > TimeSpan.FromHours(1))
        {
            throw new ArgumentOutOfRangeException(nameof(ContactRecordStoreOptions), "Invalid contact record store options.");
        }
    }
}

/// <summary>
/// A bounded, thread-safe local cache of verified contact records: the direct contact exchange and local cache resolver.
/// Records reach it out of band (QR code, file, an existing session) and are only stored if their signature verifies,
/// they are within their validity period and their sequence does not roll back. Storing a record does not make its
/// identity trusted.
/// </summary>
public sealed class ContactRecordStore : IPeerResolver
{
    private readonly Lock _gate = new();
    private readonly Dictionary<PeerId, ContactRecord> _records = [];
    private readonly Dictionary<PeerId, (ulong Sequence, long Touched)> _sequences = [];
    private readonly ContactRecordStoreOptions _options;
    private readonly TimeProvider _time;
    private long _clock;

    /// <summary>Creates a store.</summary>
    public ContactRecordStore(ContactRecordStoreOptions? options = null, TimeProvider? timeProvider = null)
    {
        _options = options ?? ContactRecordStoreOptions.Default;
        _options.Validate();
        _time = timeProvider ?? TimeProvider.System;
    }

    /// <inheritdoc />
    public string Name => "contact-records";

    /// <summary>Number of stored records, including any that expired since the last prune.</summary>
    public int Count
    {
        get
        {
            lock (_gate)
            {
                return _records.Count;
            }
        }
    }

    /// <summary>Decodes, verifies and stores an encoded record.</summary>
    public ContactRecordAddResult Add(ReadOnlySpan<byte> encoded)
    {
        ContactRecord record;
        try
        {
            record = ContactRecord.Decode(encoded);
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException)
        {
            return ContactRecordAddResult.Invalid;
        }

        return Add(record);
    }

    /// <summary>Stores a verified record if it is valid now and does not roll back the identity's sequence.</summary>
    public ContactRecordAddResult Add(ContactRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        var now = _time.GetUtcNow();
        switch (record.Check(now, _options.ClockSkew))
        {
            case ContactRecordStatus.Expired:
                return ContactRecordAddResult.Expired;
            case ContactRecordStatus.NotYetValid:
                return ContactRecordAddResult.NotYetValid;
        }

        if (_options.IdentityFilter is { } filter && !filter(record.Identity))
        {
            return ContactRecordAddResult.Rejected;
        }

        lock (_gate)
        {
            var peer = record.PeerId;
            if (_sequences.TryGetValue(peer, out var known) && record.Sequence < known.Sequence)
            {
                return ContactRecordAddResult.Stale;
            }

            var updated = false;
            if (_records.TryGetValue(peer, out var existing))
            {
                if (record.Sequence == existing.Sequence)
                {
                    return record.ContentEquals(existing) ? ContactRecordAddResult.Duplicate : ContactRecordAddResult.Conflict;
                }

                updated = true;
            }
            else if (_sequences.TryGetValue(peer, out known) && record.Sequence == known.Sequence)
            {
                // The record with this sequence was evicted or expired; its content is unknown, so a same-sequence record
                // cannot be told apart from equivocation. Require a newer sequence.
                return ContactRecordAddResult.Stale;
            }

            if (!updated && _records.Count >= _options.MaxRecords)
            {
                Evict(now);
            }

            _records[peer] = record;
            Remember(peer, record.Sequence);
            return updated ? ContactRecordAddResult.Updated : ContactRecordAddResult.Added;
        }
    }

    /// <summary>Returns the stored record for <paramref name="peer"/> if it is still valid.</summary>
    public bool TryGet(PeerId peer, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out ContactRecord? record)
    {
        ArgumentNullException.ThrowIfNull(peer);
        lock (_gate)
        {
            if (_records.TryGetValue(peer, out record))
            {
                if (record.Check(_time.GetUtcNow(), _options.ClockSkew) == ContactRecordStatus.Valid)
                {
                    return true;
                }

                _records.Remove(peer);
            }
        }

        record = null;
        return false;
    }

    /// <summary>Removes the record for <paramref name="peer"/>. Its sequence is still remembered for rollback protection.</summary>
    public bool Remove(PeerId peer)
    {
        ArgumentNullException.ThrowIfNull(peer);
        lock (_gate)
        {
            return _records.Remove(peer);
        }
    }

    /// <summary>Removes expired records and returns how many were removed.</summary>
    public int PruneExpired()
    {
        var now = _time.GetUtcNow();
        lock (_gate)
        {
            return PruneExpired(now);
        }
    }

    /// <summary>Returns candidates from the stored record for <paramref name="peer"/>, in publisher order.</summary>
    public Task<IReadOnlyList<PeerCandidate>> ResolveAsync(PeerId peer, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!TryGet(peer, out var record))
        {
            return Task.FromResult<IReadOnlyList<PeerCandidate>>([]);
        }

        IReadOnlyList<PeerCandidate> candidates =
            [.. record.Addresses.Select(a => new PeerCandidate(record.PeerId, new TransportAddress(a.Scheme, a.Value.Span), Name, record))];
        return Task.FromResult(candidates);
    }

    private int PruneExpired(DateTimeOffset now)
    {
        var expired = _records.Where(p => p.Value.Check(now, _options.ClockSkew) == ContactRecordStatus.Expired).Select(p => p.Key).ToList();
        foreach (var peer in expired)
        {
            _records.Remove(peer);
        }

        return expired.Count;
    }

    private void Evict(DateTimeOffset now)
    {
        if (PruneExpired(now) == 0)
        {
            var soonest = _records.MinBy(p => p.Value.ExpiresAt).Key;
            _records.Remove(soonest);
        }
    }

    private void Remember(PeerId peer, ulong sequence)
    {
        _sequences[peer] = (sequence, ++_clock);
        if (_sequences.Count > _options.MaxSequenceEntries)
        {
            // Forget the least recently updated identity that has no stored record.
            var oldest = _sequences.Where(p => !_records.ContainsKey(p.Key)).MinBy(p => p.Value.Touched).Key;
            _sequences.Remove(oldest);
        }
    }
}
