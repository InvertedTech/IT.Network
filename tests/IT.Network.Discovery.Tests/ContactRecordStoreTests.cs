using IT.Identity;
using IT.Network.Abstractions;

namespace IT.Network.Discovery.Tests;

internal sealed class ManualClock(DateTimeOffset now) : TimeProvider
{
    public DateTimeOffset Now { get; set; } = now;

    public override DateTimeOffset GetUtcNow() => Now;
}

public sealed class ContactRecordStoreTests
{
    private static readonly DateTimeOffset T0 = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);
    private static readonly ContactAddress A = new("hyperdht", Enumerable.Repeat((byte)1, 32).ToArray());
    private static readonly ContactAddress B = new("hyperdht", Enumerable.Repeat((byte)2, 32).ToArray());

    private static ContactRecord Record(IdentityKey key, ulong seq, params ContactAddress[] addresses) =>
        ContactRecord.Create(key, seq, addresses, T0, T0.AddDays(1));

    [Fact]
    public async Task Valid_record_is_stored_and_resolves_in_publisher_order()
    {
        using var key = IdentityKey.Generate();
        var store = new ContactRecordStore(timeProvider: new ManualClock(T0));
        Assert.Equal(ContactRecordAddResult.Added, store.Add(Record(key, 1, B, A).Encode()));

        var candidates = await store.ResolveAsync(key.PeerId, TestContext.Current.CancellationToken);
        Assert.Equal([new TransportAddress(B.Scheme, B.Value.Span), new TransportAddress(A.Scheme, A.Value.Span)], candidates.Select(c => c.Address));
        Assert.All(candidates, c => Assert.Equal(key.PeerId, c.Peer));
        Assert.All(candidates, c => Assert.NotNull(c.Record));
    }

    [Fact]
    public void Sequence_rules_reject_rollback_and_equivocation()
    {
        using var key = IdentityKey.Generate();
        var store = new ContactRecordStore(timeProvider: new ManualClock(T0));
        var first = Record(key, 5, A);
        Assert.Equal(ContactRecordAddResult.Added, store.Add(first));
        Assert.Equal(ContactRecordAddResult.Duplicate, store.Add(first.Encode()));
        Assert.Equal(ContactRecordAddResult.Conflict, store.Add(Record(key, 5, B)));
        Assert.Equal(ContactRecordAddResult.Stale, store.Add(Record(key, 4, B)));
        Assert.Equal(ContactRecordAddResult.Updated, store.Add(Record(key, 6, B)));
        Assert.True(store.TryGet(key.PeerId, out var current));
        Assert.Equal(6UL, current.Sequence);

        // Removing the record keeps the high-water mark: neither an old nor a same-sequence record can come back.
        Assert.True(store.Remove(key.PeerId));
        Assert.Equal(ContactRecordAddResult.Stale, store.Add(first));
        Assert.Equal(ContactRecordAddResult.Stale, store.Add(Record(key, 6, A)));
        Assert.Equal(ContactRecordAddResult.Added, store.Add(Record(key, 7, A)));
    }

    [Fact]
    public void Forged_and_malformed_records_are_invalid()
    {
        using var key = IdentityKey.Generate();
        var store = new ContactRecordStore(timeProvider: new ManualClock(T0));
        var encoded = Record(key, 1, A).Encode();
        var tampered = (byte[])encoded.Clone();
        tampered[^10] ^= 1;
        Assert.Equal(ContactRecordAddResult.Invalid, store.Add(tampered));
        Assert.Equal(ContactRecordAddResult.Invalid, store.Add(encoded.AsSpan(0, 40)));
        Assert.Equal(ContactRecordAddResult.Invalid, store.Add(ReadOnlySpan<byte>.Empty));
        Assert.Equal(0, store.Count);
    }

    [Fact]
    public void Validity_period_is_enforced_with_clock_skew()
    {
        using var key = IdentityKey.Generate();
        var clock = new ManualClock(T0.AddMinutes(-10));
        var store = new ContactRecordStore(new ContactRecordStoreOptions { ClockSkew = TimeSpan.FromMinutes(5) }, clock);
        var record = Record(key, 1, A);
        Assert.Equal(ContactRecordAddResult.NotYetValid, store.Add(record));

        clock.Now = T0.AddMinutes(-4);
        Assert.Equal(ContactRecordAddResult.Added, store.Add(record));

        clock.Now = T0.AddDays(1).AddMinutes(6);
        Assert.False(store.TryGet(key.PeerId, out _));
        Assert.Equal(ContactRecordAddResult.Expired, store.Add(Record(key, 2, A)));
    }

    [Fact]
    public void Expired_records_are_pruned()
    {
        using var key = IdentityKey.Generate();
        using var other = IdentityKey.Generate();
        var clock = new ManualClock(T0);
        var store = new ContactRecordStore(timeProvider: clock);
        store.Add(Record(key, 1, A));
        store.Add(ContactRecord.Create(other, 1, [A], T0, T0.AddDays(3)));
        clock.Now = T0.AddDays(2);
        Assert.Equal(1, store.PruneExpired());
        Assert.Equal(1, store.Count);
    }

    [Fact]
    public void Identity_filter_rejects_records()
    {
        using var key = IdentityKey.Generate();
        var store = new ContactRecordStore(new ContactRecordStoreOptions { IdentityFilter = _ => false }, new ManualClock(T0));
        Assert.Equal(ContactRecordAddResult.Rejected, store.Add(Record(key, 1, A)));
        Assert.Equal(0, store.Count);
    }

    [Fact]
    public void Store_is_bounded_and_remembers_sequences_of_evicted_records()
    {
        var keys = Enumerable.Range(0, 3).Select(_ => IdentityKey.Generate()).ToArray();
        try
        {
            var store = new ContactRecordStore(new ContactRecordStoreOptions { MaxRecords = 2, MaxSequenceEntries = 8 }, new ManualClock(T0));
            foreach (var key in keys)
            {
                Assert.Equal(ContactRecordAddResult.Added, store.Add(Record(key, 3, A)));
            }

            Assert.Equal(2, store.Count);
            var evicted = keys.Single(k => !store.TryGet(k.PeerId, out _));
            Assert.Equal(ContactRecordAddResult.Stale, store.Add(Record(evicted, 2, A)));
            Assert.Equal(ContactRecordAddResult.Stale, store.Add(Record(evicted, 3, B)));
        }
        finally
        {
            foreach (var key in keys)
            {
                key.Dispose();
            }
        }
    }

    [Fact]
    public void Invalid_options_are_rejected()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new ContactRecordStore(new ContactRecordStoreOptions { MaxRecords = 0 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new ContactRecordStore(new ContactRecordStoreOptions { MaxRecords = 10, MaxSequenceEntries = 5 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new ContactRecordStore(new ContactRecordStoreOptions { ClockSkew = TimeSpan.FromHours(2) }));
    }
}
