using System.Security.Cryptography;
using IT.Cryptography;

namespace IT.Identity.Tests;

public sealed class ContactRecordTests
{
    private static readonly DateTimeOffset Issued = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);
    private static readonly DateTimeOffset Expires = Issued.AddDays(1);
    private static readonly ContactAddress Dht = new("hyperdht", new byte[32]);
    private static readonly ContactAddress Other = new("tcp-test", "127.0.0.1:1"u8);

    [Fact]
    public void Record_round_trips_and_verifies_across_providers()
    {
        using var key = IdentityKey.Generate();
        var record = ContactRecord.Create(key, 7, [Dht, Other], Issued.AddMilliseconds(500), Expires);
        var encoded = record.Encode();

        foreach (var crypto in new[] { CryptoProviderSet.Default, new CryptoProviderSet([ManagedCryptoProvider.Instance]) })
        {
            var decoded = ContactRecord.Decode(encoded, crypto: crypto);
            Assert.Equal(key.PeerId, decoded.PeerId);
            Assert.Equal(7UL, decoded.Sequence);
            Assert.Equal(Issued, decoded.IssuedAt);
            Assert.Equal(Expires, decoded.ExpiresAt);
            Assert.Equal([Dht, Other], decoded.Addresses);
            Assert.Equal(encoded, decoded.Encode());
            Assert.True(decoded.ContentEquals(record));
        }
    }

    [Fact]
    public void Forged_tampered_and_foreign_domain_records_are_rejected()
    {
        using var key = IdentityKey.Generate();
        using var attacker = IdentityKey.Generate();
        var encoded = ContactRecord.Create(key, 1, [Dht], Issued, Expires).Encode();

        // Flip a byte inside the address: the signature no longer matches.
        var tampered = (byte[])encoded.Clone();
        var addressOffset = encoded.Length - 2 - 4627 - 1;
        tampered[addressOffset] ^= 1;
        Assert.Throws<CryptographicException>(() => ContactRecord.Decode(tampered));

        // Substitute the attacker's key but keep the original signature.
        var forgedBody = ContactRecord.Create(attacker, 1, [Dht], Issued, Expires).Encode();
        var forged = forgedBody[..^4627].Concat(encoded[^4627..]).ToArray();
        Assert.Throws<CryptographicException>(() => ContactRecord.Decode(forged));

        // A signature from another record type (device delegation) cannot be replayed as a contact record.
        Assert.Throws<FormatException>(() => ContactRecord.Decode(DeviceDelegation.Create(key, attacker.PublicKey, Issued, Expires).Encode()));
    }

    [Fact]
    public void Malformed_records_are_rejected()
    {
        using var key = IdentityKey.Generate();
        var encoded = ContactRecord.Create(key, 1, [Dht], Issued, Expires).Encode();
        Assert.Throws<FormatException>(() => ContactRecord.Decode(encoded.AsSpan(0, encoded.Length - 1)));
        Assert.Throws<FormatException>(() => ContactRecord.Decode([.. encoded, 0]));
        Assert.Throws<FormatException>(() => ContactRecord.Decode(new byte[RecordCodecMax + 1]));

        var badVersion = (byte[])encoded.Clone();
        badVersion[8] = 2;
        Assert.Throws<FormatException>(() => ContactRecord.Decode(badVersion));
    }

    [Fact]
    public void Creation_enforces_addresses_and_lifetime()
    {
        using var key = IdentityKey.Generate();
        Assert.Throws<ArgumentException>(() => ContactRecord.Create(key, 1, [], Issued, Expires));
        Assert.Throws<ArgumentException>(() => ContactRecord.Create(key, 1, [Dht, new ContactAddress("hyperdht", new byte[32])], Issued, Expires));
        Assert.Throws<ArgumentException>(() => ContactRecord.Create(key, 1, Enumerable.Range(0, 17).Select(i => new ContactAddress("x", [(byte)i])), Issued, Expires));
        Assert.Throws<ArgumentException>(() => ContactRecord.Create(key, 1, [Dht], Issued, Issued));
        Assert.Throws<ArgumentException>(() => ContactRecord.Create(key, 1, [Dht], Issued, Issued + ContactRecord.MaxLifetime + TimeSpan.FromSeconds(1)));
        Assert.Throws<ArgumentException>(() => new ContactAddress("HyperDHT", new byte[1]));
        Assert.Throws<ArgumentException>(() => new ContactAddress("x", []));
    }

    [Fact]
    public void Check_reports_validity_period()
    {
        using var key = IdentityKey.Generate();
        var record = ContactRecord.Create(key, 1, [Dht], Issued, Expires);
        Assert.Equal(ContactRecordStatus.NotYetValid, record.Check(Issued.AddSeconds(-10)));
        Assert.Equal(ContactRecordStatus.Valid, record.Check(Issued.AddSeconds(-10), TimeSpan.FromMinutes(1)));
        Assert.Equal(ContactRecordStatus.Valid, record.Check(Issued));
        Assert.Equal(ContactRecordStatus.Expired, record.Check(Expires));
    }

    private const int RecordCodecMax = 16 * 1024;
}
