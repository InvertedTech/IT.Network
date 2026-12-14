using System.Reflection;
using System.Security.Cryptography;
using IT.Cryptography;

namespace IT.Identity.Tests;

public sealed class DelegationTests
{
    private static readonly DateTimeOffset Issued = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);
    private static readonly DateTimeOffset Expires = Issued.AddDays(30);

    [Fact]
    public void Identity_keys_are_deterministic_from_their_seed_and_expose_no_signing_api()
    {
        using var key = IdentityKey.Generate();
        var seed = key.ExportSeed();
        using var restored = IdentityKey.FromSeed(IdentitySuite.MLDsa87Sha512, seed);
        Assert.Equal(key.PeerId, restored.PeerId);
        Assert.Equal(key.PublicKey, restored.PublicKey);
        Assert.True(key.PeerId.Matches(key.PublicKey.Key));

        restored.Dispose();
        Assert.Throws<ObjectDisposedException>(() => restored.ExportSeed());
        Assert.Throws<CryptographicException>(() => IdentityKey.FromSeed(IdentitySuite.MLDsa87Sha512, seed.AsSpan(1)));

        var publicMethods = typeof(IdentityKey).GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static);
        Assert.DoesNotContain(publicMethods, m => m.Name.Contains("Sign", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Tls_signing_accepts_only_certificate_verify_inputs_and_uses_the_empty_context()
    {
        using var key = IdentityKey.Generate();
        var hash = RandomNumberGenerator.GetBytes(48);
        byte[] Content(string label, int hashLength = 48, byte pad = 0x20) =>
            [.. Enumerable.Repeat(pad, 64), .. System.Text.Encoding.ASCII.GetBytes(label), 0, .. hash.AsSpan(0, Math.Min(hashLength, 48)), .. new byte[Math.Max(0, hashLength - 48)]];

        var valid = Content("TLS 1.3, client CertificateVerify");
        var signature = key.SignTls13CertificateVerify(valid);
        Assert.True(CryptoProviderSet.Default.MLDsa87.Verify(key.PublicKey.Key, valid, [], signature));
        Assert.False(CryptoProviderSet.Default.MLDsa87.Verify(key.PublicKey.Key, valid, "IT.Network device delegation v1"u8, signature));
        _ = key.SignTls13CertificateVerify(Content("TLS 1.3, server CertificateVerify", 32));
        _ = key.SignTls13CertificateVerify(Content("TLS 1.3, server CertificateVerify", 64));

        Assert.Throws<ArgumentException>(() => key.SignTls13CertificateVerify(Content("TLS 1.3, other  CertificateVerify")));
        Assert.Throws<ArgumentException>(() => key.SignTls13CertificateVerify(Content("TLS 1.3, client CertificateVerify", 47)));
        Assert.Throws<ArgumentException>(() => key.SignTls13CertificateVerify(Content("TLS 1.3, client CertificateVerify", pad: 0x21)));
        Assert.Throws<ArgumentException>(() => key.SignTls13CertificateVerify([0x30, 0x82, 0x01, 0x00]));
    }

    [Fact]
    public void Delegation_round_trips_and_verifies_across_providers()
    {
        var platformFirst = CryptoProviderSet.Default;
        var managedOnly = new CryptoProviderSet([ManagedCryptoProvider.Instance]);
        using var primary = IdentityKey.Generate(platformFirst);
        using var device = IdentityKey.Generate(managedOnly);

        var delegation = DeviceDelegation.Create(primary, device.PublicKey, Issued.AddMilliseconds(999), Expires);
        Assert.Equal(Issued, delegation.IssuedAt);
        var encoded = delegation.Encode();

        foreach (var crypto in new[] { platformFirst, managedOnly })
        {
            var decoded = DeviceDelegation.Decode(encoded, crypto: crypto);
            Assert.Equal(primary.PublicKey, decoded.Primary);
            Assert.Equal(device.PublicKey, decoded.Device);
            Assert.Equal(delegation.DelegationId.ToArray(), decoded.DelegationId.ToArray());
            Assert.Equal(Issued, decoded.IssuedAt);
            Assert.Equal(Expires, decoded.ExpiresAt);
            Assert.Equal(encoded, decoded.Encode());
        }

        var open = DeviceDelegation.Create(primary, device.PublicKey, Issued, null);
        Assert.Null(DeviceDelegation.Decode(open.Encode()).ExpiresAt);
        Assert.NotEqual(delegation.DelegationId.ToArray(), open.DelegationId.ToArray());
    }

    [Fact]
    public void Validity_period_is_enforced()
    {
        using var primary = IdentityKey.Generate();
        using var device = IdentityKey.Generate();
        var delegation = DeviceDelegation.Create(primary, device.PublicKey, Issued, Expires);
        Assert.Equal(DelegationStatus.NotYetValid, delegation.Check(Issued.AddSeconds(-1)));
        Assert.Equal(DelegationStatus.Valid, delegation.Check(Issued));
        Assert.Equal(DelegationStatus.Valid, delegation.Check(Expires.AddSeconds(-1)));
        Assert.Equal(DelegationStatus.Expired, delegation.Check(Expires));
        Assert.Equal(DelegationStatus.Valid, DeviceDelegation.Create(primary, device.PublicKey, Issued, null).Check(DateTimeOffset.MaxValue));

        Assert.Throws<ArgumentException>(() => DeviceDelegation.Create(primary, device.PublicKey, Issued, Issued));
        Assert.Throws<ArgumentException>(() => DeviceDelegation.Create(primary, primary.PublicKey, Issued, Expires));
    }

    [Fact]
    public void Devices_are_individually_revocable_by_their_primary_only()
    {
        using var primary = IdentityKey.Generate();
        using var other = IdentityKey.Generate();
        using var laptop = IdentityKey.Generate();
        using var phone = IdentityKey.Generate();
        var laptopDelegation = DeviceDelegation.Create(primary, laptop.PublicKey, Issued, Expires);
        var phoneDelegation = DeviceDelegation.Create(primary, phone.PublicKey, Issued, Expires);

        var revocation = DeviceRevocation.Decode(DeviceRevocation.Create(primary, laptopDelegation, Issued.AddDays(1)).Encode());
        Assert.Equal(primary.PublicKey, revocation.Primary);
        Assert.Equal(laptop.PublicKey, revocation.Device);
        Assert.Equal(Issued.AddDays(1), revocation.RevokedAt);
        Assert.Equal(DelegationStatus.Revoked, laptopDelegation.Check(Issued.AddHours(1), [revocation]));
        Assert.Equal(DelegationStatus.Valid, phoneDelegation.Check(Issued.AddHours(1), [revocation]));

        var encodedRevocation = revocation.Encode();
        foreach (var index in new[] { 0, 8, 9, 10, 40, 2700, encodedRevocation.Length / 2, encodedRevocation.Length - 1 })
        {
            var tampered = (byte[])encodedRevocation.Clone();
            tampered[index] ^= 0x01;
            var error = Record.Exception(() => DeviceRevocation.Decode(tampered));
            Assert.True(error is FormatException or CryptographicException, $"offset {index}: {error?.GetType().Name ?? "accepted"}");
        }

        Assert.Throws<ArgumentException>(() => DeviceRevocation.Create(other, laptopDelegation, Issued));

        // A different primary that delegates to the same device and reuses the delegation ID cannot revoke the first.
        var otherDelegation = DeviceDelegation.Create(other, laptop.PublicKey, Issued, Expires);
        var otherRevocation = DeviceRevocation.Create(other, otherDelegation, Issued);
        Assert.False(otherRevocation.Revokes(laptopDelegation));
        Assert.Equal(DelegationStatus.Valid, laptopDelegation.Check(Issued.AddHours(1), [otherRevocation]));
    }

    [Fact]
    public void Tampered_and_malformed_delegations_are_rejected()
    {
        using var primary = IdentityKey.Generate();
        using var device = IdentityKey.Generate();
        var encoded = DeviceDelegation.Create(primary, device.PublicKey, Issued, Expires).Encode();

        // Header and length fields, then a stride across keys, timestamps and signature.
        var positions = Enumerable.Range(0, 64).Concat(Enumerable.Range(64, encoded.Length - 64).Where(i => i % 97 == 0)).Append(encoded.Length - 1);
        foreach (var index in positions)
        {
            var tampered = (byte[])encoded.Clone();
            tampered[index] ^= 0x01;
            AssertRejected(tampered);
        }

        for (var length = 0; length < encoded.Length; length += 211)
        {
            AssertRejected(encoded.AsSpan(0, length).ToArray());
        }

        AssertRejected([.. encoded, 0]);
        AssertRejected(new byte[RecordCodec.MaxRecordSize + 1]);

        static void AssertRejected(byte[] data)
        {
            var error = Record.Exception(() => DeviceDelegation.Decode(data));
            Assert.True(error is FormatException or CryptographicException, error?.GetType().Name ?? "accepted");
        }
    }

    [Fact]
    public void Signatures_are_bound_to_the_signer_and_signing_domain()
    {
        using var primary = IdentityKey.Generate();
        using var other = IdentityKey.Generate();
        using var device = IdentityKey.Generate();
        var encoded = DeviceDelegation.Create(primary, device.PublicKey, Issued, Expires).Encode();
        var signatureOffset = encoded.Length - IMLDsa87.SignatureSize;
        var body = encoded.AsSpan(0, signatureOffset - 2);

        // The same body signed by another key, and by the right key under the revocation domain, must both fail.
        foreach (var signature in new[] { other.Sign(SigningDomain.DeviceDelegation, body), primary.Sign(SigningDomain.DeviceRevocation, body) })
        {
            byte[] forged = [.. encoded[..signatureOffset], .. signature];
            Assert.Throws<CryptographicException>(() => DeviceDelegation.Decode(forged));
        }

        // Swapping the primary key for another one invalidates the signature.
        var swapped = (byte[])encoded.Clone();
        other.PublicKey.Key.CopyTo(swapped.AsSpan(8 + 1 + 1 + IdentitySuite.MLDsa87Sha512Id.Length + 2));
        Assert.Throws<CryptographicException>(() => DeviceDelegation.Decode(swapped));

        // A revocation is not a delegation and vice versa.
        var delegation = DeviceDelegation.Decode(encoded);
        var revocation = DeviceRevocation.Create(primary, delegation, Issued).Encode();
        Assert.Throws<FormatException>(() => DeviceDelegation.Decode(revocation));
        Assert.Throws<FormatException>(() => DeviceRevocation.Decode(encoded));
    }

    [Fact]
    public void Unregistered_suites_are_rejected()
    {
        using var primary = IdentityKey.Generate();
        using var device = IdentityKey.Generate();
        var encoded = DeviceDelegation.Create(primary, device.PublicKey, Issued, Expires).Encode();
        encoded[8 + 1 + 1] = (byte)'x';
        Assert.Throws<FormatException>(() => DeviceDelegation.Decode(encoded));
    }
}
