namespace IT.Identity;

/// <summary>
/// Signing domains for identity keys. Each domain is passed as the FIPS 204 ML-DSA context string, so a signature
/// made for one purpose never verifies for another. Identity keys sign only these internal structures; applications
/// must use separate content signing keys. TLS 1.3 CertificateVerify signatures use the empty context required by TLS
/// ML-DSA; every domain here is non-empty, so the two never overlap.
/// </summary>
internal static class SigningDomain
{
    public static ReadOnlySpan<byte> DeviceDelegation => "IT.Network device delegation v1"u8;

    public static ReadOnlySpan<byte> DeviceRevocation => "IT.Network device revocation v1"u8;

    public static ReadOnlySpan<byte> ContactRecord => "IT.Network contact record v1"u8;
}
