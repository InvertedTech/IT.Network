namespace IT.Identity;

/// <summary>
/// Signing domains for identity keys. Each domain is passed as the FIPS 204 ML-DSA context string, so a signature
/// made for one purpose never verifies for another. Identity keys sign only these internal structures; applications
/// must use separate content signing keys.
/// </summary>
internal static class SigningDomain
{
    public static ReadOnlySpan<byte> DeviceDelegation => "IT.Network device delegation v1"u8;

    public static ReadOnlySpan<byte> DeviceRevocation => "IT.Network device revocation v1"u8;
}
