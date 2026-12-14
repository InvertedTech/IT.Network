using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using IT.Cryptography;

namespace IT.Identity;

/// <summary>
/// Canonical peer identifier <c>it1:&lt;suite&gt;:&lt;fingerprint&gt;</c>: lowercase ASCII, the suite identifier from
/// an <see cref="IdentitySuiteRegistry"/>, and the identity fingerprint in RFC 4648 base32 without padding.
/// A 512-bit fingerprint is 103 characters. Parsing is strict: only the canonical form is accepted.
/// </summary>
/// <remarks>The fingerprint encoding behind this ID is a proposal and not yet frozen (see <see cref="IdentitySuite"/>).</remarks>
public sealed class PeerId : IEquatable<PeerId>
{
    /// <summary>Version prefix.</summary>
    public const string Prefix = "it1:";

    /// <summary>Upper bound on accepted input length, checked before any parsing work.</summary>
    public const int MaxLength = 256;

    private readonly byte[] _fingerprint;
    private readonly string _text;

    private PeerId(IdentitySuite suite, byte[] fingerprint)
    {
        Suite = suite;
        _fingerprint = fingerprint;
        _text = string.Concat(Prefix, suite.Id, ":", Base32.Encode(fingerprint));
    }

    /// <summary>Identity suite of the key this ID names.</summary>
    public IdentitySuite Suite { get; }

    /// <summary>Identity fingerprint bytes.</summary>
    public ReadOnlySpan<byte> Fingerprint => _fingerprint;

    /// <summary>Creates the peer ID of an encoded identity public key.</summary>
    /// <exception cref="CryptographicException">The public key has the wrong length for <paramref name="suite"/>.</exception>
    public static PeerId FromPublicKey(IdentitySuite suite, ReadOnlySpan<byte> publicKey)
    {
        ArgumentNullException.ThrowIfNull(suite);
        return new PeerId(suite, suite.ComputeFingerprint(publicKey));
    }

    /// <summary>Parses a canonical peer ID whose suite is in <paramref name="registry"/> (default: <see cref="IdentitySuiteRegistry.Default"/>).</summary>
    /// <exception cref="FormatException">The text is not a canonical peer ID of a registered suite.</exception>
    public static PeerId Parse(string text, IdentitySuiteRegistry? registry = null)
    {
        ArgumentNullException.ThrowIfNull(text);
        return TryParse(text, registry, out var id) ? id : throw new FormatException("Not a canonical peer ID of a registered identity suite.");
    }

    /// <summary>Parses a canonical peer ID using <see cref="IdentitySuiteRegistry.Default"/>.</summary>
    public static bool TryParse([NotNullWhen(true)] string? text, [NotNullWhen(true)] out PeerId? id) => TryParse(text, null, out id);

    /// <summary>Parses a canonical peer ID whose suite is in <paramref name="registry"/> (default: <see cref="IdentitySuiteRegistry.Default"/>).</summary>
    public static bool TryParse([NotNullWhen(true)] string? text, IdentitySuiteRegistry? registry, [NotNullWhen(true)] out PeerId? id)
    {
        id = null;
        if (text is null || text.Length > MaxLength || !text.StartsWith(Prefix, StringComparison.Ordinal))
        {
            return false;
        }

        var rest = text.AsSpan(Prefix.Length);
        var separator = rest.IndexOf(':');
        if (separator < 0 || !IdentitySuite.IsValidId(rest[..separator]))
        {
            return false;
        }

        if (!(registry ?? IdentitySuiteRegistry.Default).TryGet(rest[..separator].ToString(), out var suite))
        {
            return false;
        }

        var fingerprint = new byte[suite.FingerprintSize];
        if (!Base32.TryDecode(rest[(separator + 1)..], fingerprint))
        {
            return false;
        }

        id = new PeerId(suite, fingerprint);
        return true;
    }

    /// <summary>Returns whether <paramref name="publicKey"/> is the identity key this ID names.</summary>
    public bool Matches(ReadOnlySpan<byte> publicKey) =>
        publicKey.Length == Suite.PublicKeySize && CryptographicOperations.FixedTimeEquals(Suite.ComputeFingerprint(publicKey), _fingerprint);

    /// <inheritdoc />
    public bool Equals(PeerId? other) => other is not null && string.Equals(_text, other._text, StringComparison.Ordinal);

    /// <inheritdoc />
    public override bool Equals(object? obj) => Equals(obj as PeerId);

    /// <inheritdoc />
    public override int GetHashCode() => StringComparer.Ordinal.GetHashCode(_text);

    /// <summary>The canonical text form.</summary>
    public override string ToString() => _text;
}
