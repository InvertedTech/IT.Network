using System.Buffers.Binary;
using System.Security.Cryptography;
using IT.Identity.Trust;

namespace IT.Network.Security;

/// <summary>
/// A single-use resumption ticket held by the initiator: a TLS 1.3 external pre-shared key (RFC 8446 section 4.2.11)
/// and its identity, issued by the responder over an established secure session (owner decision 2026-12-15, Phase 7).
/// Resuming with it runs a new TLS 1.3 handshake in <c>psk_dhe_ke</c> mode, so every resumed session still performs a
/// fresh hybrid <c>SecP384r1MLKEM1024</c> key exchange; the key only authenticates both sides in place of new ML-DSA-87
/// signatures. Early (zero-RTT) data is never sent. The key is secret; dispose the ticket to clear it.
/// </summary>
public sealed class ResumptionTicket : IDisposable
{
    /// <summary>Ticket encoding version. Version 1 is frozen (owner decision 2026-12-15); any layout change needs a new version.</summary>
    public const byte FormatVersion = 1;

    /// <summary>Length of the random ticket identity sent in the clear in the ClientHello.</summary>
    public const int IdentityLength = 32;

    /// <summary>Length of the random pre-shared key (the SHA-384 hash length).</summary>
    public const int KeyLength = 48;

    /// <summary>Length of an encoded ticket: version, identity, key and a 32-bit lifetime in seconds.</summary>
    public const int EncodedLength = 1 + IdentityLength + KeyLength + 4;

    private readonly byte[] _identity;
    private readonly byte[] _key;
    private int _state;

    private ResumptionTicket(AuthenticatedPeer issuer, byte[] identity, byte[] key, DateTimeOffset expiresAt)
    {
        Issuer = issuer;
        _identity = identity;
        _key = key;
        ExpiresAt = expiresAt;
    }

    /// <summary>The responder that issued the ticket, authenticated by the session the ticket arrived on.</summary>
    public AuthenticatedPeer Issuer { get; }

    /// <summary>When the ticket expires (receipt time plus the issuer's lifetime).</summary>
    public DateTimeOffset ExpiresAt { get; }

    /// <summary>True once the ticket was used for a resumption attempt or disposed.</summary>
    public bool IsConsumed => Volatile.Read(ref _state) != 0;

    /// <summary>
    /// Decodes a ticket received over <paramref name="session"/> from its responder. The expiry is computed from the
    /// local receipt time, so clocks need not agree.
    /// </summary>
    /// <exception cref="FormatException">The encoding is malformed or the lifetime is zero.</exception>
    /// <exception cref="ArgumentException">The session was not initiated by this side; only responders issue tickets.</exception>
    public static ResumptionTicket Decode(ReadOnlySpan<byte> encoded, SecureSession session, TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(session);
        if (!session.IsInitiator)
        {
            throw new ArgumentException("Only the initiator of a session holds resumption tickets.", nameof(session));
        }

        if (encoded.Length != EncodedLength || encoded[0] != FormatVersion)
        {
            throw new FormatException("The resumption ticket encoding is not valid.");
        }

        var lifetime = BinaryPrimitives.ReadUInt32LittleEndian(encoded[(1 + IdentityLength + KeyLength)..]);
        if (lifetime == 0)
        {
            throw new FormatException("The resumption ticket has no lifetime.");
        }

        var now = (timeProvider ?? TimeProvider.System).GetUtcNow();
        return new ResumptionTicket(
            session.Peer,
            encoded.Slice(1, IdentityLength).ToArray(),
            encoded.Slice(1 + IdentityLength, KeyLength).ToArray(),
            now + TimeSpan.FromSeconds(lifetime));
    }

    /// <summary>Clears the key. The ticket can no longer be used.</summary>
    public void Dispose()
    {
        Interlocked.Exchange(ref _state, 2);
        CryptographicOperations.ZeroMemory(_key);
    }

    /// <summary>Marks the ticket used and returns its identity and a copy of its key; fails if it was already used or expired.</summary>
    internal (byte[] Identity, byte[] Key) Consume(TimeProvider time)
    {
        if (Interlocked.CompareExchange(ref _state, 1, 0) != 0)
        {
            throw new SecureSessionException(SecureSessionError.ResumptionRejected, "The resumption ticket was already used.");
        }

        if (time.GetUtcNow() >= ExpiresAt)
        {
            CryptographicOperations.ZeroMemory(_key);
            throw new SecureSessionException(SecureSessionError.ResumptionRejected, "The resumption ticket has expired.");
        }

        var key = (byte[])_key.Clone();
        CryptographicOperations.ZeroMemory(_key);
        return (_identity, key);
    }
}

/// <summary>
/// The responder's store of issued resumption tickets. Each ticket is bound to the authenticated peer it was issued to
/// and to an application context (for example a logical session identifier), expires after <see cref="Lifetime"/>, and
/// is removed when it is presented, so it can never be accepted twice. Thread-safe. Pass it to
/// <see cref="SecureSessionOptions.ResumptionTickets"/> to accept resumptions.
/// </summary>
public sealed class ResumptionTicketStore
{
    /// <summary>Default ticket lifetime: 5 minutes (owner decision 2026-12-15).</summary>
    public static readonly TimeSpan DefaultLifetime = TimeSpan.FromMinutes(5);

    /// <summary>Largest accepted binding context.</summary>
    public const int MaxContextBytes = 256;

    private readonly Dictionary<string, Entry> _entries = new(StringComparer.Ordinal);
    private readonly Lock _sync = new();
    private readonly TimeProvider _time;

    /// <summary>Creates a store.</summary>
    /// <param name="lifetime">Ticket lifetime, from 1 second to 1 hour. Defaults to <see cref="DefaultLifetime"/>.</param>
    /// <param name="maxTickets">Most outstanding tickets; when full, the oldest ticket is evicted. Default 10,000.</param>
    /// <param name="timeProvider">Clock for expiry. Defaults to <see cref="TimeProvider.System"/>.</param>
    public ResumptionTicketStore(TimeSpan? lifetime = null, int maxTickets = 10_000, TimeProvider? timeProvider = null)
    {
        Lifetime = lifetime ?? DefaultLifetime;
        ArgumentOutOfRangeException.ThrowIfLessThan(Lifetime, TimeSpan.FromSeconds(1), nameof(lifetime));
        ArgumentOutOfRangeException.ThrowIfGreaterThan(Lifetime, TimeSpan.FromHours(1), nameof(lifetime));
        ArgumentOutOfRangeException.ThrowIfLessThan(maxTickets, 1);
        MaxTickets = maxTickets;
        _time = timeProvider ?? TimeProvider.System;
    }

    /// <summary>Ticket lifetime.</summary>
    public TimeSpan Lifetime { get; }

    /// <summary>Most outstanding tickets.</summary>
    public int MaxTickets { get; }

    /// <summary>Outstanding (issued, not yet presented) tickets, including expired ones not yet purged.</summary>
    public int Count
    {
        get
        {
            lock (_sync)
            {
                return _entries.Count;
            }
        }
    }

    /// <summary>
    /// Issues a ticket for the initiator of <paramref name="session"/> and returns its encoding, to be sent to that
    /// initiator over the same session (and nowhere else: the encoding contains the secret key).
    /// </summary>
    /// <param name="session">An established session where this side is the responder.</param>
    /// <param name="context">Binding context returned by <see cref="SecureSession.ResumptionContext"/> on the resumed session.</param>
    public byte[] Issue(SecureSession session, ReadOnlySpan<byte> context)
    {
        ArgumentNullException.ThrowIfNull(session);
        if (session.IsInitiator)
        {
            throw new ArgumentException("Only the responder of a session issues resumption tickets.", nameof(session));
        }

        if (context.Length > MaxContextBytes)
        {
            throw new ArgumentException($"The context exceeds {MaxContextBytes} bytes.", nameof(context));
        }

        var identity = RandomNumberGenerator.GetBytes(ResumptionTicket.IdentityLength);
        var key = RandomNumberGenerator.GetBytes(ResumptionTicket.KeyLength);
        var encoded = new byte[ResumptionTicket.EncodedLength];
        encoded[0] = ResumptionTicket.FormatVersion;
        identity.CopyTo(encoded, 1);
        key.CopyTo(encoded, 1 + ResumptionTicket.IdentityLength);
        BinaryPrimitives.WriteUInt32LittleEndian(encoded.AsSpan(1 + ResumptionTicket.IdentityLength + ResumptionTicket.KeyLength), (uint)Lifetime.TotalSeconds);

        var now = _time.GetUtcNow();
        lock (_sync)
        {
            PurgeLocked(now);
            if (_entries.Count >= MaxTickets)
            {
                var oldest = _entries.MinBy(e => e.Value.ExpiresAt).Key;
                Remove(oldest);
            }

            _entries[Convert.ToHexString(identity)] = new Entry(session.Peer, key, context.ToArray(), now + Lifetime);
        }

        return encoded;
    }

    /// <summary>Removes every outstanding ticket bound to <paramref name="context"/>, for example when a logical session ends.</summary>
    public int Revoke(ReadOnlySpan<byte> context)
    {
        lock (_sync)
        {
            var matches = new List<string>();
            foreach (var (k, e) in _entries)
            {
                if (context.SequenceEqual(e.Context))
                {
                    matches.Add(k);
                }
            }

            foreach (var k in matches)
            {
                Remove(k);
            }

            return matches.Count;
        }
    }

    /// <summary>
    /// Removes the ticket with <paramref name="identity"/> and returns it if it has not expired. A presented ticket is
    /// removed whether or not the handshake then succeeds.
    /// </summary>
    internal Entry? Redeem(ReadOnlySpan<byte> identity)
    {
        if (identity.Length != ResumptionTicket.IdentityLength)
        {
            return null;
        }

        var key = Convert.ToHexString(identity);
        lock (_sync)
        {
            if (!_entries.Remove(key, out var entry))
            {
                return null;
            }

            if (_time.GetUtcNow() >= entry.ExpiresAt)
            {
                CryptographicOperations.ZeroMemory(entry.Key);
                return null;
            }

            return entry;
        }
    }

    private void PurgeLocked(DateTimeOffset now)
    {
        List<string>? expired = null;
        foreach (var (k, e) in _entries)
        {
            if (now >= e.ExpiresAt)
            {
                (expired ??= []).Add(k);
            }
        }

        foreach (var k in expired ?? [])
        {
            Remove(k);
        }
    }

    private void Remove(string key)
    {
        if (_entries.Remove(key, out var entry))
        {
            CryptographicOperations.ZeroMemory(entry.Key);
        }
    }

    internal sealed record Entry(AuthenticatedPeer Peer, byte[] Key, byte[] Context, DateTimeOffset ExpiresAt);
}
