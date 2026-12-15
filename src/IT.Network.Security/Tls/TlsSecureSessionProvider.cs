using IT.Identity;
using System.Security.Cryptography;
using IT.Identity.Trust;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;

namespace IT.Network.Security.Tls;

/// <summary>
/// Secure sessions over TLS 1.3 using the BouncyCastle implementation, restricted to hybrid
/// <c>SecP384r1MLKEM1024</c> key exchange, mutual ML-DSA-87 authentication pinned to peer IDs and
/// <c>TLS_AES_256_GCM_SHA384</c>. Early data is disabled. Resumption uses single-use tickets issued over an established
/// session and presented as TLS 1.3 external PSKs in <c>psk_dhe_ke</c> mode, so the hybrid key exchange always runs (see
/// <see cref="ResumptionTicket"/>). See docs/evidence/phase4-protocol-selection.md.
/// </summary>
public sealed class TlsSecureSessionProvider : ISecureSessionProvider
{
    private readonly SemaphoreSlim _handshakeSlots;
    private readonly HandshakeAdmission _admission;
    private readonly TimeProvider _time;

    /// <summary>Creates a provider.</summary>
    /// <param name="limits">Handshake concurrency, inbound rate and endpoint blocking limits. Defaults to <see cref="HandshakeLimits.Default"/>.</param>
    /// <param name="timeProvider">Clock for rate limits, blocks and rekey intervals. Defaults to <see cref="TimeProvider.System"/>.</param>
    public TlsSecureSessionProvider(HandshakeLimits? limits = null, TimeProvider? timeProvider = null)
    {
        Limits = limits ?? HandshakeLimits.Default;
        Limits.Validate();
        _time = timeProvider ?? TimeProvider.System;
        _handshakeSlots = new SemaphoreSlim(Limits.MaxConcurrentHandshakes, Limits.MaxConcurrentHandshakes);
        _admission = new HandshakeAdmission(Limits, _time);
    }

    /// <inheritdoc />
    public string Name => TlsSuite.ProviderName;

    /// <summary>The handshake limits.</summary>
    public HandshakeLimits Limits { get; }

    /// <summary>Endpoints currently tracked for inbound rate limiting and blocking (diagnostics).</summary>
    public int TrackedEndpoints => _admission.TrackedEndpoints;

    /// <inheritdoc />
    public Task<SecureSession> ConnectAsync(Stream transport, IdentityKey localIdentity, PeerId expectedPeer, SecureSessionOptions? options = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(expectedPeer);
        return HandshakeAsync(transport, localIdentity, initiator: true, expectedPeer, options, cancellationToken);
    }

    /// <inheritdoc />
    public Task<SecureSession> ConnectToAnyPeerAsync(Stream transport, IdentityKey localIdentity, SecureSessionOptions? options = null, CancellationToken cancellationToken = default) =>
        HandshakeAsync(transport, localIdentity, initiator: true, null, options, cancellationToken);

    /// <inheritdoc />
    public Task<SecureSession> AcceptAsync(Stream transport, IdentityKey localIdentity, SecureSessionOptions? options = null, CancellationToken cancellationToken = default) =>
        HandshakeAsync(transport, localIdentity, initiator: false, null, options, cancellationToken);

    /// <inheritdoc />
    public async Task<SecureSession> ResumeAsync(Stream transport, IdentityKey localIdentity, ResumptionTicket ticket, SecureSessionOptions? options = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(transport);
        ArgumentNullException.ThrowIfNull(ticket);
        (byte[] Identity, byte[] Key) psk;
        try
        {
            psk = ticket.Consume(_time);
        }
        catch
        {
            await transport.DisposeAsync().ConfigureAwait(false);
            throw;
        }

        try
        {
            return await HandshakeAsync(transport, localIdentity, initiator: true, ticket.Issuer.PeerId, options, cancellationToken, psk, ticket.Issuer).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(psk.Key);
        }
    }

    private async Task<SecureSession> HandshakeAsync(
        Stream transport, IdentityKey localIdentity, bool initiator, PeerId? expectedPeer, SecureSessionOptions? options, CancellationToken cancellationToken,
        (byte[] Identity, byte[] Key)? psk = null, AuthenticatedPeer? ticketIssuer = null)
    {
        ArgumentNullException.ThrowIfNull(transport);
        ArgumentNullException.ThrowIfNull(localIdentity);
        options ??= SecureSessionOptions.Default;
        options.Validate();
        _ = localIdentity.PublicKey;

        // Rate limits and endpoint blocking apply to inbound handshakes, before any protocol processing.
        var inbound = !initiator;
        if (inbound && _admission.TryAdmit(options.RemoteEndpoint) is { } refusal)
        {
            await transport.DisposeAsync().ConfigureAwait(false);
            throw new SecureSessionException(refusal, refusal == SecureSessionError.EndpointBlocked
                ? "The remote endpoint is temporarily blocked."
                : "The inbound handshake rate limit was reached.");
        }

        if (!_handshakeSlots.Wait(0))
        {
            await transport.DisposeAsync().ConfigureAwait(false);
            throw new SecureSessionException(SecureSessionError.TooManyHandshakes, "The concurrent handshake limit was reached.");
        }

        using var timeout = new CancellationTokenSource(options.HandshakeTimeout);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeout.Token);
        TlsProtocol? protocol = null;
        IPqTlsPeer? peer = null;
        SecureSession? session = null;
        try
        {
            var crypto = new BcTlsCrypto(new SecureRandom());
            if (initiator)
            {
                var client = new PqTlsClient(crypto, localIdentity, expectedPeer, psk);
                var clientProtocol = new RekeyingClientProtocol();
                (protocol, peer) = (clientProtocol, client);
                clientProtocol.Connect(client);
            }
            else
            {
                var server = new PqTlsServer(crypto, localIdentity, options.ResumptionTickets);
                var serverProtocol = new RekeyingServerProtocol();
                (protocol, peer) = (serverProtocol, server);
                serverProtocol.Accept(server);
            }

            var buffer = new byte[TlsSecureSession.TransportBufferSize];
            var received = 0;
            await WriteOutputAsync(protocol, transport, buffer, linked.Token).ConfigureAwait(false);
            while (protocol.IsHandshaking)
            {
                var read = await transport.ReadAsync(buffer, linked.Token).ConfigureAwait(false);
                if (read == 0)
                {
                    throw new SecureSessionException(SecureSessionError.HandshakeFailed, "The transport closed during the handshake.");
                }

                received += read;
                if (received > options.MaxHandshakeBytes)
                {
                    throw new SecureSessionException(SecureSessionError.LimitExceeded, "The peer exceeded the handshake size limit.");
                }

                protocol.OfferInput(buffer, 0, read);
                await WriteOutputAsync(protocol, transport, buffer, linked.Token).ConfigureAwait(false);
            }

            if (psk is not null && !peer.Resumed)
            {
                throw new SecureSessionException(SecureSessionError.ResumptionRejected, "The responder did not accept the resumption ticket.");
            }

            var resumedPeer = psk is not null ? ticketIssuer : (peer as PqTlsServer)?.Ticket?.Peer;
            if (protocol.IsClosed || (resumedPeer is null && peer.PeerIdentity is null) || !TlsSuite.IsNegotiated(peer.Context.SecurityParameters))
            {
                throw new SecureSessionException(SecureSessionError.HandshakeFailed, "The negotiated parameters violate the session policy.");
            }

            // A resumed peer keeps the identity (and delegation) it authenticated with when the ticket was issued; the
            // trust provider is consulted again so a peer blocked since then cannot resume.
            var authenticated = resumedPeer ?? new AuthenticatedPeer(peer.PeerIdentity!, null, options.ContactName);
            var trust = await options.TrustProvider.EvaluateAndCommitAsync(authenticated, linked.Token).ConfigureAwait(false);
            if (trust.Level == TrustLevel.Rejected)
            {
                throw new SecureSessionException(SecureSessionError.PeerRejected, "The trust provider rejected the peer: " + trust.Reason);
            }

            var context = (peer as PqTlsServer)?.Ticket?.Context ?? [];
            session = new TlsSecureSession(protocol, transport, authenticated, trust, initiator, options, _time, resumed: peer.Resumed, context);
            return session;
        }
        catch (OperationCanceledException) when (timeout.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
        {
            throw new SecureSessionException(SecureSessionError.HandshakeTimeout, "The handshake timed out.");
        }
        catch (TlsFatalAlertReceived ex)
        {
            throw new SecureSessionException(
                SecureSessionError.HandshakeFailed, $"The peer aborted the handshake ({AlertDescription.GetText(ex.AlertDescription)}).", ex);
        }
        catch (TlsFatalAlert ex) when (psk is not null && peer?.IdentityRejected == true)
        {
            throw new SecureSessionException(SecureSessionError.ResumptionRejected, "The responder did not accept the resumption ticket.", ex);
        }
        catch (TlsFatalAlert ex)
        {
            throw peer?.IdentityRejected == true
                ? new SecureSessionException(SecureSessionError.PeerIdentityMismatch, "The peer did not authenticate as an acceptable identity.", ex)
                : new SecureSessionException(SecureSessionError.HandshakeFailed, $"The handshake failed ({AlertDescription.GetText(ex.AlertDescription)}).", ex);
        }
        catch (Exception ex) when (ex is IOException and not SecureSessionException)
        {
            throw new SecureSessionException(SecureSessionError.HandshakeFailed, "The handshake failed.", ex);
        }
        finally
        {
            _handshakeSlots.Release();
            if ((peer as PqTlsServer)?.Ticket is { } redeemed)
            {
                CryptographicOperations.ZeroMemory(redeemed.Key);
            }

            // Cancellation by the caller is not the peer's fault, so it does not count toward a block.
            if (inbound && (session is not null || !cancellationToken.IsCancellationRequested))
            {
                _admission.Report(options.RemoteEndpoint, session is not null);
            }

            if (session is null)
            {
                await AbortAsync(protocol, transport).ConfigureAwait(false);
            }
        }
    }

    private static async Task WriteOutputAsync(TlsProtocol protocol, Stream transport, byte[] buffer, CancellationToken cancellationToken)
    {
        int length;
        while ((length = protocol.ReadOutput(buffer, 0, buffer.Length)) > 0)
        {
            await transport.WriteAsync(buffer.AsMemory(0, length), cancellationToken).ConfigureAwait(false);
        }

        await transport.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    // Best effort: deliver any queued fatal alert, then release the transport. A handshake that completed but was
    // rejected afterwards (trust, negotiated parameters) deliberately gets no close_notify, so the peer, whose TLS 1.3
    // handshake may already be complete, sees a truncation error instead of a clean end of stream.
    private static async Task AbortAsync(TlsProtocol? protocol, Stream transport)
    {
        try
        {
            if (protocol is not null)
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(1));
                await WriteOutputAsync(protocol, transport, new byte[TlsSecureSession.TransportBufferSize], cts.Token).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is IOException or OperationCanceledException or ObjectDisposedException or NotSupportedException)
        {
        }
        finally
        {
            await transport.DisposeAsync().ConfigureAwait(false);
        }
    }
}
