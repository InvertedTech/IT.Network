using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

using IT.Cryptography;
using IT.Identity;
using IT.Network.Security.Tls;

// Exercises the Phase 3 cryptography and identity paths and Phase 4 secure sessions in a Native AOT binary. Exit code 0 only if every check passes.
var failures = 0;

void Check(string name, Func<bool> check)
{
    bool ok;
    string detail;
    try
    {
        ok = check();
        detail = ok ? "ok" : "returned false";
    }
    catch (Exception ex)
    {
        ok = false;
        detail = $"{ex.GetType().Name}: {ex.Message}";
    }

    Console.WriteLine($"{(ok ? "PASS" : "FAIL")} {name}: {detail}");
    if (!ok)
    {
        failures++;
    }
}

Console.WriteLine($"runtime={RuntimeInformation.RuntimeIdentifier} framework={RuntimeInformation.FrameworkDescription} dynamicCode={System.Runtime.CompilerServices.RuntimeFeature.IsDynamicCodeSupported}");

foreach (var (name, set) in new[] { ("default", CryptoProviderSet.Default), ("managed", new CryptoProviderSet([ManagedCryptoProvider.Instance])) })
{
    foreach (var algorithm in Enum.GetValues<CryptoAlgorithm>())
    {
        Console.WriteLine($"     {name} {algorithm}: {set.GetProviderName(algorithm) ?? "unavailable"}");
    }

    Check($"{name} ML-DSA-87 delegation sign/verify", () =>
    {
        using var primary = IdentityKey.Generate(set);
        using var device = IdentityKey.Generate(set);
        var delegation = DeviceDelegation.Create(primary, device.PublicKey, DateTimeOffset.UtcNow, null);
        var encoded = delegation.Encode();
        var decoded = DeviceDelegation.Decode(encoded, crypto: set);
        encoded[^1] ^= 1;
        var tamperRejected = false;
        try
        {
            DeviceDelegation.Decode(encoded, crypto: set);
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException)
        {
            tamperRejected = true;
        }

        return decoded.Primary.Equals(primary.PublicKey) && decoded.Device.Equals(device.PublicKey) && tamperRejected;
    });

    Check($"{name} ML-KEM-1024 encapsulate/decapsulate", () =>
    {
        var seed = RandomNumberGenerator.GetBytes(IMLKem1024.SeedSize);
        var ciphertext = new byte[IMLKem1024.CiphertextSize];
        var sent = new byte[IMLKem1024.SharedSecretSize];
        var received = new byte[IMLKem1024.SharedSecretSize];
        set.MLKem1024.Encapsulate(set.MLKem1024.GetEncapsulationKey(seed), ciphertext, sent);
        set.MLKem1024.Decapsulate(seed, ciphertext, received);
        return sent.AsSpan().SequenceEqual(received);
    });

    Check($"{name} X25519 agreement", () =>
    {
        var a = RandomNumberGenerator.GetBytes(32);
        var b = RandomNumberGenerator.GetBytes(32);
        var ab = new byte[32];
        var ba = new byte[32];
        set.X25519.Agree(a, set.X25519.GetPublicKey(b), ab);
        set.X25519.Agree(b, set.X25519.GetPublicKey(a), ba);
        return ab.AsSpan().SequenceEqual(ba);
    });
}

Check("Argon2id key file round trip and wrong passphrase", () =>
{
    var secret = RandomNumberGenerator.GetBytes(32);
    var file = EncryptedKeyFile.Seal(secret, "passphrase"u8, "it.aot.smoke");
    var wrongRejected = false;
    try
    {
        EncryptedKeyFile.Open(file, "wrong"u8, "it.aot.smoke");
    }
    catch (KeyFileException ex) when (ex.Error == KeyFileError.AuthenticationFailed)
    {
        wrongRejected = true;
    }

    return EncryptedKeyFile.Open(file, "passphrase"u8, "it.aot.smoke").AsSpan().SequenceEqual(secret) && wrongRejected;
});

Check("Peer ID text round trip", () =>
{
    using var key = IdentityKey.Generate();
    return PeerId.Parse(key.PeerId.ToString()).Equals(key.PeerId);
});

Check("BIP-39 recovery phrase vector and identity round trip", () =>
{
    var vector = RecoveryPhrase.Encode(new byte[32]) == string.Join(' ', Enumerable.Repeat("abandon", 23).Append("art"));
    using var key = IdentityKey.Generate();
    using var restored = IdentityKey.FromRecoveryPhrase(key.ExportRecoveryPhrase());
    return vector && restored.PeerId.Equals(key.PeerId);
});

Check("Secure session: TLS 1.3 SecP384r1MLKEM1024 + mutual ML-DSA-87 + KeyUpdate over loopback TCP", () =>
{
    using var clientKey = IdentityKey.Generate();
    using var serverKey = IdentityKey.Generate();
    var provider = new TlsSecureSessionProvider();
    using var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    using var tcp = new TcpClient();
    var acceptTcp = listener.AcceptTcpClientAsync();
    tcp.Connect(IPAddress.Loopback, ((IPEndPoint)listener.LocalEndpoint).Port);
    var accept = Task.Run(async () => await provider.AcceptAsync(acceptTcp.Result.GetStream(), serverKey));
    using var client = provider.ConnectAsync(tcp.GetStream(), clientKey, serverKey.PeerId).GetAwaiter().GetResult();
    using var server = accept.GetAwaiter().GetResult();
    client.Write("ping"u8);
    var buffer = new byte[4];
    server.ReadExactly(buffer);
    var ping = buffer.AsSpan().SequenceEqual("ping"u8);
    client.UpdateKeysAsync().AsTask().GetAwaiter().GetResult();
    client.Write("pong"u8);
    server.ReadExactly(buffer);
    return ping && buffer.AsSpan().SequenceEqual("pong"u8) && client.KeyUpdatesSent == 1 && server.KeyUpdatesReceived == 1
        && server.Peer.PeerId.Equals(clientKey.PeerId) && client.Parameters.KeyExchangeGroup == "SecP384r1MLKEM1024";
});

Console.WriteLine(failures == 0 ? "AOT smoke: all checks passed" : $"AOT smoke: {failures} check(s) failed");
return failures == 0 ? 0 : 1;
