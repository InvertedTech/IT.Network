using System.Text;

using IT.Identity;

namespace IT.Network.TestHarness.Tests;

public sealed class IdentitySessionTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task SavedIdentityReloadsWithTheSamePeerIdAndRejectsTheWrongPassphrase()
    {
        var path = Path.Combine(Path.GetTempPath(), $"itnet-harness-{Guid.NewGuid():N}.key");
        try
        {
            using var original = new IdentitySession();
            original.Generate();
            var peerId = original.PeerId;
            Assert.NotNull(peerId);
            await original.SaveAsync(path, "correct horse", Ct);

            var file = await File.ReadAllBytesAsync(path, Ct);
            Assert.True(file.AsSpan().StartsWith("ITNETKEY"u8));
            Assert.DoesNotContain(peerId.ToString(), Encoding.ASCII.GetString(file), StringComparison.Ordinal);

            using var reloaded = new IdentitySession();
            var error = await Assert.ThrowsAsync<KeyFileException>(() => reloaded.LoadAsync(path, "wrong", Ct));
            Assert.Equal(KeyFileError.AuthenticationFailed, error.Error);
            Assert.Null(reloaded.PeerId);

            await reloaded.LoadAsync(path, "correct horse", Ct);
            Assert.Equal(peerId, reloaded.PeerId);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task SaveRequiresAnIdentityAndAPassphrase()
    {
        using var session = new IdentitySession();
        await Assert.ThrowsAsync<InvalidOperationException>(() => session.SaveAsync("unused.key", "p", Ct));
        session.Generate();
        await Assert.ThrowsAsync<ArgumentException>(() => session.SaveAsync("unused.key", string.Empty, Ct));
        Assert.False(File.Exists("unused.key"));
    }

    [Fact]
    public void GeneratingAfterDisposeKeepsNoKey()
    {
        var session = new IdentitySession();
        session.Dispose();
        Assert.Throws<ObjectDisposedException>(session.Generate);
        Assert.Null(session.PeerId);
    }

    [Fact]
    public void ProviderDescriptionCoversEveryAlgorithm()
    {
        using var session = new IdentitySession();
        var lines = session.DescribeProviders();
        Assert.Equal(Enum.GetValues<IT.Cryptography.CryptoAlgorithm>().Length, lines.Count);
        Assert.All(lines, l => Assert.DoesNotContain(": :", l, StringComparison.Ordinal));
    }
}
