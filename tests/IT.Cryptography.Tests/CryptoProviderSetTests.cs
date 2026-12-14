namespace IT.Cryptography.Tests;

public sealed class CryptoProviderSetTests
{
    [Fact]
    public void Default_prefers_the_platform_and_falls_back_per_algorithm()
    {
        var set = CryptoProviderSet.Default;
        Assert.Equal([PlatformCryptoProvider.ProviderName, ManagedCryptoProvider.ProviderName], set.Providers.Select(p => p.Name));
        Assert.Equal(PlatformCryptoProvider.Instance.MLDsa87 is null ? ManagedCryptoProvider.ProviderName : PlatformCryptoProvider.ProviderName, set.MLDsa87.ProviderName);
        Assert.Equal(PlatformCryptoProvider.Instance.X25519 is null ? ManagedCryptoProvider.ProviderName : PlatformCryptoProvider.ProviderName, set.X25519.ProviderName);
        Assert.Equal(ManagedCryptoProvider.ProviderName, set.Argon2id.ProviderName);
        Assert.Equal(ManagedCryptoProvider.ProviderName, set.GetProviderName(CryptoAlgorithm.Argon2id));
    }

    [Fact]
    public void Explicit_selection_uses_only_the_listed_providers()
    {
        var empty = new CryptoProviderSet([new EmptyProvider()]);
        var error = Assert.Throws<CryptoAlgorithmUnavailableException>(() => empty.MLDsa87);
        Assert.Equal(CryptoAlgorithm.MLDsa87, error.Algorithm);
        Assert.Contains("empty", error.Message, StringComparison.Ordinal);
        Assert.Null(empty.GetProviderName(CryptoAlgorithm.MLKem1024));

        var managedOnly = new CryptoProviderSet([ManagedCryptoProvider.Instance]);
        Assert.Equal(ManagedCryptoProvider.ProviderName, managedOnly.MLDsa87.ProviderName);
        Assert.Equal(ManagedCryptoProvider.ProviderName, managedOnly.MLKem1024.ProviderName);

        Assert.Throws<ArgumentException>(() => new CryptoProviderSet([]));
    }

    private sealed class EmptyProvider : ICryptoProvider
    {
        public string Name => "empty";

        public IMLDsa87? MLDsa87 => null;

        public IMLKem1024? MLKem1024 => null;

        public IX25519? X25519 => null;

        public IArgon2id? Argon2id => null;
    }
}
