namespace IT.Cryptography;

/// <summary>
/// Resolves each algorithm from an ordered provider list: the first provider implementing it wins.
/// Fallback only ever substitutes another implementation of the same algorithm.
/// </summary>
public sealed class CryptoProviderSet
{
    private readonly ICryptoProvider[] _providers;

    /// <summary>Creates a set from providers in priority order.</summary>
    public CryptoProviderSet(IEnumerable<ICryptoProvider> providers)
    {
        ArgumentNullException.ThrowIfNull(providers);
        _providers = providers.ToArray();
        if (_providers.Length == 0)
        {
            throw new ArgumentException("At least one provider is required.", nameof(providers));
        }

        foreach (var provider in _providers)
        {
            ArgumentNullException.ThrowIfNull(provider, nameof(providers));
        }
    }

    /// <summary>The default: the .NET platform provider, then the bundled managed provider.</summary>
    public static CryptoProviderSet Default { get; } = new([PlatformCryptoProvider.Instance, ManagedCryptoProvider.Instance]);

    /// <summary>Providers in priority order.</summary>
    public IReadOnlyList<ICryptoProvider> Providers => _providers;

    /// <summary>The resolved ML-DSA-87 implementation.</summary>
    /// <exception cref="CryptoAlgorithmUnavailableException">No provider implements it.</exception>
    public IMLDsa87 MLDsa87 => Resolve(p => p.MLDsa87, CryptoAlgorithm.MLDsa87);

    /// <summary>The resolved ML-KEM-1024 implementation.</summary>
    /// <exception cref="CryptoAlgorithmUnavailableException">No provider implements it.</exception>
    public IMLKem1024 MLKem1024 => Resolve(p => p.MLKem1024, CryptoAlgorithm.MLKem1024);

    /// <summary>The resolved X25519 implementation.</summary>
    /// <exception cref="CryptoAlgorithmUnavailableException">No provider implements it.</exception>
    public IX25519 X25519 => Resolve(p => p.X25519, CryptoAlgorithm.X25519);

    /// <summary>The resolved Argon2id implementation.</summary>
    /// <exception cref="CryptoAlgorithmUnavailableException">No provider implements it.</exception>
    public IArgon2id Argon2id => Resolve(p => p.Argon2id, CryptoAlgorithm.Argon2id);

    /// <summary>Returns the name of the provider that would serve <paramref name="algorithm"/>, or null.</summary>
    public string? GetProviderName(CryptoAlgorithm algorithm) => algorithm switch
    {
        CryptoAlgorithm.MLDsa87 => _providers.Select(p => p.MLDsa87?.ProviderName).FirstOrDefault(n => n is not null),
        CryptoAlgorithm.MLKem1024 => _providers.Select(p => p.MLKem1024?.ProviderName).FirstOrDefault(n => n is not null),
        CryptoAlgorithm.X25519 => _providers.Select(p => p.X25519?.ProviderName).FirstOrDefault(n => n is not null),
        CryptoAlgorithm.Argon2id => _providers.Select(p => p.Argon2id?.ProviderName).FirstOrDefault(n => n is not null),
        _ => throw new ArgumentOutOfRangeException(nameof(algorithm)),
    };

    private T Resolve<T>(Func<ICryptoProvider, T?> select, CryptoAlgorithm algorithm)
        where T : class
    {
        foreach (var provider in _providers)
        {
            if (select(provider) is { } implementation)
            {
                return implementation;
            }
        }

        throw new CryptoAlgorithmUnavailableException(algorithm, _providers.Select(p => p.Name));
    }
}
