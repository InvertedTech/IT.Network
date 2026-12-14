namespace IT.Cryptography;

/// <summary>No configured provider implements the requested algorithm on this runtime.</summary>
public sealed class CryptoAlgorithmUnavailableException : Exception
{
    /// <summary>Creates the exception.</summary>
    public CryptoAlgorithmUnavailableException(CryptoAlgorithm algorithm, IEnumerable<string> providers)
        : base($"{algorithm} is not available from the configured providers ({string.Join(", ", providers)}).")
    {
        Algorithm = algorithm;
    }

    /// <summary>The unavailable algorithm.</summary>
    public CryptoAlgorithm Algorithm { get; }
}
