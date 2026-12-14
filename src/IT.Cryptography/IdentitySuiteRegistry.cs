using System.Diagnostics.CodeAnalysis;

namespace IT.Cryptography;

/// <summary>An immutable set of identity suites accepted when parsing and verifying peer IDs.</summary>
public sealed class IdentitySuiteRegistry
{
    private readonly Dictionary<string, IdentitySuite> _suites;

    /// <summary>Creates a registry containing exactly <paramref name="suites"/>.</summary>
    /// <exception cref="ArgumentException">The list is empty or contains duplicate identifiers.</exception>
    public IdentitySuiteRegistry(IEnumerable<IdentitySuite> suites)
    {
        ArgumentNullException.ThrowIfNull(suites);
        _suites = new Dictionary<string, IdentitySuite>(StringComparer.Ordinal);
        foreach (var suite in suites)
        {
            ArgumentNullException.ThrowIfNull(suite, nameof(suites));
            if (!_suites.TryAdd(suite.Id, suite))
            {
                throw new ArgumentException($"Duplicate identity suite '{suite.Id}'.", nameof(suites));
            }
        }

        if (_suites.Count == 0)
        {
            throw new ArgumentException("At least one identity suite is required.", nameof(suites));
        }

        Suites = [.. _suites.Values];
    }

    /// <summary>The registry of validated suites: currently only <see cref="IdentitySuite.MLDsa87Sha512"/>.</summary>
    public static IdentitySuiteRegistry Default { get; } = new([IdentitySuite.MLDsa87Sha512]);

    /// <summary>Registered suites.</summary>
    public IReadOnlyList<IdentitySuite> Suites { get; }

    /// <summary>Looks up a suite by its exact identifier.</summary>
    public bool TryGet(string id, [NotNullWhen(true)] out IdentitySuite? suite)
    {
        ArgumentNullException.ThrowIfNull(id);
        return _suites.TryGetValue(id, out suite);
    }
}
