using System.Text.Json;

namespace IT.Cryptography.Tests;

internal static class Vectors
{
    public static IReadOnlyList<JsonElement> Load(string file)
    {
        var path = Path.Combine(AppContext.BaseDirectory, "Vectors", file);
        using var document = JsonDocument.Parse(File.ReadAllBytes(path));
        return [.. document.RootElement.GetProperty("cases").EnumerateArray().Select(e => e.Clone())];
    }

    public static byte[] Hex(this JsonElement element, string name) => Convert.FromHexString(element.GetProperty(name).GetString()!);

    public static bool Bool(this JsonElement element, string name) => element.GetProperty(name).GetBoolean();

    public static int Id(this JsonElement element) => element.GetProperty("tcId").GetInt32();
}

/// <summary>Provider names for theories; a provider that lacks the algorithm on this runtime skips.</summary>
public static class Providers
{
    public static TheoryData<string> Names => new(PlatformCryptoProvider.ProviderName, ManagedCryptoProvider.ProviderName);

    public static ICryptoProvider Get(string name) => name switch
    {
        PlatformCryptoProvider.ProviderName => PlatformCryptoProvider.Instance,
        ManagedCryptoProvider.ProviderName => ManagedCryptoProvider.Instance,
        _ => throw new ArgumentOutOfRangeException(nameof(name)),
    };

    public static T Require<T>(string provider, Func<ICryptoProvider, T?> select, string algorithm)
        where T : class
    {
        var implementation = select(Get(provider));
        Assert.SkipWhen(implementation is null, $"{algorithm} is not available from {provider} on this runtime.");
        return implementation!;
    }
}
