using System.Security.Cryptography;

namespace IT.Cryptography;

internal static class Guard
{
    public static void KeyLength(ReadOnlySpan<byte> value, int expected, string what)
    {
        if (value.Length != expected)
        {
            throw new CryptographicException($"{what} must be {expected} bytes, got {value.Length}.");
        }
    }

    public static void BufferLength(Span<byte> value, int expected, string paramName)
    {
        if (value.Length != expected)
        {
            throw new ArgumentException($"Buffer must be {expected} bytes, got {value.Length}.", paramName);
        }
    }

    public static void Context(ReadOnlySpan<byte> context)
    {
        if (context.Length > IMLDsa87.MaxContextSize)
        {
            throw new ArgumentException($"Context must be at most {IMLDsa87.MaxContextSize} bytes.", nameof(context));
        }
    }

    public static void Salt(ReadOnlySpan<byte> salt)
    {
        if (salt.Length < Argon2idParameters.MinSaltSize)
        {
            throw new ArgumentException($"Salt must be at least {Argon2idParameters.MinSaltSize} bytes.", nameof(salt));
        }
    }

    public static void Output(Span<byte> destination)
    {
        if (destination.Length < Argon2idParameters.MinOutputSize)
        {
            throw new ArgumentException($"Output must be at least {Argon2idParameters.MinOutputSize} bytes.", nameof(destination));
        }
    }

    public static void NotAllZero(ReadOnlySpan<byte> sharedSecret)
    {
        byte accumulator = 0;
        foreach (var b in sharedSecret)
        {
            accumulator |= b;
        }

        if (accumulator == 0)
        {
            throw new CryptographicException("X25519 produced an all-zero shared secret (small-order public key).");
        }
    }
}
