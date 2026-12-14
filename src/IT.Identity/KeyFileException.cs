namespace IT.Identity;

/// <summary>Why an encrypted key file was rejected.</summary>
public enum KeyFileError
{
    /// <summary>The file is truncated, has trailing data or contains invalid fields.</summary>
    Malformed,

    /// <summary>The format version, KDF or AEAD identifier is not supported by this library.</summary>
    Unsupported,

    /// <summary>KDF parameters or payload size exceed the configured <see cref="KeyFileLimits"/>.</summary>
    LimitsExceeded,

    /// <summary>The file holds a different kind of secret than the caller expected.</summary>
    ContentTypeMismatch,

    /// <summary>Wrong passphrase or tampered file. The two cases are indistinguishable by design.</summary>
    AuthenticationFailed,
}

/// <summary>An encrypted key file could not be opened.</summary>
public sealed class KeyFileException : Exception
{
    /// <summary>Creates the exception.</summary>
    public KeyFileException(KeyFileError error, string message)
        : base(message)
    {
        Error = error;
    }

    /// <summary>Creates the exception.</summary>
    public KeyFileException()
        : this(KeyFileError.Malformed, "Invalid key file.")
    {
    }

    /// <summary>Creates the exception.</summary>
    public KeyFileException(string message)
        : this(KeyFileError.Malformed, message)
    {
    }

    /// <summary>Creates the exception.</summary>
    public KeyFileException(string message, Exception innerException)
        : base(message, innerException)
    {
        Error = KeyFileError.Malformed;
    }

    /// <summary>The reason for rejection.</summary>
    public KeyFileError Error { get; }
}
