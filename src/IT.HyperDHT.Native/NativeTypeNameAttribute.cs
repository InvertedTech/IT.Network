using System.Diagnostics.CodeAnalysis;

namespace IT.HyperDHT.Native.Interop;

/// <summary>Records the original C type spelling of a generated binding member.</summary>
[AttributeUsage(AttributeTargets.Struct | AttributeTargets.Enum | AttributeTargets.Property | AttributeTargets.Field | AttributeTargets.Parameter | AttributeTargets.ReturnValue, Inherited = true, AllowMultiple = false)]
[ExcludeFromCodeCoverage]
internal sealed class NativeTypeNameAttribute : Attribute
{
    /// <summary>Initializes a new instance.</summary>
    /// <param name="name">The C type spelling.</param>
    public NativeTypeNameAttribute(string name)
    {
        Name = name;
    }

    /// <summary>Gets the C type spelling.</summary>
    public string Name { get; }
}
