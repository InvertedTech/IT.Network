namespace IT.HyperDHT;

/// <summary>The network path a <see cref="HyperDhtStream"/> is using.</summary>
public enum HyperDhtStreamPath
{
    /// <summary>A direct path (holepunched or directly reachable). The stream was never relayed.</summary>
    Direct = 0,

    /// <summary>Carried by a blind relay, which forwards encrypted packets it cannot read.</summary>
    Relayed = 1,

    /// <summary>Was relayed; the native layer has since moved the same stream to a confirmed direct path.</summary>
    UpgradedToDirect = 2,
}
