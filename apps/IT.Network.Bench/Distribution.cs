namespace IT.Network.Bench;

/// <summary>Distribution of a set of samples (nearest-rank percentiles).</summary>
internal sealed record Distribution(int Count, double Min, double P50, double P90, double P99, double Max, double Mean, double StdDev)
{
    public static Distribution Of(IReadOnlyList<double> samples)
    {
        ArgumentNullException.ThrowIfNull(samples);
        if (samples.Count == 0)
        {
            throw new ArgumentException("At least one sample is required.", nameof(samples));
        }

        var sorted = samples.Order().ToArray();
        var mean = sorted.Average();
        var variance = sorted.Length > 1 ? sorted.Sum(s => (s - mean) * (s - mean)) / (sorted.Length - 1) : 0;
        return new Distribution(sorted.Length, sorted[0], Rank(sorted, 0.50), Rank(sorted, 0.90), Rank(sorted, 0.99), sorted[^1], mean, Math.Sqrt(variance));
    }

    private static double Rank(double[] sorted, double percentile) =>
        sorted[Math.Clamp((int)Math.Ceiling(percentile * sorted.Length) - 1, 0, sorted.Length - 1)];
}
