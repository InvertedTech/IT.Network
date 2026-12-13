using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;

namespace IT.HyperDHT;

/// <summary>Creates configured <see cref="HyperDhtNode"/> instances. The caller owns and disposes each node.</summary>
public interface IHyperDhtNodeFactory
{
    /// <summary>Creates and starts a node with the registered options.</summary>
    /// <param name="cancellationToken">Cancels creation.</param>
    Task<HyperDhtNode> CreateAsync(CancellationToken cancellationToken = default);
}

/// <summary>Dependency-injection registration for IT.HyperDHT.</summary>
public static class HyperDhtServiceCollectionExtensions
{
    /// <summary>
    /// Registers a singleton <see cref="IHyperDhtNodeFactory"/>. The configure callback runs once per created node,
    /// so each node gets its own options instance. The factory uses <see cref="ILoggerFactory"/> when registered.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="configure">Configures the node options.</param>
    /// <returns>The service collection.</returns>
    public static IServiceCollection AddHyperDhtNodeFactory(this IServiceCollection services, Action<HyperDhtNodeOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        services.TryAddSingleton<IHyperDhtNodeFactory>(provider => new HyperDhtNodeFactory(configure, provider.GetService<ILoggerFactory>()));
        return services;
    }

    private sealed class HyperDhtNodeFactory(Action<HyperDhtNodeOptions> configure, ILoggerFactory? loggerFactory) : IHyperDhtNodeFactory
    {
        public Task<HyperDhtNode> CreateAsync(CancellationToken cancellationToken = default)
        {
            var options = new HyperDhtNodeOptions();
            configure(options);
            return HyperDhtNode.CreateAsync(options, loggerFactory, cancellationToken);
        }
    }
}
