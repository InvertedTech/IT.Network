using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using IT.HyperDHT.Native.Interop;

namespace IT.HyperDHT.Native;

/// <summary>Native work that runs on the loop thread with a live <c>hyperdht_t*</c>.</summary>
/// <typeparam name="T">The result type.</typeparam>
/// <param name="dht">The native instance; valid only for the duration of the call.</param>
internal unsafe delegate T HyperDhtWork<T>(hyperdht_s* dht);

/// <summary>
/// One hyperdht-cpp instance on its own <see cref="UvLoopThread"/>, created and bound from a
/// <see cref="HyperDhtNativeConfig"/>. The default configuration has no bootstrap nodes and
/// <c>use_public_bootstrap = 0</c>.
/// </summary>
/// <remarks>
/// Disposal follows the upstream contract exactly: <c>hyperdht_destroy</c> on the loop thread; its callback stops the
/// loop; <c>uv_run</c> returns once every close callback has drained; then <c>hyperdht_free</c> (via
/// <see cref="HyperDhtHandle"/>) and <c>uv_loop_close</c>. <see cref="DisposeAsync"/> completes only after all of this.
/// </remarks>
internal sealed class HyperDhtInstance : IAsyncDisposable
{
    private readonly UvLoopThread _loop;
    private readonly HyperDhtHandle _handle;
    private int _disposeStarted;
    private bool _destroyed; // loop thread only
    private Exception? _callbackFault; // written on the loop thread before Completion is set

    private HyperDhtInstance(UvLoopThread loop, HyperDhtHandle handle)
    {
        _loop = loop;
        _handle = handle;
    }

    /// <summary>The loop thread that owns this instance.</summary>
    public UvLoopThread Loop => _loop;

    /// <summary>Whether disposal has started; new native work is rejected.</summary>
    public bool IsDisposeStarted => Volatile.Read(ref _disposeStarted) != 0;

    /// <summary>The live native pointer, or <see langword="null"/> once destroy has begun. Loop thread only.</summary>
    /// <exception cref="InvalidOperationException">Called from another thread.</exception>
    public unsafe hyperdht_s* PointerOnLoop
    {
        get
        {
            if (!_loop.IsOnLoopThread)
            {
                throw new InvalidOperationException("This operation must run on the native loop thread.");
            }

            return _destroyed ? null : _handle.Pointer;
        }
    }

    /// <summary>Creates an unconfigured instance (no bootstrap nodes) on a new dedicated loop thread.</summary>
    /// <exception cref="HyperDhtNativeUnavailableException">The native libraries could not be loaded.</exception>
    /// <exception cref="HyperDhtNativeException">libuv or hyperdht-cpp failed to initialize.</exception>
    public static Task<HyperDhtInstance> CreateAsync(CancellationToken cancellationToken = default) =>
        CreateAsync(new HyperDhtNativeConfig(), cancellationToken);

    /// <summary>Creates and binds an instance on a new dedicated loop thread.</summary>
    /// <exception cref="HyperDhtNativeUnavailableException">The native libraries could not be loaded.</exception>
    /// <exception cref="HyperDhtNativeException">libuv or hyperdht-cpp failed to initialize or bind.</exception>
    public static async Task<HyperDhtInstance> CreateAsync(HyperDhtNativeConfig config, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(config);
        cancellationToken.ThrowIfCancellationRequested();
        var loop = await UvLoopThread.StartAsync("IT.HyperDHT native loop").ConfigureAwait(false);
        try
        {
            var handle = await loop.InvokeAsync(() => CreateOnLoop(loop, config), cancellationToken).ConfigureAwait(false);
            return new HyperDhtInstance(loop, handle);
        }
        catch
        {
            await loop.StopAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>Runs <paramref name="work"/> on the loop thread against the live native instance.</summary>
    /// <exception cref="ObjectDisposedException">The instance is being or has been destroyed.</exception>
    public unsafe Task<T> RunAsync<T>(HyperDhtWork<T> work, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(work);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposeStarted) != 0, this);
        return _loop.InvokeAsync(
            () =>
            {
                ObjectDisposedException.ThrowIf(_destroyed, this);
                var added = false;
                _handle.DangerousAddRef(ref added);
                try
                {
                    return work(_handle.Pointer);
                }
                finally
                {
                    if (added)
                    {
                        _handle.DangerousRelease();
                    }
                }
            },
            cancellationToken);
    }

    /// <summary>Destroys the native instance, drains the loop and stops the loop thread. Idempotent.</summary>
    /// <exception cref="AggregateException">Native teardown reported errors (for example busy handles at <c>uv_loop_close</c>).</exception>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposeStarted, 1) == 0)
        {
            try
            {
                await _loop.InvokeAsync(BeginDestroy).ConfigureAwait(false);
            }
            catch (ObjectDisposedException)
            {
                // The loop already stopped (for example after a teardown fault); Completion reports why.
            }
        }

        await _loop.Completion.ConfigureAwait(false);
        if (_callbackFault is not null)
        {
            throw new HyperDhtNativeException("hyperdht_destroy callback failed.", _callbackFault);
        }
    }

    private static unsafe HyperDhtHandle CreateOnLoop(UvLoopThread loop, HyperDhtNativeConfig config)
    {
        hyperdht_opts_t opts;
        HyperDhtNative.hyperdht_opts_default(&opts);
        opts.use_public_bootstrap = config.UsePublicBootstrap ? 1 : 0;
        opts.port = config.Port;
        opts.ephemeral = config.ForcePersistent ? 0 : 1;
        if (config.ConnectionKeepAliveMilliseconds is { } keepAlive)
        {
            opts.connection_keep_alive = keepAlive;
        }

        // hyperdht_create borrows these strings only for the duration of the call.
        var host = config.Host is null ? 0 : Marshal.StringToCoTaskMemUTF8(config.Host);
        var bindHost = config.BootstrapperBindHost is null ? 0 : Marshal.StringToCoTaskMemUTF8(config.BootstrapperBindHost);
        var nodes = new nint[config.BootstrapNodes.Count];
        hyperdht_s* dht;
        try
        {
            for (var i = 0; i < nodes.Length; i++)
            {
                nodes[i] = Marshal.StringToCoTaskMemUTF8(config.BootstrapNodes[i]);
            }

            fixed (nint* nodesPtr = nodes)
            {
                if (config.Bootstrapper)
                {
                    opts.host = (sbyte*)bindHost;
                    dht = HyperDhtNative.hyperdht_create_bootstrapper(loop.Loop, (sbyte*)host, config.Port, &opts);
                }
                else
                {
                    opts.host = (sbyte*)host;
                    opts.nodes = nodes.Length == 0 ? null : (sbyte**)nodesPtr;
                    opts.nodes_len = (nuint)nodes.Length;
                    dht = HyperDhtNative.hyperdht_create(loop.Loop, &opts);
                }
            }
        }
        finally
        {
            Marshal.FreeCoTaskMem(host);
            Marshal.FreeCoTaskMem(bindHost);
            foreach (var node in nodes)
            {
                Marshal.FreeCoTaskMem(node);
            }
        }

        if (dht == null)
        {
            throw HyperDhtNativeException.Failed(
                config.Bootstrapper ? "hyperdht_create_bootstrapper" : "hyperdht_create",
                "returned NULL (invalid options or allocation failure).");
        }

        var handle = new HyperDhtHandle(dht);
        loop.RegisterAfterDrain(handle.Dispose);
        var rc = HyperDhtNative.hyperdht_bind(dht, 0);
        if (rc != 0)
        {
            // The instance owns timers and sockets; destroy it so the loop drains when the caller stops it.
            HyperDhtNative.hyperdht_destroy(dht, null, null);
            throw HyperDhtNativeException.FromSystem("hyperdht_bind", rc);
        }

        return handle;
    }

    private unsafe void BeginDestroy()
    {
        if (_destroyed)
        {
            return;
        }

        _destroyed = true;
        var state = GCHandle.Alloc(this);
        HyperDhtNative.hyperdht_destroy(_handle.Pointer, &OnDestroyed, (void*)GCHandle.ToIntPtr(state));
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe void OnDestroyed(void* userdata)
    {
        var state = GCHandle.FromIntPtr((nint)userdata);
        var instance = (HyperDhtInstance)state.Target!;
        state.Free();
        try
        {
            instance._loop.RequestStop();
        }
        catch (Exception ex)
        {
            instance._callbackFault = ex;
        }
    }
}
