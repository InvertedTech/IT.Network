using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using IT.HyperDHT.Native.Interop;

namespace IT.HyperDHT.Native;

/// <summary>Native work that runs on the loop thread with a live <c>hyperdht_t*</c>.</summary>
/// <typeparam name="T">The result type.</typeparam>
/// <param name="dht">The native instance; valid only for the duration of the call.</param>
internal unsafe delegate T HyperDhtWork<T>(hyperdht_s* dht);

/// <summary>
/// One hyperdht-cpp instance on its own <see cref="UvLoopThread"/>. Creation passes no bootstrap nodes and
/// <c>use_public_bootstrap = 0</c>; networking features are not exposed yet.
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

    /// <summary>Creates an instance on a new dedicated loop thread.</summary>
    /// <exception cref="HyperDhtNativeUnavailableException">The native libraries could not be loaded.</exception>
    /// <exception cref="HyperDhtNativeException">libuv or hyperdht-cpp failed to initialize.</exception>
    public static async Task<HyperDhtInstance> CreateAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var loop = await UvLoopThread.StartAsync("IT.HyperDHT native loop").ConfigureAwait(false);
        try
        {
            var handle = await loop.InvokeAsync(() => CreateOnLoop(loop), cancellationToken).ConfigureAwait(false);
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

    private static unsafe HyperDhtHandle CreateOnLoop(UvLoopThread loop)
    {
        hyperdht_opts_t opts;
        HyperDhtNative.hyperdht_opts_default(&opts);
        opts.use_public_bootstrap = 0;

        var dht = HyperDhtNative.hyperdht_create(loop.Loop, &opts);
        if (dht == null)
        {
            throw HyperDhtNativeException.Failed("hyperdht_create", "returned NULL.");
        }

        var handle = new HyperDhtHandle(dht);
        loop.RegisterAfterDrain(handle.Dispose);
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
