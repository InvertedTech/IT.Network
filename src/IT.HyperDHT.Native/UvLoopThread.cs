using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Threading.Channels;
using IT.HyperDHT.Native.Interop;

namespace IT.HyperDHT.Native;

/// <summary>
/// A dedicated thread that owns one libuv loop. hyperdht-cpp requires every call to run on the loop thread, so all
/// native work is marshalled here through a bounded queue and an <c>uv_async_t</c> wake-up.
/// </summary>
/// <remarks>
/// Ownership: the loop (<c>uv_loop_size()</c> bytes) and the async handle (<c>uv_handle_size(UV_ASYNC)</c> bytes) are
/// allocated with <see cref="NativeMemory"/> on the loop thread and freed there after <c>uv_run</c> returns. If
/// <c>uv_loop_close</c> reports busy handles the loop memory is deliberately leaked rather than freed under libuv.
/// Results complete asynchronously so awaiting code never continues on the loop thread, and no managed exception
/// crosses a native callback.
/// </remarks>
internal sealed class UvLoopThread
{
    /// <summary>Default maximum number of queued work items before producers wait.</summary>
    public const int DefaultQueueCapacity = 1024;

    private static readonly ConcurrentDictionary<nint, UvLoopThread> s_byAsyncHandle = new();

    private readonly Channel<WorkItem> _queue;
    private readonly Lock _wakeLock = new();
    private readonly TaskCompletionSource _started = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource _completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly List<Action> _afterDrain = [];
    private readonly List<Exception> _faults = [];
    private readonly Thread _thread;

    private unsafe uv_loop_s* _loop;
    private unsafe uv_async_s* _async;
    private bool _accepting; // guarded by _wakeLock; true only while _async is initialized and open
    private bool _stopRequested; // loop thread only

    private UvLoopThread(string name, int queueCapacity)
    {
        _queue = Channel.CreateBounded<WorkItem>(new BoundedChannelOptions(queueCapacity)
        {
            FullMode = BoundedChannelFullMode.Wait,
            SingleReader = true,
        });
        _thread = new Thread(Run) { IsBackground = true, Name = name };
    }

    /// <summary>Completes after the loop has stopped, drained and closed. Faults if teardown reported errors.</summary>
    public Task Completion => _completion.Task;

    /// <summary>Whether the calling thread is the loop thread.</summary>
    public bool IsOnLoopThread => Environment.CurrentManagedThreadId == _thread.ManagedThreadId;

    /// <summary>The native loop. Only valid on the loop thread while the loop is running.</summary>
    public unsafe uv_loop_s* Loop
    {
        get
        {
            ThrowIfNotOnLoopThread();
            return _loop;
        }
    }

    /// <summary>Starts a loop thread and waits until the loop is initialized and accepting work.</summary>
    /// <exception cref="HyperDhtNativeException">libuv failed to initialize the loop or wake-up handle.</exception>
    public static async Task<UvLoopThread> StartAsync(string name, int queueCapacity = DefaultQueueCapacity)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        ArgumentOutOfRangeException.ThrowIfLessThan(queueCapacity, 1);
        HyperDhtNativeLibrary.EnsureLoaded();

        var loopThread = new UvLoopThread(name, queueCapacity);
        loopThread._thread.Start();
        await loopThread._started.Task.ConfigureAwait(false);
        return loopThread;
    }

    /// <summary>Runs <paramref name="work"/> on the loop thread and returns its result.</summary>
    /// <remarks>Cancellation only takes effect before the work starts executing; started work always completes.</remarks>
    /// <exception cref="ObjectDisposedException">The loop is stopping or stopped.</exception>
    public async Task<T> InvokeAsync<T>(Func<T> work, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(work);
        cancellationToken.ThrowIfCancellationRequested();

        var item = new WorkItem<T>(work);
        using var registration = cancellationToken.CanBeCanceled
            ? cancellationToken.Register(static (state, token) => ((WorkItem)state!).TryCancel(token), item)
            : default;

        try
        {
            await _queue.Writer.WriteAsync(item, cancellationToken).ConfigureAwait(false);
        }
        catch (ChannelClosedException)
        {
            throw new ObjectDisposedException(nameof(UvLoopThread), "The native loop is stopping or stopped.");
        }

        Wake(item);
        return await item.Task.ConfigureAwait(false);
    }

    /// <summary>Runs <paramref name="work"/> on the loop thread.</summary>
    /// <exception cref="ObjectDisposedException">The loop is stopping or stopped.</exception>
    public Task InvokeAsync(Action work, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(work);
        return InvokeAsync(
            () =>
            {
                work();
                return true;
            },
            cancellationToken);
    }

    // uv_async_send is the only thread-safe libuv call. The lock orders it against RequestStop closing the handle;
    // when not accepting, the stop path drains the queue and fails the item.
    private unsafe void Wake(WorkItem item)
    {
        lock (_wakeLock)
        {
            if (_accepting)
            {
                var rc = LibUvNative.uv_async_send(_async);
                if (rc != 0)
                {
                    item.Fail(HyperDhtNativeException.FromLibUv("uv_async_send", rc));
                }
            }
        }
    }

    /// <summary>
    /// Registers an action to run on the loop thread after <c>uv_run</c> has drained every handle and before
    /// <c>uv_loop_close</c>. Used to free native objects that must outlive their close callbacks.
    /// </summary>
    public void RegisterAfterDrain(Action action)
    {
        ArgumentNullException.ThrowIfNull(action);
        ThrowIfNotOnLoopThread();
        _afterDrain.Add(action);
    }

    /// <summary>
    /// Stops accepting work, fails queued items and closes the wake-up handle so <c>uv_run</c> returns once all
    /// other handles have closed. Loop thread only; idempotent.
    /// </summary>
    public unsafe void RequestStop()
    {
        ThrowIfNotOnLoopThread();
        if (_stopRequested)
        {
            return;
        }

        _stopRequested = true;
        lock (_wakeLock)
        {
            _accepting = false;
        }

        _queue.Writer.TryComplete();
        FailQueued();
        LibUvNative.uv_close((uv_handle_s*)_async, null);
    }

    /// <summary>Requests a stop from any thread and waits for teardown to finish.</summary>
    public async Task StopAsync()
    {
        try
        {
            await InvokeAsync(RequestStop).ConfigureAwait(false);
        }
        catch (ObjectDisposedException)
        {
            // Already stopping.
        }

        await Completion.ConfigureAwait(false);
    }

    private void ThrowIfNotOnLoopThread()
    {
        if (!IsOnLoopThread)
        {
            throw new InvalidOperationException("This operation must run on the native loop thread.");
        }
    }

    private unsafe void Run()
    {
        try
        {
            if (!Initialize())
            {
                return;
            }

            // Returns 0 once the wake-up handle and every hyperdht handle have closed.
            var rc = LibUvNative.uv_run(_loop, uv_run_mode.UV_RUN_DEFAULT);
            if (rc != 0)
            {
                _faults.Add(HyperDhtNativeException.FromLibUv("uv_run", rc));
            }

            Teardown();
        }
        catch (Exception ex)
        {
            // Unexpected managed failure on the loop thread: report it rather than crash the process.
            _faults.Add(ex);
        }
        finally
        {
            lock (_wakeLock)
            {
                _accepting = false;
            }

            _queue.Writer.TryComplete();
            FailQueued();
            _started.TrySetException(new ObjectDisposedException(nameof(UvLoopThread)));
            if (_faults.Count == 0)
            {
                _completion.TrySetResult();
            }
            else
            {
                _completion.TrySetException(_faults);
            }
        }
    }

    private unsafe bool Initialize()
    {
        _loop = (uv_loop_s*)NativeMemory.AllocZeroed(LibUvNative.uv_loop_size());
        var rc = LibUvNative.uv_loop_init(_loop);
        if (rc != 0)
        {
            NativeMemory.Free(_loop);
            _loop = null;
            _started.TrySetException(HyperDhtNativeException.FromLibUv("uv_loop_init", rc));
            return false;
        }

        _async = (uv_async_s*)NativeMemory.AllocZeroed(LibUvNative.uv_handle_size(uv_handle_type.UV_ASYNC));
        s_byAsyncHandle[(nint)_async] = this;
        rc = LibUvNative.uv_async_init(_loop, _async, &OnWake);
        if (rc != 0)
        {
            s_byAsyncHandle.TryRemove((nint)_async, out _);
            NativeMemory.Free(_async);
            _async = null;
            CloseLoop();
            _started.TrySetException(HyperDhtNativeException.FromLibUv("uv_async_init", rc));
            return false;
        }

        lock (_wakeLock)
        {
            _accepting = true;
        }

        _started.TrySetResult();
        return true;
    }

    private unsafe void Teardown()
    {
        s_byAsyncHandle.TryRemove((nint)_async, out _);
        NativeMemory.Free(_async);
        _async = null;

        foreach (var action in _afterDrain)
        {
            try
            {
                action();
            }
            catch (Exception ex)
            {
                _faults.Add(ex);
            }
        }

        _afterDrain.Clear();
        CloseLoop();
    }

    private unsafe void CloseLoop()
    {
        var rc = LibUvNative.uv_loop_close(_loop);
        if (rc != 0)
        {
            // Handles still reference the loop memory; leaking it is safer than freeing it under libuv.
            _faults.Add(HyperDhtNativeException.FromLibUv("uv_loop_close", rc));
        }
        else
        {
            NativeMemory.Free(_loop);
        }

        _loop = null;
    }

    private void Drain()
    {
        while (_queue.Reader.TryRead(out var item))
        {
            item.Execute();
        }
    }

    private void FailQueued()
    {
        while (_queue.Reader.TryRead(out var item))
        {
            item.Fail(new ObjectDisposedException(nameof(UvLoopThread), "The native loop stopped before this work ran."));
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe void OnWake(uv_async_s* handle)
    {
        if (!s_byAsyncHandle.TryGetValue((nint)handle, out var loopThread))
        {
            return;
        }

        try
        {
            loopThread.Drain();
        }
        catch (Exception ex)
        {
            loopThread._faults.Add(ex);
        }
    }

    private abstract class WorkItem
    {
        private const int Pending = 0;
        private const int Running = 1;
        private const int Cancelled = 2;

        private int _state;

        public void Execute()
        {
            if (Interlocked.CompareExchange(ref _state, Running, Pending) == Pending)
            {
                Run();
            }
        }

        public void TryCancel(CancellationToken token)
        {
            if (Interlocked.CompareExchange(ref _state, Cancelled, Pending) == Pending)
            {
                SetCanceled(token);
            }
        }

        public void Fail(Exception exception)
        {
            if (Interlocked.CompareExchange(ref _state, Cancelled, Pending) == Pending)
            {
                SetException(exception);
            }
        }

        protected abstract void Run();

        protected abstract void SetCanceled(CancellationToken token);

        protected abstract void SetException(Exception exception);
    }

    private sealed class WorkItem<T>(Func<T> work) : WorkItem
    {
        private readonly TaskCompletionSource<T> _completion = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task<T> Task => _completion.Task;

        protected override void Run()
        {
            try
            {
                _completion.TrySetResult(work());
            }
            catch (Exception ex)
            {
                _completion.TrySetException(ex);
            }
        }

        protected override void SetCanceled(CancellationToken token) => _completion.TrySetCanceled(token);

        protected override void SetException(Exception exception) => _completion.TrySetException(exception);
    }
}
