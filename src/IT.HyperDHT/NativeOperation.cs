using System.Collections.Concurrent;

namespace IT.HyperDHT;

/// <summary>
/// A unit of native work whose callbacks may fire on the loop thread. Native callbacks receive <see cref="Id"/> as
/// userdata, never a GC handle, and resolve it through a registry. A late or duplicate callback for a released
/// operation therefore finds nothing and is ignored instead of touching freed memory.
/// </summary>
/// <remarks>
/// Lifetime: registered on construction and released exactly once, either by its final native callback or by
/// <see cref="HyperDhtNode"/> teardown. Node teardown calls <see cref="OnNodeShutdown"/> on the loop thread before
/// <c>hyperdht_destroy</c>, then <see cref="OnLoopStopped"/> after the loop has drained and no callback can fire.
/// </remarks>
internal abstract class NativeOperation
{
    private static readonly ConcurrentDictionary<nint, NativeOperation> s_live = new();
    private static long s_nextId;

    private int _released;

    protected NativeOperation(HyperDhtNode node)
    {
        Node = node;
        Id = (nint)Interlocked.Increment(ref s_nextId);
        s_live[Id] = this;
        node.Track(this);
    }

    public HyperDhtNode Node { get; }

    public nint Id { get; }

    public unsafe void* UserData => (void*)Id;

    public bool IsReleased => Volatile.Read(ref _released) != 0;

    public static unsafe T? Find<T>(void* userdata)
        where T : NativeOperation =>
        s_live.TryGetValue((nint)userdata, out var operation) ? operation as T : null;

    /// <summary>Loop thread, before <c>hyperdht_destroy</c>: cancel or abort the native work.</summary>
    public abstract void OnNodeShutdown();

    /// <summary>After the loop has stopped (no further callbacks): fail any waiter and release.</summary>
    public abstract void OnLoopStopped(Exception reason);

    /// <summary>Unregisters the operation so later callbacks are ignored. Idempotent.</summary>
    public void Release()
    {
        if (Interlocked.Exchange(ref _released, 1) == 0)
        {
            s_live.TryRemove(Id, out _);
            Node.Untrack(this);
        }
    }
}
