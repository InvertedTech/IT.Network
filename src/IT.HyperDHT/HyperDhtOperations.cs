using System.Net;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

using IT.HyperDHT.Native.Interop;

namespace IT.HyperDHT;

/// <summary>An outgoing connect. The native callback opens the stream synchronously, as the C API requires.</summary>
internal sealed class ConnectOperation(HyperDhtNode node) : NativeOperation(node)
{
    public TaskCompletionSource<StreamCore> Result { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

    // Connect has no native cancel: hyperdht_destroy settles it, or the post-loop sweep fails it.
    public override void OnNodeShutdown()
    {
    }

    public override void OnLoopStopped(Exception reason)
    {
        Result.TrySetException(reason);
        Release();
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    public static unsafe void OnConnect(int error, hyperdht_connection_t* connection, void* userdata)
    {
        var operation = Find<ConnectOperation>(userdata);
        if (operation is null)
        {
            return;
        }

        try
        {
            operation.Release();
            if (error != 0)
            {
                operation.Result.TrySetException(HyperDhtException.Create("connect", HyperDhtErrorDomain.Connect, error));
                return;
            }

            var dht = operation.Node.Instance.PointerOnLoop;
            if (dht is null)
            {
                operation.Result.TrySetException(new ObjectDisposedException(nameof(HyperDhtNode)));
                return;
            }

            var core = StreamCore.Open(operation.Node, dht, connection);
            if (core is null)
            {
                operation.Result.TrySetException(HyperDhtException.Create("hyperdht_stream_open", HyperDhtErrorDomain.Unavailable, 0));
                return;
            }

            if (!operation.Result.TrySetResult(core))
            {
                // The caller gave up (cancelled) before the connection completed.
                core.AbortOnLoop();
            }
        }
        catch (Exception ex)
        {
            operation.Result.TrySetException(ex);
            HyperDhtLog.CallbackFailed(operation.Node.Logger, "connect", ex);
        }
    }
}

/// <summary>A native call with a single completion callback and no cancel handle (announce, unannounce, puts).</summary>
/// <remarks>Cancelling the managed wait abandons it; the operation stays registered until native completion or node teardown.</remarks>
internal sealed class CompletionOperation(HyperDhtNode node, string name) : NativeOperation(node)
{
    public TaskCompletionSource Result { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public override void OnNodeShutdown()
    {
    }

    public override void OnLoopStopped(Exception reason)
    {
        Result.TrySetException(reason);
        Release();
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    public static unsafe void OnDone(int error, void* userdata)
    {
        var operation = Find<CompletionOperation>(userdata);
        if (operation is null)
        {
            return;
        }

        operation.Release();
        if (error == 0)
        {
            operation.Result.TrySetResult();
        }
        else
        {
            operation.Result.TrySetException(HyperDhtException.Create(operation.Name, HyperDhtErrorDomain.Query, error));
        }
    }

    private string Name => name;
}

/// <summary>
/// A cancelable <c>_ex</c> query. The handle is freed exactly once on the loop thread: in the done callback, or right
/// after the <c>_ex</c> call if done already fired synchronously, or at node shutdown. All of these happen before
/// <c>hyperdht_destroy</c>.
/// </summary>
internal abstract class QueryOperation(HyperDhtNode node, string name, CancellationToken cancellationToken) : NativeOperation(node)
{
    private unsafe hyperdht_query_s* _query; // loop thread only
    private bool _completed; // loop thread only
    private bool _shutdown; // loop thread only

    protected string Name => name;

    protected CancellationToken CancellationToken => cancellationToken;

    /// <summary>Loop thread: takes ownership of the handle returned by the <c>_ex</c> call.</summary>
    public unsafe void Attach(hyperdht_query_s* query)
    {
        if (query is null)
        {
            Release();
            throw HyperDhtException.Create(name, HyperDhtErrorDomain.Call, -1);
        }

        if (_completed)
        {
            HyperDhtNative.hyperdht_query_free(query);
        }
        else
        {
            _query = query;
        }
    }

    /// <summary>Loop thread: requests cancellation; done then fires with <c>HYPERDHT_ERR_CANCELLED</c>.</summary>
    public unsafe void CancelOnLoop()
    {
        if (!_completed && _query is not null)
        {
            HyperDhtNative.hyperdht_query_cancel(_query);
        }
    }

    public override void OnNodeShutdown()
    {
        _shutdown = true;
        CancelOnLoop();
        Complete(HyperDhtConstants.Cancelled);
    }

    public override void OnLoopStopped(Exception reason)
    {
        Fail(reason);
        Release();
    }

    protected virtual void OnPeer(ReadOnlySpan<byte> value, IPEndPoint from)
    {
    }

    protected virtual void OnValue(ReadOnlySpan<byte> value)
    {
    }

    protected virtual void OnMutable(ulong sequence, ReadOnlySpan<byte> value, ReadOnlySpan<byte> signature)
    {
    }

    protected abstract void Succeed();

    protected abstract void Cancel();

    protected abstract void Fail(Exception exception);

    private unsafe void Complete(int error)
    {
        if (_completed)
        {
            return;
        }

        _completed = true;
        if (_query is not null)
        {
            HyperDhtNative.hyperdht_query_free(_query);
            _query = null;
        }

        Release();
        if (_shutdown)
        {
            Fail(new ObjectDisposedException(nameof(HyperDhtNode)));
        }
        else if (error == 0)
        {
            Succeed();
        }
        else if (error == HyperDhtConstants.Cancelled)
        {
            Cancel();
        }
        else
        {
            Fail(HyperDhtException.Create(name, HyperDhtErrorDomain.Query, error));
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    public static unsafe void OnDone(int error, void* userdata)
    {
        var operation = Find<QueryOperation>(userdata);
        if (operation is null)
        {
            return;
        }

        try
        {
            operation.Complete(error);
        }
        catch (Exception ex)
        {
            operation.Fail(ex);
            HyperDhtLog.CallbackFailed(operation.Node.Logger, operation.Name, ex);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    public static unsafe void OnPeerReply(byte* value, nuint length, sbyte* fromHost, ushort fromPort, void* userdata)
    {
        var operation = Find<QueryOperation>(userdata);
        if (operation is null || value is null)
        {
            return;
        }

        try
        {
            var host = Marshal.PtrToStringUTF8((nint)fromHost);
            if (IPAddress.TryParse(host, out var address))
            {
                operation.OnPeer(new ReadOnlySpan<byte>(value, checked((int)length)), new IPEndPoint(address, fromPort));
            }
        }
        catch (Exception ex)
        {
            HyperDhtLog.CallbackFailed(operation.Node.Logger, operation.Name, ex);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    public static unsafe void OnValueReply(byte* value, nuint length, void* userdata)
    {
        var operation = Find<QueryOperation>(userdata);
        if (operation is null)
        {
            return;
        }

        try
        {
            operation.OnValue(value is null ? default : new ReadOnlySpan<byte>(value, checked((int)length)));
        }
        catch (Exception ex)
        {
            HyperDhtLog.CallbackFailed(operation.Node.Logger, operation.Name, ex);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    public static unsafe void OnMutableReply(ulong sequence, byte* value, nuint length, byte* signature, void* userdata)
    {
        var operation = Find<QueryOperation>(userdata);
        if (operation is null || signature is null)
        {
            return;
        }

        try
        {
            operation.OnMutable(
                sequence,
                value is null ? default : new ReadOnlySpan<byte>(value, checked((int)length)),
                new ReadOnlySpan<byte>(signature, 64));
        }
        catch (Exception ex)
        {
            HyperDhtLog.CallbackFailed(operation.Node.Logger, operation.Name, ex);
        }
    }
}

/// <summary>A query with a typed result.</summary>
internal abstract class QueryOperation<T>(HyperDhtNode node, string name, CancellationToken cancellationToken)
    : QueryOperation(node, name, cancellationToken)
{
    public TaskCompletionSource<T> Result { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

    protected abstract T GetResult();

    protected override void Succeed() => Result.TrySetResult(GetResult());

    protected override void Cancel() => Result.TrySetCanceled(CancellationToken);

    protected override void Fail(Exception exception) => Result.TrySetException(exception);
}

/// <summary>find_peer or lookup: collects decoded replies.</summary>
internal sealed class PeerQueryOperation(HyperDhtNode node, string name, bool isLookup, CancellationToken cancellationToken)
    : QueryOperation<IReadOnlyList<HyperDhtPeerReply>>(node, name, cancellationToken)
{
    /// <summary>Upper bound on retained replies per query.</summary>
    public const int MaxReplies = 1024;

    private readonly List<HyperDhtPeerReply> _replies = [];

    protected override void OnPeer(ReadOnlySpan<byte> value, IPEndPoint from)
    {
        if (_replies.Count >= MaxReplies)
        {
            return;
        }

        if (isLookup)
        {
            if (HyperDhtWireFormat.TryDecodeLookupValue(value, out var peers))
            {
                _replies.Add(new HyperDhtPeerReply(from, peers));
                return;
            }
        }
        else if (HyperDhtWireFormat.TryDecodePeerRecord(value, out var record))
        {
            _replies.Add(new HyperDhtPeerReply(from, [record!]));
            return;
        }

        HyperDhtLog.MalformedReply(Node.Logger, Name);
    }

    protected override IReadOnlyList<HyperDhtPeerReply> GetResult() => _replies;
}

/// <summary>immutable_get: the first verified value.</summary>
internal sealed class ImmutableGetOperation(HyperDhtNode node, CancellationToken cancellationToken)
    : QueryOperation<byte[]?>(node, "immutable_get", cancellationToken)
{
    private byte[]? _value;

    protected override void OnValue(ReadOnlySpan<byte> value) => _value ??= value.ToArray();

    protected override byte[]? GetResult() => _value;
}

/// <summary>mutable_get: the verified value with the highest sequence number.</summary>
internal sealed class MutableGetOperation(HyperDhtNode node, CancellationToken cancellationToken)
    : QueryOperation<HyperDhtMutableValue?>(node, "mutable_get", cancellationToken)
{
    private HyperDhtMutableValue? _value;

    protected override void OnMutable(ulong sequence, ReadOnlySpan<byte> value, ReadOnlySpan<byte> signature)
    {
        if (_value is null || sequence > _value.Sequence)
        {
            _value = new HyperDhtMutableValue(sequence, value.ToArray(), signature.ToArray());
        }
    }

    protected override HyperDhtMutableValue? GetResult() => _value;
}

/// <summary>Node-level event hooks; registered once for the node's lifetime.</summary>
internal sealed class NodeEventsOperation(HyperDhtNode node) : NativeOperation(node)
{
    public override void OnNodeShutdown()
    {
    }

    public override void OnLoopStopped(Exception reason) => Release();

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    public static unsafe void OnBootstrapped(void* userdata) => Find<NodeEventsOperation>(userdata)?.Node.RaiseEvent(HyperDhtNodeEvent.Bootstrapped);

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    public static unsafe void OnNetworkChange(void* userdata) => Find<NodeEventsOperation>(userdata)?.Node.RaiseEvent(HyperDhtNodeEvent.NetworkChanged);

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    public static unsafe void OnNetworkUpdate(void* userdata) => Find<NodeEventsOperation>(userdata)?.Node.RaiseEvent(HyperDhtNodeEvent.NetworkUpdated);

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    public static unsafe void OnPersistent(void* userdata) => Find<NodeEventsOperation>(userdata)?.Node.RaiseEvent(HyperDhtNodeEvent.Persistent);
}

internal static class HyperDhtConstants
{
    /// <summary><c>HYPERDHT_ERR_CANCELLED</c>.</summary>
    public const int Cancelled = -8;
}
