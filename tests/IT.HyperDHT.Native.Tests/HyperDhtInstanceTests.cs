using IT.HyperDHT.Native.Interop;

namespace IT.HyperDHT.Native.Tests;

public sealed class HyperDhtInstanceTests
{
    private static readonly TimeSpan Timeout = NativeTestEnvironment.Timeout;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly unsafe HyperDhtWork<int> s_isDestroyed = static dht => HyperDhtNative.hyperdht_is_destroyed(dht);
    private static readonly unsafe HyperDhtWork<int> s_noop = static _ => 0;

    private static unsafe Task<Task> DisposeFromLoopThread(HyperDhtInstance instance) =>
        instance.RunAsync(_ => instance.DisposeAsync().AsTask());

    [Fact]
    public async Task Create_run_and_dispose_follow_the_native_teardown_contract()
    {
        NativeTestEnvironment.RequireNativeOrSkip();
        var instance = await HyperDhtInstance.CreateAsync(Ct).WaitAsync(Timeout, Ct);

        var destroyed = await instance.RunAsync(s_isDestroyed, Ct).WaitAsync(Timeout, Ct);
        Assert.Equal(0, destroyed);

        await instance.DisposeAsync().AsTask().WaitAsync(Timeout, Ct);
        await instance.DisposeAsync().AsTask().WaitAsync(Timeout, Ct);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => instance.RunAsync(s_noop, Ct));
    }

    [Fact]
    public async Task Repeated_create_dispose_cycles_complete()
    {
        NativeTestEnvironment.RequireNativeOrSkip();
        for (var i = 0; i < 5; i++)
        {
            var instance = await HyperDhtInstance.CreateAsync(Ct).WaitAsync(Timeout, Ct);
            await instance.DisposeAsync().AsTask().WaitAsync(Timeout, Ct);
        }
    }

    [Fact]
    public async Task Concurrent_calls_racing_disposal_either_complete_or_report_disposed()
    {
        NativeTestEnvironment.RequireNativeOrSkip();
        var instance = await HyperDhtInstance.CreateAsync(Ct).WaitAsync(Timeout, Ct);
        using var start = new ManualResetEventSlim();

        var callers = Enumerable.Range(0, 8).Select(_ => Task.Run(async () =>
        {
            start.Wait(Timeout, Ct);
            int completed = 0, disposed = 0;
            for (var i = 0; i < 200; i++)
            {
                try
                {
                    await instance.RunAsync(s_isDestroyed);
                    completed++;
                }
                catch (ObjectDisposedException)
                {
                    disposed++;
                }
            }

            return (completed, disposed);
        })).ToArray();

        start.Set();
        await Task.Delay(5, Ct);
        await instance.DisposeAsync().AsTask().WaitAsync(Timeout, Ct);

        var results = await Task.WhenAll(callers).WaitAsync(Timeout, Ct);
        Assert.Equal(8 * 200, results.Sum(r => r.completed + r.disposed));
    }

    [Fact]
    public async Task Disposal_requested_from_the_loop_thread_completes()
    {
        NativeTestEnvironment.RequireNativeOrSkip();
        var instance = await HyperDhtInstance.CreateAsync(Ct).WaitAsync(Timeout, Ct);

        var disposal = await DisposeFromLoopThread(instance).WaitAsync(Timeout, Ct);
        await disposal.WaitAsync(Timeout, Ct);
    }

    [Fact]
    public async Task Pre_cancelled_creation_does_not_start_a_loop()
    {
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => HyperDhtInstance.CreateAsync(cts.Token));
    }
}
