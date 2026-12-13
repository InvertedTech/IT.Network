namespace IT.HyperDHT.Native.Tests;

public sealed class UvLoopThreadTests
{
    private static readonly TimeSpan Timeout = NativeTestEnvironment.Timeout;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Work_runs_on_the_loop_thread_and_continuations_do_not()
    {
        NativeTestEnvironment.RequireNativeOrSkip();
        var loop = await UvLoopThread.StartAsync("test loop");
        try
        {
            var callerThread = Environment.CurrentManagedThreadId;
            var loopThreadId = await loop.InvokeAsync(() =>
            {
                Assert.True(loop.IsOnLoopThread);
                return Environment.CurrentManagedThreadId;
            }, Ct).WaitAsync(Timeout, Ct);

            Assert.NotEqual(callerThread, loopThreadId);
            Assert.False(loop.IsOnLoopThread);
            Assert.NotEqual(loopThreadId, Environment.CurrentManagedThreadId);
        }
        finally
        {
            await loop.StopAsync().WaitAsync(Timeout, Ct);
        }
    }

    [Fact]
    public async Task Exception_in_work_faults_only_that_call()
    {
        NativeTestEnvironment.RequireNativeOrSkip();
        var loop = await UvLoopThread.StartAsync("test loop");
        try
        {
            await Assert.ThrowsAsync<InvalidOperationException>(
                () => loop.InvokeAsync<int>(() => throw new InvalidOperationException("boom"), Ct).WaitAsync(Timeout, Ct));

            Assert.Equal(42, await loop.InvokeAsync(() => 42, Ct).WaitAsync(Timeout, Ct));
        }
        finally
        {
            await loop.StopAsync().WaitAsync(Timeout, Ct);
        }
    }

    [Fact]
    public async Task Cancellation_before_execution_prevents_the_work_from_running()
    {
        NativeTestEnvironment.RequireNativeOrSkip();
        var loop = await UvLoopThread.StartAsync("test loop");
        using var gate = new ManualResetEventSlim();
        try
        {
            var blocker = loop.InvokeAsync(() => gate.Wait(Timeout, Ct), Ct);
            using var cts = new CancellationTokenSource();
            var ran = false;
            var queued = loop.InvokeAsync(() => ran = true, cts.Token);

            await cts.CancelAsync();
            gate.Set();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => queued.WaitAsync(Timeout, Ct));
            await blocker.WaitAsync(Timeout, Ct);
            await loop.InvokeAsync(() => { }, Ct).WaitAsync(Timeout, Ct);
            Assert.False(ran);
        }
        finally
        {
            gate.Set();
            await loop.StopAsync().WaitAsync(Timeout, Ct);
        }
    }

    [Fact]
    public async Task Full_queue_applies_backpressure_until_the_loop_drains()
    {
        NativeTestEnvironment.RequireNativeOrSkip();
        var loop = await UvLoopThread.StartAsync("test loop", queueCapacity: 1);
        using var gate = new ManualResetEventSlim();
        using var running = new ManualResetEventSlim();
        try
        {
            var blocker = loop.InvokeAsync(() =>
            {
                running.Set();
                gate.Wait(Timeout, Ct);
            }, Ct);
            Assert.True(running.Wait(Timeout, Ct));

            var queued = loop.InvokeAsync(() => 1, Ct);
            var waiting = loop.InvokeAsync(() => 2, Ct);
            await Task.Delay(100, Ct);
            Assert.False(waiting.IsCompleted);

            gate.Set();
            Assert.Equal(1, await queued.WaitAsync(Timeout, Ct));
            Assert.Equal(2, await waiting.WaitAsync(Timeout, Ct));
            await blocker.WaitAsync(Timeout, Ct);
        }
        finally
        {
            gate.Set();
            await loop.StopAsync().WaitAsync(Timeout, Ct);
        }
    }

    [Fact]
    public async Task Stop_fails_queued_and_later_work_with_ObjectDisposedException()
    {
        NativeTestEnvironment.RequireNativeOrSkip();
        var loop = await UvLoopThread.StartAsync("test loop");
        using var gate = new ManualResetEventSlim();
        using var running = new ManualResetEventSlim();
        var ranQueued = false;
        var ranAfterStop = false;

        var stopper = loop.InvokeAsync(() =>
        {
            running.Set();
            gate.Wait(Timeout, Ct);
            loop.RequestStop();
            loop.RequestStop();
        }, Ct);
        Assert.True(running.Wait(Timeout, Ct));
        var queued = loop.InvokeAsync(() => ranQueued = true, Ct);
        gate.Set();

        await stopper.WaitAsync(Timeout, Ct);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => queued.WaitAsync(Timeout, Ct));
        await loop.Completion.WaitAsync(Timeout, Ct);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => loop.InvokeAsync(() => ranAfterStop = true, Ct).WaitAsync(Timeout, Ct));
        await loop.StopAsync().WaitAsync(Timeout, Ct);

        Assert.False(ranQueued);
        Assert.False(ranAfterStop);
    }

    [Fact]
    public async Task Loop_only_members_reject_other_threads()
    {
        NativeTestEnvironment.RequireNativeOrSkip();
        var loop = await UvLoopThread.StartAsync("test loop");
        try
        {
            Assert.Throws<InvalidOperationException>(loop.RequestStop);
            Assert.Throws<InvalidOperationException>(() => loop.RegisterAfterDrain(() => { }));
        }
        finally
        {
            await loop.StopAsync().WaitAsync(Timeout, Ct);
        }
    }
}
