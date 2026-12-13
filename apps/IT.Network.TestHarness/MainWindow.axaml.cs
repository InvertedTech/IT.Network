using System.Globalization;

using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Threading;

using IT.HyperDHT;
using IT.HyperDHT.Native;

namespace IT.Network.TestHarness;

internal sealed partial class MainWindow : Window
{
    private const int MaxLogLines = 500;
    private readonly RawNodeSession _session = new();
    private readonly Queue<string> _log = new();
    private readonly DispatcherTimer _stateTimer = new() { Interval = TimeSpan.FromSeconds(2) };
    private CancellationTokenSource? _operation;
    private bool _nativeLoaded;

    public MainWindow()
    {
        InitializeComponent();
        _session.Log += line => Dispatcher.UIThread.Post(() => AppendLog(line));
        _session.Changed += () => Dispatcher.UIThread.Post(RefreshControls);
        _stateTimer.Tick += async (_, _) => await RefreshStateAsync();
        ShowNativeStatus();
        RefreshControls();
        Closing += OnClosing;
    }

    private void OnRecheckClicked(object? sender, RoutedEventArgs e) => ShowNativeStatus();

    // The load result is cached per process, so re-checking reflects the same real outcome; it never fabricates success.
    private void ShowNativeStatus()
    {
        var result = HyperDhtNativeLibrary.TryLoad();
        _nativeLoaded = result.IsLoaded;
        RuntimeText.Text = $"Runtime: {result.RuntimeIdentifier}";
        NativeStatusText.Text = result.IsLoaded
            ? "Native library: loaded"
            : $"Native library: unavailable — {result.FailureReason}";
        RefreshControls();
    }

    private void OnNetworkChanged(object? sender, SelectionChangedEventArgs e)
    {
        if (BootstrapBox is not null)
        {
            BootstrapBox.IsEnabled = SelectedNetwork == HarnessNetwork.Private && !_session.IsRunning;
            LocalPortBox.IsEnabled = SelectedNetwork == HarnessNetwork.Local && !_session.IsRunning;
        }
    }

    private HarnessNetwork SelectedNetwork => (HarnessNetwork)Math.Max(0, NetworkBox.SelectedIndex);

    private async void OnStartClicked(object? sender, RoutedEventArgs e) => await RunAsync("Starting node", async ct =>
    {
        ushort port = 0;
        if (SelectedNetwork == HarnessNetwork.Local
            && !ushort.TryParse(LocalPortBox.Text, NumberStyles.None, CultureInfo.InvariantCulture, out port) | port == 0)
        {
            throw new FormatException("The local bootstrap port must be 1-65535.");
        }

        await _session.StartAsync(SelectedNetwork, BootstrapBox.Text ?? string.Empty, port, ct);
        _stateTimer.Start();
        await RefreshStateAsync();
    });

    private async void OnStopClicked(object? sender, RoutedEventArgs e) => await RunAsync("Stopping node", async _ =>
    {
        _stateTimer.Stop();
        await _session.StopAsync();
        NodeStateText.Text = "Stopped";
    });

    private async void OnGenerateClicked(object? sender, RoutedEventArgs e) => await RunAsync("Generating key pair", _ =>
    {
        _session.GenerateKey();
        return Task.CompletedTask;
    });

    private async void OnImportClicked(object? sender, RoutedEventArgs e) => await RunAsync("Importing seed", _ =>
    {
        try
        {
            _session.ImportSeed(SeedBox.Text ?? string.Empty);
        }
        finally
        {
            SeedBox.Text = string.Empty;
        }

        return Task.CompletedTask;
    });

    private async void OnListenClicked(object? sender, RoutedEventArgs e) => await RunAsync("Listening", _session.ListenAsync);

    private async void OnUnlistenClicked(object? sender, RoutedEventArgs e) => await RunAsync("Stopping listener", _ => _session.StopListeningAsync());

    private async void OnConnectClicked(object? sender, RoutedEventArgs e) => await RunAsync("Connecting", async ct =>
        await _session.ConnectAsync(RemoteIdBox.Text ?? string.Empty, ct));

    private async void OnSendClicked(object? sender, RoutedEventArgs e) => await RunAsync("Sending", async ct =>
    {
        var connection = SelectedConnection();
        var text = MessageBox.Text ?? string.Empty;
        await RawNodeSession.SendAsync(connection, text, ct);
        AppendLog($"[{connection.ShortRemoteId}] sent: {text}");
        RefreshConnections();
    });

    private async void OnDisconnectClicked(object? sender, RoutedEventArgs e) => await RunAsync("Disconnecting", async _ =>
        await SelectedConnection().DisposeAsync());

    private void OnCancelClicked(object? sender, RoutedEventArgs e) => _operation?.Cancel();

    private PeerConnection SelectedConnection() =>
        ConnectionsList.SelectedItem as PeerConnection ?? throw new InvalidOperationException("Select a connection first.");

    // Runs one UI operation at a time with cancellation; real failures are logged, never hidden.
    private async Task RunAsync(string description, Func<CancellationToken, Task> action)
    {
        if (_operation is not null)
        {
            AppendLog($"Busy; {description} ignored");
            return;
        }

        using var operation = new CancellationTokenSource();
        _operation = operation;
        BusyText.Text = description + "…";
        CancelButton.IsEnabled = true;
        try
        {
            await action(operation.Token);
        }
        catch (OperationCanceledException) when (operation.IsCancellationRequested)
        {
            AppendLog($"{description}: cancelled");
        }
        catch (Exception ex) when (ex is HyperDhtException or InvalidOperationException or FormatException or ArgumentException
                                       or IOException or HyperDhtNativeUnavailableException or OperationCanceledException)
        {
            AppendLog($"{description} failed: {ex.Message}");
        }
        finally
        {
            _operation = null;
            BusyText.Text = string.Empty;
            CancelButton.IsEnabled = false;
            RefreshControls();
        }
    }

    private async Task RefreshStateAsync()
    {
        if (!_session.IsRunning)
        {
            return;
        }

        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            var s = await _session.GetStateAsync(timeout.Token);
            var local = _session.LocalBootstrapEndPoint is { } endPoint ? $" | local bootstrapper {endPoint}" : string.Empty;
            NodeStateText.Text = string.Create(CultureInfo.InvariantCulture,
                $"Online {s.IsOnline} | bootstrapped {s.IsBootstrapped} | persistent {s.IsPersistent} | degraded {s.IsDegraded} | UDP port {s.Port} | public endpoint {s.PublicEndPoint?.ToString() ?? "unavailable"}{local}");
        }
        catch (Exception ex) when (ex is HyperDhtException or OperationCanceledException or InvalidOperationException)
        {
            NodeStateText.Text = $"State unavailable: {ex.Message}";
        }

        RefreshConnections();
    }

    private void RefreshControls()
    {
        var running = _session.IsRunning;
        var idle = _operation is null;
        StartButton.IsEnabled = _nativeLoaded && !running;
        StopButton.IsEnabled = running;
        NetworkBox.IsEnabled = !running;
        BootstrapBox.IsEnabled = !running && SelectedNetwork == HarnessNetwork.Private;
        LocalPortBox.IsEnabled = !running && SelectedNetwork == HarnessNetwork.Local;
        GenerateButton.IsEnabled = _nativeLoaded && !_session.IsListening;
        ImportButton.IsEnabled = _nativeLoaded && !_session.IsListening;
        ListenButton.IsEnabled = running && !_session.IsListening && _session.PublicId is not null;
        UnlistenButton.IsEnabled = _session.IsListening;
        ConnectButton.IsEnabled = running;
        PublicIdBox.Text = _session.PublicId ?? string.Empty;
        _ = idle;
        RefreshConnections();
    }

    private void RefreshConnections()
    {
        var selected = (ConnectionsList.SelectedItem as PeerConnection)?.RemoteId;
        var items = _session.Connections;
        ConnectionsList.ItemsSource = items.Select(c => c).ToList();
        ConnectionsList.SelectedItem = items.FirstOrDefault(c => c.RemoteId == selected) ?? items.FirstOrDefault();
    }

    private void AppendLog(string line)
    {
        _log.Enqueue($"{DateTime.Now:HH:mm:ss} {line}");
        while (_log.Count > MaxLogLines)
        {
            _log.Dequeue();
        }

        LogBox.Text = string.Join(Environment.NewLine, _log);
        LogBox.CaretIndex = LogBox.Text.Length;
    }

    private async void OnClosing(object? sender, WindowClosingEventArgs e)
    {
        Closing -= OnClosing;
        if (_session.IsRunning)
        {
            e.Cancel = true;
            _stateTimer.Stop();
            _operation?.Cancel();
            await _session.DisposeAsync();
            Close();
        }
    }
}
