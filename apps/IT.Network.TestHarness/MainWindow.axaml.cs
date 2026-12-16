using System.Globalization;
using System.Security.Cryptography;

using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Threading;

using IT.Cryptography;
using IT.HyperDHT;
using IT.HyperDHT.Native;
using IT.Identity;
using IT.Network.Security;
using IT.Network.Swarm;

namespace IT.Network.TestHarness;

internal sealed partial class MainWindow : Window
{
    private const int MaxLogLines = 500;
    private readonly RawNodeSession _session = new();
    private readonly SwarmSession _swarm;
    private readonly ConnectivitySession _adaptive;
    private readonly IdentitySession _identity = new();
    private readonly Queue<string> _log = new();
    private readonly DispatcherTimer _stateTimer = new() { Interval = TimeSpan.FromSeconds(2) };
    private CancellationTokenSource? _operation;
    private bool _nativeLoaded;

    public MainWindow()
    {
        InitializeComponent();
        _swarm = new SwarmSession(_session);
        _adaptive = new ConnectivitySession(_session);
        _adaptive.Log += line => Dispatcher.UIThread.Post(() => AppendLog(line));
        _adaptive.Changed += () => Dispatcher.UIThread.Post(RefreshControls);
        _session.Log += line => Dispatcher.UIThread.Post(() => AppendLog(line));
        _session.Changed += () => Dispatcher.UIThread.Post(RefreshControls);
        _swarm.Log += line => Dispatcher.UIThread.Post(() => AppendLog(line));
        _swarm.Changed += () => Dispatcher.UIThread.Post(RefreshControls);
        _stateTimer.Tick += async (_, _) => await RefreshStateAsync();
        ShowNativeStatus();
        ProvidersText.Text = "Crypto providers: " + string.Join(" | ", _identity.DescribeProviders());
        SecureProviderText.Text = $"Provider: {_session.SecureProviderName} (TLS 1.3, SecP384r1MLKEM1024 hybrid key exchange, mutual ML-DSA-87 authentication)";
        RefreshControls();
        Closing += OnClosing;
        Closed += (_, _) => _identity.Dispose();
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

    private async void OnListenClicked(object? sender, RoutedEventArgs e) => await RunAsync("Listening", async ct =>
        await _session.ListenAsync(SecureBox.IsChecked == true ? _identity.CopyKey() : null, ct));

    private async void OnGenerateIdentityClicked(object? sender, RoutedEventArgs e) => await RunAsync("Generating identity", async ct =>
    {
        await Task.Run(_identity.Generate, ct);
        AppendLog($"Generated identity {_identity.PeerId}");
    });

    private async void OnSaveIdentityClicked(object? sender, RoutedEventArgs e) => await RunAsync("Saving identity", async ct =>
    {
        var path = KeyFileBox.Text ?? string.Empty;
        await _identity.SaveAsync(path, PassphraseBox.Text ?? string.Empty, ct);
        AppendLog($"Saved encrypted identity to {path}");
    });

    private async void OnLoadIdentityClicked(object? sender, RoutedEventArgs e) => await RunAsync("Loading identity", async ct =>
    {
        await _identity.LoadAsync(KeyFileBox.Text ?? string.Empty, PassphraseBox.Text ?? string.Empty, ct);
        AppendLog($"Loaded identity {_identity.PeerId}");
    });

    private async void OnUnlistenClicked(object? sender, RoutedEventArgs e) => await RunAsync("Stopping listener", _ => _session.StopListeningAsync());

    private async void OnConnectClicked(object? sender, RoutedEventArgs e) => await RunAsync("Connecting", async ct =>
    {
        if (SecureBox.IsChecked == true)
        {
            await _session.ConnectSecureAsync(RemoteIdBox.Text ?? string.Empty, ExpectedPeerIdBox.Text ?? string.Empty, _identity.CopyKey(), ct);
        }
        else
        {
            await _session.ConnectAsync(RemoteIdBox.Text ?? string.Empty, ct);
        }
    });

    private async void OnRekeyClicked(object? sender, RoutedEventArgs e) => await RunAsync("Rekeying", async ct =>
    {
        await SelectedConnection().UpdateKeysAsync(ct);
        RefreshConnections();
    });

    private void OnConnectionSelected(object? sender, SelectionChangedEventArgs e) => ShowSelectedSecurity();

    private void ShowSelectedSecurity() => SelectedSecurityText.Text = ConnectionsList.SelectedItem is PeerConnection connection
        ? "Security: " + connection.Security
        : "Security: no connection selected";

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

    private SwarmTopicKind SelectedTopicKind => (SwarmTopicKind)Math.Max(0, TopicKindBox.SelectedIndex);

    private SwarmJoinMode SelectedJoinMode => JoinModeBox.SelectedIndex switch
    {
        1 => SwarmJoinMode.Server,
        2 => SwarmJoinMode.Client,
        _ => SwarmJoinMode.Both,
    };

    private async void OnStartSwarmClicked(object? sender, RoutedEventArgs e) => await RunAsync("Starting swarm", _ =>
    {
        _swarm.Start(_identity.CopyKey());
        return Task.CompletedTask;
    });

    private async void OnStopSwarmClicked(object? sender, RoutedEventArgs e) => await RunAsync("Stopping swarm", _ => _swarm.StopAsync());

    private async void OnAnnounceSelfClicked(object? sender, RoutedEventArgs e) => await RunAsync("Announcing own peer topic", _swarm.AnnounceSelfAsync);

    private void OnGenerateSecretClicked(object? sender, RoutedEventArgs e)
    {
        TopicKindBox.SelectedIndex = (int)SwarmTopicKind.PrivateSecret;
        TopicBox.Text = SwarmSession.GenerateSecretHex();
    }

    private async void OnJoinClicked(object? sender, RoutedEventArgs e) => await RunAsync("Joining topic", ct =>
        _swarm.JoinAsync(SelectedTopicKind, TopicBox.Text ?? string.Empty, SelectedJoinMode, ct));

    private async void OnLeaveClicked(object? sender, RoutedEventArgs e) => await RunAsync("Leaving topic", ct =>
        _swarm.LeaveAsync(SelectedTopicKind, TopicBox.Text ?? string.Empty, ct));

    private async void OnConnectPeerClicked(object? sender, RoutedEventArgs e) => await RunAsync("Connecting to peer", async ct =>
        await _swarm.ConnectToPeerAsync(TargetPeerIdBox.Text ?? string.Empty, ct));

    private async void OnSwarmSendClicked(object? sender, RoutedEventArgs e) => await RunAsync("Sending", async ct =>
    {
        var peer = SelectedSwarmPeer();
        var text = SwarmMessageBox.Text ?? string.Empty;
        await _swarm.SendAsync(peer.Peer, text, ct);
        AppendLog($"[swarm] sent: {text}");
    });

    private async void OnSwarmTransferClicked(object? sender, RoutedEventArgs e) => await RunAsync("Sending stream", async ct =>
    {
        var peer = SelectedSwarmPeer();
        if (!int.TryParse(TransferSizeBox.Text, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var mebibytes) ||
            mebibytes > SwarmSession.MaxTransferBytes >> 20)
        {
            throw new FormatException($"Enter a size from 0 to {SwarmSession.MaxTransferBytes >> 20} MiB.");
        }

        await _swarm.SendTransferAsync(peer.Peer, (long)mebibytes << 20, ct);
    });

    private async void OnSwarmDisconnectClicked(object? sender, RoutedEventArgs e) => await RunAsync("Disconnecting", async _ =>
        await SelectedSwarmPeer().Peer.DisposeAsync());

    private async void OnStartAdaptiveClicked(object? sender, RoutedEventArgs e) => await RunAsync("Starting adaptive listener", ct =>
        _adaptive.StartAsync(_identity.CopyKey(), HolepunchBox.IsChecked == true, ct));

    private async void OnStopAdaptiveClicked(object? sender, RoutedEventArgs e) => await RunAsync("Stopping adaptive connectivity", _ => _adaptive.StopAsync());

    private async void OnStartRelayClicked(object? sender, RoutedEventArgs e) => await RunAsync("Starting relay", ct => _adaptive.StartRelayAsync(false, ct));

    private async void OnStartVolunteerClicked(object? sender, RoutedEventArgs e) => await RunAsync("Volunteering as relay", ct => _adaptive.StartRelayAsync(true, ct));

    private async void OnStopRelayClicked(object? sender, RoutedEventArgs e) => await RunAsync("Stopping relay", _ => _adaptive.StopRelayAsync());

    private async void OnRelayStatsClicked(object? sender, RoutedEventArgs e) => await RunAsync("Reading relay statistics", async ct =>
    {
        var s = await _adaptive.GetRelayStatisticsAsync(ct);
        AppendLog(s is null ? "Relay statistics: no relay running" : "Relay statistics: " + s);
    });

    private async void OnFindVolunteersClicked(object? sender, RoutedEventArgs e) => await RunAsync("Finding volunteer relays", async ct =>
    {
        foreach (var key in await _adaptive.FindVolunteersAsync(ct))
        {
            AppendLog($"Volunteer relay {key}");
        }
    });

    private void OnLocalDirectChanged(object? sender, RoutedEventArgs e) => _adaptive.AllowLocalDirect = LocalDirectBox.IsChecked == true;

    private async void OnAdaptiveConnectClicked(object? sender, RoutedEventArgs e) => await RunAsync("Connecting (adaptive)", async ct =>
        await _adaptive.ConnectAsync(AdaptiveRemoteKeyBox.Text ?? string.Empty, AdaptivePeerIdBox.Text ?? string.Empty, AdaptiveRelaysBox.Text ?? string.Empty,
            UseVolunteersBox.IsChecked == true, DirectUpgradeBox.IsChecked == true, ct));

    private async void OnAdaptiveSendClicked(object? sender, RoutedEventArgs e) => await RunAsync("Sending", async ct =>
    {
        var peer = SelectedAdaptivePeer();
        var text = AdaptiveMessageBox.Text ?? string.Empty;
        await ConnectivitySession.SendAsync(peer, text, ct);
        AppendLog($"[adaptive] sent: {text}");
    });

    private async void OnAdaptiveDisconnectClicked(object? sender, RoutedEventArgs e) => await RunAsync("Disconnecting", async _ =>
        await SelectedAdaptivePeer().DisposeAsync());

    private AdaptivePeer SelectedAdaptivePeer() =>
        AdaptivePeersList.SelectedItem as AdaptivePeer ?? throw new InvalidOperationException("Select an adaptive connection first.");

    private SwarmPeerItem SelectedSwarmPeer() =>
        SwarmPeersList.SelectedItem as SwarmPeerItem ?? throw new InvalidOperationException("Select a swarm peer first.");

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
                                       or IOException or HyperDhtNativeUnavailableException or OperationCanceledException
                                       or KeyFileException or CryptoAlgorithmUnavailableException or CryptographicException
                                       or UnauthorizedAccessException or SecureSessionException)
        {
            AppendLog(ex is SecureSessionException secure ? $"{description} failed: {secure.Error}: {secure.Message}" : $"{description} failed: {ex.Message}");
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
        SecureBox.IsEnabled = !_session.IsListening;
        UnlistenButton.IsEnabled = _session.IsListening;
        ConnectButton.IsEnabled = running;
        PublicIdBox.Text = _session.PublicId ?? string.Empty;
        SaveIdentityButton.IsEnabled = _identity.PeerId is not null;
        PeerIdBox.Text = _identity.PeerId?.ToString() ?? string.Empty;
        _ = idle;
        RefreshConnections();
        RefreshSwarm(running);
        RefreshAdaptive(running);
    }

    private void RefreshAdaptive(bool nodeRunning)
    {
        var adaptive = _adaptive.IsRunning;
        var relay = _adaptive.RelayKey is not null;
        StartAdaptiveButton.IsEnabled = nodeRunning && !adaptive && _identity.PeerId is not null;
        HolepunchBox.IsEnabled = !adaptive;
        StopAdaptiveButton.IsEnabled = adaptive || relay;
        AdaptiveConnectButton.IsEnabled = adaptive;
        StartRelayButton.IsEnabled = nodeRunning && !relay;
        StartVolunteerButton.IsEnabled = nodeRunning && !relay;
        StopRelayButton.IsEnabled = relay;
        RelayStatsButton.IsEnabled = relay;
        FindVolunteersButton.IsEnabled = nodeRunning;
        AdaptiveKeyBox.Text = _adaptive.ListenKey ?? string.Empty;
        RelayKeyBox.Text = _adaptive.RelayKey is { } key ? (_adaptive.IsVolunteering ? "volunteer " : "dedicated ") + key : string.Empty;
        var selected = AdaptivePeersList.SelectedItem;
        var peers = _adaptive.Peers;
        AdaptivePeersList.ItemsSource = peers.ToList();
        AdaptivePeersList.SelectedItem = peers.FirstOrDefault(p => ReferenceEquals(p, selected)) ?? peers.FirstOrDefault();
    }

    private void RefreshSwarm(bool nodeRunning)
    {
        var swarmRunning = _swarm.IsRunning;
        StartSwarmButton.IsEnabled = nodeRunning && !swarmRunning && _identity.PeerId is not null;
        StopSwarmButton.IsEnabled = swarmRunning;
        AnnounceSelfButton.IsEnabled = swarmRunning;
        JoinButton.IsEnabled = swarmRunning;
        LeaveButton.IsEnabled = swarmRunning;
        ConnectPeerButton.IsEnabled = swarmRunning;
        SwarmStateText.Text = swarmRunning
            ? $"Swarm: running as {_swarm.LocalPeer} | transport {_swarm.LocalAddress} | {_swarm.Peers.Count} peers"
            : "Swarm: stopped";
        var topics = _swarm.Topics;
        SwarmTopicsText.Text = topics.Count == 0 ? "Topics: none" : "Topics: " + string.Join("; ", topics);
        var selected = (SwarmPeersList.SelectedItem as SwarmPeerItem)?.Peer;
        var items = _swarm.Peers.Select(p => new SwarmPeerItem(p)).ToList();
        SwarmPeersList.ItemsSource = items;
        SwarmPeersList.SelectedItem = items.FirstOrDefault(i => ReferenceEquals(i.Peer, selected)) ?? items.FirstOrDefault();
    }

    private void RefreshConnections()
    {
        var selected = (ConnectionsList.SelectedItem as PeerConnection)?.RemoteId;
        var items = _session.Connections;
        ConnectionsList.ItemsSource = items.Select(c => c).ToList();
        ConnectionsList.SelectedItem = items.FirstOrDefault(c => c.RemoteId == selected) ?? items.FirstOrDefault();
        ShowSelectedSecurity();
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
