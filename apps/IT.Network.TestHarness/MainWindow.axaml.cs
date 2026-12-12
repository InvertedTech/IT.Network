using Avalonia.Controls;
using Avalonia.Interactivity;
using IT.HyperDHT.Native;

namespace IT.Network.TestHarness;

internal sealed partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        ShowNativeStatus();
    }

    private void OnRecheckClicked(object? sender, RoutedEventArgs e) => ShowNativeStatus();

    // The load result is cached per process, so re-checking reflects the same real outcome; it never fabricates success.
    private void ShowNativeStatus()
    {
        var result = HyperDhtNativeLibrary.TryLoad();
        RuntimeText.Text = $"Runtime: {result.RuntimeIdentifier}";
        NativeStatusText.Text = result.IsLoaded
            ? "Native library: loaded"
            : $"Native library: unavailable — {result.FailureReason}";
    }
}
