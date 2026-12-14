using System.Net;
using System.Net.Sockets;

namespace IT.Network.NatProbe;

/// <summary>Reduces addresses to their class (plus port) unless full addresses were requested.</summary>
internal static class AddressRedaction
{
    public static string? Describe(IPEndPoint? endPoint, bool showAddresses)
    {
        if (endPoint is null)
        {
            return null;
        }

        return showAddresses ? endPoint.ToString() : $"{Classify(endPoint.Address)}:{endPoint.Port}";
    }

    public static string Classify(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        if (IPAddress.IsLoopback(address))
        {
            return "loopback";
        }

        if (address.AddressFamily != AddressFamily.InterNetwork)
        {
            return "ipv6";
        }

        Span<byte> b = stackalloc byte[4];
        address.TryWriteBytes(b, out _);
        return b[0] switch
        {
            0 => "unspecified",
            10 => "private",
            172 when b[1] is >= 16 and <= 31 => "private",
            192 when b[1] == 168 => "private",
            100 when b[1] is >= 64 and <= 127 => "cgnat",
            169 when b[1] == 254 => "link-local",
            >= 224 => "reserved",
            _ => "public",
        };
    }
}
