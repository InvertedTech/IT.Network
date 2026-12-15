using IT.HyperDHT.Native.Interop;

namespace IT.HyperDHT.Native.Tests;

public sealed unsafe class AbiLayoutTests
{
    // ITNET_ABI_PROBE_OUTPUT points to the output of native/abi-probe built and run for the current RID.
    private static string? ProbePath => Environment.GetEnvironmentVariable("ITNET_ABI_PROBE_OUTPUT");

    [Fact]
    public void Generated_struct_layouts_match_native_abi_probe()
    {
        var path = ProbePath;
        if (string.IsNullOrEmpty(path))
        {
            if (string.Equals(Environment.GetEnvironmentVariable("ITNET_REQUIRE_NATIVE"), "1", StringComparison.Ordinal))
            {
                Assert.Fail("ITNET_ABI_PROBE_OUTPUT is required when ITNET_REQUIRE_NATIVE=1.");
            }

            Assert.Skip("ITNET_ABI_PROBE_OUTPUT not set; native ABI probe was not run.");
        }

        var native = File.ReadAllLines(path)
            .Where(l => l.Contains('=', StringComparison.Ordinal))
            .ToDictionary(l => l[..l.IndexOf('=', StringComparison.Ordinal)], l => long.Parse(l[(l.IndexOf('=', StringComparison.Ordinal) + 1)..], System.Globalization.CultureInfo.InvariantCulture), StringComparer.Ordinal);

        var managed = new Dictionary<string, long>(StringComparer.Ordinal);
        Keypair(managed);
        Opts(managed);
        ConnectOpts(managed);
        Connection(managed);
        RelayOpts(managed);
        RelayStats(managed);

        // Alignment is checked natively only; every managed struct is sequential with natural alignment.
        var nativeComparable = native.Where(kv => !kv.Key.EndsWith(".align", StringComparison.Ordinal)).ToDictionary(kv => kv.Key, kv => kv.Value, StringComparer.Ordinal);
        Assert.Equal(nativeComparable.OrderBy(kv => kv.Key, StringComparer.Ordinal), managed.OrderBy(kv => kv.Key, StringComparer.Ordinal));
    }

    private static long Off(void* s, void* f) => (byte*)f - (byte*)s;

    private static void Keypair(Dictionary<string, long> m)
    {
        hyperdht_keypair_t v = default;
        var p = &v;
        m["hyperdht_keypair_t.size"] = sizeof(hyperdht_keypair_t);
        m["hyperdht_keypair_t.public_key"] = Off(p, &p->public_key);
        m["hyperdht_keypair_t.secret_key"] = Off(p, &p->secret_key);
    }

    private static void Opts(Dictionary<string, long> m)
    {
        hyperdht_opts_t v = default;
        var p = &v;
        m["hyperdht_opts_t.size"] = sizeof(hyperdht_opts_t);
        m["hyperdht_opts_t.port"] = Off(p, &p->port);
        m["hyperdht_opts_t.ephemeral"] = Off(p, &p->ephemeral);
        m["hyperdht_opts_t.use_public_bootstrap"] = Off(p, &p->use_public_bootstrap);
        m["hyperdht_opts_t.connection_keep_alive"] = Off(p, &p->connection_keep_alive);
        m["hyperdht_opts_t.seed"] = Off(p, &p->seed);
        m["hyperdht_opts_t.seed_is_set"] = Off(p, &p->seed_is_set);
        m["hyperdht_opts_t.host"] = Off(p, &p->host);
        m["hyperdht_opts_t.nodes"] = Off(p, &p->nodes);
        m["hyperdht_opts_t.nodes_len"] = Off(p, &p->nodes_len);
    }

    private static void ConnectOpts(Dictionary<string, long> m)
    {
        hyperdht_connect_opts_t v = default;
        var p = &v;
        m["hyperdht_connect_opts_t.size"] = sizeof(hyperdht_connect_opts_t);
        m["hyperdht_connect_opts_t.keypair"] = Off(p, &p->keypair);
        m["hyperdht_connect_opts_t.relay_through"] = Off(p, &p->relay_through);
        m["hyperdht_connect_opts_t.relay_keep_alive_ms"] = Off(p, &p->relay_keep_alive_ms);
        m["hyperdht_connect_opts_t.fast_open"] = Off(p, &p->fast_open);
        m["hyperdht_connect_opts_t.local_connection"] = Off(p, &p->local_connection);
        m["hyperdht_connect_opts_t.reusable_socket"] = Off(p, &p->reusable_socket);
    }

    private static void Connection(Dictionary<string, long> m)
    {
        hyperdht_connection_t v = default;
        var p = &v;
        m["hyperdht_connection_t.size"] = sizeof(hyperdht_connection_t);
        m["hyperdht_connection_t.remote_public_key"] = Off(p, &p->remote_public_key);
        m["hyperdht_connection_t.tx_key"] = Off(p, &p->tx_key);
        m["hyperdht_connection_t.rx_key"] = Off(p, &p->rx_key);
        m["hyperdht_connection_t.handshake_hash"] = Off(p, &p->handshake_hash);
        m["hyperdht_connection_t.remote_udx_id"] = Off(p, &p->remote_udx_id);
        m["hyperdht_connection_t.local_udx_id"] = Off(p, &p->local_udx_id);
        m["hyperdht_connection_t.peer_host"] = Off(p, &p->peer_host);
        m["hyperdht_connection_t.peer_port"] = Off(p, &p->peer_port);
        m["hyperdht_connection_t.is_initiator"] = Off(p, &p->is_initiator);
        m["hyperdht_connection_t.raw_stream"] = Off(p, &p->raw_stream);
        m["hyperdht_connection_t.udx_socket"] = Off(p, &p->udx_socket);
        m["hyperdht_connection_t._internal"] = Off(p, &p->_internal);
    }

    private static void RelayOpts(Dictionary<string, long> m)
    {
        hyperdht_relay_opts_t v = default;
        var p = &v;
        m["hyperdht_relay_opts_t.size"] = sizeof(hyperdht_relay_opts_t);
        m["hyperdht_relay_opts_t.max_sessions"] = Off(p, &p->max_sessions);
        m["hyperdht_relay_opts_t.max_sessions_per_key"] = Off(p, &p->max_sessions_per_key);
        m["hyperdht_relay_opts_t.max_pairs"] = Off(p, &p->max_pairs);
        m["hyperdht_relay_opts_t.max_pairs_per_key"] = Off(p, &p->max_pairs_per_key);
        m["hyperdht_relay_opts_t.max_pending_pairings"] = Off(p, &p->max_pending_pairings);
        m["hyperdht_relay_opts_t.pairing_timeout_ms"] = Off(p, &p->pairing_timeout_ms);
        m["hyperdht_relay_opts_t.idle_timeout_ms"] = Off(p, &p->idle_timeout_ms);
        m["hyperdht_relay_opts_t.ban_duration_ms"] = Off(p, &p->ban_duration_ms);
        m["hyperdht_relay_opts_t.max_pair_bytes_per_sec"] = Off(p, &p->max_pair_bytes_per_sec);
        m["hyperdht_relay_opts_t.max_relay_bytes_per_sec"] = Off(p, &p->max_relay_bytes_per_sec);
    }

    private static void RelayStats(Dictionary<string, long> m)
    {
        hyperdht_relay_stats_t v = default;
        var p = &v;
        m["hyperdht_relay_stats_t.size"] = sizeof(hyperdht_relay_stats_t);
        m["hyperdht_relay_stats_t.sessions"] = Off(p, &p->sessions);
        m["hyperdht_relay_stats_t.pending_pairings"] = Off(p, &p->pending_pairings);
        m["hyperdht_relay_stats_t.active_pairs"] = Off(p, &p->active_pairs);
        m["hyperdht_relay_stats_t.pairs_total"] = Off(p, &p->pairs_total);
        m["hyperdht_relay_stats_t.bytes_relayed"] = Off(p, &p->bytes_relayed);
        m["hyperdht_relay_stats_t.sessions_refused"] = Off(p, &p->sessions_refused);
        m["hyperdht_relay_stats_t.pairs_refused"] = Off(p, &p->pairs_refused);
        m["hyperdht_relay_stats_t.pairs_closed_idle"] = Off(p, &p->pairs_closed_idle);
        m["hyperdht_relay_stats_t.pairs_closed_rate"] = Off(p, &p->pairs_closed_rate);
        m["hyperdht_relay_stats_t.bans"] = Off(p, &p->bans);
        m["hyperdht_relay_stats_t.saturated"] = Off(p, &p->saturated);
    }
}
