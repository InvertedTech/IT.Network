namespace IT.HyperDHT.Native.Interop
{
    public partial struct hyperdht_relay_stats_t
    {
        [NativeTypeName("uint64_t")]
        public ulong sessions;

        [NativeTypeName("uint64_t")]
        public ulong pending_pairings;

        [NativeTypeName("uint64_t")]
        public ulong active_pairs;

        [NativeTypeName("uint64_t")]
        public ulong pairs_total;

        [NativeTypeName("uint64_t")]
        public ulong bytes_relayed;

        [NativeTypeName("uint64_t")]
        public ulong sessions_refused;

        [NativeTypeName("uint64_t")]
        public ulong pairs_refused;

        [NativeTypeName("uint64_t")]
        public ulong pairs_closed_idle;

        [NativeTypeName("uint64_t")]
        public ulong pairs_closed_rate;

        [NativeTypeName("uint64_t")]
        public ulong bans;

        [NativeTypeName("uint64_t")]
        public ulong saturated;
    }
}
