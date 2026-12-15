namespace IT.HyperDHT.Native.Interop
{
    public partial struct hyperdht_relay_opts_t
    {
        [NativeTypeName("uint32_t")]
        public uint max_sessions;

        [NativeTypeName("uint32_t")]
        public uint max_sessions_per_key;

        [NativeTypeName("uint32_t")]
        public uint max_pairs;

        [NativeTypeName("uint32_t")]
        public uint max_pairs_per_key;

        [NativeTypeName("uint32_t")]
        public uint max_pending_pairings;

        [NativeTypeName("uint32_t")]
        public uint pairing_timeout_ms;

        [NativeTypeName("uint32_t")]
        public uint idle_timeout_ms;

        [NativeTypeName("uint32_t")]
        public uint ban_duration_ms;

        [NativeTypeName("uint64_t")]
        public ulong max_pair_bytes_per_sec;

        [NativeTypeName("uint64_t")]
        public ulong max_relay_bytes_per_sec;
    }
}
