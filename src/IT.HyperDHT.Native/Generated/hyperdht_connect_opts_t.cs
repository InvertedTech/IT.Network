namespace IT.HyperDHT.Native.Interop
{
    public unsafe partial struct hyperdht_connect_opts_t
    {
        [NativeTypeName("const hyperdht_keypair_t *")]
        public hyperdht_keypair_t* keypair;

        [NativeTypeName("const uint8_t *")]
        public byte* relay_through;

        [NativeTypeName("uint64_t")]
        public ulong relay_keep_alive_ms;

        public int fast_open;

        public int local_connection;

        public int reusable_socket;
    }
}
