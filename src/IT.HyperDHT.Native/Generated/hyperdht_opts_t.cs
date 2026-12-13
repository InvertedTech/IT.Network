using System.Runtime.CompilerServices;

namespace IT.HyperDHT.Native.Interop
{
    public unsafe partial struct hyperdht_opts_t
    {
        [NativeTypeName("uint16_t")]
        public ushort port;

        public int ephemeral;

        public int use_public_bootstrap;

        [NativeTypeName("uint64_t")]
        public ulong connection_keep_alive;

        [NativeTypeName("uint8_t[32]")]
        public _seed_e__FixedBuffer seed;

        public int seed_is_set;

        [NativeTypeName("uint32_t")]
        public uint _pad0;

        [NativeTypeName("const char *")]
        public sbyte* host;

        [NativeTypeName("const char *const *")]
        public sbyte** nodes;

        [NativeTypeName("size_t")]
        public nuint nodes_len;

        [InlineArray(32)]
        public partial struct _seed_e__FixedBuffer
        {
            public byte e0;
        }
    }
}
