using System.Runtime.CompilerServices;

namespace IT.HyperDHT.Native.Interop
{
    public unsafe partial struct hyperdht_connection_t
    {
        [NativeTypeName("uint8_t[32]")]
        public _remote_public_key_e__FixedBuffer remote_public_key;

        [NativeTypeName("uint8_t[32]")]
        public _tx_key_e__FixedBuffer tx_key;

        [NativeTypeName("uint8_t[32]")]
        public _rx_key_e__FixedBuffer rx_key;

        [NativeTypeName("uint8_t[64]")]
        public _handshake_hash_e__FixedBuffer handshake_hash;

        [NativeTypeName("uint32_t")]
        public uint remote_udx_id;

        [NativeTypeName("uint32_t")]
        public uint local_udx_id;

        [NativeTypeName("char[46]")]
        public _peer_host_e__FixedBuffer peer_host;

        [NativeTypeName("uint16_t")]
        public ushort peer_port;

        public int is_initiator;

        public void* raw_stream;

        public void* udx_socket;

        public void* _internal;

        [InlineArray(32)]
        public partial struct _remote_public_key_e__FixedBuffer
        {
            public byte e0;
        }

        [InlineArray(32)]
        public partial struct _tx_key_e__FixedBuffer
        {
            public byte e0;
        }

        [InlineArray(32)]
        public partial struct _rx_key_e__FixedBuffer
        {
            public byte e0;
        }

        [InlineArray(64)]
        public partial struct _handshake_hash_e__FixedBuffer
        {
            public byte e0;
        }

        [InlineArray(46)]
        public partial struct _peer_host_e__FixedBuffer
        {
            public sbyte e0;
        }
    }
}
