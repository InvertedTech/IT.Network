using System.Runtime.CompilerServices;

namespace IT.HyperDHT.Native.Interop
{
    public partial struct hyperdht_keypair_t
    {
        [NativeTypeName("uint8_t[32]")]
        public _public_key_e__FixedBuffer public_key;

        [NativeTypeName("uint8_t[64]")]
        public _secret_key_e__FixedBuffer secret_key;

        [InlineArray(32)]
        public partial struct _public_key_e__FixedBuffer
        {
            public byte e0;
        }

        [InlineArray(64)]
        public partial struct _secret_key_e__FixedBuffer
        {
            public byte e0;
        }
    }
}
