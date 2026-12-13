using IT.HyperDHT.Native.Interop;
using Microsoft.Win32.SafeHandles;

namespace IT.HyperDHT.Native;

/// <summary>
/// Owns a <c>hyperdht_t*</c>. Releasing calls <c>hyperdht_free</c>, which upstream permits only on the loop thread
/// after <c>hyperdht_destroy</c> and a full <c>uv_run</c> drain; <see cref="HyperDhtInstance"/> guarantees this by
/// disposing the handle from <see cref="UvLoopThread.RegisterAfterDrain"/>. Callers add a reference
/// (<see cref="System.Runtime.InteropServices.SafeHandle.DangerousAddRef"/>) around each native call so the pointer
/// cannot be freed while in use.
/// </summary>
internal sealed unsafe class HyperDhtHandle : SafeHandleZeroOrMinusOneIsInvalid
{
    public HyperDhtHandle()
        : base(ownsHandle: true)
    {
    }

    internal HyperDhtHandle(hyperdht_s* dht)
        : base(ownsHandle: true) => SetHandle((nint)dht);

    internal hyperdht_s* Pointer => (hyperdht_s*)handle;

    protected override bool ReleaseHandle()
    {
        HyperDhtNative.hyperdht_free((hyperdht_s*)handle);
        return true;
    }
}
