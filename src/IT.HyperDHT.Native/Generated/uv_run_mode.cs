namespace IT.HyperDHT.Native.Interop
{
    [NativeTypeName("unsigned int")]
    public enum uv_run_mode : uint
    {
        UV_RUN_DEFAULT = 0,
        UV_RUN_ONCE,
        UV_RUN_NOWAIT,
    }
}
