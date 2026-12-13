using System.Runtime.InteropServices;

namespace IT.HyperDHT.Native.Interop
{
    public static unsafe partial class LibUvNative
    {
        [DllImport("uv", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        [return: NativeTypeName("unsigned int")]
        public static extern uint uv_version();

        [DllImport("uv", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int uv_loop_init([NativeTypeName("uv_loop_t *")] uv_loop_s* loop);

        [DllImport("uv", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int uv_loop_close([NativeTypeName("uv_loop_t *")] uv_loop_s* loop);

        [DllImport("uv", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        [return: NativeTypeName("size_t")]
        public static extern nuint uv_loop_size();

        [DllImport("uv", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int uv_run([NativeTypeName("uv_loop_t *")] uv_loop_s* param0, uv_run_mode mode);

        [DllImport("uv", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void uv_stop([NativeTypeName("uv_loop_t *")] uv_loop_s* param0);

        [DllImport("uv", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        [return: NativeTypeName("const char *")]
        public static extern sbyte* uv_strerror(int err);

        [DllImport("uv", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        [return: NativeTypeName("const char *")]
        public static extern sbyte* uv_err_name(int err);

        [DllImport("uv", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        [return: NativeTypeName("size_t")]
        public static extern nuint uv_handle_size(uv_handle_type type);

        [DllImport("uv", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void uv_close([NativeTypeName("uv_handle_t *")] uv_handle_s* handle, [NativeTypeName("uv_close_cb")] delegate* unmanaged[Cdecl]<uv_handle_s*, void> close_cb);

        [DllImport("uv", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int uv_async_init([NativeTypeName("uv_loop_t *")] uv_loop_s* param0, [NativeTypeName("uv_async_t *")] uv_async_s* async, [NativeTypeName("uv_async_cb")] delegate* unmanaged[Cdecl]<uv_async_s*, void> async_cb);

        [DllImport("uv", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int uv_async_send([NativeTypeName("uv_async_t *")] uv_async_s* async);
    }
}
