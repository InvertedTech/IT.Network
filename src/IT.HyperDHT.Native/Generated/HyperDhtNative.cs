using System.Runtime.InteropServices;

namespace IT.HyperDHT.Native.Interop
{
    public static unsafe partial class HyperDhtNative
    {
        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_keypair_generate(hyperdht_keypair_t* @out);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_keypair_from_seed(hyperdht_keypair_t* @out, [NativeTypeName("const uint8_t[32]")] byte* seed);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_keypair_zero(hyperdht_keypair_t* kp);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_opts_default(hyperdht_opts_t* opts);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        [return: NativeTypeName("hyperdht_t *")]
        public static extern hyperdht_s* hyperdht_create([NativeTypeName("uv_loop_t *")] uv_loop_s* loop, [NativeTypeName("const hyperdht_opts_t *")] hyperdht_opts_t* opts);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        [return: NativeTypeName("hyperdht_t *")]
        public static extern hyperdht_s* hyperdht_create_bootstrapper([NativeTypeName("uv_loop_t *")] uv_loop_s* loop, [NativeTypeName("const char *")] sbyte* host, [NativeTypeName("uint16_t")] ushort port, [NativeTypeName("const hyperdht_opts_t *")] hyperdht_opts_t* opts);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_bind([NativeTypeName("hyperdht_t *")] hyperdht_s* dht, [NativeTypeName("uint16_t")] ushort port);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        [return: NativeTypeName("uint16_t")]
        public static extern ushort hyperdht_port([NativeTypeName("const hyperdht_t *")] hyperdht_s* dht);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_client_socket_fd([NativeTypeName("const hyperdht_t *")] hyperdht_s* dht);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_server_socket_fd([NativeTypeName("const hyperdht_t *")] hyperdht_s* dht);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_is_destroyed([NativeTypeName("const hyperdht_t *")] hyperdht_s* dht);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_destroy([NativeTypeName("hyperdht_t *")] hyperdht_s* dht, [NativeTypeName("hyperdht_close_cb")] delegate* unmanaged[Cdecl]<void*, void> cb, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_free([NativeTypeName("hyperdht_t *")] hyperdht_s* dht);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_default_keypair([NativeTypeName("const hyperdht_t *")] hyperdht_s* dht, hyperdht_keypair_t* @out);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_connect_opts_default(hyperdht_connect_opts_t* opts);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_connect_ex([NativeTypeName("hyperdht_t *")] hyperdht_s* dht, [NativeTypeName("const uint8_t[32]")] byte* remote_pk, [NativeTypeName("const hyperdht_connect_opts_t *")] hyperdht_connect_opts_t* opts, [NativeTypeName("hyperdht_connect_cb")] delegate* unmanaged[Cdecl]<int, hyperdht_connection_t*, void*, void> cb, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_connect([NativeTypeName("hyperdht_t *")] hyperdht_s* dht, [NativeTypeName("const uint8_t[32]")] byte* remote_pk, [NativeTypeName("hyperdht_connect_cb")] delegate* unmanaged[Cdecl]<int, hyperdht_connection_t*, void*, void> cb, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        [return: NativeTypeName("hyperdht_server_t *")]
        public static extern hyperdht_server_s* hyperdht_server_create([NativeTypeName("hyperdht_t *")] hyperdht_s* dht);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_server_listen([NativeTypeName("hyperdht_server_t *")] hyperdht_server_s* srv, [NativeTypeName("const hyperdht_keypair_t *")] hyperdht_keypair_t* kp, [NativeTypeName("hyperdht_connection_cb")] delegate* unmanaged[Cdecl]<hyperdht_connection_t*, void*, void> cb, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_server_set_firewall([NativeTypeName("hyperdht_server_t *")] hyperdht_server_s* srv, [NativeTypeName("hyperdht_firewall_cb")] delegate* unmanaged[Cdecl]<byte*, sbyte*, ushort, void*, int> cb, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_server_close([NativeTypeName("hyperdht_server_t *")] hyperdht_server_s* srv, [NativeTypeName("hyperdht_close_cb")] delegate* unmanaged[Cdecl]<void*, void> cb, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_server_refresh([NativeTypeName("hyperdht_server_t *")] hyperdht_server_s* srv);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_immutable_put([NativeTypeName("hyperdht_t *")] hyperdht_s* dht, [NativeTypeName("const uint8_t *")] byte* value, [NativeTypeName("size_t")] nuint len, [NativeTypeName("hyperdht_done_cb")] delegate* unmanaged[Cdecl]<int, void*, void> cb, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_immutable_get([NativeTypeName("hyperdht_t *")] hyperdht_s* dht, [NativeTypeName("const uint8_t[32]")] byte* target, [NativeTypeName("hyperdht_value_cb")] delegate* unmanaged[Cdecl]<byte*, nuint, void*, void> cb, [NativeTypeName("hyperdht_done_cb")] delegate* unmanaged[Cdecl]<int, void*, void> done_cb, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_mutable_put([NativeTypeName("hyperdht_t *")] hyperdht_s* dht, [NativeTypeName("const hyperdht_keypair_t *")] hyperdht_keypair_t* kp, [NativeTypeName("const uint8_t *")] byte* value, [NativeTypeName("size_t")] nuint len, [NativeTypeName("uint64_t")] ulong seq, [NativeTypeName("hyperdht_done_cb")] delegate* unmanaged[Cdecl]<int, void*, void> cb, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_mutable_get([NativeTypeName("hyperdht_t *")] hyperdht_s* dht, [NativeTypeName("const uint8_t[32]")] byte* public_key, [NativeTypeName("uint64_t")] ulong min_seq, [NativeTypeName("hyperdht_mutable_cb")] delegate* unmanaged[Cdecl]<ulong, byte*, nuint, byte*, void*, void> cb, [NativeTypeName("hyperdht_done_cb")] delegate* unmanaged[Cdecl]<int, void*, void> done_cb, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        [return: NativeTypeName("hyperdht_query_t *")]
        public static extern hyperdht_query_s* hyperdht_immutable_get_ex([NativeTypeName("hyperdht_t *")] hyperdht_s* dht, [NativeTypeName("const uint8_t[32]")] byte* target, [NativeTypeName("hyperdht_value_cb")] delegate* unmanaged[Cdecl]<byte*, nuint, void*, void> cb, [NativeTypeName("hyperdht_done_cb")] delegate* unmanaged[Cdecl]<int, void*, void> done_cb, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        [return: NativeTypeName("hyperdht_query_t *")]
        public static extern hyperdht_query_s* hyperdht_mutable_get_ex([NativeTypeName("hyperdht_t *")] hyperdht_s* dht, [NativeTypeName("const uint8_t[32]")] byte* public_key, [NativeTypeName("uint64_t")] ulong min_seq, [NativeTypeName("hyperdht_mutable_cb")] delegate* unmanaged[Cdecl]<ulong, byte*, nuint, byte*, void*, void> cb, [NativeTypeName("hyperdht_done_cb")] delegate* unmanaged[Cdecl]<int, void*, void> done_cb, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        [return: NativeTypeName("hyperdht_stream_t *")]
        public static extern hyperdht_stream_s* hyperdht_stream_open([NativeTypeName("hyperdht_t *")] hyperdht_s* dht, [NativeTypeName("const hyperdht_connection_t *")] hyperdht_connection_t* conn, [NativeTypeName("hyperdht_close_cb")] delegate* unmanaged[Cdecl]<void*, void> on_open, [NativeTypeName("hyperdht_data_cb")] delegate* unmanaged[Cdecl]<byte*, nuint, void*, void> on_data, [NativeTypeName("hyperdht_close_cb")] delegate* unmanaged[Cdecl]<void*, void> on_close, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_stream_write([NativeTypeName("hyperdht_stream_t *")] hyperdht_stream_s* stream, [NativeTypeName("const uint8_t *")] byte* data, [NativeTypeName("size_t")] nuint len);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_stream_write_with_drain([NativeTypeName("hyperdht_stream_t *")] hyperdht_stream_s* stream, [NativeTypeName("const uint8_t *")] byte* data, [NativeTypeName("size_t")] nuint len, [NativeTypeName("hyperdht_drain_cb")] delegate* unmanaged[Cdecl]<hyperdht_stream_s*, void*, void> on_drain, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_stream_pause([NativeTypeName("hyperdht_stream_t *")] hyperdht_stream_s* stream);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_stream_resume([NativeTypeName("hyperdht_stream_t *")] hyperdht_stream_s* stream);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_stream_close([NativeTypeName("hyperdht_stream_t *")] hyperdht_stream_s* stream);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_stream_destroy([NativeTypeName("hyperdht_stream_t *")] hyperdht_stream_s* stream);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_stream_is_open([NativeTypeName("const hyperdht_stream_t *")] hyperdht_stream_s* stream);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_stream_path([NativeTypeName("const hyperdht_stream_t *")] hyperdht_stream_s* stream);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_stream_set_on_udp_message([NativeTypeName("hyperdht_stream_t *")] hyperdht_stream_s* stream, [NativeTypeName("hyperdht_udp_msg_cb")] delegate* unmanaged[Cdecl]<byte*, nuint, void*, void> cb, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_stream_send_udp([NativeTypeName("hyperdht_stream_t *")] hyperdht_stream_s* stream, [NativeTypeName("const uint8_t *")] byte* data, [NativeTypeName("size_t")] nuint len);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_stream_try_send_udp([NativeTypeName("hyperdht_stream_t *")] hyperdht_stream_s* stream, [NativeTypeName("const uint8_t *")] byte* data, [NativeTypeName("size_t")] nuint len);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_connect_and_open_stream([NativeTypeName("hyperdht_t *")] hyperdht_s* dht, [NativeTypeName("const uint8_t[32]")] byte* remote_pk, [NativeTypeName("hyperdht_connect_stream_cb")] delegate* unmanaged[Cdecl]<int, hyperdht_stream_s*, void*, void> on_connect, [NativeTypeName("hyperdht_close_cb")] delegate* unmanaged[Cdecl]<void*, void> on_open, [NativeTypeName("hyperdht_data_cb")] delegate* unmanaged[Cdecl]<byte*, nuint, void*, void> on_data, [NativeTypeName("hyperdht_close_cb")] delegate* unmanaged[Cdecl]<void*, void> on_close, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        [return: NativeTypeName("const char *")]
        public static extern sbyte* hyperdht_connect_strerror(int error);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        [return: NativeTypeName("const char *")]
        public static extern sbyte* hyperdht_query_strerror(int error);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        [return: NativeTypeName("const char *")]
        public static extern sbyte* hyperdht_call_strerror(int error);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        [return: NativeTypeName("const char *")]
        public static extern sbyte* hyperdht_system_strerror(int error);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_is_online([NativeTypeName("const hyperdht_t *")] hyperdht_s* dht);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_is_degraded([NativeTypeName("const hyperdht_t *")] hyperdht_s* dht);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_is_persistent([NativeTypeName("const hyperdht_t *")] hyperdht_s* dht);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_is_bootstrapped([NativeTypeName("const hyperdht_t *")] hyperdht_s* dht);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_is_suspended([NativeTypeName("const hyperdht_t *")] hyperdht_s* dht);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_on_bootstrapped([NativeTypeName("hyperdht_t *")] hyperdht_s* dht, [NativeTypeName("hyperdht_event_cb")] delegate* unmanaged[Cdecl]<void*, void> cb, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_on_network_change([NativeTypeName("hyperdht_t *")] hyperdht_s* dht, [NativeTypeName("hyperdht_event_cb")] delegate* unmanaged[Cdecl]<void*, void> cb, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_on_network_update([NativeTypeName("hyperdht_t *")] hyperdht_s* dht, [NativeTypeName("hyperdht_event_cb")] delegate* unmanaged[Cdecl]<void*, void> cb, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_on_persistent([NativeTypeName("hyperdht_t *")] hyperdht_s* dht, [NativeTypeName("hyperdht_event_cb")] delegate* unmanaged[Cdecl]<void*, void> cb, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_query_cancel([NativeTypeName("hyperdht_query_t *")] hyperdht_query_s* q);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_query_free([NativeTypeName("hyperdht_query_t *")] hyperdht_query_s* q);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_find_peer([NativeTypeName("hyperdht_t *")] hyperdht_s* dht, [NativeTypeName("const uint8_t[32]")] byte* public_key, [NativeTypeName("hyperdht_peer_cb")] delegate* unmanaged[Cdecl]<byte*, nuint, sbyte*, ushort, void*, void> on_reply, [NativeTypeName("hyperdht_done_cb")] delegate* unmanaged[Cdecl]<int, void*, void> on_done, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_find_peer_target([NativeTypeName("hyperdht_t *")] hyperdht_s* dht, [NativeTypeName("const uint8_t[32]")] byte* target, [NativeTypeName("hyperdht_peer_cb")] delegate* unmanaged[Cdecl]<byte*, nuint, sbyte*, ushort, void*, void> on_reply, [NativeTypeName("hyperdht_done_cb")] delegate* unmanaged[Cdecl]<int, void*, void> on_done, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_lookup([NativeTypeName("hyperdht_t *")] hyperdht_s* dht, [NativeTypeName("const uint8_t[32]")] byte* target, [NativeTypeName("hyperdht_peer_cb")] delegate* unmanaged[Cdecl]<byte*, nuint, sbyte*, ushort, void*, void> on_reply, [NativeTypeName("hyperdht_done_cb")] delegate* unmanaged[Cdecl]<int, void*, void> on_done, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_announce([NativeTypeName("hyperdht_t *")] hyperdht_s* dht, [NativeTypeName("const uint8_t[32]")] byte* target, [NativeTypeName("const hyperdht_keypair_t *")] hyperdht_keypair_t* kp, [NativeTypeName("const uint8_t *")] byte* relay_addresses, [NativeTypeName("size_t")] nuint relay_len, [NativeTypeName("uint64_t")] ulong bump, [NativeTypeName("hyperdht_done_cb")] delegate* unmanaged[Cdecl]<int, void*, void> on_done, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        [return: NativeTypeName("hyperdht_query_t *")]
        public static extern hyperdht_query_s* hyperdht_find_peer_ex([NativeTypeName("hyperdht_t *")] hyperdht_s* dht, [NativeTypeName("const uint8_t[32]")] byte* public_key, [NativeTypeName("hyperdht_peer_cb")] delegate* unmanaged[Cdecl]<byte*, nuint, sbyte*, ushort, void*, void> on_reply, [NativeTypeName("hyperdht_done_cb")] delegate* unmanaged[Cdecl]<int, void*, void> on_done, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        [return: NativeTypeName("hyperdht_query_t *")]
        public static extern hyperdht_query_s* hyperdht_find_peer_target_ex([NativeTypeName("hyperdht_t *")] hyperdht_s* dht, [NativeTypeName("const uint8_t[32]")] byte* target, [NativeTypeName("hyperdht_peer_cb")] delegate* unmanaged[Cdecl]<byte*, nuint, sbyte*, ushort, void*, void> on_reply, [NativeTypeName("hyperdht_done_cb")] delegate* unmanaged[Cdecl]<int, void*, void> on_done, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        [return: NativeTypeName("hyperdht_query_t *")]
        public static extern hyperdht_query_s* hyperdht_lookup_ex([NativeTypeName("hyperdht_t *")] hyperdht_s* dht, [NativeTypeName("const uint8_t[32]")] byte* target, [NativeTypeName("hyperdht_peer_cb")] delegate* unmanaged[Cdecl]<byte*, nuint, sbyte*, ushort, void*, void> on_reply, [NativeTypeName("hyperdht_done_cb")] delegate* unmanaged[Cdecl]<int, void*, void> on_done, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_unannounce([NativeTypeName("hyperdht_t *")] hyperdht_s* dht, [NativeTypeName("const uint8_t[32]")] byte* public_key, [NativeTypeName("const hyperdht_keypair_t *")] hyperdht_keypair_t* kp, [NativeTypeName("hyperdht_done_cb")] delegate* unmanaged[Cdecl]<int, void*, void> on_done, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_unannounce_target([NativeTypeName("hyperdht_t *")] hyperdht_s* dht, [NativeTypeName("const uint8_t[32]")] byte* target, [NativeTypeName("const hyperdht_keypair_t *")] hyperdht_keypair_t* kp, [NativeTypeName("hyperdht_done_cb")] delegate* unmanaged[Cdecl]<int, void*, void> on_done, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_suspend([NativeTypeName("hyperdht_t *")] hyperdht_s* dht);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_resume([NativeTypeName("hyperdht_t *")] hyperdht_s* dht);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_suspend_logged([NativeTypeName("hyperdht_t *")] hyperdht_s* dht, [NativeTypeName("hyperdht_log_cb")] delegate* unmanaged[Cdecl]<sbyte*, void*, void> log_cb, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_resume_logged([NativeTypeName("hyperdht_t *")] hyperdht_s* dht, [NativeTypeName("hyperdht_log_cb")] delegate* unmanaged[Cdecl]<sbyte*, void*, void> log_cb, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_destroy_force([NativeTypeName("hyperdht_t *")] hyperdht_s* dht, [NativeTypeName("hyperdht_close_cb")] delegate* unmanaged[Cdecl]<void*, void> cb, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_server_close_force([NativeTypeName("hyperdht_server_t *")] hyperdht_server_s* srv, [NativeTypeName("hyperdht_close_cb")] delegate* unmanaged[Cdecl]<void*, void> cb, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_server_suspend_logged([NativeTypeName("hyperdht_server_t *")] hyperdht_server_s* srv, [NativeTypeName("hyperdht_log_cb")] delegate* unmanaged[Cdecl]<sbyte*, void*, void> log_cb, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_hash([NativeTypeName("const uint8_t *")] byte* data, [NativeTypeName("size_t")] nuint len, [NativeTypeName("uint8_t[32]")] byte* @out);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        [return: NativeTypeName("uint64_t")]
        public static extern ulong hyperdht_connection_keep_alive([NativeTypeName("const hyperdht_t *")] hyperdht_s* dht);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        [return: NativeTypeName("size_t")]
        public static extern nuint hyperdht_to_array([NativeTypeName("const hyperdht_t *")] hyperdht_s* dht, [NativeTypeName("char *")] sbyte* hosts_flat, [NativeTypeName("uint16_t *")] ushort* ports, [NativeTypeName("size_t")] nuint cap);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_add_node([NativeTypeName("hyperdht_t *")] hyperdht_s* dht, [NativeTypeName("const char *")] sbyte* host, [NativeTypeName("uint16_t")] ushort port);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_remote_address([NativeTypeName("const hyperdht_t *")] hyperdht_s* dht, [NativeTypeName("char[46]")] sbyte* out_host, [NativeTypeName("uint16_t *")] ushort* out_port);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_server_suspend([NativeTypeName("hyperdht_server_t *")] hyperdht_server_s* srv);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_server_resume([NativeTypeName("hyperdht_server_t *")] hyperdht_server_s* srv);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_server_notify_online([NativeTypeName("hyperdht_server_t *")] hyperdht_server_s* srv);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_server_is_listening([NativeTypeName("const hyperdht_server_t *")] hyperdht_server_s* srv);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_server_public_key([NativeTypeName("const hyperdht_server_t *")] hyperdht_server_s* srv, [NativeTypeName("uint8_t[32]")] byte* @out);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_server_on_listening([NativeTypeName("hyperdht_server_t *")] hyperdht_server_s* srv, [NativeTypeName("hyperdht_event_cb")] delegate* unmanaged[Cdecl]<void*, void> cb, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_server_address([NativeTypeName("const hyperdht_server_t *")] hyperdht_server_s* srv, [NativeTypeName("char[46]")] sbyte* out_host, [NativeTypeName("uint16_t *")] ushort* out_port);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_server_set_holepunch([NativeTypeName("hyperdht_server_t *")] hyperdht_server_s* srv, [NativeTypeName("hyperdht_holepunch_cb")] delegate* unmanaged[Cdecl]<uint, uint, int, int, void*, int> cb, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_server_set_holepunch_enabled([NativeTypeName("hyperdht_server_t *")] hyperdht_server_s* srv, int enabled);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_firewall_done([NativeTypeName("hyperdht_firewall_done_t *")] hyperdht_firewall_done_s* done, int reject);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_server_set_firewall_async([NativeTypeName("hyperdht_server_t *")] hyperdht_server_s* srv, [NativeTypeName("hyperdht_firewall_async_cb")] delegate* unmanaged[Cdecl]<byte*, sbyte*, ushort, hyperdht_firewall_done_s*, void*, void> cb, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_server_set_reusable_socket([NativeTypeName("hyperdht_server_t *")] hyperdht_server_s* srv, int enabled);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_server_set_relay_through([NativeTypeName("hyperdht_server_t *")] hyperdht_server_s* srv, [NativeTypeName("const uint8_t *")] byte* relay_pk, [NativeTypeName("uint64_t")] ulong keep_alive_ms);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_connect_relay([NativeTypeName("hyperdht_t *")] hyperdht_s* dht, [NativeTypeName("const uint8_t *")] byte* remote_pk, [NativeTypeName("const uint8_t *")] byte* relay_pk, [NativeTypeName("uint64_t")] ulong relay_keep_alive_ms, [NativeTypeName("hyperdht_connect_cb")] delegate* unmanaged[Cdecl]<int, hyperdht_connection_t*, void*, void> cb, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_relay_stats_attempts([NativeTypeName("hyperdht_t *")] hyperdht_s* dht);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_relay_stats_successes([NativeTypeName("hyperdht_t *")] hyperdht_s* dht);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_relay_stats_aborts([NativeTypeName("hyperdht_t *")] hyperdht_s* dht);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_relay_opts_default(hyperdht_relay_opts_t* opts);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        [return: NativeTypeName("hyperdht_relay_t *")]
        public static extern hyperdht_relay_s* hyperdht_relay_create([NativeTypeName("hyperdht_t *")] hyperdht_s* dht, [NativeTypeName("const hyperdht_relay_opts_t *")] hyperdht_relay_opts_t* opts);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_relay_check([NativeTypeName("hyperdht_relay_t *")] hyperdht_relay_s* relay, [NativeTypeName("const uint8_t[32]")] byte* remote_pk);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_relay_accept([NativeTypeName("hyperdht_relay_t *")] hyperdht_relay_s* relay, [NativeTypeName("const hyperdht_connection_t *")] hyperdht_connection_t* conn);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_relay_get_stats([NativeTypeName("hyperdht_relay_t *")] hyperdht_relay_s* relay, hyperdht_relay_stats_t* @out);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_relay_close([NativeTypeName("hyperdht_relay_t *")] hyperdht_relay_s* relay, [NativeTypeName("hyperdht_close_cb")] delegate* unmanaged[Cdecl]<void*, void> cb, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_punch_stats_consistent([NativeTypeName("const hyperdht_t *")] hyperdht_s* dht);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_punch_stats_random([NativeTypeName("const hyperdht_t *")] hyperdht_s* dht);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_punch_stats_open([NativeTypeName("const hyperdht_t *")] hyperdht_s* dht);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        [return: NativeTypeName("uint64_t")]
        public static extern ulong hyperdht_busy_close_count();

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern int hyperdht_ping([NativeTypeName("hyperdht_t *")] hyperdht_s* dht, [NativeTypeName("const char *")] sbyte* host, [NativeTypeName("uint16_t")] ushort port, [NativeTypeName("hyperdht_ping_cb")] delegate* unmanaged[Cdecl]<int, void*, void> cb, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        [return: NativeTypeName("hyperdht_poll_t *")]
        public static extern hyperdht_poll_s* hyperdht_poll_start([NativeTypeName("hyperdht_t *")] hyperdht_s* dht, int fd, int events, [NativeTypeName("hyperdht_poll_cb")] delegate* unmanaged[Cdecl]<int, int, void*, void> cb, void* userdata);

        [DllImport("hyperdht", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        public static extern void hyperdht_poll_stop([NativeTypeName("hyperdht_poll_t *")] hyperdht_poll_s* handle);
    }
}
