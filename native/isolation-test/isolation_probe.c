/*
 * Network isolation probe (docs/02-transport.md, docs/phases/02.md).
 *
 * Drives the hyperdht C API through code paths that, before the IT.Network
 * fork patch, could fall back to the public HyperDHT bootstrap nodes. Run it
 * under strace (see native/isolation-test.sh), which asserts that no packet
 * goes to a non-loopback address.
 *
 *   isolation_probe no-seed      no bootstrap nodes at all
 *   isolation_probe silent-seed  only a silent loopback seed (queries stay in flight)
 *   isolation_probe testnet      loopback bootstrapper + server + client echo
 *                                (needs HAVE_BOOTSTRAPPER, i.e. the fork's C API)
 *
 * Exit codes: 0 completed; 1 usage/setup failure; 2 testnet echo did not complete.
 */
#include "hyperdht/hyperdht.h"

#include <uv.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uv_loop_t loop;
static uv_timer_t deadline_timer;
static int timed_out;
static int pending;

static void on_deadline(uv_timer_t* t) {
    (void)t;
    timed_out = 1;
}

/* Runs the loop until `pending` reaches zero or the deadline passes. */
static void run_until(uint64_t timeout_ms) {
    timed_out = 0;
    uv_timer_start(&deadline_timer, on_deadline, timeout_ms, 0);
    while (pending > 0 && !timed_out) uv_run(&loop, UV_RUN_ONCE);
    uv_timer_stop(&deadline_timer);
}

static void on_done(int err, void* ud) {
    printf("  %s: done (%d)\n", (const char*)ud, err);
    pending--;
}

static void on_peer(const uint8_t* v, size_t n, const char* h, uint16_t p, void* ud) {
    (void)v; (void)n; (void)h; (void)p; (void)ud;
}

static void on_value(const uint8_t* v, size_t n, void* ud) {
    (void)v; (void)n; (void)ud;
}

static void on_mutable(uint64_t seq, const uint8_t* v, size_t n, const uint8_t sig[64], void* ud) {
    (void)seq; (void)v; (void)n; (void)sig; (void)ud;
}

static void on_connect(int err, const hyperdht_connection_t* c, void* ud) {
    (void)c;
    printf("  %s: done (%d %s)\n", (const char*)ud, err, hyperdht_connect_strerror(err));
    pending--;
}

/* Binds a UDP socket on 127.0.0.1 that never reads; its port is a bootstrap
 * node that never answers, so queries stay in flight. */
static uint16_t open_silent_socket(uv_udp_t* sock) {
    struct sockaddr_in addr;
    struct sockaddr_storage name;
    int len = (int)sizeof(name);
    uv_udp_init(&loop, sock);
    uv_ip4_addr("127.0.0.1", 0, &addr);
    if (uv_udp_bind(sock, (const struct sockaddr*)&addr, 0) != 0) return 0;
    uv_udp_getsockname(sock, (struct sockaddr*)&name, &len);
    return ntohs(((struct sockaddr_in*)&name)->sin_port);
}

static void destroy_and_free(hyperdht_t** dhts, int count) {
    for (int i = 0; i < count; i++) if (dhts[i]) hyperdht_destroy(dhts[i], NULL, NULL);
    uv_run(&loop, UV_RUN_DEFAULT);
    for (int i = 0; i < count; i++) if (dhts[i]) hyperdht_free(dhts[i]);
}

/* Every operation that starts a DHT query, plus connect (find_peer + NAT sampling). */
static int run_queries(const char* const* nodes, size_t nodes_len, uint64_t timeout_ms) {
    hyperdht_opts_t opts;
    hyperdht_keypair_t kp;
    uint8_t target[32];
    uint8_t value[] = "isolation-probe";
    hyperdht_query_t* queries[4];

    hyperdht_opts_default(&opts);
    opts.use_public_bootstrap = 0;
    opts.nodes = nodes;
    opts.nodes_len = nodes_len;
    hyperdht_t* dht = hyperdht_create(&loop, &opts);
    if (!dht || hyperdht_bind(dht, 0) != 0) {
        fprintf(stderr, "create/bind failed\n");
        return 1;
    }
    hyperdht_keypair_generate(&kp);
    hyperdht_hash(kp.public_key, sizeof(kp.public_key), target);

    pending = 0;
    queries[0] = hyperdht_lookup_ex(dht, target, on_peer, on_done, "lookup");
    queries[1] = hyperdht_find_peer_ex(dht, kp.public_key, on_peer, on_done, "find_peer");
    queries[2] = hyperdht_immutable_get_ex(dht, target, on_value, on_done, "immutable_get");
    queries[3] = hyperdht_mutable_get_ex(dht, kp.public_key, 0, on_mutable, on_done, "mutable_get");
    for (int i = 0; i < 4; i++) if (queries[i]) pending++;
    if (hyperdht_announce(dht, target, &kp, NULL, 0, 0, on_done, "announce") == 0) pending++;
    if (hyperdht_immutable_put(dht, value, sizeof(value), on_done, "immutable_put") == 0) pending++;
    if (hyperdht_mutable_put(dht, &kp, value, sizeof(value), 1, on_done, "mutable_put") == 0) pending++;
    if (hyperdht_unannounce_target(dht, target, &kp, on_done, "unannounce") == 0) pending++;
    if (hyperdht_connect(dht, kp.public_key, on_connect, "connect") == 0) pending++;
    printf("  started %d operations\n", pending);

    run_until(timeout_ms);
    printf("  %d operations still pending after %llu ms (expected with a silent seed)\n",
           pending, (unsigned long long)timeout_ms);
    for (int i = 0; i < 4; i++) {
        if (!queries[i]) continue;
        hyperdht_query_cancel(queries[i]);
        hyperdht_query_free(queries[i]);
    }
    hyperdht_keypair_zero(&kp);
    destroy_and_free(&dht, 1);
    return 0;
}

#ifdef HAVE_BOOTSTRAPPER
static hyperdht_stream_t* server_stream;
static int echo_ok;
static const char echo_msg[] = "isolation-probe-echo";

static void on_server_data(const uint8_t* d, size_t n, void* ud) {
    (void)ud;
    hyperdht_stream_write(server_stream, d, n);
}

static void on_server_connection(const hyperdht_connection_t* c, void* ud) {
    printf("  server: connection from %s:%u\n", c->peer_host, c->peer_port);
    server_stream = hyperdht_stream_open((hyperdht_t*)ud, c, NULL, on_server_data, NULL, NULL);
}

static void on_listening(void* ud) {
    (void)ud;
    printf("  server: listening\n");
    pending--;
}

static void on_bootstrapped(void* ud) {
    (void)ud;
    printf("  node: bootstrapped\n");
    pending--;
}

static void on_client_open(void* ud) {
    printf("  client: stream open\n");
    hyperdht_stream_write(*(hyperdht_stream_t**)ud, (const uint8_t*)echo_msg, sizeof(echo_msg));
}

static void on_client_data(const uint8_t* d, size_t n, void* ud) {
    (void)ud;
    if (n == sizeof(echo_msg) && memcmp(d, echo_msg, n) == 0) {
        echo_ok = 1;
        printf("  client: echo received\n");
        pending--;
    }
}

static void on_client_stream(int err, hyperdht_stream_t* s, void* ud) {
    printf("  client: connect (%d %s)\n", err, hyperdht_connect_strerror(err));
    if (err != 0) { pending--; return; }
    *(hyperdht_stream_t**)ud = s;
}

static int run_testnet(void) {
    uv_udp_t probe;
    char bootstrap_addr[32];
    const char* nodes[1];
    hyperdht_opts_t opts;
    hyperdht_keypair_t kp;
    hyperdht_t* dhts[3] = {NULL, NULL, NULL};
    hyperdht_stream_t* client_stream = NULL;

    /* Reserve a free loopback port for the bootstrapper, then release it. */
    uint16_t port = open_silent_socket(&probe);
    uv_close((uv_handle_t*)&probe, NULL);
    uv_run(&loop, UV_RUN_NOWAIT);
    if (port == 0) return 1;
    snprintf(bootstrap_addr, sizeof(bootstrap_addr), "127.0.0.1:%u", port);
    nodes[0] = bootstrap_addr;

    dhts[0] = hyperdht_create_bootstrapper(&loop, "127.0.0.1", port, NULL);
    if (!dhts[0] || hyperdht_bind(dhts[0], 0) != 0) { fprintf(stderr, "bootstrapper failed\n"); return 1; }
    printf("  bootstrapper on %s\n", bootstrap_addr);

    hyperdht_opts_default(&opts);
    opts.use_public_bootstrap = 0;
    opts.host = "127.0.0.1";
    opts.nodes = nodes;
    opts.nodes_len = 1;
    dhts[1] = hyperdht_create(&loop, &opts);
    dhts[2] = hyperdht_create(&loop, &opts);
    if (!dhts[1] || !dhts[2] || hyperdht_bind(dhts[1], 0) != 0 || hyperdht_bind(dhts[2], 0) != 0) {
        fprintf(stderr, "node create/bind failed\n");
        return 1;
    }

    hyperdht_keypair_generate(&kp);
    pending = 2;
    hyperdht_on_bootstrapped(dhts[1], on_bootstrapped, NULL);
    hyperdht_on_bootstrapped(dhts[2], on_bootstrapped, NULL);
    run_until(10000);
    if (pending != 0) { fprintf(stderr, "nodes did not bootstrap\n"); destroy_and_free(dhts, 3); return 2; }

    hyperdht_server_t* srv = hyperdht_server_create(dhts[1]);
    hyperdht_server_on_listening(srv, on_listening, NULL);
    pending = 1;
    if (hyperdht_server_listen(srv, &kp, on_server_connection, dhts[1]) != 0) {
        fprintf(stderr, "listen failed\n");
        return 1;
    }
    run_until(10000);
    if (pending != 0) { fprintf(stderr, "server did not start listening\n"); destroy_and_free(dhts, 3); return 2; }
    for (int i = 0; i < 3; i++) {
        char hosts[8 * HYPERDHT_HOST_STRIDE];
        uint16_t ports[8];
        size_t n = hyperdht_to_array(dhts[i], hosts, ports, 8);
        printf("  node %d: port %u persistent=%d bootstrapped=%d table=%zu\n", i, hyperdht_port(dhts[i]),
               hyperdht_is_persistent(dhts[i]), hyperdht_is_bootstrapped(dhts[i]), n);
    }

    pending = 1;
    if (hyperdht_connect_and_open_stream(dhts[2], kp.public_key, on_client_stream, on_client_open,
                                         on_client_data, NULL, &client_stream) != 0) {
        fprintf(stderr, "connect failed to start\n");
        return 1;
    }
    run_until(20000);
    hyperdht_keypair_zero(&kp);
    destroy_and_free(dhts, 3);
    return echo_ok ? 0 : 2;
}
#endif

int main(int argc, char** argv) {
    int rc;
    if (argc != 2) {
        fprintf(stderr, "usage: %s no-seed|silent-seed|testnet\n", argv[0]);
        return 1;
    }
    uv_loop_init(&loop);
    uv_timer_init(&loop, &deadline_timer);

    if (strcmp(argv[1], "no-seed") == 0) {
        rc = run_queries(NULL, 0, 3000);
    } else if (strcmp(argv[1], "silent-seed") == 0) {
        uv_udp_t seed;
        char addr[32];
        const char* nodes[1] = {addr};
        uint16_t port = open_silent_socket(&seed);
        if (port == 0) return 1;
        snprintf(addr, sizeof(addr), "127.0.0.1:%u", port);
        rc = run_queries(nodes, 1, 3000);
        uv_close((uv_handle_t*)&seed, NULL);
    } else if (strcmp(argv[1], "testnet") == 0) {
#ifdef HAVE_BOOTSTRAPPER
        rc = run_testnet();
#else
        fprintf(stderr, "testnet needs hyperdht_create_bootstrapper\n");
        rc = 1;
#endif
    } else {
        fprintf(stderr, "unknown scenario %s\n", argv[1]);
        rc = 1;
    }

    uv_close((uv_handle_t*)&deadline_timer, NULL);
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
    printf("%s: exit %d\n", argv[1], rc);
    return rc;
}
