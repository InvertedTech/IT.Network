/* Prints sizeof/alignof/offsetof for every struct in hyperdht.h that crosses the managed boundary by value.
 * Output format: "<type>.size=N", "<type>.align=N", "<type>.<field>=OFFSET". The managed ABI test compares
 * this output with the generated C# layouts. Build with the same compiler/ABI as libhyperdht for the RID. */
#include <stdalign.h>
#include <stddef.h>
#include <stdio.h>

#include "hyperdht/hyperdht.h"

#define SZ(t) printf(#t ".size=%zu\n" #t ".align=%zu\n", sizeof(t), alignof(t))
#define OFF(t, f) printf(#t "." #f "=%zu\n", offsetof(t, f))

int main(void) {
  SZ(hyperdht_keypair_t);
  OFF(hyperdht_keypair_t, public_key);
  OFF(hyperdht_keypair_t, secret_key);

  SZ(hyperdht_opts_t);
  OFF(hyperdht_opts_t, port);
  OFF(hyperdht_opts_t, ephemeral);
  OFF(hyperdht_opts_t, use_public_bootstrap);
  OFF(hyperdht_opts_t, connection_keep_alive);
  OFF(hyperdht_opts_t, seed);
  OFF(hyperdht_opts_t, seed_is_set);
  OFF(hyperdht_opts_t, host);
  OFF(hyperdht_opts_t, nodes);
  OFF(hyperdht_opts_t, nodes_len);

  SZ(hyperdht_connect_opts_t);
  OFF(hyperdht_connect_opts_t, keypair);
  OFF(hyperdht_connect_opts_t, relay_through);
  OFF(hyperdht_connect_opts_t, relay_keep_alive_ms);
  OFF(hyperdht_connect_opts_t, fast_open);
  OFF(hyperdht_connect_opts_t, local_connection);
  OFF(hyperdht_connect_opts_t, reusable_socket);

  SZ(hyperdht_connection_t);
  OFF(hyperdht_connection_t, remote_public_key);
  OFF(hyperdht_connection_t, tx_key);
  OFF(hyperdht_connection_t, rx_key);
  OFF(hyperdht_connection_t, handshake_hash);
  OFF(hyperdht_connection_t, remote_udx_id);
  OFF(hyperdht_connection_t, local_udx_id);
  OFF(hyperdht_connection_t, peer_host);
  OFF(hyperdht_connection_t, peer_port);
  OFF(hyperdht_connection_t, is_initiator);
  OFF(hyperdht_connection_t, raw_stream);
  OFF(hyperdht_connection_t, udx_socket);
  OFF(hyperdht_connection_t, _internal);
  return 0;
}
