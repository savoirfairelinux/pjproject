#ifndef PJNATH_ICE_TCP_H
#define PJNATH_ICE_TCP_H

#include <pjnath/ice_session.h>
#include <pjnath/stun_sock.h>
#include <pjnath/turn_sock.h>

/* RFC 4571 parsing state belongs to a single TCP byte stream. */
typedef struct ice_tcp_reader
{
    unsigned header_bytes;
    unsigned length;
    unsigned used;
    pj_uint8_t *buffer;
} ice_tcp_reader;

pj_status_t ice_tcp_read_frame(ice_tcp_reader *rx, pj_pool_t *pool,
                               pj_uint8_t **input, pj_size_t *remaining,
                               pj_uint8_t **frame, unsigned *length);
typedef struct ice_tcp_write ice_tcp_write;
pj_status_t ice_tcp_send_frame(ice_tcp_write **writes, pj_pool_t *pool,
                               pj_activesock_t *sock, pj_ioqueue_op_key_t *key,
                               const void *data, unsigned len, unsigned flags,
                               pj_bool_t app_data);
pj_ioqueue_op_key_t *ice_tcp_sent(pj_activesock_t *sock,
                                   pj_ioqueue_op_key_t *key, pj_ssize_t *sent,
                                   pj_status_t *error);
/* Return the pending application key once. The stream pool must outlive
 * backend cancellation even after the application has been notified. */
pj_ioqueue_op_key_t *ice_tcp_cancel_writes(ice_tcp_write *writes);
void ice_tcp_frame_turn(pj_turn_sock *sock);
void ice_tcp_reset_turn(pj_turn_sock *sock);
void ice_turn_cancel_relay_writes(pj_turn_sock *sock);

typedef struct ice_tcp_input
{
    unsigned id;
    pj_sockaddr base;
    pj_ice_cand_transport type;
} ice_tcp_input;

pj_status_t ice_sess_rx_pkt(pj_ice_sess *ice, unsigned comp_id,
                            unsigned transport_id, void *pkt, pj_size_t size,
                            const pj_sockaddr_t *src, int src_len,
                            const ice_tcp_input *input);

#if PJ_HAS_TCP
/* A checklist entry can move, and its request may have been replaced
 * before connect completes. Copy the request ID, never a check pointer.
 */
typedef struct ice_tcp_path
{
    pj_sockaddr base;
    pj_uint8_t tsx_id[12];
    void (*notify)(pj_stun_sock *sock, pj_status_t status,
                   const pj_sockaddr *peer, const pj_uint8_t *tsx_id,
                   pj_bool_t reset);
} ice_tcp_path;

pj_status_t ice_tcp_connect(pj_stun_sock *sock, const ice_tcp_path *path,
                            const pj_sockaddr *peer);
pj_status_t ice_tcp_close(pj_stun_sock *sock, const pj_sockaddr *base,
                          const pj_sockaddr *peer, const pj_uint8_t *tsx_id,
                          pj_bool_t keep, unsigned id);
const ice_tcp_input *ice_tcp_current(pj_stun_sock *sock);
pj_status_t ice_tcp_send(pj_stun_sock *sock, unsigned id, const void *pkt,
                         unsigned len, pj_bool_t app_data);
void ice_tcp_reset(pj_stun_sock *sock);
void ice_tcp_event(pj_ice_sess *ice, unsigned comp_id, unsigned transport_id,
                   pj_status_t status, const pj_sockaddr_t *peer,
                   const pj_uint8_t *tsx_id, pj_bool_t reset, unsigned id);
#endif

#endif
