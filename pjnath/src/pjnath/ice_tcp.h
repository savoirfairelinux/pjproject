#ifndef PJNATH_ICE_TCP_H
#define PJNATH_ICE_TCP_H

#include <pjnath/ice_session.h>
#include <pjnath/stun_sock.h>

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
                            const pj_sockaddr *peer, pj_bool_t retry);
pj_status_t ice_tcp_close(pj_stun_sock *sock, const pj_sockaddr *base,
                          const pj_sockaddr *peer, pj_bool_t keep);
void ice_tcp_event(pj_ice_sess *ice, unsigned comp_id, unsigned transport_id,
                   pj_status_t status, const pj_sockaddr_t *peer,
                   const pj_uint8_t *tsx_id, pj_bool_t reset);
#endif

#endif
