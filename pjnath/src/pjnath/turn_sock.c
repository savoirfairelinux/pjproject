/* 
 * Copyright (C) 2008-2026 Teluu Inc. (http://www.teluu.com)
 * Copyright (C) 2003-2008 Benny Prijono <benny@prijono.org>
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 */
#include <pjnath/turn_sock.h>
#include "ice_tcp.h"
#include <pjnath/errno.h>
#include <pj/activesock.h>
#include <pj/ssl_sock.h>
#include <pj/assert.h>
#include <pj/errno.h>
#include <pj/lock.h>
#include <pj/log.h>
#include <pj/pool.h>
#include <pj/ioqueue.h>
#include <pj/compat/socket.h>

enum
{
    TIMER_NONE,
    TIMER_DESTROY
};


enum { MAX_BIND_RETRY = 100 };


#define INIT    0x1FFFFFFF

enum {
    DATACONN_STATE_CONNECTING,
    DATACONN_STATE_INITSOCK,
    DATACONN_STATE_CONN_BINDING,
    DATACONN_STATE_READY,
};

/* Data connection of a TURN TCP allocation (RFC 6062). */
typedef struct tcp_data_conn_t
{
    pj_pool_t           *pool;
    pj_grp_lock_t       *grp_lock;
    unsigned             slot;
    struct tcp_data_conn_t *pending_next;

    pj_uint32_t          id;            /* Connection ID.               */
    int                  state;         /* Connection state.            */
    pj_sockaddr          peer_addr;     /* Peer address (mapped).       */
    unsigned             peer_addr_len;

    pj_activesock_t     *asock;         /* Active socket.               */
    pj_ioqueue_op_key_t  send_key;
    pj_ioqueue_op_key_t  control_send_key;
    pj_bool_t            app_pending;

    pj_turn_sock        *turn_sock;     /* TURN socket parent.          */
    ice_tcp_reader       reader;
    ice_tcp_write       *writes;
} tcp_data_conn_t;

typedef struct relay_write
{
    pj_ioqueue_op_key_t  key;
    pj_uint8_t          *packet;
    unsigned             size;
    unsigned             overhead;
    pj_bool_t            app_data;
    pj_bool_t            internal;
    pj_bool_t            pending;
    struct relay_write  *next;
} relay_write;


struct pj_turn_sock
{
    pj_pool_t           *pool;
    const char          *obj_name;
    pj_turn_session     *sess;
    pj_turn_sock_cb      cb;
    void                *user_data;

    pj_bool_t            is_destroying;

    /* Set as soon as destruction is requested, which for a session that is
     * still allocated happens well before is_destroying, since we first
     * deallocate gracefully. Note that is_destroying cannot be set earlier
     * instead, as that would stop us from sending the Refresh.
     */
    pj_bool_t            is_shutting_down;
    pj_grp_lock_t       *grp_lock;

    pj_turn_alloc_param  alloc_param;
    pj_stun_config       cfg;
    pj_turn_sock_cfg     setting;

    pj_timer_entry       timer;

    int                  af;
    pj_turn_tp_type      conn_type;
    pj_activesock_t     *active_sock;
#if PJ_HAS_SSL_SOCK
    pj_ssl_sock_t       *ssl_sock;
    pj_ssl_cert_t       *cert;
    pj_bool_t            has_ca;
    pj_str_t             server_name;
#endif

    relay_write         *internal_free;
    unsigned             internal_count;
    relay_write          relay_writes[4];
    relay_write         *stream_head;

    /* Data connection, when peer_conn_type==PJ_TURN_TP_TCP (RFC 6062) */
    pj_bool_t            ice_framing;
    tcp_data_conn_t     *data_conn[PJ_TURN_MAX_TCP_CONN_CNT];
    tcp_data_conn_t     *pending;

};

typedef enum {
    TURN_SEND_APP_DATA,
    TURN_SEND_INTERNAL,
    TURN_SEND_CONTROL
} turn_send_type;

static unsigned cancel_queued_writes(pj_turn_sock *sock,
                                     pj_bool_t permissions_only);


/*
 * Callback prototypes.
 */
static pj_status_t turn_on_send_pkt(pj_turn_session *sess,
                                    const pj_uint8_t *pkt,
                                    unsigned pkt_len,
                                    const pj_sockaddr_t *dst_addr,
                                    unsigned dst_addr_len);
static pj_status_t turn_on_stun_send_pkt(pj_turn_session *sess,
                                         const pj_uint8_t *pkt,
                                         unsigned pkt_len,
                                         const pj_sockaddr_t *dst_addr,
                                         unsigned dst_addr_len);
static pj_turn_send_pkt_cb turn_on_send_pkt2;
static pj_turn_send_pkt_cb turn_on_send_control_pkt;
static void turn_on_channel_bound(pj_turn_session *sess,
                                  const pj_sockaddr_t *peer_addr,
                                  unsigned addr_len,
                                  unsigned ch_num);
static void turn_on_rx_data(pj_turn_session *sess,
                            void *pkt,
                            unsigned pkt_len,
                            const pj_sockaddr_t *peer_addr,
                            unsigned addr_len);
static void turn_on_state(pj_turn_session *sess,
                          pj_turn_state_t old_state,
                          pj_turn_state_t new_state);
static void turn_on_connection_attempt(pj_turn_session *sess,
                                       pj_uint32_t conn_id,
                                       const pj_sockaddr_t *peer_addr,
                                       unsigned addr_len);
static void turn_on_connection_bind_status(pj_turn_session *sess,
                                           pj_status_t status,
                                           pj_uint32_t conn_id,
                                           const pj_sockaddr_t *peer_addr,
                                           unsigned addr_len);
static void turn_on_connect_complete(pj_turn_session *sess,
                                     pj_status_t status,
                                     pj_uint32_t conn_id,
                                     const pj_sockaddr_t *peer_addr,
                                     unsigned addr_len);

static pj_bool_t on_data_read(pj_turn_sock *turn_sock,
                              void *data,
                              pj_size_t size,
                              pj_status_t status,
                              pj_size_t *remainder);
static pj_bool_t on_data_sent(pj_turn_sock *turn_sock,
                              pj_ioqueue_op_key_t *send_key,
                              pj_ssize_t sent);
static pj_bool_t on_connect_complete(pj_turn_sock *turn_sock,
                                     pj_status_t status);

/*
 * Activesock callback
 */
static pj_bool_t on_connect_complete_asock(pj_activesock_t *asock,
                                           pj_status_t status);
static pj_bool_t on_data_read_asock(pj_activesock_t *asock,
                                    void *data,
                                    pj_size_t size,
                                    pj_status_t status,
                                    pj_size_t *remainder);
static pj_bool_t on_data_sent_asock(pj_activesock_t *asock,
                                     pj_ioqueue_op_key_t *send_key,
                                     pj_ssize_t sent);

/*
 * SSL sock callback
 */
#if PJ_HAS_SSL_SOCK
static pj_status_t verify_server_cert(pj_turn_sock *turn_sock);
static pj_bool_t on_connect_complete_ssl_sock(pj_ssl_sock_t *ssl_sock,
                                              pj_status_t status);
static pj_bool_t on_data_read_ssl_sock(pj_ssl_sock_t *ssl_sock,
                                       void *data,
                                       pj_size_t size,
                                       pj_status_t status,
                                       pj_size_t *remainder);
#endif

static pj_bool_t dataconn_on_data_read(pj_activesock_t *asock,
                                       void *data,
                                       pj_size_t size,
                                       pj_status_t status,
                                       pj_size_t *remainder);
static pj_bool_t dataconn_on_data_sent(pj_activesock_t *asock,
                                       pj_ioqueue_op_key_t *send_key,
                                       pj_ssize_t sent);
static pj_bool_t dataconn_on_connect_complete(pj_activesock_t *asock,
                                              pj_status_t status);
static pj_status_t dataconn_create(pj_turn_sock *turn_sock,
                                   pj_uint32_t id,
                                   const pj_sockaddr_t *peer_addr,
                                   unsigned addr_len,
                                   tcp_data_conn_t **p_conn);
static pj_status_t dataconn_request(tcp_data_conn_t *conn);
static void dataconn_cleanup(tcp_data_conn_t *conn);

static void turn_sock_on_destroy(void *comp);
static void destroy(pj_turn_sock *turn_sock);
static void timer_cb(pj_timer_heap_t *th, pj_timer_entry *e);


/* Init config */
PJ_DEF(void) pj_turn_sock_cfg_default(pj_turn_sock_cfg *cfg)
{
    pj_bzero(cfg, sizeof(*cfg));
    cfg->max_pkt_size = PJ_TURN_MAX_PKT_LEN;
    cfg->qos_type = PJ_QOS_TYPE_BEST_EFFORT;
    cfg->qos_ignore_error = PJ_TRUE;

#if PJ_HAS_SSL_SOCK
    pj_turn_sock_tls_cfg_default(&cfg->tls_cfg);
#endif
}

#if PJ_HAS_SSL_SOCK

PJ_DEF(void) pj_turn_sock_tls_cfg_default(pj_turn_sock_tls_cfg *tls_cfg)
{
    pj_bzero(tls_cfg, sizeof(*tls_cfg));
    pj_ssl_sock_param_default(&tls_cfg->ssock_param);
    tls_cfg->ssock_param.proto = PJ_TURN_TLS_DEFAULT_PROTO;
    tls_cfg->ssock_param.timeout.sec = PJ_TURN_SSL_SOCK_DEFAULT_TIMEOUT;
}

PJ_DEF(void) pj_turn_sock_tls_cfg_dup(pj_pool_t *pool,
                                      pj_turn_sock_tls_cfg *dst,
                                      const pj_turn_sock_tls_cfg *src)
{
    pj_memcpy(dst, src, sizeof(*dst));
    pj_strdup_with_null(pool, &dst->ca_list_file, &src->ca_list_file);
    pj_strdup_with_null(pool, &dst->ca_list_path, &src->ca_list_path);
    pj_strdup_with_null(pool, &dst->cert_file, &src->cert_file);
    pj_strdup_with_null(pool, &dst->privkey_file, &src->privkey_file);
    pj_strdup_with_null(pool, &dst->password, &src->password);
    pj_strdup(pool, &dst->ca_buf, &src->ca_buf);
    pj_strdup(pool, &dst->cert_buf, &src->cert_buf);
    pj_strdup(pool, &dst->privkey_buf, &src->privkey_buf);
    pj_strdup_with_null(pool, &dst->cert_lookup.keyword,
                        &src->cert_lookup.keyword);
    pj_ssl_sock_param_copy(pool, &dst->ssock_param, &src->ssock_param);
}

static void wipe_buf(pj_str_t *buf)
{
    volatile char *p = buf->ptr;
    pj_ssize_t len = buf->slen;
    while (len--) *p++ = 0;
    buf->slen = 0;
}

PJ_DEF(void) pj_turn_sock_tls_cfg_wipe_keys(pj_turn_sock_tls_cfg *tls_cfg)
{
    wipe_buf(&tls_cfg->ca_list_file);
    wipe_buf(&tls_cfg->ca_list_path);
    wipe_buf(&tls_cfg->cert_file);
    wipe_buf(&tls_cfg->privkey_file);
    wipe_buf(&tls_cfg->password);
    wipe_buf(&tls_cfg->ca_buf);
    wipe_buf(&tls_cfg->cert_buf);
    wipe_buf(&tls_cfg->privkey_buf);
}
#endif

/*
 * Create.
 */
PJ_DEF(pj_status_t) pj_turn_sock_create(pj_stun_config *cfg,
                                        int af,
                                        pj_turn_tp_type conn_type,
                                        const pj_turn_sock_cb *cb,
                                        const pj_turn_sock_cfg *setting,
                                        void *user_data,
                                        pj_turn_sock **p_turn_sock)
{
    pj_turn_sock *turn_sock;
    pj_turn_session_cb sess_cb;
    pj_turn_sock_cfg default_setting;
    pj_pool_t *pool;
    const char *name_tmpl;
    pj_status_t status;

    PJ_ASSERT_RETURN(cfg && p_turn_sock, PJ_EINVAL);
    PJ_ASSERT_RETURN(af==pj_AF_INET() || af==pj_AF_INET6(), PJ_EINVAL);
    PJ_ASSERT_RETURN(conn_type!=PJ_TURN_TP_TCP || PJ_HAS_TCP, PJ_EINVAL);
    PJ_ASSERT_RETURN(conn_type!=PJ_TURN_TP_TLS || PJ_HAS_SSL_SOCK, PJ_EINVAL);

    if (!setting) {
        pj_turn_sock_cfg_default(&default_setting);
        setting = &default_setting;
    }

    switch (conn_type) {
    case PJ_TURN_TP_UDP:
        name_tmpl = "udprel%p";
        break;
    case PJ_TURN_TP_TCP:
        name_tmpl = "tcprel%p";
        break;
#if PJ_HAS_SSL_SOCK
    case PJ_TURN_TP_TLS:
        name_tmpl = "tlsrel%p";
        break;
#endif
    default:
        PJ_ASSERT_RETURN(!"Invalid TURN conn_type", PJ_EINVAL);
        name_tmpl = "tcprel%p";
        break;
    }

    /* Create and init basic data structure */
    pool = pj_pool_create(cfg->pf, name_tmpl, PJNATH_POOL_LEN_TURN_SOCK,
                          PJNATH_POOL_INC_TURN_SOCK, NULL);
    turn_sock = PJ_POOL_ZALLOC_T(pool, pj_turn_sock);
    turn_sock->pool = pool;
    turn_sock->obj_name = pool->obj_name;
    turn_sock->user_data = user_data;
    turn_sock->af = af;
    turn_sock->conn_type = conn_type;

    /* Copy STUN config (this contains ioqueue, timer heap, etc.) */
    pj_memcpy(&turn_sock->cfg, cfg, sizeof(*cfg));

    /* Copy setting (QoS parameters etc */
    pj_memcpy(&turn_sock->setting, setting, sizeof(*setting));
#if PJ_HAS_SSL_SOCK
    pj_turn_sock_tls_cfg_dup(turn_sock->pool, &turn_sock->setting.tls_cfg,
                             &setting->tls_cfg);
#endif

    /* Set callback */
    if (cb) {
        pj_memcpy(&turn_sock->cb, cb, sizeof(*cb));
    }

    /* Session lock */
    if (setting->grp_lock) {
        turn_sock->grp_lock = setting->grp_lock;
    } else {
        status = pj_grp_lock_create(pool, NULL, &turn_sock->grp_lock);
        if (status != PJ_SUCCESS) {
            pj_pool_release(pool);
            return status;
        }
    }

    pj_grp_lock_add_ref(turn_sock->grp_lock);
    pj_grp_lock_add_handler(turn_sock->grp_lock, pool, turn_sock,
                            &turn_sock_on_destroy);

    /* Init timer */
    pj_timer_entry_init(&turn_sock->timer, TIMER_NONE, turn_sock, &timer_cb);

    /* Init TURN session */
    pj_bzero(&sess_cb, sizeof(sess_cb));
    sess_cb.on_send_pkt = &turn_on_send_pkt;
    sess_cb.on_stun_send_pkt = &turn_on_stun_send_pkt;
	sess_cb.on_send_pkt2 = &turn_on_send_pkt2;
    sess_cb.on_channel_bound = &turn_on_channel_bound;
    sess_cb.on_rx_data = &turn_on_rx_data;
    sess_cb.on_state = &turn_on_state;
    sess_cb.on_connect_complete = &turn_on_connect_complete;
    sess_cb.on_connection_attempt = &turn_on_connection_attempt;
    sess_cb.on_connection_bind_status = &turn_on_connection_bind_status;
    status = pj_turn_session_create(cfg, pool->obj_name, af, conn_type,
                                    turn_sock->grp_lock, &sess_cb, 0,
                                    turn_sock, &turn_sock->sess);
    if (status != PJ_SUCCESS) {
        destroy(turn_sock);
        return status;
    }

    /* Note: socket and ioqueue will be created later once the TURN server
     * has been resolved.
     */

    *p_turn_sock = turn_sock;
    return PJ_SUCCESS;
}

/*
 * Destroy.
 */
static void turn_sock_on_destroy(void *comp)
{
    pj_turn_sock *turn_sock = (pj_turn_sock*) comp;

#if PJ_HAS_SSL_SOCK
    if (turn_sock->cert) {
        pj_ssl_cert_wipe_keys(turn_sock->cert);
        turn_sock->cert = NULL;
    }
#endif

    if (turn_sock->pool) {
        PJ_LOG(4,(turn_sock->obj_name, "TURN socket destroyed"));
        pj_pool_safe_release(&turn_sock->pool);
    }
}

static void destroy(pj_turn_sock *turn_sock)
{
    PJ_LOG(4,(turn_sock->obj_name, "TURN socket destroy request, ref_cnt=%d",
              pj_grp_lock_get_ref(turn_sock->grp_lock)));

    pj_grp_lock_acquire(turn_sock->grp_lock);
    if (turn_sock->is_destroying) {
        pj_grp_lock_release(turn_sock->grp_lock);
        return;
    }

    turn_sock->is_destroying = PJ_TRUE;
    turn_sock->is_shutting_down = PJ_TRUE;
    if (turn_sock->sess)
        pj_turn_session_shutdown(turn_sock->sess);
    if (turn_sock->active_sock)
        pj_activesock_close(turn_sock->active_sock);
#if PJ_HAS_SSL_SOCK
    if (turn_sock->ssl_sock)
        pj_ssl_sock_close(turn_sock->ssl_sock);
#endif

    ice_tcp_reset_turn(turn_sock);
    /* The session will no longer deliver transaction completions. */
    while (turn_sock->pending) {
        tcp_data_conn_t *conn = turn_sock->pending;
        turn_sock->pending = conn->pending_next;
        pj_grp_lock_dec_ref(conn->grp_lock);
    }

    pj_grp_lock_dec_ref(turn_sock->grp_lock);
    pj_grp_lock_release(turn_sock->grp_lock);
}

static void turn_sock_destroy(pj_turn_sock *turn_sock,
			                  pj_status_t last_err)
{
    pj_grp_lock_acquire(turn_sock->grp_lock);
    if (turn_sock->is_destroying) {
        pj_grp_lock_release(turn_sock->grp_lock);
        return;
    }

    turn_sock->is_shutting_down = PJ_TRUE;

    if (turn_sock->sess) {
        pj_turn_session_shutdown2(turn_sock->sess, last_err);
        /* This will ultimately call our state callback, and when
         * session state is DESTROYING we will schedule a timer to
         * destroy ourselves.
         */
    } else {
        destroy(turn_sock);
    }

    pj_grp_lock_release(turn_sock->grp_lock);
}

PJ_DEF(void) pj_turn_sock_destroy(pj_turn_sock *turn_sock)
{
    turn_sock_destroy(turn_sock, PJ_SUCCESS);
}

/* Timer callback */
static void timer_cb(pj_timer_heap_t *th, pj_timer_entry *e)
{
    pj_turn_sock *turn_sock = (pj_turn_sock*)e->user_data;
    int eid = e->id;

    PJ_UNUSED_ARG(th);

    e->id = TIMER_NONE;

    switch (eid) {
    case TIMER_DESTROY:
        destroy(turn_sock);
        break;
    default:
        pj_assert(!"Invalid timer id");
        break;
    }
}


/* Display error */
static void show_err(pj_turn_sock *turn_sock, const char *title,
                     pj_status_t status)
{
    PJ_PERROR(4,(turn_sock->obj_name, status, "%s", title));
}

/* On error, terminate session */
static void sess_fail(pj_turn_sock *turn_sock, const char *title,
                      pj_status_t status)
{
    show_err(turn_sock, title, status);
    if (turn_sock->sess) {
        pj_turn_session_destroy(turn_sock->sess, status);
    }
}

/*
 * Set user data.
 */
PJ_DEF(pj_status_t) pj_turn_sock_set_user_data( pj_turn_sock *turn_sock,
                                               void *user_data)
{
    PJ_ASSERT_RETURN(turn_sock, PJ_EINVAL);
    turn_sock->user_data = user_data;
    return PJ_SUCCESS;
}

/*
 * Get user data.
 */
PJ_DEF(void*) pj_turn_sock_get_user_data(pj_turn_sock *turn_sock)
{
    PJ_ASSERT_RETURN(turn_sock, NULL);
    return turn_sock->user_data;
}

/*
 * Get group lock.
 */
PJ_DEF(pj_grp_lock_t *) pj_turn_sock_get_grp_lock(pj_turn_sock *turn_sock)
{
    PJ_ASSERT_RETURN(turn_sock, NULL);
    return turn_sock->grp_lock;
}

/**
 * Get info.
 */
PJ_DEF(pj_status_t) pj_turn_sock_get_info(pj_turn_sock *turn_sock,
                                          pj_turn_session_info *info)
{
    PJ_ASSERT_RETURN(turn_sock && info, PJ_EINVAL);

    if (turn_sock->sess) {
        return pj_turn_session_get_info(turn_sock->sess, info);
    } else {
        pj_bzero(info, sizeof(*info));
        info->state = PJ_TURN_STATE_NULL;
        return PJ_SUCCESS;
    }
}

/**
 * Lock the TURN socket. Application may need to call this function to
 * synchronize access to other objects to avoid deadlock.
 */
PJ_DEF(pj_status_t) pj_turn_sock_lock(pj_turn_sock *turn_sock)
{
    return pj_grp_lock_acquire(turn_sock->grp_lock);
}

/**
 * Unlock the TURN socket.
 */
PJ_DEF(pj_status_t) pj_turn_sock_unlock(pj_turn_sock *turn_sock)
{
    return pj_grp_lock_release(turn_sock->grp_lock);
}

/*
 * Set STUN message logging for this TURN session.
 */
PJ_DEF(void) pj_turn_sock_set_log( pj_turn_sock *turn_sock,
                                   unsigned flags)
{
    pj_turn_session_set_log(turn_sock->sess, flags);
}

/*
 * Set software name
 */
PJ_DEF(pj_status_t) pj_turn_sock_set_software_name( pj_turn_sock *turn_sock,
                                                    const pj_str_t *sw)
{
    return pj_turn_session_set_software_name(turn_sock->sess, sw);
}

/*
 * Initialize.
 */
PJ_DEF(pj_status_t) pj_turn_sock_alloc(pj_turn_sock *turn_sock,
                                       const pj_str_t *domain,
                                       int default_port,
                                       pj_dns_resolver *resolver,
                                       const pj_stun_auth_cred *cred,
                                       const pj_turn_alloc_param *param)
{
    pj_status_t status;

    PJ_ASSERT_RETURN(turn_sock && domain, PJ_EINVAL);
    PJ_ASSERT_RETURN(turn_sock->sess, PJ_EINVALIDOP);

    if (param && param->peer_conn_type == PJ_TURN_TP_TCP &&
        turn_sock->conn_type != PJ_TURN_TP_TCP)
    {
        return PJ_ENOTSUP;
    }

    pj_grp_lock_acquire(turn_sock->grp_lock);

    /* Copy alloc param. We will call session_alloc() only after the
     * server address has been resolved.
     */
    if (param) {
        pj_turn_alloc_param_copy(turn_sock->pool, &turn_sock->alloc_param, param);
    } else {
        pj_turn_alloc_param_default(&turn_sock->alloc_param);
    }

    /* Set credental */
    if (cred) {
        status = pj_turn_session_set_credential(turn_sock->sess, cred);
        if (status != PJ_SUCCESS) {
            sess_fail(turn_sock, "Error setting credential", status);
            pj_grp_lock_release(turn_sock->grp_lock);
            return status;
        }
    }
#if PJ_HAS_SSL_SOCK
    if (turn_sock->conn_type == PJ_TURN_TP_TLS) {
        pj_strdup_with_null(turn_sock->pool, &turn_sock->server_name, domain);
    }
#endif

    /* Resolve server */
    status = pj_turn_session_set_server(turn_sock->sess, domain, default_port,
                                        resolver);
    if (status != PJ_SUCCESS) {
        sess_fail(turn_sock, "Error setting TURN server", status);
        pj_grp_lock_release(turn_sock->grp_lock);
        return status;
    } else if (!turn_sock->sess) {
        /* TURN session may have been destroyed here, i.e: when DNS resolution
         * completed synchronously and TURN allocation failed.
         */
        PJ_LOG(4,(turn_sock->obj_name, "TURN session destroyed in setting "
                                       "TURN server"));
        pj_grp_lock_release(turn_sock->grp_lock);
        return PJ_EGONE;
    }

    /* Done for now. The next work will be done when session state moved
     * to RESOLVED state.
     */
    pj_grp_lock_release(turn_sock->grp_lock);
    return PJ_SUCCESS;
}

/*
 * Install permission
 */
PJ_DEF(pj_status_t) pj_turn_sock_set_perm( pj_turn_sock *turn_sock,
                                           unsigned addr_cnt,
                                           const pj_sockaddr addr[],
                                           unsigned options)
{
    if (turn_sock->sess == NULL)
        return PJ_EINVALIDOP;

    return pj_turn_session_set_perm(turn_sock->sess, addr_cnt, addr, options);
}

PJ_DEF(void) pj_turn_sock_clear_permissions(pj_turn_sock *turn_sock)
{
    PJ_ASSERT_ON_FAIL(turn_sock, return);
    pj_grp_lock_acquire(turn_sock->grp_lock);
    if (turn_sock->sess)
        pj_turn_session_clear_permissions(turn_sock->sess);
    cancel_queued_writes(turn_sock, PJ_TRUE);
    pj_grp_lock_release(turn_sock->grp_lock);
}

/*
 * Send packet.
 */
PJ_DEF(pj_status_t) pj_turn_sock_sendto( pj_turn_sock *turn_sock,
                                        const pj_uint8_t *pkt,
                                        unsigned pkt_len,
                                        const pj_sockaddr_t *addr,
                                        unsigned addr_len)
{
    return pj_turn_sock_sendto3(turn_sock, pkt, pkt_len, addr, addr_len,
                                NULL, PJ_TRUE);
}

PJ_DEF(pj_status_t) pj_turn_sock_sendto2( pj_turn_sock *turn_sock,
                                          const pj_uint8_t *pkt,
                                          unsigned pkt_len,
                                          const pj_sockaddr_t *addr,
                                          unsigned addr_len,
                                          unsigned *sent)
{
    return pj_turn_sock_sendto3(turn_sock, pkt, pkt_len,
                                addr, addr_len, sent, PJ_TRUE);
}

PJ_DEF(pj_status_t) pj_turn_sock_sendto3(pj_turn_sock *turn_sock,
                                         const pj_uint8_t *pkt,
                                         unsigned pkt_len,
                                         const pj_sockaddr_t *peer_addr,
                                         unsigned addr_len,
                                         unsigned *sent,
                                         pj_bool_t app_data)
{
    if (sent)
        *sent = 0;
    PJ_ASSERT_RETURN(turn_sock && peer_addr && addr_len, PJ_EINVAL);

    if (turn_sock->sess == NULL)
        return PJ_EINVALIDOP;

    return pj_turn_session_sendto3(turn_sock->sess, pkt, pkt_len, peer_addr,
                                   addr_len, sent, app_data ? NULL :
                                   &turn_on_send_control_pkt);
}

/*
 * Bind a peer address to a channel number.
 */
PJ_DEF(pj_status_t) pj_turn_sock_bind_channel( pj_turn_sock *turn_sock,
                                              const pj_sockaddr_t *peer,
                                              unsigned addr_len)
{
    PJ_ASSERT_RETURN(turn_sock && peer && addr_len, PJ_EINVAL);
    PJ_ASSERT_RETURN(turn_sock->sess != NULL, PJ_EINVALIDOP);

    return pj_turn_session_bind_channel(turn_sock->sess, peer, addr_len);
}

/**
 * Send Connect request for the specified a peer address.
 */
PJ_DEF(pj_status_t) pj_turn_sock_connect( pj_turn_sock *turn_sock,
                                         const pj_sockaddr_t *peer_addr,
                                         unsigned addr_len)
{
    tcp_data_conn_t *conn;
    pj_status_t status;

    PJ_ASSERT_RETURN(turn_sock && peer_addr && addr_len, PJ_EINVAL);
    PJ_ASSERT_RETURN(turn_sock->sess != NULL, PJ_EINVALIDOP);

    pj_grp_lock_acquire(turn_sock->grp_lock);
    status = dataconn_create(turn_sock, 0, peer_addr, addr_len, &conn);
    if (status == PJ_SUCCESS) {
        status = dataconn_request(conn);
        if (status != PJ_SUCCESS && status != PJ_EPENDING)
            dataconn_cleanup(conn);
    }
    pj_grp_lock_release(turn_sock->grp_lock);
    return status;
}

/**
 * Close existing connection to the peer address.
 */
PJ_DEF(pj_status_t) pj_turn_sock_disconnect( pj_turn_sock *turn_sock,
                                          const pj_sockaddr_t *peer_addr,
                                          unsigned addr_len)

{
    unsigned i;
    char addrtxt[PJ_INET6_ADDRSTRLEN+8];

    PJ_ASSERT_RETURN(turn_sock && peer_addr && addr_len, PJ_EINVAL);
    PJ_ASSERT_RETURN(turn_sock->sess != NULL, PJ_EINVALIDOP);

    pj_grp_lock_acquire(turn_sock->grp_lock);
    for (i=0; i < PJ_TURN_MAX_TCP_CONN_CNT; ++i) {
        tcp_data_conn_t *conn = turn_sock->data_conn[i];
        if (conn && pj_sockaddr_cmp(&conn->peer_addr, peer_addr) == 0) {
            dataconn_cleanup(conn);
            pj_grp_lock_release(turn_sock->grp_lock);
            return PJ_SUCCESS;
        }
    }

    PJ_LOG(4, (turn_sock->obj_name, "Connection for peer %s is not exist",
               pj_sockaddr_print(peer_addr, addrtxt, sizeof(addrtxt), 3)));

    pj_grp_lock_release(turn_sock->grp_lock);
    return PJ_ENOTFOUND;
}


/*
 * Notification when outgoing TCP socket has been connected.
 */
static pj_bool_t on_connect_complete(pj_turn_sock *turn_sock,
                                     pj_status_t status)
{
    pj_grp_lock_acquire(turn_sock->grp_lock);

    /* TURN session may have already been destroyed here.
     * See ticket #1557 (https://github.com/pjsip/pjproject/issues/1557).
     */
    if (!turn_sock->sess) {
        sess_fail(turn_sock, "TURN session already destroyed", status);
        pj_grp_lock_release(turn_sock->grp_lock);
        return PJ_FALSE;
    }

    /* Check if session is being destroyed. */
    if (pj_turn_session_get_state(turn_sock->sess) >= PJ_TURN_STATE_DESTROYING) {
        pj_grp_lock_release(turn_sock->grp_lock);
        return PJ_FALSE;
    }

#if PJ_HAS_SSL_SOCK
    if (status == PJ_SUCCESS && turn_sock->conn_type == PJ_TURN_TP_TLS)
        status = verify_server_cert(turn_sock);
#endif

    if (status != PJ_SUCCESS) {
        if (turn_sock->conn_type == PJ_TURN_TP_UDP)
            sess_fail(turn_sock, "UDP connect() error", status);
        else if (turn_sock->conn_type == PJ_TURN_TP_TCP)
            sess_fail(turn_sock, "TCP connect() error", status);
        else if (turn_sock->conn_type == PJ_TURN_TP_TLS)
            sess_fail(turn_sock, "TLS connect() error", status);

        pj_grp_lock_release(turn_sock->grp_lock);
        return PJ_FALSE;
    }

    if (turn_sock->conn_type != PJ_TURN_TP_UDP) {
        PJ_LOG(5, (turn_sock->obj_name, "%s connected",
                   turn_sock->conn_type == PJ_TURN_TP_TCP ? "TCP" : "TLS"));
    }

    /* Kick start pending read operation */
    if (turn_sock->conn_type != PJ_TURN_TP_TLS)
        status = pj_activesock_start_read(turn_sock->active_sock,
                                          turn_sock->pool,
                                          turn_sock->setting.max_pkt_size,
                                          0);
#if PJ_HAS_SSL_SOCK
    else
        status = pj_ssl_sock_start_read(turn_sock->ssl_sock, turn_sock->pool,
                                        turn_sock->setting.max_pkt_size, 0);
#endif
    if (status != PJ_SUCCESS) {
        sess_fail(turn_sock, "Error in start_read", status);
        pj_grp_lock_release(turn_sock->grp_lock);
        return PJ_FALSE;
    }

    /* Send Allocate request */
    status = pj_turn_session_alloc(turn_sock->sess, &turn_sock->alloc_param);
    if (status != PJ_SUCCESS) {
        sess_fail(turn_sock, "Error sending ALLOCATE", status);
        pj_grp_lock_release(turn_sock->grp_lock);
        return PJ_FALSE;
    }

    pj_grp_lock_release(turn_sock->grp_lock);
    return PJ_TRUE;
}

static pj_bool_t on_connect_complete_asock(pj_activesock_t *asock,
                                           pj_status_t status)
{
    pj_turn_sock *turn_sock;

    turn_sock = (pj_turn_sock*)pj_activesock_get_user_data(asock);
    if (!turn_sock)
        return PJ_FALSE;

    return on_connect_complete(turn_sock, status);
}

#if PJ_HAS_SSL_SOCK
/* Verify the TURN server certificate, including its identity, as the SSL
 * socket does not do it. Returns non-success only if verification is
 * mandatory and it failed.
 */
static pj_status_t verify_server_cert(pj_turn_sock *turn_sock)
{
    pj_ssl_sock_info info;
    const char *errs[16];
    unsigned i, cnt = PJ_ARRAY_SIZE(errs);
    char buf[512];
    int len;
    pj_bool_t mandatory = turn_sock->setting.tls_cfg.verify_server;
    pj_status_t status;

    status = pj_ssl_sock_get_info(turn_sock->ssl_sock, &info);
    if (status != PJ_SUCCESS)
        return mandatory? status : PJ_SUCCESS;

    /* This check supersedes any identity check done by the backend */
    if (info.remote_cert_info && info.remote_cert_info->version &&
        pj_ssl_cert_verify_name(info.remote_cert_info,
                                &turn_sock->server_name,
                                turn_sock->setting.tls_cfg
                                                   .cert_name_match_flags)
                                                        == PJ_SUCCESS)
    {
        info.verify_status &= ~PJ_SSL_CERT_EIDENTITY_NOT_MATCH;
    } else {
        info.verify_status |= PJ_SSL_CERT_EIDENTITY_NOT_MATCH;
    }

#if (PJ_SSL_SOCK_IMP == PJ_SSL_SOCK_IMP_MBEDTLS)
    /* This backend has no system trust store, so require a CA */
    if (!turn_sock->has_ca)
        info.verify_status |= PJ_SSL_CERT_EUNTRUSTED;
#endif

    if (info.verify_status == PJ_SSL_CERT_ESUCCESS ||
        (!mandatory && pj_log_get_level() < 4))
    {
        return PJ_SUCCESS;
    }

    pj_ssl_cert_get_verify_status_strings(info.verify_status, errs, &cnt);
    buf[0] = '\0';
    for (i = 0, len = 0; i < cnt && len < (int)sizeof(buf); ++i) {
        int n = pj_ansi_snprintf(buf + len, sizeof(buf) - len, "%s%s",
                                 (i? "; " : ""), errs[i]);
        if (n < 0)
            break;
        len += n;
    }
    buf[sizeof(buf) - 1] = '\0';

    if (mandatory) {
        PJ_LOG(2, (turn_sock->obj_name, "TURN server %.*s certificate "
                   "verification failed: %s",
                   (int)turn_sock->server_name.slen,
                   turn_sock->server_name.ptr, buf));
    } else {
        PJ_LOG(4, (turn_sock->obj_name, "TURN server %.*s certificate "
                   "verification failed, ignored as verify_server is "
                   "disabled: %s",
                   (int)turn_sock->server_name.slen,
                   turn_sock->server_name.ptr, buf));
    }

    return mandatory? PJNATH_ETURNTLSCERTVERIF : PJ_SUCCESS;
}

static pj_bool_t on_connect_complete_ssl_sock(pj_ssl_sock_t *ssl_sock,
                                              pj_status_t status)
{
    pj_turn_sock *turn_sock;

    turn_sock = (pj_turn_sock*)pj_ssl_sock_get_user_data(ssl_sock);
    if (!turn_sock)
        return PJ_FALSE;

    return on_connect_complete(turn_sock, status);
}
#endif

static pj_uint16_t GETVAL16H(const pj_uint8_t *buf, unsigned pos)
{
    return (pj_uint16_t) ((buf[pos + 0] << 8) | \
                          (buf[pos + 1] << 0));
}

/* Quick check to determine if there is enough packet to process in the
 * incoming buffer. Return the packet length, or zero if there's no packet.
 */
static unsigned has_packet(pj_turn_sock *turn_sock, const void *buf, pj_size_t bufsize)
{
    pj_bool_t is_stun;

    if (turn_sock->conn_type == PJ_TURN_TP_UDP)
        return (unsigned)bufsize;

    /* Both a STUN and a ChannelData header need at least 4 bytes, and the
     * checks below read that many, so a smaller fragment must be kept as is.
     */
    if (bufsize < 4)
        return 0;

    /* Quickly check if this is STUN message, by checking the first two bits and
     * size field which must be multiple of 4 bytes
     */
    is_stun = ((((pj_uint8_t*)buf)[0] & 0xC0) == 0) &&
              ((GETVAL16H((const pj_uint8_t*)buf, 2) & 0x03)==0);

    if (is_stun) {
        pj_size_t msg_len = GETVAL16H((const pj_uint8_t*)buf, 2);
        return (unsigned)((msg_len+20 <= bufsize) ? msg_len+20 : 0);
    } else {
        /* This must be ChannelData. */
        pj_turn_channel_data cd;

        /* Decode ChannelData packet */
        pj_memcpy(&cd, buf, sizeof(pj_turn_channel_data));
        cd.length = pj_ntohs(cd.length);

        if (bufsize >= cd.length+sizeof(cd))
            return (cd.length+sizeof(cd)+3) & (~3);
        else
            return 0;
    }
}

/*
 * Notification from ioqueue when incoming UDP packet is received.
 */
static pj_bool_t on_data_read(pj_turn_sock *turn_sock,
                              void *data,
                              pj_size_t size,
                              pj_status_t status,
                              pj_size_t *remainder)
{
    pj_bool_t ret = PJ_TRUE;

    pj_grp_lock_acquire(turn_sock->grp_lock);

    if (status == PJ_SUCCESS && turn_sock->sess && !turn_sock->is_destroying) {
        /* Report incoming packet to TURN session, repeat while we have
         * "packet" in the buffer (required for stream-oriented transports)
         */
        unsigned pkt_len;

        //PJ_LOG(5,(turn_sock->pool->obj_name,
        //        "Incoming data, %lu bytes total buffer", size));

        /* The session must be re-validated on every iteration, as processing
         * a packet can destroy it on this same thread: an error or
         * deallocation response drives it to DESTROYING and turn_on_state()
         * then clears turn_sock->sess. The group lock is re-entrant, so it
         * does not prevent this.
         */
        while (turn_sock->sess &&
               (pkt_len=has_packet(turn_sock, data, size)) != 0)
        {
            pj_size_t parsed_len;
            //const pj_uint8_t *pkt = (const pj_uint8_t*)data;

            //PJ_LOG(5,(turn_sock->pool->obj_name,
            //        "Packet start: %02X %02X %02X %02X",
            //        pkt[0], pkt[1], pkt[2], pkt[3]));

            //PJ_LOG(5,(turn_sock->pool->obj_name,
            //        "Processing %lu bytes packet of %lu bytes total buffer",
            //        pkt_len, size));

            parsed_len = (unsigned)size;
            pj_turn_session_on_rx_pkt(turn_sock->sess, data,  size, &parsed_len);

            /* parsed_len may be zero if we have parsing error, so use our
             * previous calculation to exhaust the bad packet.
             */
            if (parsed_len == 0)
                parsed_len = pkt_len;

            if (parsed_len < (unsigned)size) {
                *remainder = size - parsed_len;
                pj_memmove(data, ((char*)data)+parsed_len, *remainder);
            } else {
                *remainder = 0;
            }
            size = *remainder;

            //PJ_LOG(5,(turn_sock->pool->obj_name,
            //        "Buffer size now %lu bytes", size));
        }

        /* Nothing will ever consume the leftover once the session is gone */
        if (!turn_sock->sess)
            *remainder = 0;
    } else if (status != PJ_SUCCESS) {
        if (turn_sock->conn_type == PJ_TURN_TP_UDP)
            sess_fail(turn_sock, "UDP connection closed", status);
        else if (turn_sock->conn_type == PJ_TURN_TP_TCP)
            sess_fail(turn_sock, "TCP connection closed", status);
        else if (turn_sock->conn_type == PJ_TURN_TP_TLS)
            sess_fail(turn_sock, "TLS connection closed", status);

        ret = PJ_FALSE;
        goto on_return;
    }

on_return:
    pj_grp_lock_release(turn_sock->grp_lock);

    return ret;
}

static pj_bool_t on_data_read_asock(pj_activesock_t *asock,
                                    void *data,
                                    pj_size_t size,
                                    pj_status_t status,
                                    pj_size_t *remainder)
{
    pj_turn_sock *turn_sock;

    turn_sock = (pj_turn_sock*)pj_activesock_get_user_data(asock);

    return on_data_read(turn_sock, data, size, status, remainder);
}

static void release_write(pj_turn_sock *sock, relay_write *write)
{
    write->pending = PJ_FALSE;
    if (write->internal) {
        write->next = sock->internal_free;
        sock->internal_free = write;
    }
}

static unsigned cancel_queued_writes(pj_turn_sock *sock,
                                     pj_bool_t permissions_only)
{
    unsigned cancelled = 0;

    /* Only the stream head is backend-owned. Drop queued peer packets,
     * but preserve the allocation's own transactions (e.g. Refresh).
     */
    if (sock->stream_head) {
        relay_write **link = &sock->stream_head->next;
        while (*link) {
            relay_write *write = *link;
            pj_uint16_t type = 0;

            if (write->internal) {
                pj_memcpy(&type, write->packet, sizeof(type));
                type = pj_ntohs(type);
            }
            if ((write->internal && type != PJ_STUN_CREATE_PERM_REQUEST &&
                 type != PJ_STUN_CHANNEL_BIND_REQUEST) ||
                (!write->internal && permissions_only))
            {
                link = &write->next;
            } else {
                *link = write->next;
                release_write(sock, write);
                if (write->app_data)
                    ++cancelled;
            }
        }
    }
    return cancelled;
}

void ice_turn_cancel_relay_writes(pj_turn_sock *sock)
{
    unsigned i, cancelled;
    pj_grp_lock_acquire(sock->grp_lock);
    cancelled = cancel_queued_writes(sock, PJ_FALSE);
    for (i=0; i<PJ_ARRAY_SIZE(sock->relay_writes); ++i) {
        relay_write *write = &sock->relay_writes[i];
        if (write->pending && write->app_data) {
            /* The backend may still own the buffer and key. */
            write->app_data = PJ_FALSE;
            ++cancelled;
        }
    }
    while (cancelled && sock->cb.on_data_sent) {
        --cancelled;
        sock->cb.on_data_sent(sock, -PJ_ECANCELLED);
    }
    pj_grp_lock_release(sock->grp_lock);
}

static pj_bool_t on_data_sent(pj_turn_sock *turn_sock,
                              pj_ioqueue_op_key_t *send_key,
                              pj_ssize_t sent)
{
    pj_ssize_t results[PJ_ARRAY_SIZE(turn_sock->relay_writes)];
    unsigned i, count = 0;
    relay_write *write = (relay_write*)send_key->user_data;

    /* RFC 6062 peer writes already report payload bytes. */
    if (!write) {
        if (turn_sock->cb.on_data_sent)
            turn_sock->cb.on_data_sent(turn_sock, sent);
        return PJ_TRUE;
    }

    pj_grp_lock_acquire(turn_sock->grp_lock);
    for (;;) {
        relay_write *next = write->next;
        pj_status_t status;

        if (write->app_data) {
            if (sent > 0)
                sent = sent > write->overhead ? sent - write->overhead : 0;
            results[count++] = sent;
        }
        release_write(turn_sock, write);
        if (turn_sock->conn_type != PJ_TURN_TP_TCP)
            break;
        turn_sock->stream_head = write = next;
        if (!write)
            break;
        if (sent < 0 || turn_sock->is_destroying) {
            sent = -PJ_ECANCELLED;
            continue;
        }
        sent = write->size;
        status = pj_activesock_send(turn_sock->active_sock, &write->key,
                                    write->packet, &sent, 0);
        if (status == PJ_EPENDING)
            break;
        if (status != PJ_SUCCESS) {
            show_err(turn_sock, "queued TURN send()", status);
            sent = -(pj_ssize_t)status;
        }
    }
    for (i=0; i<count && turn_sock->cb.on_data_sent; ++i) {
        turn_sock->cb.on_data_sent(turn_sock, results[i]);
    }
    pj_grp_lock_release(turn_sock->grp_lock);
    return PJ_TRUE;
}


static pj_bool_t on_data_sent_asock(pj_activesock_t *asock,
                                     pj_ioqueue_op_key_t *send_key,
                                     pj_ssize_t sent)
{
    pj_turn_sock *turn_sock;

    turn_sock = (pj_turn_sock*)pj_activesock_get_user_data(asock);

    return on_data_sent(turn_sock, send_key, sent);
}


#if PJ_HAS_SSL_SOCK
static pj_bool_t on_data_read_ssl_sock(pj_ssl_sock_t *ssl_sock,
                                       void *data,
                                       pj_size_t size,
                                       pj_status_t status,
                                       pj_size_t *remainder)
{
    pj_turn_sock *turn_sock;

    turn_sock = (pj_turn_sock*)pj_ssl_sock_get_user_data(ssl_sock);

    return on_data_read(turn_sock, data, size, status, remainder);
}

static pj_bool_t on_data_sent_ssl_sock(pj_ssl_sock_t *ssl_sock,
                                       pj_ioqueue_op_key_t *op_key,
                                       pj_ssize_t bytes_sent)
{
    pj_turn_sock *turn_sock;

    PJ_UNUSED_ARG(op_key);

    turn_sock = (pj_turn_sock*)pj_ssl_sock_get_user_data(ssl_sock);

    /* Check for error/closure */
    if (bytes_sent <= 0) {
        pj_status_t status;

        status = (bytes_sent == 0) ? PJ_RETURN_OS_ERROR(OSERR_ENOTCONN) :
            (pj_status_t)-bytes_sent;

        sess_fail(turn_sock, "TLS send() error", status);

        return PJ_FALSE;
    }

    return on_data_sent(turn_sock, op_key, bytes_sent);
}
#endif


static pj_status_t send_pkt(pj_turn_session *sess,
                            turn_send_type send_type,
                            const pj_uint8_t *pkt,
                            unsigned pkt_len,
                            const pj_sockaddr_t *dst_addr,
                            unsigned dst_addr_len,
                            unsigned *sent, unsigned body_len)
{
    pj_turn_sock *turn_sock = (pj_turn_sock*)
                              pj_turn_session_get_user_data(sess);
    pj_ssize_t len = pkt_len;
    pj_status_t status = PJ_SUCCESS;
    pj_ioqueue_op_key_t *send_key;
    relay_write *write = NULL;

    if (sent)
        *sent = 0;
    if (turn_sock == NULL || turn_sock->is_destroying) {
        /* We've been destroyed */
        // https://github.com/pjsip/pjproject/issues/1316
        //pj_assert(!"We should shutdown gracefully");
        return PJ_EINVALIDOP;
    }

    if (turn_sock->alloc_param.peer_conn_type == PJ_TURN_TP_TCP) {
        pj_turn_session_info info;
        status = pj_turn_session_get_info(sess, &info);
        if (status != PJ_SUCCESS)
            return status;
        if (pj_sockaddr_cmp(&info.server, dst_addr) != 0) {
            unsigned i;
            for (i=0; i < PJ_TURN_MAX_TCP_CONN_CNT; ++i) {
                tcp_data_conn_t *conn = turn_sock->data_conn[i];
                if (!conn)
                    continue;
                if (send_type == TURN_SEND_INTERNAL) {
                    pj_uint8_t *copy;

                    /* ConnectionBind and its auth retries use this exact
                     * address. The write may outlive the STUN transaction.
                     */
                    if (conn->state != DATACONN_STATE_CONN_BINDING ||
                        dst_addr != &conn->peer_addr)
                    {
                        continue;
                    }
                    send_key = PJ_POOL_ALLOC_T(conn->pool, pj_ioqueue_op_key_t);
                    pj_ioqueue_op_key_init(send_key, sizeof(*send_key));
                    send_key->user_data = conn;
                    copy = (pj_uint8_t*)pj_pool_alloc(conn->pool, pkt_len);
                    pj_memcpy(copy, pkt, pkt_len);
                    return pj_activesock_send(conn->asock, send_key, copy,
                                              &len, 0);
                }
                if (conn->state != DATACONN_STATE_READY ||
                    pj_sockaddr_cmp(&conn->peer_addr, dst_addr) != 0)
                {
                    continue;
                }
                send_key = send_type == TURN_SEND_APP_DATA ?
                           &conn->send_key : &conn->control_send_key;
                if (turn_sock->ice_framing) {
                    status = ice_tcp_send_frame(
                                &conn->writes, conn->pool, conn->asock,
                                send_key, pkt, pkt_len, 0,
                                send_type == TURN_SEND_APP_DATA);
                } else {
                    if (send_type == TURN_SEND_APP_DATA && conn->app_pending)
                        return PJ_EBUSY;
                    status = pj_activesock_send(conn->asock, send_key, pkt,
                                                &len, 0);
                    if (status == PJ_EPENDING && send_key == &conn->send_key)
                        conn->app_pending = PJ_TRUE;
                }
                if (status == PJ_SUCCESS && sent)
                    *sent = body_len;
                return status;
            }
            return PJ_ENOTFOUND;
        }
    }

    /* A permission batch may queue one STUN transaction per candidate.
     * Keep its operation keys and packets separate from peer traffic.
     */
    if (send_type == TURN_SEND_INTERNAL) {
        if (pkt_len > PJ_STUN_MAX_PKT_LEN)
            return PJ_ETOOBIG;
        write = turn_sock->internal_free;
        if (write) {
            turn_sock->internal_free = write->next;
        } else {
            if (turn_sock->internal_count >= PJ_ICE_MAX_CAND + 4)
                return PJ_ETOOMANY;
            write = PJ_POOL_ZALLOC_T(turn_sock->pool, relay_write);
            write->packet = pj_pool_alloc(turn_sock->pool, PJ_STUN_MAX_PKT_LEN);
            write->internal = PJ_TRUE;
            ++turn_sock->internal_count;
        }
    } else {
        unsigned i;
        unsigned capacity = PJ_TURN_MAX_PKT_LEN > PJ_STUN_MAX_PKT_LEN ?
                            PJ_TURN_MAX_PKT_LEN : PJ_STUN_MAX_PKT_LEN;
        if (pkt_len > capacity)
            return PJ_ETOOBIG;
        for (i=0; i<PJ_ARRAY_SIZE(turn_sock->relay_writes); ++i) {
            if (!turn_sock->relay_writes[i].pending) {
                write = &turn_sock->relay_writes[i];
                break;
            }
        }
        /* STUN treats PJ_EBUSY as a successful send. Reliable requests
         * are not retransmitted, so report an actual submission failure.
         */
        if (!write)
            return send_type == TURN_SEND_APP_DATA ? PJ_EBUSY : PJ_ETOOMANY;
        if (!write->packet)
            write->packet = pj_pool_alloc(turn_sock->pool, capacity);
    }
    pj_memcpy(write->packet, pkt, pkt_len);
    pkt = write->packet;
    write->app_data = send_type == TURN_SEND_APP_DATA;
    write->size = pkt_len;
    write->overhead = pkt_len - body_len;
    write->pending = PJ_TRUE;
    write->next = NULL;
    send_key = &write->key;
    pj_ioqueue_op_key_init(send_key, sizeof(*send_key));
    send_key->user_data = write;

    if (turn_sock->conn_type == PJ_TURN_TP_UDP) {
        status = pj_activesock_sendto(turn_sock->active_sock,
                                      send_key, pkt, &len, 0,
                                      dst_addr, dst_addr_len);
    } else if (turn_sock->conn_type == PJ_TURN_TP_TCP) {
        /* All packets share the control socket's partial-send state,
         * including the TURN transactions themselves.
         */
        if (turn_sock->stream_head) {
            relay_write *tail = turn_sock->stream_head;
            while (tail->next)
                tail = tail->next;
            tail->next = write;
            return PJ_EPENDING;
        }
        turn_sock->stream_head = write;
        status = pj_activesock_send(turn_sock->active_sock,
                                    send_key, pkt, &len, 0);
        if (status != PJ_EPENDING)
            turn_sock->stream_head = NULL;
    }
#if PJ_HAS_SSL_SOCK
    else if (turn_sock->conn_type == PJ_TURN_TP_TLS) {
        status = pj_ssl_sock_send(turn_sock->ssl_sock,
                                  send_key, pkt, &len, 0);
    }
#endif
    else {
        PJ_ASSERT_RETURN(!"Invalid TURN conn_type", PJ_EINVAL);
    }

    if (status != PJ_EPENDING)
        release_write(turn_sock, write);
    if (status == PJ_SUCCESS && sent) {
        unsigned overhead = pkt_len - body_len;
        *sent = len > (pj_ssize_t)overhead ? (unsigned)len - overhead : 0;
    } else if (status != PJ_SUCCESS && status != PJ_EPENDING) {
        show_err(turn_sock, "socket send()", status);
    }

    return status;
}


/*
 * Callback from TURN session to send outgoing packet.
 */
static pj_status_t turn_on_send_pkt(pj_turn_session *sess,
                                    const pj_uint8_t *pkt,
                                    unsigned pkt_len,
                                    const pj_sockaddr_t *dst_addr,
                                    unsigned dst_addr_len)
{
    return send_pkt(sess, TURN_SEND_APP_DATA, pkt, pkt_len, dst_addr,
                    dst_addr_len, NULL, pkt_len);
}

static pj_status_t turn_on_send_pkt2(pj_turn_session *sess,
                                     const pj_uint8_t *pkt,
                                     unsigned pkt_len,
                                     const pj_sockaddr_t *dst_addr,
                                     unsigned dst_addr_len,
                                     unsigned *sent,
                                     unsigned body_len)
{
    return send_pkt(sess, TURN_SEND_APP_DATA, pkt, pkt_len, dst_addr,
                    dst_addr_len, sent, body_len);
}

static pj_status_t turn_on_send_control_pkt(pj_turn_session *sess,
                                            const pj_uint8_t *pkt,
                                            unsigned pkt_len,
                                            const pj_sockaddr_t *dst_addr,
                                            unsigned dst_addr_len,
                                            unsigned *sent, unsigned body_len)
{
    return send_pkt(sess, TURN_SEND_CONTROL, pkt, pkt_len, dst_addr,
                    dst_addr_len, sent, body_len);
}

static pj_status_t turn_on_stun_send_pkt(pj_turn_session *sess,
                                         const pj_uint8_t *pkt,
                                         unsigned pkt_len,
                                         const pj_sockaddr_t *dst_addr,
                                         unsigned dst_addr_len)
{
    return send_pkt(sess, TURN_SEND_INTERNAL, pkt, pkt_len,
                    dst_addr, dst_addr_len, NULL, pkt_len);
}


/*
 * Callback from TURN session when a channel is successfully bound.
 */
static void turn_on_channel_bound(pj_turn_session *sess,
                                  const pj_sockaddr_t *peer_addr,
                                  unsigned addr_len,
                                  unsigned ch_num)
{
    PJ_UNUSED_ARG(sess);
    PJ_UNUSED_ARG(peer_addr);
    PJ_UNUSED_ARG(addr_len);
    PJ_UNUSED_ARG(ch_num);
}


/*
 * Callback from TURN session upon incoming data.
 */
static void turn_on_rx_data(pj_turn_session *sess,
                            void *pkt,
                            unsigned pkt_len,
                            const pj_sockaddr_t *peer_addr,
                            unsigned addr_len)
{
    pj_turn_sock *turn_sock = (pj_turn_sock*)
                           pj_turn_session_get_user_data(sess);
    if (turn_sock == NULL || turn_sock->is_shutting_down) {
        /* We've been destroyed, or are about to be. Note that we may still
         * be processing packets at this point, as the deallocation response
         * is what completes a graceful teardown, but the application is no
         * longer interested in data.
         */
        return;
    }

    if (turn_sock->alloc_param.peer_conn_type != PJ_TURN_TP_UDP) {
        /* Data traffic for RFC 6062 is not via TURN session */
        return;
    }

    if (turn_sock->cb.on_rx_data) {
        (*turn_sock->cb.on_rx_data)(turn_sock, pkt, pkt_len,
                                  peer_addr, addr_len);
    }
}


/*
 * Callback from TURN session when state has changed
 */
static void turn_on_state(pj_turn_session *sess,
                          pj_turn_state_t old_state,
                          pj_turn_state_t new_state)
{
    pj_turn_sock *turn_sock = (pj_turn_sock*)
                           pj_turn_session_get_user_data(sess);
    pj_status_t status = PJ_SUCCESS;

    if (turn_sock == NULL) {
        /* We've been destroyed */
        return;
    }

    /* Notify app first */
    if (turn_sock->cb.on_state) {
        (*turn_sock->cb.on_state)(turn_sock, old_state, new_state);
    }

    pj_grp_lock_acquire(turn_sock->grp_lock);

    /* Make sure user hasn't destroyed us in the callback */
    if (turn_sock->sess && new_state == PJ_TURN_STATE_RESOLVED) {
        new_state = pj_turn_session_get_state(turn_sock->sess);
    }

    if (turn_sock->sess && new_state == PJ_TURN_STATE_RESOLVED) {
        /*
         * Once server has been resolved, initiate outgoing TCP
         * connection to the server.
         */
        pj_turn_session_info info;
        char addrtxt[PJ_INET6_ADDRSTRLEN+8];
        int sock_type;
        pj_sock_t sock;
        pj_activesock_cfg asock_cfg;
        pj_activesock_cb asock_cb;
        pj_sockaddr bound_addr, *cfg_bind_addr;
        pj_uint16_t max_bind_retry;

        /* Close existing connection, if any. This happens when
         * we're switching to alternate TURN server when either TCP
         * connection or ALLOCATE request failed.
         */
        if ((turn_sock->conn_type != PJ_TURN_TP_TLS) &&
            (turn_sock->active_sock))
        {
            pj_activesock_close(turn_sock->active_sock);
            turn_sock->active_sock = NULL;
        }
#if PJ_HAS_SSL_SOCK
        else if ((turn_sock->conn_type == PJ_TURN_TP_TLS) &&
            (turn_sock->ssl_sock))
        {
            pj_ssl_sock_close(turn_sock->ssl_sock);
            turn_sock->ssl_sock = NULL;
        }
#endif
        /* Get server address from session info */
        pj_turn_session_get_info(sess, &info);

        if (turn_sock->conn_type == PJ_TURN_TP_UDP)
            sock_type = pj_SOCK_DGRAM();
        else
            sock_type = pj_SOCK_STREAM();
        sock_type |= pj_SOCK_CLOEXEC();

        cfg_bind_addr = &turn_sock->setting.bound_addr;
        max_bind_retry = MAX_BIND_RETRY;
        if (turn_sock->setting.port_range &&
            turn_sock->setting.port_range < max_bind_retry)
        {
            max_bind_retry = turn_sock->setting.port_range;
        }
        pj_sockaddr_init(turn_sock->af, &bound_addr, NULL, 0);
        if (cfg_bind_addr->addr.sa_family == pj_AF_INET() ||
            cfg_bind_addr->addr.sa_family == pj_AF_INET6())
        {
            pj_sockaddr_cp(&bound_addr, cfg_bind_addr);
        }

        if (turn_sock->conn_type != PJ_TURN_TP_TLS) {
            /* Init socket */
            status = pj_sock_socket(turn_sock->af, sock_type, 0, &sock);
            if (status != PJ_SUCCESS) {
                turn_sock_destroy(turn_sock, status);
                pj_grp_lock_release(turn_sock->grp_lock);
                return;
            }

            /* Bind socket */
            status = pj_sock_bind_random(sock, &bound_addr,
                                         turn_sock->setting.port_range,
                                         max_bind_retry);
            if (status != PJ_SUCCESS) {
                pj_sock_close(sock);
                turn_sock_destroy(turn_sock, status);
                pj_grp_lock_release(turn_sock->grp_lock);
                return;
            }
            /* Apply QoS, if specified */
            status = pj_sock_apply_qos2(sock, turn_sock->setting.qos_type,
                                    &turn_sock->setting.qos_params,
                                    (turn_sock->setting.qos_ignore_error?2:1),
                                    turn_sock->pool->obj_name, NULL);
            if (status != PJ_SUCCESS && !turn_sock->setting.qos_ignore_error)
            {
                pj_sock_close(sock);
                turn_sock_destroy(turn_sock, status);
                pj_grp_lock_release(turn_sock->grp_lock);
                return;
            }

            /* Apply socket buffer size */
            if (turn_sock->setting.so_rcvbuf_size > 0) {
                unsigned sobuf_size = turn_sock->setting.so_rcvbuf_size;
                status = pj_sock_setsockopt_sobuf(sock, pj_SO_RCVBUF(),
                                                  PJ_TRUE, &sobuf_size);
                if (status != PJ_SUCCESS) {
                    pj_perror(3, turn_sock->obj_name, status,
                              "Failed setting SO_RCVBUF");
                } else {
                    if (sobuf_size < turn_sock->setting.so_rcvbuf_size) {
                        PJ_LOG(4, (turn_sock->obj_name,
                                "Warning! Cannot set SO_RCVBUF as configured,"
                                " now=%d, configured=%d", sobuf_size,
                                turn_sock->setting.so_rcvbuf_size));
                    } else {
                        PJ_LOG(5, (turn_sock->obj_name, "SO_RCVBUF set to %d",
                                   sobuf_size));
                    }
                }
            }
            if (turn_sock->setting.so_sndbuf_size > 0) {
                unsigned sobuf_size = turn_sock->setting.so_sndbuf_size;
                status = pj_sock_setsockopt_sobuf(sock, pj_SO_SNDBUF(),
                                                  PJ_TRUE, &sobuf_size);
                if (status != PJ_SUCCESS) {
                    pj_perror(3, turn_sock->obj_name, status,
                              "Failed setting SO_SNDBUF");
                } else {
                    if (sobuf_size < turn_sock->setting.so_sndbuf_size) {
                        PJ_LOG(4, (turn_sock->obj_name,
                                "Warning! Cannot set SO_SNDBUF as configured,"
                                " now=%d, configured=%d", sobuf_size,
                                turn_sock->setting.so_sndbuf_size));
                    } else {
                        PJ_LOG(5, (turn_sock->obj_name, "SO_SNDBUF set to %d",
                                   sobuf_size));
                    }
                }
            }

            /* Create active socket */
            pj_activesock_cfg_default(&asock_cfg);
            asock_cfg.grp_lock = turn_sock->grp_lock;

            pj_bzero(&asock_cb, sizeof(asock_cb));
            asock_cb.on_data_read = &on_data_read_asock;
            asock_cb.on_data_sent = &on_data_sent_asock;
            asock_cb.on_connect_complete = &on_connect_complete_asock;
            status = pj_activesock_create(turn_sock->pool, sock,
                                          sock_type, &asock_cfg,
                                          turn_sock->cfg.ioqueue, &asock_cb,
                                          turn_sock,
                                          &turn_sock->active_sock);
            if (status != PJ_SUCCESS)
                pj_sock_close(sock);
        }
#if PJ_HAS_SSL_SOCK
        else {
            //TURN TLS
            pj_ssl_sock_param param, *ssock_param;
            /* Credentials are loaded once and kept for reconnection, e.g:
             * to the next server address, as the settings are wiped.
             */
            pj_bool_t load_cred = (turn_sock->cert == NULL);

            if (load_cred) {
                pj_turn_sock_tls_cfg *tls_cfg = &turn_sock->setting.tls_cfg;

                turn_sock->has_ca = (tls_cfg->ca_list_file.slen ||
                                     tls_cfg->ca_list_path.slen ||
                                     tls_cfg->ca_buf.slen);
            }

            ssock_param = &turn_sock->setting.tls_cfg.ssock_param;
            pj_ssl_sock_param_default(&param);

            pj_ssl_sock_param_copy(turn_sock->pool, &param, ssock_param);
            param.cb.on_connect_complete = &on_connect_complete_ssl_sock;
            param.cb.on_data_read = &on_data_read_ssl_sock;
            param.cb.on_data_sent = &on_data_sent_ssl_sock;
            param.ioqueue = turn_sock->cfg.ioqueue;
            param.timer_heap = turn_sock->cfg.timer_heap;
            param.grp_lock = turn_sock->grp_lock;
            param.server_name = turn_sock->server_name;
            param.user_data = turn_sock;
            param.sock_type = sock_type;
            param.sock_af = turn_sock->af;
            if (param.send_buffer_size < PJ_TURN_MAX_PKT_LEN)
                param.send_buffer_size = PJ_TURN_MAX_PKT_LEN;
            if (param.read_buffer_size < PJ_TURN_MAX_PKT_LEN)
                param.read_buffer_size = PJ_TURN_MAX_PKT_LEN;

            param.qos_type = turn_sock->setting.qos_type;
            param.qos_ignore_error = turn_sock->setting.qos_ignore_error;
            pj_memcpy(&param.qos_params, &turn_sock->setting.qos_params,
                      sizeof(param.qos_params));

            /* Set SSL/TLS credentials from files */
            if (load_cred &&
                (turn_sock->setting.tls_cfg.cert_file.slen ||
                 turn_sock->setting.tls_cfg.ca_list_file.slen ||
                 turn_sock->setting.tls_cfg.ca_list_path.slen ||
                 turn_sock->setting.tls_cfg.privkey_file.slen))
            {
                status = pj_ssl_cert_load_from_files2(
                    turn_sock->pool,
                    &turn_sock->setting.tls_cfg.ca_list_file,
                    &turn_sock->setting.tls_cfg.ca_list_path,
                    &turn_sock->setting.tls_cfg.cert_file,
                    &turn_sock->setting.tls_cfg.privkey_file,
                    &turn_sock->setting.tls_cfg.password,
                    &turn_sock->cert);

                if (status != PJ_SUCCESS) {
                    PJ_PERROR(2,(turn_sock->obj_name, status,
                                 "Failed to set TLS credentials from files"));
                    turn_sock_destroy(turn_sock, status);
                    pj_grp_lock_release(turn_sock->grp_lock);
                    return;
                }
            }
            
            /* Set SSL/TLS credentials from buffer */
            if (load_cred &&
                (turn_sock->setting.tls_cfg.ca_buf.slen ||
                 turn_sock->setting.tls_cfg.cert_buf.slen ||
                 turn_sock->setting.tls_cfg.privkey_buf.slen))
            {
                status = pj_ssl_cert_load_from_buffer(
                    turn_sock->pool,
                    &turn_sock->setting.tls_cfg.ca_buf,
                    &turn_sock->setting.tls_cfg.cert_buf,
                    &turn_sock->setting.tls_cfg.privkey_buf,
                    &turn_sock->setting.tls_cfg.password,
                    &turn_sock->cert);

                if (status != PJ_SUCCESS) {
                    PJ_PERROR(2,(turn_sock->obj_name, status,
                                 "Failed to set TLS credentials from buffer"));
                    turn_sock_destroy(turn_sock, status);
                    pj_grp_lock_release(turn_sock->grp_lock);
                    return;
                }
            }
            
            /* Set SSL/TLS credentials from OS store */
            if (load_cred &&
                turn_sock->setting.tls_cfg.cert_lookup.type !=
                                                 PJ_SSL_CERT_LOOKUP_NONE &&
                turn_sock->setting.tls_cfg.cert_lookup.keyword.slen)
            {
                status = pj_ssl_cert_load_from_store(
                                turn_sock->pool,
                                &turn_sock->setting.tls_cfg.cert_lookup,
                                &turn_sock->cert);
                if (status != PJ_SUCCESS) {
                    PJ_PERROR(2,(turn_sock->obj_name, status,
                                 "Failed to set TLS credentials from store"));
                    turn_sock_destroy(turn_sock, status);
                    pj_grp_lock_release(turn_sock->grp_lock);
                    return;
                }
            }

            /* Set direct SSL/TLS credentials */
            if (load_cred &&
                turn_sock->setting.tls_cfg.cert_direct.type !=
                PJ_SSL_CERT_DIRECT_NONE)
            {
                status = pj_ssl_cert_load_direct(
                                turn_sock->pool,
                                &turn_sock->setting.tls_cfg.cert_direct,
                                &turn_sock->cert);
                if (status != PJ_SUCCESS) {
                    PJ_PERROR(2,(turn_sock->obj_name, status,
                                 "Failed to set direct TLS credentials"));
                    turn_sock_destroy(turn_sock, status);
                    pj_grp_lock_release(turn_sock->grp_lock);
                    return;
                }
            }

            if (turn_sock->cert) {
                pj_turn_sock_tls_cfg_wipe_keys(&turn_sock->setting.tls_cfg);
            }

            status = pj_ssl_sock_create(turn_sock->pool, &param,
                                        &turn_sock->ssl_sock);

            if (status != PJ_SUCCESS) {
                turn_sock_destroy(turn_sock, status);
                pj_grp_lock_release(turn_sock->grp_lock);
                return;
            }

            if (turn_sock->cert) {
                status = pj_ssl_sock_set_certificate(turn_sock->ssl_sock,
                                                     turn_sock->pool,
                                                     turn_sock->cert);
            }

        }
#endif

        if (status != PJ_SUCCESS) {
            turn_sock_destroy(turn_sock, status);
            pj_grp_lock_release(turn_sock->grp_lock);
            return;
        }

        PJ_LOG(5,(turn_sock->pool->obj_name,
                  "Connecting to %s",
                  pj_sockaddr_print(&info.server, addrtxt,
                                    sizeof(addrtxt), 3)));

        /* Initiate non-blocking connect */
        if (turn_sock->conn_type == PJ_TURN_TP_UDP) {
            status = PJ_SUCCESS;
        }
#if PJ_HAS_TCP
        else if (turn_sock->conn_type == PJ_TURN_TP_TCP) {
            status=pj_activesock_start_connect(
                                        turn_sock->active_sock,
                                        turn_sock->pool,
                                        &info.server,
                                        pj_sockaddr_get_len(&info.server));
        }
#endif
#if PJ_HAS_SSL_SOCK
        else if (turn_sock->conn_type == PJ_TURN_TP_TLS) {
            pj_ssl_start_connect_param connect_param;
            connect_param.pool = turn_sock->pool;
            connect_param.localaddr = &bound_addr;
            connect_param.local_port_range = turn_sock->setting.port_range;
            connect_param.remaddr = &info.server;
            connect_param.addr_len = pj_sockaddr_get_len(&info.server);

            status = pj_ssl_sock_start_connect2(turn_sock->ssl_sock,
                                                &connect_param);
        }
#endif
        if (status == PJ_SUCCESS) {
            on_connect_complete(turn_sock, PJ_SUCCESS);
        } else if (status != PJ_EPENDING) {
            PJ_PERROR(3, (turn_sock->pool->obj_name, status,
                          "Failed to connect to %s",
                          pj_sockaddr_print(&info.server, addrtxt,
                                            sizeof(addrtxt), 3)));
            turn_sock_destroy(turn_sock, status);
            pj_grp_lock_release(turn_sock->grp_lock);
            return;
        }

        /* Done for now. Subsequent work will be done in
         * on_connect_complete() callback.
         */
    }

    if (new_state >= PJ_TURN_STATE_DESTROYING && turn_sock->sess) {
        pj_time_val delay = {0, 0};

        turn_sock->sess = NULL;
        pj_turn_session_set_user_data(sess, NULL);

        pj_timer_heap_cancel_if_active(turn_sock->cfg.timer_heap,
                                       &turn_sock->timer, 0);
        pj_timer_heap_schedule_w_grp_lock(turn_sock->cfg.timer_heap,
                                          &turn_sock->timer,
                                          &delay, TIMER_DESTROY,
                                          turn_sock->grp_lock);
    }

    pj_grp_lock_release(turn_sock->grp_lock);
}


void ice_tcp_frame_turn(pj_turn_sock *sock)
{
    sock->ice_framing = PJ_TRUE;
}

static void dataconn_destroy(void *arg)
{
    tcp_data_conn_t *conn = (tcp_data_conn_t*)arg;
    pj_grp_lock_t *parent = conn->turn_sock->grp_lock;

    pj_pool_release(conn->pool);
    pj_grp_lock_dec_ref(parent);
}

static pj_status_t dataconn_create(pj_turn_sock *turn_sock,
                                   pj_uint32_t id,
                                   const pj_sockaddr_t *peer_addr,
                                   unsigned addr_len,
                                   tcp_data_conn_t **p_conn)
{
    tcp_data_conn_t *conn;
    pj_pool_t *pool;
    pj_status_t status;
    unsigned i;

    if (!turn_sock->sess || turn_sock->is_shutting_down)
        return PJ_ECANCELLED;
    for (i=0; i < PJ_TURN_MAX_TCP_CONN_CNT; ++i) {
        if (!turn_sock->data_conn[i])
            break;
    }
    if (i == PJ_TURN_MAX_TCP_CONN_CNT)
        return PJ_ETOOMANY;

    pool = pj_pool_create(turn_sock->cfg.pf, "dataconn%p", 1024, 1024, NULL);
    if (!pool)
        return PJ_ENOMEM;
    conn = PJ_POOL_ZALLOC_T(pool, tcp_data_conn_t);
    conn->pool = pool;
    conn->turn_sock = turn_sock;
    conn->slot = i;
    conn->id = id;
    conn->state = DATACONN_STATE_CONNECTING;
    pj_sockaddr_cp(&conn->peer_addr, peer_addr);
    conn->peer_addr_len = addr_len;
    pj_ioqueue_op_key_init(&conn->send_key, sizeof(conn->send_key));
    pj_ioqueue_op_key_init(&conn->control_send_key,
                           sizeof(conn->control_send_key));

    /* The ioqueue can retain this socket beyond unregister (e.g. IOCP).
     * Always take the parent lock first, including in ioqueue callbacks.
     */
    status = pj_grp_lock_create_w_handler(pool, NULL, conn, &dataconn_destroy,
                                          &conn->grp_lock);
    if (status != PJ_SUCCESS) {
        pj_pool_release(pool);
        return status;
    }
    pj_grp_lock_add_ref(turn_sock->grp_lock);
    pj_grp_lock_add_ref(conn->grp_lock);
    status = pj_grp_lock_chain_lock(conn->grp_lock,
                                    (pj_lock_t*)turn_sock->grp_lock, -1);
    if (status != PJ_SUCCESS) {
        pj_grp_lock_dec_ref(conn->grp_lock);
        return status;
    }
    *p_conn = turn_sock->data_conn[i] = conn;
    return PJ_SUCCESS;
}

static pj_bool_t dataconn_attached(tcp_data_conn_t *conn)
{
    return conn->turn_sock->data_conn[conn->slot] == conn;
}

static pj_bool_t dataconn_active(tcp_data_conn_t *conn, pj_activesock_t *asock)
{
    return dataconn_attached(conn) && conn->asock == asock &&
           conn->turn_sock->sess && !conn->turn_sock->is_shutting_down;
}

static void dataconn_close(tcp_data_conn_t *conn)
{
    pj_turn_sock *turn_sock = conn->turn_sock;
    pj_bool_t notify = ice_tcp_cancel_writes(conn->writes) == &conn->send_key;

    if (conn->asock)
        pj_activesock_close(conn->asock);
    if (notify || (conn->app_pending && turn_sock->sess &&
                   !turn_sock->is_shutting_down))
    {
        on_data_sent(turn_sock, &conn->send_key, -PJ_ECANCELLED);
    }
    pj_grp_lock_dec_ref(conn->grp_lock);
}

static void dataconn_cleanup(tcp_data_conn_t *conn)
{
    if (dataconn_attached(conn)) {
        conn->turn_sock->data_conn[conn->slot] = NULL;
        dataconn_close(conn);
    }
}

void ice_tcp_reset_turn(pj_turn_sock *sock)
{
    tcp_data_conn_t *old[PJ_TURN_MAX_TCP_CONN_CNT];
    unsigned i;

    pj_grp_lock_acquire(sock->grp_lock);
    /* Detach all peers before any cancellation callback can re-enter. */
    pj_memcpy(old, sock->data_conn, sizeof(old));
    pj_bzero(sock->data_conn, sizeof(sock->data_conn));
    for (i=0; i < PJ_ARRAY_SIZE(old); ++i) {
        if (old[i])
            dataconn_close(old[i]);
    }
    pj_grp_lock_release(sock->grp_lock);
}

/* The session retains the address for ConnectionBind retries. Its callbacks
 * identify requests only by peer and connection ID (zero for Connect), so
 * don't reuse that pair until the previous transaction has completed.
 */
static tcp_data_conn_t **dataconn_pending(pj_turn_sock *turn_sock,
                                         pj_uint32_t id,
                                         const pj_sockaddr_t *peer_addr)
{
    tcp_data_conn_t **p = &turn_sock->pending;

    while (*p && ((*p)->id != id ||
                  pj_sockaddr_cmp(&(*p)->peer_addr, peer_addr) != 0))
    {
        p = &(*p)->pending_next;
    }
    return p;
}

static tcp_data_conn_t *dataconn_complete(pj_turn_sock *turn_sock,
                                          pj_uint32_t id,
                                          const pj_sockaddr_t *peer_addr)
{
    tcp_data_conn_t **p = dataconn_pending(turn_sock, id, peer_addr);
    tcp_data_conn_t *conn = *p;

    if (conn) {
        pj_bool_t attached = dataconn_attached(conn);
        *p = conn->pending_next;
        conn->pending_next = NULL;
        pj_grp_lock_dec_ref(conn->grp_lock);
        if (!attached || turn_sock->is_shutting_down || !turn_sock->sess)
            return NULL;
    }
    return conn;
}

static pj_status_t dataconn_request(tcp_data_conn_t *conn)
{
    pj_turn_sock *turn_sock = conn->turn_sock;
    pj_status_t status;

    if (*dataconn_pending(turn_sock, conn->id, &conn->peer_addr))
        return PJ_EBUSY;
    pj_grp_lock_add_ref(conn->grp_lock);
    conn->pending_next = turn_sock->pending;
    turn_sock->pending = conn;
    if (conn->id) {
        status = pj_turn_session_connection_bind(turn_sock->sess, conn->pool,
                                                 conn->id, &conn->peer_addr,
                                                 conn->peer_addr_len);
    } else {
        status = pj_turn_session_connect(turn_sock->sess, &conn->peer_addr,
                                         conn->peer_addr_len);
    }
    if (status != PJ_SUCCESS && status != PJ_EPENDING)
        dataconn_complete(turn_sock, conn->id, &conn->peer_addr);
    return status;
}

static void dataconn_notify(tcp_data_conn_t *conn, pj_status_t status)
{
    pj_turn_sock *turn_sock = conn->turn_sock;

    pj_grp_lock_add_ref(conn->grp_lock);
    if (status != PJ_SUCCESS)
        dataconn_cleanup(conn);
    if (!turn_sock->is_shutting_down && turn_sock->cb.on_connection_status) {
        turn_sock->cb.on_connection_status(turn_sock, status, conn->id,
                                            &conn->peer_addr,
                                            conn->peer_addr_len);
    }
    pj_grp_lock_dec_ref(conn->grp_lock);
}

static pj_bool_t dataconn_on_data_read(pj_activesock_t *asock,
                                       void *data,
                                       pj_size_t size,
                                       pj_status_t status,
                                       pj_size_t *remainder)
{
    tcp_data_conn_t *conn = (tcp_data_conn_t*)
                            pj_activesock_get_user_data(asock);
    pj_turn_sock *turn_sock = conn->turn_sock;
    pj_bool_t alive;

    pj_grp_lock_acquire(conn->grp_lock);
    if (!dataconn_active(conn, asock))
        goto on_return;

    if (status != PJ_SUCCESS) {
        if (conn->state == DATACONN_STATE_CONN_BINDING)
            dataconn_notify(conn, status);
        else
            dataconn_cleanup(conn);
        goto on_return;
    }

    *remainder = size;
    while (*remainder > 0) {
        if (conn->state == DATACONN_STATE_READY) {
            /* Application data, dropped once we are shutting down */
            pj_uint8_t *input = (pj_uint8_t*)data;
            pj_size_t left = *remainder;
            *remainder = 0;
            while (left && turn_sock->cb.on_rx_data &&
                   dataconn_active(conn, asock))
            {
                pj_uint8_t *frame = input;
                unsigned len = (unsigned)left;
                if (turn_sock->ice_framing) {
                    status = ice_tcp_read_frame(&conn->reader, conn->pool,
                                                &input, &left, &frame, &len);
                    if (status == PJ_EPENDING)
                        break;
                    if (status != PJ_SUCCESS) {
                        PJ_PERROR(2, (turn_sock->obj_name, status,
                                      "TURN ICE-TCP frame"));
                        dataconn_cleanup(conn);
                        break;
                    }
                } else {
                    left = 0;
                }
                turn_sock->cb.on_rx_data(turn_sock, frame, len,
                                         &conn->peer_addr,
                                         conn->peer_addr_len);
            }
        } else if (conn->state == DATACONN_STATE_CONN_BINDING) {
            /* Waiting for ConnectionBind response */
            pj_bool_t is_stun;
            unsigned pkt_len;
            pj_turn_session_on_rx_pkt_param prm;

            /* Ignore if this is not a STUN message */
            is_stun = ((((pj_uint8_t*)data)[0] & 0xC0) == 0);
            if (!is_stun)
                goto on_return;

            /* Frame it using its own header. has_packet() cannot be used
             * here: it only classifies a message as STUN when the encoded
             * length is a multiple of 4, so a malformed one is framed as
             * ChannelData instead, and we would consume just a part of it
             * and leave the rest at the front of the stream forever.
             */
            if (*remainder < sizeof(pj_stun_msg_hdr))
                goto on_return;

            pkt_len = GETVAL16H((const pj_uint8_t*)data, 2) +
                      (unsigned)sizeof(pj_stun_msg_hdr);

            /* A length we can never receive would stall this connection for
             * good, as we would keep waiting while the read buffer fills up,
             * so give up on it instead.
             */
            if (pkt_len > turn_sock->setting.max_pkt_size) {
                PJ_LOG(4,(turn_sock->pool->obj_name,
                          "Dropping data connection, ConnectionBind response "
                          "declares %u bytes but we can only receive %u",
                          pkt_len, turn_sock->setting.max_pkt_size));

                dataconn_notify(conn, PJ_ETOOBIG);
                goto on_return;
            }

            /* Wait for more data if we don't have a complete packet yet */
            if (pkt_len > *remainder)
                goto on_return;

            pj_bzero(&prm, sizeof(prm));
            prm.pkt = data;
            prm.pkt_len = *remainder;
            prm.src_addr = &conn->peer_addr;
            prm.src_addr_len = conn->peer_addr_len;
            pj_turn_session_on_rx_pkt2(turn_sock->sess, &prm);
            if (!dataconn_active(conn, asock))
                goto on_return;

            /* parsed_len may be zero if we have parsing error, so use our
             * previous calculation to exhaust the bad packet.
             */
            if (prm.parsed_len == 0)
                prm.parsed_len = pkt_len;

            /* Got remainder? */
            if (prm.parsed_len < *remainder) {
                *remainder -= prm.parsed_len;
                pj_memmove(data, (pj_uint8_t*)data + prm.parsed_len,
                           *remainder);
            } else {
                *remainder = 0;
            }
        } else {
            goto on_return;
        }
    }

on_return:
    alive = dataconn_active(conn, asock);
    pj_grp_lock_release(conn->grp_lock);
    return alive;
}

static pj_bool_t dataconn_on_data_sent(pj_activesock_t *asock,
                                       pj_ioqueue_op_key_t *send_key,
                                       pj_ssize_t sent)
{
    tcp_data_conn_t *conn = (tcp_data_conn_t*)
                            pj_activesock_get_user_data(asock);
    pj_turn_sock *turn_sock = conn->turn_sock;
    pj_bool_t alive;

    pj_grp_lock_acquire(conn->grp_lock);
    if (dataconn_active(conn, asock) && send_key->user_data != conn) {
        pj_status_t error = PJ_SUCCESS;
        if (turn_sock->ice_framing)
            send_key = ice_tcp_sent(asock, send_key, &sent, &error);
        if (send_key == &conn->send_key)
            conn->app_pending = PJ_FALSE;
        if (error)
            dataconn_cleanup(conn);
        if (send_key == &conn->send_key)
            on_data_sent(turn_sock, send_key, sent);
    }
    alive = dataconn_active(conn, asock);
    pj_grp_lock_release(conn->grp_lock);
    return alive;
}

static pj_bool_t dataconn_on_connect_complete(pj_activesock_t *asock,
                                              pj_status_t status)
{
    tcp_data_conn_t *conn = (tcp_data_conn_t*)
                            pj_activesock_get_user_data(asock);
    pj_turn_sock *turn_sock = conn->turn_sock;
    pj_bool_t alive;

    pj_grp_lock_acquire(conn->grp_lock);
    if (!dataconn_active(conn, asock) || conn->state != DATACONN_STATE_INITSOCK)
        goto on_return;
    if (status == PJ_SUCCESS) {
        status = pj_activesock_start_read(asock, conn->pool,
                                          turn_sock->setting.max_pkt_size, 0);
    }
    if (status == PJ_SUCCESS) {
        conn->state = DATACONN_STATE_CONN_BINDING;
        status = dataconn_request(conn);
    }
    if (status != PJ_SUCCESS && status != PJ_EPENDING)
        dataconn_notify(conn, status);

on_return:
    alive = dataconn_active(conn, asock);
    pj_grp_lock_release(conn->grp_lock);
    return alive;
}


static void dataconn_start(tcp_data_conn_t *conn)
{
    pj_turn_sock *turn_sock = conn->turn_sock;
    pj_turn_session_info info;
    pj_sock_t sock = PJ_INVALID_SOCKET;
    pj_activesock_cfg asock_cfg;
    pj_activesock_cb asock_cb;
    pj_sockaddr bound_addr, *cfg_bind_addr;
    char addrtxt[PJ_INET6_ADDRSTRLEN+8];
    pj_status_t status;

    /* Init socket */
    conn->state = DATACONN_STATE_INITSOCK;
    status = pj_sock_socket(turn_sock->af, pj_SOCK_STREAM() | pj_SOCK_CLOEXEC(),
                            0, &sock);
    if (status != PJ_SUCCESS)
        goto on_return;

    /* RFC 6062 needs a distinct source port for each data connection. */
    cfg_bind_addr = &turn_sock->setting.bound_addr;
    pj_sockaddr_init(turn_sock->af, &bound_addr, NULL, 0);
    if (cfg_bind_addr->addr.sa_family == pj_AF_INET() ||
        cfg_bind_addr->addr.sa_family == pj_AF_INET6())
    {
        pj_sockaddr_cp(&bound_addr, cfg_bind_addr);
        pj_sockaddr_set_port(&bound_addr, 0);
    }
    status = pj_sock_bind(sock, &bound_addr, pj_sockaddr_get_len(&bound_addr));
    if (status != PJ_SUCCESS)
        goto on_return;

    /* Apply socket buffer size */
    if (turn_sock->setting.so_rcvbuf_size > 0) {
        unsigned sobuf_size = turn_sock->setting.so_rcvbuf_size;
        status = pj_sock_setsockopt_sobuf(sock, pj_SO_RCVBUF(), PJ_TRUE,
                                          &sobuf_size);
        if (status != PJ_SUCCESS) {
            pj_perror(3, turn_sock->obj_name, status,
                      "Failed setting SO_RCVBUF");
        } else {
            if (sobuf_size < turn_sock->setting.so_rcvbuf_size) {
                PJ_LOG(4, (turn_sock->obj_name,
                           "Warning! Cannot set SO_RCVBUF as configured,"
                           " now=%d, configured=%d", sobuf_size,
                           turn_sock->setting.so_rcvbuf_size));
            } else {
                PJ_LOG(5, (turn_sock->obj_name, "SO_RCVBUF set to %d",
                           sobuf_size));
            }
        }
    }
    if (turn_sock->setting.so_sndbuf_size > 0) {
        unsigned sobuf_size = turn_sock->setting.so_sndbuf_size;
        status = pj_sock_setsockopt_sobuf(sock, pj_SO_SNDBUF(), PJ_TRUE,
                                          &sobuf_size);
        if (status != PJ_SUCCESS) {
            pj_perror(3, turn_sock->obj_name, status,
                      "Failed setting SO_SNDBUF");
        } else {
            if (sobuf_size < turn_sock->setting.so_sndbuf_size) {
                PJ_LOG(4, (turn_sock->obj_name,
                           "Warning! Cannot set SO_SNDBUF as configured,"
                           " now=%d, configured=%d", sobuf_size,
                           turn_sock->setting.so_sndbuf_size));
            } else {
                PJ_LOG(5, (turn_sock->obj_name, "SO_SNDBUF set to %d",
                           sobuf_size));
            }
        }
    }

    /* Create active socket */
    pj_activesock_cfg_default(&asock_cfg);
    asock_cfg.grp_lock = conn->grp_lock;
    asock_cfg.concurrency = 0;

    pj_bzero(&asock_cb, sizeof(asock_cb));
    asock_cb.on_data_read = &dataconn_on_data_read;
    asock_cb.on_data_sent = &dataconn_on_data_sent;
    asock_cb.on_connect_complete = &dataconn_on_connect_complete;
    status = pj_activesock_create(conn->pool, sock,
                                  pj_SOCK_STREAM(), &asock_cfg,
                                  turn_sock->cfg.ioqueue, &asock_cb,
                                  conn, &conn->asock);
    if (status != PJ_SUCCESS)
        goto on_return;

    /* Connect to TURN server for data connection */
    status = pj_turn_session_get_info(turn_sock->sess, &info);
    if (status != PJ_SUCCESS)
        goto on_return;
    status = pj_activesock_start_connect(conn->asock, conn->pool,
                                         &info.server,
                                         pj_sockaddr_get_len(&info.server));
    if (status == PJ_SUCCESS) {
        dataconn_on_connect_complete(conn->asock, PJ_SUCCESS);
        return;
    }

on_return:
    if (status == PJ_EPENDING) {
        PJ_LOG(5,(conn->pool->obj_name, "Connecting to peer %s",
                  pj_sockaddr_print(&conn->peer_addr, addrtxt,
                                    sizeof(addrtxt), 3)));
    } else {
        pj_perror(4, conn->pool->obj_name, status,
                  "Failed to connect to peer %s",
                  pj_sockaddr_print(&conn->peer_addr, addrtxt,
                                    sizeof(addrtxt), 3));
        if (!conn->asock && sock != PJ_INVALID_SOCKET)
            pj_sock_close(sock);
        dataconn_notify(conn, status);
    }
}

static void turn_on_connection_attempt(pj_turn_session *sess,
                                       pj_uint32_t conn_id,
                                       const pj_sockaddr_t *peer_addr,
                                       unsigned addr_len)
{
    pj_turn_sock *turn_sock = (pj_turn_sock*)
                              pj_turn_session_get_user_data(sess);
    tcp_data_conn_t *conn;
    pj_status_t status;

    if (!turn_sock || !conn_id)
        return;
    PJ_ASSERT_ON_FAIL(turn_sock->conn_type == PJ_TURN_TP_TCP &&
                      turn_sock->alloc_param.peer_conn_type == PJ_TURN_TP_TCP,
                      return);

    pj_grp_lock_acquire(turn_sock->grp_lock);
    status = dataconn_create(turn_sock, conn_id, peer_addr, addr_len, &conn);
    if (status == PJ_SUCCESS) {
        pj_grp_lock_add_ref(conn->grp_lock);
        if (turn_sock->cb.on_connection_attempt) {
            status = turn_sock->cb.on_connection_attempt(turn_sock, conn_id,
                                                          peer_addr, addr_len);
        }
        if (dataconn_attached(conn)) {
            if (status == PJ_SUCCESS && !turn_sock->is_shutting_down)
                dataconn_start(conn);
            else
                dataconn_cleanup(conn);
        }
        pj_grp_lock_dec_ref(conn->grp_lock);
    }
    pj_grp_lock_release(turn_sock->grp_lock);
}

static void turn_on_connection_bind_status(pj_turn_session *sess,
                                           pj_status_t status,
                                           pj_uint32_t conn_id,
                                           const pj_sockaddr_t *peer_addr,
                                           unsigned addr_len)
{
    pj_turn_sock *turn_sock = (pj_turn_sock*)
                              pj_turn_session_get_user_data(sess);
    tcp_data_conn_t *conn;

    PJ_UNUSED_ARG(addr_len);
    if (!turn_sock || !conn_id)
        return;
    pj_grp_lock_acquire(turn_sock->grp_lock);

    conn = dataconn_complete(turn_sock, conn_id, peer_addr);
    if (conn && conn->state == DATACONN_STATE_CONN_BINDING) {
        if (status == PJ_SUCCESS)
            conn->state = DATACONN_STATE_READY;
        dataconn_notify(conn, status);
    }
    pj_grp_lock_release(turn_sock->grp_lock);
}

static void turn_on_connect_complete(pj_turn_session *sess,
                                     pj_status_t status,
                                     pj_uint32_t conn_id,
                                     const pj_sockaddr_t *peer_addr,
                                     unsigned addr_len)
{
    pj_turn_sock *turn_sock = (pj_turn_sock*)
                              pj_turn_session_get_user_data(sess);
    tcp_data_conn_t *conn;

    PJ_UNUSED_ARG(addr_len);
    if (!turn_sock)
        return;
    pj_grp_lock_acquire(turn_sock->grp_lock);
    conn = dataconn_complete(turn_sock, 0, peer_addr);
    if (conn && conn->state == DATACONN_STATE_CONNECTING) {
        if (status == PJ_SUCCESS && conn_id) {
            conn->id = conn_id;
            dataconn_start(conn);
        } else {
            dataconn_notify(conn, status != PJ_SUCCESS ? status :
                            PJNATH_EINSTUNMSG);
        }
    }
    pj_grp_lock_release(turn_sock->grp_lock);
}

PJ_DEF(pj_bool_t) pj_turn_sock_has_dataconn(pj_turn_sock *turn_sock,
                                            const pj_sockaddr_t *peer)
{
    pj_bool_t found = PJ_FALSE;
    unsigned i;

    if (!turn_sock || !peer)
        return PJ_FALSE;
    pj_grp_lock_acquire(turn_sock->grp_lock);
    for (i=0; i < PJ_TURN_MAX_TCP_CONN_CNT; ++i) {
        tcp_data_conn_t *conn = turn_sock->data_conn[i];
        if (conn && conn->state == DATACONN_STATE_READY &&
            pj_sockaddr_cmp(&conn->peer_addr, peer) == 0)
        {
            found = PJ_TRUE;
            break;
        }
    }
    pj_grp_lock_release(turn_sock->grp_lock);
    return found;
}
