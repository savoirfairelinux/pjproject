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
#include <pjnath/stun_sock.h>
#include "ice_tcp.h"
#include <pjnath/errno.h>
#include <pjnath/stun_transaction.h>
#include <pjnath/stun_session.h>
#include <pjlib-util/srv_resolver.h>
#include <pj/activesock.h>
#include <pj/addr_resolv.h>
#include <pj/array.h>
#include <pj/compat/socket.h>
#include <pj/assert.h>
#include <pj/ip_helper.h>
#include <pj/log.h>
#include <pj/math.h>
#include <pj/os.h>
#include <pj/pool.h>
#include <pj/rand.h>

#if 1
#  define TRACE_(x)     PJ_LOG(5,x)
#else
#  define TRACE_(x)
#endif

enum { MAX_BIND_RETRY = 100 };

typedef struct tcp_stream
{
    pj_pool_t       *pool;
    pj_grp_lock_t   *lock;
    pj_stun_sock    *owner;
    pj_bool_t        closed;
    pj_sockaddr      peer;
    ice_tcp_input    input;
    ice_tcp_reader   reader;
    ice_tcp_write   *writes;
} tcp_stream;

typedef struct outgoing_sock {
    pj_sock_t       fd;
    pj_activesock_t *sock;
    pj_sockaddr     addr;
    int             addr_len;
#if PJ_HAS_TCP
    ice_tcp_path   *path;
    pj_bool_t       connected;
#endif
} outgoing_sock;

typedef struct incoming_sock {
    pj_sock_t       fd;
    pj_activesock_t *sock;
    pj_sockaddr     addr;
    int             addr_len;
} incoming_sock;

typedef struct tcp_route {
    pj_activesock_t     *sock;
    const pj_sockaddr_t *peer;
} tcp_route;

typedef struct udp_write
{
    pj_ioqueue_op_key_t  key;
    pj_uint8_t          *packet;
    unsigned             capacity;
    pj_bool_t            pending;
} udp_write;

struct pj_stun_sock
{
    char                *obj_name;      /* Log identification       */
    pj_pool_t           *pool;          /* Pool                     */
    void                *user_data;     /* Application user data    */
    pj_bool_t            is_destroying; /* Destroy already called   */
    int                  af;            /* Address family           */
    pj_stun_tp_type	     conn_type;
    pj_stun_sock_cfg	 cfg;
    pj_stun_config       stun_cfg;      /* STUN config (ioqueue etc)*/
    pj_stun_sock_cb      cb;            /* Application callbacks    */

    int                  ka_interval;   /* Keep alive interval      */
    pj_timer_entry       ka_timer;      /* Keep alive timer.        */

    pj_sockaddr          srv_addr;      /* Resolved server addr     */
    pj_sockaddr          mapped_addr;   /* Our public address       */
#if PJ_HAS_TCP
    pj_activesock_t     *srv_sock;      /* STUN server, not an ICE peer */
    pj_sock_t            srv_fd;
    pj_sockaddr          discovery_addr;
    pj_stun_tx_data     *srv_req;
    pj_ioqueue_op_key_t  srv_send_key;
    pj_timer_entry       connect_timer;
#endif

    pj_dns_srv_async_query *q;          /* Pending DNS query        */
    pj_sock_t            sock_fd;       /* Socket descriptor        */
    pj_activesock_t     *active_sock;   /* Active socket object     */
#if PJ_HAS_TCP
    pj_bool_t            no_new_socket;
    tcp_route            route;
    unsigned             last_tcp_id;
    int	                 outgoing_nb;
    outgoing_sock      **outgoing_socks;
    int	                 incoming_nb;
    incoming_sock      **incoming_socks;
#endif
    pj_ioqueue_op_key_t  send_key;      /* Default send key for app */
    udp_write           *udp_writes[8]; /* Outstanding control sends */
    pj_status_t          last_err;      /* Last error status        */

    pj_uint16_t          tsx_id[6];     /* .. to match STUN msg     */
    pj_stun_session     *stun_sess;     /* STUN session             */
    pj_grp_lock_t       *grp_lock;      /* Session group lock       */
};

//////////////////////////////////////////////////////////////////////////////

/* An active socket has one partial-write continuation. Keep one frame on
 * the wire and queue the response, triggered check and media independently.
 */
typedef struct tcp_frame
{
    pj_uint8_t *bytes;
    unsigned capacity;
    unsigned size;
    unsigned flags;
    pj_bool_t app_data;
} tcp_frame;

struct ice_tcp_write
{
    pj_ioqueue_op_key_t op;
    pj_ioqueue_op_key_t *app_key;
    unsigned head, count;
    tcp_frame frames[4];
};

static pj_status_t submit_frame(pj_activesock_t *sock, ice_tcp_write *w)
{
    tcp_frame *frame = &w->frames[w->head];
    pj_ssize_t size = frame->size;
    pj_ioqueue_op_key_init(&w->op, sizeof(w->op));
    return pj_activesock_send(sock, &w->op, frame->bytes, &size, frame->flags);
}

pj_status_t ice_tcp_send_frame(ice_tcp_write **writes, pj_pool_t *pool,
                               pj_activesock_t *sock, pj_ioqueue_op_key_t *key,
                               const void *data, unsigned len, unsigned flags,
                               pj_bool_t app_data)
{
    ice_tcp_write *w = *writes;
    tcp_frame *frame;
    pj_status_t status;

    if (len > 65535)
        return PJ_ETOOBIG;
    if (!w)
        *writes = w = PJ_POOL_ZALLOC_T(pool, ice_tcp_write);
    if (w->count == PJ_ARRAY_SIZE(w->frames) || (app_data && w->app_key))
        return app_data ? PJ_EBUSY : PJ_ETOOMANY;
    frame = &w->frames[(w->head + w->count) % PJ_ARRAY_SIZE(w->frames)];
    if (frame->capacity < len+2) {
        unsigned cap = 256;
        while (cap < len+2)
            cap *= 2;
        frame->capacity = PJ_MIN(cap, 65537);
        frame->bytes = (pj_uint8_t*)pj_pool_alloc(pool, frame->capacity);
    }
    frame->bytes[0] = (pj_uint8_t)(len >> 8);
    frame->bytes[1] = (pj_uint8_t)len;
    pj_memcpy(frame->bytes+2, data, len);
    frame->size = len+2;
    frame->flags = flags;
    frame->app_data = app_data;
    if (app_data)
        w->app_key = key;
    if (++w->count > 1)
        return PJ_EPENDING;
    status = submit_frame(sock, w);
    if (status != PJ_EPENDING) {
        w->count = 0;
        w->app_key = NULL;
    }
    return status;
}

pj_ioqueue_op_key_t *ice_tcp_sent(pj_activesock_t *sock,
                                   pj_ioqueue_op_key_t *key, pj_ssize_t *sent)
{
    ice_tcp_write *w = (ice_tcp_write*)key;
    pj_ioqueue_op_key_t *completed = NULL;
    pj_ssize_t result = *sent;

    while (w->count) {
        pj_status_t status;

        if (result != (pj_ssize_t)w->frames[w->head].size) {
            if (w->app_key) {
                completed = w->app_key;
                w->app_key = NULL;
                *sent = result < 0 ? result : -PJ_EEOF;
            }
            w->count = 0;
            break;
        }
        if (w->frames[w->head].app_data) {
            completed = w->app_key;
            w->app_key = NULL;
            *sent = result-2;
        }
        w->head = (w->head+1) % PJ_ARRAY_SIZE(w->frames);
        if (--w->count == 0)
            break;
        status = submit_frame(sock, w);
        if (status == PJ_EPENDING)
            break;
        result = status == PJ_SUCCESS ? (pj_ssize_t)w->frames[w->head].size :
                                       -(pj_ssize_t)status;
    }
    return completed;
}

pj_bool_t ice_tcp_cancel_writes(ice_tcp_write *w, pj_ioqueue_op_key_t *app_key)
{
    pj_bool_t pending = w && w->app_key == app_key;
    if (w) {
        w->count = 0;
        w->app_key = NULL;
    }
    return pending;
}

pj_status_t ice_tcp_read_frame(ice_tcp_reader *rx, pj_pool_t *pool,
                               pj_uint8_t **input, pj_size_t *remaining,
                               pj_uint8_t **frame, unsigned *length)
{
    while (*remaining) {
        unsigned take;

        if (rx->header_bytes < 2) {
            rx->length = (rx->length << 8) | **input;
            ++*input;
            --*remaining;
            if (++rx->header_bytes != 2)
                continue;
            if (!rx->length) {
                rx->header_bytes = 0;   /* RFC 4571 null packet */
                continue;
            }
        }

        if (!rx->used && *remaining >= rx->length) {
            *frame = *input;
            *input += rx->length;
            *remaining -= rx->length;
        } else {
            if (!*remaining)
                return PJ_EPENDING;
            /* Allocate only for fragmented frames, once per stream. */
            if (!rx->buffer) {
                rx->buffer = (pj_uint8_t*)pj_pool_alloc(pool, 65535);
                if (!rx->buffer)
                    return PJ_ENOMEM;
            }
            take = rx->length - rx->used;
            if (take > *remaining)
                take = (unsigned)*remaining;
            pj_memcpy(rx->buffer + rx->used, *input, take);
            rx->used += take;
            *input += take;
            *remaining -= take;
            if (rx->used != rx->length)
                return PJ_EPENDING;
            *frame = rx->buffer;
        }
        *length = rx->length;
        rx->used = rx->length = rx->header_bytes = 0;
        return PJ_SUCCESS;
    }
    return PJ_EPENDING;
}

//////////////////////////////////////////////////////////////////////////////

/*
 * Prototypes for static functions
 */

/* Destructor for group lock */
static void stun_sock_destructor(void *obj);

/* This callback is called by the STUN session to send packet */
static pj_status_t sess_on_send_msg(pj_stun_session *sess,
                                    void *token,
                                    const void *pkt,
                                    pj_size_t pkt_size,
                                    const pj_sockaddr_t *dst_addr,
                                    unsigned addr_len);

/* This callback is called by the STUN session when outgoing transaction
 * is complete
 */
static void sess_on_request_complete(pj_stun_session *sess,
                                     pj_status_t status,
                                     void *token,
                                     pj_stun_tx_data *tdata,
                                     const pj_stun_msg *response,
                                     const pj_sockaddr_t *src_addr,
                                     unsigned src_addr_len);
/* DNS resolver callback */
static void dns_srv_resolver_cb(void *user_data,
                                pj_status_t status,
                                const pj_dns_srv_record *rec);

/* Start sending STUN Binding request */
static pj_status_t get_mapped_addr(pj_stun_sock *stun_sock);
static pj_status_t start_binding(pj_stun_sock *stun_sock);
#if PJ_HAS_TCP
static void close_server(pj_stun_sock *sock);
#endif

/* Callback from active socket when incoming packet is received */
static pj_bool_t on_data_recvfrom(pj_activesock_t *asock,
                                  void *data,
                                  pj_size_t size,
                                  const pj_sockaddr_t *src_addr,
                                  int addr_len,
                                  pj_status_t status);

/* Callback from active socket about send status */
static pj_bool_t on_data_sent(pj_activesock_t *asock,
                              pj_ioqueue_op_key_t *send_key,
                              pj_ssize_t sent);

/* Schedule keep-alive timer */
static void start_ka_timer(pj_stun_sock *stun_sock);

/* Keep-alive timer callback */
static void ka_timer_cb(pj_timer_heap_t *th, pj_timer_entry *te);


#if PJ_HAS_TCP
static pj_bool_t on_stun_sock_accept(pj_activesock_t *asock,
                                     pj_sock_t newsock,
                                     const pj_sockaddr_t *src_addr,
                                     int src_addr_len);

static pj_bool_t on_connect_complete(pj_activesock_t *asock,
				     pj_status_t status);
static void close_outgoing(outgoing_sock *os);
static pj_bool_t on_peer_sent(pj_activesock_t *asock,
                              pj_ioqueue_op_key_t *key, pj_ssize_t sent);
#endif

/* Notify application that session has failed */
static pj_bool_t sess_fail(pj_stun_sock *stun_sock,
			   pj_stun_sock_op op,
			   pj_status_t status);


#define INTERNAL_MSG_TOKEN  (void*)(pj_ssize_t)1


/*
 * Retrieve the name representing the specified operation.
 */
PJ_DEF(const char*) pj_stun_sock_op_name(pj_stun_sock_op op)
{
    const char *names[] = {
        "?",
        "DNS resolution",
        "STUN Binding request",
        "Keep-alive",
        "Mapped addr. changed"
    };

    return op < PJ_ARRAY_SIZE(names) ? names[op] : "???";
}


/*
 * Initialize the STUN transport setting with its default values.
 */
PJ_DEF(void) pj_stun_sock_cfg_default(pj_stun_sock_cfg *cfg)
{
    pj_bzero(cfg, sizeof(*cfg));
    cfg->max_pkt_size = PJ_STUN_SOCK_PKT_LEN;
    cfg->async_cnt = 1;
    cfg->ka_interval = PJ_STUN_KEEP_ALIVE_SEC;
    cfg->qos_type = PJ_QOS_TYPE_BEST_EFFORT;
    cfg->qos_ignore_error = PJ_TRUE;
    cfg->user_mapping_cnt = 0;
}


/* Check that configuration setting is valid */
static pj_bool_t pj_stun_sock_cfg_is_valid(const pj_stun_sock_cfg *cfg)
{
    return cfg->max_pkt_size > 1 && cfg->async_cnt >= 1;
}

/*
 * Initialize.
 */
PJ_DEF(pj_status_t) pj_stun_sock_alloc(pj_stun_sock *stun_sock)
{
    pj_status_t status;
    pj_sockaddr bound_addr;
    pj_uint16_t max_bind_retry;
    int         sock_type;

    pj_grp_lock_acquire(stun_sock->grp_lock);

    if (stun_sock->conn_type == PJ_STUN_TP_UDP)
        sock_type = pj_SOCK_DGRAM();
    else
        sock_type = pj_SOCK_STREAM();

    /* Create socket and bind socket */
    status = pj_sock_socket(stun_sock->af, sock_type | pj_SOCK_CLOEXEC(),
                            0, &stun_sock->sock_fd);
    if (status != PJ_SUCCESS)
        goto on_error;

    /* Apply QoS, if specified */
    status = pj_sock_apply_qos2(stun_sock->sock_fd, stun_sock->cfg.qos_type,
                                &stun_sock->cfg.qos_params, 2, stun_sock->obj_name,
                                NULL);
    if (status != PJ_SUCCESS && !stun_sock->cfg.qos_ignore_error)
        goto on_error;

    /* Apply socket buffer size */
    if (stun_sock->cfg.so_rcvbuf_size > 0) {
        unsigned sobuf_size = stun_sock->cfg.so_rcvbuf_size;
        status = pj_sock_setsockopt_sobuf(stun_sock->sock_fd, pj_SO_RCVBUF(),
                                          PJ_TRUE, &sobuf_size);
        if (status != PJ_SUCCESS) {
            PJ_PERROR(3, (stun_sock->obj_name, status,
                          "Failed setting SO_RCVBUF"));
        } else {
            if (sobuf_size < stun_sock->cfg.so_rcvbuf_size) {
                PJ_LOG(4, (stun_sock->obj_name,
                           "Warning! Cannot set SO_RCVBUF as configured, "
                           "now=%d, configured=%d",
                           sobuf_size, stun_sock->cfg.so_rcvbuf_size));
            } else {
                PJ_LOG(5, (stun_sock->obj_name, "SO_RCVBUF set to %d",
                           sobuf_size));
            }
        }
    }
    if (stun_sock->cfg.so_sndbuf_size > 0) {
        unsigned sobuf_size = stun_sock->cfg.so_sndbuf_size;
        status = pj_sock_setsockopt_sobuf(stun_sock->sock_fd, pj_SO_SNDBUF(),
                                          PJ_TRUE, &sobuf_size);
        if (status != PJ_SUCCESS) {
            PJ_PERROR(3, (stun_sock->obj_name, status,
                          "Failed setting SO_SNDBUF"));
        } else {
            if (sobuf_size < stun_sock->cfg.so_sndbuf_size) {
                PJ_LOG(4, (stun_sock->obj_name,
                           "Warning! Cannot set SO_SNDBUF as configured, "
                           "now=%d, configured=%d",
                           sobuf_size, stun_sock->cfg.so_sndbuf_size));
            } else {
                PJ_LOG(5, (stun_sock->obj_name, "SO_SNDBUF set to %d",
                           sobuf_size));
            }
        }
    }

    /* Bind socket */
    max_bind_retry = MAX_BIND_RETRY;
    if (stun_sock->cfg.port_range &&
        stun_sock->cfg.port_range < max_bind_retry)
    {
        max_bind_retry = stun_sock->cfg.port_range;
    }
    pj_sockaddr_init(stun_sock->af, &bound_addr, NULL, 0);
    if (stun_sock->cfg.bound_addr.addr.sa_family == pj_AF_INET() ||
        stun_sock->cfg.bound_addr.addr.sa_family == pj_AF_INET6())
    {
        pj_sockaddr_cp(&bound_addr, &stun_sock->cfg.bound_addr);
    }
    status = pj_sock_bind_random(stun_sock->sock_fd, &bound_addr,
                                 stun_sock->cfg.port_range, max_bind_retry);
    if (status != PJ_SUCCESS)
        goto on_error;

    /* Create more useful information string about this transport */
#if 0
    {
        pj_sockaddr bound_addr;
        int addr_len = sizeof(bound_addr);

        status = pj_sock_getsockname(stun_sock->sock_fd, &bound_addr,
                                     &addr_len);
        if (status != PJ_SUCCESS)
            goto on_error;

        stun_sock->info = pj_pool_alloc(pool, PJ_INET6_ADDRSTRLEN+10);
        pj_sockaddr_print(&bound_addr, stun_sock->info,
                          PJ_INET6_ADDRSTRLEN, 3);
    }
#endif

    /* Init active socket configuration */
    {
        pj_activesock_cfg activesock_cfg;
        pj_activesock_cb activesock_cb;

        pj_activesock_cfg_default(&activesock_cfg);
        activesock_cfg.grp_lock    = stun_sock->grp_lock;
        activesock_cfg.async_cnt   = stun_sock->cfg.async_cnt;
        activesock_cfg.concurrency = 0;

        /* Create the active socket */
        pj_bzero(&activesock_cb, sizeof(activesock_cb));
        activesock_cb.on_data_sent     = &on_data_sent;
        activesock_cb.on_data_recvfrom = &on_data_recvfrom;

#if PJ_HAS_TCP
        if (stun_sock->conn_type != PJ_STUN_TP_UDP) {
            activesock_cb.on_accept_complete = &on_stun_sock_accept;
            // Will be ready to accept incoming connections from the external world
            status = pj_sock_listen(stun_sock->sock_fd, PJ_SOMAXCONN);
            if (status != PJ_SUCCESS) {
                goto on_error;
            }
        }
#endif

        status = pj_activesock_create(stun_sock->pool, stun_sock->sock_fd,
                                    sock_type, &activesock_cfg,
                                    stun_sock->stun_cfg.ioqueue,
                                    &activesock_cb, stun_sock,
                                    &stun_sock->active_sock);
        if (status != PJ_SUCCESS) {
            goto on_error;
        }

#if PJ_HAS_TCP
        if (stun_sock->conn_type != PJ_STUN_TP_UDP)
            status = pj_activesock_start_accept(stun_sock->active_sock,
                                                stun_sock->pool);
        else
#endif
            status = pj_activesock_start_recvfrom(stun_sock->active_sock,
                                                  stun_sock->pool,
                                                  stun_sock->cfg.max_pkt_size, 0);
    }

on_error:
    pj_grp_lock_release(stun_sock->grp_lock);
    return status;
}

/*
 * Create the STUN transport using the specified configuration.
 */
PJ_DEF(pj_status_t) pj_stun_sock_create( pj_stun_config *stun_cfg,
                                         const char *name,
                                         int af,
					                     pj_stun_tp_type conn_type,
                                         const pj_stun_sock_cb *cb,
                                         const pj_stun_sock_cfg *cfg,
                                         void *user_data,
                                         pj_stun_sock **p_stun_sock)
{
    pj_pool_t *pool;
    pj_stun_sock *stun_sock;
    pj_stun_sock_cfg default_cfg;
    pj_status_t status;

    PJ_ASSERT_RETURN(stun_cfg && cb && p_stun_sock, PJ_EINVAL);
    PJ_ASSERT_RETURN(af==pj_AF_INET()||af==pj_AF_INET6(), PJ_EAFNOTSUP);
    PJ_ASSERT_RETURN(!cfg || pj_stun_sock_cfg_is_valid(cfg), PJ_EINVAL);
    PJ_ASSERT_RETURN(cb->on_status, PJ_EINVAL);
    *p_stun_sock = NULL;
    if (conn_type != PJ_STUN_TP_UDP &&
        (conn_type != PJ_STUN_TP_TCP || !PJ_HAS_TCP))
    {
        return PJ_ENOTSUP;
    }

    status = pj_stun_config_check_valid(stun_cfg);
    if (status != PJ_SUCCESS)
	    return status;

    if (name == NULL) {
        switch (conn_type) {
        case PJ_STUN_TP_UDP:
            name = "udpstun%p";
            break;
        case PJ_STUN_TP_TCP:
            name = "tcpstun%p";
            break;
        default:
            PJ_ASSERT_RETURN(!"Invalid STUN conn_type", PJ_EINVAL);
            name = "tcpstun%p";
            break;
        }
    }

    if (cfg == NULL) {
        pj_stun_sock_cfg_default(&default_cfg);
        cfg = &default_cfg;
    }

    /* Create structure */
    pool = pj_pool_create(stun_cfg->pf, name, 256, 512, NULL);
    stun_sock = PJ_POOL_ZALLOC_T(pool, pj_stun_sock);
    stun_sock->pool = pool;
    stun_sock->obj_name = pool->obj_name;
    stun_sock->user_data = user_data;
    stun_sock->af = af;
    stun_sock->conn_type = conn_type;
    stun_sock->sock_fd = PJ_INVALID_SOCKET;
#if PJ_HAS_TCP
    stun_sock->no_new_socket = PJ_FALSE;
    stun_sock->outgoing_nb = -1;
    stun_sock->incoming_nb = -1;
#endif
    pj_memcpy(&stun_sock->stun_cfg, stun_cfg, sizeof(*stun_cfg));
    pj_memcpy(&stun_sock->cb, cb, sizeof(*cb));
    /* Copy socket settings; QoS parameters etc */
    pj_memcpy(&stun_sock->cfg, cfg, sizeof(*cfg));

    stun_sock->ka_interval = cfg->ka_interval;
    if (stun_sock->ka_interval == 0)
	    stun_sock->ka_interval = PJ_STUN_KEEP_ALIVE_SEC;

    if (cfg->grp_lock) {
	    stun_sock->grp_lock = cfg->grp_lock;
    } else {
        status = pj_grp_lock_create(pool, NULL, &stun_sock->grp_lock);
        if (status != PJ_SUCCESS) {
            pj_pool_release(pool);
            return status;
        }
    }

    pj_grp_lock_add_ref(stun_sock->grp_lock);
    pj_grp_lock_add_handler(stun_sock->grp_lock, pool, stun_sock,
			    &stun_sock_destructor);

    /* Create STUN session */
    {
        pj_stun_session_cb sess_cb;

        pj_bzero(&sess_cb, sizeof(sess_cb));
        sess_cb.on_request_complete = &sess_on_request_complete;
        sess_cb.on_send_msg = &sess_on_send_msg;
        status = pj_stun_session_create(&stun_sock->stun_cfg,
                                        stun_sock->obj_name,
                                        &sess_cb, PJ_FALSE,
                                        stun_sock->grp_lock,
                                        &stun_sock->stun_sess,
                                        conn_type);
        if (status != PJ_SUCCESS) {
            pj_stun_sock_destroy(stun_sock);
            return status;
        }
    }

    /* Associate us with the STUN session */
    pj_stun_session_set_user_data(stun_sock->stun_sess, stun_sock);

    /* Initialize random numbers to be used as STUN transaction ID for
     * outgoing Binding request. We use the 80bit number to distinguish
     * STUN messages we sent with STUN messages that the application sends.
     * The last 16bit value in the array is a counter.
     */
    unsigned i;
    for (i=0; i<PJ_ARRAY_SIZE(stun_sock->tsx_id); ++i) {
        stun_sock->tsx_id[i] = (pj_uint16_t) pj_rand();
    }
    stun_sock->tsx_id[5] = 0;

    /* Init timer entry */
    stun_sock->ka_timer.cb = &ka_timer_cb;
    stun_sock->ka_timer.user_data = stun_sock;

    pj_ioqueue_op_key_init(&stun_sock->send_key, sizeof(stun_sock->send_key));
    status = pj_stun_sock_alloc(stun_sock);
    if (status != PJ_SUCCESS && status != PJ_EPENDING) {
        pj_stun_sock_destroy(stun_sock);
        return status;
    }

    /* Done */
    *p_stun_sock = stun_sock;
    return PJ_SUCCESS;
}

static pj_bool_t parse_rx_packet(pj_stun_sock *stun_sock,
                                 pj_activesock_t *asock,
                                 tcp_stream *stream,
				 void *data,
				 pj_size_t size,
				 const pj_sockaddr_t *rx_addr,
				 unsigned sock_addr_len)
{

    pj_uint8_t *next = (pj_uint8_t*)data;
    pj_bool_t result = PJ_TRUE;
    pj_status_t status;

    PJ_UNUSED_ARG(asock);
    pj_grp_lock_acquire(stun_sock->grp_lock);
    do {
        pj_uint8_t *current_packet = next;
        unsigned leftover = (unsigned)size;
        pj_stun_msg_hdr *hdr;
        pj_uint16_t type;

        if (stream) {
            status = ice_tcp_read_frame(&stream->reader, stream->pool,
                                        &next, &size, &current_packet,
                                        &leftover);
            if (status == PJ_EPENDING)
                break;
            if (status != PJ_SUCCESS) {
                PJ_PERROR(2, (stun_sock->obj_name, status, "ICE-TCP frame"));
                result = PJ_FALSE;
                break;
            }
        } else {
            size = 0;
        }
	/* Check that this is STUN message */
	status = pj_stun_msg_check((const pj_uint8_t *)current_packet, leftover,
				   PJ_STUN_IS_DATAGRAM | PJ_STUN_CHECK_PACKET);
	if (status != PJ_SUCCESS) {
	    /* Not STUN -- give it to application */
	    goto process_app_data;
	}

	/* Treat packet as STUN header and copy the STUN message type.
	 * We don't want to access the type directly from the header
	 * since it may not be properly aligned.
	 */
        hdr = (pj_stun_msg_hdr*)current_packet;
	pj_memcpy(&type, &hdr->type, 2);
	type = pj_ntohs(type);

	/* If the packet is a STUN Binding response and part of the
	 * transaction ID matches our internal ID, then this is
	 * our internal STUN message (Binding request or keep alive).
	 * Give it to our STUN session.
	 */
	if (stream || !PJ_STUN_IS_RESPONSE(type) ||
	    PJ_STUN_GET_METHOD(type) != PJ_STUN_BINDING_METHOD ||
	    pj_memcmp(hdr->tsx_id, stun_sock->tsx_id, 10) != 0)
	{
	    /* Not STUN Binding response, or STUN transaction ID mismatch.
	     * This is not our message too -- give it to application.
	     */
	    goto process_app_data;
	}

	/* This is our STUN Binding response. Give it to the STUN session */
	status = pj_stun_session_on_rx_pkt(stun_sock->stun_sess, current_packet,
					   leftover, PJ_STUN_IS_DATAGRAM, NULL,
					   NULL, rx_addr, sock_addr_len);

	result &= status != PJ_EGONE ? PJ_TRUE : PJ_FALSE;
	continue;

process_app_data:
        if (stun_sock->cb.on_rx_data) {
#if PJ_HAS_TCP
            tcp_route saved = stun_sock->route;
            stun_sock->route.sock = asock;
            stun_sock->route.peer = rx_addr;
#endif
            result = stun_sock->cb.on_rx_data(stun_sock, current_packet,
                                               leftover, rx_addr,
                                               sock_addr_len);
#if PJ_HAS_TCP
            stun_sock->route = saved;
            result = result && (!stream || !stream->closed);
#endif
        }

	result &= status != PJ_EGONE ? PJ_TRUE : PJ_FALSE;
    } while (size && result && !stun_sock->is_destroying);

    status = pj_grp_lock_release(stun_sock->grp_lock);
    return status == PJ_SUCCESS && result;
}

#if PJ_HAS_TCP
static void destroy_stream(void *obj)
{
    tcp_stream *stream = (tcp_stream*)obj;
    pj_grp_lock_t *parent = stream->owner->grp_lock;
    pj_pool_safe_release(&stream->pool);
    pj_grp_lock_dec_ref(parent);
}

static void close_peer(pj_activesock_t *asock)
{
    tcp_stream *stream = (tcp_stream*)pj_activesock_get_user_data(asock);
    pj_stun_sock *sock = stream->owner;
    pj_ioqueue_op_key_t *key = stream->writes ? stream->writes->app_key : NULL;
    ice_tcp_cancel_writes(stream->writes, key);
    stream->closed = PJ_TRUE;
    pj_activesock_close(asock);
    if (key && !sock->is_destroying && sock->cb.on_data_sent)
        sock->cb.on_data_sent(sock, key == &sock->send_key ? NULL : key,
                              -PJ_ECANCELLED);
    pj_grp_lock_dec_ref(stream->lock);
}

static void close_incoming(incoming_sock *in)
{
    pj_activesock_t *asock = in->sock;
    in->sock = NULL;
    in->fd = PJ_INVALID_SOCKET;
    if (asock)
        close_peer(asock);
}

static pj_bool_t on_data_read(pj_activesock_t *asock, void *data,
                              pj_size_t size, pj_status_t status,
                              pj_size_t *remainder)
{
    tcp_stream *stream = (tcp_stream*)pj_activesock_get_user_data(asock);
    pj_stun_sock *sock = stream->owner;
    pj_bool_t alive = PJ_FALSE;
    int i;

    PJ_UNUSED_ARG(remainder);
    pj_grp_lock_acquire(sock->grp_lock);
    if (stream->closed || sock->is_destroying)
        goto done;
    if (status == PJ_SUCCESS) {
        alive = parse_rx_packet(sock, asock, stream, data, size,
                                &stream->peer, pj_sockaddr_get_len(&stream->peer));
        if (alive || stream->closed || sock->is_destroying)
            goto done;
        status = PJ_ECANCELLED;
    }
    if (status != PJ_EEOF)
        PJ_PERROR(4, (sock->obj_name, status, "TCP read failed"));
    for (i=0; i<=sock->incoming_nb; ++i) {
        if (sock->incoming_socks[i]->sock == asock) {
            close_incoming(sock->incoming_socks[i]);
            goto done;
        }
    }
    for (i=0; i<=sock->outgoing_nb; ++i) {
        outgoing_sock *os = sock->outgoing_socks[i];
        if (os->sock == asock) {
            pj_stun_session_cb *cb = pj_stun_session_callback(sock->stun_sess);
            ice_tcp_path path;
            pj_bool_t has_path = os->path != NULL;
            if (has_path)
                path = *os->path;
            close_outgoing(os);
            if (!sock->is_destroying && has_path) {
                path.notify(sock, status, &stream->peer, path.tsx_id, PJ_TRUE);
            } else if (!sock->is_destroying && cb &&
                       cb->on_peer_reset_connection &&
                       status == PJ_STATUS_FROM_OS(OSERR_ECONNRESET)) {
                cb->on_peer_reset_connection(sock->stun_sess, &stream->peer);
            }
            break;
        }
    }
done:
    pj_grp_lock_release(sock->grp_lock);
    return alive;
}

/* A peer may disappear from its slot while an ioqueue callback is still
 * running. Release its buffers only when the last callback has returned.
 */
static pj_status_t create_peer(pj_stun_sock *sock, pj_sock_t fd,
                               const pj_sockaddr_t *peer, pj_bool_t outgoing,
                               pj_activesock_t **asock)
{
    pj_activesock_cfg cfg;
    pj_activesock_cb cb;
    pj_pool_t *pool;
    tcp_stream *stream;
    pj_status_t status;

    pool = pj_pool_create(sock->stun_cfg.pf, "icepeer%p", 1024, 1024, NULL);
    if (!pool)
        return PJ_ENOMEM;
    stream = PJ_POOL_ZALLOC_T(pool, tcp_stream);
    stream->owner = sock;
    stream->pool = pool;
    pj_sockaddr_cp(&stream->peer, peer);
    if (++sock->last_tcp_id == 0)
        ++sock->last_tcp_id;
    stream->input.id = sock->last_tcp_id;
    stream->input.type = outgoing ? PJ_CAND_TCP_ACTIVE : PJ_CAND_TCP_PASSIVE;
    if (!outgoing) {
        int len = sizeof(stream->input.base);
        status = pj_sock_getsockname(fd, &stream->input.base, &len);
        if (status != PJ_SUCCESS) {
            pj_pool_release(pool);
            return status;
        }
    }
    status = pj_grp_lock_create_w_handler(pool, NULL, stream, &destroy_stream,
                                           &stream->lock);
    if (status != PJ_SUCCESS) {
        pj_pool_release(pool);
        return status;
    }
    pj_grp_lock_add_ref(sock->grp_lock);
    pj_grp_lock_add_ref(stream->lock);
    status = pj_grp_lock_chain_lock(stream->lock, (pj_lock_t*)sock->grp_lock,
                                    -1);
    if (status != PJ_SUCCESS)
        goto fail;
    pj_activesock_cfg_default(&cfg);
    cfg.grp_lock = stream->lock;
    cfg.concurrency = 0;
    pj_bzero(&cb, sizeof(cb));
    cb.on_data_read = &on_data_read;
    cb.on_data_sent = &on_peer_sent;
    if (outgoing)
        cb.on_connect_complete = &on_connect_complete;
    status = pj_activesock_create(pool, fd, pj_SOCK_STREAM(), &cfg,
                                  sock->stun_cfg.ioqueue, &cb, stream, asock);
    if (status == PJ_SUCCESS)
        return status;
fail:
    pj_grp_lock_dec_ref(stream->lock);
    return status;
}

static pj_bool_t on_stun_sock_accept(pj_activesock_t *active_sock,
				     pj_sock_t sock,
				     const pj_sockaddr_t *src_addr,
				     int src_addr_len)
{
    pj_status_t  status;
    pj_stun_sock *stun_sock = pj_activesock_get_user_data(active_sock);
    incoming_sock *in;
    tcp_stream *stream;
    int i;
    pj_bool_t alive;

    pj_grp_lock_acquire(stun_sock->grp_lock);
    for (i=0; i<=stun_sock->incoming_nb; ++i) {
        if (!stun_sock->incoming_socks[i]->sock)
            break;
    }
    if (stun_sock->is_destroying || stun_sock->no_new_socket ||
        i >= PJ_ICE_MAX_CHECKS)
    {
        pj_sock_close(sock);
        goto done;
    }
    if (!stun_sock->incoming_socks)
        stun_sock->incoming_socks = pj_pool_calloc(stun_sock->pool,
                                    PJ_ICE_MAX_CHECKS, sizeof(incoming_sock*));
    if (!stun_sock->incoming_socks[i])
        stun_sock->incoming_socks[i] = PJ_POOL_ZALLOC_T(stun_sock->pool,
                                                       incoming_sock);
    in = stun_sock->incoming_socks[i];
    status = create_peer(stun_sock, sock, src_addr, PJ_FALSE, &in->sock);
    if (status != PJ_SUCCESS) {
        PJ_PERROR(3, (stun_sock->obj_name, status, "Registering TCP peer"));
        pj_sock_close(sock);
        goto done;
    }
    if (i > stun_sock->incoming_nb)
        stun_sock->incoming_nb = i;
    in->fd = sock;
    in->addr_len = src_addr_len;
    pj_sockaddr_cp(&in->addr, src_addr);
    stream = pj_activesock_get_user_data(in->sock);
    status = pj_activesock_start_read(in->sock, stream->pool,
                                      stun_sock->cfg.max_pkt_size, 0);
    if (status != PJ_SUCCESS) {
        PJ_PERROR(3, (stun_sock->obj_name, status, "Reading TCP peer"));
        close_incoming(in);
    }
done:
    alive = !stun_sock->is_destroying;
    pj_grp_lock_release(stun_sock->grp_lock);
    return alive;
}
#endif

/* Start socket. */
PJ_DEF(pj_status_t) pj_stun_sock_start( pj_stun_sock *stun_sock,
                                        const pj_str_t *domain,
                                        pj_uint16_t default_port,
                                        pj_dns_resolver *resolver)
{
    pj_status_t status;

    PJ_ASSERT_RETURN(stun_sock && domain && default_port, PJ_EINVAL);

    pj_grp_lock_acquire(stun_sock->grp_lock);

#if PJ_HAS_TCP
    if (stun_sock->conn_type == PJ_STUN_TP_TCP &&
        (stun_sock->is_destroying || stun_sock->q || stun_sock->srv_sock))
    {
        pj_grp_lock_release(stun_sock->grp_lock);
        return PJ_EINVALIDOP;
    }
    if (stun_sock->conn_type == PJ_STUN_TP_TCP) {
        pj_bzero(&stun_sock->discovery_addr, sizeof(stun_sock->discovery_addr));
        pj_bzero(&stun_sock->mapped_addr, sizeof(stun_sock->mapped_addr));
    }
#endif

    /* Check whether the domain contains IP address */
    stun_sock->srv_addr.addr.sa_family = (pj_uint16_t)stun_sock->af;
    status = pj_inet_pton(stun_sock->af, domain,
                          pj_sockaddr_get_addr(&stun_sock->srv_addr));
    if (status != PJ_SUCCESS) {
        stun_sock->srv_addr.addr.sa_family = (pj_uint16_t)0;
    }

    /* If resolver is set, try to resolve with DNS SRV first. It
     * will fallback to DNS A/AAAA when no SRV record is found.
     */
    if (status != PJ_SUCCESS && resolver) {
        const pj_str_t res_name = pj_str(stun_sock->conn_type == PJ_STUN_TP_TCP
                                          ? "_stun._tcp." : "_stun._udp.");
        unsigned opt;

        pj_assert(stun_sock->q == NULL);

        /* Init DNS resolution option */
        if (stun_sock->af == pj_AF_INET6())
            opt = (PJ_DNS_SRV_RESOLVE_AAAA_ONLY | PJ_DNS_SRV_FALLBACK_AAAA);
        else
            opt = PJ_DNS_SRV_FALLBACK_A;

        stun_sock->last_err = PJ_SUCCESS;
        status = pj_dns_srv_resolve(domain, &res_name, default_port, 
                                    stun_sock->pool, resolver, opt,
                                    stun_sock, &dns_srv_resolver_cb,
                                    &stun_sock->q);
        if (status != PJ_SUCCESS) {
            PJ_PERROR(4,(stun_sock->obj_name, status,
                         "Failed in pj_dns_srv_resolve()"));
        } else {
            /* DNS SRV callback may have been called here, such as when
             * the result is cached, so we need to check the last error
             * status. If the callback hasn't been called, processing
             * will resume later.
             */
            status = stun_sock->last_err;
            if (stun_sock->last_err != PJ_SUCCESS) {
                PJ_PERROR(4,(stun_sock->obj_name, status,
                             "Failed in sending Binding request (2)"));
            }
        }

    } else {

        if (status != PJ_SUCCESS) {
            pj_addrinfo ai;
            unsigned cnt = 1;

            status = pj_getaddrinfo(stun_sock->af, domain, &cnt, &ai);
            if (cnt == 0)
                status = PJ_EAFNOTSUP;

            if (status != PJ_SUCCESS) {
                PJ_PERROR(4,(stun_sock->obj_name, status,
                             "Failed in pj_getaddrinfo()"));
                pj_grp_lock_release(stun_sock->grp_lock);
                return status;
            }

            pj_sockaddr_cp(&stun_sock->srv_addr, &ai.ai_addr);
        }

        pj_sockaddr_set_port(&stun_sock->srv_addr, (pj_uint16_t)default_port);

        /* Start sending Binding request */
        status = start_binding(stun_sock);
        if (status != PJ_SUCCESS) {
            PJ_PERROR(4,(stun_sock->obj_name, status,
                         "Failed in sending Binding request"));
        }
    }

    pj_grp_lock_release(stun_sock->grp_lock);
    return status;
}

/* Destructor */
static void stun_sock_destructor(void *obj)
{
    pj_stun_sock *stun_sock = (pj_stun_sock*)obj;

    if (stun_sock->q) {
        pj_dns_srv_cancel_query(stun_sock->q, PJ_FALSE);
        stun_sock->q = NULL;
    }

    /*
    if (stun_sock->stun_sess) {
        pj_stun_session_destroy(stun_sock->stun_sess);
        stun_sock->stun_sess = NULL;
    }
    */

    pj_pool_safe_release(&stun_sock->pool);

    TRACE_(("", "STUN sock %p destroyed", stun_sock));

}

/* Destroy */
PJ_DEF(pj_status_t) pj_stun_sock_destroy(pj_stun_sock *stun_sock)
{
    TRACE_((stun_sock->obj_name, "STUN sock %p request, ref_cnt=%d",
            stun_sock, pj_grp_lock_get_ref(stun_sock->grp_lock)));

    pj_grp_lock_acquire(stun_sock->grp_lock);
    if (stun_sock->is_destroying) {
        /* Destroy already called */
        pj_grp_lock_release(stun_sock->grp_lock);
        return PJ_EINVALIDOP;
    }

    stun_sock->is_destroying = PJ_TRUE;
    pj_timer_heap_cancel_if_active(stun_sock->stun_cfg.timer_heap,
                                   &stun_sock->ka_timer, 0);

    /* The group lock may outlive the socket and the resolver (e.g. ICE) */
    if (stun_sock->q) {
        pj_dns_srv_cancel_query(stun_sock->q, PJ_FALSE);
        stun_sock->q = NULL;
    }

#if PJ_HAS_TCP
    close_server(stun_sock);
#endif

    if (stun_sock->active_sock != NULL) {
        stun_sock->sock_fd = PJ_INVALID_SOCKET;
        pj_activesock_close(stun_sock->active_sock);
    } else if (stun_sock->sock_fd != PJ_INVALID_SOCKET) {
        pj_sock_close(stun_sock->sock_fd);
        stun_sock->sock_fd = PJ_INVALID_SOCKET;
    }

#if PJ_HAS_TCP
    ice_tcp_reset(stun_sock);
#endif

    if (stun_sock->stun_sess) {
        pj_stun_session_destroy(stun_sock->stun_sess);
    }
    pj_grp_lock_dec_ref(stun_sock->grp_lock);
    pj_grp_lock_release(stun_sock->grp_lock);
    return PJ_SUCCESS;
}

/* Associate user data */
PJ_DEF(pj_status_t) pj_stun_sock_set_user_data( pj_stun_sock *stun_sock,
                                                void *user_data)
{
    PJ_ASSERT_RETURN(stun_sock, PJ_EINVAL);
    stun_sock->user_data = user_data;
    return PJ_SUCCESS;
}


/* Get user data */
PJ_DEF(void*) pj_stun_sock_get_user_data(pj_stun_sock *stun_sock)
{
    PJ_ASSERT_RETURN(stun_sock, NULL);
    return stun_sock->user_data;
}

/* Get group lock */
PJ_DEF(pj_grp_lock_t *) pj_stun_sock_get_grp_lock(pj_stun_sock *stun_sock)
{
    PJ_ASSERT_RETURN(stun_sock, NULL);
    return stun_sock->grp_lock;
}

/* Notify application that session has failed */
static pj_bool_t sess_fail(pj_stun_sock *stun_sock,
                           pj_stun_sock_op op,
                           pj_status_t status)
{
    pj_bool_t ret;

    PJ_PERROR(4,(stun_sock->obj_name, status,
                 "Session failed because %s failed",
                 pj_stun_sock_op_name(op)));

    ret = (*stun_sock->cb.on_status)(stun_sock, op, status);

    return ret;
}

/* DNS resolver callback */
static void dns_srv_resolver_cb(void *user_data,
                                pj_status_t status,
                                const pj_dns_srv_record *rec)
{
    pj_stun_sock *stun_sock = (pj_stun_sock*) user_data;

    pj_grp_lock_acquire(stun_sock->grp_lock);

    /* Clear query */
    stun_sock->q = NULL;

    if (stun_sock->is_destroying) {
        pj_grp_lock_release(stun_sock->grp_lock);
        return;
    }

    /* Handle error */
    if (status != PJ_SUCCESS) {
        stun_sock->last_err = status;
        sess_fail(stun_sock, PJ_STUN_SOCK_DNS_OP, status);
        pj_grp_lock_release(stun_sock->grp_lock);
        return;
    }

    pj_assert(rec->count);
    pj_assert(rec->entry[0].server.addr_count);
    pj_assert(rec->entry[0].server.addr[0].af == stun_sock->af);

    /* Set the address */
    pj_sockaddr_init(stun_sock->af, &stun_sock->srv_addr, NULL,
                     rec->entry[0].port);
    if (stun_sock->af == pj_AF_INET6()) {
        stun_sock->srv_addr.ipv6.sin6_addr =
                                    rec->entry[0].server.addr[0].ip.v6;
    } else {
        stun_sock->srv_addr.ipv4.sin_addr =
                                    rec->entry[0].server.addr[0].ip.v4;
    }

    /* Start sending Binding request */
    stun_sock->last_err = start_binding(stun_sock);

    pj_grp_lock_release(stun_sock->grp_lock);
}


#if PJ_HAS_TCP
static void close_server(pj_stun_sock *sock)
{
    if (!sock->srv_sock)
        return;

    pj_timer_heap_cancel_if_active(sock->stun_cfg.timer_heap,
                                   &sock->connect_timer, 0);
    pj_timer_heap_cancel_if_active(sock->stun_cfg.timer_heap,
                                   &sock->ka_timer, 0);
    /* An expired timer may already be waiting for the group lock. */
    sock->ka_timer.id = 0;
    pj_activesock_set_user_data(sock->srv_sock, NULL);
    pj_activesock_close(sock->srv_sock);
    sock->srv_sock = NULL;
    sock->srv_fd = PJ_INVALID_SOCKET;
    if (sock->srv_req) {
        pj_stun_session_cancel_req(sock->stun_sess, sock->srv_req,
                                   PJ_FALSE, PJ_ECANCELLED);
        sock->srv_req = NULL;
    }
}

static void server_failed(pj_stun_sock *sock, pj_status_t status)
{
    pj_stun_sock_op op = pj_sockaddr_has_addr(&sock->mapped_addr) ?
                         PJ_STUN_SOCK_KEEP_ALIVE_OP : PJ_STUN_SOCK_BINDING_OP;

    close_server(sock);
    sess_fail(sock, op, status);
}

static pj_bool_t on_server_read(pj_activesock_t *asock, void *data,
                                pj_size_t size, pj_status_t status,
                                pj_size_t *remainder)
{
    pj_stun_sock *sock = (pj_stun_sock*)pj_activesock_get_user_data(asock);
    pj_uint8_t *p = (pj_uint8_t*)data;
    pj_bool_t active = PJ_FALSE;

    if (!sock)
        return PJ_FALSE;
    pj_grp_lock_acquire(sock->grp_lock);
    if (sock->srv_sock != asock)
        goto done;

    /* STUN over TCP uses the length in the STUN header, not RFC 4571. */
    while (status == PJ_SUCCESS && size >= sizeof(pj_stun_msg_hdr)) {
        pj_stun_msg_hdr hdr;
        unsigned len, type;

        pj_memcpy(&hdr, p, sizeof(hdr));
        len = sizeof(hdr) + pj_ntohs(hdr.length);
        if (len > sock->cfg.max_pkt_size || (len & 3)) {
            status = PJNATH_EINSTUNMSGLEN;
            break;
        }
        if (size < len)
            break;

        type = pj_ntohs(hdr.type);
        if (sock->srv_req && PJ_STUN_IS_RESPONSE(type) &&
            PJ_STUN_GET_METHOD(type) == PJ_STUN_BINDING_METHOD &&
            pj_ntohl(hdr.magic) == PJ_STUN_MAGIC &&
            pj_memcmp(hdr.tsx_id, sock->tsx_id, sizeof(hdr.tsx_id)) == 0)
        {
            status = pj_stun_session_on_rx_pkt(
                         sock->stun_sess, p, len,
                         PJ_STUN_IS_DATAGRAM | PJ_STUN_CHECK_PACKET,
                         NULL, NULL, &sock->srv_addr,
                         pj_sockaddr_get_len(&sock->srv_addr));
            if (sock->srv_sock != asock)
                goto done;
        }
        p += len;
        size -= len;
    }
    if (status != PJ_SUCCESS) {
        if (!sock->srv_req && sock->ka_interval < 0)
            close_server(sock);
        else
            server_failed(sock, status);
        goto done;
    }

    if (size && p != data)
        pj_memmove(data, p, size);
    *remainder = size;
    active = PJ_TRUE;

done:
    pj_grp_lock_release(sock->grp_lock);
    return active;
}

static pj_bool_t on_server_sent(pj_activesock_t *asock,
                                pj_ioqueue_op_key_t *key, pj_ssize_t sent)
{
    pj_stun_sock *sock = (pj_stun_sock*)pj_activesock_get_user_data(asock);

    PJ_UNUSED_ARG(key);
    if (!sock)
        return PJ_FALSE;
    if (sent > 0)
        return PJ_TRUE;

    pj_grp_lock_acquire(sock->grp_lock);
    if (sock->srv_sock == asock)
        server_failed(sock, sent ? (pj_status_t)-sent : PJ_EEOF);
    pj_grp_lock_release(sock->grp_lock);
    return PJ_FALSE;
}

static pj_status_t server_connected(pj_stun_sock *sock, pj_status_t status)
{
    int len = sizeof(sock->discovery_addr);

    pj_timer_heap_cancel_if_active(sock->stun_cfg.timer_heap,
                                   &sock->connect_timer, 0);
    sock->connect_timer.id = 0;
    if (status == PJ_SUCCESS) {
        status = pj_sock_getsockname(sock->srv_fd, &sock->discovery_addr,
                                     &len);
    }
    if (status == PJ_SUCCESS) {
        status = pj_activesock_start_read(sock->srv_sock, sock->pool,
                                          sock->cfg.max_pkt_size, 0);
    }
    if (status == PJ_SUCCESS)
        return get_mapped_addr(sock);

    server_failed(sock, status);
    return status;
}

static pj_bool_t on_server_connect(pj_activesock_t *asock, pj_status_t status)
{
    pj_stun_sock *sock = (pj_stun_sock*)pj_activesock_get_user_data(asock);
    pj_bool_t active = PJ_FALSE;

    if (!sock)
        return PJ_FALSE;
    pj_grp_lock_acquire(sock->grp_lock);
    if (sock->srv_sock == asock)
        active = server_connected(sock, status) == PJ_SUCCESS;
    pj_grp_lock_release(sock->grp_lock);
    return active;
}

static void server_connect_timeout(pj_timer_heap_t *th, pj_timer_entry *te)
{
    pj_stun_sock *sock = (pj_stun_sock*)te->user_data;

    PJ_UNUSED_ARG(th);
    pj_grp_lock_acquire(sock->grp_lock);
    if (te->id && sock->srv_sock)
        server_failed(sock, PJNATH_ESTUNTIMEDOUT);
    pj_grp_lock_release(sock->grp_lock);
}

static pj_status_t connect_server(pj_stun_sock *sock)
{
    pj_activesock_cfg cfg;
    pj_activesock_cb cb;
    pj_sockaddr local;
    int len = sizeof(local);
    pj_status_t status;
    pj_time_val timeout = {0, PJ_ICE_TCP_CONNECTION_TIMEOUT};

    if (sock->cfg.max_pkt_size < sizeof(pj_stun_msg_hdr))
        return PJ_ETOOSMALL;

    /* Use the listener's interface but an independent ephemeral port. */
    status = pj_sock_getsockname(sock->sock_fd, &local, &len);
    if (status != PJ_SUCCESS)
        return status;
    pj_sockaddr_set_port(&local, 0);
    status = pj_sock_socket(sock->af, pj_SOCK_STREAM() | pj_SOCK_CLOEXEC(),
                            0, &sock->srv_fd);
    if (status != PJ_SUCCESS)
        return status;
    status = pj_sock_apply_qos2(sock->srv_fd, sock->cfg.qos_type,
                                &sock->cfg.qos_params, 2, sock->obj_name,
                                NULL);
    if (status != PJ_SUCCESS && !sock->cfg.qos_ignore_error)
        goto fail;
    status = pj_sock_bind(sock->srv_fd, &local, len);
    if (status != PJ_SUCCESS)
        goto fail;

    /* A single read operation preserves byte order and partial messages. */
    pj_activesock_cfg_default(&cfg);
    cfg.grp_lock = sock->grp_lock;
    cfg.concurrency = 0;
    pj_bzero(&cb, sizeof(cb));
    cb.on_connect_complete = &on_server_connect;
    cb.on_data_read = &on_server_read;
    cb.on_data_sent = &on_server_sent;
    status = pj_activesock_create(sock->pool, sock->srv_fd, pj_SOCK_STREAM(),
                                  &cfg, sock->stun_cfg.ioqueue, &cb, sock,
                                  &sock->srv_sock);
    if (status != PJ_SUCCESS)
        goto fail;

    pj_ioqueue_op_key_init(&sock->srv_send_key, sizeof(sock->srv_send_key));
    pj_timer_entry_init(&sock->connect_timer, 0, sock, &server_connect_timeout);
    status = pj_activesock_start_connect(sock->srv_sock, sock->pool,
                                          &sock->srv_addr,
                                          pj_sockaddr_get_len(&sock->srv_addr));
    if (status == PJ_EPENDING) {
        pj_time_val_normalize(&timeout);
        status = pj_timer_heap_schedule_w_grp_lock(sock->stun_cfg.timer_heap,
                                                   &sock->connect_timer,
                                                   &timeout, 1, sock->grp_lock);
        if (status == PJ_SUCCESS)
            return PJ_EPENDING;
    }
    return status;

fail:
    pj_sock_close(sock->srv_fd);
    return status;
}
#endif

static pj_status_t start_binding(pj_stun_sock *sock)
{
#if PJ_HAS_TCP
    if (sock->conn_type == PJ_STUN_TP_TCP) {
        pj_status_t status = connect_server(sock);
        if (status == PJ_EPENDING)
            return PJ_SUCCESS;
        return server_connected(sock, status);
    }
#endif
    return get_mapped_addr(sock);
}

/* Start sending STUN Binding request */
static pj_status_t get_mapped_addr(pj_stun_sock *stun_sock)
{
    pj_stun_tx_data *tdata;
    pj_status_t status;

    /* Increment request counter and create STUN Binding request */
    ++stun_sock->tsx_id[5];
    status = pj_stun_session_create_req(stun_sock->stun_sess,
                                        PJ_STUN_BINDING_REQUEST,
                                        PJ_STUN_MAGIC,
                                        (const pj_uint8_t*)stun_sock->tsx_id,
                                        &tdata);
    if (status != PJ_SUCCESS)
        goto on_error;

    /* Send request */
    status = pj_stun_session_send_msg(stun_sock->stun_sess, INTERNAL_MSG_TOKEN,
                                      PJ_FALSE,
                                      stun_sock->conn_type == PJ_STUN_TP_UDP,
                                      &stun_sock->srv_addr,
                                      pj_sockaddr_get_len(&stun_sock->srv_addr),
                                      tdata);
    if (status != PJ_SUCCESS && status != PJ_EPENDING)
        goto on_error;

#if PJ_HAS_TCP
    if (stun_sock->conn_type == PJ_STUN_TP_TCP)
        stun_sock->srv_req = tdata;
#endif
    return PJ_SUCCESS;

on_error:
#if PJ_HAS_TCP
    if (stun_sock->conn_type == PJ_STUN_TP_TCP) {
        server_failed(stun_sock, status);
        return status;
    }
#endif
    sess_fail(stun_sock, PJ_STUN_SOCK_BINDING_OP, status);
    return status;
}

/* Get info */
PJ_DEF(pj_status_t) pj_stun_sock_get_info( pj_stun_sock *stun_sock,
                                           pj_stun_sock_info *info)
{
    int addr_len;
    pj_status_t status;

    PJ_ASSERT_RETURN(stun_sock && info, PJ_EINVAL);

    pj_grp_lock_acquire(stun_sock->grp_lock);

    info->conn_type = stun_sock->conn_type;
#if PJ_HAS_TCP
    info->discovery_addr = stun_sock->discovery_addr;
#else
    pj_bzero(&info->discovery_addr, sizeof(info->discovery_addr));
#endif

    /* Copy STUN server address and mapped address */
    pj_memcpy(&info->srv_addr, &stun_sock->srv_addr,
              sizeof(pj_sockaddr));
    pj_memcpy(&info->mapped_addr, &stun_sock->mapped_addr,
              sizeof(pj_sockaddr));

    /* Retrieve bound address */
    addr_len = sizeof(info->bound_addr);
    status = pj_sock_getsockname(stun_sock->sock_fd, &info->bound_addr,
                                 &addr_len);
    if (status != PJ_SUCCESS) {
        pj_grp_lock_release(stun_sock->grp_lock);
        return status;
    }

    /* If socket is bound to a specific interface, then only put that
     * interface in the alias list. Otherwise query all the interfaces
     * in the host.
     */
    if (pj_sockaddr_has_addr(&info->bound_addr)) {
        info->alias_cnt = 1;
        pj_sockaddr_cp(&info->aliases[0], &info->bound_addr);
    } else {
        pj_sockaddr def_addr;
        pj_uint16_t port = pj_sockaddr_get_port(&info->bound_addr);
        pj_enum_ip_option enum_opt;
        unsigned i;

        /* Get the default address */
        status = pj_gethostip(stun_sock->af, &def_addr);
        if (status != PJ_SUCCESS) {
            PJ_PERROR(4,(stun_sock->obj_name, status,
                         "Failed in getting default address for STUN info"));
            pj_grp_lock_release(stun_sock->grp_lock);
            return status;
        }

        pj_sockaddr_set_port(&def_addr, port);

        /* Enum all IP interfaces in the host */
        pj_enum_ip_option_default(&enum_opt);
        enum_opt.af = stun_sock->af;
        enum_opt.omit_deprecated_ipv6 = PJ_TRUE;
        info->alias_cnt = PJ_ARRAY_SIZE(info->aliases);
        status = pj_enum_ip_interface2(&enum_opt, &info->alias_cnt,
                                       info->aliases);
        if (status == PJ_ENOTSUP) {
            /* Try again without omitting deprecated IPv6 addresses */
            enum_opt.omit_deprecated_ipv6 = PJ_FALSE;
            status = pj_enum_ip_interface2(&enum_opt, &info->alias_cnt,
                                           info->aliases);
        }

        if (status != PJ_SUCCESS) {
            /* If enumeration fails, just return the default address */
            PJ_PERROR(4,(stun_sock->obj_name, status,
                         "Failed in enumerating interfaces for STUN info, "
                         "returning default address only"));
            info->alias_cnt = 1;
            pj_sockaddr_cp(&info->aliases[0], &def_addr);
        }

        /* Set the port number for each address.
         */
        for (i=0; i<info->alias_cnt; ++i) {
            pj_sockaddr_set_port(&info->aliases[i], port);
        }

        /* Put the default IP in the first slot */
        for (i=0; i<info->alias_cnt; ++i) {
            if (pj_sockaddr_cmp(&info->aliases[i], &def_addr)==0) {
                if (i!=0) {
                    pj_sockaddr_cp(&info->aliases[i], &info->aliases[0]);
                    pj_sockaddr_cp(&info->aliases[0], &def_addr);
                }
                break;
            }
        }
    }

    pj_grp_lock_release(stun_sock->grp_lock);
    return PJ_SUCCESS;
}

/* Non-cached STUN messages may be released as soon as we return. Both
 * the session and peer send paths hold the socket group lock here.
 */
static pj_status_t send_udp_control(pj_stun_sock *sock, const void *pkt,
                                    pj_size_t len, unsigned flags,
                                    const pj_sockaddr_t *dst, unsigned addr_len)
{
    udp_write *write;
    unsigned i;
    pj_ssize_t size;
    pj_status_t status;

    if (len > 65535)
        return PJ_ETOOBIG;
    for (i=0; i<PJ_ARRAY_SIZE(sock->udp_writes); ++i) {
        if (!sock->udp_writes[i] || !sock->udp_writes[i]->pending)
            break;
    }
    if (i == PJ_ARRAY_SIZE(sock->udp_writes))
        return PJ_ETOOMANY;
    write = sock->udp_writes[i];
    if (!write)
        sock->udp_writes[i] = write = PJ_POOL_ZALLOC_T(sock->pool, udp_write);
    if (!write->packet || write->capacity < len) {
        unsigned capacity = 256;
        while (capacity < len)
            capacity *= 2;
        write->packet = pj_pool_alloc(sock->pool, capacity);
        write->capacity = capacity;
    }
    pj_memcpy(write->packet, pkt, len);
    pj_ioqueue_op_key_init(&write->key, sizeof(write->key));
    write->pending = PJ_TRUE;
    size = (pj_ssize_t)len;
    status = pj_activesock_sendto(sock->active_sock, &write->key,
                                  write->packet, &size, flags, dst, addr_len);
    if (status != PJ_EPENDING)
        write->pending = PJ_FALSE;
    return status;
}

#if PJ_HAS_TCP
static pj_status_t send_peer(pj_activesock_t *asock, pj_ioqueue_op_key_t *key,
                             const void *pkt, unsigned len, unsigned flags)
{
    tcp_stream *stream = pj_activesock_get_user_data(asock);
    pj_status_t status;

    if (stream->closed)
        return PJ_EINVALIDOP;
    status = ice_tcp_send_frame(&stream->writes, stream->pool, asock, key,
                                pkt, len, flags, key != NULL);
    if (status >= PJ_ERRNO_START_SYS && status < PJ_ERRNO_START_USER) {
        pj_stun_sock *sock = stream->owner;
        int i;

        for (i=0; i<=sock->outgoing_nb; ++i) {
            outgoing_sock *os = sock->outgoing_socks[i];
            if (os->sock == asock && os->path) {
                close_outgoing(os);
                break;
            }
        }
    }
    return status;
}
#endif

static pj_status_t stun_sock_sendto( pj_stun_sock *stun_sock,
                                     pj_ioqueue_op_key_t *send_key,
                                     const void *pkt,
                                     unsigned pkt_len,
                                     unsigned flag,
                                     const pj_sockaddr_t *dst_addr,
                                     unsigned addr_len,
                                     pj_bool_t call_cb)
{
    pj_status_t status;

    PJ_ASSERT_RETURN(stun_sock && pkt && dst_addr && addr_len, PJ_EINVAL);

    pj_grp_lock_acquire(stun_sock->grp_lock);

    if (!stun_sock->active_sock || stun_sock->is_destroying) {
        /* We have been shutdown, but this callback may still get called
         * by retransmit timer.
         */
        pj_grp_lock_release(stun_sock->grp_lock);
        return PJ_EINVALIDOP;
    }

    if (!send_key && call_cb)
        send_key = &stun_sock->send_key;

    if (stun_sock->conn_type == PJ_STUN_TP_UDP) {
        if (call_cb) {
            pj_ssize_t size = pkt_len;
            status = pj_activesock_sendto(stun_sock->active_sock, send_key,
                                          pkt, &size, flag, dst_addr, addr_len);
        } else {
            status = send_udp_control(stun_sock, pkt, pkt_len, flag,
                                      dst_addr, addr_len);
        }
#if PJ_HAS_TCP
    } else if (!call_cb && stun_sock->route.sock &&
               pj_sockaddr_cmp(stun_sock->route.peer, dst_addr) == 0)
    {
        pj_activesock_t *asock = stun_sock->route.sock;

        /* A STUN response or first check must go over the socket which
         * triggered it, even with another path to the same destination.
         */
        status = send_peer(asock, send_key, pkt, pkt_len, flag);
#endif
    } else {
#if PJ_HAS_TCP
        int i;
        pj_activesock_t *peer = NULL;
        for (i=0; i<=stun_sock->outgoing_nb; ++i) {
            outgoing_sock *os = stun_sock->outgoing_socks[i];
            if (os->connected && pj_sockaddr_cmp(&os->addr, dst_addr) == 0) {
                peer = os->sock;
                break;
            }
        }
        for (i=0; !peer && i<=stun_sock->incoming_nb; ++i) {
            incoming_sock *in = stun_sock->incoming_socks[i];
            if (in->sock && pj_sockaddr_cmp(&in->addr, dst_addr) == 0)
                peer = in->sock;
        }
        status = peer ? send_peer(peer, send_key, pkt, pkt_len, flag)
                      : PJ_ENOTFOUND;
#else
        status = PJ_ENOTSUP;
#endif
    }

    pj_grp_lock_release(stun_sock->grp_lock);
    return status;
}

PJ_DEF(pj_status_t) pj_stun_sock_sendto( pj_stun_sock *stun_sock,
                                         pj_ioqueue_op_key_t *send_key,
                                         const void *pkt,
                                         unsigned pkt_len,
                                         unsigned flag,
                                         const pj_sockaddr_t *dst_addr,
                                         unsigned addr_len)
{
    return stun_sock_sendto(stun_sock, send_key, pkt, pkt_len, flag,
        dst_addr, addr_len, PJ_TRUE);
}

PJ_DEF(pj_status_t) pj_stun_sock_sendto2(pj_stun_sock *stun_sock,
                                          pj_bool_t call_cb,
                                          const void *pkt,
                                          unsigned pkt_len,
                                          unsigned flag,
                                          const pj_sockaddr_t *dst_addr,
                                          unsigned addr_len)
{
    return stun_sock_sendto(stun_sock, NULL, pkt, pkt_len, flag,
        dst_addr, addr_len, call_cb);
}

#if PJ_HAS_TCP

static void close_outgoing(outgoing_sock *os)
{
    pj_activesock_t *asock = os->sock;
    pj_sock_t fd = os->fd;
    os->sock = NULL;
    os->fd = PJ_INVALID_SOCKET;
    os->connected = PJ_FALSE;
    if (asock)
        close_peer(asock);
    else if (fd != PJ_INVALID_SOCKET)
        pj_sock_close(fd);
}

static pj_status_t connect_peer(pj_stun_sock *stun_sock,
                                const pj_sockaddr_t *remote_addr,
                                int af, int nb_check)
{

    int sock_type = pj_SOCK_STREAM();
    outgoing_sock *os = stun_sock->outgoing_socks[nb_check];
    pj_sock_t *fd = &os->fd;
    pj_activesock_t **asock = &os->sock;
    pj_sockaddr_t *addr = &os->addr;
    pj_status_t status;

    pj_grp_lock_acquire(stun_sock->grp_lock);
    os->addr_len = pj_sockaddr_get_len(remote_addr);
    os->connected = PJ_FALSE;
    *fd = PJ_INVALID_SOCKET;
    *asock = NULL;
    status = pj_sock_socket(af, sock_type | pj_SOCK_CLOEXEC(), 0, fd);
    if (status != PJ_SUCCESS)
        goto fail;
    if (os->path) {
        pj_sockaddr local = os->path->base;
        /* Active port 9 is an SDP placeholder, not a local bind port. */
        pj_sockaddr_set_port(&local, 0);
        status = pj_sock_bind(*fd, &local, pj_sockaddr_get_len(&local));
        if (status != PJ_SUCCESS)
            goto fail;
    }

    /* Apply QoS, if specified */
    status = pj_sock_apply_qos2(*fd, stun_sock->cfg.qos_type,
                                &stun_sock->cfg.qos_params, 2, stun_sock->obj_name, NULL);
    if (status != PJ_SUCCESS && !stun_sock->cfg.qos_ignore_error)
        goto fail;

    /* Apply socket buffer size */
    if (stun_sock->cfg.so_rcvbuf_size > 0) {
        unsigned sobuf_size = stun_sock->cfg.so_rcvbuf_size;
        status = pj_sock_setsockopt_sobuf(*fd, pj_SO_RCVBUF(), PJ_TRUE, &sobuf_size);
        if (status != PJ_SUCCESS) {
            pj_perror(3, stun_sock->obj_name, status, "Failed setting SO_RCVBUF");
        } else {
            if (sobuf_size < stun_sock->cfg.so_rcvbuf_size) {
                PJ_LOG(4, (stun_sock->obj_name,
                           "Warning! Cannot set SO_RCVBUF as configured, "
                           "now=%d, configured=%d",
                           sobuf_size, stun_sock->cfg.so_rcvbuf_size));
            } else {
                PJ_LOG(5, (stun_sock->obj_name, "SO_RCVBUF set to %d", sobuf_size));
            }
        }
    }

    if (stun_sock->cfg.so_sndbuf_size > 0) {
        unsigned sobuf_size = stun_sock->cfg.so_sndbuf_size;
        status = pj_sock_setsockopt_sobuf(*fd, pj_SO_SNDBUF(), PJ_TRUE, &sobuf_size);
        if (status != PJ_SUCCESS) {
            pj_perror(3, stun_sock->obj_name, status, "Failed setting SO_SNDBUF");
        } else {
            if (sobuf_size < stun_sock->cfg.so_sndbuf_size) {
                PJ_LOG(4, (stun_sock->obj_name,
                           "Warning! Cannot set SO_SNDBUF as configured, "
                           "now=%d, configured=%d",
                           sobuf_size, stun_sock->cfg.so_sndbuf_size));
            } else {
                PJ_LOG(5, (stun_sock->obj_name, "SO_SNDBUF set to %d", sobuf_size));
            }
        }
    }

    /* Init active socket configuration */
    {
        tcp_stream *stream;
        status = create_peer(stun_sock, *fd, remote_addr, PJ_TRUE, asock);
        if (status != PJ_SUCCESS)
            goto fail;

        stream = pj_activesock_get_user_data(*asock);
        if (os->path)
            stream->input.base = os->path->base;
        pj_sockaddr_cp(addr, remote_addr);

        status = pj_activesock_start_connect(*asock, stream->pool, addr,
                                             os->addr_len);
        if (status == PJ_SUCCESS) {
            on_connect_complete(*asock, status);
        } else if (status != PJ_EPENDING) {
            char addrinfo[PJ_INET6_ADDRSTRLEN+8];
            pj_perror(3, stun_sock->pool->obj_name, status, "Failed to connect to %s",
                      pj_sockaddr_print(addr, addrinfo, sizeof(addrinfo), 3));
            goto fail;
        }
    }

    pj_grp_lock_release(stun_sock->grp_lock);
    return status;

fail:
    close_outgoing(os);
    pj_grp_lock_release(stun_sock->grp_lock);
    return status;
}

/* Allocate each slot once. Callbacks may still refer to other slots. */
static outgoing_sock *add_outgoing(pj_stun_sock *sock)
{
    outgoing_sock *os;
    if (!sock->outgoing_socks)
        sock->outgoing_socks = pj_pool_calloc(sock->pool, PJ_ICE_MAX_CHECKS,
                                              sizeof(outgoing_sock*));
    os = PJ_POOL_ZALLOC_T(sock->pool, outgoing_sock);
    sock->outgoing_socks[++sock->outgoing_nb] = os;
    return os;
}

PJ_DEF(pj_status_t) pj_stun_sock_connect_active(pj_stun_sock *stun_sock,
                                                const pj_sockaddr_t *remote_addr,
                                                int af)
{
    int i;
    pj_status_t status = PJ_EINVALIDOP;

    PJ_ASSERT_RETURN(stun_sock && remote_addr, PJ_EINVAL);
    pj_grp_lock_acquire(stun_sock->grp_lock);
    if (stun_sock->conn_type != PJ_STUN_TP_TCP || stun_sock->is_destroying)
        goto done;
    for (i=0; i<=stun_sock->incoming_nb; ++i) {
        incoming_sock *in = stun_sock->incoming_socks[i];
        if (in->sock && pj_sockaddr_cmp(&in->addr, remote_addr) == 0) {
            pj_stun_session_cb *cb =
                pj_stun_session_callback(stun_sock->stun_sess);
            if (cb && cb->on_peer_connection)
                cb->on_peer_connection(stun_sock->stun_sess, PJ_SUCCESS,
                                       &in->addr);
            status = PJ_SUCCESS;
            goto done;
        }
    }
    for (i=0; i<=stun_sock->outgoing_nb; ++i) {
        if (!stun_sock->outgoing_socks[i]->sock &&
            !stun_sock->outgoing_socks[i]->path)
            break;
    }
    if (i >= PJ_ICE_MAX_CHECKS) {
        status = PJ_ETOOMANYCONN;
        goto done;
    }
    if (i > stun_sock->outgoing_nb)
        add_outgoing(stun_sock);
    status = connect_peer(stun_sock, remote_addr, af, i);
done:
    pj_grp_lock_release(stun_sock->grp_lock);
    return status;
}

PJ_DEF(pj_status_t) pj_stun_sock_reconnect_active(pj_stun_sock *stun_sock,
                                                   const pj_sockaddr_t *remote_addr,
                                                   int af)
{
    int i;
    pj_status_t status = PJ_EINVAL;
    PJ_ASSERT_RETURN(stun_sock && remote_addr, PJ_EINVAL);
    pj_grp_lock_acquire(stun_sock->grp_lock);
    for (i=0; i<=stun_sock->outgoing_nb; ++i) {
        outgoing_sock *os = stun_sock->outgoing_socks[i];
        if (os->sock && pj_sockaddr_cmp(&os->addr, remote_addr) == 0) {
            close_outgoing(os);
            status = connect_peer(stun_sock, remote_addr, af, i);
            break;
        }
    }
    pj_grp_lock_release(stun_sock->grp_lock);
    return status;
}


static unsigned stream_id(pj_activesock_t *asock)
{
    tcp_stream *stream = pj_activesock_get_user_data(asock);
    return stream->input.id;
}

/* Valid only during a peer callback under the socket group lock. */
const ice_tcp_input *ice_tcp_current(pj_stun_sock *sock)
{
    tcp_stream *stream;
    if (sock->conn_type != PJ_STUN_TP_TCP || !sock->route.sock)
        return NULL;
    stream = pj_activesock_get_user_data(sock->route.sock);
    return &stream->input;
}

pj_status_t ice_tcp_send(pj_stun_sock *sock, unsigned id, const void *pkt,
                         unsigned len, pj_bool_t app_data)
{
    pj_activesock_t *asock = NULL;
    pj_status_t status = PJ_ENOTFOUND;
    int i;

    pj_grp_lock_acquire(sock->grp_lock);
    if (sock->is_destroying) {
        pj_grp_lock_release(sock->grp_lock);
        return PJ_EINVALIDOP;
    }
    for (i=0; i<=sock->outgoing_nb && !asock; ++i) {
        outgoing_sock *os = sock->outgoing_socks[i];
        if (os->sock && os->connected && stream_id(os->sock) == id)
            asock = os->sock;
    }
    for (i=0; i<=sock->incoming_nb && !asock; ++i) {
        incoming_sock *in = sock->incoming_socks[i];
        if (in->sock && stream_id(in->sock) == id)
            asock = in->sock;
    }
    if (asock)
        status = send_peer(asock, app_data ? &sock->send_key : NULL,
                           pkt, len, 0);
    pj_grp_lock_release(sock->grp_lock);
    return status;
}

static pj_bool_t matches_path(const outgoing_sock *os,
                              const pj_sockaddr *base,
                              const pj_sockaddr *peer)
{
    return peer && pj_sockaddr_cmp(&os->addr, peer) == 0 &&
           (!base || (os->path && pj_sockaddr_cmp(&os->path->base, base) == 0));
}

/* The group's lock serializes the callback and its synchronous STUN send. */
static void notify_path(pj_stun_sock *sock, pj_activesock_t *asock,
                        const ice_tcp_path *path, const pj_sockaddr *peer,
                        pj_status_t status)
{
    tcp_route saved = sock->route;
    sock->route.sock = asock;
    sock->route.peer = peer;
    path->notify(sock, status, peer, path->tsx_id, PJ_FALSE);
    sock->route = saved;
}

pj_status_t ice_tcp_connect(pj_stun_sock *sock, const ice_tcp_path *path,
                            const pj_sockaddr *peer)
{
    pj_status_t status = PJ_EINVALIDOP;
    int i, slot = -1;
    outgoing_sock *os;

    pj_grp_lock_acquire(sock->grp_lock);
    if (sock->is_destroying || sock->conn_type != PJ_STUN_TP_TCP)
        goto done;
    for (i=0; i<=sock->incoming_nb; ++i) {
        incoming_sock *in = sock->incoming_socks[i];
        pj_sockaddr local;
        int len = sizeof(local);
        if (in->sock && pj_sockaddr_cmp(&in->addr, peer) == 0 &&
            pj_sock_getsockname(in->fd, &local, &len) == PJ_SUCCESS &&
            pj_sockaddr_cmp(&local, &path->base) == 0)
        {
            notify_path(sock, in->sock, path, &in->addr, PJ_SUCCESS);
            status = PJ_SUCCESS;
            goto done;
        }
    }
    for (i=0; i<=sock->outgoing_nb; ++i) {
        os = sock->outgoing_socks[i];
        if (!os->sock) {
            if (slot < 0)
                slot = i;
            continue;
        }
        if (!os->connected || !matches_path(os, &path->base, peer))
            continue;
        *os->path = *path;
        notify_path(sock, os->sock, os->path, &os->addr, PJ_SUCCESS);
        status = PJ_SUCCESS;
        goto done;
    }
    if (slot < 0) {
        if (sock->outgoing_nb + 1 >= PJ_ICE_MAX_CHECKS) {
            status = PJ_ETOOMANYCONN;
            goto done;
        }
        os = add_outgoing(sock);
        slot = sock->outgoing_nb;
    } else {
        os = sock->outgoing_socks[slot];
    }
    if (!os->path)
        os->path = PJ_POOL_ALLOC_T(sock->pool, ice_tcp_path);
    *os->path = *path;
    status = connect_peer(sock, peer, peer->addr.sa_family, slot);
done:
    pj_grp_lock_release(sock->grp_lock);
    return status;
}

pj_status_t ice_tcp_close(pj_stun_sock *sock, const pj_sockaddr *base,
                          const pj_sockaddr *peer, const pj_uint8_t *tsx_id,
                          pj_bool_t keep, unsigned id)
{
    int i;
    pj_status_t status = keep ? PJ_SUCCESS : PJ_ENOTFOUND;

    pj_grp_lock_acquire(sock->grp_lock);
    if (keep)
        sock->no_new_socket = PJ_TRUE;
    for (i=0; i<=sock->outgoing_nb; ++i) {
        outgoing_sock *os = sock->outgoing_socks[i];
        if (tsx_id && (os->connected || !os->path ||
            pj_memcmp(os->path->tsx_id, tsx_id, sizeof(os->path->tsx_id))))
        {
            continue;
        }
        if (os->sock && (id ? stream_id(os->sock) == id :
                         matches_path(os, base, peer)) != keep)
        {
            close_outgoing(os);
            status = PJ_SUCCESS;
        }
    }
    for (i=0; i<=sock->incoming_nb && (keep || !base); ++i) {
        incoming_sock *is = sock->incoming_socks[i];
        pj_bool_t match = id ? is->sock && stream_id(is->sock) == id :
                              peer && pj_sockaddr_cmp(&is->addr, peer) == 0;
        if (is->sock && match != keep) {
            close_incoming(is);
            status = PJ_SUCCESS;
        }
    }
    pj_grp_lock_release(sock->grp_lock);
    return status;
}

void ice_tcp_reset(pj_stun_sock *sock)
{
    pj_grp_lock_acquire(sock->grp_lock);
    ice_tcp_close(sock, NULL, NULL, NULL, PJ_TRUE, 0);
    sock->no_new_socket = PJ_FALSE;
    pj_grp_lock_release(sock->grp_lock);
}

PJ_DEF(pj_status_t) pj_stun_sock_close(pj_stun_sock *sock,
                                       const pj_sockaddr_t *peer)
{
    return ice_tcp_close(sock, NULL, peer, NULL, PJ_FALSE, 0);
}

PJ_DEF(pj_status_t) pj_stun_sock_close_all_except(pj_stun_sock *sock,
                                                 const pj_sockaddr_t *peer)
{
    return ice_tcp_close(sock, NULL, peer, NULL, PJ_TRUE, 0);
}

static pj_bool_t on_connect_complete(pj_activesock_t *asock, pj_status_t status)
{
    tcp_stream *stream = pj_activesock_get_user_data(asock);
    pj_stun_sock *sock = stream->owner;
    outgoing_sock *os;
    pj_bool_t active = PJ_FALSE;
    int i;

    if (!sock)
        return PJ_FALSE;
    pj_grp_lock_acquire(sock->grp_lock);
    if (sock->is_destroying)
        goto done;
    for (i=0; i<=sock->outgoing_nb; ++i) {
        os = sock->outgoing_socks[i];
        if (os->sock != asock)
            continue;
        if (status == PJ_SUCCESS && os->path) {
            int j;

            /* Keep pending attempts independent, but use one stream once
             * either attempt has connected.
             */
            for (j=0; j<=sock->outgoing_nb; ++j) {
                outgoing_sock *other = sock->outgoing_socks[j];

                if (other != os && other->connected &&
                    matches_path(other, &os->path->base, &os->addr))
                {
                    *other->path = *os->path;
                    close_outgoing(os);
                    notify_path(sock, other->sock, other->path, &other->addr,
                                PJ_SUCCESS);
                    goto done;
                }
            }
        }
        if (status == PJ_SUCCESS) {
            status = pj_activesock_start_read(asock, stream->pool,
                                              sock->cfg.max_pkt_size, 0);
        }
        os->connected = status == PJ_SUCCESS;
        if (os->path) {
            notify_path(sock, asock, os->path, &os->addr, status);
        } else {
            pj_stun_session_cb *cb = pj_stun_session_callback(sock->stun_sess);
            if (cb && cb->on_peer_connection)
                cb->on_peer_connection(sock->stun_sess, status, &os->addr);
        }
        if (!sock->is_destroying && os->sock == asock) {
            if (status == PJ_SUCCESS)
                active = PJ_TRUE;
            else
                close_outgoing(os);
        }
        break;
    }
done:
    pj_grp_lock_release(sock->grp_lock);
    return active;
}
#endif

/* This callback is called by the STUN session to send packet */
static pj_status_t sess_on_send_msg(pj_stun_session *sess,
                                    void *token,
                                    const void *pkt,
                                    pj_size_t pkt_size,
                                    const pj_sockaddr_t *dst_addr,
                                    unsigned addr_len)
{
    pj_stun_sock *stun_sock;

    stun_sock = (pj_stun_sock *) pj_stun_session_get_user_data(sess);
    if (!stun_sock || stun_sock->is_destroying || !stun_sock->active_sock) {
        /* We have been shutdown, but this callback may still get called
         * by retransmit timer.
         */
        return PJ_EINVALIDOP;
    }

    pj_assert(token==INTERNAL_MSG_TOKEN);
    PJ_UNUSED_ARG(token);

    if (stun_sock->conn_type == PJ_STUN_TP_UDP) {
        return send_udp_control(stun_sock, pkt, pkt_size, 0, dst_addr,
                                addr_len);
    }
#if PJ_HAS_TCP
    if (stun_sock->srv_sock) {
        pj_ssize_t size = (pj_ssize_t)pkt_size;
        return pj_activesock_send(stun_sock->srv_sock,
                                   &stun_sock->srv_send_key, pkt, &size, 0);
    }
#endif
    return PJ_EINVALIDOP;
}

/* This callback is called by the STUN session when outgoing transaction
 * is complete
 */
static void sess_on_request_complete(pj_stun_session *sess,
                                     pj_status_t status,
                                     void *token,
                                     pj_stun_tx_data *tdata,
                                     const pj_stun_msg *response,
                                     const pj_sockaddr_t *src_addr,
                                     unsigned src_addr_len)
{
    pj_stun_sock *stun_sock;
    const pj_stun_sockaddr_attr *mapped_attr;
    pj_stun_sock_op op;
    pj_bool_t mapped_changed;

    stun_sock = (pj_stun_sock *) pj_stun_session_get_user_data(sess);
    if (!stun_sock || stun_sock->is_destroying)
        return;

#if PJ_HAS_TCP
    if (stun_sock->conn_type == PJ_STUN_TP_TCP) {
        if (stun_sock->srv_req != tdata)
            return;
        stun_sock->srv_req = NULL;
    }
#endif
    PJ_UNUSED_ARG(tdata);
    PJ_UNUSED_ARG(token);
    PJ_UNUSED_ARG(src_addr);
    PJ_UNUSED_ARG(src_addr_len);

    /* Check if this is a keep-alive or the first Binding request */
    if (pj_sockaddr_has_addr(&stun_sock->mapped_addr))
        op = PJ_STUN_SOCK_KEEP_ALIVE_OP;
    else
        op = PJ_STUN_SOCK_BINDING_OP;

    /* Handle failure */
    if (status != PJ_SUCCESS)
        goto on_error;

    /* Get XOR-MAPPED-ADDRESS, or MAPPED-ADDRESS when XOR-MAPPED-ADDRESS
     * doesn't exist.
     */
    mapped_attr = (const pj_stun_sockaddr_attr*)
                  pj_stun_msg_find_attr(response, PJ_STUN_ATTR_XOR_MAPPED_ADDR,
                                        0);
    if (mapped_attr==NULL) {
        mapped_attr = (const pj_stun_sockaddr_attr*)
                      pj_stun_msg_find_attr(response, PJ_STUN_ATTR_MAPPED_ADDR,
                                        0);
    }

    if (mapped_attr == NULL) {
        status = PJNATH_ESTUNNOMAPPEDADDR;
        goto on_error;
    }

    /* Determine if mapped address has changed, and save the new mapped
     * address and call callback if so
     */
    mapped_changed = !pj_sockaddr_has_addr(&stun_sock->mapped_addr) ||
                     pj_sockaddr_cmp(&stun_sock->mapped_addr,
                                     &mapped_attr->sockaddr) != 0;
    if (mapped_changed) {
        /* Print mapped adress */
        {
            char addrinfo[PJ_INET6_ADDRSTRLEN+10];
            PJ_LOG(4,(stun_sock->obj_name,
                      "STUN mapped address found/changed: %s",
                      pj_sockaddr_print(&mapped_attr->sockaddr,
                                        addrinfo, sizeof(addrinfo), 3)));
        }

        pj_sockaddr_cp(&stun_sock->mapped_addr, &mapped_attr->sockaddr);

        if (op==PJ_STUN_SOCK_KEEP_ALIVE_OP)
            op = PJ_STUN_SOCK_MAPPED_ADDR_CHANGE;
    }

    /* Notify user and restart the keep-alive timer. */
    if ((*stun_sock->cb.on_status)(stun_sock, op, PJ_SUCCESS))
        start_ka_timer(stun_sock);
    return;

on_error:
#if PJ_HAS_TCP
    if (stun_sock->conn_type == PJ_STUN_TP_TCP) {
        server_failed(stun_sock, status);
        return;
    }
#endif
    if (sess_fail(stun_sock, op, status))
        start_ka_timer(stun_sock);
}

/* Schedule keep-alive timer */
static void start_ka_timer(pj_stun_sock *stun_sock)
{
    pj_timer_heap_cancel_if_active(stun_sock->stun_cfg.timer_heap,
                                   &stun_sock->ka_timer, 0);

    pj_assert(stun_sock->ka_interval != 0);
    if (stun_sock->ka_interval > 0 && !stun_sock->is_destroying) {
        pj_time_val delay;

        delay.sec = stun_sock->ka_interval;
        delay.msec = 0;

        pj_timer_heap_schedule_w_grp_lock(stun_sock->stun_cfg.timer_heap,
                                          &stun_sock->ka_timer,
                                          &delay, PJ_TRUE,
                                          stun_sock->grp_lock);
    }
}

/* Keep-alive timer callback */
static void ka_timer_cb(pj_timer_heap_t *th, pj_timer_entry *te)
{
    pj_stun_sock *stun_sock;

    stun_sock = (pj_stun_sock *) te->user_data;

    PJ_UNUSED_ARG(th);
    pj_grp_lock_acquire(stun_sock->grp_lock);

    /* Time to send STUN Binding request */
    if (!stun_sock->is_destroying && te->id)
        get_mapped_addr(stun_sock);

    /* Next keep-alive timer will be scheduled once the request
     * is complete.
     */
    pj_grp_lock_release(stun_sock->grp_lock);
}

/* Callback from active socket when incoming packet is received */
static pj_bool_t on_data_recvfrom(pj_activesock_t *asock,
                                  void *data,
                                  pj_size_t size,
                                  const pj_sockaddr_t *src_addr,
                                  int addr_len,
                                  pj_status_t status)
{
    pj_stun_sock *stun_sock;

    stun_sock = (pj_stun_sock*) pj_activesock_get_user_data(asock);
    if (!stun_sock)
        return PJ_FALSE;

    /* Log socket error */
    if (status != PJ_SUCCESS) {
        PJ_PERROR(2,(stun_sock->obj_name, status, "recvfrom() error"));
        return PJ_TRUE;
    }

    return parse_rx_packet(stun_sock, asock, NULL, data, size, src_addr,
                           addr_len);
}

#if PJ_HAS_TCP
static pj_bool_t on_peer_sent(pj_activesock_t *asock,
                              pj_ioqueue_op_key_t *key, pj_ssize_t sent)
{
    tcp_stream *stream = pj_activesock_get_user_data(asock);
    pj_stun_sock *sock = stream->owner;
    pj_bool_t alive = PJ_TRUE;

    pj_grp_lock_acquire(sock->grp_lock);
    key = ice_tcp_sent(asock, key, &sent);
    if (key && !sock->is_destroying && sock->cb.on_data_sent) {
        alive = sock->cb.on_data_sent(sock, key == &sock->send_key ? NULL :
                                      key, sent);
    }
    alive = alive && !stream->closed;
    pj_grp_lock_release(sock->grp_lock);
    return alive;
}
#endif

/* Callback from active socket about send status */
static pj_bool_t on_data_sent(pj_activesock_t *asock,
                              pj_ioqueue_op_key_t *send_key,
                              pj_ssize_t sent)
{
    pj_stun_sock *stun_sock;
    unsigned i;
    pj_bool_t alive = PJ_TRUE;

    stun_sock = (pj_stun_sock*) pj_activesock_get_user_data(asock);
    if (!stun_sock)
        return PJ_FALSE;

    pj_grp_lock_acquire(stun_sock->grp_lock);
    for (i=0; i<PJ_ARRAY_SIZE(stun_sock->udp_writes); ++i) {
        udp_write *write = stun_sock->udp_writes[i];
        if (!write)
            break;
        if (send_key == &write->key) {
            write->pending = PJ_FALSE;
            pj_grp_lock_release(stun_sock->grp_lock);
            return PJ_TRUE;
        }
    }

    /* Unregister drains pending application writes with -PJ_ECANCELLED. */
    if (stun_sock->cb.on_data_sent) {
        if (send_key == &stun_sock->send_key)
            send_key = NULL;
        alive = stun_sock->cb.on_data_sent(stun_sock, send_key, sent);
    }
    pj_grp_lock_release(stun_sock->grp_lock);
    return alive;
}

pj_stun_session* pj_stun_sock_get_session(pj_stun_sock *stun_sock)
{
    return stun_sock ? stun_sock->stun_sess : NULL;
}
