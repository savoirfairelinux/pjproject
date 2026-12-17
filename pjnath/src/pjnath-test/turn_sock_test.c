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
#include "test.h"
#include "server.h"
#include "../pjnath/ice_tcp.h"

#define SRV_DOMAIN      "pjsip.lab.domain"
#define CERT_CA_FILE    "../../pjlib/build/cacert.pem"
#define KA_INTERVAL     50
#define THIS_FILE       "turn_sock_test.c"

struct test_result
{
    unsigned    state_called;
    unsigned    rx_data_cnt;
    unsigned    data_sent_cnt;
    unsigned    cancelled_cnt;
    pj_status_t last_status;
    unsigned    conn_status_cnt;
    pj_status_t last_conn_status;
    pj_bool_t   conn_ready;
    pj_uint32_t last_conn_id;
    pj_sockaddr last_conn_peer;
};

struct test_session
{
    pj_pool_t           *pool;
    pj_stun_config      *stun_cfg;
    pj_turn_sock        *turn_sock;
    pj_dns_resolver     *resolver;
    test_server         *test_srv;

    pj_bool_t            destroy_called;
    int                  destroy_on_state;
    pj_bool_t            destroy_on_rx_data;
    pj_bool_t            destroy_on_conn_status;
    struct test_result   result;
};

struct test_session_cfg
{
    struct {
        pj_bool_t       enable_dns_srv;
        int             destroy_on_state;
        pj_bool_t       tls_verify_server;
        const char     *tls_ca_file;
        pj_bool_t       peer_tcp;
    } client;

    struct {
        pj_uint32_t     flags;
        pj_bool_t       respond_allocate;
        pj_bool_t       respond_refresh;
    } srv;
};

struct perm_probe
{
    pj_pool_t *pool;
    unsigned   requests;
    unsigned   peers;
    unsigned   seen[40];
    pj_bool_t  hold;
    pj_stun_msg *held[96];
};

struct legacy_turn_test
{
    pj_turn_session       *sess;
    pj_activesock_t       *sock;
    pj_pool_t             *pool;
    pj_turn_state_t        state;
    unsigned               send_count;
    struct perm_probe     *probe;
};

static pj_status_t legacy_turn_send_pkt(pj_turn_session *sess,
                                        const pj_uint8_t *pkt,
                                        unsigned pkt_len,
                                        const pj_sockaddr_t *dst_addr,
                                        unsigned addr_len);
static pj_bool_t legacy_turn_on_rx(pj_activesock_t *asock,
                                   void *data,
                                   pj_size_t size,
                                   const pj_sockaddr_t *src_addr,
                                   int addr_len,
                                   pj_status_t status);
static void legacy_turn_on_state(pj_turn_session *sess,
                                 pj_turn_state_t old_state,
                                 pj_turn_state_t new_state);

static void turn_on_rx_data(pj_turn_sock *turn_sock,
                            void *pkt,
                            unsigned pkt_len,
                            const pj_sockaddr_t *peer_addr,
                            unsigned addr_len);
static pj_bool_t turn_on_data_sent(pj_turn_sock *turn_sock, pj_ssize_t sent);
static void turn_on_state(pj_turn_sock *turn_sock, 
                          pj_turn_state_t old_state,
                          pj_turn_state_t new_state);
static void turn_on_connection_status(pj_turn_sock *turn_sock,
                                      pj_status_t status,
                                      pj_uint32_t conn_id,
                                      const pj_sockaddr_t *peer_addr,
                                      unsigned addr_len);

static pj_status_t legacy_turn_send_pkt(pj_turn_session *sess,
                                        const pj_uint8_t *pkt,
                                        unsigned pkt_len,
                                        const pj_sockaddr_t *dst_addr,
                                        unsigned addr_len)
{
    struct legacy_turn_test *test =
        (struct legacy_turn_test *)pj_turn_session_get_user_data(sess);
    pj_ioqueue_op_key_t *key = PJ_POOL_ZALLOC_T(test->pool,
                                                pj_ioqueue_op_key_t);
    pj_ssize_t size = pkt_len;

    if (test->probe) {
        struct perm_probe *probe = test->probe;
        pj_stun_msg *msg;
        unsigned i;

        if (pkt_len > PJ_STUN_MAX_PKT_LEN ||
            pj_stun_msg_decode(probe->pool, pkt, pkt_len, PJ_STUN_IS_DATAGRAM,
                               &msg, NULL, NULL) != PJ_SUCCESS)
            return PJ_EBUG;
        if (probe->hold && (msg->hdr.type == PJ_STUN_CREATE_PERM_REQUEST ||
                            msg->hdr.type == PJ_STUN_CHANNEL_BIND_REQUEST))
        {
            if (probe->requests >= PJ_ARRAY_SIZE(probe->held))
                return PJ_ETOOMANY;
            probe->held[probe->requests++] = msg;
            for (i=0; i<msg->attr_count; ++i) {
                if (msg->attr[i]->type == PJ_STUN_ATTR_XOR_PEER_ADDR)
                    ++probe->peers;
            }
            return PJ_SUCCESS;
        }
        if (msg->hdr.type == PJ_STUN_CREATE_PERM_REQUEST) {
            if (!pj_stun_msg_find_attr(msg, PJ_STUN_ATTR_USERNAME, 0) ||
                !pj_stun_msg_find_attr(msg, PJ_STUN_ATTR_REALM, 0) ||
                !pj_stun_msg_find_attr(msg, PJ_STUN_ATTR_NONCE, 0) ||
                !pj_stun_msg_find_attr(msg, PJ_STUN_ATTR_MESSAGE_INTEGRITY, 0))
                return PJ_EBUG;
            ++probe->requests;
            for (i=0; i<msg->attr_count; ++i) {
                pj_stun_sockaddr_attr *a = (pj_stun_sockaddr_attr*)msg->attr[i];
                unsigned idx;
                if (a->hdr.type != PJ_STUN_ATTR_XOR_PEER_ADDR)
                    continue;
                idx = pj_ntohl(a->sockaddr.ipv4.sin_addr.s_addr) - 0xc0000201;
                if (idx >= PJ_ARRAY_SIZE(probe->seen) || probe->seen[idx]++)
                    return PJ_EBUG;
                ++probe->peers;
            }
        }
    }
    ++test->send_count;
    pj_ioqueue_op_key_init(key, sizeof(*key));
    return pj_activesock_sendto(test->sock, key, pkt, &size, 0,
                                dst_addr, addr_len);
}

static pj_bool_t legacy_turn_on_rx(pj_activesock_t *asock,
                                   void *data,
                                   pj_size_t size,
                                   const pj_sockaddr_t *src_addr,
                                   int addr_len,
                                   pj_status_t status)
{
    struct legacy_turn_test *test =
        (struct legacy_turn_test *)pj_activesock_get_user_data(asock);
    pj_size_t parsed = size;

    PJ_UNUSED_ARG(src_addr);
    PJ_UNUSED_ARG(addr_len);

    if (status == PJ_SUCCESS && test->sess)
        pj_turn_session_on_rx_pkt(test->sess, data, size, &parsed);
    return PJ_TRUE;
}

static void legacy_turn_on_state(pj_turn_session *sess,
                                 pj_turn_state_t old_state,
                                 pj_turn_state_t new_state)
{
    struct legacy_turn_test *test =
        (struct legacy_turn_test *)pj_turn_session_get_user_data(sess);

    PJ_UNUSED_ARG(old_state);
    test->state = new_state;
}

static void destroy_session(struct test_session *sess)
{
    if (sess->resolver) {
        pj_dns_resolver_destroy(sess->resolver, PJ_TRUE);
        sess->resolver = NULL;
    }

    if (sess->turn_sock) {
        if (!sess->destroy_called) {
            sess->destroy_called = PJ_TRUE;
            pj_turn_sock_destroy(sess->turn_sock);
        }
        sess->turn_sock = NULL;
    }

    if (sess->test_srv) {
        destroy_test_server(sess->test_srv);
        sess->test_srv = NULL;
    }

    if (sess->pool) {
        pj_pool_release(sess->pool);
    }
}

pj_turn_tp_type get_turn_tp_type(pj_uint32_t flag) {
    if (flag & TURN_TCP) {
        return PJ_TURN_TP_TCP;
    } else if (flag & TURN_TLS) {
        return PJ_TURN_TP_TLS;
    } 
    return PJ_TURN_TP_UDP;
}

static int create_test_session(pj_stun_config  *stun_cfg,
                               const struct test_session_cfg *cfg,
                               struct test_session **p_sess)
{
    struct test_session *sess;
    pj_pool_t *pool;
    pj_turn_sock_cb turn_sock_cb;
    pj_turn_sock_cfg turn_sock_cfg;
    pj_turn_alloc_param alloc_param;
    pj_stun_auth_cred cred;
    pj_status_t status;
    pj_bool_t use_ipv6 = cfg->srv.flags & SERVER_IPV6;
    pj_turn_tp_type tp_type = get_turn_tp_type(cfg->srv.flags);

    /* Create client */
    pool = pj_pool_create(mem, "turnclient", 512, 512, NULL);
    sess = PJ_POOL_ZALLOC_T(pool, struct test_session);
    sess->pool = pool;
    sess->stun_cfg = stun_cfg;
    sess->destroy_on_state = cfg->client.destroy_on_state;

    pj_bzero(&turn_sock_cb, sizeof(turn_sock_cb));
    turn_sock_cb.on_rx_data = &turn_on_rx_data;
    turn_sock_cb.on_data_sent = &turn_on_data_sent;
    turn_sock_cb.on_state = &turn_on_state;
    turn_sock_cb.on_connection_status = &turn_on_connection_status;

    pj_turn_sock_cfg_default(&turn_sock_cfg);
    if (cfg->client.peer_tcp) {
        pj_sock_t fd = PJ_INVALID_SOCKET;
        pj_sockaddr *addr = &turn_sock_cfg.bound_addr;
        pj_str_t host = use_ipv6 ? pj_str("::1") : pj_str("127.0.0.1");
        int len = sizeof(*addr);

        /* Pick a free port, then configure it as a fixed control port. */
        status = pj_sockaddr_init(GET_AF(use_ipv6), addr, &host, 0);
        if (status == PJ_SUCCESS)
            status = pj_sock_socket(GET_AF(use_ipv6), pj_SOCK_STREAM(), 0, &fd);
        if (status == PJ_SUCCESS)
            status = pj_sock_bind(fd, addr, pj_sockaddr_get_len(addr));
        if (status == PJ_SUCCESS)
            status = pj_sock_getsockname(fd, addr, &len);
        if (fd != PJ_INVALID_SOCKET)
            pj_sock_close(fd);
        if (status != PJ_SUCCESS) {
            destroy_session(sess);
            return -19;
        }
    }
#if USE_TLS
    turn_sock_cfg.tls_cfg.verify_server = cfg->client.tls_verify_server;
    if (cfg->client.tls_ca_file)
        turn_sock_cfg.tls_cfg.ca_list_file = pj_str((char*)
                                                    cfg->client.tls_ca_file);
#endif

    status = pj_turn_sock_create(sess->stun_cfg,
                                 GET_AF(use_ipv6),
                                 tp_type, 
                                 &turn_sock_cb, 
                                 &turn_sock_cfg,
                                 sess, 
                                 &sess->turn_sock);
    if (status != PJ_SUCCESS) {
        destroy_session(sess);
        return -20;
    }

    /* Create test server */
    status = create_test_server(sess->stun_cfg, cfg->srv.flags, SRV_DOMAIN, 
                                &sess->test_srv);
    if (status != PJ_SUCCESS) {
        destroy_session(sess);
        return -30;
    }

    sess->test_srv->turn_respond_allocate = cfg->srv.respond_allocate;
    sess->test_srv->turn_respond_refresh = cfg->srv.respond_refresh;

    /* Create client resolver */
    status = pj_dns_resolver_create(mem, "resolver", 0, sess->stun_cfg->timer_heap,
                                    sess->stun_cfg->ioqueue, &sess->resolver);
    if (status != PJ_SUCCESS) {
        destroy_session(sess);
        return -40;

    } else {
        pj_str_t dns_srv = use_ipv6?pj_str("::1") : pj_str("127.0.0.1");
        pj_uint16_t dns_srv_port = sess->test_srv->dns_server_port;
        status = pj_dns_resolver_set_ns(sess->resolver, 1, &dns_srv, &dns_srv_port);

        if (status != PJ_SUCCESS) {
            destroy_session(sess);
            return -50;
        }
    }

    /* Init TURN credential */
    pj_bzero(&cred, sizeof(cred));
    cred.type = PJ_STUN_AUTH_CRED_STATIC;
    cred.data.static_cred.realm = pj_str(SRV_DOMAIN);
    cred.data.static_cred.username = pj_str(TURN_USERNAME);
    cred.data.static_cred.data_type = PJ_STUN_PASSWD_PLAIN;
    cred.data.static_cred.data = pj_str(TURN_PASSWD);

    /* Init TURN allocate parameter */
    pj_turn_alloc_param_default(&alloc_param);
    alloc_param.ka_interval = KA_INTERVAL;
    if (cfg->client.peer_tcp)
        alloc_param.peer_conn_type = PJ_TURN_TP_TCP;

    /* Start the client */
    if (cfg->client.enable_dns_srv) {
        /* Use DNS SRV to resolve server, may fallback to DNS A */
        pj_str_t domain = pj_str(SRV_DOMAIN);
        status = pj_turn_sock_alloc(sess->turn_sock, &domain,
                                    sess->test_srv->turn_server_port,
                                    sess->resolver, &cred, &alloc_param);

    } else {
        /* Explicitly specify server address */
        pj_str_t host = use_ipv6?pj_str("::1") : pj_str("127.0.0.1");
        status = pj_turn_sock_alloc(sess->turn_sock, &host,
                                    sess->test_srv->turn_server_port,
                                    NULL, &cred, &alloc_param);

    }

    if (status != PJ_SUCCESS) {
        if (cfg->client.destroy_on_state >= PJ_TURN_STATE_READY) {
            destroy_session(sess);
            return -70;
        }
    }

    *p_sess = sess;
    return 0;
}


static void turn_on_rx_data(pj_turn_sock *turn_sock,
                            void *pkt,
                            unsigned pkt_len,
                            const pj_sockaddr_t *peer_addr,
                            unsigned addr_len)
{
    struct test_session *sess;

    PJ_UNUSED_ARG(pkt);
    PJ_UNUSED_ARG(pkt_len);
    PJ_UNUSED_ARG(peer_addr);
    PJ_UNUSED_ARG(addr_len);

    sess = (struct test_session*) pj_turn_sock_get_user_data(turn_sock);
    if (sess == NULL)
        return;

    sess->result.rx_data_cnt++;

    if (sess->destroy_on_rx_data && !sess->destroy_called) {
        sess->destroy_called = PJ_TRUE;
        pj_turn_sock_destroy(turn_sock);
    }
}

static pj_bool_t turn_on_data_sent(pj_turn_sock *turn_sock, pj_ssize_t sent)
{
    struct test_session *sess;

    sess = (struct test_session *)pj_turn_sock_get_user_data(turn_sock);
    if (sess == NULL)
        return PJ_TRUE;
    if (sent == -PJ_ECANCELLED)
        ++sess->result.cancelled_cnt;
    else if (sent > 0)
        ++sess->result.data_sent_cnt;
    return PJ_TRUE;
}


static void turn_on_state(pj_turn_sock *turn_sock, 
                          pj_turn_state_t old_state,
                          pj_turn_state_t new_state)
{
    struct test_session *sess;
    unsigned i, mask;

    PJ_UNUSED_ARG(old_state);

    sess = (struct test_session*) pj_turn_sock_get_user_data(turn_sock);
    if (sess == NULL)
        return;

    /* This state must not be called before */
    pj_assert((sess->result.state_called & (1<<new_state)) == 0);

    /* new_state must be greater than old_state */
    pj_assert(new_state > old_state);

    /* must not call any greater state before */
    mask = 0;
    for (i=new_state+1; i<31; ++i) mask |= (1 << i);

    pj_assert((sess->result.state_called & mask) == 0);

    sess->result.state_called |= (1 << new_state);

    if ((int)new_state >= sess->destroy_on_state && !sess->destroy_called) {
        sess->destroy_called = PJ_TRUE;
        pj_turn_sock_destroy(turn_sock);
    }

    if (new_state >= PJ_TURN_STATE_DESTROYING) {
        pj_turn_session_info info;

        if (pj_turn_sock_get_info(turn_sock, &info) == PJ_SUCCESS)
            sess->result.last_status = info.last_status;

        pj_turn_sock_set_user_data(sess->turn_sock, NULL);
        sess->turn_sock = NULL;
    }
}


static void turn_on_connection_status(pj_turn_sock *turn_sock,
                                      pj_status_t status,
                                      pj_uint32_t conn_id,
                                      const pj_sockaddr_t *peer_addr,
                                      unsigned addr_len)
{
    struct test_session *sess;

    PJ_UNUSED_ARG(addr_len);

    sess = (struct test_session*) pj_turn_sock_get_user_data(turn_sock);
    if (sess == NULL)
        return;

    sess->result.conn_status_cnt++;
    sess->result.last_conn_status = status;
    sess->result.conn_ready = pj_turn_sock_has_dataconn(turn_sock, peer_addr);
    sess->result.last_conn_id = conn_id;
    pj_sockaddr_cp(&sess->result.last_conn_peer, peer_addr);

    if (sess->destroy_on_conn_status && !sess->destroy_called) {
        sess->destroy_called = PJ_TRUE;
        pj_turn_sock_destroy(turn_sock);
    }
}


/////////////////////////////////////////////////////////////////////

static void set_server_flag(struct test_session_cfg *test_cfg, 
                            pj_bool_t use_ipv6,
                            pj_turn_tp_type tp_type)
{
    pj_uint32_t flag = TURN_UDP;
    test_cfg->srv.flags &= ~(SERVER_IPV4+SERVER_IPV6+
                             TURN_UDP+TURN_TCP+TURN_TLS);    
    switch (tp_type) {
        case PJ_TURN_TP_TCP:
            flag = TURN_TCP;
            break;
        case PJ_TURN_TP_TLS:
            flag = TURN_TLS;
            break;
        default:
            break;
    }
    test_cfg->srv.flags |= ((use_ipv6)?SERVER_IPV6:SERVER_IPV4)+flag;
}

static int state_progression_test(pj_stun_config  *stun_cfg, 
                                  pj_bool_t use_ipv6,
                                  pj_turn_tp_type tp_type)
{
    struct test_session_cfg test_cfg = 
    {
        {   /* Client cfg */                    
            PJ_TRUE,        /* DNS SRV */       
            0xFFFF          /* Destroy on state */
        },
        {   /* Server cfg */
            0xFFFFFFFF,     /* flags */
            PJ_TRUE,        /* respond to allocate  */
            PJ_TRUE         /* respond to refresh   */
        }
    };
    struct test_session *sess;
    unsigned i;
    int rc = 0;

    PJ_LOG(3,("", "  state progression tests - (%s) (%s)",
              use_ipv6?"IPv6":"IPv4",
              (tp_type==PJ_TURN_TP_UDP)?"UDP":
                (tp_type==PJ_TURN_TP_TCP)?"TCP":"TLS"));
    
    set_server_flag(&test_cfg, use_ipv6, tp_type);
    for (i=0; i<=1; ++i) {
        enum { TIMEOUT = 60 };
        pjlib_state pjlib_state;
        pj_turn_session_info info;
        struct test_result result;
        pj_time_val tstart;

        PJ_LOG(3,("", "   %s DNS SRV resolution",
                      (i==0? "without" : "with")));

        capture_pjlib_state(stun_cfg, &pjlib_state);

        test_cfg.client.enable_dns_srv = i;

        rc = create_test_session(stun_cfg, &test_cfg, &sess);
        if (rc != 0)
            return rc;

        pj_bzero(&info, sizeof(info));

        /* Wait until state is READY */
        pj_gettimeofday(&tstart);
        while (sess->turn_sock) {
            pj_time_val now;

            poll_events(stun_cfg, 10, PJ_FALSE);
            if (sess->turn_sock == NULL) {
                break;
            }
            rc = pj_turn_sock_get_info(sess->turn_sock, &info);
            if (rc!=PJ_SUCCESS)
                break;

            if (info.state >= PJ_TURN_STATE_READY)
                break;

            pj_gettimeofday(&now);
            if (now.sec - tstart.sec > TIMEOUT) {
                PJ_LOG(3,("", "    timed-out"));
                break;
            }
        }

        if (info.state != PJ_TURN_STATE_READY) {
            PJ_LOG(3,("", "    error: state is not READY"));
            destroy_session(sess);
            return -130;
        }

        /* Deallocate */
        pj_turn_sock_destroy(sess->turn_sock);

        /* Wait for couple of seconds.
         * We can't poll the session info since the session may have
         * been destroyed
         */
        poll_events(stun_cfg, 2000, PJ_FALSE);
        sess->turn_sock = NULL;
        pj_memcpy(&result, &sess->result, sizeof(result));
        destroy_session(sess);

        /* Check the result */
        if ((result.state_called & (1<<PJ_TURN_STATE_RESOLVING)) == 0) {
            PJ_LOG(3,("", "    error: PJ_TURN_STATE_RESOLVING is not called"));
            return -140;
        }

        if ((result.state_called & (1<<PJ_TURN_STATE_RESOLVED)) == 0) {
            PJ_LOG(3,("", "    error: PJ_TURN_STATE_RESOLVED is not called"));
            return -150;
        }

        if ((result.state_called & (1<<PJ_TURN_STATE_ALLOCATING)) == 0) {
            PJ_LOG(3,("", "    error: PJ_TURN_STATE_ALLOCATING is not called"));
            return -155;
        }

        if ((result.state_called & (1<<PJ_TURN_STATE_READY)) == 0) {
            PJ_LOG(3,("", "    error: PJ_TURN_STATE_READY is not called"));
            return -160;
        }

        if ((result.state_called & (1<<PJ_TURN_STATE_DEALLOCATING)) == 0) {
            PJ_LOG(3,("", "    error: PJ_TURN_STATE_DEALLOCATING is not called"));
            return -170;
        }

        if ((result.state_called & (1<<PJ_TURN_STATE_DEALLOCATED)) == 0) {
            PJ_LOG(3,("", "    error: PJ_TURN_STATE_DEALLOCATED is not called"));
            return -180;
        }

        if ((result.state_called & (1<<PJ_TURN_STATE_DESTROYING)) == 0) {
            PJ_LOG(3,("", "    error: PJ_TURN_STATE_DESTROYING is not called"));
            return -190;
        }

        poll_events(stun_cfg, 500, PJ_FALSE);
        rc = check_pjlib_state(stun_cfg, &pjlib_state);
        if (rc != 0) {
            PJ_LOG(3,("", "    error: memory/timer-heap leak detected"));
            return rc;
        }
    }

    if (use_ipv6)
        rc = state_progression_test(stun_cfg, 0, tp_type);

    return rc;
}

static pj_status_t create_peer_socket(pj_sock_t *fd, pj_sockaddr *addr)
{
    pj_str_t loopback = pj_str((char *)"127.0.0.1");
    int len = sizeof(*addr);
    pj_status_t rc = pj_sockaddr_init(pj_AF_INET(), addr, &loopback, 0);
    if (rc == PJ_SUCCESS)
        rc = pj_sock_socket(pj_AF_INET(), pj_SOCK_DGRAM(), 0, fd);
    if (rc == PJ_SUCCESS)
        rc = pj_sock_bind(*fd, addr, pj_sockaddr_get_len(addr));
    if (rc == PJ_SUCCESS)
        rc = pj_sock_getsockname(*fd, addr, &len);
    return rc;
}

static pj_bool_t peer_received(pj_stun_config *cfg, pj_sock_t fd,
                               const char *expected)
{
    unsigned i;
    for (i=0; i<200; ++i) {
        pj_fd_set_t fds;
        pj_time_val zero = {0, 0};
        char data[64];
        pj_ssize_t n = sizeof(data);
        poll_events(cfg, 10, PJ_FALSE);
        PJ_FD_ZERO(&fds);
        PJ_FD_SET(fd, &fds);
        if (pj_sock_select((int)fd + 1, &fds, NULL, NULL, &zero) == 1) {
            return pj_sock_recv(fd, data, &n, 0) == PJ_SUCCESS &&
                   n == (pj_ssize_t)pj_ansi_strlen(expected) &&
                   pj_memcmp(data, expected, n) == 0;
        }
    }
    return PJ_FALSE;
}

static int payload_send_test(pj_stun_config *stun_cfg,
                             pj_turn_tp_type tp_type)
{
    struct test_session_cfg test_cfg =
    {
        { PJ_FALSE, 0xFFFF },
        { 0xFFFFFFFF, PJ_TRUE, PJ_TRUE }
    };
    struct test_session *sess = NULL;
    pj_turn_session_info info;
    pj_sockaddr peer_addr;
    pj_sock_t peer = PJ_INVALID_SOCKET;
    const char payload[] = "TURN payload";
    const char control[] = "TURN control";
    pj_time_val deadline;
    pj_status_t status;
    int rc;

    set_server_flag(&test_cfg, PJ_FALSE, tp_type);
    rc = create_test_session(stun_cfg, &test_cfg, &sess);
    if (rc != 0)
        return rc;

    pj_gettimeofday(&deadline);
    deadline.sec += 30;
    do {
        pj_time_val now;

        poll_events(stun_cfg, 10, PJ_FALSE);
        status = pj_turn_sock_get_info(sess->turn_sock, &info);
        if (status != PJ_SUCCESS) {
            rc = -501;
            goto on_return;
        }
        pj_gettimeofday(&now);
        if (now.sec > deadline.sec)
            break;
    } while (info.state != PJ_TURN_STATE_READY);

    if (info.state != PJ_TURN_STATE_READY) {
        rc = -502;
        goto on_return;
    }

    if (create_peer_socket(&peer, &peer_addr) != PJ_SUCCESS ||
        pj_turn_sock_set_perm(sess->turn_sock, 1, &peer_addr, 0) != PJ_SUCCESS)
    {
        rc = -503;
        goto on_return;
    }
    poll_events(stun_cfg, 100, PJ_FALSE);
    status = pj_turn_sock_sendto(sess->turn_sock,
                                 (const pj_uint8_t *)payload,
                                 (unsigned)(sizeof(payload) - 1),
                                 &peer_addr,
                                 pj_sockaddr_get_len(&peer_addr));
    if (status != PJ_SUCCESS && status != PJ_EPENDING) {
        rc = -503;
        goto on_return;
    }

    if (!peer_received(stun_cfg, peer, payload)) {
        rc = -507;
        goto on_return;
    }

    if (status == PJ_EPENDING) {
        pj_gettimeofday(&deadline);
        deadline.sec += 10;
        while (sess->result.data_sent_cnt == 0) {
            pj_time_val now;

            poll_events(stun_cfg, 10, PJ_FALSE);
            pj_gettimeofday(&now);
            if (now.sec > deadline.sec)
                break;
        }
        if (sess->result.data_sent_cnt == 0) {
            rc = -504;
            goto on_return;
        }
    }

    {
        unsigned app_sent = sess->result.data_sent_cnt;

        status = pj_turn_sock_sendto3(sess->turn_sock,
                                      (const pj_uint8_t *)control,
                                      (unsigned)(sizeof(control) - 1),
                                      &peer_addr,
                                      pj_sockaddr_get_len(&peer_addr),
                                      NULL, PJ_FALSE);
        if (status != PJ_SUCCESS && status != PJ_EPENDING) {
            rc = -505;
            goto on_return;
        }
        if (!peer_received(stun_cfg, peer, control) ||
            sess->result.data_sent_cnt != app_sent) {
            rc = -506;
            goto on_return;
        }
#if !PJ_IOQUEUE_FAST_TRACK && PJ_HAS_TCP
        if (tp_type == PJ_TURN_TP_TCP) {
            unsigned queued;
            pj_sockaddr other = peer_addr;
            other.ipv4.sin_addr.s_addr = pj_htonl(0x7f000002);
            status = pj_turn_sock_sendto3(sess->turn_sock,
                                          (const pj_uint8_t*)control,
                                          sizeof(control)-1, &peer_addr,
                                          pj_sockaddr_get_len(&peer_addr),
                                          NULL, PJ_FALSE);
            if (status != PJ_EPENDING) {
                rc = -508; goto on_return;
            }
            for (queued=0; queued<32; ++queued) {
                status = pj_turn_sock_sendto(sess->turn_sock,
                                             (const pj_uint8_t*)payload,
                                             sizeof(payload)-1, &peer_addr,
                                             pj_sockaddr_get_len(&peer_addr));
                if (status != PJ_EPENDING)
                    break;
            }
            /* A full peer queue must not block TURN transactions. */
            if (!queued || status != PJ_EBUSY ||
                pj_turn_sock_set_perm(sess->turn_sock, 1, &other, 0) !=
                PJ_SUCCESS)
            {
                rc = -509; goto on_return;
            }
            ice_turn_cancel_relay_writes(sess->turn_sock);
            if (!peer_received(stun_cfg, peer, control) ||
                sess->result.cancelled_cnt != queued ||
                sess->result.data_sent_cnt != app_sent)
            {
                rc = -510; goto on_return;
            }
            /* The next packet must not be a cancelled media frame. */
            status = pj_turn_sock_sendto(sess->turn_sock,
                                         (const pj_uint8_t*)control,
                                         sizeof(control)-1, &peer_addr,
                                         pj_sockaddr_get_len(&peer_addr));
            if (status != PJ_EPENDING ||
                !peer_received(stun_cfg, peer, control) ||
                sess->result.cancelled_cnt != queued ||
                sess->result.data_sent_cnt != app_sent+1)
            {
                rc = -511; goto on_return;
            }
        }
#endif
    }

    /* The mock stream server only decodes one message per read. Exercise
     * TCP bursts with forced pending writes and cancel all but the head.
     */
    if (tp_type == PJ_TURN_TP_UDP ||
        (!PJ_IOQUEUE_FAST_TRACK && tp_type == PJ_TURN_TP_TCP))
    {
        pj_sockaddr peers[64];
        unsigned i;

        for (i=0; i<PJ_ARRAY_SIZE(peers); ++i) {
            peers[i] = peer_addr;
            peers[i].ipv4.sin_addr.s_addr = pj_htonl(0xc0000201 + i);
        }
        if (pj_turn_sock_set_perm(sess->turn_sock, PJ_ARRAY_SIZE(peers),
                                   peers, 1) != PJ_SUCCESS)
        {
            rc = -512;
            goto on_return;
        }
        pj_turn_sock_clear_permissions(sess->turn_sock);
        poll_events(stun_cfg, 100, PJ_FALSE);
    }

on_return:
    if (peer != PJ_INVALID_SOCKET)
        pj_sock_close(peer);
    if (sess && sess->turn_sock) {
        pj_turn_sock_destroy(sess->turn_sock);
        poll_events(stun_cfg, 2000, PJ_FALSE);
        sess->turn_sock = NULL;
    }
    if (sess)
        destroy_session(sess);
    return rc;
}

static pj_status_t stale_nonce(struct legacy_turn_test *test, unsigned idx,
                               char value)
{
    pj_stun_msg *msg;
    char text[44];
    pj_str_t nonce = {text, sizeof(text)};
    pj_uint8_t buf[256];
    pj_size_t size;
    pj_status_t status;

    pj_memset(text, value, sizeof(text));
    status = pj_stun_msg_create_response(test->pool, test->probe->held[idx],
                                         PJ_STUN_SC_STALE_NONCE, NULL, &msg);
    if (status == PJ_SUCCESS)
        status = pj_stun_msg_add_string_attr(test->pool, msg,
                                             PJ_STUN_ATTR_NONCE, &nonce);
    if (status == PJ_SUCCESS)
        status = pj_stun_msg_encode(msg, buf, sizeof(buf), 0, NULL, &size);
    if (status == PJ_SUCCESS)
        status = pj_turn_session_on_rx_pkt(test->sess, buf, size, NULL);
    return status;
}

static int permission_retry_test(pj_stun_config *cfg,
                                 struct legacy_turn_test *test,
                                 pj_sockaddr *peers, unsigned count)
{
    struct perm_probe *probe = test->probe;
    unsigned initial, before, i;

    pj_turn_session_clear_permissions(test->sess);
    pj_bzero(probe, sizeof(*probe));
    probe->pool = test->pool;
    probe->hold = PJ_TRUE;
    if (pj_turn_session_set_perm(test->sess, count, peers, 1))
        return -620;
    initial = probe->requests;
    if (!initial || probe->peers != count ||
        pj_turn_session_set_perm(test->sess, count, peers,
                                 1 | PJ_TURN_PERM_IF_MISSING) ||
        probe->requests != initial)
        return -621;

    /* Each original request gets the same, longer nonce. */
    for (i=0; i<initial; ++i) {
        if (stale_nonce(test, i, 'a'))
            return -622;
    }
    if (probe->peers != 2 * count ||
        (PJ_STUN_MAX_ATTR >= 8 && probe->requests <= 2 * initial))
        return -623;

    /* One branch has used one retry already; allow two more, not three. */
    before = probe->requests;
    for (i=0; i<3; ++i) {
        if (stale_nonce(test, probe->requests-1, (char)('b'+i)))
            return -624;
    }
    if (probe->requests != before + 2)
        return -625;

    if (pj_turn_session_bind_channel(test->sess, peers,
                                     pj_sockaddr_get_len(peers)))
        return -626;
    before = probe->requests;
    pj_turn_session_clear_permissions(test->sess);
    if (stale_nonce(test, initial, 'x') || stale_nonce(test, before-1, 'y'))
        return -627;
    poll_events(cfg, cfg->rto_msec + 100, PJ_FALSE);
    return probe->requests == before ? 0 : -628;
}

static int permission_test(pj_stun_config *cfg, struct legacy_turn_test *test,
                           pj_pool_t *pool)
{
    struct perm_probe *probe = PJ_POOL_ZALLOC_T(pool, struct perm_probe);
    unsigned i, count = PJ_ARRAY_SIZE(probe->seen);
    pj_sockaddr *peers = (pj_sockaddr*)pj_pool_calloc(pool, 2 * count,
                                                      sizeof(*peers));
    pj_str_t software;
    int rc;

    for (i=0; i<count; ++i) {
        pj_sockaddr_init(pj_AF_INET(), &peers[i], NULL, 1234);
        peers[i].ipv4.sin_addr.s_addr = pj_htonl(0xc0000201 + i);
        peers[count+i] = peers[i];
        pj_sockaddr_set_port(&peers[count+i], 4321);
    }

    /* Repeat every IP across request boundaries. Then make packet size
     * rather than the attribute count the limiting factor.
     */
    test->probe = probe;
    probe->pool = pool;
    if (pj_turn_session_set_perm(test->sess, 2 * count, peers, 1) ||
        probe->peers != count)
        return -612;
    poll_events(cfg, 100, PJ_FALSE);
    if (pj_turn_session_set_perm(test->sess, count, peers,
                                 PJ_TURN_PERM_IF_MISSING))
        return -618;
    software.slen = PJ_STUN_MAX_PKT_LEN;
    software.ptr = (char*)pj_pool_alloc(pool, software.slen);
    pj_memset(software.ptr, 's', software.slen);
    pj_bzero(probe, sizeof(*probe));
    probe->pool = pool;
    if (pj_turn_session_set_software_name(test->sess, &software) ||
        pj_turn_session_set_perm(test->sess, 1, peers, 1) != PJ_ETOOBIG ||
        probe->requests)
        return -617;
    software.slen = PJ_STUN_MAX_PKT_LEN > 156 ? PJ_STUN_MAX_PKT_LEN - 156 : 1;
    if (pj_turn_session_set_software_name(test->sess, &software) ||
        pj_turn_session_set_perm(test->sess, 2 * count, peers, 1) ||
        probe->peers != count || probe->requests < 2)
        return -613;
    poll_events(cfg, 100, PJ_FALSE);

#if PJ_TURN_PERM_TIMEOUT <= 10 && PJ_TURN_KEEP_ALIVE_SEC <= 3
    /* Short-timeout builds can exercise the actual renewal timer. */
    for (i=0; i<2; ++i) {
        pj_time_val now, deadline;
        unsigned expected = i ? 1 : count;

        pj_bzero(probe, sizeof(*probe));
        probe->pool = pool;
        pj_gettimeofday(&deadline);
        deadline.sec += PJ_TURN_PERM_TIMEOUT + 5;
        do {
            poll_events(cfg, 20, PJ_FALSE);
            pj_gettimeofday(&now);
        } while (probe->peers < expected && PJ_TIME_VAL_LT(now, deadline));
        if (probe->peers != expected || !probe->seen[0])
            return -614;
        pj_turn_session_clear_permissions(test->sess);
        test->probe = NULL;
        if (pj_turn_session_set_perm(test->sess, 1, peers, 1))
            return -615;
        poll_events(cfg, 100, PJ_FALSE);
        test->probe = probe;
    }
#endif
    rc = permission_retry_test(cfg, test, peers, count);
    test->probe = NULL;
    pj_turn_session_clear_permissions(test->sess);
    if (rc)
        return rc;
    return pj_turn_session_set_software_name(test->sess, &cfg->software_name);
}

static int legacy_callback_test(pj_stun_config *stun_cfg)
{
    struct legacy_turn_test test;
    pj_pool_t *pool = NULL;
    test_server *server = NULL;
    pj_activesock_cb sock_cb;
    pj_turn_session_cb turn_cb;
    pj_stun_auth_cred cred;
    pj_turn_alloc_param alloc_param;
    pj_sockaddr bind_addr;
    pj_sockaddr peer_addr;
    pj_sock_t peer = PJ_INVALID_SOCKET;
    pj_str_t host = pj_str((char *)"127.0.0.1");
    const char payload[] = "legacy TURN payload";
    struct test_session_cfg cfg =
    {
        { PJ_FALSE, 0xFFFF },
        { 0xFFFFFFFF, PJ_TRUE, PJ_TRUE }
    };
    pj_time_val deadline;
    pj_status_t status;
    unsigned before;
    int rc = 0;

    pj_bzero(&test, sizeof(test));
    set_server_flag(&cfg, PJ_FALSE, PJ_TURN_TP_UDP);
    status = create_test_server(stun_cfg, cfg.srv.flags, SRV_DOMAIN, &server);
    if (status != PJ_SUCCESS)
        return -601;
    server->turn_respond_allocate = PJ_TRUE;
    server->turn_respond_refresh = PJ_TRUE;

    pool = pj_pool_create(stun_cfg->pf, "legacy-turn", 512, 512, NULL);
    if (pool == NULL) {
        rc = -602;
        goto on_return;
    }

    pj_bzero(&sock_cb, sizeof(sock_cb));
    sock_cb.on_data_recvfrom = &legacy_turn_on_rx;
    pj_sockaddr_init(pj_AF_INET(), &bind_addr, NULL, 0);
    status = pj_activesock_create_udp(pool, &bind_addr, NULL,
                                      stun_cfg->ioqueue, &sock_cb, &test,
                                      &test.sock, &bind_addr);
    if (status != PJ_SUCCESS) {
        rc = -603;
        goto on_return;
    }
    status = pj_activesock_start_recvfrom(test.sock, pool, 1500, 0);
    if (status != PJ_SUCCESS) {
        rc = -604;
        goto on_return;
    }
    test.pool = pool;

    pj_bzero(&turn_cb, sizeof(turn_cb));
    turn_cb.on_send_pkt = &legacy_turn_send_pkt;
    turn_cb.on_state = &legacy_turn_on_state;
    status = pj_turn_session_create(stun_cfg, "legacy-turn", pj_AF_INET(),
                                    PJ_TURN_TP_UDP, NULL, &turn_cb, 0,
                                    &test, &test.sess);
    if (status != PJ_SUCCESS) {
        rc = -605;
        goto on_return;
    }

    pj_bzero(&cred, sizeof(cred));
    cred.type = PJ_STUN_AUTH_CRED_STATIC;
    cred.data.static_cred.realm = pj_str(SRV_DOMAIN);
    cred.data.static_cred.username = pj_str(TURN_USERNAME);
    cred.data.static_cred.data_type = PJ_STUN_PASSWD_PLAIN;
    cred.data.static_cred.data = pj_str(TURN_PASSWD);
    status = pj_turn_session_set_credential(test.sess, &cred);
    if (status != PJ_SUCCESS) {
        rc = -606;
        goto on_return;
    }

    status = pj_turn_session_set_server(test.sess, &host,
                                        server->turn_server_port, NULL);
    if (status != PJ_SUCCESS) {
        rc = -607;
        goto on_return;
    }

    pj_gettimeofday(&deadline);
    deadline.sec += 10;
    while (test.state != PJ_TURN_STATE_RESOLVED) {
        pj_time_val now;

        poll_events(stun_cfg, 10, PJ_FALSE);
        pj_gettimeofday(&now);
        if (now.sec > deadline.sec) {
            rc = -608;
            goto on_return;
        }
    }

    pj_turn_alloc_param_default(&alloc_param);
    status = pj_turn_session_alloc(test.sess, &alloc_param);
    if (status != PJ_SUCCESS) {
        rc = -609;
        goto on_return;
    }

    pj_gettimeofday(&deadline);
    deadline.sec += 30;
    while (test.state != PJ_TURN_STATE_READY) {
        pj_time_val now;

        poll_events(stun_cfg, 10, PJ_FALSE);
        pj_gettimeofday(&now);
        if (now.sec > deadline.sec) {
            rc = -610;
            goto on_return;
        }
    }

    if (create_peer_socket(&peer, &peer_addr) != PJ_SUCCESS ||
        pj_turn_session_set_perm(test.sess, 1, &peer_addr, 0) != PJ_SUCCESS)
    {
        rc = -611;
        goto on_return;
    }
    poll_events(stun_cfg, 100, PJ_FALSE);
    before = test.send_count;
    status = pj_turn_session_sendto(test.sess,
                                    (const pj_uint8_t *)payload,
                                    (unsigned)(sizeof(payload) - 1),
                                    &peer_addr,
                                    pj_sockaddr_get_len(&peer_addr));
    if ((status != PJ_SUCCESS && status != PJ_EPENDING) ||
        test.send_count != before + 1 ||
        !peer_received(stun_cfg, peer, payload))
    {
        PJ_LOG(1,(THIS_FILE, "legacy TURN send status=%d sends=%u->%u",
                  status, before, test.send_count));
        rc = -611;
        goto on_return;
    }

    /* A reused allocation may still receive ChannelData before the next
     * nomination, but only after the peer is authorized for the new call.
     */
    {
        pj_turn_channel_data channel;
        channel.length = 0;
        if (pj_turn_session_bind_channel(test.sess, &peer_addr,
                                         pj_sockaddr_get_len(&peer_addr)))
        {
            rc = -630;
            goto on_return;
        }
        pj_gettimeofday(&deadline);
        deadline.sec += 5;
        do {
            pj_time_val now;
            poll_events(stun_cfg, 10, PJ_FALSE);
            channel.ch_number = pj_htons((pj_uint16_t)
                                         server->turn_alloc[0].chnum[0]);
            if (channel.ch_number &&
                !pj_turn_session_on_rx_pkt(test.sess, &channel,
                                           sizeof(channel), NULL))
                break;
            pj_gettimeofday(&now);
            if (PJ_TIME_VAL_GTE(now, deadline)) {
                rc = -631;
                goto on_return;
            }
        } while (1);
        pj_turn_session_clear_permissions(test.sess);
        if (pj_turn_session_on_rx_pkt(test.sess, &channel,
                                      sizeof(channel), NULL) != PJ_ENOTFOUND ||
            pj_turn_session_set_perm(test.sess, 1, &peer_addr, 0) ||
            pj_turn_session_on_rx_pkt(test.sess, &channel,
                                      sizeof(channel), NULL))
        {
            rc = -632;
            goto on_return;
        }
        poll_events(stun_cfg, 100, PJ_FALSE);
    }
    rc = permission_test(stun_cfg, &test, pool);
    test.probe = NULL;
    if (rc != 0)
        goto on_return;

    /* Same allocation, new call: even the old peer needs a new permission. */
    before = test.send_count;
    status = pj_turn_session_sendto(test.sess, (const pj_uint8_t*)payload,
                                    sizeof(payload)-1, &peer_addr,
                                    pj_sockaddr_get_len(&peer_addr));
    if ((status != PJ_SUCCESS && status != PJ_EPENDING) ||
        test.send_count != before + 2 ||
        !peer_received(stun_cfg, peer, payload))
    {
        rc = -616;
    }

on_return:
    if (peer != PJ_INVALID_SOCKET)
        pj_sock_close(peer);
    if (test.sess) {
        pj_turn_session *sess = test.sess;
        test.sess = NULL;
        pj_turn_session_destroy(sess, PJ_SUCCESS);
        poll_events(stun_cfg, 1000, PJ_FALSE);
    }
    if (test.sock) {
        pj_activesock_close(test.sock);
        poll_events(stun_cfg, 100, PJ_FALSE);
    }
    if (server)
        destroy_test_server(server);
    if (pool)
        pj_pool_release(pool);
    poll_events(stun_cfg, 100, PJ_FALSE);
    return rc;
}


#if USE_TLS && (PJ_SSL_SOCK_IMP != PJ_SSL_SOCK_IMP_SCHANNEL)
/* The test server certificate is self-signed with subjectAltName of
 * "sip.pjsip.lab", "pjsip.lab", and "127.0.0.1", so it does not identify
 * SRV_DOMAIN.
 */
static int tls_verify_server_test(pj_stun_config *stun_cfg)
{
    static const struct {
        const char  *title;
        pj_bool_t    dns_srv;
        pj_bool_t    verify;
        const char  *ca_file;
        pj_bool_t    expect_ready;
    } tests[] = {
        { "trusted, name matches", PJ_FALSE, PJ_TRUE, CERT_CA_FILE, PJ_TRUE },
        { "untrusted", PJ_FALSE, PJ_TRUE, NULL, PJ_FALSE },
        { "trusted, name mismatch", PJ_TRUE, PJ_TRUE, CERT_CA_FILE, PJ_FALSE },
        { "name mismatch, not enforced", PJ_TRUE, PJ_FALSE, CERT_CA_FILE,
          PJ_TRUE },
    };
    struct test_session_cfg test_cfg =
    {
        {   /* Client cfg */
            PJ_FALSE,       /* DNS SRV */
            0xFFFF          /* Destroy on state */
        },
        {   /* Server cfg */
            0xFFFFFFFF,     /* flags */
            PJ_TRUE,        /* respond to allocate  */
            PJ_TRUE         /* respond to refresh   */
        }
    };
    unsigned i;

    PJ_LOG(3,("", "  TLS server verification tests"));

    set_server_flag(&test_cfg, PJ_FALSE, PJ_TURN_TP_TLS);
    for (i = 0; i < PJ_ARRAY_SIZE(tests); ++i) {
        enum { TIMEOUT = 60 };
        struct test_session *sess;
        struct test_result result;
        pj_turn_session_info info;
        pj_time_val tstart;
        int rc;

#if (PJ_SSL_SOCK_IMP == PJ_SSL_SOCK_IMP_MBEDTLS)
        /* With a CA, this backend verifies and aborts the handshake itself,
         * even when verification is not enforced.
         */
        if (tests[i].ca_file && !tests[i].verify)
            continue;
#endif

        PJ_LOG(3,("", "   %s", tests[i].title));

        test_cfg.client.enable_dns_srv = tests[i].dns_srv;
        test_cfg.client.tls_verify_server = tests[i].verify;
        test_cfg.client.tls_ca_file = tests[i].ca_file;

        rc = create_test_session(stun_cfg, &test_cfg, &sess);
        if (rc != 0)
            return rc;

        pj_bzero(&info, sizeof(info));
        pj_gettimeofday(&tstart);
        while (sess->turn_sock) {
            pj_time_val now;

            poll_events(stun_cfg, 10, PJ_FALSE);
            if (sess->turn_sock == NULL ||
                pj_turn_sock_get_info(sess->turn_sock, &info) != PJ_SUCCESS ||
                info.state >= PJ_TURN_STATE_READY)
            {
                break;
            }

            pj_gettimeofday(&now);
            if (now.sec - tstart.sec > TIMEOUT) {
                PJ_LOG(3,("", "    timed-out"));
                break;
            }
        }

        if (sess->turn_sock)
            pj_turn_sock_destroy(sess->turn_sock);
        poll_events(stun_cfg, 500, PJ_FALSE);
        sess->turn_sock = NULL;
        pj_memcpy(&result, &sess->result, sizeof(result));
        destroy_session(sess);

        if (tests[i].expect_ready) {
            if ((result.state_called & (1<<PJ_TURN_STATE_READY)) == 0) {
                PJ_LOG(3,("", "    error: PJ_TURN_STATE_READY is not called"));
                return -300;
            }
        } else {
            pj_bool_t status_ok;

            if (result.state_called & (1<<PJ_TURN_STATE_READY)) {
                PJ_LOG(3,("", "    error: PJ_TURN_STATE_READY is called"));
                return -310;
            }

            status_ok = (result.last_status == PJNATH_ETURNTLSCERTVERIF);
#if (PJ_SSL_SOCK_IMP == PJ_SSL_SOCK_IMP_MBEDTLS)
            if (tests[i].ca_file && result.last_status != PJ_SUCCESS)
                status_ok = PJ_TRUE;
#endif
            if (!status_ok) {
                PJ_PERROR(3,("", result.last_status,
                             "    error: unexpected last status"));
                return -320;
            }
        }
    }

    return 0;
}
#endif

/////////////////////////////////////////////////////////////////////

static int destroy_test(pj_stun_config  *stun_cfg,
                        pj_bool_t with_dns_srv,
                        pj_bool_t in_callback,
                        pj_bool_t use_ipv6,
                        pj_turn_tp_type tp_type)
{
    struct test_session_cfg test_cfg = 
    {
        {   /* Client cfg */        
            PJ_TRUE,        /* DNS SRV */   
            0xFFFF          /* Destroy on state */
        },
        {   /* Server cfg */
            0xFFFFFFFF,     /* flags */
            PJ_TRUE,        /* respond to allocate  */
            PJ_TRUE         /* respond to refresh   */
        }
    };
    struct test_session *sess;
    int target_state;
    int rc;

    PJ_LOG(3,("", "  destroy test %s %s (%s)",
                  (in_callback? "in callback" : ""),
                  (with_dns_srv? "with DNS srv" : ""),
                  (tp_type==PJ_TURN_TP_UDP)?"UDP":
                    (tp_type==PJ_TURN_TP_TCP)?"TCP":"TLS"));

    test_cfg.client.enable_dns_srv = with_dns_srv;
    set_server_flag(&test_cfg, use_ipv6, tp_type);    

    for (target_state=PJ_TURN_STATE_RESOLVING; target_state<=PJ_TURN_STATE_READY; ++target_state) {
        enum { TIMEOUT = 60 };
        pjlib_state pjlib_state;
        pj_turn_session_info info;
        pj_time_val tstart;

        capture_pjlib_state(stun_cfg, &pjlib_state);

        PJ_LOG(3,("", "   %s", pj_turn_state_name((pj_turn_state_t)target_state)));

        if (in_callback)
            test_cfg.client.destroy_on_state = target_state;

        rc = create_test_session(stun_cfg, &test_cfg, &sess);
        if (rc != 0)
            return rc;

        if (in_callback) {
            pj_gettimeofday(&tstart);
            rc = 0;
            while (sess->turn_sock) {
                pj_time_val now;

                poll_events(stun_cfg, 100, PJ_FALSE);

                pj_gettimeofday(&now);
                if (now.sec - tstart.sec > TIMEOUT) {
                    rc = -7;
                    break;
                }
            }

        } else {
            pj_gettimeofday(&tstart);
            rc = 0;
            while (sess->turn_sock) {
                pj_time_val now;

                poll_events(stun_cfg, 1, PJ_FALSE);

                pj_turn_sock_get_info(sess->turn_sock, &info);

                if ((int)info.state >= target_state) {
                    pj_turn_sock_destroy(sess->turn_sock);
                    break;
                }

                pj_gettimeofday(&now);
                if (now.sec - tstart.sec > TIMEOUT) {
                    rc = -8;
                    break;
                }
            }
        }


        if (rc != 0) {
            PJ_LOG(3,("", "    error: timeout"));
            return rc;
        }

        poll_events(stun_cfg, 1000, PJ_FALSE);
        destroy_session(sess);

        rc = check_pjlib_state(stun_cfg, &pjlib_state);
        if (rc != 0) {
            PJ_LOG(3,("", "    error: memory/timer-heap leak detected"));
            return rc;
        }
    }

    return 0;
}


/////////////////////////////////////////////////////////////////////

/* Verify that a single read carrying the deallocation response followed by
 * another packet does not crash. Processing the response destroys the TURN
 * session synchronously and clears turn_sock->sess, so the next iteration of
 * the packet loop in on_data_read() must not use it.
 */
static int dealloc_multi_pkt_test(pj_stun_config *stun_cfg,
                                  pj_bool_t use_ipv6,
                                  pj_turn_tp_type tp_type)
{
    struct test_session_cfg test_cfg =
    {
        {   /* Client cfg */
            PJ_FALSE,       /* DNS SRV */
            0xFFFF          /* Destroy on state */
        },
        {   /* Server cfg */
            0xFFFFFFFF,     /* flags */
            PJ_TRUE,        /* respond to allocate  */
            PJ_TRUE         /* respond to refresh   */
        }
    };
    enum { TIMEOUT = 60 };
    pjlib_state pjlib_state;
    pj_turn_session_info info;
    struct test_session *sess;
    pj_sockaddr peer_addr;
    pj_time_val tstart;
    struct test_result result;
    int rc;

    PJ_LOG(3,("", "  deallocation with trailing packet test (%s) (%s)",
              use_ipv6?"IPv6":"IPv4",
              (tp_type==PJ_TURN_TP_TCP)?"TCP":"TLS"));

    set_server_flag(&test_cfg, use_ipv6, tp_type);
    capture_pjlib_state(stun_cfg, &pjlib_state);

    rc = create_test_session(stun_cfg, &test_cfg, &sess);
    if (rc != 0)
        return rc;

    /* Wait until state is READY */
    pj_bzero(&info, sizeof(info));
    pj_gettimeofday(&tstart);
    while (sess->turn_sock) {
        pj_time_val now;

        poll_events(stun_cfg, 10, PJ_FALSE);
        if (sess->turn_sock == NULL)
            break;

        if (pj_turn_sock_get_info(sess->turn_sock, &info) != PJ_SUCCESS)
            break;

        if (info.state >= PJ_TURN_STATE_READY)
            break;

        pj_gettimeofday(&now);
        if (now.sec - tstart.sec > TIMEOUT)
            break;
    }

    if (info.state != PJ_TURN_STATE_READY) {
        PJ_LOG(3,("", "    error: state is not READY"));
        destroy_session(sess);
        return -200;
    }

    /* Bind the channel that the trailing ChannelData packet will use, so
     * that it would actually reach on_rx_data() if it were processed.
     */
    pj_sockaddr_init(GET_AF(use_ipv6), &peer_addr, NULL, 1234);
    if (use_ipv6)
        peer_addr.ipv6.sin6_addr.s6_addr[15] = 1;
    else
        peer_addr.ipv4.sin_addr.s_addr = pj_htonl(0x7f000001);

    rc = pj_turn_sock_bind_channel(sess->turn_sock, &peer_addr,
                                   pj_sockaddr_get_len(&peer_addr));
    if (rc != PJ_SUCCESS) {
        PJ_LOG(3,("", "    error: unable to bind channel"));
        destroy_session(sess);
        return -205;
    }
    poll_events(stun_cfg, 1000, PJ_FALSE);

    /* Make the server coalesce a ChannelData packet with the response to
     * the Refresh with LIFETIME=0 that pj_turn_sock_destroy() triggers.
     */
    sess->test_srv->turn_append_data_on_dealloc = PJ_TRUE;

    pj_turn_sock_destroy(sess->turn_sock);
    poll_events(stun_cfg, 2000, PJ_FALSE);
    sess->turn_sock = NULL;
    pj_memcpy(&result, &sess->result, sizeof(result));
    destroy_session(sess);

    if ((result.state_called & (1<<PJ_TURN_STATE_DESTROYING)) == 0) {
        PJ_LOG(3,("", "    error: PJ_TURN_STATE_DESTROYING is not called"));
        return -210;
    }

    /* The trailing packet arrives after the session is gone, so it must be
     * dropped rather than reported to the application.
     */
    if (result.rx_data_cnt != 0) {
        PJ_LOG(3,("", "    error: trailing packet was not dropped"));
        return -220;
    }

    poll_events(stun_cfg, 500, PJ_FALSE);
    rc = check_pjlib_state(stun_cfg, &pjlib_state);
    if (rc != 0) {
        PJ_LOG(3,("", "    error: memory/timer-heap leak detected"));
        return rc;
    }

    return 0;
}


/////////////////////////////////////////////////////////////////////

/* Verify that destroying the socket from on_rx_data() stops any further data
 * from being reported to the application. Destroying an allocated session is
 * graceful, so turn_sock->sess stays set and packets keep being parsed until
 * the deallocation completes, which means the session alone cannot tell us
 * whether the application still wants the data.
 */
static int destroy_in_rx_data_test(pj_stun_config *stun_cfg,
                                   pj_bool_t use_ipv6,
                                   pj_turn_tp_type tp_type,
                                   pj_bool_t split)
{
    struct test_session_cfg test_cfg =
    {
        {   /* Client cfg */
            PJ_FALSE,       /* DNS SRV */
            0xFFFF          /* Destroy on state */
        },
        {   /* Server cfg */
            0xFFFFFFFF,     /* flags */
            PJ_TRUE,        /* respond to allocate  */
            PJ_TRUE         /* respond to refresh   */
        }
    };
    enum { TIMEOUT = 60 };
    pjlib_state pjlib_state;
    pj_turn_session_info info;
    struct test_session *sess;
    pj_sockaddr peer_addr;
    pj_time_val tstart;
    struct test_result result;
    int rc;

    PJ_LOG(3,("", "  destroy in on_rx_data test, %s (%s) (%s)",
              split? "split send" : "single send",
              use_ipv6?"IPv6":"IPv4",
              (tp_type==PJ_TURN_TP_TCP)?"TCP":"TLS"));

    set_server_flag(&test_cfg, use_ipv6, tp_type);
    capture_pjlib_state(stun_cfg, &pjlib_state);

    rc = create_test_session(stun_cfg, &test_cfg, &sess);
    if (rc != 0)
        return rc;

    /* Wait until state is READY */
    pj_bzero(&info, sizeof(info));
    pj_gettimeofday(&tstart);
    while (sess->turn_sock) {
        pj_time_val now;

        poll_events(stun_cfg, 10, PJ_FALSE);
        if (sess->turn_sock == NULL)
            break;

        if (pj_turn_sock_get_info(sess->turn_sock, &info) != PJ_SUCCESS)
            break;

        if (info.state >= PJ_TURN_STATE_READY)
            break;

        pj_gettimeofday(&now);
        if (now.sec - tstart.sec > TIMEOUT)
            break;
    }

    if (info.state != PJ_TURN_STATE_READY) {
        PJ_LOG(3,("", "    error: state is not READY"));
        destroy_session(sess);
        return -230;
    }

    /* The server sends two ChannelData packets along with the ChannelBind
     * response, and we destroy the socket while handling the first one. In
     * split mode the second one is sent separately, so that it is likely to
     * arrive in a later read, which the delivery check must cover too.
     */
    sess->destroy_on_rx_data = PJ_TRUE;
    sess->test_srv->turn_append_data_on_chbind = PJ_TRUE;
    sess->test_srv->turn_split_data_on_chbind = split;

    pj_sockaddr_init(GET_AF(use_ipv6), &peer_addr, NULL, 1234);
    if (use_ipv6)
        peer_addr.ipv6.sin6_addr.s6_addr[15] = 1;
    else
        peer_addr.ipv4.sin_addr.s_addr = pj_htonl(0x7f000001);

    rc = pj_turn_sock_bind_channel(sess->turn_sock, &peer_addr,
                                   pj_sockaddr_get_len(&peer_addr));
    if (rc != PJ_SUCCESS) {
        PJ_LOG(3,("", "    error: unable to bind channel"));
        destroy_session(sess);
        return -235;
    }

    poll_events(stun_cfg, 2000, PJ_FALSE);
    sess->turn_sock = NULL;
    pj_memcpy(&result, &sess->result, sizeof(result));
    destroy_session(sess);

    /* Only the first of the two packets may be reported */
    if (result.rx_data_cnt != 1) {
        PJ_LOG(3,("", "    error: expecting 1 rx data, got %d",
                  result.rx_data_cnt));
        return -240;
    }

    /* The graceful deallocation must still have completed, which means the
     * loop kept processing the Refresh response of a shutting down socket.
     */
    if ((result.state_called & (1<<PJ_TURN_STATE_DESTROYING)) == 0) {
        PJ_LOG(3,("", "    error: PJ_TURN_STATE_DESTROYING is not called"));
        return -250;
    }

    poll_events(stun_cfg, 500, PJ_FALSE);
    rc = check_pjlib_state(stun_cfg, &pjlib_state);
    if (rc != 0) {
        PJ_LOG(3,("", "    error: memory/timer-heap leak detected"));
        return rc;
    }

    return 0;
}


/////////////////////////////////////////////////////////////////////

/* ConnectionBind result (RFC 6062) is reported, and the data connection
 * may be released while its read is being handled. With stale_nonce, the
 * request is retried after a 438 and the retry times out.
 */
static int conn_bind_test(pj_stun_config *stun_cfg,
                          pj_bool_t use_ipv6,
                          pj_bool_t accept_bind,
                          pj_bool_t stale_nonce)
{
    struct test_session_cfg test_cfg =
    {
        {   /* Client cfg */
            PJ_FALSE,       /* DNS SRV */
            0xFFFF,         /* Destroy on state */
            PJ_FALSE,       /* TLS verify server */
            NULL,           /* TLS CA file */
            PJ_TRUE         /* TCP peer connection */
        },
        {   /* Server cfg */
            0xFFFFFFFF,     /* flags */
            PJ_TRUE,        /* respond to allocate  */
            PJ_TRUE         /* respond to refresh   */
        }
    };
    enum { TIMEOUT = 60 };
    pj_turn_session_info info;
    struct test_session *sess;
    pj_sockaddr peer_addr, connect_addr;
    pj_time_val tstart;
    int rc;

    PJ_LOG(3,("", "  ConnectionBind %s test (%s)",
              stale_nonce? "stale nonce" : (accept_bind?"success":"failure"),
              use_ipv6?"IPv6":"IPv4"));

    set_server_flag(&test_cfg, use_ipv6, PJ_TURN_TP_TCP);

    rc = create_test_session(stun_cfg, &test_cfg, &sess);
    if (rc != 0)
        return rc;

    sess->test_srv->turn_respond_connect = PJ_TRUE;
    sess->test_srv->turn_accept_conn_bind = accept_bind;
    sess->test_srv->turn_stale_conn_bind = stale_nonce;
    sess->destroy_on_conn_status = accept_bind;

    /* Wait until state is READY */
    pj_bzero(&info, sizeof(info));
    pj_gettimeofday(&tstart);
    while (sess->turn_sock) {
        pj_time_val now;

        poll_events(stun_cfg, 10, PJ_FALSE);
        if (sess->turn_sock == NULL)
            break;

        if (pj_turn_sock_get_info(sess->turn_sock, &info) != PJ_SUCCESS)
            break;

        if (info.state >= PJ_TURN_STATE_READY)
            break;

        pj_gettimeofday(&now);
        if (now.sec - tstart.sec > TIMEOUT)
            break;
    }

    if (info.state != PJ_TURN_STATE_READY) {
        PJ_LOG(3,("", "    error: state is not READY"));
        destroy_session(sess);
        return -300;
    }

    pj_sockaddr_init(GET_AF(use_ipv6), &peer_addr, NULL, 1234);
    if (use_ipv6)
        peer_addr.ipv6.sin6_addr.s6_addr[15] = 1;
    else
        peer_addr.ipv4.sin_addr.s_addr = pj_htonl(0x7f000001);

    rc = pj_turn_sock_connect(sess->turn_sock, &peer_addr,
                              pj_sockaddr_get_len(&peer_addr));
    if (rc != PJ_SUCCESS) {
        PJ_LOG(3,("", "    error: unable to connect to peer"));
        destroy_session(sess);
        return -310;
    }

    /* The caller may reuse its peer address once connect returns */
    pj_sockaddr_cp(&connect_addr, &peer_addr);
    pj_sockaddr_set_port(&peer_addr, 4321);

    /* Connect succeeds, then the server answers the data connection's
     * ConnectionBind.
     */
    pj_gettimeofday(&tstart);
    while (sess->result.conn_status_cnt == 0) {
        pj_time_val now;

        if (pj_turn_sock_has_dataconn(sess->turn_sock, &connect_addr)) {
            destroy_session(sess);
            return -315;
        }
        poll_events(stun_cfg, 10, PJ_TRUE);

        pj_gettimeofday(&now);
        if (now.sec - tstart.sec > 5)
            break;
    }

    if (sess->result.conn_status_cnt != 1 ||
        sess->result.conn_ready != accept_bind ||
        (sess->result.last_conn_status == PJ_SUCCESS) != accept_bind)
    {
        PJ_LOG(3,("", "    error: expecting ConnectionBind %s, got %d "
                  "status report(s), last status %d",
                  accept_bind?"success":"failure",
                  sess->result.conn_status_cnt,
                  sess->result.last_conn_status));
        destroy_session(sess);
        return -320;
    }

    if (pj_sockaddr_cmp(&sess->result.last_conn_peer, &connect_addr) != 0) {
        char addr1[PJ_INET6_ADDRSTRLEN+10], addr2[PJ_INET6_ADDRSTRLEN+10];

        PJ_LOG(3,("", "    error: connection status for peer %s, "
                  "expecting %s",
                  pj_sockaddr_print(&sess->result.last_conn_peer, addr1,
                                    sizeof(addr1), 3),
                  pj_sockaddr_print(&connect_addr, addr2, sizeof(addr2), 3)));
        destroy_session(sess);
        return -325;
    }

    if (stale_nonce &&
        (sess->test_srv->turn_stat.rx_conn_bind_cnt != 2 ||
         sess->result.last_conn_id != 1))
    {
        PJ_LOG(3,("", "    error: expecting a retried ConnectionBind for "
                  "connection 1, got %u request(s), connection %u",
                  sess->test_srv->turn_stat.rx_conn_bind_cnt,
                  sess->result.last_conn_id));
        destroy_session(sess);
        return -330;
    }

    /* Wait for the graceful deallocation before releasing the session */
    if (!sess->destroy_called) {
        sess->destroy_called = PJ_TRUE;
        pj_turn_sock_destroy(sess->turn_sock);
    }
    pj_gettimeofday(&tstart);
    while (sess->turn_sock) {
        pj_time_val now;

        poll_events(stun_cfg, 10, PJ_FALSE);

        pj_gettimeofday(&now);
        if (now.sec - tstart.sec > TIMEOUT)
            break;
    }

    destroy_session(sess);
    poll_events(stun_cfg, 500, PJ_FALSE);
    return 0;
}


/////////////////////////////////////////////////////////////////////

int turn_sock_test(void *p)
{
    unsigned n = (int)(intptr_t)p;
    app_sess_t app_sess;
    pj_turn_tp_type tp_type = PJ_TURN_TP_UDP;
    int i, rc = 0;

    if ((n == 2) && !USE_TLS)
        return 0;

    switch (n) {
    case 0:
        tp_type = PJ_TURN_TP_UDP;
        break;
    case 1:
        tp_type = PJ_TURN_TP_TCP;
        break;
    case 2:
        tp_type = PJ_TURN_TP_TLS;
        break;
    default:
        PJ_TEST_LTE(n, 2, NULL, return -1);
    }

    rc = create_stun_config(&app_sess);
    if (rc != PJ_SUCCESS) {
        return -2;
    }

    rc = state_progression_test(&app_sess.stun_cfg, USE_IPV6, tp_type);
    if (rc != 0) 
        goto on_return;

    rc = payload_send_test(&app_sess.stun_cfg, tp_type);
    if (rc != 0)
        goto on_return;

    if (n == 0) {
        rc = legacy_callback_test(&app_sess.stun_cfg);
        if (rc != 0)
            goto on_return;
    }

#if USE_TLS && (PJ_SSL_SOCK_IMP != PJ_SSL_SOCK_IMP_SCHANNEL)
    if (tp_type == PJ_TURN_TP_TLS) {
        rc = tls_verify_server_test(&app_sess.stun_cfg);
        if (rc != 0)
            goto on_return;
    }
#endif

    for (i=0; i<=1; ++i) {
        int j;
        for (j=0; j<=1; ++j) {
            rc = destroy_test(&app_sess.stun_cfg, i, j, USE_IPV6, tp_type);
            if (rc != 0)
                goto on_return;
        }
    }

    /* Only stream transports can deliver more than one packet in a read */
    if (tp_type != PJ_TURN_TP_UDP) {
        rc = dealloc_multi_pkt_test(&app_sess.stun_cfg, USE_IPV6, tp_type);
        if (rc != 0)
            goto on_return;

        for (i=0; i<=1; ++i) {
            rc = destroy_in_rx_data_test(&app_sess.stun_cfg, USE_IPV6,
                                         tp_type, i);
            if (rc != 0)
                goto on_return;
        }
    }

    /* TCP peer connections (RFC 6062) need TCP to the server */
    if (tp_type == PJ_TURN_TP_TCP) {
        rc = conn_bind_test(&app_sess.stun_cfg, USE_IPV6, PJ_FALSE,
                            PJ_FALSE);
        if (rc != 0)
            goto on_return;

        rc = conn_bind_test(&app_sess.stun_cfg, USE_IPV6, PJ_TRUE, PJ_FALSE);
        if (rc != 0)
            goto on_return;

        rc = conn_bind_test(&app_sess.stun_cfg, USE_IPV6, PJ_FALSE, PJ_TRUE);
        if (rc != 0)
            goto on_return;
    }

on_return:
    destroy_stun_config(&app_sess);
    return rc;
}

