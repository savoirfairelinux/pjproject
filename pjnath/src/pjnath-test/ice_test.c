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
#include "../pjnath/ice_tcp.h"
#include "server.h"

enum
{
    NO  = 0,
    YES = 1,
    SRV = 3,
};

#define NODELAY         0xFFFFFFFF
#define SRV_DOMAIN      "pjsip.lab.domain"
#define MAX_THREADS     16

#define STUN_RANDOM_PORT 43478
#define TURN_RANDOM_PORT 43479

#define THIS_FILE       "ice_test.c"
#define INDENT          "    "

/* Client flags */
enum
{
    WRONG_TURN  = 1,
    DEL_ON_ERR  = 2,
    CLIENT_IPV4 = 4,
    CLIENT_IPV6 = 8
};

/* Test results */
struct test_result
{
    pj_status_t start_status;   /* start ice successful?        */      
    pj_status_t init_status;    /* init successful?             */
    pj_status_t nego_status;    /* negotiation successful?      */
    unsigned    rx_cnt[4];      /* Number of data received      */
};

/*  Role    comp#   host?   stun?   turn?   flag?  ans_del snd_del des_del */
/* Test session configuration */
struct test_cfg
{
    pj_ice_sess_role role;      /* Role.                        */
    unsigned    comp_cnt;       /* Component count              */
    unsigned    enable_host;    /* Enable host candidates       */
    unsigned    enable_stun;    /* Enable srflx candidates      */
    unsigned    enable_turn;    /* Enable turn candidates       */
    unsigned    client_flag;    /* Client flags                 */

    unsigned    answer_delay;   /* Delay before sending SDP     */
    unsigned    send_delay;     /* unused */
    unsigned    destroy_delay;  /* unused */

    struct test_result expected;/* Expected result              */

    pj_bool_t   nom_regular;    /* Use regular nomination?      */
    pj_ice_sess_trickle trickle;    /* Trickle ICE mode         */
};

/* ICE endpoint state */
struct ice_ept
{
    struct test_cfg      cfg;   /* Configuratino.               */
    pj_ice_strans       *ice;   /* ICE stream transport         */
    struct test_result   result;/* Test result.                 */

    pj_str_t             ufrag; /* username fragment.           */
    pj_str_t             pass;  /* password                     */

    /* Trickle ICE */
    pj_bool_t            last_cand; /* Got last candidate?      */
    unsigned             tx_count;
    unsigned             cancelled;
    pj_bool_t            tx_error;
};

/* Session param */
struct sess_param
{
    unsigned             worker_cnt;
    unsigned             worker_timeout;
    pj_bool_t            worker_quit;

    pj_bool_t            destroy_after_create;
    pj_bool_t            destroy_after_one_done;
};

/* The test session */
struct test_sess
{
    pj_pool_t           *pool;
    pj_stun_config      *stun_cfg;
    pj_dns_resolver     *resolver;

    struct sess_param   *param;

    test_server         *server1;   /* Test server for IPv4.    */
    test_server         *server2;   /* Test server for IPv6.    */

    pj_thread_t         *worker_threads[MAX_THREADS];

    unsigned             server_flag;
    struct ice_ept       caller;
    struct ice_ept       callee;
};


static void ice_on_rx_data(pj_ice_strans *ice_st,
                           unsigned comp_id,
                           void *pkt, pj_size_t size,
                           const pj_sockaddr_t *src_addr,
                           unsigned src_addr_len);
static void ice_on_ice_complete(pj_ice_strans *ice_st,
                                pj_ice_strans_op op,
                                pj_status_t status);
static void ice_on_new_candidate(pj_ice_strans *ice_st,
                                 const pj_ice_sess_cand *cand,
                                 pj_bool_t last);

static void destroy_sess(struct test_sess *sess, unsigned wait_msec);

#if USE_IPV6

static pj_bool_t enable_ipv6_test()
{
    pj_sockaddr addr;
    pj_bool_t retval = PJ_TRUE;
    if (pj_gethostip(pj_AF_INET6(), &addr) == PJ_SUCCESS) {
        const pj_in6_addr *a = &addr.ipv6.sin6_addr;
        if (a->s6_addr[0] == 0xFE && (a->s6_addr[1] & 0xC0) == 0x80) {
            retval = PJ_FALSE;
            PJ_LOG(3,(THIS_FILE, INDENT "Skipping IPv6 test due to link-local "
                     "address"));
        }
    } else {
        retval = PJ_FALSE;
        PJ_LOG(3,(THIS_FILE, INDENT "Skipping IPv6 test due to fail getting "
                 "IPv6 address"));
    }
    return retval;
}

#endif

static void set_stun_turn_cfg(struct ice_ept *ept, 
                              pj_ice_strans_cfg *ice_cfg, 
                              char *serverip,
                              pj_uint16_t stun_server_port,
                              pj_uint16_t turn_server_port,
                              pj_bool_t use_ipv6) 
{        
    if (ept->cfg.enable_stun & YES) {
        unsigned stun_idx = ice_cfg->stun_tp_cnt++;
        pj_ice_strans_stun_cfg_default(&ice_cfg->stun_tp[stun_idx]);

        if ((ept->cfg.enable_stun & SRV) == SRV) {
            ice_cfg->stun_tp[stun_idx].server = pj_str(SRV_DOMAIN);
        } else {
            ice_cfg->stun_tp[stun_idx].server = pj_str(serverip);
        }
        ice_cfg->stun_tp[stun_idx].port = stun_server_port;

        ice_cfg->stun_tp[stun_idx].af = GET_AF(use_ipv6);
    }
    ice_cfg->stun.af = GET_AF(use_ipv6);
    if (ept->cfg.enable_host == 0) {    
        ice_cfg->stun.max_host_cands = 0;
    } else {
        //ice_cfg.stun.no_host_cands = PJ_FALSE;        
        ice_cfg->stun.loop_addr = PJ_TRUE;
    }

    if (ept->cfg.enable_turn & YES) {
        unsigned turn_idx = ice_cfg->turn_tp_cnt++;     
        pj_ice_strans_turn_cfg_default(&ice_cfg->turn_tp[turn_idx]);

        if ((ept->cfg.enable_turn & SRV) == SRV) {
            ice_cfg->turn_tp[turn_idx].server = pj_str(SRV_DOMAIN);
        } else {
            ice_cfg->turn_tp[turn_idx].server = pj_str(serverip);
        }
        ice_cfg->turn_tp[turn_idx].port = turn_server_port;
        ice_cfg->turn_tp[turn_idx].conn_type = PJ_TURN_TP_UDP;
        ice_cfg->turn_tp[turn_idx].auth_cred.type = PJ_STUN_AUTH_CRED_STATIC;
        ice_cfg->turn_tp[turn_idx].auth_cred.data.static_cred.realm =
            pj_str(SRV_DOMAIN);
        if (ept->cfg.client_flag & WRONG_TURN)
            ice_cfg->turn_tp[turn_idx].auth_cred.data.static_cred.username =
            pj_str("xxx");
        else
            ice_cfg->turn_tp[turn_idx].auth_cred.data.static_cred.username =
            pj_str(TURN_USERNAME);

        ice_cfg->turn_tp[turn_idx].auth_cred.data.static_cred.data_type =
            PJ_STUN_PASSWD_PLAIN;
        ice_cfg->turn_tp[turn_idx].auth_cred.data.static_cred.data =
            pj_str(TURN_PASSWD);
        
        ice_cfg->turn_tp[turn_idx].af = GET_AF(use_ipv6);
    }    
}

/* Create ICE stream transport */
static int create_ice_strans(struct test_sess *test_sess,
                             struct ice_ept *ept,                            
                             pj_ice_strans **p_ice)
{
    pj_ice_strans *ice;
    pj_ice_strans_cb ice_cb;
    pj_ice_strans_cfg ice_cfg;
    pj_sockaddr hostip;
    char serveripv4[PJ_INET6_ADDRSTRLEN];
    char serveripv6[PJ_INET6_ADDRSTRLEN];
    unsigned flag = (ept->cfg.client_flag)?ept->cfg.client_flag:CLIENT_IPV4;

    PJ_TEST_SUCCESS(pj_gethostip(pj_AF_INET(), &hostip), NULL, return -1030);

    pj_sockaddr_print(&hostip, serveripv4, sizeof(serveripv4), 0);

    if (flag & CLIENT_IPV6) {
        PJ_TEST_SUCCESS(pj_gethostip(pj_AF_INET6(), &hostip),
                        NULL, return -1031);

        pj_sockaddr_print(&hostip, serveripv6, sizeof(serveripv6), 0);
    }

    /* Init callback structure */
    pj_bzero(&ice_cb, sizeof(ice_cb));
    ice_cb.on_rx_data = &ice_on_rx_data;
    ice_cb.on_ice_complete = &ice_on_ice_complete;
    ice_cb.on_new_candidate = &ice_on_new_candidate;

    /* Init ICE stream transport configuration structure */
    pj_ice_strans_cfg_default(&ice_cfg);
    ice_cfg.opt.trickle = ept->cfg.trickle;
    pj_memcpy(&ice_cfg.stun_cfg, test_sess->stun_cfg, sizeof(pj_stun_config));
    if ((ept->cfg.enable_stun & SRV)==SRV || (ept->cfg.enable_turn & SRV)==SRV)
        ice_cfg.resolver = test_sess->resolver;

    /* Assertion in pj_stun_sock_start() if default_port is zero*/
#define OR(val1,val2)   (val1? val1 : val2)

    if (flag & CLIENT_IPV4) {
        set_stun_turn_cfg(ept, &ice_cfg, serveripv4,
                          OR(test_sess->server1->stun_server_port, STUN_RANDOM_PORT),
                          OR(test_sess->server1->turn_server_port, TURN_RANDOM_PORT),
                          PJ_FALSE);
    }

    if (flag & CLIENT_IPV6) {
        set_stun_turn_cfg(ept, &ice_cfg, serveripv6,
                          OR(test_sess->server2->stun_server_port, STUN_RANDOM_PORT),
                          OR(test_sess->server2->turn_server_port, TURN_RANDOM_PORT),
                          PJ_TRUE);
    }
#undef OR

    /* Create ICE stream transport */
    PJ_TEST_SUCCESS(pj_ice_strans_create(NULL, &ice_cfg, ept->cfg.comp_cnt,
                                         (void*)ept, &ice_cb, &ice),
                    NULL, return -1040);

    pj_create_unique_string(test_sess->pool, &ept->ufrag);
    pj_create_unique_string(test_sess->pool, &ept->pass);

    /* Looks alright */
    *p_ice = ice;
    return 0;
}

/* Create test session */
static int create_sess(pj_stun_config *stun_cfg,
                       unsigned server_flag,
                       struct test_cfg *caller_cfg,
                       struct test_cfg *callee_cfg,
                       struct sess_param *test_param,
                       struct test_sess **p_sess)
{
    pj_pool_t *pool;
    struct test_sess *sess;
    pj_str_t ns_ip;
    pj_uint16_t ns_port;
    unsigned flags;
    int rc;

    /* Create session structure */
    pool = pj_pool_create(stun_cfg->pf, "testsess", 512, 512, NULL);
    sess = PJ_POOL_ZALLOC_T(pool, struct test_sess);
    sess->pool = pool;
    sess->stun_cfg = stun_cfg;
    sess->param = test_param;

    pj_memcpy(&sess->caller.cfg, caller_cfg, sizeof(*caller_cfg));
    sess->caller.result.init_status = sess->caller.result.nego_status = PJ_EPENDING;

    pj_memcpy(&sess->callee.cfg, callee_cfg, sizeof(*callee_cfg));
    sess->callee.result.init_status = sess->callee.result.nego_status = PJ_EPENDING;

    /* Create server */
    flags = server_flag;
    if (flags & SERVER_IPV4) {
        PJ_TEST_SUCCESS(create_test_server(stun_cfg, (flags & ~SERVER_IPV6), 
                                           SRV_DOMAIN, &sess->server1),
                        NULL, { destroy_sess(sess, 500); return -10; });
    }

    if (flags & SERVER_IPV6) {
        PJ_TEST_SUCCESS(create_test_server(stun_cfg, (flags & ~SERVER_IPV4), 
                                           SRV_DOMAIN, &sess->server2),
                        NULL, { destroy_sess(sess, 500); return -11; });
    }

    if (flags & SERVER_IPV4) {
        sess->server1->turn_respond_allocate =
            sess->server1->turn_respond_refresh = PJ_TRUE;
    }

    if (flags & SERVER_IPV6) {
        sess->server2->turn_respond_allocate =
            sess->server2->turn_respond_refresh = PJ_TRUE;
    }

    /* Create resolver */
    if ((sess->callee.cfg.enable_stun & SRV)==SRV || 
        (sess->callee.cfg.enable_turn & SRV)==SRV ||
        (sess->caller.cfg.enable_stun & SRV)==SRV || 
        (sess->caller.cfg.enable_turn & SRV)==SRV) 
    {
        PJ_TEST_SUCCESS(pj_dns_resolver_create(stun_cfg->pf, NULL, 0,
                                               stun_cfg->timer_heap,
                                               stun_cfg->ioqueue,
                                               &sess->resolver),
                        NULL, { destroy_sess(sess, 500); return -20; });

        if (flags & SERVER_IPV6) {
            ns_ip = pj_str("::1");
            ns_port = sess->server2->dns_server_port;
        } else {
            ns_ip = pj_str("127.0.0.1");
            ns_port = sess->server1->dns_server_port;
        }

        PJ_TEST_SUCCESS(pj_dns_resolver_set_ns(sess->resolver, 1, &ns_ip,
                                               &ns_port),
                        NULL, { destroy_sess(sess, 500); return -21; });
    }

    /* Create caller ICE stream transport */
    rc = create_ice_strans(sess, &sess->caller, &sess->caller.ice);
    if (rc != 0) {
        destroy_sess(sess, 500);
        return rc;
    }

    /* Create callee ICE stream transport */
    rc = create_ice_strans(sess, &sess->callee, &sess->callee.ice);
    if (rc != 0) {
        destroy_sess(sess, 500);
        return rc;
    }

    *p_sess = sess;
    return 0;
}

/* Destroy test session */
static void destroy_sess(struct test_sess *sess, unsigned wait_msec)
{
    unsigned i;

    if (sess->caller.ice) {
        pj_ice_strans_destroy(sess->caller.ice);
        sess->caller.ice = NULL;
    }

    if (sess->callee.ice) {
        pj_ice_strans_destroy(sess->callee.ice);
        sess->callee.ice = NULL;
    }

    sess->param->worker_quit = PJ_TRUE;
    for (i=0; i<sess->param->worker_cnt; ++i) {
        if (sess->worker_threads[i])
            pj_thread_join(sess->worker_threads[i]);
    }

    poll_events(sess->stun_cfg, wait_msec, PJ_FALSE);

    if (sess->resolver) {
        pj_dns_resolver_destroy(sess->resolver, PJ_FALSE);
        sess->resolver = NULL;
    }

    if (sess->server1) {
        destroy_test_server(sess->server1);
        sess->server1 = NULL;
    }

    if (sess->server2) {
        destroy_test_server(sess->server2);
        sess->server2 = NULL;
    }

    pj_pool_safe_release(&sess->pool);
}

/* UDP must still work after init_ice(), before there is a valid pair. */
int ice_default_send_test(void)
{
    app_sess_t app;
    pj_ice_strans_cfg cfg;
    pj_ice_strans_cb cb;
    struct ice_ept ept;
    pj_ice_sess_cand def;
    pj_str_t loop = pj_str((char*)"127.0.0.1");
    pj_status_t status;
    unsigned i;
    int rc = 0;

    if (create_stun_config(&app) != PJ_SUCCESS)
        return -10;
    pj_bzero(&ept, sizeof(ept));
    pj_bzero(&cb, sizeof(cb));
    cb.on_rx_data = &ice_on_rx_data;
    pj_ice_strans_cfg_default(&cfg);
    cfg.stun_cfg = app.stun_cfg;
    cfg.stun.loop_addr = PJ_TRUE;
    cfg.opt.check_src_addr = PJ_FALSE;
    if (pj_sockaddr_init(pj_AF_INET(), &cfg.stun.cfg.bound_addr, &loop, 0) ||
        pj_ice_strans_create("early", &cfg, 1, &ept, &cb, &ept.ice) ||
        pj_ice_strans_init_ice(ept.ice, PJ_ICE_SESS_ROLE_CONTROLLING,
                               NULL, NULL) ||
        pj_ice_strans_get_def_cand(ept.ice, 1, &def))
    {
        rc = -11; goto done;
    }
    status = pj_ice_strans_sendto2(ept.ice, 1, "media", 5, &def.addr,
                                   pj_sockaddr_get_len(&def.addr));
    if (status != PJ_SUCCESS && status != PJ_EPENDING) {
        rc = -12; goto done;
    }
    for (i=0; i<100 && !ept.result.rx_cnt[1]; ++i)
        poll_events(&app.stun_cfg, 20, PJ_FALSE);
    if (ept.result.rx_cnt[1] != 1)
        rc = -13;
done:
    if (ept.ice)
        pj_ice_strans_destroy(ept.ice);
    destroy_stun_config(&app);
    return rc;
}

#if PJ_HAS_TCP
static int relay_transport_test(pj_stun_config *stun_cfg, pj_bool_t tcp)
{
    test_server *server = NULL;
    struct ice_ept ept;
    pj_ice_strans_cfg cfg;
    pj_ice_strans_cb cb;
    pj_ice_sess_cand relay;
    unsigned i, count = 1;
    int rc = 0;

    if (create_test_server(stun_cfg, CREATE_TURN_SERVER | SERVER_IPV4 |
                           TURN_TCP, SRV_DOMAIN, &server))
        return -20;
    server->turn_respond_allocate = server->turn_respond_refresh = PJ_TRUE;
    pj_bzero(&ept, sizeof(ept));
    ept.cfg.enable_turn = YES;
    ept.result.init_status = PJ_EPENDING;
    pj_ice_strans_cfg_default(&cfg);
    cfg.stun_cfg = *stun_cfg;
    set_stun_turn_cfg(&ept, &cfg, "127.0.0.1", 0,
                      server->turn_server_port, PJ_FALSE);
    cfg.turn_tp[0].conn_type = PJ_TURN_TP_TCP;
    if (tcp)
        cfg.turn_tp[0].alloc_param.peer_conn_type = PJ_TURN_TP_TCP;
    pj_bzero(&cb, sizeof(cb));
    cb.on_ice_complete = &ice_on_ice_complete;
    if (pj_ice_strans_create("relay", &cfg, 1, &ept, &cb, &ept.ice)) {
        rc = -21; goto done;
    }
    for (i=0; i<250 && ept.result.init_status == PJ_EPENDING; ++i)
        poll_events(stun_cfg, 20, PJ_FALSE);
    if (ept.result.init_status ||
        pj_ice_strans_init_ice(ept.ice, PJ_ICE_SESS_ROLE_CONTROLLED,
                               NULL, NULL) ||
        pj_ice_strans_enum_cands(ept.ice, 1, &count, &relay) || count != 1 ||
        relay.type != PJ_ICE_CAND_TYPE_RELAYED ||
        relay.transport != (tcp ? PJ_CAND_TCP_PASSIVE : PJ_CAND_UDP))
    {
        rc = -22;
    }
done:
    if (ept.ice)
        pj_ice_strans_destroy(ept.ice);
    for (i=0; i<100 && !server->turn_stat.rx_refresh_cnt; ++i)
        poll_events(stun_cfg, 20, PJ_FALSE);
    destroy_test_server(server);
    return rc;
}

int ice_turn_transport_test(void)
{
    app_sess_t app;
    int rc;

    if (create_stun_config(&app) != PJ_SUCCESS)
        return -10;
    rc = relay_transport_test(&app.stun_cfg, PJ_FALSE);
    if (!rc)
        rc = relay_transport_test(&app.stun_cfg, PJ_TRUE);
    destroy_stun_config(&app);
    return rc;
}

static void restart_on_sent(pj_ice_strans *ice, pj_ssize_t sent)
{
    struct ice_ept *ep = pj_ice_strans_get_user_data(ice);
    if (sent == 4) {
        ++ep->tx_count;
    } else if (sent == -PJ_ECANCELLED &&
               pj_ice_strans_get_state(ice) == PJ_ICE_STRANS_STATE_INIT)
    {
        ++ep->cancelled;
    } else {
        ep->tx_error = PJ_TRUE;
    }
}

int ice_tcp_restart_test(void)
{
    app_sess_t app;
    pj_ice_strans_cfg cfg;
    pj_ice_strans_cb cb;
    struct ice_ept ep[2];
    pj_ice_sess_cand remote[2];
    pj_str_t loop = pj_str((char*)"127.0.0.1");
    unsigned i, round;
    unsigned pending[2] = {0, 0};
    int rc = 0;

    if (create_stun_config(&app) != PJ_SUCCESS)
        return -10;
    pj_bzero(ep, sizeof(ep));
    pj_bzero(&cb, sizeof(cb));
    cb.on_rx_data = &ice_on_rx_data;
    cb.on_ice_complete = &ice_on_ice_complete;
    cb.on_data_sent = &restart_on_sent;
    pj_ice_strans_cfg_default(&cfg);
    cfg.stun_cfg = app.stun_cfg;
    cfg.stun.loop_addr = PJ_TRUE;
    cfg.stun.conn_type = PJ_STUN_TP_TCP;
    cfg.opt.aggressive = PJ_FALSE;
    cfg.opt.check_src_addr = PJ_TRUE;
    cfg.opt.trickle = PJ_ICE_SESS_TRICKLE_FULL;
    cfg.opt.nominated_check_delay = 0;
    if (pj_sockaddr_init(pj_AF_INET(), &cfg.stun.cfg.bound_addr, &loop, 0)) {
        rc = -11; goto done;
    }
    for (i=0; i<2; ++i) {
        if (i == 1)
            cfg.num_send_buf = 0;
        if (pj_ice_strans_create("restart", &cfg, 1, &ep[i], &cb, &ep[i].ice)) {
            rc = -12; goto done;
        }
    }
    for (round=0; round<2; ++round) {
        for (i=0; i<2; ++i) {
            pj_ice_sess_cand c[2];
            unsigned j, cnt = PJ_ARRAY_SIZE(c);
            pj_ice_cand_transport type = i ? PJ_CAND_TCP_PASSIVE :
                                             PJ_CAND_TCP_ACTIVE;
            ep[i].result.nego_status = PJ_EPENDING;
            if (pj_ice_strans_init_ice(ep[i].ice, i ?
                    PJ_ICE_SESS_ROLE_CONTROLLED : PJ_ICE_SESS_ROLE_CONTROLLING,
                    NULL, NULL) ||
                pj_ice_strans_get_ufrag_pwd(ep[i].ice, &ep[i].ufrag,
                                             &ep[i].pass, NULL, NULL) ||
                pj_ice_strans_enum_cands(ep[i].ice, 1, &cnt, c))
            {
                rc = -13; goto done;
            }
            for (j=0; j<cnt && c[j].transport != type; ++j)
                ;
            if (j == cnt) {
                rc = -14; goto done;
            }
            remote[i] = c[j];
        }
        for (i=0; i<2; ++i) {
            struct ice_ept *other = &ep[1-i];

            if (!round && i == 1) {
                unsigned j;
                pj_status_t status;

                /* The controlling peer can send on its nominated TCP
                 * stream before the other peer receives the answer. */
                for (j=0; j<150 && ep[0].result.nego_status == PJ_EPENDING;
                     ++j)
                {
                    poll_events(&app.stun_cfg, 20, PJ_FALSE);
                }
                if (ep[0].result.nego_status != PJ_SUCCESS) {
                    rc = -24; goto done;
                }
                status = pj_ice_strans_sendto2(ep[0].ice, 1, "early", 5,
                                   &remote[1].addr,
                                   pj_sockaddr_get_len(&remote[1].addr));
                if (status != PJ_SUCCESS && status != PJ_EPENDING) {
                    rc = -25; goto done;
                }
                if (status == PJ_EPENDING)
                    ++pending[0];
                for (j=0; j<50 && !ep[1].result.rx_cnt[1]; ++j)
                    poll_events(&app.stun_cfg, 20, PJ_FALSE);
                if (ep[1].result.rx_cnt[1] != 1) {
                    rc = -26; goto done;
                }
                ep[1].result.rx_cnt[1] = 0;
            }

            /* End gathering explicitly on the first call. On restart,
             * trickle the only candidate after starting with an empty list.
             */
            if (pj_ice_strans_start_ice(ep[i].ice, &other->ufrag, &other->pass,
                                        !round, &remote[1-i]) ||
                pj_ice_strans_update_check_list(ep[i].ice, &other->ufrag,
                                                &other->pass, round,
                                                &remote[1-i], !round))
            {
                rc = -15; goto done;
            }
        }
        for (i=0; i<500 && (ep[0].result.nego_status == PJ_EPENDING ||
                            ep[1].result.nego_status == PJ_EPENDING); ++i)
            poll_events(&app.stun_cfg, 20, PJ_FALSE);
        if (ep[0].result.nego_status || ep[1].result.nego_status) {
            rc = -16; goto done;
        }
        for (i=0; i<2; ++i) {
            pj_status_t status = pj_ice_strans_sendto2(ep[i].ice, 1, "data", 4,
                                      &remote[1-i].addr,
                                      pj_sockaddr_get_len(&remote[1-i].addr));
            if (status != PJ_SUCCESS && status != PJ_EPENDING) {
                rc = -17; goto done;
            }
            if (status == PJ_EPENDING)
                ++pending[i];
        }
        for (i=0; i<100 && (ep[0].result.rx_cnt[1] <= round ||
                            ep[1].result.rx_cnt[1] <= round ||
                            ep[0].tx_count < pending[0] ||
                            ep[1].tx_count < pending[1]); ++i)
            poll_events(&app.stun_cfg, 20, PJ_FALSE);
#if !PJ_IOQUEUE_FAST_TRACK
        /* Stop with one frame on the wire and one still in the ICE queue. */
        for (i=0; i<2; ++i) {
            if (pj_ice_strans_sendto2(ep[0].ice, 1, "stop", 4,
                                      &remote[1].addr,
                                      pj_sockaddr_get_len(&remote[1].addr))
                != PJ_EPENDING)
            {
                rc = -19; goto done;
            }
        }
#endif
        for (i=0; i<2; ++i) {
            if (ep[i].result.rx_cnt[1] != round+1 ||
                ep[i].tx_count != pending[i] ||
                pj_ice_strans_stop_ice(ep[i].ice) || ep[i].tx_error)
            {
                rc = -18; goto done;
            }
        }
#if !PJ_IOQUEUE_FAST_TRACK
        if (ep[0].cancelled != 2*(round+1)) {
            rc = -20; goto done;
        }
#endif
        if (pj_timer_heap_count(app.stun_cfg.timer_heap) != 0) {
            rc = -23; goto done;
        }
    }
done:
    for (i=0; i<2; ++i) {
        if (ep[i].ice)
            pj_ice_strans_destroy(ep[i].ice);
    }
    destroy_stun_config(&app);
    return rc;
}
#endif

#if !PJ_IOQUEUE_FAST_TRACK
struct send_queue_test
{
    pj_bool_t   init_done;
    pj_status_t init_status;
    unsigned    sent_cnt;
    unsigned    cancelled_cnt;
    unsigned    connected;
};

static void queue_test_on_complete(pj_ice_strans *ice_st,
                                   pj_ice_strans_op op,
                                   pj_status_t status)
{
    struct send_queue_test *test =
        (struct send_queue_test *)pj_ice_strans_get_user_data(ice_st);

    if (op == PJ_ICE_STRANS_OP_INIT) {
        test->init_done = PJ_TRUE;
        test->init_status = status;
    }
}

static void queue_test_on_data_sent(pj_ice_strans *ice_st, pj_ssize_t sent)
{
    struct send_queue_test *test =
        (struct send_queue_test *)pj_ice_strans_get_user_data(ice_st);

    if (sent > 0)
        ++test->sent_cnt;
    else if (sent == -PJ_ECANCELLED &&
             pj_ice_strans_get_running_comp_cnt(ice_st) == 1)
        ++test->cancelled_cnt;
}

static void queue_test_on_rx_data(pj_ice_strans *ice_st, unsigned comp_id,
                                  void *pkt, pj_size_t size,
                                  const pj_sockaddr_t *src, unsigned addr_len)
{
    struct send_queue_test *test = pj_ice_strans_get_user_data(ice_st);
    PJ_UNUSED_ARG(pkt);
    PJ_UNUSED_ARG(size);
    PJ_UNUSED_ARG(src);
    PJ_UNUSED_ARG(addr_len);
    test->connected |= 1u << (comp_id-1);
}

static int send_queue_test_run(pj_stun_tp_type tp)
{
    app_sess_t app_sess;
    struct send_queue_test test;
    pj_ice_strans_cfg cfg;
    pj_ice_strans_cb cb;
    pj_ice_strans *ice = NULL;
    pj_sockaddr dst, rtcp_dst;
    pj_str_t dst_ip = pj_str((char *)"127.0.0.1");
    char small[32] = "first packet";
    char large[128] = "retried packet";
    pj_sock_t receiver = PJ_INVALID_SOCKET;
    pj_sock_t rtcp = PJ_INVALID_SOCKET;
    int addr_len = sizeof(dst);
    pj_time_val deadline;
    pj_status_t status;
    int rc = 0;

    pj_bzero(&test, sizeof(test));
    status = create_stun_config(&app_sess);
    if (status != PJ_SUCCESS)
        return -910;

    pj_ice_strans_cfg_default(&cfg);
    pj_memcpy(&cfg.stun_cfg, &app_sess.stun_cfg, sizeof(pj_stun_config));
    cfg.stun_tp_cnt = 1;
    pj_ice_strans_stun_cfg_default(&cfg.stun_tp[0]);
    cfg.stun_tp[0].af = pj_AF_INET();
    cfg.stun_tp[0].conn_type = tp;
    cfg.stun_tp[0].loop_addr = PJ_TRUE;
    if (pj_sockaddr_init(pj_AF_INET(), &cfg.stun_tp[0].cfg.bound_addr,
                         &dst_ip, 0))
    {
        rc = -922;
        goto on_return;
    }
    cfg.num_send_buf = 4;
    cfg.send_buf_size = sizeof(small);

    pj_bzero(&cb, sizeof(cb));
    cb.on_ice_complete = &queue_test_on_complete;
    cb.on_data_sent = &queue_test_on_data_sent;
    cb.on_rx_data = &queue_test_on_rx_data;
    status = pj_ice_strans_create("queue", &cfg, 2, &test, &cb, &ice);
    if (status != PJ_SUCCESS) {
        rc = -911;
        goto on_return;
    }

    pj_gettimeofday(&deadline);
    deadline.sec += 10;
    while (!test.init_done) {
        pj_time_val now;

        poll_events(&app_sess.stun_cfg, 10, PJ_FALSE);
        pj_gettimeofday(&now);
        if (now.sec > deadline.sec) {
            rc = -912;
            goto on_return;
        }
    }
    if (test.init_status != PJ_SUCCESS) {
        rc = -913;
        goto on_return;
    }

    if (tp == PJ_STUN_TP_UDP) {
        dst = cfg.stun_tp[0].cfg.bound_addr;
        if (pj_sock_socket(pj_AF_INET(), pj_SOCK_DGRAM(), 0, &receiver) ||
            pj_sock_bind(receiver, &dst, pj_sockaddr_get_len(&dst)) ||
            pj_sock_getsockname(receiver, &dst, &addr_len)) {
            rc = -914;
            goto on_return;
        }
        rtcp_dst = dst;
#if PJ_HAS_TCP
    } else {
        unsigned i;
        /* Receive a frame on each passive socket before queueing writes. */
        for (i=0; i<2; ++i) {
            pj_ice_sess_cand cand;
            pj_sock_t *fd = i ? &rtcp : &receiver;
            pj_ssize_t len = 3;
            addr_len = sizeof(dst);
            if (pj_ice_strans_get_def_cand(ice, i+1, &cand) ||
                pj_sock_socket(pj_AF_INET(), pj_SOCK_STREAM(), 0, fd) ||
                pj_sock_connect(*fd, &cand.addr,
                                pj_sockaddr_get_len(&cand.addr)) ||
                pj_sock_getsockname(*fd, i ? &rtcp_dst : &dst, &addr_len) ||
                pj_sock_send(*fd, "\0\1x", &len, 0) || len != 3)
            {
                rc = -923;
                goto on_return;
            }
        }
        for (i=0; i<100 && test.connected != 3; ++i)
            poll_events(&app_sess.stun_cfg, 20, PJ_FALSE);
        if (test.connected != 3) {
            rc = -924;
            goto on_return;
        }
#endif
    }
    status = pj_ice_strans_sendto2(ice, 1, small, sizeof(small),
                                   &dst, pj_sockaddr_get_len(&dst));
    if (status != PJ_EPENDING) {
        rc = -914;
        goto on_return;
    }

    status = pj_ice_strans_sendto2(ice, 1, large, sizeof(large),
                                   &dst, pj_sockaddr_get_len(&dst));
    if (status != PJ_EBUSY) {
        PJ_LOG(1,(THIS_FILE, "expected PJ_EBUSY, got %d (sent=%u)",
                  status, test.sent_cnt));
        rc = -915;
        goto on_return;
    }

    pj_gettimeofday(&deadline);
    deadline.sec += 5;
    while (test.sent_cnt == 0) {
        pj_time_val now;
        poll_events(&app_sess.stun_cfg, 10, PJ_FALSE);
        pj_gettimeofday(&now);
        if (PJ_TIME_VAL_GTE(now, deadline)) {
            rc = -916;
            goto on_return;
        }
    }

    status = pj_ice_strans_sendto2(ice, 1, large, sizeof(large),
                                   &dst, pj_sockaddr_get_len(&dst));
    if (status != PJ_EPENDING) {
        rc = -917;
        goto on_return;
    }
    poll_events(&app_sess.stun_cfg, 100, PJ_FALSE);
    if (test.sent_cnt != 2) {
        rc = -918;
        goto on_return;
    }

    /* Removing RTCP must cancel both its in-flight and queued writes
     * without blocking the intervening and trailing RTP writes.
     */
    {
        unsigned i;
        for (i=0; i<4; ++i) {
            pj_sockaddr *peer = i%2 ? &dst : &rtcp_dst;
            status = pj_ice_strans_sendto2(ice, 2-(i%2), small, sizeof(small),
                                           peer, pj_sockaddr_get_len(peer));
            if (status != PJ_EPENDING) {
                rc = -919;
                goto on_return;
            }
        }
        if (pj_ice_strans_update_comp_cnt(ice, 1) != PJ_SUCCESS) {
            rc = -920;
            goto on_return;
        }
        for (i=0; i<100 && test.sent_cnt < 4; ++i)
            poll_events(&app_sess.stun_cfg, 20, PJ_FALSE);
        if (test.sent_cnt != 4 || test.cancelled_cnt != 2)
            rc = -921;
    }

on_return:
    if (ice)
        pj_ice_strans_destroy(ice);
    if (receiver != PJ_INVALID_SOCKET)
        pj_sock_close(receiver);
    if (rtcp != PJ_INVALID_SOCKET)
        pj_sock_close(rtcp);
    destroy_stun_config(&app_sess);
    return rc;
}

int ice_send_queue_test(void)
{
    int rc = send_queue_test_run(PJ_STUN_TP_UDP);
#if PJ_HAS_TCP
    if (!rc)
        rc = send_queue_test_run(PJ_STUN_TP_TCP);
#endif
    return rc;
}
#endif

static void ice_on_rx_data(pj_ice_strans *ice_st,
                           unsigned comp_id,
                           void *pkt, pj_size_t size,
                           const pj_sockaddr_t *src_addr,
                           unsigned src_addr_len)
{
    struct ice_ept *ept;

    PJ_UNUSED_ARG(pkt);
    PJ_UNUSED_ARG(size);
    PJ_UNUSED_ARG(src_addr);
    PJ_UNUSED_ARG(src_addr_len);

    ept = (struct ice_ept*) pj_ice_strans_get_user_data(ice_st);
    ept->result.rx_cnt[comp_id]++;
}


static void ice_on_ice_complete(pj_ice_strans *ice_st,
                                pj_ice_strans_op op,
                                pj_status_t status)
{
    struct ice_ept *ept;

    ept = (struct ice_ept*) pj_ice_strans_get_user_data(ice_st);
    if (!ept)
        return;

    switch (op) {
    case PJ_ICE_STRANS_OP_INIT:
        ept->result.init_status = status;
        if (status != PJ_SUCCESS && (ept->cfg.client_flag & DEL_ON_ERR)) {
            pj_ice_strans_destroy(ice_st);
            ept->ice = NULL;
        }
        break;
    case PJ_ICE_STRANS_OP_NEGOTIATION:
        ept->result.nego_status = status;
        break;
    case PJ_ICE_STRANS_OP_KEEP_ALIVE:
        /* keep alive failed? */
        break;
    default:
        pj_assert(!"Unknown op");
    }
}

static void ice_on_new_candidate(pj_ice_strans *ice_st,
                                 const pj_ice_sess_cand *cand,
                                 pj_bool_t last)
{
    struct ice_ept *ept;
    char buf1[PJ_INET6_ADDRSTRLEN+10];
    char buf2[PJ_INET6_ADDRSTRLEN+10];

    ept = (struct ice_ept*) pj_ice_strans_get_user_data(ice_st);
    if (!ept)
        return;

    ept->last_cand = last;

    if (cand) {
        PJ_LOG(4,(THIS_FILE, INDENT "%p: discovered a new candidate "
                  "comp=%d, type=%s, addr=%s, baseaddr=%s, end=%d",
                  ept->ice, cand->comp_id,
                  pj_ice_get_cand_type_name(cand->type),
                  pj_sockaddr_print(&cand->addr, buf1, sizeof(buf1), 3),
                  pj_sockaddr_print(&cand->base_addr, buf2, sizeof(buf2), 3),
                  last));
    } else if (ept->ice && last) {
        PJ_LOG(4,(THIS_FILE, INDENT "%p: end of candidate", ept->ice));
    }
}

/* Start ICE negotiation on the endpoint, based on parameter from
 * the other endpoint.
 */
static pj_status_t start_ice(struct ice_ept *ept, const struct ice_ept *remote)
{
    pj_ice_sess_cand rcand[32];
    unsigned rcand_cnt = 0;
    pj_status_t status;

    /* Enum remote candidates */
    if (ept->cfg.trickle == PJ_ICE_SESS_TRICKLE_DISABLED) {
        unsigned i;
        for (i=0; i<remote->cfg.comp_cnt; ++i) {
            unsigned cnt = PJ_ARRAY_SIZE(rcand) - rcand_cnt;
            PJ_TEST_SUCCESS((status=pj_ice_strans_enum_cands(remote->ice, i+1, &cnt,
                                                     rcand+rcand_cnt)),
                            NULL, return status);
            rcand_cnt += cnt;
        }
    }

    PJ_TEST_EQ((status=pj_ice_strans_start_ice(ept->ice, &remote->ufrag,
                                       &remote->pass,
                                       rcand_cnt, rcand)),
               ept->cfg.expected.start_status, NULL,
               {return status==PJ_SUCCESS? PJ_EINVALIDOP : status; });

    return status;
}


/* Check that the pair in both agents are matched */
static int check_pair(const struct ice_ept *ept1, const struct ice_ept *ept2,
                      int start_err)
{
    unsigned i, min_cnt, max_cnt;

    if (ept1->cfg.comp_cnt < ept2->cfg.comp_cnt) {
        min_cnt = ept1->cfg.comp_cnt;
        max_cnt = ept2->cfg.comp_cnt;
    } else {
        min_cnt = ept2->cfg.comp_cnt;
        max_cnt = ept1->cfg.comp_cnt;
    }

    /* Must have valid pair for common components */
    for (i=0; i<min_cnt; ++i) {
        const pj_ice_sess_check *c1;
        const pj_ice_sess_check *c2;

        c1 = pj_ice_strans_get_valid_pair(ept1->ice, i+1);
        if (c1 == NULL) {
            PJ_LOG(3,(THIS_FILE, INDENT "err: unable to get valid pair for ice1 "
                          "component %d", i+1));
            return start_err - 2;
        }

        c2 = pj_ice_strans_get_valid_pair(ept2->ice, i+1);
        if (c2 == NULL) {
            PJ_LOG(3,(THIS_FILE, INDENT "err: unable to get valid pair for ice2 "
                          "component %d", i+1));
            return start_err - 4;
        }

        if (pj_sockaddr_cmp(&c1->rcand->addr, &c2->lcand->addr) != 0) {
            PJ_LOG(3,(THIS_FILE, INDENT "err: candidate pair does not match "
                          "for component %d", i+1));
            return start_err - 6;
        }
    }

    /* Extra components must not have valid pair */
    for (; i<max_cnt; ++i) {
        if (ept1->cfg.comp_cnt>i &&
            pj_ice_strans_get_valid_pair(ept1->ice, i+1) != NULL)
        {
            PJ_LOG(3,(THIS_FILE, INDENT "err: ice1 shouldn't have valid pair "
                          "for component %d", i+1));
            return start_err - 8;
        }
        if (ept2->cfg.comp_cnt>i &&
            pj_ice_strans_get_valid_pair(ept2->ice, i+1) != NULL)
        {
            PJ_LOG(3,(THIS_FILE, INDENT "err: ice2 shouldn't have valid pair "
                          "for component %d", i+1));
            return start_err - 9;
        }
    }

    return 0;
}


#define WAIT_UNTIL(timeout,expr, RC)  { \
                                pj_time_val t0, t; \
                                pj_gettimeofday(&t0); \
                                RC = -1; \
                                for (;;) { \
                                    poll_events(stun_cfg, 10, PJ_FALSE); \
                                    pj_gettimeofday(&t); \
                                    if (expr) { \
                                        RC = PJ_SUCCESS; \
                                        break; \
                                    } \
                                    PJ_TIME_VAL_SUB(t, t0); \
                                    if ((unsigned)PJ_TIME_VAL_MSEC(t) >= (timeout)) \
                                        break; \
                                } \
                            }

int worker_thread_proc(void *data)
{
    pj_status_t rc;
    struct test_sess *sess = (struct test_sess *) data;
    pj_stun_config *stun_cfg = sess->stun_cfg;

    /* Wait until negotiation is complete on both endpoints */
#define ALL_DONE    (sess->param->worker_quit || \
                        (sess->caller.result.nego_status!=PJ_EPENDING && \
                         sess->callee.result.nego_status!=PJ_EPENDING))
    WAIT_UNTIL(sess->param->worker_timeout, ALL_DONE, rc);
    PJ_UNUSED_ARG(rc);
    return 0;
}

static int perform_test2(const char *title,
                         pj_stun_config *stun_cfg,
                         unsigned server_flag,
                         struct test_cfg *caller_cfg,
                         struct test_cfg *callee_cfg,
                         struct sess_param *test_param)
{
    pjlib_state pjlib_state;
    struct test_sess *sess;
    unsigned i;
    int rc;
    char add_title1[16];
    char add_title2[16];
    pj_bool_t client_mix_test = ((callee_cfg->client_flag &
                                 (CLIENT_IPV4+CLIENT_IPV6)) !=
                                 (caller_cfg->client_flag &
                                 (CLIENT_IPV4+CLIENT_IPV6)));

    pj_ansi_snprintf(add_title1, sizeof(add_title1), "%s%s%s",
            (server_flag & SERVER_IPV4)?"IPv4":"", 
            ((server_flag & SERVER_IPV4)&&(server_flag & SERVER_IPV6))?"+":"",
            (server_flag & SERVER_IPV6)?"IPv6":"");
    
    pj_ansi_snprintf(add_title2, sizeof(add_title2), "%s",
                     client_mix_test?"Mix test":"");

    PJ_LOG(3,(THIS_FILE, INDENT "%s (%s) %s", title, add_title1, add_title2));

    capture_pjlib_state(stun_cfg, &pjlib_state);

    rc = create_sess(stun_cfg, server_flag, caller_cfg, callee_cfg, test_param,
                     &sess);
    if (rc != 0)
        return rc;

#define ALL_READY   (sess->caller.result.init_status!=PJ_EPENDING && \
                     sess->callee.result.init_status!=PJ_EPENDING)

    /* Wait until both ICE transports are initialized */
    WAIT_UNTIL(30000, ALL_READY, rc);

    if (!ALL_READY) {
        PJ_LOG(3,(THIS_FILE, INDENT "err: init timed-out"));
        destroy_sess(sess, 500);
        return -100;
    }

    if (sess->caller.result.init_status != sess->caller.cfg.expected.init_status) {
        app_perror(INDENT "err: caller init", sess->caller.result.init_status);
        destroy_sess(sess, 500);
        return -102;
    }
    if (sess->callee.result.init_status != sess->callee.cfg.expected.init_status) {
        app_perror(INDENT "err: callee init", sess->callee.result.init_status);
        destroy_sess(sess, 500);
        return -104;
    }

    /* Failure condition */
    if (sess->caller.result.init_status != PJ_SUCCESS ||
        sess->callee.result.init_status != PJ_SUCCESS)
    {
        // rc = 0;
        goto on_return;
    }
    /* Init ICE on caller */
    rc = pj_ice_strans_init_ice(sess->caller.ice, sess->caller.cfg.role,
                                &sess->caller.ufrag, &sess->caller.pass);
    if (rc != PJ_SUCCESS) {
        app_perror(INDENT "err: caller pj_ice_strans_init_ice()", rc);
        destroy_sess(sess, 500);
        return -106;
    }

    /* Init ICE on callee */
    rc = pj_ice_strans_init_ice(sess->callee.ice, sess->callee.cfg.role,
                                &sess->callee.ufrag, &sess->callee.pass);
    if (rc != PJ_SUCCESS) {
        app_perror(INDENT "err: callee pj_ice_strans_init_ice()", rc);
        destroy_sess(sess, 500);
        return -110;
    }
    /* Start ICE on callee */
    rc = start_ice(&sess->callee, &sess->caller);
    if (rc != PJ_SUCCESS) {
        int retval = (rc == sess->callee.cfg.expected.start_status)?0:-120;
        destroy_sess(sess, 500);        
        return retval;
    }
    /* Wait for callee's answer_delay */
    poll_events(stun_cfg, sess->callee.cfg.answer_delay, PJ_FALSE);
    /* Start ICE on caller */
    rc = start_ice(&sess->caller, &sess->callee);
    if (rc != PJ_SUCCESS) {
        int retval = (rc == sess->caller.cfg.expected.start_status)?0:-130;
        destroy_sess(sess, 500);
        return retval;
    }

    for (i=0; i<sess->param->worker_cnt; ++i) {
        pj_status_t status;

        status = pj_thread_create(sess->pool, "worker_thread",
                                  worker_thread_proc, sess, 0, 0,
                                  &sess->worker_threads[i]);
        if (status != PJ_SUCCESS) {
            PJ_LOG(3,(THIS_FILE, INDENT "err: create thread"));
            destroy_sess(sess, 500);
            return -135;
        }
    }

    if (sess->param->destroy_after_create)
        goto on_destroy;

    if (sess->param->destroy_after_one_done) {
        while (sess->caller.result.init_status==PJ_EPENDING &&
               sess->callee.result.init_status==PJ_EPENDING)
        {
            if (sess->param->worker_cnt)
                pj_thread_sleep(0);
            else
                poll_events(stun_cfg, 0, PJ_FALSE);
        }
        goto on_destroy;
    }

    WAIT_UNTIL(30000, ALL_DONE, rc);
    if (!ALL_DONE) {
        PJ_LOG(3,(THIS_FILE, INDENT "err: negotiation timed-out"));
        destroy_sess(sess, 500);
        return -140;
    }

    if (sess->caller.result.nego_status != sess->caller.cfg.expected.nego_status) {
        app_perror(INDENT "err: caller negotiation failed", sess->caller.result.nego_status);
        destroy_sess(sess, 500);
        return -150;
    }

    if (sess->callee.result.nego_status != sess->callee.cfg.expected.nego_status) {
        app_perror(INDENT "err: callee negotiation failed", sess->callee.result.nego_status);
        destroy_sess(sess, 500);
        return -160;
    }

    /* Verify that both agents have agreed on the same pair */
    rc = check_pair(&sess->caller, &sess->callee, -170);
    if (rc != 0) {
        destroy_sess(sess, 500);
        return rc;
    }
    rc = check_pair(&sess->callee, &sess->caller, -180);
    if (rc != 0) {
        destroy_sess(sess, 500);
        return rc;
    }

    /* Looks like everything is okay */
on_destroy:

    /* Destroy ICE stream transports first to let it de-allocate
     * TURN relay (otherwise there'll be timer/memory leak, unless
     * we wait for long time in the last poll_events() below).
     */
    if (sess->caller.ice) {
        pj_ice_strans_destroy(sess->caller.ice);
        sess->caller.ice = NULL;
    }

    if (sess->callee.ice) {
        pj_ice_strans_destroy(sess->callee.ice);
        sess->callee.ice = NULL;
    }

on_return:
    /* Wait.. */
    poll_events(stun_cfg, 200, PJ_FALSE);

    /* Now destroy everything */
    destroy_sess(sess, 500);

    /* Flush events */
    poll_events(stun_cfg, 100, PJ_FALSE);

    rc = check_pjlib_state(stun_cfg, &pjlib_state);
    if (rc != 0) {
        return rc;
    }

    return rc;
}

static void set_client_server_flag(unsigned server_flag,
                                   unsigned caller_flag,
                                   unsigned callee_flag,
                                   unsigned *res_server_flag,
                                   unsigned *res_caller_flag,
                                   unsigned *res_callee_flag)
{
    enum {
        RST_CLT_FLAG = CLIENT_IPV4+CLIENT_IPV6,
        RST_SRV_FLAG = SERVER_IPV4+SERVER_IPV6
    };

    *res_server_flag = (*res_server_flag & ~RST_SRV_FLAG) | server_flag;
    *res_caller_flag = (*res_caller_flag & ~RST_CLT_FLAG) | caller_flag;
    *res_callee_flag = (*res_callee_flag & ~RST_CLT_FLAG) | callee_flag;
}

static int perform_test(const char *title,
                        pj_stun_config *stun_cfg,
                        unsigned server_flag,
                        struct test_cfg *caller_cfg,
                        struct test_cfg *callee_cfg)
{
    struct sess_param test_param;
    int rc;
    int expected_caller_start_ice = caller_cfg->expected.start_status;
    int expected_callee_start_ice = callee_cfg->expected.start_status;

    set_client_server_flag(SERVER_IPV4, CLIENT_IPV4, CLIENT_IPV4,
                           &server_flag, &caller_cfg->client_flag, 
                           &callee_cfg->client_flag);


    pj_bzero(&test_param, sizeof(test_param));

    rc = perform_test2(title, stun_cfg, server_flag, caller_cfg,
                       callee_cfg, &test_param);

#if USE_IPV6
    if (enable_ipv6_test()) {

        /* Test for IPV6. */
        if (rc == PJ_SUCCESS) {
            pj_bzero(&test_param, sizeof(test_param));
            set_client_server_flag(SERVER_IPV6, CLIENT_IPV6, CLIENT_IPV6,
                                   &server_flag, &caller_cfg->client_flag,
                                   &callee_cfg->client_flag);

            rc = perform_test2(title, stun_cfg, server_flag, caller_cfg,
                               callee_cfg, &test_param);
        }

        /* Test for IPV4+IPV6. */
        if (rc == PJ_SUCCESS) {
            pj_bzero(&test_param, sizeof(test_param));
            set_client_server_flag(SERVER_IPV4+SERVER_IPV6,
                                   CLIENT_IPV4+CLIENT_IPV6,
                                   CLIENT_IPV4+CLIENT_IPV6,
                                   &server_flag,
                                   &caller_cfg->client_flag,
                                   &callee_cfg->client_flag);

            rc = perform_test2(title, stun_cfg, server_flag, caller_cfg,
                               callee_cfg, &test_param);
        }

        /* Test controller(IPV4) vs controlled(IPV6). */
        if (rc == PJ_SUCCESS) {
            pj_bzero(&test_param, sizeof(test_param));
            set_client_server_flag(SERVER_IPV4+SERVER_IPV6,
                                   CLIENT_IPV4,
                                   CLIENT_IPV6,
                                   &server_flag,
                                   &caller_cfg->client_flag,
                                   &callee_cfg->client_flag);
            caller_cfg->expected.start_status = PJ_ENOTFOUND;
            callee_cfg->expected.start_status = PJ_ENOTFOUND;

            rc = perform_test2(title, stun_cfg, server_flag, caller_cfg,
                               callee_cfg, &test_param);
        }
    }
#endif
    callee_cfg->expected.start_status = expected_callee_start_ice;
    caller_cfg->expected.start_status = expected_caller_start_ice;

    return rc;
}

#define ROLE1   PJ_ICE_SESS_ROLE_CONTROLLED
#define ROLE2   PJ_ICE_SESS_ROLE_CONTROLLING

int ice_test(void *p)
{
    unsigned test_id = (unsigned)(uintptr_t)p;
    app_sess_t app_sess;
    unsigned i;
    int rc;
    struct sess_cfg_t {
        const char      *title;
        unsigned         server_flag;
        struct test_cfg  ua1;
        struct test_cfg  ua2;
    } sess_cfg[ICE_TEST_ARRAY_COUNT] =
    {
        /*  Role    comp#   host?   stun?   turn?   flag?  ans_del snd_del des_del */
        {
            "hosts candidates only",
            0x1FFF,
            {ROLE1, 1,      YES,    NO,     NO,     NO,     0,      0,      0, {PJ_SUCCESS, PJ_SUCCESS, PJ_SUCCESS}},
            {ROLE2, 1,      YES,    NO,     NO,     NO,     0,      0,      0, {PJ_SUCCESS, PJ_SUCCESS, PJ_SUCCESS}}
        },
        {
            "host and srflxes",
            0x1FFF,
            {ROLE1, 1,      YES,    YES,    NO,     NO,     0,      0,      0, {PJ_SUCCESS, PJ_SUCCESS, PJ_SUCCESS}},
            {ROLE2, 1,      YES,    YES,    NO,     NO,     0,      0,      0, {PJ_SUCCESS, PJ_SUCCESS, PJ_SUCCESS}}
        },
        {
            "host vs relay",
            0x1FFF,
            {ROLE1, 1,      YES,    NO,    NO,      NO,     0,      0,      0, {PJ_SUCCESS, PJ_SUCCESS, PJ_SUCCESS}},
            {ROLE2, 1,      NO,     NO,    YES,     NO,     0,      0,      0, {PJ_SUCCESS, PJ_SUCCESS, PJ_SUCCESS}}
        },
        {
            "relay vs host",
            0x1FFF,
            {ROLE1, 1,      NO,     NO,   YES,      NO,     0,      0,      0, {PJ_SUCCESS, PJ_SUCCESS, PJ_SUCCESS}},
            {ROLE2, 1,     YES,     NO,    NO,      NO,     0,      0,      0, {PJ_SUCCESS, PJ_SUCCESS, PJ_SUCCESS}}
        },
        {
            "relay vs relay",
            0x1FFF,
            {ROLE1, 1,      NO,     NO,   YES,      NO,     0,      0,      0, {PJ_SUCCESS, PJ_SUCCESS, PJ_SUCCESS}},
            {ROLE2, 1,      NO,     NO,   YES,      NO,     0,      0,      0, {PJ_SUCCESS, PJ_SUCCESS, PJ_SUCCESS}}
        },
        {
            "all candidates",
            0x1FFF,
            {ROLE1, 1,     YES,    YES,   YES,      NO,     0,      0,      0, {PJ_SUCCESS, PJ_SUCCESS, PJ_SUCCESS}},
            {ROLE2, 1,     YES,    YES,   YES,      NO,     0,      0,      0, {PJ_SUCCESS, PJ_SUCCESS, PJ_SUCCESS}}
        },
    };

    assert(test_id < ICE_TEST_START_ARRAY+PJ_ARRAY_SIZE(sess_cfg));

    rc = create_stun_config(&app_sess);
    if (rc != PJ_SUCCESS)
        return -7;

    /* Simple test first with host candidate */
    if (test_id==ICE_TEST_BASIC_HOST) {
        struct sess_cfg_t cfg =
        {
            "Basic with host candidates",
            0x0,
            /*  Role    comp#   host?   stun?   turn?   flag?  ans_del snd_del des_del */
            {ROLE1,     1,      YES,     NO,        NO,     0,      0,      0,      0, {PJ_SUCCESS, PJ_SUCCESS, PJ_SUCCESS}},
            {ROLE2,     1,      YES,     NO,        NO,     0,      0,      0,      0, {PJ_SUCCESS, PJ_SUCCESS, PJ_SUCCESS}}
        };

        rc = perform_test(cfg.title, &app_sess.stun_cfg, cfg.server_flag,
                          &cfg.ua1, &cfg.ua2);
        if (rc != 0)
            goto on_return;

        cfg.ua1.comp_cnt = 2;
        cfg.ua2.comp_cnt = 2;
        rc = perform_test("Basic with host candidates, 2 components",
                          &app_sess.stun_cfg, cfg.server_flag,
                          &cfg.ua1, &cfg.ua2);
        if (rc != 0)
            goto on_return;
    }

    /* Simple test first with srflx candidate */
    if (test_id==ICE_TEST_BASIC_SRFLX) {
        struct sess_cfg_t cfg =
        {
            "Basic with srflx candidates",
            0xFFFF,
            /*  Role    comp#   host?   stun?   turn?   flag?  ans_del snd_del des_del */
            {ROLE1,     1,      YES,    YES,        NO,     0,      0,      0,      0, {PJ_SUCCESS, PJ_SUCCESS, PJ_SUCCESS}},
            {ROLE2,     1,      YES,    YES,        NO,     0,      0,      0,      0, {PJ_SUCCESS, PJ_SUCCESS, PJ_SUCCESS}}
        };

        rc = perform_test(cfg.title, &app_sess.stun_cfg, cfg.server_flag,
                          &cfg.ua1, &cfg.ua2);
        if (rc != 0)
            goto on_return;

        cfg.ua1.comp_cnt = 2;
        cfg.ua2.comp_cnt = 2;

        rc = perform_test("Basic with srflx candidates, 2 components",
                          &app_sess.stun_cfg, cfg.server_flag,
                          &cfg.ua1, &cfg.ua2);
        if (rc != 0)
            goto on_return;
    }

    /* Simple test with relay candidate */
    if (test_id==ICE_TEST_BASIC_RELAY) {
        struct sess_cfg_t cfg =
        {
            "Basic with relay candidates",
            0xFFFF,
            /*  Role    comp#   host?   stun?   turn?   flag?  ans_del snd_del des_del */
            {ROLE1,     1,       NO,     NO,      YES,      0,      0,      0,      0, {PJ_SUCCESS, PJ_SUCCESS, PJ_SUCCESS}},
            {ROLE2,     1,       NO,     NO,      YES,      0,      0,      0,      0, {PJ_SUCCESS, PJ_SUCCESS, PJ_SUCCESS}}
        };

        rc = perform_test(cfg.title, &app_sess.stun_cfg, cfg.server_flag,
                          &cfg.ua1, &cfg.ua2);
        if (rc != 0)
            goto on_return;

        cfg.ua1.comp_cnt = 2;
        cfg.ua2.comp_cnt = 2;

        rc = perform_test("Basic with relay candidates, 2 components",
                          &app_sess.stun_cfg, cfg.server_flag,
                          &cfg.ua1, &cfg.ua2);
        if (rc != 0)
            goto on_return;
    }

    /* Failure test with STUN resolution */
    if (test_id==ICE_TEST_STUN_RES_FAIL) {
        struct sess_cfg_t cfg =
        {
            "STUN resolution failure",
            0x0,
            /*  Role    comp#   host?   stun?   turn?   flag?  ans_del snd_del des_del */
            {ROLE1,     2,       NO,    YES,        NO,     0,      0,      0,      0, {PJ_SUCCESS, PJNATH_ESTUNTIMEDOUT, -1}},
            {ROLE2,     2,       NO,    YES,        NO,     0,      0,      0,      0, {PJ_SUCCESS, PJNATH_ESTUNTIMEDOUT, -1}}
        };

        rc = perform_test(cfg.title, &app_sess.stun_cfg, cfg.server_flag,
                          &cfg.ua1, &cfg.ua2);
        if (rc != 0)
            goto on_return;

        cfg.ua1.client_flag |= DEL_ON_ERR;
        cfg.ua2.client_flag |= DEL_ON_ERR;

        rc = perform_test("STUN resolution failure with destroy on callback",
                          &app_sess.stun_cfg, cfg.server_flag,
                          &cfg.ua1, &cfg.ua2);
        if (rc != 0)
            goto on_return;
    }

    /* Failure test with TURN resolution */
    if (test_id==ICE_TEST_TURN_ALLOC_FAIL) {
        struct sess_cfg_t cfg =
        {
            "TURN allocation failure",
            0xFFFF,
            /*  Role    comp#   host?   stun?   turn?   flag?  ans_del snd_del des_del */
            {ROLE1,     2,       NO,    NO,     YES, WRONG_TURN,    0,      0,      0, {PJ_SUCCESS, PJ_STATUS_FROM_STUN_CODE(401), -1}},
            {ROLE2,     2,       NO,    NO,     YES, WRONG_TURN,    0,      0,      0, {PJ_SUCCESS, PJ_STATUS_FROM_STUN_CODE(401), -1}}
        };

        rc = perform_test(cfg.title, &app_sess.stun_cfg, cfg.server_flag,
                          &cfg.ua1, &cfg.ua2);
        if (rc != 0)
            goto on_return;

        cfg.ua1.client_flag |= DEL_ON_ERR;
        cfg.ua2.client_flag |= DEL_ON_ERR;

        rc = perform_test("TURN allocation failure with destroy on callback",
                          &app_sess.stun_cfg, cfg.server_flag,
                          &cfg.ua1, &cfg.ua2);
        if (rc != 0)
            goto on_return;
    }


    /* STUN failure, testing TURN deallocation */
    if (test_id==ICE_TEST_STUN_FAIL_TURN_DEALLOC) {
        struct sess_cfg_t cfg =
        {
            "STUN failure, testing TURN deallocation",
            0xFFFF & (~(CREATE_STUN_SERVER)),
            /*  Role    comp#   host?   stun?   turn?   flag?  ans_del snd_del des_del */
            {ROLE1,     1,       YES,    YES,   YES,    0,    0,            0,      0, {PJ_SUCCESS, PJNATH_ESTUNTIMEDOUT, -1}},
            {ROLE2,     1,       YES,    YES,   YES,    0,    0,            0,      0, {PJ_SUCCESS, PJNATH_ESTUNTIMEDOUT, -1}}
        };

        rc = perform_test(cfg.title, &app_sess.stun_cfg, cfg.server_flag,
                          &cfg.ua1, &cfg.ua2);
        if (rc != 0)
            goto on_return;

        cfg.ua1.client_flag |= DEL_ON_ERR;
        cfg.ua2.client_flag |= DEL_ON_ERR;

        rc = perform_test("STUN failure, testing TURN deallocation (cb)",
                          &app_sess.stun_cfg, cfg.server_flag,
                          &cfg.ua1, &cfg.ua2);
        if (rc != 0)
            goto on_return;
    }

    rc = 0;
    if (test_id >= ICE_TEST_START_ARRAY) {
        struct sess_cfg_t *cfg;
        unsigned delay[] = { 50, 2000 };
        unsigned d;

        i = test_id - ICE_TEST_START_ARRAY;
        cfg = &sess_cfg[i];

        PJ_LOG(3,(THIS_FILE, "  %s", cfg->title));

        /* For each test item, test with various answer delay */
        for (d=0; d<PJ_ARRAY_SIZE(delay); ++d) {
            struct role_t {
                pj_ice_sess_role        ua1;
                pj_ice_sess_role        ua2;
            } role[] =
            {
                { ROLE1, ROLE2},
                { ROLE2, ROLE1},
                { ROLE1, ROLE1},
                { ROLE2, ROLE2}
            };
            unsigned j;

            cfg->ua1.answer_delay = delay[d];
            cfg->ua2.answer_delay = delay[d];

            /* For each test item, test with role conflict scenarios */
            for (j=0; j<PJ_ARRAY_SIZE(role); ++j) {
                unsigned k1;

                cfg->ua1.role = role[j].ua1;
                cfg->ua2.role = role[j].ua2;

                /* For each test item, test with different number of components */
                for (k1=1; k1<=2; ++k1) {
                    unsigned k2;

                    cfg->ua1.comp_cnt = k1;

                    for (k2=1; k2<=2; ++k2) {
                        char title[120];

                        pj_ansi_snprintf(title, sizeof(title),
                                "%s/%s, %dms answer delay, %d vs %d components",
                                pj_ice_sess_role_name(role[j].ua1),
                                pj_ice_sess_role_name(role[j].ua2),
                                delay[d], k1, k2);

                        cfg->ua2.comp_cnt = k2;
                        rc = perform_test(title, &app_sess.stun_cfg, cfg->server_flag,
                                          &cfg->ua1, &cfg->ua2);
                        if (rc != 0)
                            goto on_return;
                    }
                }
            }
        }
    }

on_return:
    destroy_stun_config(&app_sess);
    return rc;
}

int ice_one_conc_test(pj_stun_config *stun_cfg, int err_quit)
{
    struct sess_cfg_t {
        const char      *title;
        unsigned         server_flag;
        struct test_cfg  ua1;
        struct test_cfg  ua2;
    } cfg =
    {
        "Concurrency test",
        0x1FFF,
        /*  Role    comp#   host?   stun?   turn?   flag?  ans_del snd_del des_del */
        {ROLE1, 1,      YES,     YES,       YES,    CLIENT_IPV4,    0,      0,      0, {PJ_SUCCESS, PJ_SUCCESS, PJ_SUCCESS}},
        {ROLE2, 1,      YES,     YES,       YES,    CLIENT_IPV4,    0,      0,      0, {PJ_SUCCESS, PJ_SUCCESS, PJ_SUCCESS}}
    };
    struct sess_param test_param;
    int rc;


    /* test a: destroy as soon as nego starts */
    cfg.title = "    ice test a: immediate destroy";
    pj_bzero(&test_param, sizeof(test_param));
    test_param.worker_cnt = 4;
    test_param.worker_timeout = 1000;
    test_param.destroy_after_create = PJ_TRUE;

    rc = perform_test2(cfg.title, stun_cfg, cfg.server_flag,
                       &cfg.ua1, &cfg.ua2, &test_param);
    if (rc != 0 && err_quit)
        return rc;

    /* test b: destroy as soon as one is done */
    cfg.title = "    ice test b: destroy after 1 success";
    test_param.destroy_after_create = PJ_FALSE;
    test_param.destroy_after_one_done = PJ_TRUE;

    rc = perform_test2(cfg.title, stun_cfg, cfg.server_flag,
                       &cfg.ua1, &cfg.ua2, &test_param);
    if (rc != 0 && err_quit)
        return rc;

    /* test c: normal */
    cfg.title = "    ice test c: normal flow";
    pj_bzero(&test_param, sizeof(test_param));
    test_param.worker_cnt = 4;
    test_param.worker_timeout = 1000;

    rc = perform_test2(cfg.title, stun_cfg, cfg.server_flag,
                       &cfg.ua1, &cfg.ua2, &test_param);
    if (rc != 0 && err_quit)
        return rc;

    return 0;
}

int ice_conc_test(void)
{
    const unsigned LOOP = 20;
    app_sess_t app_sess;
    unsigned i;
    int rc;

    rc = create_stun_config(&app_sess);
    if (rc != PJ_SUCCESS) {
        return -7;
    }

    for (i = 0; i < LOOP; i++) {
        PJ_LOG(3,(THIS_FILE, INDENT "Test %d of %d", i+1, LOOP));
        rc = ice_one_conc_test(&app_sess.stun_cfg, PJ_TRUE);
        if (rc)
            break;
    }

    /* Avoid compiler warning */
    goto on_return;

on_return:
    destroy_stun_config(&app_sess);

    return rc;
}

struct timer_data
{
    struct test_sess    *sess;
    unsigned             caller_last_cand_cnt[PJ_ICE_MAX_COMP];
    unsigned             callee_last_cand_cnt[PJ_ICE_MAX_COMP];
};


/* Timer callback to check & signal new candidates */
static void timer_new_cand(pj_timer_heap_t *th, pj_timer_entry *te)
{
    struct timer_data *data = (struct timer_data*)te->user_data;
    struct test_sess *sess = data->sess;
    struct ice_ept *caller = &sess->caller;
    struct ice_ept *callee = &sess->callee;
    pj_bool_t caller_last_cand, callee_last_cand;
    unsigned i, ncomp;
    pj_status_t rc;

    /* ICE transport may have been destroyed */
    if (!caller->ice || !callee->ice)
        return;

    caller_last_cand = caller->last_cand;
    callee_last_cand = callee->last_cand;
    //PJ_LOG(3,(THIS_FILE, INDENT "End-of-cand status: caller=%d callee=%d",
    //          caller_last_cand, callee_last_cand));

    ncomp = PJ_MIN(caller->cfg.comp_cnt, callee->cfg.comp_cnt);
    for (i = 0; i < ncomp; ++i) {
        pj_ice_sess_cand cand[PJ_ICE_ST_MAX_CAND];
        unsigned j, cnt;

        /* Check caller candidates */
        cnt = PJ_ICE_ST_MAX_CAND;
        rc = pj_ice_strans_enum_cands(caller->ice, i+1, &cnt, cand);
        if (rc != PJ_SUCCESS) {
            app_perror(INDENT "err: caller pj_ice_strans_enum_cands()", rc);
            continue;
        }

        if (cnt > data->caller_last_cand_cnt[i]) {
            unsigned new_cnt = cnt - data->caller_last_cand_cnt[i];

            /* Update remote with new candidates */
            rc = pj_ice_strans_update_check_list(callee->ice,
                                                 &caller->ufrag,
                                                 &caller->pass,
                                                 new_cnt, &cand[cnt - new_cnt],
                                                 caller_last_cand && (i==ncomp-1));
            if (rc != PJ_SUCCESS) {
                app_perror(INDENT "err: callee pj_ice_strans_update_check_list()", rc);
                continue;
            }

            data->caller_last_cand_cnt[i] = cnt;
            PJ_LOG(4,(THIS_FILE, INDENT "Updated callee with %d new candidates %s",
                      new_cnt, (caller_last_cand?"(last)":"")));

            for (j = 0; j < new_cnt; ++j) {
                pj_ice_sess_cand *c = &cand[cnt - new_cnt + j];
                char buf1[PJ_INET6_ADDRSTRLEN+10];
                char buf2[PJ_INET6_ADDRSTRLEN+10];
                PJ_LOG(4,(THIS_FILE, INDENT
                          "%d: comp=%d, type=%s, addr=%s, baseaddr=%s",
                          j+1, c->comp_id,
                          pj_ice_get_cand_type_name(c->type),
                          pj_sockaddr_print(&c->addr, buf1, sizeof(buf1), 3),
                          pj_sockaddr_print(&c->base_addr, buf2, sizeof(buf2), 3)
                          ));
            }
        }

        /* Check callee candidates */
        cnt = PJ_ICE_ST_MAX_CAND;
        rc = pj_ice_strans_enum_cands(callee->ice, i+1, &cnt, cand);
        if (rc != PJ_SUCCESS) {
            app_perror(INDENT "err: caller pj_ice_strans_enum_cands()", rc);
            continue;
        }

        if (cnt > data->callee_last_cand_cnt[i]) {
            unsigned new_cnt = cnt - data->callee_last_cand_cnt[i];

            /* Update remote with new candidates */
            rc = pj_ice_strans_update_check_list(caller->ice,
                                                 &callee->ufrag,
                                                 &callee->pass,
                                                 new_cnt, &cand[cnt - new_cnt],
                                                 callee_last_cand && (i==ncomp-1));
            if (rc != PJ_SUCCESS) {
                app_perror(INDENT "err: caller pj_ice_strans_update_check_list()", rc);
                continue;
            }

            data->callee_last_cand_cnt[i] = cnt;
            PJ_LOG(4,(THIS_FILE, INDENT "Updated caller with %d new candidates %s",
                      new_cnt, (callee_last_cand?"(last)":"")));

            for (j = 0; j < new_cnt; ++j) {
                pj_ice_sess_cand *c = &cand[cnt - new_cnt + j];
                char buf1[PJ_INET6_ADDRSTRLEN+10];
                char buf2[PJ_INET6_ADDRSTRLEN+10];
                PJ_LOG(4,(THIS_FILE, INDENT
                          "%d: comp=%d, type=%s, addr=%s, baseaddr=%s",
                          j+1, c->comp_id,
                          pj_ice_get_cand_type_name(c->type),
                          pj_sockaddr_print(&c->addr, buf1, sizeof(buf1), 3),
                          pj_sockaddr_print(&c->base_addr, buf2, sizeof(buf2), 3)
                          ));
            }
        }
    }

    if (!caller_last_cand || !callee_last_cand) {
        /* Reschedule until all candidates are gathered */
        pj_time_val timeout = {0, 10};
        pj_time_val_normalize(&timeout);
        pj_timer_heap_schedule(th, te, &timeout);
        //PJ_LOG(3,(THIS_FILE, INDENT "Rescheduled new candidate check"));
    }
}


static int perform_trickle_test(const char *title,
                                pj_stun_config *stun_cfg,
                                unsigned server_flag,
                                struct test_cfg *caller_cfg,
                                struct test_cfg *callee_cfg,
                                struct sess_param *test_param)
{
    pjlib_state pjlib_state;
    struct test_sess *sess;
    struct timer_data timer_data;
    pj_timer_entry te_new_cand;
    int rc;

    PJ_LOG(3,(THIS_FILE, "%s, %d vs %d components",
              title, caller_cfg->comp_cnt, callee_cfg->comp_cnt));

    capture_pjlib_state(stun_cfg, &pjlib_state);

    rc = create_sess(stun_cfg, server_flag, caller_cfg, callee_cfg,
                     test_param, &sess);
    if (rc != 0)
        return rc;

    /* Init ICE on caller */
    rc = pj_ice_strans_init_ice(sess->caller.ice, sess->caller.cfg.role,
                                &sess->caller.ufrag, &sess->caller.pass);
    if (rc != PJ_SUCCESS) {
        app_perror(INDENT "err: caller pj_ice_strans_init_ice()", rc);
        rc = -100;
        goto on_return;
    }

    /* Init ICE on callee */
    rc = pj_ice_strans_init_ice(sess->callee.ice, sess->callee.cfg.role,
                                &sess->callee.ufrag, &sess->callee.pass);
    if (rc != PJ_SUCCESS) {
        app_perror(INDENT "err: callee pj_ice_strans_init_ice()", rc);
        rc = -110;
        goto on_return;
    }

    /* Start ICE on callee */
    rc = start_ice(&sess->callee, &sess->caller);
    if (rc != PJ_SUCCESS) {
        int retval = (rc == sess->callee.cfg.expected.start_status)?0:-120;
        rc = retval;
        goto on_return;
    }

    /* Start ICE on caller */
    rc = start_ice(&sess->caller, &sess->callee);
    if (rc != PJ_SUCCESS) {
        int retval = (rc == sess->caller.cfg.expected.start_status)?0:-130;
        rc = retval;
        goto on_return;
    }

    /* Start polling new candidate */
    //if (!sess->caller.last_cand || !sess->callee.last_cand)
    {
        pj_time_val timeout = {0, 10};

        pj_bzero(&timer_data, sizeof(timer_data));
        timer_data.sess = sess;

        pj_time_val_normalize(&timeout);
        pj_timer_entry_init(&te_new_cand, 0, &timer_data, &timer_new_cand);
        pj_timer_heap_schedule(stun_cfg->timer_heap, &te_new_cand, &timeout);
    }

    WAIT_UNTIL(30000, ALL_DONE, rc);
    if (!ALL_DONE) {
        PJ_LOG(3,(THIS_FILE, INDENT "err: negotiation timed-out"));
        rc = -140;
        goto on_return;
    }

    if (rc != 0)
        goto on_return;

    if (sess->caller.result.nego_status != sess->caller.cfg.expected.nego_status) {
        app_perror(INDENT "err: caller negotiation failed", sess->caller.result.nego_status);
        rc = -150;
        goto on_return;
    }

    if (sess->callee.result.nego_status != sess->callee.cfg.expected.nego_status) {
        app_perror(INDENT "err: callee negotiation failed", sess->callee.result.nego_status);
        rc = -160;
        goto on_return;
    }

    /* Verify that both agents have agreed on the same pair */
    rc = check_pair(&sess->caller, &sess->callee, -170);
    if (rc != 0) {
        goto on_return;
    }
    rc = check_pair(&sess->callee, &sess->caller, -180);
    if (rc != 0) {
        goto on_return;
    }

    /* Looks like everything is okay */

    /* Destroy ICE stream transports first to let it de-allocate
     * TURN relay (otherwise there'll be timer/memory leak, unless
     * we wait for long time in the last poll_events() below).
     */
    if (sess->caller.ice) {
        pj_ice_strans_destroy(sess->caller.ice);
        sess->caller.ice = NULL;
    }

    if (sess->callee.ice) {
        pj_ice_strans_destroy(sess->callee.ice);
        sess->callee.ice = NULL;
    }

on_return:
    /* Wait.. */
    poll_events(stun_cfg, 200, PJ_FALSE);

    /* Now destroy everything */
    destroy_sess(sess, 500);

    /* Flush events */
    poll_events(stun_cfg, 100, PJ_FALSE);

    if (rc == 0)
        rc = check_pjlib_state(stun_cfg, &pjlib_state);

    return rc;
}


/* Simple trickle ICE test */
int trickle_ice_test(void)
{
    app_sess_t app_sess;
    struct sess_param test_param;
    unsigned i;
    int rc;

    struct sess_cfg_t {
        const char      *title;
        unsigned         server_flag;
        struct test_cfg  ua1;
        struct test_cfg  ua2;
    } cfg[] = {
    {
        "With host-only",
        0x1FFF,
        /*Role  comp# host? stun? turn? flag?        ans_del snd_del des_del */
        {ROLE1, 1,    YES,  NO,   NO,   CLIENT_IPV4, 0,      0,      0,      {PJ_SUCCESS, PJ_SUCCESS, PJ_SUCCESS}},
        {ROLE2, 1,    YES,  NO,   NO,   CLIENT_IPV4, 0,      0,      0,      {PJ_SUCCESS, PJ_SUCCESS, PJ_SUCCESS}}
    },
    {
        "With turn-only",
        0x1FFF,
        /*Role  comp# host? stun? turn? flag?        ans_del snd_del des_del */
        {ROLE1, 1,    NO,   NO,   YES,  CLIENT_IPV4, 0,      0,      0,      {PJ_SUCCESS, PJ_SUCCESS, PJ_SUCCESS}},
        {ROLE2, 1,    NO,   NO,   YES,  CLIENT_IPV4, 0,      0,      0,      {PJ_SUCCESS, PJ_SUCCESS, PJ_SUCCESS}}
    },
    {
        /* STUN candidates will be pruned */
        "With host+turn",
        0x1FFF,
        /*Role  comp# host? stun? turn? flag?        ans_del snd_del des_del */
        {ROLE1, 1,    YES,  YES,  YES,  CLIENT_IPV4, 0,      0,      0,      {PJ_SUCCESS, PJ_SUCCESS, PJ_SUCCESS}},
        {ROLE2, 1,    YES,  YES,  YES,  CLIENT_IPV4, 0,      0,      0,      {PJ_SUCCESS, PJ_SUCCESS, PJ_SUCCESS}}
    }};

    PJ_LOG(3,(THIS_FILE, "Trickle ICE"));
    pj_log_push_indent();

    rc = create_stun_config(&app_sess);
    if (rc != PJ_SUCCESS) {
        pj_log_pop_indent();
        return -10;
    }

    for (i = 0; i < PJ_ARRAY_SIZE(cfg) && !rc; ++i) {
        unsigned c1, c2;
        cfg[i].ua1.trickle = PJ_ICE_SESS_TRICKLE_FULL;
        cfg[i].ua2.trickle = PJ_ICE_SESS_TRICKLE_FULL;
        for (c1 = 1; c1 <= 2 && !rc; ++c1) {
            for (c2 = 1; c2 <= 2 && !rc; ++c2) {
                pj_bzero(&test_param, sizeof(test_param));
                cfg[i].ua1.comp_cnt = c1;
                cfg[i].ua2.comp_cnt = c2;
                rc = perform_trickle_test(cfg[i].title,
                                          &app_sess.stun_cfg,
                                          cfg[i].server_flag,
                                          &cfg[i].ua1,
                                          &cfg[i].ua2,
                                          &test_param);
            }
        }
    }

    destroy_stun_config(&app_sess);
    pj_log_pop_indent();

    return rc;
}


/*****************************************************************************
 * Test for issue #4978: an agent must not fail ICE immediately when all of
 * its own connectivity checks complete without a valid pair. This happens
 * when the checks cannot even be sent (e.g. the remote candidate address is
 * unreachable from this host and the send fails with EPERM), while the remote
 * agent can still reach this agent and create a (peer-reflexive) valid pair
 * via incoming checks.
 *
 * These tests drive raw, transport-agnostic pj_ice_sess instances and route
 * their packets through an in-memory queue. Sends to a designated "bogon"
 * address fail synchronously, simulating EPERM.
 */
#define WVP_TP_ID       1
#define WVP_BOGON_IP    "192.168.1.162"
#define WVP_BOGON_PORT  49130

struct wvp_sess;

/* A queued packet pending delivery to a destination session. */
struct wvp_pkt
{
    PJ_DECL_LIST_MEMBER(struct wvp_pkt);
    struct wvp_sess *dst;
    unsigned         comp_id;
    unsigned         transport_id;
    pj_sockaddr      src_addr;
    int              src_len;
    pj_size_t        len;
    pj_uint8_t       data[800];
};

struct wvp_test
{
    pj_stun_config  *stun_cfg;
    pj_pool_t       *pool;
    struct wvp_pkt   txq;       /* List head of queued packets.         */
    pj_sockaddr      bogon;     /* "Unreachable" address (sends fail).  */
    pj_bool_t        shim_err;  /* Set if shim hit an unexpected packet.*/
    unsigned         comp_cnt;  /* Defaults to one.                     */
    unsigned         tcp_closes;
    struct wvp_sess *caller;
    struct wvp_sess *callee;
};

struct wvp_sess
{
    struct wvp_test *test;
    pj_ice_sess     *ice;
    pj_ice_cand_transport transport;
    pj_sockaddr      addr;      /* This session's transport address.    */
    const pj_sockaddr *mapped;  /* Advertise only this SRFLX if set.    */
    pj_str_t         ufrag;
    pj_str_t         pass;
    pj_bool_t        completed;
    pj_status_t      status;
};

static struct wvp_sess *wvp_find_dst(struct wvp_test *t,
                                     const pj_sockaddr_t *addr)
{
    if (t->caller && pj_sockaddr_cmp(addr, &t->caller->addr) == 0)
        return t->caller;
    if (t->callee && pj_sockaddr_cmp(addr, &t->callee->addr) == 0)
        return t->callee;
    return NULL;
}

static pj_status_t wvp_on_tx_pkt(pj_ice_sess *ice, unsigned comp_id,
                                 unsigned transport_id,
                                 const void *pkt, pj_size_t size,
                                 const pj_sockaddr_t *dst_addr,
                                 unsigned dst_addr_len, pj_bool_t app_data)
{
    struct wvp_sess *src = (struct wvp_sess*) ice->user_data;
    struct wvp_test *t = src->test;
    struct wvp_sess *dst;
    struct wvp_pkt *p;

    PJ_UNUSED_ARG(dst_addr_len);
    PJ_UNUSED_ARG(app_data);

    /* Sends to the bogon address fail synchronously, as if the local route
     * to it is prohibited (EPERM).
     */
    if (pj_sockaddr_cmp(dst_addr, &t->bogon) == 0)
        return PJ_STATUS_FROM_OS(120); /* arbitrary non-success send error */

    /* An unknown destination or an oversized packet is not expected in this
     * controlled setup; flag it and fail the send so the test fails loudly
     * instead of silently masking the problem.
     */
    dst = wvp_find_dst(t, dst_addr);
    if (dst == NULL || size > sizeof(p->data)) {
        t->shim_err = PJ_TRUE;
        return PJ_EINVAL;
    }

    /* Enqueue a copy for delivery from the poll loop. */
    p = PJ_POOL_ZALLOC_T(t->pool, struct wvp_pkt);
    p->dst = dst;
    p->comp_id = comp_id;
    p->transport_id = transport_id;
    pj_sockaddr_cp(&p->src_addr, &src->addr);
    p->src_len = pj_sockaddr_get_len(&src->addr);
    p->len = size;
    pj_memcpy(p->data, pkt, size);
    pj_list_push_back(&t->txq, p);

    return PJ_SUCCESS;
}

static void wvp_on_ice_complete(pj_ice_sess *ice, pj_status_t status)
{
    struct wvp_sess *s = (struct wvp_sess*) ice->user_data;
    s->completed = PJ_TRUE;
    s->status = status;
}

static void wvp_on_rx_data(pj_ice_sess *ice, unsigned comp_id,
                           unsigned transport_id, void *pkt, pj_size_t size,
                           const pj_sockaddr_t *src_addr,
                           unsigned src_addr_len)
{
    PJ_UNUSED_ARG(ice); PJ_UNUSED_ARG(comp_id); PJ_UNUSED_ARG(transport_id);
    PJ_UNUSED_ARG(pkt); PJ_UNUSED_ARG(size);
    PJ_UNUSED_ARG(src_addr); PJ_UNUSED_ARG(src_addr_len);
}

static void wvp_deliver_next(struct wvp_test *t)
{
    struct wvp_pkt *p = t->txq.next;
    pj_list_erase(p);
    pj_ice_sess_on_rx_pkt(p->dst->ice, p->comp_id, p->transport_id,
                          p->data, p->len, &p->src_addr, p->src_len);
}

/* Poll the timer heap and deliver queued packets for the given duration. */
static void wvp_poll(struct wvp_test *t, unsigned msec)
{
    pj_time_val stop, now;

    pj_gettimeofday(&stop);
    stop.msec += msec;
    pj_time_val_normalize(&stop);

    for (;;) {
        unsigned guard = 0;

        pj_timer_heap_poll(t->stun_cfg->timer_heap, NULL);

        while (!pj_list_empty(&t->txq) && ++guard < 1000)
            wvp_deliver_next(t);

        pj_gettimeofday(&now);
        if (PJ_TIME_VAL_GTE(now, stop))
            break;
        pj_thread_sleep(1);
    }
}

/* Create a raw ICE session with one candidate per component. Pass
 * wait_pair_timeout == -2 to keep the default (do not override the option).
 */
static pj_status_t wvp_create_sess(struct wvp_test *t, struct wvp_sess *s,
                                   const char *name, pj_ice_sess_role role,
                                   pj_uint16_t port, int wait_pair_timeout)
{
    pj_ice_sess_cb cb;
    pj_ice_sess_options opt;
    pj_str_t loopback, fnd;
    unsigned i, count = t->comp_cnt ? t->comp_cnt : 1;
    pj_status_t status;

    pj_bzero(&cb, sizeof(cb));
    cb.on_tx_pkt = &wvp_on_tx_pkt;
    cb.on_ice_complete = &wvp_on_ice_complete;
    cb.on_rx_data = &wvp_on_rx_data;

    s->test = t;
    s->completed = PJ_FALSE;
    s->status = PJ_EUNKNOWN;
    s->ufrag = pj_str((char*)(role==PJ_ICE_SESS_ROLE_CONTROLLING ?
                              "Lcaller0" : "Lcallee0"));
    s->pass  = pj_str((char*)"0123456789012345678901"); /* >=22 chars */

    loopback = pj_str((char*)"127.0.0.1");
    pj_sockaddr_init(pj_AF_INET(), &s->addr, &loopback, port);

    status = pj_ice_sess_create(t->stun_cfg, name, role, count, &cb,
                                &s->ufrag, &s->pass, NULL, &s->ice);
    if (status != PJ_SUCCESS)
        return status;

    s->ice->user_data = s;

    if (wait_pair_timeout != -2) {
        pj_ice_sess_get_options(s->ice, &opt);
        opt.wait_valid_pair_timeout = wait_pair_timeout;
        pj_ice_sess_set_options(s->ice, &opt);
    }

    fnd = pj_str((char*)(s->mapped ? "Smapped" : "Hhost"));
    for (i=1; i<=count; ++i) {
        status = pj_ice_sess_add_cand(s->ice, i, WVP_TP_ID,
                                      s->mapped ? PJ_ICE_CAND_TYPE_SRFLX :
                                                  PJ_ICE_CAND_TYPE_HOST,
                                      65535, &fnd,
                                      s->mapped ? s->mapped : &s->addr,
                                      &s->addr, &s->addr,
                                      pj_sockaddr_get_len(&s->addr), NULL,
                                      s->transport);
        if (status != PJ_SUCCESS)
            return status;
    }
    return PJ_SUCCESS;
}

/* Build a remote host candidate at the given address. */
static void wvp_init_rcand(pj_ice_sess_cand *c, const pj_sockaddr *addr)
{
    pj_bzero(c, sizeof(*c));
    c->type = PJ_ICE_CAND_TYPE_HOST;
    c->comp_id = 1;
    c->transport_id = WVP_TP_ID;
    c->local_pref = 65535;
    c->foundation = pj_str((char*)"Hrhost");
    c->prio = 1862270975;       /* a valid host-candidate priority */
    pj_sockaddr_cp(&c->addr, addr);
    pj_sockaddr_cp(&c->base_addr, addr);
}

/* Expire the actual scheduled keepalive without waiting tens of seconds. */
static pj_bool_t run_keepalive(pj_ice_sess *ice)
{
    pj_timer_heap_t *heap = ice->stun_cfg.timer_heap;
    pj_time_val now = {0, 0};
    int id = ice->timer.id;

    return pj_timer_heap_cancel_if_active(heap, &ice->timer, 0) &&
           pj_timer_heap_schedule_w_grp_lock(heap, &ice->timer, &now, id,
                                             ice->grp_lock) == PJ_SUCCESS &&
           pj_timer_heap_poll(heap, NULL) != 0;
}

static void keepalive_destroy(pj_ice_sess *ice)
{
    struct wvp_sess *s = (struct wvp_sess*)ice->user_data;
    pj_grp_lock_handler handler;

    if (!pj_timer_entry_running(&ice->timer) || ice->comp_ka != 1 ||
        pj_stun_session_use_fingerprint(ice->comp[0].stun_sess, PJ_FALSE) ||
        pj_ice_sess_detach_grp_lock(ice, &handler))
    {
        return;
    }
    pj_ice_sess_destroy(ice);
    (*handler)(ice);
    s->ice = NULL;
}

static int keepalive_failure_test(app_sess_t *app)
{
    struct wvp_test t;
    struct wvp_sess a, b;
    unsigned i;
    int rc = -50;

    pj_bzero(&t, sizeof(t));
    pj_bzero(&a, sizeof(a));
    pj_bzero(&b, sizeof(b));
    pj_list_init(&t.txq);
    t.stun_cfg = &app->stun_cfg;
    t.pool = app->pool;
    t.caller = &a;
    t.callee = &b;
    t.comp_cnt = 2;
    if (wvp_create_sess(&t, &a, "ka1", PJ_ICE_SESS_ROLE_CONTROLLING,
                        34105, -2) ||
        wvp_create_sess(&t, &b, "ka2", PJ_ICE_SESS_ROLE_CONTROLLED,
                        34106, -2) ||
        pj_ice_sess_create_check_list(a.ice, &b.ufrag, &b.pass, 2,
                                      b.ice->lcand) ||
        pj_ice_sess_create_check_list(b.ice, &a.ufrag, &a.pass, 2,
                                      a.ice->lcand) ||
        pj_ice_sess_start_check(a.ice) || pj_ice_sess_start_check(b.ice))
    {
        goto done;
    }
    for (i=0; i<200 && !(a.completed && b.completed); ++i)
        wvp_poll(&t, 10);
    if (a.status || b.status || t.shim_err || !pj_list_empty(&t.txq))
        goto done;

    /* Fail the first component with no error callback installed. */
    t.bogon = b.addr;
    pj_stun_session_use_fingerprint(a.ice->comp[0].stun_sess, PJ_FALSE);
    if (!run_keepalive(a.ice) || a.ice->comp_ka != 1 ||
        pj_stun_session_use_fingerprint(a.ice->comp[0].stun_sess, PJ_FALSE) ||
        !pj_list_empty(&t.txq))
    {
        rc = -51; goto done;
    }

    t.bogon = a.addr;
    if (!run_keepalive(a.ice) || pj_list_size(&t.txq) != 1 ||
        t.txq.next->comp_id != 2 || a.ice->comp_ka != 0)
    {
        rc = -52; goto done;
    }

    /* An error callback may destroy the session synchronously. */
    t.bogon = b.addr;
    a.ice->cb.on_ice_destroy = &keepalive_destroy;
    if (!run_keepalive(a.ice) || a.ice) {
        rc = -53; goto done;
    }
    rc = 0;
done:
    if (a.ice) pj_ice_sess_destroy(a.ice);
    if (b.ice) pj_ice_sess_destroy(b.ice);
    return rc;
}

int ice_wait_valid_pair_test(void)
{
    app_sess_t app_sess;
    pj_str_t bogon_ip;
    pj_status_t status;
    int rc = 0;

    PJ_LOG(3,(THIS_FILE, "ICE wait-valid-pair (#4978)"));
    pj_log_push_indent();

    status = create_stun_config(&app_sess);
    if (status != PJ_SUCCESS) {
        pj_log_pop_indent();
        return -10;
    }
    bogon_ip = pj_str((char*)WVP_BOGON_IP);

    rc = keepalive_failure_test(&app_sess);
    if (rc)
        goto on_return;

    /* --- Sub-test 1: recovery via incoming check ---
     * Callee's own checks (to the bogon) all fail to send, but the caller can
     * reach the callee, so the callee should form a peer-reflexive valid pair
     * and complete successfully instead of failing immediately.
     */
    {
        struct wvp_test t;
        struct wvp_sess caller, callee;
        pj_ice_sess_cand rcand;
        unsigned i;

        PJ_LOG(3,(THIS_FILE, INDENT "recovery: callee's checks fail to send "
                  "but caller reaches callee"));

        pj_bzero(&t, sizeof(t));
        pj_bzero(&caller, sizeof(caller));
        pj_bzero(&callee, sizeof(callee));
        t.stun_cfg = &app_sess.stun_cfg;
        t.pool = app_sess.pool;
        pj_list_init(&t.txq);
        pj_sockaddr_init(pj_AF_INET(), &t.bogon, &bogon_ip, WVP_BOGON_PORT);
        t.caller = &caller;
        t.callee = &callee;

        if ((rc=wvp_create_sess(&t, &caller, "wvpUA1",
                                PJ_ICE_SESS_ROLE_CONTROLLING, 34101, -2))) {
            rc = -20; goto s1_done;
        }
        if ((rc=wvp_create_sess(&t, &callee, "wvpUA2",
                                PJ_ICE_SESS_ROLE_CONTROLLED, 34102, -2))) {
            rc = -21; goto s1_done;
        }

        /* Caller's remote candidate is the callee's real (reachable) addr. */
        wvp_init_rcand(&rcand, &callee.addr);
        if (pj_ice_sess_create_check_list(caller.ice, &callee.ufrag,
                                          &callee.pass, 1, &rcand)) {
            rc = -22; goto s1_done;
        }
        /* Callee's remote candidate is the unreachable bogon. */
        wvp_init_rcand(&rcand, &t.bogon);
        if (pj_ice_sess_create_check_list(callee.ice, &caller.ufrag,
                                          &caller.pass, 1, &rcand)) {
            rc = -23; goto s1_done;
        }

        pj_ice_sess_start_check(caller.ice);
        pj_ice_sess_start_check(callee.ice);

        for (i=0; i<80 && !(caller.completed && callee.completed); ++i)
            wvp_poll(&t, 100);

        if (!callee.completed) {
            PJ_LOG(1,(THIS_FILE, INDENT "err: callee did not complete"));
            rc = -25; goto s1_done;
        }
        if (callee.status != PJ_SUCCESS) {
            PJ_LOG(1,(THIS_FILE, INDENT "err: callee failed to recover, "
                      "status=%d", callee.status));
            rc = -26; goto s1_done;
        }
        /* The controlling side must complete successfully too. */
        if (!caller.completed || caller.status != PJ_SUCCESS) {
            PJ_LOG(1,(THIS_FILE, INDENT "err: caller did not complete "
                      "successfully, completed=%d status=%d",
                      caller.completed, caller.status));
            rc = -27; goto s1_done;
        }
        if (t.shim_err) {
            PJ_LOG(1,(THIS_FILE, INDENT "err: transport shim saw an "
                      "unexpected packet"));
            rc = -28; goto s1_done;
        }
        PJ_LOG(3,(THIS_FILE, INDENT "ok: callee recovered via incoming check"));

    s1_done:
        if (caller.ice) pj_ice_sess_destroy(caller.ice);
        if (callee.ice) pj_ice_sess_destroy(callee.ice);
        pj_list_init(&t.txq);
        if (rc) goto on_return;
    }

    /* --- Sub-test 2: bounded failure on timeout ---
     * Callee's checks fail to send and nobody reaches it. It must not fail
     * immediately (grace timer), but must eventually fail after the timeout.
     */
    {
        struct wvp_test t;
        struct wvp_sess callee;
        pj_ice_sess_cand rcand;
        unsigned i;

        PJ_LOG(3,(THIS_FILE, INDENT "timeout: no peer, fail after grace "
                  "period (500ms)"));

        pj_bzero(&t, sizeof(t));
        pj_bzero(&callee, sizeof(callee));
        t.stun_cfg = &app_sess.stun_cfg;
        t.pool = app_sess.pool;
        pj_list_init(&t.txq);
        pj_sockaddr_init(pj_AF_INET(), &t.bogon, &bogon_ip, WVP_BOGON_PORT);
        t.callee = &callee;

        if ((rc=wvp_create_sess(&t, &callee, "wvpUA3",
                                PJ_ICE_SESS_ROLE_CONTROLLED, 34103, 500))) {
            rc = -30; goto s2_done;
        }
        wvp_init_rcand(&rcand, &t.bogon);
        if (pj_ice_sess_create_check_list(callee.ice, &callee.ufrag,
                                          &callee.pass, 1, &rcand)) {
            rc = -31; goto s2_done;
        }

        pj_ice_sess_start_check(callee.ice);

        /* Within the grace period the agent must NOT have failed yet. */
        wvp_poll(&t, 200);
        if (callee.completed) {
            PJ_LOG(1,(THIS_FILE, INDENT "err: failed during grace period "
                      "(status=%d)", callee.status));
            rc = -32; goto s2_done;
        }

        /* After the grace period it must fail. */
        for (i=0; i<10 && !callee.completed; ++i)
            wvp_poll(&t, 100);
        if (!callee.completed) {
            PJ_LOG(1,(THIS_FILE, INDENT "err: did not fail after grace"));
            rc = -33; goto s2_done;
        }
        if (callee.status == PJ_SUCCESS) {
            PJ_LOG(1,(THIS_FILE, INDENT "err: unexpected success"));
            rc = -34; goto s2_done;
        }
        if (t.shim_err) {
            PJ_LOG(1,(THIS_FILE, INDENT "err: transport shim saw an "
                      "unexpected packet"));
            rc = -35; goto s2_done;
        }
        PJ_LOG(3,(THIS_FILE, INDENT "ok: deferred then failed on timeout"));

    s2_done:
        if (callee.ice) pj_ice_sess_destroy(callee.ice);
        pj_list_init(&t.txq);
        if (rc) goto on_return;
    }

    /* --- Sub-test 3: disabled grace (-1) restores immediate failure --- */
    {
        struct wvp_test t;
        struct wvp_sess callee;
        pj_ice_sess_cand rcand;
        unsigned i;

        PJ_LOG(3,(THIS_FILE, INDENT "disabled: timeout=-1 fails immediately"));

        pj_bzero(&t, sizeof(t));
        pj_bzero(&callee, sizeof(callee));
        t.stun_cfg = &app_sess.stun_cfg;
        t.pool = app_sess.pool;
        pj_list_init(&t.txq);
        pj_sockaddr_init(pj_AF_INET(), &t.bogon, &bogon_ip, WVP_BOGON_PORT);
        t.callee = &callee;

        if ((rc=wvp_create_sess(&t, &callee, "wvpUA4",
                                PJ_ICE_SESS_ROLE_CONTROLLED, 34104, -1))) {
            rc = -40; goto s3_done;
        }
        wvp_init_rcand(&rcand, &t.bogon);
        if (pj_ice_sess_create_check_list(callee.ice, &callee.ufrag,
                                          &callee.pass, 1, &rcand)) {
            rc = -41; goto s3_done;
        }

        pj_ice_sess_start_check(callee.ice);

        /* Should fail almost immediately (well within the 500ms that would
         * apply if the grace timer were active).
         */
        for (i=0; i<5 && !callee.completed; ++i)
            wvp_poll(&t, 20);
        if (!callee.completed) {
            PJ_LOG(1,(THIS_FILE, INDENT "err: did not fail immediately"));
            rc = -42; goto s3_done;
        }
        if (callee.status == PJ_SUCCESS) {
            PJ_LOG(1,(THIS_FILE, INDENT "err: unexpected success"));
            rc = -43; goto s3_done;
        }
        if (t.shim_err) {
            PJ_LOG(1,(THIS_FILE, INDENT "err: transport shim saw an "
                      "unexpected packet"));
            rc = -44; goto s3_done;
        }
        PJ_LOG(3,(THIS_FILE, INDENT "ok: failed immediately when disabled"));

    s3_done:
        if (callee.ice) pj_ice_sess_destroy(callee.ice);
        pj_list_init(&t.txq);
        if (rc) goto on_return;
    }

on_return:
    destroy_stun_config(&app_sess);
    pj_log_pop_indent();

    return rc;
}

#if PJ_HAS_TCP
/* Both components advertise port 9. Neither may bind or listen on it. */
static int tcp_mapping_run(unsigned transports, pj_uint16_t local_port)
{
    app_sess_t app;
    pj_ice_strans_cfg cfg;
    pj_ice_strans_cb cb;
    pj_ice_strans *ice = NULL;
    pj_ice_sess_cb sess_cb;
    pj_ice_sess *agent = NULL;
    pj_ice_sess_cand remote[2];
    pj_str_t ufrag = pj_str((char*)"remote");
    pj_str_t local = pj_str((char*)"127.0.0.1");
    pj_str_t mapped = pj_str((char*)"192.0.2.1");
    pj_stun_sock_cfg *map;
    unsigned i, comp_cnt = PJ_MIN(2, PJ_ICE_MAX_COMP);
    int rc = 0;

    if (create_stun_config(&app) != PJ_SUCCESS)
        return -10;
    pj_ice_strans_cfg_default(&cfg);
    cfg.stun_cfg = app.stun_cfg;
    cfg.stun_tp_cnt = transports;
    pj_ice_strans_stun_cfg_default(&cfg.stun_tp[0]);
    cfg.stun_tp[0].conn_type = PJ_STUN_TP_TCP;
    cfg.stun_tp[0].loop_addr = PJ_TRUE;
    if (pj_sockaddr_init(pj_AF_INET(), &cfg.stun_tp[0].cfg.bound_addr,
                         &local, 0))
    {
        rc = -11; goto done;
    }
    cfg.stun_tp[transports-1] = cfg.stun_tp[0];
    map = &cfg.stun_tp[transports-1].cfg;
    map->user_mapping_cnt = comp_cnt;
    for (i=0; i<map->user_mapping_cnt; ++i) {
        map->user_mapping[i].tp_type = PJ_CAND_TCP_ACTIVE;
        if (pj_sockaddr_init(pj_AF_INET(), &map->user_mapping[i].local_addr,
                             &local, local_port) ||
            pj_sockaddr_init(pj_AF_INET(), &map->user_mapping[i].mapped_addr,
                             &mapped, 9))
        {
            rc = -12; goto done;
        }
    }
    pj_bzero(&cb, sizeof(cb));
    map->user_mapping[0].tp_type = PJ_CAND_UDP;
    if (pj_ice_strans_create("mismatch", &cfg, comp_cnt, NULL, &cb, &ice)
        != PJ_EINVAL)
    {
        rc = -12; goto done;
    }
    map->user_mapping[0].tp_type = PJ_CAND_TCP_ACTIVE;
    if (pj_ice_strans_create("mapped", &cfg, comp_cnt, NULL, &cb, &ice) ||
        pj_ice_strans_init_ice(ice, PJ_ICE_SESS_ROLE_CONTROLLING, NULL, NULL))
    {
        rc = -13; goto done;
    }
    pj_bzero(&sess_cb, sizeof(sess_cb));
    sess_cb.on_tx_pkt = &wvp_on_tx_pkt;
    sess_cb.on_rx_data = &wvp_on_rx_data;
    if (pj_ice_sess_create(&cfg.stun_cfg, "pairs",
                           PJ_ICE_SESS_ROLE_CONTROLLING, comp_cnt, &sess_cb,
                           NULL, NULL, NULL, &agent))
    {
        rc = -16; goto done;
    }
    for (i=0; i<map->user_mapping_cnt; ++i) {
        pj_ice_sess_cand c[PJ_ICE_ST_MAX_CAND];
        pj_sockaddr addr = map->user_mapping[i].local_addr;
        unsigned j, id, count = PJ_ARRAY_SIZE(c);
        pj_bool_t found = PJ_FALSE;

        if (pj_ice_strans_enum_cands(ice, i+1, &count, c)) {
            rc = -14; goto done;
        }
        for (j=0; j<count; ++j) {
            unsigned k;

            if (pj_ice_sess_add_cand(agent, i+1, c[j].transport_id,
                                     c[j].type, c[j].local_pref,
                                     &c[j].foundation, &c[j].addr,
                                     &c[j].base_addr, &c[j].rel_addr,
                                     pj_sockaddr_get_len(&c[j].addr), &id,
                                     c[j].transport))
            {
                rc = -17; goto done;
            }
            if (c[j].type != PJ_ICE_CAND_TYPE_SRFLX ||
                c[j].transport != PJ_CAND_TCP_ACTIVE ||
                pj_sockaddr_cmp(&c[j].addr, &map->user_mapping[i].mapped_addr))
            {
                continue;
            }
            for (k=0; k<count; ++k) {
                if (c[k].type == PJ_ICE_CAND_TYPE_HOST &&
                    c[k].transport == PJ_CAND_TCP_ACTIVE &&
                    c[k].transport_id == c[j].transport_id &&
                    pj_sockaddr_get_port(&c[k].addr) == 9 &&
                    pj_sockaddr_get_port(&c[k].base_addr) > 9 &&
                    !pj_sockaddr_cmp(&c[k].base_addr, &c[j].base_addr))
                {
                    found = PJ_TRUE;
                    break;
                }
            }
        }
        if (!found || pj_sockaddr_set_port(&addr, (pj_uint16_t)(34560+i))) {
            rc = -15; goto done;
        }
        wvp_init_rcand(&remote[i], &addr);
        remote[i].comp_id = (pj_uint8_t)(i+1);
        remote[i].transport = PJ_CAND_TCP_PASSIVE;
    }
    if (pj_ice_sess_create_check_list(agent, &ufrag, &agent->rx_pass,
                                       comp_cnt, remote))
    {
        rc = -18; goto done;
    }
    for (i=0; i<agent->clist.count; ++i) {
        const pj_ice_sess_check *c = &agent->clist.checks[i];
        if (c->lcand->comp_id != c->rcand->comp_id) {
            rc = -19; goto done;
        }
    }
    if (agent->clist.count != comp_cnt)
        rc = -20;
done:
    if (agent) pj_ice_sess_destroy(agent);
    if (ice) pj_ice_strans_destroy(ice);
    destroy_stun_config(&app);
    return rc;
}

int ice_tcp_mapping_test(void)
{
    int rc = tcp_mapping_run(1, 45679);
    if (rc || PJ_ICE_MAX_STUN < 2)
        return rc;
    return tcp_mapping_run(2, 9);
}

int ice_tcp_frame_test(void)
{
    pj_pool_t *pool;
    ice_tcp_reader a, b;
    pj_uint8_t chunk1[] = {0};
    pj_uint8_t chunk2[] = {0, 3, 'o'};
    pj_uint8_t chunk3[] = {2, 'a', 'b', 0, 0, 0, 1, 'c'};
    pj_uint8_t chunk4[] = {'n', 'e'};
    pj_uint8_t *in, *frame;
    pj_size_t left;
    unsigned len;
    int rc = 0;

    pool = pj_pool_create(mem, "tcp-frames", 512, 512, NULL);
    if (!pool)
        return -10;
    pj_bzero(&a, sizeof(a));
    pj_bzero(&b, sizeof(b));
    in = chunk1;
    left = sizeof(chunk1);
    if (ice_tcp_read_frame(&a, pool, &in, &left, &frame, &len)
        != PJ_EPENDING || left)
    {
        rc = -11; goto done;
    }
    in = chunk2;
    left = sizeof(chunk2);
    if (ice_tcp_read_frame(&b, pool, &in, &left, &frame, &len)
        != PJ_EPENDING || left)
    {
        rc = -12; goto done;
    }
    in = chunk3;
    left = sizeof(chunk3);
    if (ice_tcp_read_frame(&a, pool, &in, &left, &frame, &len) ||
        len != 2 || pj_memcmp(frame, "ab", 2) ||
        ice_tcp_read_frame(&a, pool, &in, &left, &frame, &len) ||
        len != 1 || *frame != 'c' || left)
    {
        rc = -13; goto done;
    }
    in = chunk4;
    left = sizeof(chunk4);
    if (ice_tcp_read_frame(&b, pool, &in, &left, &frame, &len) ||
        len != 3 || pj_memcmp(frame, "one", 3) || left)
    {
        rc = -14;
    }
done:
    pj_pool_release(pool);
    return rc;
}

static pj_status_t tcp_pending(pj_ice_sess *ice, unsigned id)
{
    PJ_UNUSED_ARG(ice);
    PJ_UNUSED_ARG(id);
    return PJ_EPENDING;
}

static pj_status_t tcp_open_failed(pj_ice_sess *ice, unsigned id)
{
    PJ_UNUSED_ARG(ice);
    PJ_UNUSED_ARG(id);
    return PJ_EINVALIDOP;
}

static int default_passive_tcp_run(pj_bool_t incoming)
{
    app_sess_t app;
    struct wvp_test t;
    struct wvp_sess a, b;
    pj_ice_sess_cand remote[2];
    pj_str_t fnd = pj_str((char*)"Ha");
    unsigned id, i;
    int rc = 0;

    if (create_stun_config(&app) != PJ_SUCCESS)
        return -10;
    pj_bzero(&t, sizeof(t));
    pj_bzero(&a, sizeof(a));
    pj_bzero(&b, sizeof(b));
    pj_list_init(&t.txq);
    t.stun_cfg = &app.stun_cfg;
    t.pool = app.pool;
    t.caller = &a;
    t.callee = &b;
    a.transport = PJ_CAND_TCP_PASSIVE;
    b.transport = PJ_CAND_TCP_ACTIVE;
    if (wvp_create_sess(&t, &a, "mixed", PJ_ICE_SESS_ROLE_CONTROLLING,
                        34510, -2) ||
        wvp_create_sess(&t, &b, "active", PJ_ICE_SESS_ROLE_CONTROLLED,
                        34511, -2) ||
        pj_ice_sess_add_cand(a.ice, 1, WVP_TP_ID,
                             PJ_ICE_CAND_TYPE_HOST, 65534, &fnd,
                             &a.addr, &a.addr, &a.addr,
                             pj_sockaddr_get_len(&a.addr), &id,
                             PJ_CAND_TCP_ACTIVE))
    {
        rc = -11; goto done;
    }
    if (pj_sockaddr_set_port(&a.ice->lcand[id].addr, 9) ||
        pj_sockaddr_set_port(&b.ice->lcand[0].addr, 9))
    {
        rc = -12; goto done;
    }
    a.ice->opt.agent_passive_timeout = 1000;
    a.ice->cb.wait_tcp_connection = &tcp_open_failed;
    b.ice->cb.wait_tcp_connection = &tcp_pending;
    remote[0] = b.ice->lcand[0];
    wvp_init_rcand(&remote[1], &b.addr);
    remote[1].transport = PJ_CAND_TCP_PASSIVE;
    if (pj_ice_sess_create_check_list(a.ice, &b.ufrag, &b.pass, 2, remote) ||
        a.ice->clist.count != 1 || pj_ice_sess_start_check(a.ice))
    {
        rc = -13; goto done;
    }
    pj_timer_heap_poll(t.stun_cfg->timer_heap, NULL);
    if (a.ice->clist.checks[0].state != PJ_ICE_SESS_CHECK_STATE_FAILED ||
        a.ice->is_complete || !pj_timer_entry_running(&a.ice->timer))
    {
        rc = -14; goto done;
    }
    if (incoming) {
        if (pj_ice_sess_create_check_list(b.ice, &a.ufrag, &a.pass, 1,
                                           a.ice->lcand) ||
            pj_ice_sess_start_check(b.ice))
        {
            rc = -15; goto done;
        }
        pj_timer_heap_poll(t.stun_cfg->timer_heap, NULL);
        ice_sess_on_peer_connection(b.ice, WVP_TP_ID, PJ_SUCCESS, &a.addr);
    }
    for (i=0; i<200 && !a.completed; ++i)
        wvp_poll(&t, 10);
    if (t.shim_err || !a.completed ||
        a.status != (incoming ? PJ_SUCCESS : PJNATH_EICEFAILED) ||
        (incoming && (!a.ice->comp[0].nominated_check ||
          a.ice->comp[0].nominated_check->lcand->transport !=
              PJ_CAND_TCP_PASSIVE)))
    {
        rc = -16;
    }
done:
    if (a.ice) pj_ice_sess_destroy(a.ice);
    if (b.ice) pj_ice_sess_destroy(b.ice);
    destroy_stun_config(&app);
    return rc;
}

/* A passive listener must accept checks before or after the SDP answer.
 * Without a caller it must eventually fail, not wait indefinitely.
 */
static int passive_tcp_run(pj_bool_t early, pj_bool_t fail_trigger,
                           pj_bool_t trickle, pj_bool_t separate_end)
{
    app_sess_t app;
    struct wvp_test t;
    struct wvp_sess a, b;
    pj_ice_sess_options opt;
    unsigned count;
    unsigned i;
    int rc = 0;

    if (create_stun_config(&app) != PJ_SUCCESS)
        return -10;
    pj_bzero(&t, sizeof(t));
    pj_bzero(&a, sizeof(a));
    pj_bzero(&b, sizeof(b));
    app.stun_cfg.rto_msec = 50;
    t.stun_cfg = &app.stun_cfg;
    t.pool = app.pool;
    pj_list_init(&t.txq);
    t.caller = &a;
    t.callee = &b;
    a.transport = PJ_CAND_TCP_ACTIVE;
    b.transport = PJ_CAND_TCP_PASSIVE;
    if (wvp_create_sess(&t, &a, "active", PJ_ICE_SESS_ROLE_CONTROLLING,
                        34510, -2) ||
        wvp_create_sess(&t, &b, "passive", PJ_ICE_SESS_ROLE_CONTROLLED,
                        34511, -2))
    {
        rc = -11; goto done;
    }
    a.ice->cb.wait_tcp_connection = &tcp_pending;
    pj_sockaddr_set_port(&a.ice->lcand[0].addr, 9);
    pj_ice_sess_options_default(&opt);
    opt.agent_passive_timeout = opt.wait_valid_pair_timeout = 200;
    if (pj_ice_sess_set_options(a.ice, &opt) ||
        pj_ice_sess_set_options(b.ice, &opt) ||
        pj_ice_sess_get_options(a.ice, &opt) || opt.aggressive ||
        pj_ice_sess_get_options(b.ice, &opt) || opt.aggressive)
    {
        rc = -12; goto done;
    }
    if (early) {
        if (pj_ice_sess_create_check_list(a.ice, &b.ufrag, &b.pass, 1,
                                           b.ice->lcand) ||
            pj_ice_sess_start_check(a.ice))
        {
            rc = -13; goto done;
        }
        for (i=0; i<200 && !a.completed; ++i) {
            wvp_poll(&t, 5);
            if (a.ice->clist.checks[0].state ==
                PJ_ICE_SESS_CHECK_STATE_PENDING)
            {
                ice_sess_on_peer_connection(a.ice, WVP_TP_ID, PJ_SUCCESS,
                                            &b.addr);
            }
        }
        if (!a.completed || a.status != PJ_SUCCESS ||
            !a.ice->comp[0].nominated_check)
        {
            rc = -14; goto done;
        }
    }

    count = trickle ? 0 : 1;
    if (trickle) {
        opt.trickle = PJ_ICE_SESS_TRICKLE_FULL;
        if (pj_ice_sess_set_options(b.ice, &opt)) {
            rc = -21; goto done;
        }
    }
    if (pj_ice_sess_create_check_list(b.ice, &a.ufrag, &a.pass, count,
                                       a.ice->lcand) ||
        b.ice->clist.count != 0 || pj_ice_sess_start_check(b.ice))
    {
        rc = -15; goto done;
    }
    if (trickle) {
        if (pj_ice_sess_update_check_list(b.ice, &a.ufrag, &a.pass, 1,
                                           a.ice->lcand, !separate_end) ||
            (separate_end &&
             pj_ice_sess_update_check_list(b.ice, NULL, NULL, 0, NULL,
                                             PJ_TRUE)) ||
            b.ice->clist.count || b.ice->is_trickling ||
            !pj_timer_entry_running(&b.ice->timer))
        {
            rc = -22; goto done;
        }
    }
    if (!early && b.ice->is_complete) {
        rc = -16; goto done;
    }
    if (early) {
        /* A passive check must not retransmit while awaiting a response. */
        count = pj_list_size(&t.txq);
        for (i=0; i<50 && pj_list_size(&t.txq)==count; ++i) {
            pj_timer_heap_poll(t.stun_cfg->timer_heap, NULL);
            pj_thread_sleep(5);
        }
        if (!count || pj_list_size(&t.txq) != count) {
            rc = -18; goto done;
        }
    } else if (fail_trigger) {
        /* A late incoming check creates a pair, but its socket has closed. */
        t.bogon = a.addr;
        if (pj_ice_sess_create_check_list(a.ice, &b.ufrag, &b.pass, 1,
                                           b.ice->lcand) ||
            pj_ice_sess_start_check(a.ice))
        {
            rc = -19; goto done;
        }
        pj_timer_heap_poll(t.stun_cfg->timer_heap, NULL);
        ice_sess_on_peer_connection(a.ice, WVP_TP_ID, PJ_SUCCESS, &b.addr);
    }
    for (i=0; i<200 && !b.completed; ++i)
        wvp_poll(&t, 5);
    if (fail_trigger && (b.ice->clist.count != 1 ||
        b.ice->clist.checks[0].state != PJ_ICE_SESS_CHECK_STATE_FAILED))
    {
        rc = -20; goto done;
    }
    if (t.shim_err || !b.completed ||
        (early && (b.status != PJ_SUCCESS ||
                   !b.ice->comp[0].nominated_check)) ||
        (!early && b.status != PJNATH_EICEFAILED))
    {
        rc = -17;
    }
done:
    if (a.ice) pj_ice_sess_destroy(a.ice);
    if (b.ice) pj_ice_sess_destroy(b.ice);
    destroy_stun_config(&app);
    return rc;
}

/* Trickle candidates both while the passive triggered check is in flight
 * and after it succeeds, before the controlling listener nominates it.
 */
static int trickle_passive_tcp_run(void)
{
    app_sess_t app;
    struct wvp_test t;
    struct wvp_sess a, b;
    pj_ice_sess_options opt;
    pj_ice_sess_cand other;
    pj_sockaddr mapped;
    pj_str_t public_ip = pj_str((char*)"192.0.2.1");
    pj_str_t ip = pj_str((char*)"127.0.0.2");
    unsigned i;
    int rc = 0;

    if (create_stun_config(&app) != PJ_SUCCESS)
        return -30;
    pj_bzero(&t, sizeof(t));
    pj_bzero(&a, sizeof(a));
    pj_bzero(&b, sizeof(b));
    pj_list_init(&t.txq);
    t.stun_cfg = &app.stun_cfg;
    t.pool = app.pool;
    t.caller = &a;
    t.callee = &b;
    a.transport = PJ_CAND_TCP_ACTIVE;
    b.transport = PJ_CAND_TCP_PASSIVE;
    a.mapped = &mapped;
    if (pj_sockaddr_init(pj_AF_INET(), &mapped, &public_ip, 9) ||
        wvp_create_sess(&t, &a, "active", PJ_ICE_SESS_ROLE_CONTROLLED,
                        34510, -2) ||
        wvp_create_sess(&t, &b, "passive", PJ_ICE_SESS_ROLE_CONTROLLING,
                        34511, -2))
    {
        rc = -31; goto done;
    }
    a.ice->cb.wait_tcp_connection = &tcp_pending;
    pj_ice_sess_options_default(&opt);
    opt.aggressive = PJ_FALSE;
    opt.trickle = PJ_ICE_SESS_TRICKLE_FULL;
    opt.nominated_check_delay = 30000;
    if (pj_ice_sess_set_options(b.ice, &opt) ||
        pj_ice_sess_create_check_list(b.ice, &a.ufrag, &a.pass, 0, NULL) ||
        pj_ice_sess_start_check(b.ice) ||
        pj_ice_sess_create_check_list(a.ice, &b.ufrag, &b.pass, 1,
                                       b.ice->lcand) ||
        pj_ice_sess_start_check(a.ice))
    {
        rc = -32; goto done;
    }
    pj_timer_heap_poll(t.stun_cfg->timer_heap, NULL);
    ice_sess_on_peer_connection(a.ice, WVP_TP_ID, PJ_SUCCESS, &b.addr);
    if (pj_list_empty(&t.txq)) {
        rc = -33; goto done;
    }
    wvp_deliver_next(&t);
    if (pj_ice_sess_update_check_list(b.ice, &a.ufrag, &a.pass, 1,
                                       a.ice->lcand, PJ_FALSE) ||
        b.ice->clist.count != 1 ||
        b.ice->clist.checks[0].state != PJ_ICE_SESS_CHECK_STATE_IN_PROGRESS)
    {
        rc = -34; goto done;
    }
    wvp_poll(&t, 0);
    other = a.ice->lcand[0];
    if (!b.ice->comp[0].valid_check || b.ice->is_nominating ||
        pj_sockaddr_init(pj_AF_INET(), &other.addr, &ip, 9) ||
        pj_ice_sess_update_check_list(b.ice, &a.ufrag, &a.pass, 1,
                                       &other, PJ_FALSE) ||
        b.ice->clist.count != 1 ||
        b.ice->clist.checks[0].state != PJ_ICE_SESS_CHECK_STATE_SUCCEEDED)
    {
        rc = -35; goto done;
    }
    if (pj_ice_sess_update_check_list(b.ice, NULL, NULL, 0, NULL, PJ_TRUE)) {
        rc = -36; goto done;
    }
    for (i=0; i<200 && (!a.completed || !b.completed); ++i)
        wvp_poll(&t, 5);
    if (t.shim_err || a.status != PJ_SUCCESS || b.status != PJ_SUCCESS ||
        !a.ice->comp[0].nominated_check || !b.ice->comp[0].nominated_check ||
        a.ice->comp[0].nominated_check->lcand->type !=
            PJ_ICE_CAND_TYPE_PRFLX ||
        a.ice->comp[0].nominated_check->lcand->transport !=
            PJ_CAND_TCP_ACTIVE ||
        b.ice->comp[0].nominated_check->rcand->transport !=
            PJ_CAND_TCP_ACTIVE ||
        pj_sockaddr_cmp(&b.ice->comp[0].nominated_check->rcand->addr,
                        &a.addr))
    {
        rc = -37;
    }
done:
    if (a.ice) pj_ice_sess_destroy(a.ice);
    if (b.ice) pj_ice_sess_destroy(b.ice);
    destroy_stun_config(&app);
    return rc;
}

int ice_passive_tcp_test(void)
{
    int rc = passive_tcp_run(PJ_TRUE, PJ_FALSE, PJ_FALSE, PJ_FALSE);
    if (!rc)
        rc = passive_tcp_run(PJ_FALSE, PJ_FALSE, PJ_FALSE, PJ_FALSE);
    if (!rc)
        rc = passive_tcp_run(PJ_FALSE, PJ_FALSE, PJ_TRUE, PJ_FALSE);
    if (!rc)
        rc = passive_tcp_run(PJ_FALSE, PJ_FALSE, PJ_TRUE, PJ_TRUE);
    if (!rc)
        rc = trickle_passive_tcp_run();
    if (!rc)
        rc = default_passive_tcp_run(PJ_TRUE);
    if (!rc)
        rc = default_passive_tcp_run(PJ_FALSE);
    return rc;
}

int ice_tcp_failed_trigger_test(void)
{
    return passive_tcp_run(PJ_FALSE, PJ_TRUE, PJ_FALSE, PJ_FALSE);
}

static pj_status_t tcp_record_close(pj_ice_sess *ice, unsigned id)
{
    struct wvp_sess *s = (struct wvp_sess*)ice->user_data;
    struct wvp_test *t = s->test;

    const pj_ice_sess_check *c = &ice->clist.checks[id];

    if (!c->tdata || c->state != PJ_ICE_SESS_CHECK_STATE_FAILED ||
        pj_sockaddr_cmp(&c->rcand->addr, &t->bogon))
    {
        t->shim_err = PJ_TRUE;
    }
    ++t->tcp_closes;
    return PJ_SUCCESS;
}

/* The backup socket is still connecting when nomination succeeds or
 * fails. Neither outcome may leave its unsent STUN request behind.
 */
static int tcp_completion_run(pj_bool_t fail_nomination)
{
    app_sess_t app;
    struct wvp_test t;
    struct wvp_sess a, b;
    pj_ice_sess_cand remote[2];
    pj_ice_sess_check *chosen, *backup;
    unsigned i;
    int rc = 0;

    if (create_stun_config(&app) != PJ_SUCCESS)
        return -30;
    pj_bzero(&t, sizeof(t));
    pj_bzero(&a, sizeof(a));
    pj_bzero(&b, sizeof(b));
    t.stun_cfg = &app.stun_cfg;
    t.pool = app.pool;
    pj_list_init(&t.txq);
    t.caller = &a;
    t.callee = &b;
    a.transport = PJ_CAND_TCP_ACTIVE;
    b.transport = PJ_CAND_TCP_PASSIVE;
    if (wvp_create_sess(&t, &a, "caller", PJ_ICE_SESS_ROLE_CONTROLLING,
                        34510, -2) ||
        wvp_create_sess(&t, &b, "peer", PJ_ICE_SESS_ROLE_CONTROLLED,
                        34511, -2))
    {
        rc = -31; goto done;
    }
    a.ice->opt.aggressive = b.ice->opt.aggressive = PJ_FALSE;
    a.ice->opt.nominated_check_delay = 0;
    a.ice->cb.wait_tcp_connection = &tcp_pending;
    a.ice->cb.close_tcp_connection = &tcp_record_close;
    remote[0] = remote[1] = b.ice->lcand[0];
    --remote[1].prio;
    if (pj_sockaddr_set_port(&remote[1].addr, 34512) ||
        pj_ice_sess_create_check_list(a.ice, &b.ufrag, &b.pass, 2, remote) ||
        a.ice->clist.count != 2 || pj_ice_sess_start_check(a.ice))
    {
        rc = -32; goto done;
    }
    t.bogon = remote[1].addr;
    chosen = &a.ice->clist.checks[0];
    backup = &a.ice->clist.checks[1];
    for (i=0; i<200 && !backup->tdata; ++i)
        wvp_poll(&t, 5);
    if (!chosen->tdata || !backup->tdata ||
        backup->state != PJ_ICE_SESS_CHECK_STATE_PENDING)
    {
        rc = -33; goto done;
    }
    ice_sess_on_peer_connection(a.ice, WVP_TP_ID, PJ_SUCCESS, &b.addr);
    for (i=0; i<200 && !chosen->nominated; ++i)
        wvp_poll(&t, 5);
    if (!chosen->nominated ||
        chosen->state != PJ_ICE_SESS_CHECK_STATE_PENDING)
    {
        rc = -34; goto done;
    }
    /* Before nomination completes the peer can still be using another
     * validated connection to the same endpoint. */
    {
        pj_ice_sess_checklist *valid = &a.ice->valid_list;
        ice_tcp_input input;
        char data[] = "early";
        pj_status_t status;

        if (valid->count != 1) {
            rc = -39; goto done;
        }
        pj_bzero(&input, sizeof(input));
        input.id = 2;
        valid->checks[1] = valid->checks[0];
        valid->checks[1].tcp_id = input.id;
        ++valid->count;
        status = ice_sess_rx_pkt(a.ice, 1, WVP_TP_ID, data, sizeof(data),
                                 &b.addr, pj_sockaddr_get_len(&b.addr),
                                 &input);
        --valid->count;
        if (status != PJ_SUCCESS) {
            rc = -40; goto done;
        }
    }
    ice_sess_on_peer_connection(a.ice, WVP_TP_ID,
                                fail_nomination ? PJ_ETIMEDOUT : PJ_SUCCESS,
                                &b.addr);
    for (i=0; i<200 && !a.completed; ++i)
        wvp_poll(&t, 5);
    if (!a.completed ||
        a.status != (fail_nomination ? PJNATH_EICEFAILED : PJ_SUCCESS))
    {
        rc = -35; goto done;
    }
    if (backup->tdata || backup->state != PJ_ICE_SESS_CHECK_STATE_FAILED ||
        t.tcp_closes != 1 || pj_timer_entry_running(&a.ice->timer_connect))
    {
        rc = fail_nomination ? -36 : -37; goto done;
    }
    ice_sess_on_peer_connection(a.ice, WVP_TP_ID, PJ_SUCCESS, &t.bogon);
    if (t.shim_err || t.tcp_closes != 1 || !pj_list_empty(&t.txq))
        rc = -38;
done:
    if (a.ice) pj_ice_sess_destroy(a.ice);
    if (b.ice) pj_ice_sess_destroy(b.ice);
    destroy_stun_config(&app);
    return rc;
}

struct tcp_connect_results
{
    unsigned connected;
    unsigned stream_id;
    pj_status_t error;
    unsigned received;
    unsigned sent;
    pj_sockaddr peer;
};

static pj_bool_t tcp_test_rx(pj_stun_sock *sock, void *pkt, unsigned len,
                             const pj_sockaddr_t *peer, unsigned addr_len)
{
    struct tcp_connect_results *r = pj_stun_sock_get_user_data(sock);
    PJ_UNUSED_ARG(addr_len);
    if (len != 8 || r->received >= 3 ||
        ((pj_uint8_t*)pkt)[0] != r->received+1 ||
        ((pj_uint8_t*)pkt)[7] != r->received+1)
    {
        r->error = PJ_EINVAL;
    }
    ++r->received;
    pj_sockaddr_cp(&r->peer, peer);
    return PJ_TRUE;
}

static pj_bool_t tcp_test_sent(pj_stun_sock *sock, pj_ioqueue_op_key_t *key,
                               pj_ssize_t sent)
{
    struct tcp_connect_results *r = pj_stun_sock_get_user_data(sock);
    if (sent != 8 || key)
        r->error = PJ_EINVAL;
    ++r->sent;
    return PJ_TRUE;
}

static pj_bool_t tcp_test_on_status(pj_stun_sock *sock, pj_stun_sock_op op,
                                    pj_status_t status)
{
    PJ_UNUSED_ARG(sock);
    PJ_UNUSED_ARG(op);
    return status == PJ_SUCCESS;
}

static void tcp_test_notify(pj_stun_sock *sock, pj_status_t status,
                            const pj_sockaddr *peer, const pj_uint8_t *tsx_id,
                            pj_bool_t reset)
{
    struct tcp_connect_results *results = pj_stun_sock_get_user_data(sock);
    PJ_UNUSED_ARG(peer);

    if (!reset) {
        if (status != PJ_SUCCESS)
            results->error = status;
        else if (tsx_id[0] > 1)
            results->error = PJ_EINVAL;
        else {
            const ice_tcp_input *input = ice_tcp_current(sock);
            if (!input || !input->id) {
                results->error = PJ_EINVAL;
                return;
            }
            results->stream_id = input->id;
            results->connected |= 1U << tsx_id[0];
        }
    }
}

static int tcp_same_path_run(void)
{
    app_sess_t app;
    pj_stun_sock *client = NULL, *listener = NULL;
    pj_stun_sock_cfg cfg;
    pj_stun_sock_cb cb;
    pj_stun_sock_info info;
    ice_tcp_path path;
    struct tcp_connect_results results = {0};
    unsigned expected_sent = 0;
    unsigned listener_pools;
    pj_str_t loop = pj_str((char*)"127.0.0.1");
    unsigned i;
    int rc = 0;

    if (create_stun_config(&app) != PJ_SUCCESS)
        return -10;
    pj_stun_sock_cfg_default(&cfg);
    pj_bzero(&cb, sizeof(cb));
    cb.on_status = &tcp_test_on_status;
    cb.on_rx_data = &tcp_test_rx;
    cb.on_data_sent = &tcp_test_sent;
    if (pj_sockaddr_init(pj_AF_INET(), &cfg.bound_addr, &loop, 0) ||
        pj_stun_sock_create(&app.stun_cfg, "tcp-listener", pj_AF_INET(),
                            PJ_STUN_TP_TCP, &cb, &cfg, &results, &listener) ||
        pj_stun_sock_get_info(listener, &info))
    {
        rc = -11; goto done;
    }
    listener_pools = (unsigned)app.cp.used_count;
    if (pj_stun_sock_create(&app.stun_cfg, "tcp-client", pj_AF_INET(),
                            PJ_STUN_TP_TCP, &cb, &cfg, &results, &client))
    {
        rc = -11; goto done;
    }
    pj_bzero(&path, sizeof(path));
    path.base = cfg.bound_addr;
    path.notify = &tcp_test_notify;
    for (i=0; i<2; ++i) {
        pj_status_t status;

        path.tsx_id[0] = (pj_uint8_t)i;
        status = ice_tcp_connect(client, &path, &info.bound_addr);
        if (status != PJ_SUCCESS && status != PJ_EPENDING) {
            rc = -12; goto done;
        }
    }
    for (i=0; i<100 && results.connected != 3 && !results.error; ++i) {
        pj_time_val delay = {0, 20};
        if (pj_ioqueue_poll(app.stun_cfg.ioqueue, &delay) < 0) {
            rc = -13; goto done;
        }
    }
    if (results.error || results.connected != 3) {
        rc = -14; goto done;
    }
    /* With fast-track disabled, all three writes are pending at once. */
    for (i=1; i<=3; ++i) {
        pj_uint8_t bytes[8];
        pj_status_t status;
        pj_memset(bytes, (int)i, sizeof(bytes));
        status = pj_stun_sock_sendto2(client, i == 2, bytes, sizeof(bytes),
                                      0, &info.bound_addr,
                                      pj_sockaddr_get_len(&info.bound_addr));
        if (status != PJ_SUCCESS && status != PJ_EPENDING) {
            rc = -15; goto done;
        }
        if (i == 2 && status == PJ_EPENDING)
            ++expected_sent;
    }
    for (i=0; i<100 && (results.received < 3 ||
                        results.sent < expected_sent); ++i)
        poll_events(&app.stun_cfg, 20, PJ_FALSE);
    if (results.error || results.received != 3 ||
        results.sent != expected_sent)
    {
        rc = -16; goto done;
    }
    /* Distinct local bases can reach the same remote listener. Route to
     * the second stream before pruning, then reject its stale sibling.
     */
    {
        unsigned first = results.stream_id;
        pj_sockaddr peer = results.peer;
        pj_status_t status;
        pj_uint8_t bytes[8];

        pj_sockaddr_set_port(&path.base, 12345);
        status = ice_tcp_connect(client, &path, &info.bound_addr);
        if (status != PJ_SUCCESS && status != PJ_EPENDING) {
            rc = -18; goto done;
        }
        for (i=0; i<100 && results.stream_id == first; ++i)
            poll_events(&app.stun_cfg, 20, PJ_FALSE);
        if (results.stream_id == first || results.error) {
            rc = -19; goto done;
        }
        results.received = 0;
        pj_memset(bytes, 1, sizeof(bytes));
        status = ice_tcp_send(client, results.stream_id, bytes, sizeof(bytes),
                              PJ_TRUE);
        if (status != PJ_SUCCESS && status != PJ_EPENDING) {
            rc = -20; goto done;
        }
        for (i=0; i<100 && !results.received; ++i)
            poll_events(&app.stun_cfg, 20, PJ_FALSE);
        if (results.error || !results.received ||
            !pj_sockaddr_cmp(&results.peer, &peer) ||
            ice_tcp_close(client, NULL, NULL, NULL, PJ_TRUE,
                          results.stream_id) != PJ_SUCCESS ||
            ice_tcp_send(client, first, bytes, sizeof(bytes), PJ_TRUE) !=
                PJ_ENOTFOUND)
        {
            rc = -21; goto done;
        }
    }
    pj_stun_sock_destroy(client);
    client = NULL;
    for (i=0; i<100 && app.cp.used_count > listener_pools; ++i)
        poll_events(&app.stun_cfg, 20, PJ_FALSE);
    if (pj_stun_sock_close(listener, &results.peer) != PJ_ENOTFOUND)
        rc = -17;

done:
    if (client) pj_stun_sock_destroy(client);
    if (listener) pj_stun_sock_destroy(listener);
    destroy_stun_config(&app);
    return rc;
}

/* Both paths target the same peer. Completing transport 2 must not
 * advance transport 1, even if its check is first in the checklist.
 */
int ice_tcp_connect_test(void)
{
    app_sess_t app;
    struct wvp_test t;
    struct wvp_sess a, b;
    pj_ice_sess_cand remote[2];
    pj_ice_sess_check *first, *second;
    pj_str_t ip = pj_str((char*)"127.0.0.2");
    pj_str_t fnd = pj_str((char*)"Hsecond");
    pj_sockaddr local;
    unsigned i, id;
    int rc = tcp_completion_run(PJ_FALSE);

    if (!rc)
        rc = tcp_completion_run(PJ_TRUE);
    if (!rc)
        rc = tcp_same_path_run();
    if (rc)
        return rc;

    if (create_stun_config(&app) != PJ_SUCCESS)
        return -10;
    pj_bzero(&t, sizeof(t));
    pj_bzero(&a, sizeof(a));
    pj_bzero(&b, sizeof(b));
    pj_list_init(&t.txq);
    t.pool = app.pool;
    t.stun_cfg = &app.stun_cfg;
    t.caller = &a;
    t.callee = &b;
    a.transport = PJ_CAND_TCP_ACTIVE;
    if (wvp_create_sess(&t, &a, "active", PJ_ICE_SESS_ROLE_CONTROLLING,
                        9, -2) ||
        pj_sockaddr_init(pj_AF_INET(), &local, &ip, 9) ||
        pj_ice_sess_add_cand(a.ice, 1, 2, PJ_ICE_CAND_TYPE_HOST, 65534,
                             &fnd, &local, &local, NULL,
                             pj_sockaddr_get_len(&local), &id,
                             PJ_CAND_TCP_ACTIVE))
    {
        rc = -11; goto done;
    }
    a.ice->opt.aggressive = PJ_FALSE;
    a.ice->cb.wait_tcp_connection = &tcp_pending;
    a.ice->cb.reconnect_tcp_connection = &tcp_pending;
    b.ufrag = pj_str((char*)"remote");
    b.pass = a.pass;
    if (pj_sockaddr_init(pj_AF_INET(), &b.addr, &ip, 34512)) {
        rc = -12; goto done;
    }
    wvp_init_rcand(&remote[0], &b.addr);
    remote[0].transport = PJ_CAND_TCP_PASSIVE;
    remote[0].type = PJ_ICE_CAND_TYPE_RELAYED;
    remote[1] = remote[0];
    remote[1].foundation = pj_str((char*)"Rduplicate");
    if (pj_ice_sess_create_check_list(a.ice, &b.ufrag, &b.pass, 2, remote)
        || a.ice->clist.count != 2 || pj_ice_sess_start_check(a.ice))
    {
        rc = -13; goto done;
    }
    first = &a.ice->clist.checks[0];
    second = &a.ice->clist.checks[1];
    for (i=0; i<200 && second->state != PJ_ICE_SESS_CHECK_STATE_PENDING;
         ++i)
    {
        pj_timer_heap_poll(t.stun_cfg->timer_heap, NULL);
        pj_thread_sleep(5);
    }
    if (!first->tdata || !second->tdata ||
        first->state != PJ_ICE_SESS_CHECK_STATE_PENDING ||
        second->state != PJ_ICE_SESS_CHECK_STATE_PENDING)
    {
        rc = -14; goto done;
    }
    /* No checks left to pace. Only the connection timer should remain. */
    for (i=0; i<200 && pj_timer_entry_running(&a.ice->clist.timer); ++i) {
        pj_timer_heap_poll(t.stun_cfg->timer_heap, NULL);
        pj_thread_sleep(5);
    }
    if (pj_timer_entry_running(&a.ice->clist.timer) ||
        !pj_timer_entry_running(&a.ice->timer_connect))
    {
        rc = -17; goto done;
    }
    /* A late completion of a replaced transaction has no authority over
     * the new check, even when the remote endpoint and transport match.
     */
    ice_tcp_event(a.ice, 1, second->lcand->transport_id, PJ_SUCCESS,
                  &b.addr, first->tdata->msg->hdr.tsx_id, PJ_FALSE, 0);
    if (!pj_list_empty(&t.txq) ||
        second->state != PJ_ICE_SESS_CHECK_STATE_PENDING)
    {
        rc = -16; goto done;
    }
    ice_sess_on_peer_connection(a.ice, second->lcand->transport_id,
                                PJ_SUCCESS, &b.addr);
    if (first->state != PJ_ICE_SESS_CHECK_STATE_PENDING ||
        second->state != PJ_ICE_SESS_CHECK_STATE_IN_PROGRESS ||
        pj_list_empty(&t.txq) ||
        t.txq.next->transport_id != second->lcand->transport_id)
    {
        rc = -15; goto done;
    }
    /* A late TURN reset must restart a stopped checklist. */
    ice_sess_on_peer_reset_connection(a.ice, first->lcand->transport_id,
                                      &b.addr);
    for (i=0; i<400 && first->state == PJ_ICE_SESS_CHECK_STATE_NEEDS_RETRY;
         ++i)
    {
        pj_timer_heap_poll(t.stun_cfg->timer_heap, NULL);
        pj_thread_sleep(5);
    }
    if (first->state != PJ_ICE_SESS_CHECK_STATE_PENDING ||
        first->reconnect_count != 1)
    {
        rc = -18;
    }
done:
    if (a.ice) pj_ice_sess_destroy(a.ice);
    destroy_stun_config(&app);
    return rc;
}

/* A refusal during nomination can arrive before the next pacing tick. */
int ice_tcp_retry_test(void)
{
    app_sess_t app;
    struct wvp_test t;
    struct wvp_sess a;
    pj_ice_sess_cand remote;
    pj_ice_sess_check *check;
    pj_str_t ufrag = pj_str((char*)"remote");
    pj_time_val start, elapsed;
    unsigned i;
    int rc = 0;

    if (create_stun_config(&app) != PJ_SUCCESS)
        return -10;
    pj_bzero(&t, sizeof(t));
    pj_bzero(&a, sizeof(a));
    t.pool = app.pool;
    t.stun_cfg = &app.stun_cfg;
    t.caller = &a;
    pj_list_init(&t.txq);
    a.transport = PJ_CAND_TCP_ACTIVE;
    if (wvp_create_sess(&t, &a, "retry", PJ_ICE_SESS_ROLE_CONTROLLING,
                        9, -2))
    {
        rc = -11; goto done;
    }
    a.ice->opt.aggressive = PJ_FALSE;
    a.ice->cb.wait_tcp_connection = &tcp_pending;
    a.ice->cb.reconnect_tcp_connection = &tcp_pending;
    wvp_init_rcand(&remote, &a.addr);
    remote.type = PJ_ICE_CAND_TYPE_RELAYED;
    remote.transport = PJ_CAND_TCP_PASSIVE;
    if (pj_sockaddr_set_port(&remote.addr, 34562) ||
        pj_ice_sess_create_check_list(a.ice, &ufrag, &a.pass, 1, &remote) ||
        pj_ice_sess_start_check(a.ice))
    {
        rc = -12; goto done;
    }
    check = &a.ice->clist.checks[0];
    a.ice->is_nominating = check->nominating = PJ_TRUE;
    pj_timer_heap_poll(t.stun_cfg->timer_heap, NULL);
    if (!check->nominated || !check->tdata || pj_gettickcount(&start)) {
        rc = -13; goto done;
    }
    ice_sess_on_peer_reset_connection(a.ice, WVP_TP_ID, &remote.addr);
    for (i=0; i<400 && check->state == PJ_ICE_SESS_CHECK_STATE_NEEDS_RETRY;
         ++i)
    {
        pj_timer_heap_poll(t.stun_cfg->timer_heap, NULL);
        pj_thread_sleep(5);
    }
    if (pj_gettickcount(&elapsed)) {
        rc = -14; goto done;
    }
    PJ_TIME_VAL_SUB(elapsed, start);
    if (check->state != PJ_ICE_SESS_CHECK_STATE_PENDING ||
        check->reconnect_count != 1 || !check->nominated ||
        PJ_TIME_VAL_MSEC(elapsed) < PJ_ICE_TCP_RECONNECTION_DELAY)
    {
        rc = -15;
    }
done:
    if (a.ice) pj_ice_sess_destroy(a.ice);
    destroy_stun_config(&app);
    return rc;
}

/* Three unresponsive destinations should cost one connect interval,
 * not one interval per destination. No network or remote timer is involved.
 */
static pj_status_t tcp_slow_open(pj_ice_sess *ice, unsigned id)
{
    PJ_UNUSED_ARG(ice);
    PJ_UNUSED_ARG(id);
    pj_thread_sleep(1500);
    return PJ_EPENDING;
}

static int tcp_deadline_run(pj_bool_t slow)
{
    app_sess_t app;
    struct wvp_test t;
    struct wvp_sess a;
    pj_ice_sess_cand remote[3];
    pj_str_t ufrag = pj_str((char*)"remote");
    pj_time_val start, elapsed;
    unsigned i, count = slow ? 1 : PJ_ARRAY_SIZE(remote);
    int rc = 0;

    if (create_stun_config(&app) != PJ_SUCCESS)
        return -10;
    pj_bzero(&t, sizeof(t));
    pj_bzero(&a, sizeof(a));
    pj_list_init(&t.txq);
    t.pool = app.pool;
    t.stun_cfg = &app.stun_cfg;
    t.caller = &a;
    a.transport = PJ_CAND_TCP_ACTIVE;
    if (wvp_create_sess(&t, &a, "deadlines", PJ_ICE_SESS_ROLE_CONTROLLING,
                        9, 150))
    {
        rc = -11; goto done;
    }
    a.ice->opt.aggressive = PJ_FALSE;
    a.ice->cb.wait_tcp_connection = slow ? &tcp_slow_open : &tcp_pending;
    for (i=0; i<count; ++i) {
        pj_sockaddr addr = a.addr;
        pj_sockaddr_set_port(&addr, (pj_uint16_t)(34560 + i));
        wvp_init_rcand(&remote[i], &addr);
        remote[i].transport = PJ_CAND_TCP_PASSIVE;
    }
    if (pj_ice_sess_create_check_list(a.ice, &ufrag, &a.pass,
                                       count, remote) ||
        a.ice->clist.count != count ||
        pj_gettickcount(&start) || pj_ice_sess_start_check(a.ice))
    {
        rc = -12; goto done;
    }
    if (slow) {
        pj_time_val due;

        pj_timer_heap_poll(t.stun_cfg->timer_heap, NULL);
        pj_timer_heap_cancel_if_active(t.stun_cfg->timer_heap,
                                       &a.ice->clist.timer, PJ_FALSE);
        start.msec += PJ_ICE_TCP_CONNECTION_TIMEOUT + 750;
        pj_time_val_normalize(&start);
        if (!pj_timer_entry_running(&a.ice->timer_connect) ||
            pj_timer_heap_earliest_time(t.stun_cfg->timer_heap, &due) ||
            PJ_TIME_VAL_GT(due, start))
        {
            rc = -16;
        }
        goto done;
    }
    do {
        wvp_poll(&t, 10);
        if (pj_gettickcount(&elapsed)) {
            rc = -13; goto done;
        }
        PJ_TIME_VAL_SUB(elapsed, start);
    } while (!a.completed && PJ_TIME_VAL_MSEC(elapsed) <
                             PJ_ICE_TCP_CONNECTION_TIMEOUT + 5000);

    if (!a.completed || a.status != PJNATH_EICEFAILED || t.shim_err ||
        PJ_TIME_VAL_MSEC(elapsed) < PJ_ICE_TCP_CONNECTION_TIMEOUT)
    {
        rc = -14; goto done;
    }
    for (i=0; i<a.ice->clist.count; ++i) {
        const pj_ice_sess_check *c = &a.ice->clist.checks[i];
        if (c->state != PJ_ICE_SESS_CHECK_STATE_FAILED || c->tdata ||
            c->err_code != PJ_ETIMEDOUT)
        {
            rc = -15; goto done;
        }
    }
done:
    if (a.ice) pj_ice_sess_destroy(a.ice);
    destroy_stun_config(&app);
    return rc;
}

int ice_tcp_deadline_test(void)
{
    int rc = tcp_deadline_run(PJ_FALSE);
    if (!rc && PJ_ICE_TCP_CONNECTION_TIMEOUT > 1500)
        rc = tcp_deadline_run(PJ_TRUE);
    return rc;
}
#endif

/*****************************************************************************
 * The remote agent chooses the XOR-MAPPED-ADDRESS of its responses. When
 * every check succeeds the valid list is full, and a response to the
 * nominated check with a new mapped address adds a peer-reflexive pair that
 * no longer fits in the valid list.
 */
#define VFULL_RCAND     PJ_MIN(PJ_ICE_MAX_CAND, PJ_ICE_MAX_CHECKS)
#define VFULL_LCAND     ((PJ_ICE_MAX_CHECKS + VFULL_RCAND - 1) / VFULL_RCAND)

struct vfull_pkt
{
    PJ_DECL_LIST_MEMBER(struct vfull_pkt);
    pj_ice_sess     *dst;
    unsigned         comp_id;
    unsigned         transport_id;
    pj_sockaddr      src_addr;
    pj_size_t        len;
    pj_uint8_t       data[800];
};

struct vfull_test
{
    pj_pool_t       *pool;
    pj_ice_sess     *victim;
    pj_ice_sess     *peer;
    pj_sockaddr      laddr[VFULL_LCAND];
    pj_sockaddr      raddr[VFULL_RCAND];
    pj_sockaddr      fake[8];
    unsigned         fake_tp[8];
    unsigned         fake_cnt;
    pj_uint8_t       tsx_id[PJ_ICE_MAX_CHECKS*2][12];
    unsigned         tsx_dst[PJ_ICE_MAX_CHECKS*2];
    unsigned         tsx_cnt;
    pj_bool_t        completed;
    pj_status_t      status;
    pj_bool_t        shim_err;
    struct vfull_pkt txq;
};

static void vfull_queue(struct vfull_test *t, pj_ice_sess *dst,
                        unsigned comp_id, unsigned tp_id,
                        const pj_sockaddr *src, const void *pkt,
                        pj_size_t size)
{
    struct vfull_pkt *p;

    if (size > sizeof(p->data)) {
        t->shim_err = PJ_TRUE;
        return;
    }
    p = PJ_POOL_ZALLOC_T(t->pool, struct vfull_pkt);
    p->dst = dst;
    p->comp_id = comp_id;
    p->transport_id = tp_id;
    pj_sockaddr_cp(&p->src_addr, src);
    p->len = size;
    pj_memcpy(p->data, pkt, size);
    pj_list_push_back(&t->txq, p);
}

static pj_bool_t vfull_is_nomination(struct vfull_test *t, const void *pkt,
                                     pj_size_t size)
{
    pj_stun_msg *msg;

    if (pj_stun_msg_decode(t->pool, (const pj_uint8_t*)pkt, size,
                           PJ_STUN_IS_DATAGRAM, &msg, NULL,
                           NULL) != PJ_SUCCESS)
    {
        return PJ_FALSE;
    }
    return PJ_STUN_IS_REQUEST(msg->hdr.type) &&
           pj_stun_msg_find_attr(msg, PJ_STUN_ATTR_USE_CANDIDATE, 0);
}

static pj_status_t vfull_on_tx_pkt(pj_ice_sess *ice, unsigned comp_id,
                                   unsigned transport_id,
                                   const void *pkt, pj_size_t size,
                                   const pj_sockaddr_t *dst_addr,
                                   unsigned dst_addr_len,
                                   pj_bool_t app_data)
{
    struct vfull_test *t = (struct vfull_test*) ice->user_data;
    unsigned i;

    PJ_UNUSED_ARG(dst_addr_len);
    PJ_UNUSED_ARG(app_data);

    if (ice == t->victim) {
        const pj_sockaddr *src;

        if (transport_id < 1 || transport_id > VFULL_LCAND) {
            t->shim_err = PJ_TRUE;
            return PJ_EINVAL;
        }
        src = &t->laddr[transport_id-1];

        /* Answer the nominated check with a new mapped address */
        if (vfull_is_nomination(t, pkt, size) &&
            t->fake_cnt < PJ_ARRAY_SIZE(t->fake))
        {
            pj_str_t ip = pj_str((char*)"10.0.0.1");
            pj_sockaddr_init(pj_AF_INET(), &t->fake[t->fake_cnt], &ip,
                             (pj_uint16_t)(40000 + t->fake_cnt));
            t->fake_tp[t->fake_cnt] = transport_id;
            src = &t->fake[t->fake_cnt++];
        }

        for (i=0; i<VFULL_RCAND; ++i) {
            if (pj_sockaddr_cmp(dst_addr, &t->raddr[i]) == 0) {
                unsigned j;

                /* Remember where the request went, to answer from there */
                for (j=0; size >= 20 && j<t->tsx_cnt; ++j) {
                    if (pj_memcmp(t->tsx_id[j], (const pj_uint8_t*)pkt + 8,
                                  12) == 0)
                    {
                        break;
                    }
                }
                if (size >= 20 && j == t->tsx_cnt &&
                    t->tsx_cnt < PJ_ARRAY_SIZE(t->tsx_id))
                {
                    pj_memcpy(t->tsx_id[t->tsx_cnt],
                              (const pj_uint8_t*)pkt + 8, 12);
                    t->tsx_dst[t->tsx_cnt++] = i;
                }
                vfull_queue(t, t->peer, comp_id, 1, src, pkt, size);
                return PJ_SUCCESS;
            }
        }
    } else {
        const pj_sockaddr *src = &t->raddr[0];

        for (i=0; size >= 20 && i<t->tsx_cnt; ++i) {
            if (pj_memcmp(t->tsx_id[i], (const pj_uint8_t*)pkt + 8,
                          12) == 0)
            {
                src = &t->raddr[t->tsx_dst[i]];
                break;
            }
        }

        for (i=0; i<VFULL_LCAND; ++i) {
            if (pj_sockaddr_cmp(dst_addr, &t->laddr[i]) == 0) {
                vfull_queue(t, t->victim, comp_id, i+1, src, pkt, size);
                return PJ_SUCCESS;
            }
        }
        for (i=0; i<t->fake_cnt; ++i) {
            if (pj_sockaddr_cmp(dst_addr, &t->fake[i]) == 0) {
                vfull_queue(t, t->victim, comp_id, t->fake_tp[i], src,
                            pkt, size);
                return PJ_SUCCESS;
            }
        }
    }

    t->shim_err = PJ_TRUE;
    return PJ_EINVAL;
}

static void vfull_on_ice_complete(pj_ice_sess *ice, pj_status_t status)
{
    struct vfull_test *t = (struct vfull_test*) ice->user_data;
    if (ice == t->victim) {
        t->status = status;
        t->completed = PJ_TRUE;
    }
}

static pj_status_t vfull_run(struct vfull_test *t, pj_timer_heap_t *heap)
{
    pj_timer_entry *pace = &t->victim->clist.timer;
    unsigned tick;

    for (tick=0; tick<PJ_ICE_MAX_CHECKS+8 && !t->completed && !t->shim_err;
         ++tick)
    {
        struct vfull_pkt *p, *next;
        pj_bool_t hold = PJ_FALSE;
        pj_time_val next_delay;
        pj_size_t polls_left;
        unsigned i;

        /* Drive the checklist without waiting Ta between checks. */
        if (pj_timer_heap_cancel_if_active(heap, pace, PJ_FALSE)) {
            pj_time_val now = {0, 0};
            pj_status_t status = pj_timer_heap_schedule_w_grp_lock(
                                        heap, pace, &now, PJ_TRUE,
                                        t->victim->grp_lock);
            if (status != PJ_SUCCESS)
                return status;
        }
        /* STUN cleanup timers can fill a poll before the pacing timer. */
        polls_left = pj_timer_heap_count(heap) + 1;
        do {
            pj_timer_heap_poll(heap, &next_delay);
            if (next_delay.sec || next_delay.msec)
                break;
        } while (--polls_left);
        if (!polls_left)
            return PJ_ETIMEDOUT;

        /* The peer holds its responses until every check has been sent,
         * so that all of them succeed before nomination starts.
         */
        for (i=0; i<t->victim->clist.count; ++i) {
            if (t->victim->clist.checks[i].state <
                PJ_ICE_SESS_CHECK_STATE_IN_PROGRESS)
            {
                hold = PJ_TRUE;
                break;
            }
        }

        for (p=t->txq.next; p!=&t->txq; p=next) {
            if (hold && p->dst == t->victim) {
                next = p->next;
                continue;
            }
            pj_ice_sess_on_rx_pkt(p->dst, p->comp_id, p->transport_id,
                                  p->data, p->len, &p->src_addr,
                                  pj_sockaddr_get_len(&p->src_addr));
            next = p->next;
            pj_list_erase(p);
        }
    }
    return t->completed ? PJ_SUCCESS : PJ_ETIMEDOUT;
}

/* Time only pair generation, not session creation or connectivity checks. */
static int checklist_saturation_test(app_sess_t *app)
{
    enum { TIMED_TRIALS = 6 };
    unsigned nlocal = PJ_MIN(16, PJ_MIN(PJ_ICE_MAX_CHECKS, PJ_ICE_MAX_CAND));
    unsigned full = PJ_ICE_MAX_CHECKS / nlocal;
    unsigned extra = PJ_MAX(1, full / 4);
    unsigned best[2] = {~0u, ~0u};
    unsigned i, trial;
    pj_ice_sess_cand *remote;
    pj_ice_sess *ice = NULL;
    pj_ice_sess_cb cb;
    pj_sockaddr addr;
    pj_str_t ip = pj_str((char*)"127.0.0.1");
    pj_str_t fnd = pj_str((char*)"local");
    pj_str_t ufrag = pj_str((char*)"remote");
    int rc = -30;

    if (full + extra > PJ_ICE_MAX_CAND)
        return 0;

    pj_bzero(&cb, sizeof(cb));
    if (pj_sockaddr_init(pj_AF_INET(), &addr, &ip, 0))
        return rc;
    remote = (pj_ice_sess_cand*)pj_pool_alloc(app->pool,
                                          (full + extra) * sizeof(*remote));
    for (i=0; i<full+extra; ++i) {
        if (pj_sockaddr_set_port(&addr, (pj_uint16_t)(34000+i)))
            return rc;
        wvp_init_rcand(&remote[i], &addr);
        /* Higher priorities arrive last and must displace earlier pairs. */
        remote[i].prio = i+1;
    }

    for (trial=0; trial<=TIMED_TRIALS; ++trial) {
        pj_bool_t distinct = (trial == TIMED_TRIALS);
        unsigned over = distinct || trial % 2;
        unsigned nremote = full + over * extra;
        char buf[24];
        pj_timestamp start, end;
        unsigned elapsed;

        /* After timing, also overflow the table of pair foundations. */
        if (distinct) {
            for (i=0; i<nremote; ++i) {
                pj_utoa(i, buf);
                pj_strdup2(app->pool, &remote[i].foundation, buf);
            }
        }
        if (pj_ice_sess_create(&app->stun_cfg, "saturation",
                               PJ_ICE_SESS_ROLE_CONTROLLING, 1, &cb,
                               NULL, NULL, NULL, &ice))
            return rc;
        for (i=0; i<nlocal; ++i) {
            if (distinct) {
                fnd.ptr = buf;
                fnd.slen = pj_utoa(i, buf);
            }
            if (pj_sockaddr_set_port(&addr, (pj_uint16_t)(33000+i)) ||
                pj_ice_sess_add_cand(ice, 1, WVP_TP_ID, PJ_ICE_CAND_TYPE_HOST,
                                     (pj_uint16_t)(65535-i), &fnd, &addr,
                                     &addr, NULL, pj_sockaddr_get_len(&addr),
                                     NULL, PJ_CAND_UDP))
            {
                goto done;
            }
        }
        if (pj_get_timestamp(&start) ||
            pj_ice_sess_create_check_list(ice, &ufrag, &ice->rx_pass,
                                          nremote, remote) ||
            pj_get_timestamp(&end))
        {
            goto done;
        }
        elapsed = pj_elapsed_usec(&start, &end);
        if (!distinct)
            best[over] = PJ_MIN(best[over], elapsed);
        if (ice->clist.count != PJ_MIN(PJ_ICE_MAX_CHECKS, nlocal*nremote))
            goto done;
        for (i=0; i<ice->clist.count; ++i) {
            const pj_ice_sess_check *c = &ice->clist.checks[i];
            if (c->rcand->prio != nremote - i/nlocal)
                goto done;
            if (distinct) {
                unsigned idx = c->foundation_idx;
                pj_ansi_snprintf(buf, sizeof(buf), "%u|%u",
                                 c->lcand->id, c->rcand->id);
                if (idx >= ice->clist.foundation_cnt ||
                    pj_strcmp2(&ice->clist.foundation[idx], buf))
                {
                    goto done;
                }
            }
        }
        pj_ice_sess_destroy(ice);
        ice = NULL;
    }

    PJ_LOG(3,(THIS_FILE, "Checklist %ux%u: %u us; %ux%u: %u us", nlocal,
              full, best[0], nlocal, full+extra, best[1]));
    /* Best of three and ample slack for logging and slow CI machines. */
    rc = best[1] > 20 * best[0] + 1000 ? -31 : 0;
done:
    if (ice) pj_ice_sess_destroy(ice);
    return rc;
}

int ice_valid_list_full_test(void)
{
    app_sess_t app_sess;
    struct vfull_test *t;
    pj_ice_sess_cb cb;
    pj_ice_sess_options opt;
    pj_ice_sess_cand *rcand;
    pj_str_t vufrag, vpass, pufrag, ppass, ip, fnd;
    unsigned i, cand_id;
    pj_status_t status;
    int rc = 0;

    if (VFULL_LCAND >= PJ_ICE_MAX_CAND || VFULL_LCAND > PJ_MAXUINT8) {
        PJ_LOG(1,(THIS_FILE, "Cannot fill the ICE checklist and leave room "
                  "for a peer-reflexive candidate"));
        return -11;
    }

    PJ_LOG(3,(THIS_FILE, "ICE valid list full"));
    pj_log_push_indent();

    status = create_stun_config(&app_sess);
    if (status != PJ_SUCCESS) {
        pj_log_pop_indent();
        return -10;
    }

    t = PJ_POOL_ZALLOC_T(app_sess.pool, struct vfull_test);
    rc = checklist_saturation_test(&app_sess);
    if (rc)
        goto on_return;

    t->pool = app_sess.pool;
    pj_list_init(&t->txq);
    rcand = (pj_ice_sess_cand*)pj_pool_alloc(
                t->pool, PJ_MAX(VFULL_LCAND, VFULL_RCAND) * sizeof(*rcand));
    /* Keep STUN retransmissions out of the in-memory check burst. */
    app_sess.stun_cfg.rto_msec = 30000;

    pj_bzero(&cb, sizeof(cb));
    cb.on_tx_pkt = &vfull_on_tx_pkt;
    cb.on_ice_complete = &vfull_on_ice_complete;
    cb.on_rx_data = &wvp_on_rx_data;

    vufrag = pj_str((char*)"vfullUA1");
    pufrag = pj_str((char*)"vfullUA2");
    vpass = ppass = pj_str((char*)"0123456789012345678901");
    ip = pj_str((char*)"127.0.0.1");

    status = pj_ice_sess_create(&app_sess.stun_cfg, "vfullUA1",
                                PJ_ICE_SESS_ROLE_CONTROLLING, 1, &cb,
                                &vufrag, &vpass, NULL, &t->victim);
    if (status != PJ_SUCCESS) {
        rc = -20; goto on_return;
    }
    t->victim->user_data = t;

    /* Regular nomination, as used against an ICE lite peer */
    pj_ice_sess_get_options(t->victim, &opt);
    opt.aggressive = PJ_FALSE;
    pj_ice_sess_set_options(t->victim, &opt);

    status = pj_ice_sess_create(&app_sess.stun_cfg, "vfullUA2",
                                PJ_ICE_SESS_ROLE_CONTROLLED, 1, &cb,
                                &pufrag, &ppass, NULL, &t->peer);
    if (status != PJ_SUCCESS) {
        rc = -21; goto on_return;
    }
    t->peer->user_data = t;

    fnd = pj_str((char*)"Hhost");
    for (i=0; i<VFULL_LCAND; ++i) {
        pj_sockaddr_init(pj_AF_INET(), &t->laddr[i], &ip,
                         (pj_uint16_t)(34201 + i));
        status = pj_ice_sess_add_cand(t->victim, 1, i+1,
                                      PJ_ICE_CAND_TYPE_HOST,
                                      (pj_uint16_t)(65535 - i), &fnd,
                                      &t->laddr[i], &t->laddr[i], &t->laddr[i],
                                      pj_sockaddr_get_len(&t->laddr[i]),
                                      &cand_id, PJ_CAND_UDP);
        if (status != PJ_SUCCESS) {
            rc = -22; goto on_return;
        }
    }
    for (i=0; i<VFULL_RCAND; ++i) {
        pj_sockaddr_init(pj_AF_INET(), &t->raddr[i], &ip,
                         (pj_uint16_t)(34301 + i));
        status = pj_ice_sess_add_cand(t->peer, 1, 1,
                                      PJ_ICE_CAND_TYPE_HOST,
                                      (pj_uint16_t)(65535 - i), &fnd,
                                      &t->raddr[i], &t->raddr[i], &t->raddr[i],
                                      pj_sockaddr_get_len(&t->raddr[i]),
                                      &cand_id, PJ_CAND_UDP);
        if (status != PJ_SUCCESS) {
            rc = -23; goto on_return;
        }
        rcand[i] = t->peer->lcand[cand_id];
    }

    if (pj_ice_sess_create_check_list(t->victim, &pufrag, &ppass,
                                      VFULL_RCAND, rcand))
    {
        rc = -24; goto on_return;
    }
    for (i=0; i<VFULL_LCAND; ++i)
        rcand[i] = t->victim->lcand[i];
    if (pj_ice_sess_create_check_list(t->peer, &vufrag, &vpass,
                                      VFULL_LCAND, rcand))
    {
        rc = -25; goto on_return;
    }

    if (t->victim->clist.count != PJ_ICE_MAX_CHECKS) {
        PJ_LOG(1,(THIS_FILE, INDENT "err: expecting %u checks, got %u",
                  (unsigned)PJ_ICE_MAX_CHECKS, t->victim->clist.count));
        rc = -26; goto on_return;
    }

    status = pj_ice_sess_start_check(t->victim);
    if (status == PJ_SUCCESS)
        status = vfull_run(t, app_sess.stun_cfg.timer_heap);
    if (t->shim_err) {
        PJ_LOG(1,(THIS_FILE, INDENT "err: transport shim saw an "
                  "unexpected packet"));
        rc = -27; goto on_return;
    }
    if (status != PJ_SUCCESS) {
        app_perror(INDENT "err: driving ICE checks", status);
        rc = -28; goto on_return;
    }
    for (i=0; i<t->victim->clist.count; ++i) {
        const pj_ice_sess_check *check = &t->victim->clist.checks[i];
        if (check->nominated && check->err_code == PJ_ETOOMANY)
            break;
    }
    if (!t->fake_cnt || t->status != PJNATH_EICEFAILED ||
        t->victim->valid_list.count != PJ_ICE_MAX_CHECKS ||
        i == t->victim->clist.count)
    {
        PJ_LOG(1,(THIS_FILE, INDENT "err: expected nomination to hit the "
                  "full-list guard (status=%d, valid pairs=%u)",
                  t->status, t->victim->valid_list.count));
        rc = -29; goto on_return;
    }

on_return:
    if (t->victim) pj_ice_sess_destroy(t->victim);
    if (t->peer) pj_ice_sess_destroy(t->peer);
    destroy_stun_config(&app_sess);
    pj_log_pop_indent();

    return rc;
}


/*****************************************************************************
 * Regular nomination with two host candidates sharing one transport.
 * Scenario 0: the pair of the higher priority host candidate gets no
 * response, so only the other pair succeeds. Only that pair may be sent
 * with USE-CANDIDATE, and ICE must complete with it.
 * Scenario 1: nomination starts at the first valid pair and the nominated
 * check gets no response. ICE must fail even though the other pair is
 * never checked. If a slow runner sends the other pair before nomination
 * starts, the run is inconclusive and is repeated.
 * With a short nomination window enabled, leave one check outstanding.
 * Only a direct pair with no better check pending may be nominated early.
 */
enum stnom_scenario
{
    STNOM_SHARED,
    STNOM_LOST_NOMINATION,
    STNOM_DIRECT,
    STNOM_DIRECT_PRFLX,
    STNOM_BETTER_PENDING,
    STNOM_LOCAL_RELAY,
    STNOM_REMOTE_RELAY,
    STNOM_RELAY_PRFLX,
    STNOM_REMOTE_PRFLX,
    STNOM_LATE_PRFLX,
    STNOM_LATE_BETTER,
    STNOM_EXPIRED_CAP,
    STNOM_COUNT
};

struct stnom_test
{
    pj_pool_t       *pool;
    pj_pool_t       *scratch;
    pj_ice_sess     *victim;
    pj_ice_sess     *peer;
    pj_sockaddr      laddr[2];
    pj_sockaddr      raddr;
    pj_sockaddr      srflx;
    pj_bool_t        answer_srflx;
    pj_bool_t        drop_prflx;
    unsigned         drop_lcand;
    pj_bool_t        drop_nom;
    unsigned         nom_cnt;
    unsigned         wrong_nom_cnt;
    unsigned         unchecked_cnt;
    pj_bool_t        raced;
    pj_bool_t        completed;
    pj_status_t      ice_status;
    pj_bool_t        shim_err;
    struct vfull_pkt txq;
    struct vfull_pkt freeq;
};

static void stnom_queue(struct stnom_test *t, pj_ice_sess *dst,
                        const pj_sockaddr *src, const void *pkt,
                        pj_size_t size)
{
    struct vfull_pkt *p;

    if (size > sizeof(p->data)) {
        t->shim_err = PJ_TRUE;
        return;
    }
    if (!pj_list_empty(&t->freeq)) {
        p = t->freeq.next;
        pj_list_erase(p);
        pj_bzero(p, sizeof(*p));
    } else {
        p = PJ_POOL_ZALLOC_T(t->pool, struct vfull_pkt);
    }
    p->dst = dst;
    p->comp_id = 1;
    p->transport_id = 1;
    pj_sockaddr_cp(&p->src_addr, src);
    p->len = size;
    pj_memcpy(p->data, pkt, size);
    pj_list_push_back(&t->txq, p);
}

static pj_status_t stnom_on_tx_pkt(pj_ice_sess *ice, unsigned comp_id,
                                   unsigned transport_id,
                                   const void *pkt, pj_size_t size,
                                   const pj_sockaddr_t *dst_addr,
                                   unsigned dst_addr_len,
                                   pj_bool_t app_data)
{
    struct stnom_test *t = (struct stnom_test*) ice->user_data;
    unsigned i;

    PJ_UNUSED_ARG(comp_id);
    PJ_UNUSED_ARG(dst_addr_len);
    PJ_UNUSED_ARG(app_data);

    if (transport_id != 1 || size < 20) {
        t->shim_err = PJ_TRUE;
        return PJ_EINVAL;
    }

    if (ice == t->peer) {
        /* In the late case only the first response comes from the
         * advertised address. The peer's own check uses a new source.
         */
        const pj_sockaddr *src = t->answer_srflx ? &t->srflx : &t->raddr;
        stnom_queue(t, t->victim, src, pkt, size);
        t->answer_srflx = PJ_FALSE;
        return PJ_SUCCESS;
    }

    if (t->srflx.addr.sa_family &&
        pj_sockaddr_cmp(dst_addr, &t->srflx) == 0)
    {
        if (!t->answer_srflx)
            return PJ_SUCCESS;
    } else if (pj_sockaddr_cmp(dst_addr, &t->raddr) != 0) {
        t->shim_err = PJ_TRUE;
        return PJ_EINVAL;
    } else if (t->drop_prflx) {
        return PJ_SUCCESS;
    }

    /* Find the check sending this request, if any */
    for (i=0; i<ice->clist.count; ++i) {
        pj_ice_sess_check *c = &ice->clist.checks[i];
        if (c->tdata && pj_memcmp(c->tdata->msg->hdr.tsx_id,
                                  (const pj_uint8_t*)pkt + 8, 12) == 0)
        {
            pj_bool_t nom = PJ_FALSE;
            pj_stun_msg *msg;

            if (pj_stun_msg_decode(t->scratch, (const pj_uint8_t*)pkt, size,
                                   PJ_STUN_IS_DATAGRAM, &msg, NULL,
                                   NULL) == PJ_SUCCESS)
            {
                nom = pj_stun_msg_find_attr(msg, PJ_STUN_ATTR_USE_CANDIDATE,
                                            0) != NULL;
            }
            pj_pool_reset(t->scratch);

            if (nom) {
                ++t->nom_cnt;
                if (c->lcand == &ice->lcand[t->drop_lcand])
                    ++t->wrong_nom_cnt;
                if (t->drop_nom)
                    return PJ_SUCCESS;
            }
            if (c->lcand == &ice->lcand[t->drop_lcand]) {
                if (t->nom_cnt == 0)
                    t->raced = PJ_TRUE;
                return PJ_SUCCESS;
            }
            break;
        }
    }

    /* Sending from address 0 on base 1 yields a local PRFLX. */
    stnom_queue(t, t->peer, &t->laddr[0], pkt, size);
    return PJ_SUCCESS;
}

static void stnom_on_ice_complete(pj_ice_sess *ice, pj_status_t status)
{
    struct stnom_test *t = (struct stnom_test*) ice->user_data;
    unsigned i;

    if (ice != t->victim)
        return;

    t->completed = PJ_TRUE;
    t->ice_status = status;
    for (i=0; i<ice->clist.count; ++i) {
        if (ice->clist.checks[i].state < PJ_ICE_SESS_CHECK_STATE_IN_PROGRESS)
            ++t->unchecked_cnt;
    }
}

static void stnom_poll(struct stnom_test *t, pj_stun_config *stun_cfg,
                       unsigned msec)
{
    pj_time_val stop, now;

    pj_gettimeofday(&stop);
    stop.msec += msec;
    pj_time_val_normalize(&stop);

    do {
        struct vfull_pkt *p;

        pj_timer_heap_poll(stun_cfg->timer_heap, NULL);

        while (!pj_list_empty(&t->txq)) {
            p = t->txq.next;
            pj_list_erase(p);
            pj_ice_sess_on_rx_pkt(p->dst, p->comp_id, p->transport_id,
                                  p->data, p->len, &p->src_addr,
                                  pj_sockaddr_get_len(&p->src_addr));
            pj_list_push_back(&t->freeq, p);
        }

        pj_thread_sleep(1);
        pj_gettimeofday(&now);
    } while (!t->completed && PJ_TIME_VAL_LT(now, stop));
}

static int stnom_run(unsigned scenario)
{
    app_sess_t app_sess;
    struct stnom_test t;
    pj_ice_sess_cb cb;
    pj_ice_sess_options opt;
    pj_ice_sess_cand rcand[2];
    const pj_ice_sess_check *best;
    pj_ice_cand_type local_type[2] = { PJ_ICE_CAND_TYPE_HOST,
                                       PJ_ICE_CAND_TYPE_HOST };
    pj_ice_cand_type remote_type = PJ_ICE_CAND_TYPE_HOST;
    pj_str_t vufrag, vpass, pufrag, ppass, ip, fnd;
    unsigned i, cand_id;
    pj_status_t status;
    int rc = 0;

    status = create_stun_config(&app_sess);
    if (status != PJ_SUCCESS)
        return -10;

    pj_bzero(&t, sizeof(t));
    t.pool = app_sess.pool;
    pj_list_init(&t.txq);
    pj_list_init(&t.freeq);
    t.scratch = pj_pool_create(&app_sess.cp.factory, "stnom", 1024, 1024,
                               NULL);
    if (t.scratch == NULL) {
        rc = -11; goto on_return;
    }

    if (scenario >= STNOM_DIRECT) {
        /* Keep both the ordinary window and the unanswered transaction
         * well beyond the observation period, independent of STUN RTO.
         */
        app_sess.stun_cfg.rto_msec = 30000;
        t.drop_lcand = (scenario == STNOM_BETTER_PENDING ||
                        scenario == STNOM_DIRECT_PRFLX ||
                        scenario == STNOM_RELAY_PRFLX) ? 0 : 1;
        if (scenario == STNOM_LOCAL_RELAY || scenario == STNOM_RELAY_PRFLX)
            local_type[0] = local_type[1] = PJ_ICE_CAND_TYPE_RELAYED;
        else if (scenario == STNOM_DIRECT_PRFLX) {
            /* A silent relay sharing only the transport is unrelated. */
            local_type[0] = PJ_ICE_CAND_TYPE_RELAYED;
        }
        if (scenario == STNOM_REMOTE_RELAY)
            remote_type = PJ_ICE_CAND_TYPE_RELAYED;
    } else if (scenario == STNOM_LOST_NOMINATION) {
        /* Shorten the nominated check timeout */
        app_sess.stun_cfg.rto_msec = 20;
        t.drop_nom = PJ_TRUE;
        t.drop_lcand = 1;
    } else {
        t.drop_lcand = 0;
    }

    pj_bzero(&cb, sizeof(cb));
    cb.on_tx_pkt = &stnom_on_tx_pkt;
    cb.on_ice_complete = &stnom_on_ice_complete;
    cb.on_rx_data = &wvp_on_rx_data;

    vufrag = pj_str((char*)"stnomUA1");
    pufrag = pj_str((char*)"stnomUA2");
    vpass = ppass = pj_str((char*)"0123456789012345678901");
    ip = pj_str((char*)"127.0.0.1");

    status = pj_ice_sess_create(&app_sess.stun_cfg, "stnomUA1",
                                PJ_ICE_SESS_ROLE_CONTROLLING, 1, &cb,
                                &vufrag, &vpass, NULL, &t.victim);
    if (status != PJ_SUCCESS) {
        rc = -20; goto on_return;
    }
    t.victim->user_data = &t;

    pj_ice_sess_get_options(t.victim, &opt);
    opt.aggressive = PJ_FALSE;
    if (scenario == STNOM_LOST_NOMINATION)
        opt.nominated_check_delay = 0;
    else if (scenario == STNOM_LATE_BETTER || scenario == STNOM_EXPIRED_CAP)
        opt.nominated_check_delay = 4000;
    else if (scenario >= STNOM_DIRECT)
        opt.nominated_check_delay = 30000;
    pj_ice_sess_set_options(t.victim, &opt);

    status = pj_ice_sess_create(&app_sess.stun_cfg, "stnomUA2",
                                PJ_ICE_SESS_ROLE_CONTROLLED, 1, &cb,
                                &pufrag, &ppass, NULL, &t.peer);
    if (status != PJ_SUCCESS) {
        rc = -21; goto on_return;
    }
    t.peer->user_data = &t;

    /* Two candidates with different base addresses, one transport */
    for (i=0; i<2; ++i) {
        char f[8];

        pj_ansi_snprintf(f, sizeof(f), "H%d", i);
        fnd = pj_str(f);
        pj_sockaddr_init(pj_AF_INET(), &t.laddr[i], &ip,
                         (pj_uint16_t)(34401 + i));
        status = pj_ice_sess_add_cand(t.victim, 1, 1, local_type[i],
                                      (pj_uint16_t)(65535 - i), &fnd,
                                      &t.laddr[i], &t.laddr[i], &t.laddr[i],
                                      pj_sockaddr_get_len(&t.laddr[i]),
                                      &cand_id, PJ_CAND_UDP);
        if (status != PJ_SUCCESS || cand_id != i) {
            rc = -22; goto on_return;
        }
    }

    fnd = pj_str((char*)"R");
    pj_sockaddr_init(pj_AF_INET(), &t.raddr, &ip, 34501);
    status = pj_ice_sess_add_cand(t.peer, 1, 1, remote_type,
                                  65535, &fnd, &t.raddr, &t.raddr, &t.raddr,
                                  pj_sockaddr_get_len(&t.raddr), &cand_id,
                                  PJ_CAND_UDP);
    if (status != PJ_SUCCESS) {
        rc = -23; goto on_return;
    }
    if (scenario == STNOM_REMOTE_PRFLX || scenario == STNOM_LATE_PRFLX ||
        scenario == STNOM_LATE_BETTER || scenario == STNOM_EXPIRED_CAP)
    {
        /* Signal only a lower-priority SRFLX. The check from raddr
         * must create a remote PRFLX via the triggered check path.
         */
        fnd = pj_str((char*)"S");
        if (pj_sockaddr_init(pj_AF_INET(), &t.srflx, &ip, 34502) ||
            pj_ice_sess_add_cand(t.peer, 1, 1, PJ_ICE_CAND_TYPE_SRFLX,
                                 65535, &fnd, &t.srflx, &t.raddr, &t.raddr,
                                 pj_sockaddr_get_len(&t.srflx), &cand_id,
                                 PJ_CAND_UDP))
        {
            rc = -26; goto on_return;
        }
        t.answer_srflx = scenario != STNOM_REMOTE_PRFLX;
        t.drop_prflx = scenario == STNOM_LATE_BETTER ||
                       scenario == STNOM_EXPIRED_CAP;
    }
    rcand[0] = t.peer->lcand[cand_id];

    if (pj_ice_sess_create_check_list(t.victim, &pufrag, &ppass, 1, rcand)) {
        rc = -24; goto on_return;
    }
    rcand[0] = t.victim->lcand[0];
    rcand[1] = t.victim->lcand[1];
    if (pj_ice_sess_create_check_list(t.peer, &vufrag, &vpass, 2, rcand)) {
        rc = -25; goto on_return;
    }

    if (pj_ice_sess_start_check(t.victim) ||
        (scenario == STNOM_REMOTE_PRFLX && pj_ice_sess_start_check(t.peer)))
    {
        rc = -27; goto on_return;
    }
    if (scenario == STNOM_LATE_BETTER || scenario == STNOM_EXPIRED_CAP) {
        pj_time_val earliest, limit, due;

        if (pj_gettickcount(&earliest)) {
            rc = -41; goto on_return;
        }
        stnom_poll(&t, &app_sess.stun_cfg, 1);
        best = t.victim->comp[0].valid_check;
        if (!best || !pj_timer_entry_running(&t.victim->timer) ||
            pj_gettickcount(&limit))
        {
            rc = -41; goto on_return;
        }
        for (i=0; i<t.victim->clist.count; ++i) {
            const pj_ice_sess_check *c = &t.victim->clist.checks[i];
            if (c->state == PJ_ICE_SESS_CHECK_STATE_IN_PROGRESS &&
                !pj_sockaddr_cmp(&c->rcand->addr, &t.raddr) &&
                pj_cmp_timestamp(&c->prio, &best->prio) > 0)
            {
                break;
            }
        }
        if (i == t.victim->clist.count) {
            PJ_LOG(1,(THIS_FILE, INDENT "err: no late preferred pair"));
            rc = -42; goto on_return;
        }

        if (scenario == STNOM_EXPIRED_CAP) {
            pj_thread_sleep(opt.nominated_check_delay + 100);
            stnom_poll(&t, &app_sess.stun_cfg, 1);
            if (!t.victim->is_nominating || t.shim_err)
                rc = -44;
            goto on_return;
        }

        /* Leave enough separation to distinguish a restart from CI jitter. */
        earliest.msec += opt.nominated_check_delay;
        pj_time_val_normalize(&earliest);
        limit.msec += opt.nominated_check_delay + 750;
        pj_time_val_normalize(&limit);
        pj_thread_sleep(PJ_ICE_DIRECT_NOMINATION_DELAY + 1500);
        stnom_poll(&t, &app_sess.stun_cfg, 200);
        if (t.nom_cnt || t.completed || t.shim_err ||
            !pj_timer_entry_running(&t.victim->timer) ||
            pj_timer_heap_earliest_time(app_sess.stun_cfg.timer_heap, &due) ||
            PJ_TIME_VAL_LT(due, earliest) || PJ_TIME_VAL_GT(due, limit))
        {
            PJ_LOG(1,(THIS_FILE, INDENT "err: lost nomination deadline"));
            rc = -43;
        }
        goto on_return;
    }
    stnom_poll(&t, &app_sess.stun_cfg, scenario >= STNOM_DIRECT ? 2000 : 15000);

    if (t.shim_err) {
        PJ_LOG(1,(THIS_FILE, INDENT "err: transport shim saw an "
                  "unexpected packet"));
        rc = -30; goto on_return;
    }
    best = t.victim->comp[0].valid_check;
    if (scenario == STNOM_DIRECT_PRFLX || scenario == STNOM_RELAY_PRFLX) {
        if (!best || best->lcand->type != PJ_ICE_CAND_TYPE_PRFLX ||
            pj_sockaddr_cmp(&best->lcand->base_addr, &t.laddr[1]) != 0)
        {
            PJ_LOG(1,(THIS_FILE, INDENT "err: expected local PRFLX"));
            rc = -38; goto on_return;
        }
    }
    if (scenario == STNOM_REMOTE_PRFLX || scenario == STNOM_LATE_PRFLX) {
        if (!best || best->rcand->type != PJ_ICE_CAND_TYPE_PRFLX ||
            best->rcand->prio <= t.victim->rcand[0].prio ||
            (scenario == STNOM_LATE_PRFLX && t.victim->valid_list.count < 2))
        {
            PJ_LOG(1,(THIS_FILE, INDENT "err: expected remote PRFLX"));
            rc = -39; goto on_return;
        }
    }
    if (scenario >= STNOM_BETTER_PENDING) {
        if (!best || t.nom_cnt || t.completed ||
            !pj_timer_entry_running(&t.victim->timer))
        {
            PJ_LOG(1,(THIS_FILE, INDENT "err: expected regular nomination "
                      "to remain pending in scenario %u", scenario));
            rc = -37;
        }
        goto on_return;
    }
    if (!t.completed) {
        PJ_LOG(1,(THIS_FILE, INDENT "err: ICE did not complete"));
        rc = -31; goto on_return;
    }
    if (t.nom_cnt == 0) {
        PJ_LOG(1,(THIS_FILE, INDENT "err: nominated check not sent"));
        rc = -32; goto on_return;
    }
    if (t.wrong_nom_cnt) {
        PJ_LOG(1,(THIS_FILE, INDENT "err: wrong pair nominated %d time(s)",
                  t.wrong_nom_cnt));
        rc = -33; goto on_return;
    }

    if (scenario != STNOM_LOST_NOMINATION) {
        if (t.ice_status != PJ_SUCCESS ||
            !t.victim->comp[0].nominated_check ||
            pj_sockaddr_cmp(&t.victim->comp[0].nominated_check->lcand->
                            base_addr, &t.laddr[1-t.drop_lcand]) != 0)
        {
            PJ_LOG(1,(THIS_FILE, INDENT "err: expecting success with the "
                      "responsive candidate"));
            rc = -34; goto on_return;
        }
    } else {
        if (t.ice_status != PJNATH_EICEFAILED) {
            PJ_LOG(1,(THIS_FILE, INDENT "err: expecting EICEFAILED, got %d",
                      t.ice_status));
            rc = -35; goto on_return;
        }
        if (t.unchecked_cnt == 0) {
            if (t.raced) {
                /* Inconclusive, the caller retries */
                rc = 1; goto on_return;
            }
            PJ_LOG(1,(THIS_FILE, INDENT "err: expecting an unchecked pair"));
            rc = -36; goto on_return;
        }
    }

on_return:
    if (t.victim) pj_ice_sess_destroy(t.victim);
    if (t.peer) pj_ice_sess_destroy(t.peer);
    pj_list_init(&t.txq);
    if (t.scratch) pj_pool_release(t.scratch);
    destroy_stun_config(&app_sess);

    return rc;
}

static int role_priority_run(void)
{
    app_sess_t app;
    struct wvp_test t;
    struct wvp_sess agent;
    pj_ice_sess_cand remote[2];
    pj_str_t ufrag = pj_str((char*)"remote");
    pj_str_t fnd = pj_str((char*)"Hsecond");
    pj_sockaddr addr;
    unsigned id;
    int rc = 0;

    if (create_stun_config(&app) != PJ_SUCCESS)
        return -10;
    pj_bzero(&t, sizeof(t));
    pj_bzero(&agent, sizeof(agent));
    t.stun_cfg = &app.stun_cfg;
    if (wvp_create_sess(&t, &agent, "role", PJ_ICE_SESS_ROLE_CONTROLLED,
                        34510, -2))
    {
        rc = -11; goto done;
    }
    addr = agent.addr;
    if (pj_sockaddr_set_port(&addr, 34511) ||
        pj_ice_sess_add_cand(agent.ice, 1, WVP_TP_ID, PJ_ICE_CAND_TYPE_HOST,
                             65534, &fnd, &addr, &addr, &addr,
                             pj_sockaddr_get_len(&addr), &id, PJ_CAND_UDP))
    {
        rc = -12; goto done;
    }
    /* With reversed candidate priorities, only the controlling-side
     * tiebreaker determines the order of the two cross pairs.
     */
    remote[0] = agent.ice->lcand[0];
    remote[1] = agent.ice->lcand[id];
    if (pj_sockaddr_set_port(&remote[0].addr, 34512) ||
        pj_sockaddr_set_port(&remote[1].addr, 34513) ||
        pj_ice_sess_create_check_list(agent.ice, &ufrag, &agent.pass, 2,
                                       remote) ||
        agent.ice->clist.count != 4 ||
        agent.ice->clist.checks[1].lcand != &agent.ice->lcand[id] ||
        pj_ice_sess_change_role(agent.ice, PJ_ICE_SESS_ROLE_CONTROLLING) ||
        agent.ice->clist.checks[1].lcand != &agent.ice->lcand[0])
    {
        rc = -13;
    }
done:
    if (agent.ice) pj_ice_sess_destroy(agent.ice);
    destroy_stun_config(&app);
    return rc;
}

#if USE_IPV6
static pj_status_t wvp_add_ipv6(struct wvp_sess *s)
{
    pj_str_t loopback = pj_str((char*)"::1");
    pj_str_t fnd = pj_str((char*)"Hipv6");
    pj_status_t status;
    unsigned id;

    status = pj_sockaddr_init(pj_AF_INET6(), &s->addr, &loopback,
                              pj_sockaddr_get_port(&s->addr));
    if (status != PJ_SUCCESS)
        return status;
    return pj_ice_sess_add_cand(s->ice, 1, WVP_TP_ID+1, PJ_ICE_CAND_TYPE_HOST,
                                65535, &fnd, &s->addr, &s->addr, &s->addr,
                                pj_sockaddr_get_len(&s->addr), &id,
                                PJ_CAND_UDP);
}
#endif

/* The less preferred response arrives first, after the peer has already
 * checked the preferred path. Also cover a lost first response.
 */
static int aggressive_nomination_run(pj_bool_t drop_first)
{
    app_sess_t app;
    struct wvp_test t;
    struct wvp_sess a, b;
    struct wvp_pkt *first;
    struct wvp_pkt *reciprocal = NULL;
    pj_ice_sess_cand remote[2];
    const pj_ice_sess_check *selected;
    unsigned i;
    int rc = 0;

    if (create_stun_config(&app) != PJ_SUCCESS)
        return -50;
    pj_bzero(&t, sizeof(t));
    pj_bzero(&a, sizeof(a));
    pj_bzero(&b, sizeof(b));
    pj_list_init(&t.txq);
    app.stun_cfg.rto_msec = 3000;
    t.stun_cfg = &app.stun_cfg;
    t.pool = app.pool;
    t.caller = &a;
    t.callee = &b;
    if (wvp_create_sess(&t, &a, "controller", PJ_ICE_SESS_ROLE_CONTROLLING,
                        34510, -2) ||
        wvp_create_sess(&t, &b, "peer", PJ_ICE_SESS_ROLE_CONTROLLED,
                        34511, -2))
    {
        rc = -51; goto done;
    }
    wvp_init_rcand(&remote[0], &b.addr);
    remote[1] = remote[0];
#if USE_IPV6
    if (!drop_first) {
#if PJ_HAS_TCP && PJ_ICE_MAX_STUN + PJ_ICE_MAX_TURN >= 3
        pj_str_t fnd = pj_str((char*)"Htcp");
        unsigned id;

        /* The controlled peer also offers TCP, but the UDP-only
         * controller can still nominate both UDP paths aggressively. */
        if (pj_ice_sess_add_cand(b.ice, 1, WVP_TP_ID+2,
                                 PJ_ICE_CAND_TYPE_HOST, 65533, &fnd,
                                 &b.addr, &b.addr, &b.addr,
                                 pj_sockaddr_get_len(&b.addr), &id,
                                 PJ_CAND_TCP_PASSIVE))
        {
            rc = -60; goto done;
        }
#endif
        /* Equal priorities, with IPv4 listed first on the local side. */
        if (wvp_add_ipv6(&a) || wvp_add_ipv6(&b)) {
            rc = -58; goto done;
        }
        wvp_init_rcand(&remote[0], &b.addr);
    } else
#endif
    {
        --remote[1].prio;
        if (pj_sockaddr_set_port(&remote[1].addr, 34512)) {
            rc = -59; goto done;
        }
    }
    if (pj_ice_sess_create_check_list(b.ice, &a.ufrag, &a.pass,
                                       a.ice->lcand_cnt,
                                       a.ice->lcand) ||
        pj_ice_sess_create_check_list(a.ice, &b.ufrag, &b.pass, 2, remote) ||
        pj_ice_sess_start_check(a.ice))
    {
        rc = -52; goto done;
    }
    pj_timer_heap_poll(t.stun_cfg->timer_heap, NULL);
    if (pj_list_empty(&t.txq)) {
        rc = -53; goto done;
    }
    wvp_deliver_next(&t);
    if (pj_list_size(&t.txq) != 2) {
        rc = -54; goto done;
    }
    first = t.txq.next;
    pj_list_erase(first);
    wvp_deliver_next(&t);
#if USE_IPV6
    if (!drop_first) {
        if (pj_list_empty(&t.txq)) {
            rc = -63; goto done;
        }
        reciprocal = t.txq.next;
        pj_list_erase(reciprocal);
    }
#endif
    pj_list_init(&t.txq);

    /* Answer only from the second address until its check succeeds. */
    a.addr = a.ice->lcand[0].addr;
    b.addr = remote[1].addr;
    for (i=0; i<200 && !a.ice->comp[0].nominated_check; ++i) {
        pj_thread_sleep(5);
        wvp_poll(&t, 0);
    }
    if (!a.ice->comp[0].nominated_check || a.ice->is_complete) {
        rc = -55; goto done;
    }
    if (!drop_first) {
        if (reciprocal) {
            if (b.ice->is_complete || !b.ice->comp[0].nominated_check) {
                rc = -61; goto done;
            }
            pj_list_push_front(&t.txq, reciprocal);
            wvp_deliver_next(&t);
            selected = b.ice->comp[0].nominated_check;
            if (!selected || pj_sockaddr_cmp(&selected->lcand->addr,
                                             &remote[0].addr))
            {
                rc = -62; goto done;
            }
        }
        pj_list_push_front(&t.txq, first);
        wvp_deliver_next(&t);
    } else {
        pj_stun_tx_data *request = a.ice->clist.checks[0].tdata;
        if (!request ||
            pj_stun_session_cancel_req(a.ice->comp[0].stun_sess, request,
                                       PJ_TRUE, PJNATH_ESTUNTIMEDOUT))
        {
            rc = -57; goto done;
        }
    }
    for (i=0; i<200 && !a.completed; ++i)
        wvp_poll(&t, 5);
    selected = a.ice->comp[0].nominated_check;
    if (t.shim_err || a.status != PJ_SUCCESS || !selected ||
        pj_sockaddr_cmp(&selected->rcand->addr, &remote[drop_first].addr))
    {
        rc = -56;
    }
done:
    if (a.ice) pj_ice_sess_destroy(a.ice);
    if (b.ice) pj_ice_sess_destroy(b.ice);
    destroy_stun_config(&app);
    return rc;
}

int ice_shared_tp_nom_test(void)
{
    unsigned i, count = STNOM_DIRECT;
    int rc = role_priority_run();

    if (!rc)
        rc = aggressive_nomination_run(PJ_FALSE);
    if (!rc)
        rc = aggressive_nomination_run(PJ_TRUE);

    PJ_LOG(3,(THIS_FILE, "ICE regular nomination with shared transport"));
    pj_log_push_indent();

#if PJ_ICE_DIRECT_NOMINATION_DELAY > 0 && PJ_ICE_DIRECT_NOMINATION_DELAY <= 1000
    count = STNOM_COUNT;
#endif
    for (i=0; i<count && rc==0; ++i) {
        unsigned retry = 0;

        while ((rc = stnom_run(i)) == 1 && ++retry < 5) {
            PJ_LOG(3,(THIS_FILE, INDENT "scenario %d: other pair checked "
                      "before nomination, retrying", i));
        }
        if (rc == 1) {
            PJ_LOG(1,(THIS_FILE, INDENT "err: scenario %d inconclusive", i));
            rc = -40;
        }
        if (rc)
            rc = rc*10 - (int)i;
    }

    pj_log_pop_indent();
    return rc;
}


/*****************************************************************************
 * The application may stop the ICE session while pj_ice_sess_on_rx_pkt() is
 * delivering application data without the lock held, as ICE stream transport
 * does in pj_ice_strans_stop_ice() followed by pj_ice_strans_init_ice(),
 * which releases the detached session's pool. pj_ice_sess_on_rx_pkt() must
 * not touch the session once the callback returns.
 */
struct rxstop_sess
{
    pj_ice_sess         *ice;
    pj_grp_lock_handler  handler;
    unsigned             rx_cnt;
};

static pj_status_t rxstop_on_tx_pkt(pj_ice_sess *ice, unsigned comp_id,
                                    unsigned transport_id,
                                    const void *pkt, pj_size_t size,
                                    const pj_sockaddr_t *dst_addr,
                                    unsigned dst_addr_len,
                                    pj_bool_t app_data)
{
    PJ_UNUSED_ARG(ice); PJ_UNUSED_ARG(comp_id); PJ_UNUSED_ARG(transport_id);
    PJ_UNUSED_ARG(pkt); PJ_UNUSED_ARG(size);
    PJ_UNUSED_ARG(dst_addr); PJ_UNUSED_ARG(dst_addr_len);
    PJ_UNUSED_ARG(app_data);
    return PJ_SUCCESS;
}

static void rxstop_on_ice_complete(pj_ice_sess *ice, pj_status_t status)
{
    PJ_UNUSED_ARG(ice); PJ_UNUSED_ARG(status);
}

static void rxstop_on_rx_data(pj_ice_sess *ice, unsigned comp_id,
                              unsigned transport_id, void *pkt,
                              pj_size_t size, const pj_sockaddr_t *src_addr,
                              unsigned src_addr_len)
{
    struct rxstop_sess *s = (struct rxstop_sess*) ice->user_data;

    PJ_UNUSED_ARG(comp_id); PJ_UNUSED_ARG(transport_id);
    PJ_UNUSED_ARG(pkt); PJ_UNUSED_ARG(size);
    PJ_UNUSED_ARG(src_addr); PJ_UNUSED_ARG(src_addr_len);

    ++s->rx_cnt;

    /* Same steps as pj_ice_strans_stop_ice() + pj_ice_strans_init_ice() */
    pj_ice_sess_detach_grp_lock(ice, &s->handler);
    pj_ice_sess_destroy(ice);
    (*s->handler)(ice);
    s->ice = NULL;
}

int ice_rx_data_stop_test(void)
{
    app_sess_t app_sess;
    pj_pool_t *pool = NULL;
    pj_grp_lock_t *grp_lock = NULL;
    struct rxstop_sess s;
    pj_ice_sess_cb cb;
    pj_ice_sess_options opt;
    pj_str_t ufrag, pass, loopback, fnd;
    pj_sockaddr addr, src;
    unsigned cand_id;
    char pkt[] = "not a STUN message";
    pj_status_t status;
    int rc = 0;

    PJ_LOG(3,(THIS_FILE, "ICE session stopped in on_rx_data callback"));
    pj_log_push_indent();

    status = create_stun_config(&app_sess);
    if (status != PJ_SUCCESS) {
        pj_log_pop_indent();
        return -10;
    }

    pj_bzero(&s, sizeof(s));
    pj_bzero(&cb, sizeof(cb));
    cb.on_tx_pkt = &rxstop_on_tx_pkt;
    cb.on_ice_complete = &rxstop_on_ice_complete;
    cb.on_rx_data = &rxstop_on_rx_data;

    /* The group lock outlives the session, as in ICE stream transport */
    pool = pj_pool_create(app_sess.stun_cfg.pf, "rxstop", 512, 512, NULL);
    if (!pool) { rc = -20; goto on_return; }
    if (pj_grp_lock_create(pool, NULL, &grp_lock) != PJ_SUCCESS) {
        rc = -21; goto on_return;
    }
    pj_grp_lock_add_ref(grp_lock);

    ufrag = pj_str((char*)"Lrxstop0");
    pass  = pj_str((char*)"0123456789012345678901");
    loopback = pj_str((char*)"127.0.0.1");
    pj_sockaddr_init(pj_AF_INET(), &addr, &loopback, 34111);
    pj_sockaddr_init(pj_AF_INET(), &src, &loopback, 34112);

    status = pj_ice_sess_create(&app_sess.stun_cfg, "rxstop",
                                PJ_ICE_SESS_ROLE_CONTROLLED, 1, &cb,
                                &ufrag, &pass, grp_lock, &s.ice);
    if (status != PJ_SUCCESS) { rc = -22; goto on_return; }
    s.ice->user_data = &s;

    /* No connectivity checks are done here, accept data from any source */
    pj_ice_sess_get_options(s.ice, &opt);
    opt.check_src_addr = PJ_FALSE;
    pj_ice_sess_set_options(s.ice, &opt);

    fnd = pj_str((char*)"Hhost");
    status = pj_ice_sess_add_cand(s.ice, 1, WVP_TP_ID, PJ_ICE_CAND_TYPE_HOST,
                                  65535, &fnd, &addr, &addr, &addr,
                                  pj_sockaddr_get_len(&addr), &cand_id,
                                  PJ_CAND_UDP);
    if (status != PJ_SUCCESS) { rc = -23; goto on_return; }

    status = pj_ice_sess_on_rx_pkt(s.ice, 1, WVP_TP_ID, pkt, sizeof(pkt),
                                   &src, pj_sockaddr_get_len(&src));
    if (status != PJ_SUCCESS) { rc = -24; goto on_return; }
    if (s.rx_cnt != 1) { rc = -25; goto on_return; }

on_return:
    if (s.ice)
        pj_ice_sess_destroy(s.ice);
    if (grp_lock)
        pj_grp_lock_dec_ref(grp_lock);
    if (pool)
        pj_pool_release(pool);
    destroy_stun_config(&app_sess);
    pj_log_pop_indent();

    return rc;
}
