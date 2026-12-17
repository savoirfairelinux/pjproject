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

#define THIS_FILE   "stun_sock_test.c"

/* ECHO_DATA rather than ECHO: bionic's <asm-generic/termbits.h> defines
 * ECHO as a macro, which reaches here through <sys/ioctl.h>.
 */
enum {
    RESPOND_STUN    = 1,
    WITH_MAPPED     = 2,
    WITH_XOR_MAPPED = 4,
    ECHO_DATA       = 8
};

/*
 * Simple STUN server
 */
struct stun_srv
{
    pj_activesock_t     *asock;
    unsigned             flag;
    pj_sockaddr          addr;
    unsigned             rx_cnt;
    pj_ioqueue_op_key_t  send_key;
    pj_str_t             ip_to_send;
    pj_uint16_t          port_to_send;
};

static pj_bool_t srv_on_data_recvfrom(pj_activesock_t *asock,
                                      void *data,
                                      pj_size_t size,
                                      const pj_sockaddr_t *src_addr,
                                      int addr_len,
                                      pj_status_t status)
{
    struct stun_srv *srv;
    pj_ssize_t sent;

    srv = (struct stun_srv*) pj_activesock_get_user_data(asock);

    /* Ignore error */
    if (status != PJ_SUCCESS)
        return PJ_TRUE;

    ++srv->rx_cnt;

    /* Ignore if we're not responding */
    if (srv->flag & RESPOND_STUN) {
        pj_pool_t *pool;
        pj_stun_msg *req_msg, *res_msg;

        pool = pj_pool_create(mem, "stunsrv", 512, 512, NULL);

        /* Parse request */
        status = pj_stun_msg_decode(pool, (pj_uint8_t*)data, size,
                                    PJ_STUN_IS_DATAGRAM | PJ_STUN_CHECK_PACKET,
                                    &req_msg, NULL, NULL);
        if (status != PJ_SUCCESS) {
            app_perror("   pj_stun_msg_decode()", status);
            pj_pool_release(pool);
            return PJ_TRUE;
        }

        /* Create response */
        status = pj_stun_msg_create(pool, PJ_STUN_BINDING_RESPONSE, PJ_STUN_MAGIC,
                                    req_msg->hdr.tsx_id, &res_msg);
        if (status != PJ_SUCCESS) {
            app_perror("   pj_stun_msg_create()", status);
            pj_pool_release(pool);
            return PJ_TRUE;
        }

        /* Add MAPPED-ADDRESS or XOR-MAPPED-ADDRESS (or don't add) */
        if (srv->flag & WITH_MAPPED) {
            pj_sockaddr addr;
            pj_bool_t use_ipv6 = (srv->addr.addr.sa_family == pj_AF_INET6());

            pj_sockaddr_init(GET_AF(use_ipv6), &addr, &srv->ip_to_send,
                             srv->port_to_send);

            pj_stun_msg_add_sockaddr_attr(pool, res_msg, PJ_STUN_ATTR_MAPPED_ADDR,
                                          PJ_FALSE, &addr, sizeof(addr));
        } else if (srv->flag & WITH_XOR_MAPPED) {
            pj_sockaddr addr;
            pj_bool_t use_ipv6 = (srv->addr.addr.sa_family == pj_AF_INET6());

            pj_sockaddr_init(GET_AF(use_ipv6), &addr, &srv->ip_to_send,
                             srv->port_to_send);

            pj_stun_msg_add_sockaddr_attr(pool, res_msg,
                                          PJ_STUN_ATTR_XOR_MAPPED_ADDR,
                                          PJ_TRUE, &addr, sizeof(addr));
        }

        /* Encode */
        status = pj_stun_msg_encode(res_msg, (pj_uint8_t*)data, 100, 0,
                                    NULL, &size);
        if (status != PJ_SUCCESS) {
            app_perror("   pj_stun_msg_encode()", status);
            pj_pool_release(pool);
            return PJ_TRUE;
        }

        /* Send back */
        sent = size;
        pj_activesock_sendto(asock, &srv->send_key, data, &sent, 0,
                             src_addr, addr_len);

        pj_pool_release(pool);

    } else if (srv->flag & ECHO_DATA) {
        /* Send back */
        sent = size;
        pj_activesock_sendto(asock, &srv->send_key, data, &sent, 0,
                             src_addr, addr_len);

    }

    return PJ_TRUE;
}

static pj_status_t create_server(pj_pool_t *pool,
                                 pj_ioqueue_t *ioqueue,
                                 unsigned flag,
                                 pj_bool_t use_ipv6,
                                 struct stun_srv **p_srv)
{
    struct stun_srv *srv;
    pj_activesock_cb activesock_cb;
    pj_status_t status;

    srv = PJ_POOL_ZALLOC_T(pool, struct stun_srv);
    srv->flag = flag;
    srv->ip_to_send = (use_ipv6)?pj_str("2002:101:101::"):pj_str("1.1.1.1");
    srv->port_to_send = 1000;

    status = pj_sockaddr_init(GET_AF(use_ipv6), &srv->addr, NULL, 0);
    if (status != PJ_SUCCESS)
        return status;

    pj_bzero(&activesock_cb, sizeof(activesock_cb));
    activesock_cb.on_data_recvfrom = &srv_on_data_recvfrom;
    status = pj_activesock_create_udp(pool, &srv->addr, NULL, ioqueue,
                                      &activesock_cb, srv, &srv->asock,
                                      &srv->addr);
    if (status != PJ_SUCCESS)
        return status;

    pj_ioqueue_op_key_init(&srv->send_key, sizeof(srv->send_key));

    status = pj_activesock_start_recvfrom(srv->asock, pool, 512, 0);
    if (status != PJ_SUCCESS) {
        pj_activesock_close(srv->asock);
        return status;
    }

    *p_srv = srv;
    return PJ_SUCCESS;
}

static void destroy_server(struct stun_srv *srv)
{
    pj_activesock_close(srv->asock);
}


struct stun_client
{
    pj_pool_t           *pool;
    pj_stun_sock        *sock;

    pj_ioqueue_op_key_t  send_key;
    pj_bool_t            destroy_on_err;

    unsigned             on_status_cnt;
    pj_stun_sock_op      last_op;
    pj_status_t          last_status;

    unsigned             on_rx_data_cnt;
};

static pj_bool_t stun_sock_on_status(pj_stun_sock *stun_sock,
                                     pj_stun_sock_op op,
                                     pj_status_t status)
{
    struct stun_client *client;

    client = (struct stun_client*) pj_stun_sock_get_user_data(stun_sock);
    client->on_status_cnt++;
    client->last_op = op;
    client->last_status = status;

    if (status != PJ_SUCCESS && client->destroy_on_err) {
        pj_stun_sock_destroy(client->sock);
        client->sock = NULL;
        return PJ_FALSE;
    }

    return PJ_TRUE;
}

static pj_bool_t stun_sock_on_rx_data(pj_stun_sock *stun_sock,
                                      void *pkt,
                                      unsigned pkt_len,
                                      const pj_sockaddr_t *src_addr,
                                      unsigned addr_len)
{
    struct stun_client *client;

    PJ_UNUSED_ARG(pkt);
    PJ_UNUSED_ARG(pkt_len);
    PJ_UNUSED_ARG(src_addr);
    PJ_UNUSED_ARG(addr_len);

    client = (struct stun_client*) pj_stun_sock_get_user_data(stun_sock);
    client->on_rx_data_cnt++;

    return PJ_TRUE;
}

static pj_status_t create_client(pj_stun_config *cfg,
                                 struct stun_client **p_client,
                                 pj_bool_t destroy_on_err,
                                 pj_bool_t use_ipv6,
                                 pj_grp_lock_t *grp_lock)
{
    pj_pool_t *pool;
    struct stun_client *client;
    pj_stun_sock_cfg sock_cfg;
    pj_stun_sock_cb cb;
    pj_status_t status;

    pool = pj_pool_create(mem, "test", 512, 512, NULL);
    client = PJ_POOL_ZALLOC_T(pool, struct stun_client);
    client->pool = pool;

    pj_stun_sock_cfg_default(&sock_cfg);
    sock_cfg.grp_lock = grp_lock;

    pj_bzero(&cb, sizeof(cb));
    cb.on_status = &stun_sock_on_status;
    cb.on_rx_data = &stun_sock_on_rx_data;
    status = pj_stun_sock_create(cfg, NULL, GET_AF(use_ipv6), PJ_STUN_TP_UDP, &cb, &sock_cfg,
                                 client, &client->sock);
    if (status != PJ_SUCCESS) {
        app_perror("   pj_stun_sock_create()", status);
        pj_pool_release(pool);
        return status;
    }

    pj_stun_sock_set_user_data(client->sock, client);

    pj_ioqueue_op_key_init(&client->send_key, sizeof(client->send_key));

    client->destroy_on_err = destroy_on_err;

    *p_client = client;

    return PJ_SUCCESS;
}


static void destroy_client(struct stun_client *client)
{
    if (client->sock) {
        pj_stun_sock_destroy(client->sock);
        client->sock = NULL;
    }
    pj_pool_release(client->pool);
}

static void handle_events(pj_stun_config *cfg, unsigned msec_delay)
{
    pj_time_val delay;

    pj_timer_heap_poll(cfg->timer_heap, NULL);

    delay.sec = 0;
    delay.msec = msec_delay;
    pj_time_val_normalize(&delay);

    pj_ioqueue_poll(cfg->ioqueue, &delay);
}

struct peer_test
{
    pj_sockaddr          peer;
    pj_ioqueue_op_key_t  key;
    unsigned             received;
    unsigned             sent;
    pj_bool_t            failed;
};

static pj_bool_t peer_status(pj_stun_sock *sock, pj_stun_sock_op op,
                             pj_status_t status)
{
    PJ_UNUSED_ARG(sock);
    PJ_UNUSED_ARG(op);
    return status == PJ_SUCCESS;
}

static pj_bool_t peer_received(pj_stun_sock *sock, void *pkt, unsigned len,
                               const pj_sockaddr_t *src, unsigned addr_len)
{
    struct peer_test *test = pj_stun_sock_get_user_data(sock);
    pj_uint8_t expected[4];

    PJ_UNUSED_ARG(addr_len);
    pj_memset(expected, ++test->received, sizeof(expected));
    if (len != sizeof(expected) || pj_memcmp(pkt, expected, len))
        test->failed = PJ_TRUE;
    pj_sockaddr_cp(&test->peer, src);
    return PJ_TRUE;
}

static pj_bool_t peer_sent(pj_stun_sock *sock, pj_ioqueue_op_key_t *key,
                           pj_ssize_t sent)
{
    struct peer_test *test = pj_stun_sock_get_user_data(sock);
    if (key != &test->key || sent != 4)
        test->failed = PJ_TRUE;
    ++test->sent;
    return PJ_TRUE;
}

/* Use only the public peer API. Alternate directions and reuse the control
 * buffer immediately, before polling any pending writes.
 */
static int peer_send_test(pj_stun_config *cfg, pj_stun_tp_type tp)
{
    struct peer_test test;
    pj_stun_sock *sock[2] = {NULL, NULL};
    pj_stun_sock_cfg scfg;
    pj_stun_sock_cb cb;
    pj_stun_sock_info info;
    pj_str_t ip = pj_str("127.0.0.1");
    unsigned i, round, expected_sent = 0;
    pj_status_t status;
    int ret = 0;

    pj_bzero(&test, sizeof(test));
    pj_ioqueue_op_key_init(&test.key, sizeof(test.key));
    pj_bzero(&cb, sizeof(cb));
    cb.on_status = &peer_status;
    cb.on_rx_data = &peer_received;
    cb.on_data_sent = &peer_sent;
    pj_stun_sock_cfg_default(&scfg);
    PJ_TEST_SUCCESS(pj_sockaddr_init(pj_AF_INET(), &scfg.bound_addr, &ip, 0),
                    NULL, return -960);
    for (i=0; i<2; ++i) {
        PJ_TEST_SUCCESS(pj_stun_sock_create(cfg, NULL, pj_AF_INET(), tp,
                                            &cb, &scfg, &test, &sock[i]),
                        NULL, {ret = -961; goto done;});
    }
    PJ_TEST_SUCCESS(pj_stun_sock_get_info(sock[1], &info),
                    NULL, {ret = -962; goto done;});
    test.peer = info.bound_addr;
#if PJ_HAS_TCP
    if (tp == PJ_STUN_TP_TCP) {
        status = pj_stun_sock_connect_active(sock[0], &test.peer, pj_AF_INET());
        PJ_TEST_TRUE(status == PJ_SUCCESS || status == PJ_EPENDING,
                     NULL, {ret = -963; goto done;});
    }
#endif

    for (round=0; round<10; ++round) {
        pj_stun_sock *sender = sock[round % 2];
        pj_uint8_t app[4], control[4];
        unsigned addr_len = pj_sockaddr_get_len(&test.peer);

        pj_memset(app, 3*round+1, sizeof(app));
        for (i=0; i<100; ++i) {
            status = pj_stun_sock_sendto(sender, &test.key, app, sizeof(app),
                                         0, &test.peer, addr_len);
            if (status != PJ_ENOTFOUND || round)
                break;
            handle_events(cfg, 50); /* TCP connect still pending */
        }
        PJ_TEST_TRUE(status == PJ_SUCCESS || status == PJ_EPENDING,
                     NULL, {ret = -964; goto done;});
        if (status == PJ_EPENDING)
            ++expected_sent;
        for (i=2; i<=3; ++i) {
            pj_memset(control, 3*round+i, sizeof(control));
            status = pj_stun_sock_sendto2(sender, PJ_FALSE, control,
                                           sizeof(control), 0, &test.peer,
                                           addr_len);
            PJ_TEST_TRUE(status == PJ_SUCCESS || status == PJ_EPENDING,
                         NULL, {ret = -965; goto done;});
        }
        pj_bzero(control, sizeof(control));
        for (i=0; i<100 && (test.received < 3*(round+1) ||
                            test.sent < expected_sent); ++i)
            handle_events(cfg, 50);
        PJ_TEST_TRUE(!test.failed && test.received == 3*(round+1) &&
                     test.sent == expected_sent,
                     NULL, {ret = -966; goto done;});
    }

done:
    for (i=0; i<2; ++i) {
        if (sock[i])
            pj_stun_sock_destroy(sock[i]);
    }
    return ret;
}

#if PJ_HAS_TCP
static pj_bool_t tcp_readable(pj_stun_config *cfg, pj_sock_t fd)
{
    unsigned i;

    for (i=0; i<500; ++i) {
        pj_fd_set_t fds;
        pj_time_val zero = {0, 0};

        handle_events(cfg, 10);
        PJ_FD_ZERO(&fds);
        PJ_FD_SET(fd, &fds);
        if (pj_sock_select((int)fd+1, &fds, NULL, NULL, &zero) == 1)
            return PJ_TRUE;
    }
    return PJ_FALSE;
}

/* Read exactly one unframed STUN request, even over multiple TCP reads. */
static pj_status_t tcp_get_request(pj_stun_config *cfg, pj_sock_t fd,
                                   pj_stun_msg_hdr *hdr)
{
    pj_uint8_t buf[PJ_STUN_MAX_PKT_LEN];
    pj_size_t need = sizeof(*hdr), used = 0;

    while (used < need) {
        pj_ssize_t n = need - used;
        pj_status_t status;

        if (!tcp_readable(cfg, fd))
            return PJ_ETIMEDOUT;
        status = pj_sock_recv(fd, buf + used, &n, 0);
        if (status != PJ_SUCCESS || !n)
            return status != PJ_SUCCESS ? status : PJ_EEOF;
        used += n;
        if (used == sizeof(*hdr)) {
            pj_memcpy(hdr, buf, sizeof(*hdr));
            if (pj_ntohs(hdr->type) != PJ_STUN_BINDING_REQUEST ||
                pj_ntohl(hdr->magic) != PJ_STUN_MAGIC)
            {
                return PJNATH_EINSTUNMSGTYPE;
            }
            need += pj_ntohs(hdr->length);
            if (need > sizeof(buf))
                return PJNATH_EINSTUNMSGLEN;
        }
    }
    return pj_stun_msg_check(buf, used, PJ_STUN_IS_DATAGRAM);
}

static pj_status_t tcp_send(pj_sock_t fd, const void *data, pj_size_t size)
{
    const pj_uint8_t *p = (const pj_uint8_t*)data;

    while (size) {
        pj_ssize_t n = size;
        pj_status_t status = pj_sock_send(fd, p, &n, 0);
        if (status != PJ_SUCCESS || !n)
            return status != PJ_SUCCESS ? status : PJ_EEOF;
        p += n;
        size -= n;
    }
    return PJ_SUCCESS;
}

enum tcp_test_mode
{
    TCP_BINDING,
    TCP_ICE_ACTIVE,
    TCP_EARLY_EOF,
    TCP_BAD_LENGTH,
    TCP_CONNECT_FAILED,
    TCP_NO_RESPONSE,
    TCP_DESTROY_PENDING
};

static int tcp_binding_test(pj_stun_config *cfg, enum tcp_test_mode mode)
{
    pj_str_t ip = pj_str("127.0.0.1");
    pj_str_t host = pj_str("stun.example.test");
    pj_str_t service = pj_str("_stun._tcp.stun.example.test");
    pj_str_t target = pj_str("server.example.test");
    pj_sock_t listener = PJ_INVALID_SOCKET, fd = PJ_INVALID_SOCKET;
    pj_sockaddr addr, local, mapped;
    int addr_len = sizeof(addr), ret = 0;
    pj_dns_server *dns = NULL;
    pj_dns_resolver *res = NULL;
    pj_stun_config tcp_cfg = *cfg;
    pj_stun_sock_cfg sock_cfg;
    pj_stun_sock_cb cb;
    struct stun_client client;
    pj_stun_sock_info info;
    pj_ice_strans *ice = NULL;
    pj_status_t status;
    unsigned i, round;
    pj_uint16_t port;
    pj_stun_msg_hdr hdr;

    PJ_LOG(3,(THIS_FILE, "  TCP Binding discovery (%d)", mode));
    pj_bzero(&client, sizeof(client));
    client.destroy_on_err = mode != TCP_NO_RESPONSE;
    if (mode == TCP_NO_RESPONSE)
        tcp_cfg.rto_msec = 100;
    client.pool = pj_pool_create(mem, "stuntcp", 512, 512, NULL);
    pj_stun_sock_cfg_default(&sock_cfg);
    sock_cfg.ka_interval = 1;
    sock_cfg.async_cnt = 2;
    PJ_TEST_SUCCESS(pj_sockaddr_init(pj_AF_INET(), &addr, &ip, 0),
                    NULL, {ret = -910; goto done;});
    sock_cfg.bound_addr = addr;
    PJ_TEST_SUCCESS(pj_sock_socket(pj_AF_INET(), pj_SOCK_STREAM(), 0,
                                    &listener),
                    NULL, {ret = -911; goto done;});
    PJ_TEST_SUCCESS(pj_sock_bind(listener, &addr, pj_sockaddr_get_len(&addr)),
                    NULL, {ret = -912; goto done;});
    if (mode != TCP_CONNECT_FAILED) {
        PJ_TEST_SUCCESS(pj_sock_listen(listener, 1),
                        NULL, {ret = -913; goto done;});
    }
    PJ_TEST_SUCCESS(pj_sock_getsockname(listener, &addr, &addr_len),
                    NULL, {ret = -914; goto done;});
    port = pj_sockaddr_get_port(&addr);

    if (mode == TCP_BINDING) {
        pj_dns_parsed_rr rr;
        pj_sockaddr ns;
        pj_uint16_t ns_port;

        PJ_TEST_SUCCESS(pj_dns_server_create(mem, cfg->ioqueue, pj_AF_INET(),
                                             0, 0, &dns),
                        NULL, {ret = -915; goto done;});
        PJ_TEST_SUCCESS(pj_dns_server_get_addr(dns, &ns),
                        NULL, {ret = -916; goto done;});
        ns_port = pj_sockaddr_get_port(&ns);
        pj_dns_init_srv_rr(&rr, &service, PJ_DNS_CLASS_IN, 60, 0, 0,
                           port, &target);
        PJ_TEST_SUCCESS(pj_dns_server_add_rec(dns, 1, &rr),
                        NULL, {ret = -917; goto done;});
        pj_dns_init_a_rr(&rr, &target, PJ_DNS_CLASS_IN, 60,
                         &addr.ipv4.sin_addr);
        PJ_TEST_SUCCESS(pj_dns_server_add_rec(dns, 1, &rr),
                        NULL, {ret = -918; goto done;});
        PJ_TEST_SUCCESS(pj_dns_resolver_create(mem, NULL, 0, cfg->timer_heap,
                                               cfg->ioqueue, &res),
                        NULL, {ret = -919; goto done;});
        PJ_TEST_SUCCESS(pj_dns_resolver_set_ns(res, 1, &ip, &ns_port),
                        NULL, {ret = -920; goto done;});
        port = 1;       /* Only the TCP SRV record has the right port. */
    }

    if (mode == TCP_ICE_ACTIVE) {
        pj_ice_strans_cfg ice_cfg;
        pj_ice_strans_cb ice_cb;

        pj_ice_strans_cfg_default(&ice_cfg);
        ice_cfg.stun_cfg = tcp_cfg;
        ice_cfg.stun.cfg = sock_cfg;
        ice_cfg.stun.conn_type = PJ_STUN_TP_TCP;
        ice_cfg.stun.server = ip;
        ice_cfg.stun.port = port;
        ice_cfg.stun.max_host_cands = 0;
        pj_bzero(&ice_cb, sizeof(ice_cb));
        status = pj_ice_strans_create("tcp-srflx", &ice_cfg, 1, NULL,
                                      &ice_cb, &ice);
    } else {
        pj_bzero(&cb, sizeof(cb));
        cb.on_status = &stun_sock_on_status;
        cb.on_rx_data = &stun_sock_on_rx_data;
        PJ_TEST_SUCCESS(pj_stun_sock_create(&tcp_cfg, NULL, pj_AF_INET(),
                                            PJ_STUN_TP_TCP, &cb, &sock_cfg,
                                            &client, &client.sock),
                        NULL, {ret = -921; goto done;});
        status = pj_stun_sock_start(client.sock, res ? &host : &ip, port, res);
    }
    if (mode == TCP_CONNECT_FAILED) {
        /* A bound but non-listening socket refuses the connection. */
        for (i=0; i<100 && client.sock; ++i)
            handle_events(cfg, 50);
        PJ_TEST_TRUE(!client.sock, NULL, {ret = -947; goto done;});
        PJ_TEST_EQ(client.last_op, PJ_STUN_SOCK_BINDING_OP,
                   NULL, {ret = -948; goto done;});
        goto done;
    }
    PJ_TEST_SUCCESS(status, NULL, {ret = -922; goto done;});
    if (mode == TCP_DESTROY_PENDING) {
        pj_stun_sock_destroy(client.sock);
        client.sock = NULL;
        goto done;
    }

    PJ_TEST_TRUE(tcp_readable(cfg, listener), NULL, {ret = -923; goto done;});
    addr_len = sizeof(local);
    PJ_TEST_SUCCESS(pj_sock_accept(listener, &fd, &local, &addr_len),
                    NULL, {ret = -924; goto done;});
    mapped = local;
    for (round=0; round<2; ++round) {
        pj_stun_msg *msg;
        pj_uint8_t buf[256];
        pj_size_t len;

        PJ_TEST_SUCCESS(tcp_get_request(cfg, fd, &hdr),
                        NULL, {ret = -925; goto done;});
        if (mode == TCP_NO_RESPONSE) {
            pj_ssize_t n = sizeof(hdr);

            /* The stream should close on timeout without retransmitting. */
            PJ_TEST_TRUE(tcp_readable(cfg, fd), NULL, {ret = -949; goto done;});
            PJ_TEST_SUCCESS(pj_sock_recv(fd, &hdr, &n, 0),
                            NULL, {ret = -950; goto done;});
            PJ_TEST_EQ(n, 0, NULL, {ret = -951; goto done;});
            PJ_TEST_EQ(client.last_status, PJNATH_ESTUNTIMEDOUT,
                       NULL, {ret = -952; goto done;});
            PJ_TEST_EQ(client.last_op, PJ_STUN_SOCK_BINDING_OP,
                       NULL, {ret = -953; goto done;});
            PJ_TEST_SUCCESS(pj_stun_sock_get_info(client.sock, &info),
                            NULL, {ret = -954; goto done;});
            goto done;
        }
        if (mode == TCP_EARLY_EOF)
            break;
        if (mode == TCP_BAD_LENGTH) {
            hdr.length = pj_htons(0xfffc);
            PJ_TEST_SUCCESS(tcp_send(fd, &hdr, sizeof(hdr)),
                            NULL, {ret = -926; goto done;});
            break;
        }
        pj_sockaddr_set_port(&mapped, (pj_uint16_t)(1000 + round));
        PJ_TEST_SUCCESS(pj_stun_msg_create(client.pool,
                                           PJ_STUN_BINDING_RESPONSE,
                                           PJ_STUN_MAGIC, hdr.tsx_id, &msg),
                        NULL, {ret = -927; goto done;});
        PJ_TEST_SUCCESS(pj_stun_msg_add_sockaddr_attr(
                            client.pool, msg, PJ_STUN_ATTR_XOR_MAPPED_ADDR,
                            PJ_TRUE, &mapped, pj_sockaddr_get_len(&mapped)),
                        NULL, {ret = -928; goto done;});
        PJ_TEST_SUCCESS(pj_stun_msg_encode(msg, buf, sizeof(buf)/2, 0, NULL,
                                           &len),
                        NULL, {ret = -929; goto done;});

        /* Fragment the header, then coalesce an unrelated reply with
         * part of the matching reply, splitting the attribute as well.
         */
        pj_memcpy(buf + len, buf, len);
        buf[8] ^= 1;
        PJ_TEST_SUCCESS(tcp_send(fd, buf, 7),
                        NULL, {ret = -930; goto done;});
        handle_events(cfg, 50);
        PJ_TEST_SUCCESS(tcp_send(fd, buf + 7, 2*len - 9),
                        NULL, {ret = -931; goto done;});
        handle_events(cfg, 50);
        PJ_TEST_EQ(client.on_status_cnt, round, NULL,
                   {ret = -932; goto done;});
        PJ_TEST_SUCCESS(tcp_send(fd, buf + 2*len - 2, 2),
                        NULL, {ret = -933; goto done;});
        if (ice) {
            pj_ice_sess_cand cand;
            unsigned count = 1;
            for (i=0; i<100 && pj_ice_strans_get_state(ice) !=
                                PJ_ICE_STRANS_STATE_READY; ++i)
                handle_events(cfg, 50);
            PJ_TEST_EQ(pj_ice_strans_get_state(ice), PJ_ICE_STRANS_STATE_READY,
                       NULL, {ret = -955; goto done;});
            PJ_TEST_SUCCESS(pj_ice_strans_init_ice(ice,
                                PJ_ICE_SESS_ROLE_CONTROLLING, NULL, NULL),
                            NULL, {ret = -956; goto done;});
            PJ_TEST_SUCCESS(pj_ice_strans_enum_cands(ice, 1, &count, &cand),
                            NULL, {ret = -957; goto done;});
            pj_sockaddr_set_port(&mapped, 9);
            if (count != 1 || cand.type != PJ_ICE_CAND_TYPE_SRFLX ||
                cand.transport != PJ_CAND_TCP_ACTIVE ||
                pj_sockaddr_cmp(&cand.addr, &mapped) ||
                pj_sockaddr_get_port(&cand.base_addr) == 9)
            {
                ret = -958;
            }
            goto done;
        }
        for (i=0; i<100 && client.on_status_cnt == round; ++i)
            handle_events(cfg, 50);
        PJ_TEST_EQ(client.on_status_cnt, round+1, NULL,
                   {ret = -934; goto done;});
        PJ_TEST_SUCCESS(client.last_status, NULL, {ret = -935; goto done;});
        PJ_TEST_EQ(client.last_op, round ? PJ_STUN_SOCK_MAPPED_ADDR_CHANGE :
                                          PJ_STUN_SOCK_BINDING_OP,
                   NULL, {ret = -936; goto done;});
        PJ_TEST_SUCCESS(pj_stun_sock_get_info(client.sock, &info),
                        NULL, {ret = -937; goto done;});
        PJ_TEST_EQ(pj_sockaddr_cmp(&info.discovery_addr, &local), 0,
                   NULL, {ret = -938; goto done;});
        PJ_TEST_NEQ(pj_sockaddr_get_port(&info.bound_addr),
                    pj_sockaddr_get_port(&local), NULL,
                    {ret = -939; goto done;});
        PJ_TEST_EQ(pj_sockaddr_cmp(&info.mapped_addr, &mapped), 0,
                   NULL, {ret = -940; goto done;});
        PJ_TEST_EQ(pj_sockaddr_cmp(&info.srv_addr, &addr), 0,
                   NULL, {ret = -941; goto done;});
    }
    pj_sock_close(fd);
    fd = PJ_INVALID_SOCKET;
    for (i=0; i<100 && client.sock; ++i)
        handle_events(cfg, 50);
    PJ_TEST_TRUE(!client.sock, NULL, {ret = -942; goto done;});
    PJ_TEST_EQ(client.last_op, round ? PJ_STUN_SOCK_KEEP_ALIVE_OP :
                                      PJ_STUN_SOCK_BINDING_OP,
               NULL, {ret = -943; goto done;});
    if (mode == TCP_BAD_LENGTH) {
        PJ_TEST_EQ(client.last_status, PJNATH_EINSTUNMSGLEN,
                   NULL, {ret = -944; goto done;});
    }

done:
    if (ice)
        pj_ice_strans_destroy(ice);
    if (client.sock)
        pj_stun_sock_destroy(client.sock);
    if (fd != PJ_INVALID_SOCKET)
        pj_sock_close(fd);
    if (listener != PJ_INVALID_SOCKET)
        pj_sock_close(listener);
    if (res)
        pj_dns_resolver_destroy(res, PJ_FALSE);
    if (dns)
        pj_dns_server_destroy(dns);
    for (i=0; i<5; ++i)
        handle_events(cfg, 20);
    pj_pool_release(client.pool);
    if (ret == 0) {
        PJ_TEST_EQ(client.on_status_cnt,
                   mode == TCP_DESTROY_PENDING || mode == TCP_ICE_ACTIVE ?
                   0 : mode == TCP_BINDING ? 3 : 1, NULL, return -945);
        PJ_TEST_EQ(client.on_rx_data_cnt, 0, NULL, return -946);
    }
    return ret;
}
#endif

/*
 * Timeout test: scenario when no response is received from server
 */
static int timeout_test(pj_stun_config *cfg, pj_bool_t destroy_on_err,
                        pj_bool_t use_ipv6)
{
    struct stun_srv *srv;
    struct stun_client *client;
    pj_str_t srv_addr;
    pj_time_val timeout, t;
    int i, ret = 0;
    pj_status_t status;

    PJ_LOG(3,(THIS_FILE, "  timeout test [%d] - (%s)", destroy_on_err,
           (use_ipv6)?"IPv6":"IPv4"));

    status =  create_client(cfg, &client, destroy_on_err, use_ipv6, NULL);
    if (status != PJ_SUCCESS)
        return -10;

    status = create_server(client->pool, cfg->ioqueue, 0, use_ipv6, &srv);
    if (status != PJ_SUCCESS) {
        destroy_client(client);
        return -20;
    }

    srv_addr = (use_ipv6)?pj_str("::1"):pj_str("127.0.0.1");

    status = pj_stun_sock_start(client->sock, &srv_addr,
                                pj_sockaddr_get_port(&srv->addr), NULL);
    if (status != PJ_SUCCESS) {
        destroy_server(srv);
        destroy_client(client);
        return -30;
    }

    /* Wait until on_status() callback is called with the failure */
    pj_gettimeofday(&timeout);
    timeout.sec += 60;
    do {
        handle_events(cfg, 100);
        pj_gettimeofday(&t);
    } while (client->on_status_cnt==0 && PJ_TIME_VAL_LT(t, timeout));

    /* Check that callback with correct operation is called */
    if (client->last_op != PJ_STUN_SOCK_BINDING_OP) {
        PJ_LOG(3,(THIS_FILE, "    error: expecting Binding operation status"));
        ret = -40;
        goto on_return;
    }
    /* .. and with the correct status */
    if (client->last_status != PJNATH_ESTUNTIMEDOUT) {
        PJ_LOG(3,(THIS_FILE, "    error: expecting PJNATH_ESTUNTIMEDOUT"));
        ret = -50;
        goto on_return;
    }
    /* Check that server received correct retransmissions */
    if (srv->rx_cnt != PJ_STUN_MAX_TRANSMIT_COUNT) {
        PJ_LOG(3,(THIS_FILE, "    error: expecting %d retransmissions, got %d",
                   PJ_STUN_MAX_TRANSMIT_COUNT, srv->rx_cnt));
        ret = -60;
        goto on_return;
    }
    /* Check that client doesn't receive anything */
    if (client->on_rx_data_cnt != 0) {
        PJ_LOG(3,(THIS_FILE, "    error: client shouldn't have received anything"));
        ret = -70;
        goto on_return;
    }

on_return:
    destroy_server(srv);
    destroy_client(client);
    for (i=0; i<7; ++i)
        handle_events(cfg, 100);

    if ((ret == 0) && use_ipv6)
        ret = timeout_test(cfg, destroy_on_err, 0);

    return ret;
}


/*
 * Invalid response scenario: when server returns no MAPPED-ADDRESS or
 * XOR-MAPPED-ADDRESS attribute.
 */
static int missing_attr_test(pj_stun_config *cfg, pj_bool_t destroy_on_err,
                             pj_bool_t use_ipv6)
{
    struct stun_srv *srv;
    struct stun_client *client;
    pj_str_t srv_addr;
    pj_time_val timeout, t;
    int i, ret = 0;
    pj_status_t status;

    PJ_LOG(3,(THIS_FILE, "  missing attribute test [%d] - (%s)",
           destroy_on_err, (use_ipv6)?"IPv6":"IPv4"));

    status =  create_client(cfg, &client, destroy_on_err, use_ipv6, NULL);
    if (status != PJ_SUCCESS)
        return -110;

    status = create_server(client->pool, cfg->ioqueue, RESPOND_STUN, use_ipv6,
                           &srv);
    if (status != PJ_SUCCESS) {
        destroy_client(client);
        return -120;
    }
    srv_addr = (use_ipv6)?pj_str("::1"):pj_str("127.0.0.1");

    status = pj_stun_sock_start(client->sock, &srv_addr,
                                pj_sockaddr_get_port(&srv->addr), NULL);
    if (status != PJ_SUCCESS) {
        destroy_server(srv);
        destroy_client(client);
        return -130;
    }

    /* Wait until on_status() callback is called with the failure */
    pj_gettimeofday(&timeout);
    timeout.sec += 60;
    do {
        handle_events(cfg, 100);
        pj_gettimeofday(&t);
    } while (client->on_status_cnt==0 && PJ_TIME_VAL_LT(t, timeout));

    /* Check that callback with correct operation is called */
    if (client->last_op != PJ_STUN_SOCK_BINDING_OP) {
        PJ_LOG(3,(THIS_FILE, "    error: expecting Binding operation status"));
        ret = -140;
        goto on_return;
    }
    if (client->last_status != PJNATH_ESTUNNOMAPPEDADDR) {
        PJ_LOG(3,(THIS_FILE, "    error: expecting PJNATH_ESTUNNOMAPPEDADDR"));
        ret = -150;
        goto on_return;
    }
    /* Check that client doesn't receive anything */
    if (client->on_rx_data_cnt != 0) {
        PJ_LOG(3,(THIS_FILE, "    error: client shouldn't have received anything"));
        ret = -170;
        goto on_return;
    }

on_return:
    destroy_server(srv);
    destroy_client(client);
    for (i=0; i<7; ++i)
        handle_events(cfg, 100);

    if ((ret == 0) && use_ipv6)
        ret = missing_attr_test(cfg, destroy_on_err, 0);

    return ret;
}

/*
 * Keep-alive test.
 */
static int keep_alive_test(pj_stun_config *cfg, pj_bool_t use_ipv6)
{
    struct stun_srv *srv;
    struct stun_client *client;
    pj_sockaddr mapped_addr;
    pj_stun_sock_info info;
    pj_str_t srv_addr;
    pj_time_val timeout, t;
    int i, ret = 0;
    pj_status_t status;

    PJ_LOG(3,(THIS_FILE, "  normal operation - (%s)",
           (use_ipv6)?"IPv6":"IPv4"));

    status =  create_client(cfg, &client, PJ_TRUE, use_ipv6, NULL);
    if (status != PJ_SUCCESS)
        return -310;

    status = create_server(client->pool, cfg->ioqueue, RESPOND_STUN|WITH_XOR_MAPPED,
                           use_ipv6, &srv);
    if (status != PJ_SUCCESS) {
        destroy_client(client);
        return -320;
    }

    /*
     * Part 1: initial Binding resolution.
     */
    PJ_LOG(3,(THIS_FILE, "    initial Binding request"));

    srv_addr = (use_ipv6)?pj_str("::1"):pj_str("127.0.0.1");

    status = pj_stun_sock_start(client->sock, &srv_addr,
                                pj_sockaddr_get_port(&srv->addr), NULL);
    if (status != PJ_SUCCESS) {
        destroy_server(srv);
        destroy_client(client);
        return -330;
    }

    /* Wait until on_status() callback is called with success status */
    pj_gettimeofday(&timeout);
    timeout.sec += 60;
    do {
        handle_events(cfg, 100);
        pj_gettimeofday(&t);
    } while (client->on_status_cnt==0 && PJ_TIME_VAL_LT(t, timeout));

    /* Check that callback with correct operation is called */
    if (client->last_op != PJ_STUN_SOCK_BINDING_OP) {
        PJ_LOG(3,(THIS_FILE, "    error: expecting Binding operation status"));
        ret = -340;
        goto on_return;
    }
    if (client->last_status != PJ_SUCCESS) {
        PJ_LOG(3,(THIS_FILE, "    error: expecting PJ_SUCCESS status"));
        ret = -350;
        goto on_return;
    }
    /* Check that client doesn't receive anything */
    if (client->on_rx_data_cnt != 0) {
        PJ_LOG(3,(THIS_FILE, "    error: client shouldn't have received anything"));
        ret = -370;
        goto on_return;
    }

    /* Get info */
    pj_bzero(&info, sizeof(info));
    pj_stun_sock_get_info(client->sock, &info);

    /* Check that we have server address */
    if (!pj_sockaddr_has_addr(&info.srv_addr)) {
        PJ_LOG(3,(THIS_FILE, "    error: missing server address"));
        ret = -380;
        goto on_return;
    }
    /* .. and bound address port must not be zero */
    if (pj_sockaddr_get_port(&info.bound_addr)==0) {
        PJ_LOG(3,(THIS_FILE, "    error: bound address is zero"));
        ret = -381;
        goto on_return;
    }
    /* .. and mapped address */
    if (!pj_sockaddr_has_addr(&info.mapped_addr)) {
        PJ_LOG(3,(THIS_FILE, "    error: missing mapped address"));
        ret = -382;
        goto on_return;
    }
    /* verify the mapped address */
    pj_sockaddr_init(GET_AF(use_ipv6), &mapped_addr,
                     &srv->ip_to_send, srv->port_to_send);
    if (pj_sockaddr_cmp(&info.mapped_addr, &mapped_addr) != 0) {
        PJ_LOG(3,(THIS_FILE, "    error: mapped address mismatched"));
        ret = -383;
        goto on_return;
    }

    /* .. and at least one alias */
    if (info.alias_cnt == 0) {
        PJ_LOG(3,(THIS_FILE, "    error: must have at least one alias"));
        ret = -384;
        goto on_return;
    }
    if (!pj_sockaddr_has_addr(&info.aliases[0])) {
        PJ_LOG(3,(THIS_FILE, "    error: missing alias"));
        ret = -386;
        goto on_return;
    }


    /*
     * Part 2: sending and receiving data
     */
    PJ_LOG(3,(THIS_FILE, "    sending/receiving data"));

    /* Change server operation mode to echo back data */
    srv->flag = ECHO_DATA;

    /* Reset server */
    srv->rx_cnt = 0;

    /* Client sending data to echo server */
    {
        char txt[100];
        PJ_LOG(3,(THIS_FILE, "     sending to %s", pj_sockaddr_print(&info.srv_addr, txt, sizeof(txt), 3)));
    }
    status = pj_stun_sock_sendto(client->sock, NULL, &ret, sizeof(ret),
                                 0, &info.srv_addr,
                                 pj_sockaddr_get_len(&info.srv_addr));
    if (status != PJ_SUCCESS && status != PJ_EPENDING) {
        app_perror("    error: server sending data", status);
        ret = -390;
        goto on_return;
    }

    /* Wait for a short period until client receives data. We can't wait for
     * too long otherwise the keep-alive will kick in.
     */
    pj_gettimeofday(&timeout);
    timeout.sec += 1;
    do {
        handle_events(cfg, 100);
        pj_gettimeofday(&t);
    } while (client->on_rx_data_cnt==0 && PJ_TIME_VAL_LT(t, timeout));

    /* Check that data is received in server */
    if (srv->rx_cnt == 0) {
        PJ_LOG(3,(THIS_FILE, "    error: server didn't receive data"));
        ret = -395;
        goto on_return;
    }

    /* Check that status is still OK */
    if (client->last_status != PJ_SUCCESS) {
        app_perror("    error: client has failed", client->last_status);
        ret = -400;
        goto on_return;
    }
    /* Check that data has been received */
    if (client->on_rx_data_cnt == 0) {
        PJ_LOG(3,(THIS_FILE, "    error: client doesn't receive data"));
        ret = -410;
        goto on_return;
    }

    /*
     * Part 3: Successful keep-alive,
     */
    PJ_LOG(3,(THIS_FILE, "    successful keep-alive scenario"));

    /* Change server operation mode to normal mode */
    srv->flag = RESPOND_STUN | WITH_XOR_MAPPED;

    /* Reset server */
    srv->rx_cnt = 0;

    /* Reset client */
    client->on_status_cnt = 0;
    client->last_status = PJ_SUCCESS;
    client->on_rx_data_cnt = 0;

    /* Wait for keep-alive duration to see if client actually sends the
     * keep-alive.
     */
    pj_gettimeofday(&timeout);
    timeout.sec += (PJ_STUN_KEEP_ALIVE_SEC + 1);
    do {
        handle_events(cfg, 100);
        pj_gettimeofday(&t);
    } while (PJ_TIME_VAL_LT(t, timeout));

    /* Check that server receives some packets */
    if (srv->rx_cnt == 0) {
        PJ_LOG(3, (THIS_FILE, "    error: no keep-alive was received"));
        ret = -420;
        goto on_return;
    }
    /* Check that client status is still okay and on_status() callback is NOT
     * called
     */
    /* No longer valid due to this ticket:
     *  https://github.com/pjsip/pjproject/issues/742

    if (client->on_status_cnt != 0) {
        PJ_LOG(3, (THIS_FILE, "    error: on_status() must not be called on successful"
                              "keep-alive when mapped-address does not change"));
        ret = -430;
        goto on_return;
    }
    */
    /* Check that client doesn't receive anything */
    if (client->on_rx_data_cnt != 0) {
        PJ_LOG(3,(THIS_FILE, "    error: client shouldn't have received anything"));
        ret = -440;
        goto on_return;
    }


    /*
     * Part 4: Successful keep-alive with IP address change
     */
    PJ_LOG(3,(THIS_FILE, "    mapped IP address change"));

    /* Change server operation mode to normal mode */
    srv->flag = RESPOND_STUN | WITH_XOR_MAPPED;

    /* Change mapped address in the response */
    srv->ip_to_send = (use_ipv6)?pj_str("2002:202:202::"):pj_str("2.2.2.2");
    srv->port_to_send++;

    /* Reset server */
    srv->rx_cnt = 0;

    /* Reset client */
    client->on_status_cnt = 0;
    client->last_status = PJ_SUCCESS;
    client->on_rx_data_cnt = 0;

    /* Wait for keep-alive duration to see if client actually sends the
     * keep-alive.
     */
    pj_gettimeofday(&timeout);
    timeout.sec += (PJ_STUN_KEEP_ALIVE_SEC + 1);
    do {
        handle_events(cfg, 100);
        pj_gettimeofday(&t);
    } while (PJ_TIME_VAL_LT(t, timeout));

    /* Check that server receives some packets */
    if (srv->rx_cnt == 0) {
        PJ_LOG(3, (THIS_FILE, "    error: no keep-alive was received"));
        ret = -450;
        goto on_return;
    }
    /* Check that on_status() callback is called (because mapped address
     * has changed)
     */
    if (client->on_status_cnt != 1) {
        PJ_LOG(3, (THIS_FILE, "    error: on_status() was not called"));
        ret = -460;
        goto on_return;
    }
    /* Check that callback was called with correct operation */
    if (client->last_op != PJ_STUN_SOCK_MAPPED_ADDR_CHANGE) {
        PJ_LOG(3,(THIS_FILE, "    error: expecting keep-alive operation status"));
        ret = -470;
        goto on_return;
    }
    /* Check that last status is still success */
    if (client->last_status != PJ_SUCCESS) {
        PJ_LOG(3, (THIS_FILE, "    error: expecting successful status"));
        ret = -480;
        goto on_return;
    }
    /* Check that client doesn't receive anything */
    if (client->on_rx_data_cnt != 0) {
        PJ_LOG(3,(THIS_FILE, "    error: client shouldn't have received anything"));
        ret = -490;
        goto on_return;
    }

    /* Get info */
    pj_bzero(&info, sizeof(info));
    pj_stun_sock_get_info(client->sock, &info);

    /* Check that we have server address */
    if (!pj_sockaddr_has_addr(&info.srv_addr)) {
        PJ_LOG(3,(THIS_FILE, "    error: missing server address"));
        ret = -500;
        goto on_return;
    }
    /* .. and mapped address */
    if (!pj_sockaddr_has_addr(&info.mapped_addr)) {
        PJ_LOG(3,(THIS_FILE, "    error: missing mapped address"));
        ret = -510;
        goto on_return;
    }
    /* verify the mapped address */
    pj_sockaddr_init(GET_AF(use_ipv6), &mapped_addr,
                     &srv->ip_to_send, srv->port_to_send);
    if (pj_sockaddr_cmp(&info.mapped_addr, &mapped_addr) != 0) {
        PJ_LOG(3,(THIS_FILE, "    error: mapped address mismatched"));
        ret = -520;
        goto on_return;
    }

    /* .. and at least one alias */
    if (info.alias_cnt == 0) {
        PJ_LOG(3,(THIS_FILE, "    error: must have at least one alias"));
        ret = -530;
        goto on_return;
    }
    if (!pj_sockaddr_has_addr(&info.aliases[0])) {
        PJ_LOG(3,(THIS_FILE, "    error: missing alias"));
        ret = -540;
        goto on_return;
    }


    /*
     * Part 5: Failed keep-alive
     */
    PJ_LOG(3,(THIS_FILE, "    failed keep-alive scenario"));

    /* Change server operation mode to respond without attribute */
    srv->flag = RESPOND_STUN;

    /* Reset server */
    srv->rx_cnt = 0;

    /* Reset client */
    client->on_status_cnt = 0;
    client->last_status = PJ_SUCCESS;
    client->on_rx_data_cnt = 0;

    /* Wait until on_status() is called with failure. */
    pj_gettimeofday(&timeout);
    timeout.sec += (PJ_STUN_KEEP_ALIVE_SEC + PJ_STUN_TIMEOUT_VALUE + 5);
    do {
        handle_events(cfg, 100);
        pj_gettimeofday(&t);
    } while (client->on_status_cnt==0 && PJ_TIME_VAL_LT(t, timeout));

    /* Check that callback with correct operation is called */
    if (client->last_op != PJ_STUN_SOCK_KEEP_ALIVE_OP) {
        PJ_LOG(3,(THIS_FILE, "    error: expecting keep-alive operation status"));
        ret = -600;
        goto on_return;
    }
    if (client->last_status == PJ_SUCCESS) {
        PJ_LOG(3,(THIS_FILE, "    error: expecting failed keep-alive"));
        ret = -610;
        goto on_return;
    }
    /* Check that client doesn't receive anything */
    if (client->on_rx_data_cnt != 0) {
        PJ_LOG(3,(THIS_FILE, "    error: client shouldn't have received anything"));
        ret = -620;
        goto on_return;
    }


on_return:
    destroy_server(srv);
    destroy_client(client);
    for (i=0; i<7; ++i)
        handle_events(cfg, 100);

    if ((ret == 0) && use_ipv6)
        ret = keep_alive_test(cfg, 0);

    return ret;
}


/*
 * The SRV query of the server is answered from the cache, and the socket is
 * destroyed while the DNS A query is pending: the late answer must not
 * reach the destroyed socket, also when its group lock is still in use
 * (e.g. by ICE), even after the resolver is destroyed.
 */
enum dns_destroy_mode
{
    DNS_OWN_LOCK,
    DNS_SHARED_LOCK,
    DNS_SHARED_LOCK_NO_RESOLVER
};

static int dns_pending_destroy_test(pj_stun_config *cfg,
                                    enum dns_destroy_mode mode)
{
    pj_str_t host = pj_str("stun.example.test");
    pj_str_t srv_name = pj_str("_stun._udp.stun.example.test");
    pj_str_t ns = pj_str("127.0.0.1");
    pj_dns_server *dns = NULL;
    pj_dns_resolver *res = NULL;
    struct stun_client *client = NULL;
    pj_pool_t *pool = NULL;
    pj_grp_lock_t *glock = NULL;
    pj_dns_parsed_packet pkt;
    pj_dns_parsed_query question;
    pj_dns_parsed_rr rr;
    pj_sockaddr addr;
    pj_in_addr ip;
    pj_uint16_t port;
    int i, ret = 0;

    PJ_LOG(3,(THIS_FILE, "  destroy with a pending DNS query test (%d)",
              mode));

    pool = pj_pool_create(mem, "dnsdestroy", 512, 512, NULL);
    if (mode != DNS_OWN_LOCK) {
        PJ_TEST_SUCCESS(pj_grp_lock_create(pool, NULL, &glock), NULL,
                        {ret = -810; goto on_return;});
        pj_grp_lock_add_ref(glock);
    }

    PJ_TEST_SUCCESS(pj_dns_server_create(mem, cfg->ioqueue, pj_AF_INET(),
                                         0, 0, &dns),
                    NULL, {ret = -800; goto on_return;});
    PJ_TEST_SUCCESS(pj_dns_server_get_addr(dns, &addr), NULL,
                    {ret = -801; goto on_return;});
    port = pj_sockaddr_get_port(&addr);
    ip = pj_inet_addr2("127.0.0.1");
    pj_dns_init_a_rr(&rr, &host, PJ_DNS_CLASS_IN, 60, &ip);
    PJ_TEST_SUCCESS(pj_dns_server_add_rec(dns, 1, &rr), NULL,
                    {ret = -802; goto on_return;});

    PJ_TEST_SUCCESS(pj_dns_resolver_create(mem, NULL, 0, cfg->timer_heap,
                                           cfg->ioqueue, &res),
                    NULL, {ret = -803; goto on_return;});
    PJ_TEST_SUCCESS(pj_dns_resolver_set_ns(res, 1, &ns, &port), NULL,
                    {ret = -804; goto on_return;});

    /* No SRV record, cached even if PJ_DNS_RESOLVER_INVALID_TTL is 0 */
    pj_bzero(&pkt, sizeof(pkt));
    pj_bzero(&question, sizeof(question));
    pkt.hdr.flags = PJ_DNS_SET_QR(1) | PJ_DNS_SET_RCODE(PJ_DNS_RCODE_NXDOMAIN);
    pkt.hdr.qdcount = 1;
    pkt.q = &question;
    question.name = srv_name;
    question.type = PJ_DNS_TYPE_SRV;
    question.dnsclass = 1;
    PJ_TEST_SUCCESS(pj_dns_resolver_add_entry(res, &pkt, PJ_FALSE), NULL,
                    {ret = -805; goto on_return;});
    PJ_TEST_EQ(pj_dns_resolver_get_cached_count(res), 1, NULL,
               {ret = -806; goto on_return;});

    PJ_TEST_SUCCESS(create_client(cfg, &client, PJ_FALSE, PJ_FALSE, glock),
                    NULL, {ret = -807; goto on_return;});
    PJ_TEST_SUCCESS(pj_stun_sock_start(client->sock, &host, PJ_STUN_PORT,
                                       res),
                    NULL, {ret = -808; goto on_return;});
    pj_stun_sock_destroy(client->sock);
    client->sock = NULL;

    if (mode == DNS_SHARED_LOCK_NO_RESOLVER) {
        /* The socket is freed only after the resolver */
        pj_dns_resolver_destroy(res, PJ_FALSE);
        res = NULL;
        pj_grp_lock_dec_ref(glock);
        glock = NULL;
        for (i = 0; i < 10; ++i)
            handle_events(cfg, 50);
        PJ_TEST_EQ(client->on_status_cnt, 0, "callback after destroy",
                   {ret = -812; goto on_return;});
        goto on_return;
    }

    /* The late answer to the DNS A query is only cached */
    for (i = 0; pj_dns_resolver_get_cached_count(res) < 2 && i < 50; ++i)
        handle_events(cfg, 100);
    PJ_TEST_EQ(pj_dns_resolver_get_cached_count(res), 2, NULL,
               {ret = -809; goto on_return;});
    PJ_TEST_EQ(client->on_status_cnt, 0, "callback after destroy",
               {ret = -811; goto on_return;});

on_return:
    if (client)
        destroy_client(client);
    if (glock)
        pj_grp_lock_dec_ref(glock);
    if (res)
        pj_dns_resolver_destroy(res, PJ_FALSE);
    if (dns)
        pj_dns_server_destroy(dns);
    for (i = 0; i < 5; ++i)
        handle_events(cfg, 50);
    pj_pool_release(pool);

    return ret;
}

static int alloc_failure_test(pj_stun_config *cfg)
{
    pj_stun_sock_cfg sock_cfg;
    pj_stun_sock_cb cb;
    pj_stun_sock *stun_sock = NULL;
    pj_sock_t blocker = PJ_INVALID_SOCKET;
    pj_sockaddr addr;
    pj_status_t status;
    int addr_len;
    int ret = 0;

    status = pj_sock_socket(pj_AF_INET(), pj_SOCK_DGRAM(), 0, &blocker);
    if (status != PJ_SUCCESS)
        return -901;

    pj_sockaddr_init(pj_AF_INET(), &addr, NULL, 0);
    status = pj_sock_bind(blocker, &addr, pj_sockaddr_get_len(&addr));
    if (status != PJ_SUCCESS) {
        ret = -902;
        goto on_return;
    }

    addr_len = sizeof(addr);
    status = pj_sock_getsockname(blocker, &addr, &addr_len);
    if (status != PJ_SUCCESS) {
        ret = -903;
        goto on_return;
    }

    pj_stun_sock_cfg_default(&sock_cfg);
    pj_sockaddr_cp(&sock_cfg.bound_addr, &addr);
    sock_cfg.port_range = 0;

    pj_bzero(&cb, sizeof(cb));
    cb.on_status = &stun_sock_on_status;
    status = pj_stun_sock_create(cfg, "alloc-fail", pj_AF_INET(),
                                 PJ_STUN_TP_UDP, &cb, &sock_cfg, NULL,
                                 &stun_sock);
    if (status == PJ_SUCCESS || stun_sock != NULL) {
        ret = -904;
        goto on_return;
    }

on_return:
    if (blocker != PJ_INVALID_SOCKET)
        pj_sock_close(blocker);
    return ret;
}

#define DO_TEST(expr)       \
            capture_pjlib_state(&app_sess.stun_cfg, &pjlib_state); \
            ret = expr; \
            if (ret != 0) goto on_return; \
            ret = check_pjlib_state(&app_sess.stun_cfg, &pjlib_state); \
            if (ret != 0) goto on_return;


int stun_sock_test(void)
{
    struct pjlib_state pjlib_state;
    app_sess_t app_sess;
    pj_status_t status;
    int ret = 0;

    status = create_stun_config(&app_sess);
    if (status)
        return -11;

    DO_TEST(alloc_failure_test(&app_sess.stun_cfg));
    DO_TEST(peer_send_test(&app_sess.stun_cfg, PJ_STUN_TP_UDP));
#if PJ_HAS_TCP
    DO_TEST(peer_send_test(&app_sess.stun_cfg, PJ_STUN_TP_TCP));
    DO_TEST(tcp_binding_test(&app_sess.stun_cfg, TCP_BINDING));
    DO_TEST(tcp_binding_test(&app_sess.stun_cfg, TCP_ICE_ACTIVE));
    DO_TEST(tcp_binding_test(&app_sess.stun_cfg, TCP_EARLY_EOF));
    DO_TEST(tcp_binding_test(&app_sess.stun_cfg, TCP_BAD_LENGTH));
    DO_TEST(tcp_binding_test(&app_sess.stun_cfg, TCP_CONNECT_FAILED));
    DO_TEST(tcp_binding_test(&app_sess.stun_cfg, TCP_NO_RESPONSE));
    DO_TEST(tcp_binding_test(&app_sess.stun_cfg, TCP_DESTROY_PENDING));
#endif

    DO_TEST(timeout_test(&app_sess.stun_cfg, PJ_FALSE, USE_IPV6));
    DO_TEST(timeout_test(&app_sess.stun_cfg, PJ_TRUE, USE_IPV6));

    DO_TEST(missing_attr_test(&app_sess.stun_cfg, PJ_FALSE, USE_IPV6));
    DO_TEST(missing_attr_test(&app_sess.stun_cfg, PJ_TRUE, USE_IPV6));

    DO_TEST(keep_alive_test(&app_sess.stun_cfg, USE_IPV6));

    DO_TEST(dns_pending_destroy_test(&app_sess.stun_cfg, DNS_OWN_LOCK));
    DO_TEST(dns_pending_destroy_test(&app_sess.stun_cfg, DNS_SHARED_LOCK));
    DO_TEST(dns_pending_destroy_test(&app_sess.stun_cfg,
                                     DNS_SHARED_LOCK_NO_RESOLVER));

on_return:
    destroy_stun_config(&app_sess);
    return ret;
}


