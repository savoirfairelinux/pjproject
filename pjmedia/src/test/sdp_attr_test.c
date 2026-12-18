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
#include <pjmedia/sdp.h>
#include <pjmedia/transport_ice.h>
#include "test.h"

#define THIS_FILE   "sdp_attr_test.c"

/* Tests for the numeric fields of the SDP attribute parsers. The numeric
 * values are parsed into 32 bit fields, so values that do not fit must be
 * rejected rather than stored wrapped. Note that the parsers used to
 * accumulate into an unsigned long without any overflow detection, so on
 * LP64 platforms "4294975296" (2^32 + 8000) was stored as a clock rate of
 * 8000, and "18446744073709556676" (2^64 + 5060) passed the RTCP port
 * range check as port 5060.
 */

/* Largest value that fits, and the smallest ones that don't. */
#define STR_UINT32_MAX          "4294967295"
#define STR_UINT32_MAX_PLUS_1   "4294967296"
#define STR_ULONG_MAX_PLUS_1    "18446744073709551616"


static int rtpmap_test(pj_pool_t *pool)
{
    struct test_vec
    {
        char       *value;
        pj_status_t exp_status;
        unsigned    exp_clock_rate;
    } test_vec[] =
    {
        /* Valid */
        { "0 PCMU/8000",                    PJ_SUCCESS, 8000 },
        { "98 L16/16000/2",                 PJ_SUCCESS, 16000 },
        { "96 opus/48000/2",                PJ_SUCCESS, 48000 },
        { "101 telephone-event/8000",       PJ_SUCCESS, 8000 },
        { "111 X/" STR_UINT32_MAX,          PJ_SUCCESS, 4294967295UL },

        /* Out of range */
        { "111 X/" STR_UINT32_MAX_PLUS_1,   PJMEDIA_SDP_EINRTPMAP, 0 },
        { "111 X/" STR_ULONG_MAX_PLUS_1,    PJMEDIA_SDP_EINRTPMAP, 0 },
        { "0 PCMU/4294975296",              PJMEDIA_SDP_EINRTPMAP, 0 },
        { "0 PCMU/18446744073709559616",    PJMEDIA_SDP_EINRTPMAP, 0 },
    };
    unsigned i;

    for (i=0; i<PJ_ARRAY_SIZE(test_vec); ++i) {
        pjmedia_sdp_attr attr;
        pjmedia_sdp_rtpmap rtpmap;
        pjmedia_sdp_rtpmap *p_rtpmap;
        pj_status_t status;

        attr.name = pj_str("rtpmap");
        attr.value = pj_str(test_vec[i].value);

        status = pjmedia_sdp_attr_get_rtpmap(&attr, &rtpmap);
        PJ_TEST_EQ(status, test_vec[i].exp_status, test_vec[i].value,
                   return -10);

        /* On failure the clock rate must be left at zero, i.e. a wrapped
         * value must not be exposed to the caller.
         */
        PJ_TEST_EQ(rtpmap.clock_rate, test_vec[i].exp_clock_rate,
                   test_vec[i].value, return -20);

        /* Same expectation via the pool based variant */
        status = pjmedia_sdp_attr_to_rtpmap(pool, &attr, &p_rtpmap);
        PJ_TEST_EQ(status, test_vec[i].exp_status, test_vec[i].value,
                   return -30);
    }

    return 0;
}


static int rtcp_test(void)
{
    struct test_vec
    {
        char       *value;
        pj_status_t exp_status;
        unsigned    exp_port;
    } test_vec[] =
    {
        /* Valid */
        { "5060",                           PJ_SUCCESS, 5060 },
        { "65535",                          PJ_SUCCESS, 65535 },
        { "65535 IN IP4 127.0.0.1",         PJ_SUCCESS, 65535 },

        /* Out of range. The wrapping ones used to defeat the port range
         * check because the wrap happened before the check.
         */
        { "65536",                          PJMEDIA_SDP_EINRTCP, 0 },
        { STR_UINT32_MAX_PLUS_1,            PJMEDIA_SDP_EINRTCP, 0 },
        { STR_ULONG_MAX_PLUS_1,             PJMEDIA_SDP_EINRTCP, 0 },
        { "18446744073709556676",           PJMEDIA_SDP_EINRTCP, 0 },
    };
    unsigned i;

    for (i=0; i<PJ_ARRAY_SIZE(test_vec); ++i) {
        pjmedia_sdp_attr attr;
        pjmedia_sdp_rtcp_attr rtcp;
        pj_status_t status;

        attr.name = pj_str("rtcp");
        attr.value = pj_str(test_vec[i].value);

        status = pjmedia_sdp_attr_get_rtcp(&attr, &rtcp);
        PJ_TEST_EQ(status, test_vec[i].exp_status, test_vec[i].value,
                   return -110);
        PJ_TEST_EQ(rtcp.port, test_vec[i].exp_port, test_vec[i].value,
                   return -120);
    }

    return 0;
}


static int ssrc_test(void)
{
    struct test_vec
    {
        char       *value;
        pj_status_t exp_status;
        pj_uint32_t exp_ssrc;
    } test_vec[] =
    {
        /* Valid */
        { "1234567890 cname:abc",           PJ_SUCCESS, 1234567890UL },
        { STR_UINT32_MAX " cname:abc",      PJ_SUCCESS, 4294967295UL },

        /* Out of range */
        { STR_UINT32_MAX_PLUS_1 " cname:abc", PJMEDIA_SDP_EINSSRC, 0 },
        { STR_ULONG_MAX_PLUS_1 " cname:abc",  PJMEDIA_SDP_EINSSRC, 0 },
    };
    unsigned i;

    for (i=0; i<PJ_ARRAY_SIZE(test_vec); ++i) {
        pjmedia_sdp_attr attr;
        pjmedia_sdp_ssrc_attr ssrc;
        pj_status_t status;

        attr.name = pj_str("ssrc");
        attr.value = pj_str(test_vec[i].value);

        status = pjmedia_sdp_attr_get_ssrc(&attr, &ssrc);
        PJ_TEST_EQ(status, test_vec[i].exp_status, test_vec[i].value,
                   return -210);
        PJ_TEST_EQ(ssrc.ssrc, test_vec[i].exp_ssrc, test_vec[i].value,
                   return -220);
    }

    return 0;
}


/* The SDP parser skips leading newlines. Its input may be a slice of a
 * larger buffer, such as a multipart body part, so the byte after the
 * slice can be a newline as well.
 */
static int leading_newline_test(pj_pool_t *pool)
{
    struct test_vec
    {
        char       *desc;
        char       *slice;
        pj_bool_t   valid;
    } test_vec[] =
    {
        { "CRLF only",          "\r\n",                         PJ_FALSE },
        { "LF only",            "\n",                           PJ_FALSE },
        { "two CRLFs only",     "\r\n\r\n",                     PJ_FALSE },
        { "CRLF + session",     "\r\n"
                                "v=0\r\n"
                                "o=- 1 1 IN IP4 127.0.0.1\r\n"
                                "s=-\r\n"
                                "c=IN IP4 127.0.0.1\r\n"
                                "t=0 0\r\n"
                                "m=audio 4000 RTP/AVP 0\r\n",   PJ_TRUE },
    };
    unsigned i;

    for (i=0; i<PJ_ARRAY_SIZE(test_vec); ++i) {
        char buf[256];
        pjmedia_sdp_session *sdp = NULL;
        pj_size_t len;
        pj_status_t status;

        /* Follow the slice with a multipart delimiter */
        len = pj_ansi_strlen(test_vec[i].slice);
        pj_ansi_snprintf(buf, sizeof(buf), "%s\r\n--boundary",
                         test_vec[i].slice);

        status = pjmedia_sdp_parse(pool, buf, len, &sdp);
        if (status == PJ_SUCCESS)
            status = pjmedia_sdp_validate(sdp);

        if (test_vec[i].valid) {
            PJ_TEST_SUCCESS(status, test_vec[i].desc, return -310);
        } else {
            PJ_TEST_NEQ(status, PJ_SUCCESS, test_vec[i].desc, return -320);
        }
        pj_pool_reset(pool);
    }

    return 0;
}


static int ice_candidate_test(pj_pool_t *pool)
{
    static const char *invalid[] = {
        "a 1 TCP 42 127.0.0.1 9 typ host",
        "a 1 TCP 42 127.0.0.1 9 typ host tcptype",
        "a 1 TCP 42 127.0.0.1 9 typ host tcptype other",
        "a 1 TCP 42 127.0.0.1 9 typ host tcptype active tcptype passive",
        "a 1 UDP 42 127.0.0.1 9 typ host tcptype active"
    };
    pj_str_t input = pj_str("a 1 tcp 42 192.0.2.1 4000 typ srflx "
                            "raddr 10.1.2.3 rport 5000 tcptype so generation 0");
    pj_str_t mid = pj_str("audio");
    pj_bool_t end = PJ_TRUE;
    pj_ice_sess_cand c[2], decoded[2];
    pjmedia_sdp_session *sdp = PJ_POOL_ZALLOC_T(pool, pjmedia_sdp_session);
    unsigned i, count = PJ_ARRAY_SIZE(decoded);

    PJ_TEST_SUCCESS(pjmedia_ice_parse_cand(pool, &input, &c[0]), NULL,
                    return -400);
    c[1] = c[0];
    c[1].transport = PJ_CAND_UDP;
    PJ_TEST_SUCCESS(pjmedia_ice_trickle_encode_sdp(pool, sdp, &mid, NULL,
                    NULL, 2, c, PJ_TRUE), NULL, return -401);
    count = 1;
    PJ_TEST_EQ(pjmedia_ice_trickle_decode_sdp(sdp, 0, NULL, NULL, NULL,
               &count, decoded, &end), PJ_ETOOSMALL, NULL, return -408);
    PJ_TEST_EQ(end, PJ_FALSE, NULL, return -409);
    count = PJ_ARRAY_SIZE(decoded);
    PJ_TEST_SUCCESS(pjmedia_ice_trickle_decode_sdp(sdp, 0, NULL, NULL, NULL,
                    &count, decoded, NULL), NULL, return -402);
    PJ_TEST_EQ(count, 2, NULL, return -403);
    PJ_TEST_EQ(decoded[0].transport, PJ_CAND_TCP_SO, NULL, return -404);
    PJ_TEST_EQ(pj_sockaddr_get_port(&decoded[0].rel_addr), 5000, NULL,
               return -405);
    PJ_TEST_EQ(decoded[1].transport, PJ_CAND_UDP, NULL, return -406);

    {
        unsigned n = PJMEDIA_MAX_SDP_ATTR - 3;
        pj_ice_sess_cand *many = pj_pool_calloc(pool, n, sizeof(*many));
        pj_str_t user = pj_str("user"), pwd = pj_str("secret");

        for (i=0; i<n; ++i)
            many[i] = c[1];
        sdp = PJ_POOL_ZALLOC_T(pool, pjmedia_sdp_session);
        PJ_TEST_EQ(pjmedia_ice_trickle_encode_sdp(pool, sdp, &mid, &user,
                   &pwd, n, many, PJ_TRUE), PJ_ETOOMANY, NULL, return -470);
        PJ_TEST_EQ(sdp->media_count, 0, NULL, return -471);
        PJ_TEST_SUCCESS(pjmedia_ice_trickle_encode_sdp(pool, sdp, &mid, &user,
                        &pwd, n-1, many, PJ_TRUE), NULL, return -472);
        PJ_TEST_EQ(sdp->media[0]->attr_count, PJMEDIA_MAX_SDP_ATTR, NULL,
                   return -473);
        PJ_TEST_NOT_NULL(pjmedia_sdp_media_find_attr2(sdp->media[0],
                         "end-of-candidates", NULL), NULL, return -474);
    }

    for (i=0; i<PJ_ARRAY_SIZE(invalid); ++i) {
        pj_cstr(&input, invalid[i]);
        PJ_TEST_EQ(pjmedia_ice_parse_cand(NULL, &input, c),
                   PJNATH_EICEINCANDSDP, invalid[i], return -407);
    }
    return 0;
}


#if PJ_HAS_TCP
#if PJMEDIA_HAS_G711_CODEC
static int ice_audio_test(pj_pool_t *pool, pjmedia_endpt *endpt,
                          pjmedia_transport *tp[], pjmedia_sdp_session *wire[],
                          pj_bool_t mixed)
{
    pjmedia_stream *streams[2] = {NULL, NULL};
    pjmedia_stream_info si;
    unsigned i;
    int rc = 0;

    PJ_TEST_SUCCESS(pjmedia_codec_g711_init(endpt), NULL, return -450);
    for (i=0; i<2; ++i) {
        PJ_TEST_SUCCESS(pjmedia_stream_info_from_sdp(&si, pool, endpt,
                        wire[i], wire[1-i], 0), NULL, {rc = -451; goto done;});
        PJ_TEST_EQ(si.dir, PJMEDIA_DIR_ENCODING_DECODING, NULL,
                   {rc = -452; goto done;});
        PJ_TEST_SUCCESS(pjmedia_stream_create(endpt, pool, &si, tp[i], NULL,
                        &streams[i]), NULL, {rc = -453; goto done;});
        PJ_TEST_SUCCESS(pjmedia_stream_start(streams[i]), NULL,
                        {rc = -454; goto done;});
        if (pjmedia_sdp_media_find_attr2(wire[0]->media[0], "rtcp", NULL)) {
            PJ_TEST_SUCCESS(pjmedia_stream_send_rtcp_sdes(streams[i]), NULL,
                            {rc = -462; goto done;});
        }
    }
    if (mixed) {
        pjmedia_sdp_session *sdp = pjmedia_sdp_session_clone(pool, wire[1]);
        pjmedia_sdp_media *m = sdp->media[0];
        pjmedia_sdp_attr *a = pjmedia_sdp_attr_create(pool, "inactive", NULL);

        PJ_TEST_SUCCESS(pjmedia_sdp_media_add_attr(m, a), NULL,
                        {rc = -455; goto done;});
        PJ_TEST_SUCCESS(pjmedia_stream_info_from_sdp(&si, pool, endpt, sdp,
                        wire[0], 0), NULL, {rc = -456; goto done;});
        PJ_TEST_EQ(si.dir, PJMEDIA_DIR_NONE, NULL, {rc = -457; goto done;});
        pjmedia_sdp_media_remove_all_attr(m, "inactive");
        m->desc.port = 4000;
        PJ_TEST_SUCCESS(pjmedia_stream_info_from_sdp(&si, pool, endpt, wire[0],
                        sdp, 0), NULL, {rc = -458; goto done;});
        PJ_TEST_EQ(si.dir, PJMEDIA_DIR_NONE, NULL, {rc = -459; goto done;});
        m->desc.port = 9;
        pjmedia_sdp_media_remove_all_attr(m, "ice-pwd");
        PJ_TEST_SUCCESS(pjmedia_stream_info_from_sdp(&si, pool, endpt, wire[0],
                        sdp, 0), NULL, {rc = -460; goto done;});
        PJ_TEST_EQ(si.dir, PJMEDIA_DIR_NONE, NULL, {rc = -461; goto done;});
    }
done:
    for (i=0; i<2; ++i) {
        if (streams[i])
            pjmedia_stream_destroy(streams[i]);
    }
    return rc;
}
#endif

static const pj_uint8_t rtp_packet[12] = {0x80, 0, 0, 1};
static const pj_uint8_t rtcp_packet[8] = {0x80, 201, 0, 1};

static void ice_rx_rtp(void *user, void *pkt, pj_ssize_t len)
{
    if (len == sizeof(rtp_packet) && !pj_memcmp(pkt, rtp_packet, len))
        *(unsigned*)user |= 1;
}

static void ice_rx_rtcp(void *user, void *pkt, pj_ssize_t len)
{
    if (len == sizeof(rtcp_packet) && !pj_memcmp(pkt, rtcp_packet, len))
        *(unsigned*)user |= 2;
}

static int ice_tcp_sdp_test(pj_pool_t *pool, unsigned components,
                            pj_bool_t mixed)
{
    pjmedia_endpt *endpt;
    pjmedia_transport *tp[2] = {NULL, NULL};
    pj_ice_strans_cfg *cfg = PJ_POOL_ALLOC_T(pool, pj_ice_strans_cfg);
    pj_timer_heap_t *timer = NULL;
    pj_str_t loop = pj_str("127.0.0.1");
    pjmedia_sdp_session *offer = NULL, *wire[2], *updated[2];
    pjmedia_sdp_attr *connection;
    unsigned ready = 0;
    unsigned received[2] = {0, 0};
    unsigned expected = components == 2 ? 3 : 1;
    unsigned i;
    int rc = 0;

    PJ_TEST_SUCCESS(pjmedia_endpt_create2(mem, NULL, 0, &endpt), NULL,
                    return -410);
    PJ_TEST_SUCCESS(pj_timer_heap_create(pool, 16, &timer), NULL,
                    {rc = -411; goto done;});
    pj_ice_strans_cfg_default(cfg);
    pj_stun_config_init(&cfg->stun_cfg, mem, 0,
                        pjmedia_endpt_get_ioqueue(endpt), timer);
    cfg->stun.conn_type = PJ_STUN_TP_TCP;
    cfg->stun.loop_addr = PJ_TRUE;
    PJ_TEST_SUCCESS(pj_sockaddr_init(pj_AF_INET(), &cfg->stun.cfg.bound_addr,
                                     &loop, 0), NULL, {rc = -412; goto done;});

    for (i=0; i<2; ++i) {
        pjmedia_sdp_session *sdp;
        pjmedia_sdp_media *m;
        pjmedia_sdp_attr *a;
        pjmedia_transport_info info;
        pj_ice_sess_cand c[6];
        unsigned count = PJ_ARRAY_SIZE(c);
        char *buf = pj_pool_alloc(pool, 4096);
        int len;
        char text[] = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\n"
                      "c=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\n";

#if PJ_ICE_MAX_STUN >= 2
        if (mixed) {
            cfg->stun_tp_cnt = i ? 1 : 2;
            cfg->stun_tp[0] = cfg->stun_tp[1] = cfg->stun;
            cfg->stun_tp[1-i].conn_type = PJ_STUN_TP_UDP;
        }
#endif
        PJ_TEST_SUCCESS(pjmedia_ice_create(endpt, "tcp", components, cfg, NULL,
                        &tp[i]), NULL, {rc = -413; goto done;});
        PJ_TEST_SUCCESS(pjmedia_transport_media_create(tp[i], pool, 0,
                        offer, 0), NULL, {rc = -414; goto done;});
        if (!i && components == 2) {
            pj_bool_t end = PJ_TRUE;
            unsigned j;

            sdp = PJ_POOL_ZALLOC_T(pool, pjmedia_sdp_session);
            a = pjmedia_sdp_attr_create(pool, "x-test", NULL);
            for (j=0; j<PJMEDIA_MAX_SDP_ATTR; ++j)
                sdp->attr[sdp->attr_count++] = a;
            PJ_TEST_EQ(pjmedia_ice_trickle_send_local_cand(tp[i], pool, sdp,
                       &end), PJ_ETOOMANY, NULL, {rc = -475; goto done;});
            PJ_TEST_TRUE(!end && pjmedia_ice_trickle_has_new_cand(tp[i]),
                         NULL, {rc = -476; goto done;});
            sdp->attr_count = 0;
            PJ_TEST_SUCCESS(pjmedia_ice_trickle_send_local_cand(tp[i], pool,
                            sdp, &end), NULL, {rc = -477; goto done;});
            PJ_TEST_TRUE(!pjmedia_ice_trickle_has_new_cand(tp[i]), NULL,
                         {rc = -478; goto done;});
        }
        pjmedia_transport_info_init(&info);
        PJ_TEST_SUCCESS(pjmedia_transport_get_info(tp[i], &info), NULL,
                        {rc = -415; goto done;});
        PJ_TEST_SUCCESS(pjmedia_sdp_parse(pool, text, sizeof(text)-1, &sdp),
                        NULL, {rc = -416; goto done;});
        m = sdp->media[0];
        m->desc.port = pj_sockaddr_get_port(&info.sock_info.rtp_addr_name);
        if (components == 2) {
            a = pjmedia_sdp_attr_create_rtcp(pool, &info.sock_info.rtcp_addr_name);
            PJ_TEST_SUCCESS(pjmedia_sdp_media_add_attr(m, a), NULL,
                            {rc = -435; goto done;});
        }
        updated[i] = pjmedia_sdp_session_clone(pool, sdp);
        PJ_TEST_SUCCESS(pjmedia_transport_encode_sdp(tp[i], pool, sdp, offer,
                        0), NULL, {rc = -417; goto done;});
        len = pjmedia_sdp_print(sdp, buf, 4095);
        PJ_TEST_TRUE(len > 0, NULL, {rc = -427; goto done;});
        buf[len] = '\0';
        PJ_TEST_SUCCESS(pjmedia_sdp_parse(pool, buf, len, &wire[i]), NULL,
                        {rc = -428; goto done;});
        sdp = wire[i];
        m = sdp->media[0];
        PJ_TEST_EQ(pj_stricmp2(&m->desc.transport, "TCP/RTP/AVP"), 0, NULL,
                   {rc = -426; goto done;});
        PJ_TEST_SUCCESS(pjmedia_ice_trickle_decode_sdp(sdp, 0, NULL, NULL,
                        NULL, &count, c, NULL), NULL, {rc = -420; goto done;});
        if (mixed && i) {
            PJ_TEST_EQ(count, components, NULL, {rc = -436; goto done;});
            PJ_TEST_EQ(c[0].transport, PJ_CAND_UDP, NULL,
                       {rc = -437; goto done;});
            PJ_TEST_TRUE(m->desc.port == 9 && m->conn &&
                         !pj_strcmp2(&m->conn->addr, "0.0.0.0"), NULL,
                         {rc = -438; goto done;});
            continue;
        }
        a = pjmedia_sdp_media_find_attr2(m, "setup", NULL);
        PJ_TEST_TRUE(a && !pj_strcmp2(&a->value, i ? "active" : "passive"),
                     NULL, {rc = -418; goto done;});
        a = pjmedia_sdp_media_find_attr2(m, "connection", NULL);
        PJ_TEST_TRUE(a && !pj_strcmp2(&a->value, "new"), NULL,
                     {rc = -419; goto done;});
        PJ_TEST_EQ(count, (mixed ? 3 : 2)*components, NULL,
                   {rc = -421; goto done;});
        PJ_TEST_EQ(c[0].transport, PJ_CAND_TCP_PASSIVE, NULL,
                   {rc = -422; goto done;});
        PJ_TEST_EQ(c[1].transport, PJ_CAND_TCP_ACTIVE, NULL,
                   {rc = -423; goto done;});
        PJ_TEST_EQ(pj_sockaddr_get_port(&c[1].addr), 9, NULL,
                   {rc = -424; goto done;});
        PJ_TEST_EQ(m->desc.port, pj_sockaddr_get_port(&c[i].addr), NULL,
                   {rc = -425; goto done;});
        if (components == 2) {
            pjmedia_sdp_rtcp_attr rtcp;
            a = pjmedia_sdp_media_find_attr2(m, "rtcp", NULL);
            PJ_TEST_NOT_NULL(a, NULL, {rc = -480; goto done;});
            PJ_TEST_SUCCESS(pjmedia_sdp_attr_get_rtcp(a, &rtcp), NULL,
                            {rc = -481; goto done;});
            PJ_TEST_EQ(rtcp.port,
                       pj_sockaddr_get_port(&c[(mixed ? 3 : 2)+i].addr), NULL,
                       {rc = -482; goto done;});
        }
        if (!i)
            offer = sdp;
    }
    for (i=0; i<2; ++i) {
        PJ_TEST_SUCCESS(pjmedia_transport_media_start(tp[i], pool, wire[i],
                        wire[1-i], 0), NULL, {rc = -429; goto done;});
    }
    for (i=0; i<500 && ready != 3; ++i) {
        pj_time_val delay = {0, 20};
        unsigned j;
        pj_timer_heap_poll(timer, NULL);
        if (pj_ioqueue_poll(cfg->stun_cfg.ioqueue, &delay) < 0) {
            rc = -430; goto done;
        }
        for (j=0; j<2; ++j) {
            pjmedia_transport_info info;
            pjmedia_ice_transport_info *ice;
            pjmedia_transport_info_init(&info);
            PJ_TEST_SUCCESS(pjmedia_transport_get_info(tp[j], &info), NULL,
                            {rc = -431; goto done;});
            ice = pjmedia_transport_info_get_spc_info(
                              &info, PJMEDIA_TRANSPORT_TYPE_ICE);
            if (ice && ice->active &&
                ice->sess_state == PJ_ICE_STRANS_STATE_RUNNING)
                ready |= 1u << j;
        }
    }
    PJ_TEST_EQ(ready, 3, NULL, {rc = -432; goto done;});
    for (i=0; i<2; ++i) {
        pjmedia_transport_info info;
        pjmedia_sock_info *si = &info.sock_info;
        pjmedia_transport_info_init(&info);
        PJ_TEST_SUCCESS(pjmedia_transport_get_info(tp[1-i], &info), NULL,
                        {rc = -440; goto done;});
        if (components == 2 && !mixed) {
            pjmedia_sdp_media *remote = wire[1-i]->media[0];
            pjmedia_sdp_rtcp_attr rtcp;
            pjmedia_sdp_attr *a = pjmedia_sdp_media_find_attr2(remote, "rtcp",
                                                               NULL);
            PJ_TEST_SUCCESS(pjmedia_sdp_attr_get_rtcp(a, &rtcp), NULL,
                            {rc = -483; goto done;});
            pj_sockaddr_set_port(&si->rtp_addr_name, remote->desc.port);
            pj_sockaddr_set_port(&si->rtcp_addr_name, (pj_uint16_t)rtcp.port);
        }
        PJ_TEST_SUCCESS(pjmedia_transport_attach(tp[i], &received[i],
                        &si->rtp_addr_name, &si->rtcp_addr_name,
                        pj_sockaddr_get_len(&si->rtp_addr_name),
                        &ice_rx_rtp, &ice_rx_rtcp), NULL,
                        {rc = -441; goto done;});
    }
    for (i=0; i<2; ++i) {
        PJ_TEST_SUCCESS(pjmedia_transport_send_rtp(tp[i], rtp_packet,
                        sizeof(rtp_packet)), NULL, {rc = -442; goto done;});
        if (components == 2) {
            PJ_TEST_SUCCESS(pjmedia_transport_send_rtcp(tp[i], rtcp_packet,
                            sizeof(rtcp_packet)), NULL, {rc = -443; goto done;});
        }
    }
    for (i=0; i<250 && (received[0] & received[1]) != expected; ++i) {
        pj_time_val delay = {0, 20};
        pj_timer_heap_poll(timer, NULL);
        if (pj_ioqueue_poll(cfg->stun_cfg.ioqueue, &delay) < 0) {
            rc = -444; goto done;
        }
    }
    PJ_TEST_EQ(received[0] & received[1], expected, NULL,
               {rc = -445; goto done;});
#if PJMEDIA_HAS_G711_CODEC
    for (i=0; i<2; ++i)
        pjmedia_transport_detach(tp[i], &received[i]);
    rc = ice_audio_test(pool, endpt, tp, wire, mixed);
    if (rc != 0)
        goto done;
#endif
    for (i=0; i<2; ++i) {
        PJ_TEST_SUCCESS(pjmedia_transport_encode_sdp(tp[i], pool, updated[i],
                        i ? updated[0] : NULL, 0), NULL, {rc = -433; goto done;});
        if (mixed) {
            PJ_TEST_EQ(pj_stricmp2(&updated[i]->media[0]->desc.transport,
                                   "RTP/AVP"), 0, NULL,
                       {rc = -439; goto done;});
            continue;
        }
        connection = pjmedia_sdp_media_find_attr2(updated[i]->media[0],
                                                  "connection", NULL);
        PJ_TEST_TRUE(connection && !pj_strcmp2(&connection->value, "existing"),
                     NULL, {rc = -434; goto done;});
        if (components == 2) {
            pj_ice_sess_cand pair[2];
            unsigned count = PJ_ARRAY_SIZE(pair);
            pjmedia_sdp_rtcp_attr rtcp;
            pjmedia_sdp_attr *a = pjmedia_sdp_media_find_attr2(
                                      updated[i]->media[0], "rtcp", NULL);
            PJ_TEST_SUCCESS(pjmedia_ice_trickle_decode_sdp(updated[i], 0,
                            NULL, NULL, NULL, &count, pair, NULL), NULL,
                            {rc = -484; goto done;});
            PJ_TEST_EQ(count, 2, NULL, {rc = -485; goto done;});
            PJ_TEST_NOT_NULL(a, NULL, {rc = -486; goto done;});
            PJ_TEST_SUCCESS(pjmedia_sdp_attr_get_rtcp(a, &rtcp), NULL,
                            {rc = -487; goto done;});
            PJ_TEST_EQ(rtcp.port, pj_sockaddr_get_port(&pair[1].addr),
                       NULL, {rc = -488; goto done;});
        }
    }
done:
    for (i=0; i<2; ++i) {
        if (tp[i])
            pjmedia_transport_close(tp[i]);
    }
    if (timer)
        pj_timer_heap_destroy(timer);
    pjmedia_endpt_destroy2(endpt);
    return rc;
}
#endif


int sdp_attr_test(void)
{
    pj_pool_t *pool;
    int rc;

    pool = pj_pool_create(mem, "sdp_attr_test", 4000, 4000, NULL);
    if (!pool)
        return PJ_ENOMEM;

    PJ_LOG(3,(THIS_FILE, "  rtpmap attribute"));
    rc = rtpmap_test(pool);

    if (rc == 0) {
        PJ_LOG(3,(THIS_FILE, "  rtcp attribute"));
        rc = rtcp_test();
    }

    if (rc == 0) {
        PJ_LOG(3,(THIS_FILE, "  ssrc attribute"));
        rc = ssrc_test();
    }

    if (rc == 0) {
        PJ_LOG(3,(THIS_FILE, "  leading newlines"));
        rc = leading_newline_test(pool);
    }

    if (rc == 0)
        rc = ice_candidate_test(pool);
#if PJ_HAS_TCP
    if (rc == 0)
        rc = ice_tcp_sdp_test(pool, 1, PJ_FALSE);
#if PJ_ICE_MAX_COMP >= 2
    if (rc == 0)
        rc = ice_tcp_sdp_test(pool, 2, PJ_FALSE);
#endif
#if PJ_ICE_MAX_STUN >= 2
    if (rc == 0)
        rc = ice_tcp_sdp_test(pool, 1, PJ_TRUE);
#if PJ_ICE_MAX_COMP >= 2
    if (rc == 0)
        rc = ice_tcp_sdp_test(pool, 2, PJ_TRUE);
#endif
#endif
#endif
    pj_pool_release(pool);
    return rc;
}
