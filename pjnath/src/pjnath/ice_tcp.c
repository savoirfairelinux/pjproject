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
#include "ice_tcp.h"
#include <pj/math.h>
#include <pj/string.h>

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
                                   pj_ioqueue_op_key_t *key, pj_ssize_t *sent,
                                   pj_status_t *error)
{
    ice_tcp_write *w = (ice_tcp_write*)key;
    pj_ioqueue_op_key_t *completed = NULL;
    pj_ssize_t result = *sent;

    *error = PJ_SUCCESS;
    while (w->count) {
        pj_status_t status;

        if (result != (pj_ssize_t)w->frames[w->head].size) {
            *error = result < 0 ? (pj_status_t)-result : PJ_EEOF;
            if (w->app_key) {
                completed = w->app_key;
                w->app_key = NULL;
                *sent = -*error;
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

pj_ioqueue_op_key_t *ice_tcp_cancel_writes(ice_tcp_write *w)
{
    pj_ioqueue_op_key_t *pending = w ? w->app_key : NULL;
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
