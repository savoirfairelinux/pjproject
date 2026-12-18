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
#include <pjnath/ice_session.h>
#include "ice_tcp.h"
#include <pjnath/stun_session.h>
#include <pj/addr_resolv.h>
#include <pj/compat/socket.h>
#include <pj/array.h>
#include <pj/assert.h>
#include <pj/guid.h>
#include <pj/hash.h>
#include <pj/ip_helper.h>
#include <pj/log.h>
#include <pj/os.h>
#include <pj/pool.h>
#include <pj/rand.h>
#include <pj/string.h>

/* String names for candidate types */
static const char *cand_type_names[] =
{
    "host",
    "srflx",
    "prflx",
    "relay"

};

/* String names for pj_ice_sess_check_state */
#if PJ_LOG_MAX_LEVEL >= 4
static const char *check_state_name[] =
{
    "Frozen",
    "Needs Retry",
    "Waiting",
    "Pending",
    "In Progress",
    "Succeeded",
    "Failed"
};

static const char *clist_state_name[] =
{
    "Idle",
    "Running",
    "Completed"
};
#endif  /* PJ_LOG_MAX_LEVEL >= 4 */

static const char *role_names[] =
{
    "Unknown",
    "Controlled",
    "Controlling"
};

enum timer_type
{
    TIMER_NONE,                 /**< Timer not active                   */
    TIMER_COMPLETION_CALLBACK,  /**< Call on_ice_complete() callback    */
    TIMER_CONTROLLED_WAIT_NOM,  /**< Controlled agent is waiting for
                                     controlling agent to send connectivity
                                     check with nominated flag after it has
                                     valid check for every components.  */
    TIMER_WAIT_VALID_PAIR,      /**< Agent is waiting for a valid pair to be
                                     created from incoming checks after all of
                                     its own checks have completed without any
                                     valid pair.                        */
    TIMER_START_NOMINATED_CHECK,/**< Controlling agent start connectivity
                                     checks with USE-CANDIDATE flag.    */
    TIMER_KEEP_ALIVE,           /**< ICE keep-alive timer.              */
    TIMER_CONNECTION_TIMEOUT

};

/* Candidate type preference */
static pj_uint8_t cand_type_prefs[PJ_ICE_CAND_TYPE_MAX] =
{
#if PJ_ICE_CAND_TYPE_PREF_BITS < 8
    /* Keep it to 2 bits */
    3,      /**< PJ_ICE_HOST_PREF       */
    1,      /**< PJ_ICE_SRFLX_PREF.     */
    2,      /**< PJ_ICE_PRFLX_PREF      */
    0       /**< PJ_ICE_RELAYED_PREF    */
#else
    /* Default ICE session preferences, according to draft-ice */
    126,    /**< PJ_ICE_HOST_PREF       */
    100,    /**< PJ_ICE_SRFLX_PREF.     */
    110,    /**< PJ_ICE_PRFLX_PREF      */
    0       /**< PJ_ICE_RELAYED_PREF    */
#endif
};

#define THIS_FILE               "ice_session.c"
#define CHECK_NAME_LEN          128
#define LOG4(expr)              PJ_LOG(4,expr)
#define LOG5(expr)              PJ_LOG(4,expr)
#define GET_LCAND_ID(cand)      (unsigned)(cand - ice->lcand)
#define GET_CHECK_ID(cl, chk)   (chk - (cl)->checks)


/* The data that will be attached to the STUN session on each
 * component.
 */
typedef struct stun_data
{
    pj_ice_sess         *ice;
    unsigned             comp_id;
    pj_ice_sess_comp    *comp;
    const ice_tcp_input *input;
    unsigned             rx_transport_id;
} stun_data;


/* The data that will be attached to the timer to perform
 * periodic check.
 */
typedef struct timer_data
{
    pj_ice_sess             *ice;
    pj_ice_sess_checklist   *clist;
    pj_time_val              nomination_deadline;
#if PJ_HAS_TCP
    pj_hash_table_t         *retry_times;
#endif
} timer_data;


/* The request and its deadline move with the check when ICE sorts the
 * checklist. Only outbound TCP checks need the additional storage.
 */
typedef struct tcp_request
{
    pj_ice_msg_data msg;
    pj_time_val deadline;
} tcp_request;

/* rcand->checked is shared by all local paths to that address. */
typedef struct udp_request
{
    pj_ice_msg_data msg;
    pj_bool_t reciprocated;
} udp_request;


/* Forward declarations */
static void on_timer(pj_timer_heap_t *th, pj_timer_entry *te);
static pj_bool_t check_ice_complete(pj_ice_sess *ice);
static void on_tcp_connect_timeout(pj_ice_sess *ice);
static void check_set_state(pj_ice_sess *ice, pj_ice_sess_check *check,
                            pj_ice_sess_check_state st, pj_status_t err_code);
static void on_ice_complete(pj_ice_sess *ice, pj_status_t status);
static void ice_keep_alive(pj_ice_sess *ice, pj_bool_t send_now);
static void ice_on_destroy(void *obj);
static void destroy_ice(pj_ice_sess *ice,
                        pj_status_t reason);
static pj_status_t start_periodic_check(pj_timer_heap_t *th,
                                        pj_timer_entry *te);
static void start_nominated_check(pj_ice_sess *ice);
static void on_nomination_timeout(pj_ice_sess *ice);
static void periodic_timer(pj_timer_heap_t *th,
                          pj_timer_entry *te);
static void handle_incoming_check(pj_ice_sess *ice,
                                  const pj_ice_rx_check *rcheck);
static void end_of_cand_ind_timer(pj_timer_heap_t *th,
                                  pj_timer_entry *te);

/* These are the callbacks registered to the STUN sessions */
static pj_status_t on_stun_send_msg(pj_stun_session *sess,
                                    void *token,
                                    const void *pkt,
                                    pj_size_t pkt_size,
                                    const pj_sockaddr_t *dst_addr,
                                    unsigned addr_len);
static pj_status_t on_stun_rx_request(pj_stun_session *sess,
                                      const pj_uint8_t *pkt,
                                      unsigned pkt_len,
                                      const pj_stun_rx_data *rdata,
                                      void *token,
                                      const pj_sockaddr_t *src_addr,
                                      unsigned src_addr_len);
static void on_stun_request_complete(pj_stun_session *stun_sess,
                                     pj_status_t status,
                                     void *token,
                                     pj_stun_tx_data *tdata,
                                     const pj_stun_msg *response,
                                     const pj_sockaddr_t *src_addr,
                                     unsigned src_addr_len);
static pj_status_t on_stun_rx_indication(pj_stun_session *sess,
                                         const pj_uint8_t *pkt,
                                         unsigned pkt_len,
                                         const pj_stun_msg *msg,
                                         void *token,
                                         const pj_sockaddr_t *src_addr,
                                         unsigned src_addr_len);

/* These are the callbacks for performing STUN authentication */
static pj_status_t stun_auth_get_auth(void *user_data,
                                      pj_pool_t *pool,
                                      pj_str_t *realm,
                                      pj_str_t *nonce);
static pj_status_t stun_auth_get_cred(const pj_stun_msg *msg,
                                      void *user_data,
                                      pj_pool_t *pool,
                                      pj_str_t *realm,
                                      pj_str_t *username,
                                      pj_str_t *nonce,
                                      pj_stun_passwd_type *data_type,
                                      pj_str_t *data);
static pj_status_t stun_auth_get_password(const pj_stun_msg *msg,
                                          void *user_data,
                                          const pj_str_t *realm,
                                          const pj_str_t *username,
                                          pj_pool_t *pool,
                                          pj_stun_passwd_type *data_type,
                                          pj_str_t *data);


PJ_DEF(const char*) pj_ice_get_cand_type_name(pj_ice_cand_type type)
{
    PJ_ASSERT_RETURN(type <= PJ_ICE_CAND_TYPE_RELAYED, "???");
    return cand_type_names[type];
}


PJ_DEF(const char*) pj_ice_sess_role_name(pj_ice_sess_role role)
{
    switch (role) {
    case PJ_ICE_SESS_ROLE_UNKNOWN:
        return "Unknown";
    case PJ_ICE_SESS_ROLE_CONTROLLED:
        return "Controlled";
    case PJ_ICE_SESS_ROLE_CONTROLLING:
        return "Controlling";
    default:
        return "??";
    }
}


/* Get the prefix for the foundation */
static int get_type_prefix(pj_ice_cand_type type)
{
    switch (type) {
    case PJ_ICE_CAND_TYPE_HOST:     return 'H';
    case PJ_ICE_CAND_TYPE_SRFLX:    return 'S';
    case PJ_ICE_CAND_TYPE_PRFLX:    return 'P';
    case PJ_ICE_CAND_TYPE_RELAYED:  return 'R';
    default:
        pj_assert(!"Invalid type");
        return 'U';
    }
}

/* Calculate foundation:
 * Two candidates have the same foundation when they are "similar" - of
 * the same type and obtained from the same host candidate and STUN
 * server using the same protocol.  Otherwise, their foundation is
 * different.
 */
PJ_DEF(void) pj_ice_calc_foundation(pj_pool_t *pool,
                                    pj_str_t *foundation,
                                    pj_ice_cand_type type,
                                    const pj_sockaddr *base_addr)
{
#if PJNATH_ICE_PRIO_STD
    char buf[64];
    pj_uint32_t val;

    if (base_addr->addr.sa_family == pj_AF_INET()) {
        val = pj_ntohl(base_addr->ipv4.sin_addr.s_addr);
    } else {
        val = pj_hash_calc(0, pj_sockaddr_get_addr(base_addr),
                           pj_sockaddr_get_addr_len(base_addr));
    }
    pj_ansi_snprintf(buf, sizeof(buf), "%c%x",
                     get_type_prefix(type), val);
    pj_strdup2(pool, foundation, buf);
#else
    /* Much shorter version, valid for candidates added by
     * pj_ice_strans.
     */
    foundation->ptr = (char*) pj_pool_alloc(pool, 1);
    *foundation->ptr = (char)get_type_prefix(type);
    foundation->slen = 1;

    PJ_UNUSED_ARG(base_addr);
#endif
}


/* Init component */
static pj_status_t init_comp(pj_ice_sess *ice,
                             unsigned comp_id,
                             pj_ice_sess_comp *comp)
{
    pj_stun_session_cb sess_cb;
    pj_stun_auth_cred auth_cred;
    stun_data *sd;
    pj_status_t status;

    /* Init STUN callbacks */
    pj_bzero(&sess_cb, sizeof(sess_cb));
    sess_cb.on_request_complete = &on_stun_request_complete;
    sess_cb.on_rx_indication = &on_stun_rx_indication;
    sess_cb.on_rx_request = &on_stun_rx_request;
    sess_cb.on_send_msg = &on_stun_send_msg;

    /* Create STUN session for this candidate */
    status = pj_stun_session_create(&ice->stun_cfg, NULL,
                                    &sess_cb, PJ_TRUE,
                                    ice->grp_lock,
                                    &comp->stun_sess,
                                    PJ_STUN_TP_UDP);
    if (status != PJ_SUCCESS)
        return status;

    /* Associate data with this STUN session */
    sd = PJ_POOL_ZALLOC_T(ice->pool, struct stun_data);
    sd->ice = ice;
    sd->comp_id = comp_id;
    sd->comp = comp;
    pj_stun_session_set_user_data(comp->stun_sess, sd);

    /* Init STUN authentication credential */
    pj_bzero(&auth_cred, sizeof(auth_cred));
    auth_cred.type = PJ_STUN_AUTH_CRED_DYNAMIC;
    auth_cred.data.dyn_cred.get_auth = &stun_auth_get_auth;
    auth_cred.data.dyn_cred.get_cred = &stun_auth_get_cred;
    auth_cred.data.dyn_cred.get_password = &stun_auth_get_password;
    auth_cred.data.dyn_cred.user_data = comp->stun_sess;
    pj_stun_session_set_credential(comp->stun_sess, PJ_STUN_AUTH_SHORT_TERM,
                                   &auth_cred);

    return PJ_SUCCESS;
}


/* Init options with default values */
PJ_DEF(void) pj_ice_sess_options_default(pj_ice_sess_options *opt)
{
    opt->aggressive = PJ_TRUE;
    opt->nominated_check_delay = PJ_ICE_NOMINATED_CHECK_DELAY;
    opt->controlled_agent_want_nom_timeout =
        ICE_CONTROLLED_AGENT_WAIT_NOMINATION_TIMEOUT;
    opt->wait_valid_pair_timeout = PJ_ICE_WAIT_VALID_PAIR_TIMEOUT;
    opt->trickle = PJ_ICE_SESS_TRICKLE_DISABLED;
    opt->check_src_addr = PJ_ICE_SESS_CHECK_SRC_ADDR;
    opt->agent_passive_timeout = ICE_CONTROLLING_PASSIVE_TIMEOUT;
}

/*
 * Create ICE session.
 */
PJ_DEF(pj_status_t) pj_ice_sess_create(pj_stun_config *stun_cfg,
                                       const char *name,
                                       pj_ice_sess_role role,
                                       unsigned comp_cnt,
                                       const pj_ice_sess_cb *cb,
                                       const pj_str_t *local_ufrag,
                                       const pj_str_t *local_passwd,
                                       pj_grp_lock_t *grp_lock,
                                       pj_ice_sess **p_ice)
{
    pj_pool_t *pool;
    pj_ice_sess *ice;
    unsigned i;
    pj_status_t status;

    PJ_ASSERT_RETURN(stun_cfg && cb && p_ice, PJ_EINVAL);

    if (name == NULL)
        name = "icess%p";

    pool = pj_pool_create(stun_cfg->pf, name, PJNATH_POOL_LEN_ICE_SESS,
                          PJNATH_POOL_INC_ICE_SESS, NULL);
    ice = PJ_POOL_ZALLOC_T(pool, pj_ice_sess);
    ice->pool = pool;
    ice->role = role;
    ice->tie_breaker.u32.hi = pj_rand();
    ice->tie_breaker.u32.lo = pj_rand();
    ice->prefs = cand_type_prefs;
    pj_ice_sess_options_default(&ice->opt);

    pj_timer_entry_init(&ice->timer, TIMER_NONE, (void*)ice, &on_timer);
    pj_timer_entry_init(&ice->timer_connect, TIMER_NONE, (void*)ice, &on_timer);

    pj_ansi_snprintf(ice->obj_name, sizeof(ice->obj_name),
                     name, ice);

    if (grp_lock) {
        ice->grp_lock = grp_lock;
    } else {
        status = pj_grp_lock_create(pool, NULL, &ice->grp_lock);
        if (status != PJ_SUCCESS) {
            pj_pool_release(pool);
            return status;
        }
    }

    pj_grp_lock_add_ref(ice->grp_lock);
    pj_grp_lock_add_handler(ice->grp_lock, pool, ice,
                            &ice_on_destroy);

    pj_memcpy(&ice->cb, cb, sizeof(*cb));
    pj_memcpy(&ice->stun_cfg, stun_cfg, sizeof(*stun_cfg));

    ice->comp_cnt = comp_cnt;
    for (i=0; i<comp_cnt; ++i) {
        pj_ice_sess_comp *comp;
        comp = &ice->comp[i];
        comp->valid_check = NULL;
        comp->nominated_check = NULL;

        status = init_comp(ice, i+1, comp);
        if (status != PJ_SUCCESS) {
            destroy_ice(ice, status);
            return status;
        }
    }

    /* Initialize transport datas */
    for (i=0; i<PJ_ARRAY_SIZE(ice->tp_data); ++i) {
        ice->tp_data[i].transport_id = 0;
        ice->tp_data[i].has_req_data = PJ_FALSE;
    }

    if (local_ufrag == NULL) {
        ice->rx_ufrag.ptr = (char*) pj_pool_alloc(ice->pool, PJ_ICE_UFRAG_LEN);
        pj_create_random_string(ice->rx_ufrag.ptr, PJ_ICE_UFRAG_LEN);
        ice->rx_ufrag.slen = PJ_ICE_UFRAG_LEN;
    } else {
        pj_strdup(ice->pool, &ice->rx_ufrag, local_ufrag);
    }

    if (local_passwd == NULL) {
        ice->rx_pass.ptr = (char*) pj_pool_alloc(ice->pool, PJ_ICE_PWD_LEN);
        pj_create_random_string(ice->rx_pass.ptr, PJ_ICE_PWD_LEN);
        ice->rx_pass.slen = PJ_ICE_PWD_LEN;
    } else {
        pj_strdup(ice->pool, &ice->rx_pass, local_passwd);
    }

    pj_list_init(&ice->early_check);

    ice->valid_pair_found = PJ_FALSE;

    /* Done */
    *p_ice = ice;

    LOG4((ice->obj_name,
         "ICE session created, comp_cnt=%d, role is %s agent",
         comp_cnt, role_names[ice->role]));

    return PJ_SUCCESS;
}


/*
 * Get the value of various options of the ICE session.
 */
PJ_DEF(pj_status_t) pj_ice_sess_get_options(pj_ice_sess *ice,
                                            pj_ice_sess_options *opt)
{
    PJ_ASSERT_RETURN(ice, PJ_EINVAL);
    pj_memcpy(opt, &ice->opt, sizeof(*opt));
    return PJ_SUCCESS;
}

/*
 * Specify various options for this ICE session.
 */
PJ_DEF(pj_status_t) pj_ice_sess_set_options(pj_ice_sess *ice,
                                            const pj_ice_sess_options *opt)
{
    unsigned i;

    PJ_ASSERT_RETURN(ice && opt, PJ_EINVAL);
    pj_grp_lock_acquire(ice->grp_lock);
    pj_memcpy(&ice->opt, opt, sizeof(*opt));
    ice->is_trickling = (ice->opt.trickle != PJ_ICE_SESS_TRICKLE_DISABLED);
    if (ice->is_trickling) {
        LOG5((ice->obj_name, "Trickle ICE is active (%s mode)",
              (ice->opt.trickle==PJ_ICE_SESS_TRICKLE_HALF? "half":"full")));

        if (ice->opt.aggressive) {
            /* Disable aggressive when ICE trickle is active */
            ice->opt.aggressive = PJ_FALSE;
            LOG4((ice->obj_name, "Warning: aggressive nomination is disabled"
                                 " as trickle ICE is active"));
        }
    }

    for (i=0; ice->opt.aggressive && i<ice->lcand_cnt; ++i) {
        if (ice->lcand[i].transport != PJ_CAND_UDP)
            ice->opt.aggressive = PJ_FALSE;
    }

    LOG5((ice->obj_name, "ICE nomination type set to %s",
          (ice->opt.aggressive ? "aggressive" : "regular")));
    pj_grp_lock_release(ice->grp_lock);
    return PJ_SUCCESS;
}


/*
 * Callback to really destroy the session
 */
static void ice_on_destroy(void *obj)
{
    pj_ice_sess *ice = (pj_ice_sess*) obj;

    pj_pool_safe_release(&ice->pool);

    LOG4((THIS_FILE, "ICE session %p destroyed", ice));
}

/* Before TCP connects, the request has not yet been handed to STUN. */
static void fail_waiting_check(pj_ice_sess *ice, unsigned index,
                               pj_status_t reason)
{
    pj_ice_sess_check *c = &ice->clist.checks[index];
    pj_stun_tx_data *pending = NULL;

    if (c->state == PJ_ICE_SESS_CHECK_STATE_PENDING &&
        c->lcand->transport == PJ_CAND_TCP_ACTIVE)
    {
        pending = c->tdata;
    }
    /* Reject reentrant completions, but keep the transaction ID available
     * to the transport until it has closed this particular attempt.
     */
    if (!ice->is_destroying)
        check_set_state(ice, c, PJ_ICE_SESS_CHECK_STATE_FAILED, reason);
    if (!pending)
        return;
    if (!ice->is_destroying && ice->cb.close_tcp_connection)
        ice->cb.close_tcp_connection(ice, index);
    c->tdata = NULL;
    pj_stun_msg_destroy_tdata(pending->sess, pending);
}

/*
 * Destroy
 */
static void destroy_ice(pj_ice_sess *ice,
                        pj_status_t reason)
{
    unsigned i;

    if (reason == PJ_SUCCESS) {
        LOG4((ice->obj_name, "Destroying ICE session %p", ice));
    }

    pj_grp_lock_acquire(ice->grp_lock);

    if (ice->is_destroying) {
        pj_grp_lock_release(ice->grp_lock);
        return;
    }

    ice->is_destroying = PJ_TRUE;

    pj_timer_heap_cancel_if_active(ice->stun_cfg.timer_heap,
                                   &ice->timer, PJ_FALSE);

    pj_timer_heap_cancel_if_active(ice->stun_cfg.timer_heap,
                                   &ice->timer_connect, TIMER_NONE);
    pj_timer_heap_cancel_if_active(ice->stun_cfg.timer_heap,
                                   &ice->timer_end_of_cand, PJ_FALSE);

    for (i=0; i<ice->clist.count; ++i)
        fail_waiting_check(ice, i, PJ_ECANCELLED);

    for (i=0; i<ice->comp_cnt; ++i) {
        if (ice->comp[i].stun_sess) {
            pj_stun_session_destroy(ice->comp[i].stun_sess);
            ice->comp[i].stun_sess = NULL;
        }
    }

    pj_timer_heap_cancel_if_active(ice->stun_cfg.timer_heap,
                                   &ice->clist.timer,
                                   PJ_FALSE);

    pj_grp_lock_dec_ref(ice->grp_lock);
    pj_grp_lock_release(ice->grp_lock);
}


/*
 * Destroy
 */
PJ_DEF(pj_status_t) pj_ice_sess_destroy(pj_ice_sess *ice)
{
    PJ_ASSERT_RETURN(ice, PJ_EINVAL);
    destroy_ice(ice, PJ_SUCCESS);
    return PJ_SUCCESS;
}


/*
 * Detach ICE session from group lock.
 */
PJ_DEF(pj_status_t) pj_ice_sess_detach_grp_lock(pj_ice_sess *ice,
                                                pj_grp_lock_handler *handler)
{
    PJ_ASSERT_RETURN(ice && handler, PJ_EINVAL);

    pj_grp_lock_acquire(ice->grp_lock);
    pj_grp_lock_del_handler(ice->grp_lock, ice, &ice_on_destroy);
    *handler = &ice_on_destroy;
    pj_grp_lock_release(ice->grp_lock);
    return PJ_SUCCESS;
}


/*
 * Change type preference
 */
PJ_DEF(pj_status_t) pj_ice_sess_set_prefs(pj_ice_sess *ice,
                                          const pj_uint8_t prefs[4])
{
    unsigned i;
    PJ_ASSERT_RETURN(ice && prefs, PJ_EINVAL);
    ice->prefs = (pj_uint8_t*) pj_pool_calloc(ice->pool, PJ_ICE_CAND_TYPE_MAX,
                                              sizeof(pj_uint8_t));
    for (i=0; i<PJ_ICE_CAND_TYPE_MAX; ++i) {
#if PJ_ICE_CAND_TYPE_PREF_BITS < 8
        pj_assert(prefs[i] < (2 << PJ_ICE_CAND_TYPE_PREF_BITS));
#endif
        ice->prefs[i] = prefs[i];
    }
    return PJ_SUCCESS;
}


/* Find component by ID */
static pj_ice_sess_comp *find_comp(const pj_ice_sess *ice, unsigned comp_id)
{
    /* Ticket #1844: possible wrong assertion when remote has less ICE comp */
    //pj_assert(comp_id > 0 && comp_id <= ice->comp_cnt);
    if (comp_id > ice->comp_cnt)
        return NULL;

    return (pj_ice_sess_comp*) &ice->comp[comp_id-1];
}


/* Callback by STUN authentication when it needs to send 401 */
static pj_status_t stun_auth_get_auth(void *user_data,
                                      pj_pool_t *pool,
                                      pj_str_t *realm,
                                      pj_str_t *nonce)
{
    PJ_UNUSED_ARG(user_data);
    PJ_UNUSED_ARG(pool);

    realm->slen = 0;
    nonce->slen = 0;

    return PJ_SUCCESS;
}


/* Get credential to be sent with outgoing message */
static pj_status_t stun_auth_get_cred(const pj_stun_msg *msg,
                                      void *user_data,
                                      pj_pool_t *pool,
                                      pj_str_t *realm,
                                      pj_str_t *username,
                                      pj_str_t *nonce,
                                      pj_stun_passwd_type *data_type,
                                      pj_str_t *data)
{
    pj_stun_session *sess = (pj_stun_session *)user_data;
    stun_data *sd = (stun_data*) pj_stun_session_get_user_data(sess);
    pj_ice_sess *ice = sd->ice;

    PJ_UNUSED_ARG(pool);
    realm->slen = nonce->slen = 0;

    if (PJ_STUN_IS_RESPONSE(msg->hdr.type)) {
        /* Outgoing responses need to have the same credential as
         * incoming requests.
         */
        *username = ice->rx_uname;
        *data_type = PJ_STUN_PASSWD_PLAIN;
        *data = ice->rx_pass;
    }
    else {
        *username = ice->tx_uname;
        *data_type = PJ_STUN_PASSWD_PLAIN;
        *data = ice->tx_pass;
    }

    return PJ_SUCCESS;
}

/* Get password to be used to authenticate incoming message */
static pj_status_t stun_auth_get_password(const pj_stun_msg *msg,
                                          void *user_data,
                                          const pj_str_t *realm,
                                          const pj_str_t *username,
                                          pj_pool_t *pool,
                                          pj_stun_passwd_type *data_type,
                                          pj_str_t *data)
{
    pj_stun_session *sess = (pj_stun_session *)user_data;
    stun_data *sd = (stun_data*) pj_stun_session_get_user_data(sess);
    pj_ice_sess *ice = sd->ice;

    PJ_UNUSED_ARG(realm);
    PJ_UNUSED_ARG(pool);

    if (PJ_STUN_IS_SUCCESS_RESPONSE(msg->hdr.type) ||
        PJ_STUN_IS_ERROR_RESPONSE(msg->hdr.type))
    {
        /* Incoming response is authenticated with TX credential */
        /* Verify username */
        if (pj_strcmp(username, &ice->tx_uname) != 0)
            return PJ_STATUS_FROM_STUN_CODE(PJ_STUN_SC_UNAUTHORIZED);
        *data_type = PJ_STUN_PASSWD_PLAIN;
        *data = ice->tx_pass;

    } else {
        /* Incoming request is authenticated with RX credential */
        /* The agent MUST accept a credential if the username consists
         * of two values separated by a colon, where the first value is
         * equal to the username fragment generated by the agent in an offer
         * or answer for a session in-progress, and the MESSAGE-INTEGRITY
         * is the output of a hash of the password and the STUN packet's
         * contents.
         */
        const char *pos;
        pj_str_t ufrag;

        pos = (const char*)pj_memchr(username->ptr, ':', username->slen);
        if (pos == NULL)
            return PJ_STATUS_FROM_STUN_CODE(PJ_STUN_SC_UNAUTHORIZED);

        ufrag.ptr = (char*)username->ptr;
        ufrag.slen = (pos - username->ptr);

        if (pj_strcmp(&ufrag, &ice->rx_ufrag) != 0)
            return PJ_STATUS_FROM_STUN_CODE(PJ_STUN_SC_UNAUTHORIZED);

        *data_type = PJ_STUN_PASSWD_PLAIN;
        *data = ice->rx_pass;

    }

    return PJ_SUCCESS;
}


static pj_uint32_t CALC_CAND_PRIO(pj_ice_sess *ice,
                                  pj_ice_cand_type type,
                                  pj_uint32_t local_pref,
                                  pj_uint32_t comp_id)
{
#if PJNATH_ICE_PRIO_STD
    return ((ice->prefs[type] & 0xFF) << 24) +
           ((local_pref & 0xFFFF)    << 8) +
           (((256 - comp_id) & 0xFF) << 0);
#else
    enum {
        type_mask   = ((1 << PJ_ICE_CAND_TYPE_PREF_BITS) - 1),
        local_mask  = ((1 << PJ_ICE_LOCAL_PREF_BITS) - 1),
        comp_mask   = ((1 << PJ_ICE_COMP_BITS) - 1),

        comp_shift  = 0,
        local_shift = (PJ_ICE_COMP_BITS),
        type_shift  = (comp_shift + local_shift),

        max_comp    = (2<<PJ_ICE_COMP_BITS),
    };

    return ((ice->prefs[type] & type_mask) << type_shift) +
           ((local_pref & local_mask) << local_shift) +
           (((max_comp - comp_id) & comp_mask) << comp_shift);
#endif
}

/*
 * Add ICE candidate
 */
PJ_DEF(pj_status_t) pj_ice_sess_add_cand(pj_ice_sess *ice,
                                         unsigned comp_id,
                                         unsigned transport_id,
                                         pj_ice_cand_type type,
                                         pj_uint16_t local_pref,
                                         const pj_str_t *foundation,
                                         const pj_sockaddr_t *addr,
                                         const pj_sockaddr_t *base_addr,
                                         const pj_sockaddr_t *rel_addr,
                                         int addr_len,
                                         unsigned *p_cand_id,
					                     pj_ice_cand_transport transport)
{
    pj_ice_sess_cand *lcand;
    pj_status_t status = PJ_SUCCESS;
    char address[PJ_INET6_ADDRSTRLEN];
    unsigned i;

    PJ_ASSERT_RETURN(ice && comp_id &&
                     foundation && addr && base_addr && addr_len,
                     PJ_EINVAL);
    PJ_ASSERT_RETURN(comp_id <= ice->comp_cnt, PJ_EINVAL);

    pj_grp_lock_acquire(ice->grp_lock);

#if defined(PJ_LINUX) && PJ_LINUX != 0
    if (((const pj_sockaddr *)addr)->addr.sa_family == pj_AF_INET6()) {
        if (!ice->deprecated_v6) {
            pj_status_t rc;
            ice->deprecated_v6 = pj_pool_calloc(ice->pool, PJ_ICE_MAX_CAND,
                                                sizeof(pj_sockaddr));
            ice->deprecated_v6_cnt = PJ_ICE_MAX_CAND;
            rc = pj_enum_deprecated_ipv6(&ice->deprecated_v6_cnt,
                                        ice->deprecated_v6);
            if (rc != PJ_SUCCESS)
                PJ_PERROR(4,(ice->obj_name, rc,
                             "IPv6 address flags unavailable; keeping candidates"));
        }
        for (i=0; i<ice->deprecated_v6_cnt; ++i) {
            if (!pj_memcmp(pj_sockaddr_get_addr(addr),
                           &ice->deprecated_v6[i].ipv6.sin6_addr,
                           sizeof(pj_in6_addr))) {
                if (p_cand_id)
                    *p_cand_id = ice->lcand_cnt;
                goto on_return;
            }
        }
    }
#endif
    if (ice->lcand_cnt >= PJ_ARRAY_SIZE(ice->lcand)) {
        status = PJ_ETOOMANY;
        goto on_return;
    }

    if (ice->opt.trickle != PJ_ICE_SESS_TRICKLE_DISABLED) {
        /* Trickle ICE:
         * Make sure that candidate has not been added
         */
        for (i=0; i<ice->lcand_cnt; ++i) {
            const pj_ice_sess_cand *c = &ice->lcand[i];
            if (c->comp_id==comp_id && c->type == type &&
                c->transport == transport &&
                c->transport_id == transport_id &&
                pj_sockaddr_cmp(&c->addr, addr)==0 &&
                pj_sockaddr_cmp(&c->base_addr, base_addr)==0)
            {
                break;
            }
        }

        /* Skip candidate, it has been added */
        if (i < ice->lcand_cnt) {
            if (p_cand_id)
                *p_cand_id = i;
            goto on_return;
        }
    }

    lcand = &ice->lcand[ice->lcand_cnt];
    lcand->id = ice->lcand_cnt;
    lcand->comp_id = (pj_uint8_t)comp_id;
    lcand->transport_id = (pj_uint8_t)transport_id;
    lcand->type = type;
    lcand->transport = transport;
    pj_strdup(ice->pool, &lcand->foundation, foundation);
    lcand->local_pref = local_pref;
    lcand->prio = CALC_CAND_PRIO(ice, type, local_pref, lcand->comp_id);
    pj_sockaddr_cp(&lcand->addr, addr);
    pj_sockaddr_cp(&lcand->base_addr, base_addr);
    if (rel_addr == NULL)
        rel_addr = base_addr;
    pj_memcpy(&lcand->rel_addr, rel_addr, addr_len);

    /* Update transport data */
    for (i = 0; i < PJ_ARRAY_SIZE(ice->tp_data); ++i) {
        /* Check if this transport has been registered */
        if (ice->tp_data[i].transport_id == transport_id)
            break;

        if (ice->tp_data[i].transport_id == 0) {
            /* Found an empty slot, register this transport here */
            ice->tp_data[i].transport_id = transport_id;
            break;
        }
    }
    pj_assert(i < PJ_ARRAY_SIZE(ice->tp_data) &&
              ice->tp_data[i].transport_id == transport_id);

    pj_ansi_strxcpy(ice->tmp.txt, pj_sockaddr_print(&lcand->addr, address,
                                                    sizeof(address), 2),
                    sizeof(ice->tmp.txt));
    LOG4((ice->obj_name,
         "Candidate %d added: comp_id=%d, type=%s, foundation=%.*s, "
         "addr=%s:%d, base=%s:%d, prio=0x%x (%u)",
         lcand->id,
         lcand->comp_id,
         cand_type_names[lcand->type],
         (int)lcand->foundation.slen,
         lcand->foundation.ptr,
         ice->tmp.txt,
          pj_sockaddr_get_port(&lcand->addr),
          pj_sockaddr_print(&lcand->base_addr, address, sizeof(address), 2),
          pj_sockaddr_get_port(&lcand->base_addr),
         lcand->prio, lcand->prio));

    if (p_cand_id)
        *p_cand_id = lcand->id;

    ++ice->lcand_cnt;
    /* RFC 6544 section 8: nominating competing streams can cause each
     * endpoint to close the connection selected by its peer. */
    if (transport != PJ_CAND_UDP && ice->opt.aggressive) {
        ice->opt.aggressive = PJ_FALSE;
        LOG4((ice->obj_name, "Using regular nomination for ICE-TCP"));
    }

on_return:
    pj_grp_lock_release(ice->grp_lock);
    return status;
}


/* Find default candidate ID for the component */
PJ_DEF(pj_status_t) pj_ice_sess_find_default_cand(pj_ice_sess *ice,
                                                  unsigned comp_id,
                                                  int *cand_id)
{
    unsigned i;

    PJ_ASSERT_RETURN(ice && comp_id && cand_id, PJ_EINVAL);
    PJ_ASSERT_RETURN(comp_id <= ice->comp_cnt, PJ_EINVAL);

    *cand_id = -1;

    pj_grp_lock_acquire(ice->grp_lock);

    /* First find in valid list if we have nominated pair */
    for (i=0; i<ice->valid_list.count; ++i) {
        pj_ice_sess_check *check = &ice->valid_list.checks[i];

        if (check->lcand->comp_id == comp_id) {
            *cand_id = GET_LCAND_ID(check->lcand);
            pj_grp_lock_release(ice->grp_lock);
            return PJ_SUCCESS;
        }
    }

    /* If there's no nominated pair, find relayed candidate */
    for (i=0; i<ice->lcand_cnt; ++i) {
        pj_ice_sess_cand *lcand = &ice->lcand[i];
        if (lcand->comp_id==comp_id &&
            lcand->type == PJ_ICE_CAND_TYPE_RELAYED)
        {
            *cand_id = GET_LCAND_ID(lcand);
            pj_grp_lock_release(ice->grp_lock);
            return PJ_SUCCESS;
        }
    }

    /* If there's no relayed candidate, find reflexive candidate */
    for (i=0; i<ice->lcand_cnt; ++i) {
        pj_ice_sess_cand *lcand = &ice->lcand[i];
        if (lcand->comp_id==comp_id &&
            (lcand->type == PJ_ICE_CAND_TYPE_SRFLX ||
             lcand->type == PJ_ICE_CAND_TYPE_PRFLX))
        {
            *cand_id = GET_LCAND_ID(lcand);
            pj_grp_lock_release(ice->grp_lock);
            return PJ_SUCCESS;
        }
    }

    /* Otherwise return host candidate */
    for (i=0; i<ice->lcand_cnt; ++i) {
        pj_ice_sess_cand *lcand = &ice->lcand[i];
        if (lcand->comp_id==comp_id &&
            lcand->type == PJ_ICE_CAND_TYPE_HOST)
        {
            *cand_id = GET_LCAND_ID(lcand);
            pj_grp_lock_release(ice->grp_lock);
            return PJ_SUCCESS;
        }
    }

    /* Still no candidate is found! :( */
    pj_grp_lock_release(ice->grp_lock);

    pj_assert(!"Should have a candidate by now");
    return PJ_EBUG;
}


#ifndef MIN
#   define MIN(a,b) (a < b ? a : b)
#endif

#ifndef MAX
#   define MAX(a,b) (a > b ? a : b)
#endif

static pj_timestamp CALC_CHECK_PRIO(const pj_ice_sess *ice,
                                    const pj_ice_sess_cand *lcand,
                                    const pj_ice_sess_cand *rcand)
{
    pj_uint32_t O, A;
    pj_timestamp prio;

    /* Original formula:
     *   pair priority = 2^32*MIN(O,A) + 2*MAX(O,A) + (O>A?1:0)
     */

    if (ice->role == PJ_ICE_SESS_ROLE_CONTROLLING) {
        O = lcand->prio;
        A = rcand->prio;
    } else {
        O = rcand->prio;
        A = lcand->prio;
    }

    /*
    return ((pj_uint64_t)1 << 32) * MIN(O, A) +
           (pj_uint64_t)2 * MAX(O, A) + (O>A ? 1 : 0);
    */

    prio.u32.hi = MIN(O,A);
    prio.u32.lo = (MAX(O, A) << 1) + (O>A ? 1 : 0);

    return prio;
}

PJ_INLINE(int) CMP_CHECK_STATE(const pj_ice_sess_check *c1,
                               const pj_ice_sess_check *c2)
{
    /* SUCCEEDED has higher state than FAILED */
    if (c1->state == PJ_ICE_SESS_CHECK_STATE_SUCCEEDED &&
        c2->state == PJ_ICE_SESS_CHECK_STATE_FAILED)
    {
        return 1;
    }
    if (c2->state == PJ_ICE_SESS_CHECK_STATE_SUCCEEDED &&
        c1->state == PJ_ICE_SESS_CHECK_STATE_FAILED)
    {
        return -1;
    }

    /* Other state, just compare the state value */
    return (c1->state - c2->state);
}


PJ_INLINE(int) CMP_CHECK_PRIO(const pj_ice_sess_check *c1,
                              const pj_ice_sess_check *c2)
{
    int cmp = pj_cmp_timestamp(&c1->prio, &c2->prio);

    /* Break dual-stack ties consistently on both agents, irrespective
     * of the order of candidate discovery and STUN replies.
     */
    if (!cmp && c1->lcand->addr.addr.sa_family !=
                c2->lcand->addr.addr.sa_family)
    {
        return c1->lcand->addr.addr.sa_family == pj_AF_INET6() ? 1 : -1;
    }
    return cmp;
}


#if PJ_LOG_MAX_LEVEL >= 4
static const char *dump_check(char *buffer, unsigned bufsize,
                              const pj_ice_sess_checklist *clist,
                              const pj_ice_sess_check *check)
{
    const pj_ice_sess_cand *lcand = check->lcand;
    const pj_ice_sess_cand *rcand = check->rcand;
    char laddr[PJ_INET6_ADDRSTRLEN], raddr[PJ_INET6_ADDRSTRLEN];
    int len;

    PJ_CHECK_STACK();

    len = pj_ansi_snprintf(buffer, bufsize,
                           "%d: [%d] %s:%d-->%s:%d",
                           (int)GET_CHECK_ID(clist, check),
                           check->lcand->comp_id,
                           pj_sockaddr_print(&lcand->addr, laddr,
                                             sizeof(laddr), 2),
                           pj_sockaddr_get_port(&lcand->addr),
                           pj_sockaddr_print(&rcand->addr, raddr,
                                             sizeof(raddr), 2),
                           pj_sockaddr_get_port(&rcand->addr));

    if (len < 0)
        len = 0;
    else if (len >= (int)bufsize)
        len = bufsize - 1;

    buffer[len] = '\0';
    return buffer;
}

static void dump_checklist(const char *title, pj_ice_sess *ice,
                           const pj_ice_sess_checklist *clist)
{
    unsigned i;

    LOG4((ice->obj_name, "%s", title));
    for (i=0; i<clist->count; ++i) {
        const pj_ice_sess_check *c = &clist->checks[i];
        LOG4((ice->obj_name, " %s (%s, state=%s)",
             dump_check(ice->tmp.txt, sizeof(ice->tmp.txt), clist, c),
             (c->nominated ? "nominated" : "not nominated"),
             check_state_name[c->state]));
    }
}

#else
#define dump_checklist(title, ice, clist)
#endif

static void check_set_state(pj_ice_sess *ice, pj_ice_sess_check *check,
                            pj_ice_sess_check_state st,
                            pj_status_t err_code)
{
    if (check->state >= PJ_ICE_SESS_CHECK_STATE_SUCCEEDED)
		return;

    LOG5((ice->obj_name, "Check %s: state changed from %s to %s",
         dump_check(ice->tmp.txt, sizeof(ice->tmp.txt), &ice->clist, check),
         check_state_name[check->state],
         check_state_name[st]));

    /* Put the assert after printing log for debugging purpose */
    // There is corner case, nomination (in non-aggressive ICE mode) may be
    // done using an in-progress pair instead of successful pair, this is
    // possible because host candidates actually share a single STUN transport
    // and pair selection for nomination compares transport instead of
    // candidate. So later the pair will receive double completions.
    //pj_assert(check->state < PJ_ICE_SESS_CHECK_STATE_SUCCEEDED);

    check->state = st;
    check->err_code = err_code;
}

static void clist_set_state(pj_ice_sess *ice, pj_ice_sess_checklist *clist,
                            pj_ice_sess_checklist_state st)
{
    if (clist->state != st) {
        LOG5((ice->obj_name, "Checklist: state changed from %s to %s",
             clist_state_name[clist->state],
             clist_state_name[st]));
        clist->state = st;
    }
}

/* Sort checklist based on state & priority, we need to put Successful pairs
 * on top of the list for pruning.
 */
static void sort_checklist(pj_ice_sess *ice, pj_ice_sess_checklist *clist)
{
    unsigned i;
    pj_ice_sess_check **check_ptr[PJ_ICE_MAX_COMP*2];
    unsigned check_ptr_cnt = 0;

    for (i=0; i<ice->comp_cnt; ++i) {
        if (ice->comp[i].valid_check) {
            check_ptr[check_ptr_cnt++] = &ice->comp[i].valid_check;
        }
        if (ice->comp[i].nominated_check) {
            check_ptr[check_ptr_cnt++] = &ice->comp[i].nominated_check;
        }
    }

    pj_assert(clist->count > 0);
    for (i=0; i<clist->count-1; ++i) {
        unsigned j, highest = i;

        for (j=i+1; j<clist->count; ++j) {
            int cmp_state = CMP_CHECK_STATE(&clist->checks[j],
                                            &clist->checks[highest]);
            if (cmp_state > 0 ||
                (cmp_state==0 && CMP_CHECK_PRIO(&clist->checks[j],
                                                &clist->checks[highest]) > 0))
            {
                highest = j;
            }
        }

        if (highest != i) {
            pj_ice_sess_check tmp;
            unsigned k;

            pj_memcpy(&tmp, &clist->checks[i], sizeof(pj_ice_sess_check));
            pj_memcpy(&clist->checks[i], &clist->checks[highest],
                      sizeof(pj_ice_sess_check));
            pj_memcpy(&clist->checks[highest], &tmp,
                      sizeof(pj_ice_sess_check));

            /* Update valid and nominated check pointers, since we're moving
             * around checks
             */
            for (k=0; k<check_ptr_cnt; ++k) {
                if (*check_ptr[k] == &clist->checks[highest])
                    *check_ptr[k] = &clist->checks[i];
                else if (*check_ptr[k] == &clist->checks[i])
                    *check_ptr[k] = &clist->checks[highest];
            }
        }
    }
}

/* Remove a check pair from checklist */
static void remove_check(pj_ice_sess *ice, pj_ice_sess_checklist *clist,
                         unsigned check_idx,
                         const char *reason)
{
    LOG5((ice->obj_name, "Check %s pruned (%s)",
          dump_check(ice->tmp.txt, sizeof(ice->tmp.txt),
                     clist, &clist->checks[check_idx]),
          reason));

    if (clist->checks[check_idx].tdata) {
        pj_ice_sess_comp *comp;

        comp = find_comp(ice, clist->checks[check_idx].lcand->comp_id);
        pj_stun_session_cancel_req(comp->stun_sess,
                                   clist->checks[check_idx].tdata,
                                   PJ_FALSE, 0);
    }

    pj_array_erase(clist->checks, sizeof(clist->checks[0]),
                   clist->count, check_idx);
    --clist->count;
    pj_bzero(&clist->checks[clist->count], sizeof(clist->checks[0]));
}

/* Prune checklist, this must have been done after the checklist
 * is sorted.
 */
static pj_status_t prune_checklist(pj_ice_sess *ice,
                                   pj_ice_sess_checklist *clist)
{
    unsigned i;

    /* Since an agent cannot send requests directly from a reflexive
     * candidate, but only from its base, the agent next goes through the
     * sorted list of candidate pairs.  For each pair where the local
     * candidate is server reflexive, the server reflexive candidate MUST be
     * replaced by its base.  Once this has been done, the agent MUST prune
     * the list.  This is done by removing a pair if its local and remote
     * candidates are identical to the local and remote candidates of a pair
     * higher up on the priority list.  The result is a sequence of ordered
     * candidate pairs, called the check list for that media stream.
     */
    /* First replace SRFLX candidates with their base */
    for (i=0; i<clist->count; ++i) {
        pj_ice_sess_cand *srflx = clist->checks[i].lcand;

        if (srflx->type == PJ_ICE_CAND_TYPE_SRFLX ||
            srflx->type == PJ_ICE_CAND_TYPE_PRFLX)
        {
            /* Find the base for this candidate */
            unsigned j;
            for (j=0; j<ice->lcand_cnt; ++j) {
                pj_ice_sess_cand *host = &ice->lcand[j];
                const pj_sockaddr *host_addr = &host->addr;

                if (host->type != PJ_ICE_CAND_TYPE_HOST ||
                    host->comp_id != srflx->comp_id ||
                    host->transport != srflx->transport)
                {
                    continue;
                }

                if (srflx->transport == PJ_CAND_TCP_ACTIVE) {
                    if (host->transport_id != srflx->transport_id)
                        continue;
                    host_addr = &host->base_addr;
                }
                if (pj_sockaddr_cmp(&srflx->base_addr, host_addr) == 0) {
                    /* Replace this SRFLX/PRFLX with its BASE */
                    clist->checks[i].lcand = host;
                    break;
                }
            }

            /* An active TCP socket binds directly from base_addr, even
             * when the application does not advertise host candidates.
             */
            if (j == ice->lcand_cnt &&
                srflx->transport == PJ_CAND_TCP_ACTIVE &&
                pj_sockaddr_has_addr(&srflx->base_addr) &&
                pj_sockaddr_get_port(&srflx->base_addr) != 9)
            {
                continue;
            }
            if (j==ice->lcand_cnt) {
                char baddr[PJ_INET6_ADDRSTRLEN];
                /* Host candidate not found for this srflx. */
                LOG4((ice->obj_name,
                      "Base candidate %s:%d not found for srflx candidate %d",
                      pj_sockaddr_print(&srflx->base_addr, baddr,
                                        sizeof(baddr), 2),
                      pj_sockaddr_get_port(&srflx->base_addr),
                      GET_LCAND_ID(srflx)));
                return PJNATH_EICENOHOSTCAND;
            }
        }
    }

    /* Next remove a pair if its local and remote candidates are identical
     * to the local and remote candidates of a pair higher up on the priority
     * list
     */
    /*
     * Not in ICE!
     * Remove host candidates if their base are the the same!
     */
    for (i=0; i<clist->count; ++i) {
        pj_ice_sess_cand *licand = clist->checks[i].lcand;
        pj_ice_sess_cand *ricand = clist->checks[i].rcand;
        unsigned j;

        for (j=i+1; j<clist->count;) {
            pj_ice_sess_cand *ljcand = clist->checks[j].lcand;
            pj_ice_sess_cand *rjcand = clist->checks[j].rcand;
            const char *reason = NULL;

            /* Only discard Frozen/Waiting checks */
            if (clist->checks[j].state != PJ_ICE_SESS_CHECK_STATE_FROZEN &&
                clist->checks[j].state != PJ_ICE_SESS_CHECK_STATE_WAITING)
            {
                ++j;
                continue;
            }

            if (licand == ljcand &&
                (ricand == rjcand ||
                 (licand->transport == PJ_CAND_TCP_ACTIVE &&
                  pj_sockaddr_cmp(&ricand->addr, &rjcand->addr) == 0)))
            {
                reason = "duplicate found";
            } else if ((rjcand == ricand) &&
                       (pj_sockaddr_cmp(&ljcand->base_addr,
                                     &licand->base_addr)==0))
            {
                reason = "equal base";
            }

            if (reason != NULL) {
                /* Found duplicate, remove it */
                remove_check(ice, clist, j, reason);
            } else {
                ++j;
            }
        }
    }

    return PJ_SUCCESS;
}

/* Timer callback */
static void on_timer(pj_timer_heap_t *th, pj_timer_entry *te)
{
    pj_ice_sess *ice = (pj_ice_sess*) te->user_data;
    pj_grp_lock_t *grp_lock = ice->grp_lock;
    enum timer_type type = (enum timer_type)te->id;

    PJ_UNUSED_ARG(th);

    pj_grp_lock_acquire(grp_lock);

    te->id = TIMER_NONE;

    if (ice->is_destroying) {
        /* Stray timer, could happen when destroy is invoked while callback
         * is pending. */
        pj_grp_lock_release(grp_lock);
        return;
    }

    switch (type) {
    case TIMER_CONTROLLED_WAIT_NOM:
        LOG4((ice->obj_name,
              "Controlled agent timed-out in waiting for the controlling "
              "agent to send nominated check. Setting state to fail now.."));
        on_ice_complete(ice, PJNATH_EICENOMTIMEOUT);
        break;
    case TIMER_WAIT_VALID_PAIR:
        {
            /* Grace period elapsed. Only fail if all checks have completed
             * and at least one component still lacks a valid pair. If some
             * checks are still pending (e.g. a triggered check from a late
             * incoming check is in progress), or valid pairs have meanwhile
             * been created, don't force a failure here: let the normal
             * completion handling proceed instead.
             */
            unsigned k;
            pj_bool_t pending = PJ_FALSE;
            pj_bool_t need_nomination =
                ice->role == PJ_ICE_SESS_ROLE_CONTROLLING && ice->opt.aggressive;

            for (k=0; k<ice->clist.count; ++k) {
                if (ice->clist.checks[k].state <
                        PJ_ICE_SESS_CHECK_STATE_SUCCEEDED)
                {
                    pending = PJ_TRUE;
                    break;
                }
            }

            for (k=0; k<ice->comp_cnt; ++k) {
                if (!(need_nomination ? ice->comp[k].nominated_check :
                                        ice->comp[k].valid_check))
                    break;
            }

            if (!pending && k < ice->comp_cnt) {
                LOG4((ice->obj_name,
                      "Timed-out in waiting for a usable pair to be created "
                      "from incoming checks. Setting state to fail now.."));
                on_ice_complete(ice, PJNATH_EICEFAILED);
            } else {
                LOG4((ice->obj_name,
                      "Grace period for valid pair elapsed, but checks are "
                      "still pending or valid pairs now exist; continuing.."));
                check_ice_complete(ice);
            }
        }
        break;
    case TIMER_COMPLETION_CALLBACK:
        {
            void (*on_ice_complete)(pj_ice_sess *ice, pj_status_t status);
            pj_status_t ice_status;

            /* Start keep-alive timer but don't send any packets yet.
             * Need to do it here just in case app destroy the session
             * in the callback.
             */
            if (ice->ice_status == PJ_SUCCESS)
                ice_keep_alive(ice, PJ_FALSE);

            /* Release mutex in case app destroy us in the callback */
            ice_status = ice->ice_status;
            on_ice_complete = ice->cb.on_ice_complete;

            /* Notify app about ICE completion*/
            if (on_ice_complete)
                (*on_ice_complete)(ice, ice_status);
        }
        break;
    case TIMER_START_NOMINATED_CHECK:
        on_nomination_timeout(ice);
        break;
    case TIMER_KEEP_ALIVE:
        ice_keep_alive(ice, PJ_TRUE);
        break;
    case TIMER_CONNECTION_TIMEOUT:
        on_tcp_connect_timeout(ice);
        break;
    case TIMER_NONE:
        /* Nothing to do, just to get rid of gcc warning */
        break;
    }

    /* A notification may have detached and destroyed the session. */
    pj_grp_lock_release(grp_lock);
}

/* Send keep-alive */
static void ice_keep_alive(pj_ice_sess *ice, pj_bool_t send_now)
{
    pj_bool_t notify = PJ_FALSE;
    pj_status_t status;

    if (send_now) {
        /* Send Binding Indication for the component */
        pj_ice_sess_comp *comp = &ice->comp[ice->comp_ka];
        pj_stun_tx_data *tdata;
        pj_ice_sess_check *the_check;
        pj_ice_msg_data *msg_data;
        int addr_len;
        pj_bool_t saved;

        /* Must have nominated check by now */
        pj_assert(comp->nominated_check != NULL);
        the_check = comp->nominated_check;

        /* Create the Binding Indication */
        status = pj_stun_session_create_ind(comp->stun_sess,
                                            PJ_STUN_BINDING_INDICATION,
                                            &tdata);
        if (status != PJ_SUCCESS)
            goto done;

        /* Need the transport_id */
        msg_data = PJ_POOL_ZALLOC_T(tdata->pool, pj_ice_msg_data);
        msg_data->transport_id = the_check->lcand->transport_id;
        msg_data->tcp_id = the_check->tcp_id;

        /* RFC 5245 Section 10:
         * The Binding Indication SHOULD contain the FINGERPRINT attribute
         * to aid in demultiplexing, but SHOULD NOT contain any other
         * attributes.
         */
        saved = pj_stun_session_use_fingerprint(comp->stun_sess, PJ_TRUE);

        /* Send to session */
        addr_len = pj_sockaddr_get_len(&the_check->rcand->addr);
        status = pj_stun_session_send_msg(comp->stun_sess, msg_data,
                                          PJ_FALSE, PJ_FALSE,
                                          &the_check->rcand->addr,
                                          addr_len, tdata);
        if (ice->is_destroying)
            return;

        /* Restore FINGERPRINT usage */
        pj_stun_session_use_fingerprint(comp->stun_sess, saved);
        notify = status != PJ_SUCCESS && status != PJ_EPENDING &&
                 status != PJ_EBUSY;

done:
        ice->comp_ka = (ice->comp_ka + 1) % ice->comp_cnt;
    }

    if (ice->timer.id == TIMER_NONE) {
        pj_time_val delay = { 0, 0 };

        delay.msec = (PJ_ICE_SESS_KEEP_ALIVE_MIN +
                      (pj_rand() % PJ_ICE_SESS_KEEP_ALIVE_MAX_RAND)) * 1000 /
                     ice->comp_cnt;
        pj_time_val_normalize(&delay);

        status = pj_timer_heap_schedule_w_grp_lock(ice->stun_cfg.timer_heap,
                                                   &ice->timer, &delay,
                                                   TIMER_KEEP_ALIVE,
                                                   ice->grp_lock);
        if (status != PJ_SUCCESS)
            PJ_PERROR(3,(ice->obj_name, status, "Scheduling ICE keep-alive"));
    } else {
        pj_assert(!"Not expected any timer active");
    }

    /* Continue serving other components unless the callback stops ICE. */
    if (notify && ice->cb.on_ice_destroy)
        ice->cb.on_ice_destroy(ice);
}

/* This function is called when ICE processing completes */
static void on_ice_complete(pj_ice_sess *ice, pj_status_t status)
{
    if (!ice->is_complete) {
        ice->is_complete = PJ_TRUE;
        ice->ice_status = status;
        pj_gettimeofday(&ice->time_completed);
        pj_timer_heap_cancel_if_active(ice->stun_cfg.timer_heap,
                                       &ice->timer_connect, TIMER_NONE);
        pj_timer_heap_cancel_if_active(ice->stun_cfg.timer_heap, &ice->timer,
                                       TIMER_NONE);

#if PJ_HAS_TCP
        /* Failed nomination can finish ICE while other opens are still
         * pending. Their deadline timer and callbacks no longer run.
         */
        if (status != PJ_SUCCESS) {
            unsigned i;
            for (i=0; i<ice->clist.count; ++i) {
                pj_ice_sess_check *c = &ice->clist.checks[i];
                if (c->state == PJ_ICE_SESS_CHECK_STATE_PENDING &&
                    c->lcand->transport == PJ_CAND_TCP_ACTIVE)
                {
                    fail_waiting_check(ice, i, PJ_ECANCELLED);
                }
            }
        }
#endif

        /* Log message */
        LOG4((ice->obj_name, "ICE process complete, status=%s",
             pj_strerror(status, ice->tmp.errmsg,
                         sizeof(ice->tmp.errmsg)).ptr));

        dump_checklist("Valid list", ice, &ice->valid_list);

        /* Call callback */
        if (ice->cb.on_ice_complete) {
            pj_time_val delay = {0, 0};

            pj_timer_heap_schedule_w_grp_lock(ice->stun_cfg.timer_heap,
                                              &ice->timer, &delay,
                                              TIMER_COMPLETION_CALLBACK,
                                              ice->grp_lock);
        }
    }
}

/* Update valid check and nominated check for the candidate */
static void update_comp_check(pj_ice_sess *ice, unsigned comp_id,
                              pj_ice_sess_check *check)
{
    pj_ice_sess_comp *comp;

    pj_assert(!ice->is_complete);

    comp = find_comp(ice, comp_id);
    if (comp->valid_check == NULL) {
        comp->valid_check = check;
    } else {
        pj_bool_t update = PJ_FALSE;

        /* Update component's valid check with conditions:
         * - it is the first nominated check, or
         * - it has higher prio, as long as nomination status is NOT degraded
         *   (existing is nominated -> new is not-nominated).
         */
        if (!comp->nominated_check && check->nominated)
        {
            update = PJ_TRUE;
        } else if (CMP_CHECK_PRIO(comp->valid_check, check) < 0 &&
                   (!comp->nominated_check || check->nominated))
        {
            update = PJ_TRUE;
        }

        if (update)
            comp->valid_check = check;
    }

    if (check->nominated) {
        /* Update the nominated check for the component */
        if (comp->nominated_check == NULL) {
            comp->nominated_check = check;
        } else {
            if (CMP_CHECK_PRIO(comp->nominated_check, check) < 0)
                comp->nominated_check = check;
        }
    }
}

PJ_DEF(pj_status_t) pj_ice_sess_change_role(pj_ice_sess *ice,
                                          pj_ice_sess_role new_role)
{
    unsigned i;

    PJ_ASSERT_RETURN(ice, PJ_EINVAL);
    pj_grp_lock_acquire(ice->grp_lock);

    if (new_role != ice->role) {
        ice->role = new_role;
        LOG4((ice->obj_name, "Role changed to %s", role_names[new_role]));

        if (!ice->is_complete) {
            for (i=0; i<ice->clist.count; ++i) {
                pj_ice_sess_check *check = &ice->clist.checks[i];
                check->prio = CALC_CHECK_PRIO(ice, check->lcand, check->rcand);
            }
            if (ice->clist.count)
                sort_checklist(ice, &ice->clist);

            for (i=0; i<ice->comp_cnt; ++i) {
                ice->comp[i].valid_check = NULL;
                ice->comp[i].nominated_check = NULL;
            }
            for (i=0; i<ice->valid_list.count; ++i) {
                pj_ice_sess_check *check = &ice->valid_list.checks[i];
                check->prio = CALC_CHECK_PRIO(ice, check->lcand, check->rcand);
                update_comp_check(ice, check->lcand->comp_id, check);
            }
            if (ice->valid_list.count)
                sort_checklist(ice, &ice->valid_list);
        }
    }

    pj_grp_lock_release(ice->grp_lock);
    return PJ_SUCCESS;
}


/* RFC 6544 section 6.2 removes local passive pairs from the checklist,
 * not from the set of candidates which can receive a triggered check.
 * A component ID of zero matches any component.
 */
static pj_bool_t has_passive_tcp_pair(const pj_ice_sess *ice, unsigned comp_id)
{
#if PJ_HAS_TCP
    unsigned i, j;

    for (i=0; i<ice->lcand_cnt; ++i) {
        const pj_ice_sess_cand *local = &ice->lcand[i];

        if (local->transport != PJ_CAND_TCP_PASSIVE ||
            (comp_id && local->comp_id != comp_id))
            continue;
        for (j=0; j<ice->rcand_cnt; ++j) {
            const pj_ice_sess_cand *remote = &ice->rcand[j];

            if (remote->transport == PJ_CAND_TCP_ACTIVE &&
                remote->comp_id == local->comp_id &&
                remote->addr.addr.sa_family == local->addr.addr.sa_family)
            {
                return PJ_TRUE;
            }
        }
    }
#else
    PJ_UNUSED_ARG(ice);
    PJ_UNUSED_ARG(comp_id);
#endif
    return PJ_FALSE;
}

/* All of the agent's own connectivity checks have completed but there is no
 * valid pair yet. Instead of failing immediately, wait for a while: the remote
 * agent may still be able to reach us and trigger a valid pair via incoming
 * checks (e.g. when our own checks could not be sent because the local routing
 * or firewall rejects the remote candidate address).
 *
 * Returns PJ_TRUE if ICE has been marked failed (grace disabled or another
 * timer is active), or PJ_FALSE if the agent is now waiting.
 */
static pj_bool_t wait_valid_pair_or_fail(pj_ice_sess *ice)
{
    int timeout = ice->opt.wait_valid_pair_timeout;

    /* Grace timer already running, keep waiting. */
    if (ice->timer.id == TIMER_WAIT_VALID_PAIR)
        return PJ_FALSE;

    if (ice->role == PJ_ICE_SESS_ROLE_CONTROLLING &&
        ice->opt.agent_passive_timeout >= 0 && has_passive_tcp_pair(ice, 0))
    {
        timeout = ice->opt.agent_passive_timeout;
    }

    if (ice->timer.id == TIMER_NONE && timeout >= 0) {
        pj_time_val delay;
        pj_status_t status;

        delay.sec = 0;
        delay.msec = timeout;
        pj_time_val_normalize(&delay);

        status = pj_timer_heap_schedule_w_grp_lock(ice->stun_cfg.timer_heap,
                                                   &ice->timer, &delay,
                                                   TIMER_WAIT_VALID_PAIR,
                                                   ice->grp_lock);
        if (status != PJ_SUCCESS) {
            on_ice_complete(ice, status);
            return PJ_TRUE;
        }

        LOG5((ice->obj_name,
              "All checks have completed but there is no valid pair yet. "
              "Agent now waits for a valid pair to be created from incoming "
              "checks (timeout=%d msec)",
              timeout));
        return PJ_FALSE;
    }

    /* Grace timer is disabled (or another timer is active), mark ICE as
     * failed.
     */
    on_ice_complete(ice, PJNATH_EICEFAILED);
    return PJ_TRUE;
}

/* Called by the controlling agent once each component has a valid pair. */
static unsigned get_nomination_delay(const pj_ice_sess *ice)
{
    const unsigned delay = ice->opt.nominated_check_delay;
    const unsigned cap = PJ_ICE_DIRECT_NOMINATION_DELAY;
    const pj_ice_sess_check *best;
    unsigned i;

    if (!cap || delay <= cap || ice->comp_cnt != 1 || ice->opt.aggressive ||
        ice->opt.trickle != PJ_ICE_SESS_TRICKLE_DISABLED)
    {
        return delay;
    }

    /* The base of a remote peer-reflexive candidate is unknown. */
    best = ice->comp[0].valid_check;
    if (best->lcand->type == PJ_ICE_CAND_TYPE_RELAYED ||
        best->rcand->type == PJ_ICE_CAND_TYPE_RELAYED ||
        best->rcand->type == PJ_ICE_CAND_TYPE_PRFLX)
    {
        return delay;
    }

    /* A local PRFLX inherits the base and transport of its check. */
    if (best->lcand->type == PJ_ICE_CAND_TYPE_PRFLX) {
        const pj_ice_sess_cand *local = best->lcand;

        for (i=0; i<ice->lcand_cnt; ++i) {
            const pj_ice_sess_cand *c = &ice->lcand[i];

            if (c->type == PJ_ICE_CAND_TYPE_RELAYED &&
                c->comp_id == local->comp_id &&
                c->transport_id == local->transport_id &&
                pj_sockaddr_cmp(&c->base_addr, &local->base_addr) == 0)
            {
                return delay;
            }
        }
    }

    for (i=0; i<ice->clist.count; ++i) {
        const pj_ice_sess_check *c = &ice->clist.checks[i];

        if (c->state < PJ_ICE_SESS_CHECK_STATE_SUCCEEDED &&
            CMP_CHECK_PRIO(c, best) > 0)
        {
            return delay;
        }
    }
    return cap;
}

/* Return PJ_TRUE if scheduling failed and ICE has completed. */
static pj_bool_t schedule_nomination(pj_ice_sess *ice,
                                     const pj_time_val *delay)
{
    pj_status_t status;

    status = pj_timer_heap_schedule_w_grp_lock(ice->stun_cfg.timer_heap,
                                              &ice->timer, delay,
                                              TIMER_START_NOMINATED_CHECK,
                                              ice->grp_lock);
    if (status != PJ_SUCCESS) {
        on_ice_complete(ice, status);
        return PJ_TRUE;
    }
    return PJ_FALSE;
}

static void on_nomination_timeout(pj_ice_sess *ice)
{
    timer_data *td = (timer_data*)ice->clist.timer.user_data;
    pj_time_val remaining = td->nomination_deadline;

    td->nomination_deadline.sec = td->nomination_deadline.msec = 0;
    if (ice->is_complete || ice->is_nominating)
        return;
    if (ice->role != PJ_ICE_SESS_ROLE_CONTROLLING) {
        check_ice_complete(ice);
        return;
    }

    /* A triggered check may have changed the best pair during the cap.
     * Wait only until the original deadline, even if polling was late.
     */
    if ((remaining.sec || remaining.msec) &&
        get_nomination_delay(ice) == ice->opt.nominated_check_delay)
    {
        pj_time_val now;
        pj_status_t status = pj_gettickcount(&now);

        if (status != PJ_SUCCESS) {
            on_ice_complete(ice, status);
            return;
        }
        if (PJ_TIME_VAL_GT(remaining, now)) {
            PJ_TIME_VAL_SUB(remaining, now);
            schedule_nomination(ice, &remaining);
            return;
        }
    }
    start_nominated_check(ice);
}

/* Aggressive nominations may get replies in opposite orders on the
 * two agents. Let a better, reciprocated nomination finish or time out
 * on its own STUN transaction before committing to a lower priority.
 */
static pj_bool_t pending_nomination(const pj_ice_sess *ice,
                                    const pj_ice_sess_check *c)
{
    const pj_ice_sess_comp *comp = find_comp(ice, c->lcand->comp_id);

    /* The peer may nominate aggressively regardless of our local policy. */
    return comp && comp->nominated_check && c->nominated &&
           c->state == PJ_ICE_SESS_CHECK_STATE_IN_PROGRESS && c->tdata &&
           c->lcand->transport == PJ_CAND_UDP &&
           ((const udp_request*)c->tdata->token)->reciprocated &&
           CMP_CHECK_PRIO(c, comp->nominated_check) > 0;
}

/* Check if ICE nego completed */
static pj_bool_t check_ice_complete(pj_ice_sess *ice)
{
    unsigned i;
    pj_bool_t no_pending_check = PJ_FALSE;

    /* Still in 8.2.  Updating States
     *
     * o  Once there is at least one nominated pair in the valid list for
     *    every component of at least one media stream and the state of the
     *    check list is Running:
     *
     *    *  The agent MUST change the state of processing for its check
     *       list for that media stream to Completed.
     *
     *    *  The agent MUST continue to respond to any checks it may still
     *       receive for that media stream, and MUST perform triggered
     *       checks if required by the processing of Section 7.2.
     *
     *    *  The agent MAY begin transmitting media for this media stream as
     *       described in Section 11.1
     */

    /* See if all components have nominated pair. If they do, then mark
     * ICE processing as success, otherwise wait.
     */
    for (i=0; i<ice->comp_cnt; ++i) {
        if (ice->comp[i].nominated_check == NULL)
            break;
    }
    if (i == ice->comp_cnt) {
        if (ice->opt.aggressive || ice->role == PJ_ICE_SESS_ROLE_CONTROLLED) {
            for (i=0; i<ice->clist.count; ++i) {
                if (pending_nomination(ice, &ice->clist.checks[i]))
                    return PJ_FALSE;
            }
        }
        on_ice_complete(ice, PJ_SUCCESS);
        return PJ_TRUE;
    }

    /* Note: this is the stuffs that we don't do in 7.1.2.2.2, since our
     *       ICE session only supports one media stream for now:
     *
     * 7.1.2.2.2.  Updating Pair States
     *
     * 2.  If there is a pair in the valid list for every component of this
     *     media stream (where this is the actual number of components being
     *     used, in cases where the number of components signaled in the SDP
     *     differs from offerer to answerer), the success of this check may
     *     unfreeze checks for other media streams.
     */

    /* 7.1.2.3.  Check List and Timer State Updates
     * Regardless of whether the check was successful or failed, the
     * completion of the transaction may require updating of check list and
     * timer states.
     *
     * If all of the pairs in the check list are now either in the Failed or
     * Succeeded state, and there is not a pair in the valid list for each
     * component of the media stream, the state of the check list is set to
     * Failed.
     */

    /*
     * See if all checks in the checklist have completed. If we do,
     * then mark ICE processing as failed.
     */
    if (!ice->is_trickling) {
        pj_bool_t regular_nom = ice->is_nominating && !ice->opt.aggressive;

        for (i=0; i<ice->clist.count; ++i) {
            pj_ice_sess_check *c = &ice->clist.checks[i];

            /* In regular nomination, only nominated pairs are scheduled */
            if (regular_nom && c->state < PJ_ICE_SESS_CHECK_STATE_IN_PROGRESS
                && !c->nominating && !c->nominated)
            {
                continue;
            }
            if (c->state < PJ_ICE_SESS_CHECK_STATE_SUCCEEDED) {
                break;
            }
        }
        no_pending_check = (i == ice->clist.count);
    }

    if (no_pending_check) {
        /* All checks have completed, but we don't have nominated pair.
        * If agent's role is controlled, check if all components have
        * valid pair. If it does, this means the controlled agent has
        * finished the check list and it's waiting for controlling
        * agent to send checks with USE-CANDIDATE flag set.
        */
        if (ice->role == PJ_ICE_SESS_ROLE_CONTROLLED) {
            for (i=0; i < ice->comp_cnt; ++i) {
                if (ice->comp[i].valid_check == NULL)
                    break;
            }

            if (i < ice->comp_cnt) {
                /* This component ID doesn't have a valid pair yet. Don't fail
                 * immediately, wait for a valid pair from incoming checks.
                 */
                return wait_valid_pair_or_fail(ice);
            } else {
                /* All components have a valid pair.
                 * We should wait until we receive nominated checks.
                 */

                /* If we were waiting for a valid pair to be created from
                 * incoming checks, cancel that grace timer now that we have
                 * one, so we can wait for nomination instead.
                 */
                if (ice->timer.id == TIMER_WAIT_VALID_PAIR) {
                    pj_timer_heap_cancel_if_active(ice->stun_cfg.timer_heap,
                                                   &ice->timer, TIMER_NONE);
                }

                if (ice->timer.id == TIMER_NONE &&
                    ice->opt.controlled_agent_want_nom_timeout >= 0)
                {
                    pj_time_val delay;

                    delay.sec = 0;
                    delay.msec = ice->opt.controlled_agent_want_nom_timeout;
                    pj_time_val_normalize(&delay);

                    pj_timer_heap_schedule_w_grp_lock(
                                        ice->stun_cfg.timer_heap,
                                        &ice->timer, &delay,
                                        TIMER_CONTROLLED_WAIT_NOM,
                                        ice->grp_lock);

                    LOG5((ice->obj_name,
                        "All checks have completed. Controlled agent now "
                        "waits for nomination from controlling agent "
                        "(timeout=%d msec)",
                        ice->opt.controlled_agent_want_nom_timeout));
                }
                return PJ_FALSE;
            }

            /* Unreached */

        } else if (ice->is_nominating) {
            if (ice->opt.aggressive && ice->opt.agent_passive_timeout >= 0) {
                for (i=0; i<ice->comp_cnt; ++i) {
                    if (!ice->comp[i].nominated_check &&
                        !has_passive_tcp_pair(ice, i+1))
                    {
                        break;
                    }
                }
                if (i == ice->comp_cnt)
                    return wait_valid_pair_or_fail(ice);
            }
            /* We are controlling agent and all checks have completed but
            * there's at least one component without nominated pair (or
            * more likely we don't have any nominated pairs at all).
            */
            on_ice_complete(ice, PJNATH_EICEFAILED);
            return PJ_TRUE;
        } else {
            /* We are controlling agent and all checks have completed. If
            * we have valid list for every component, then move on to
            * sending nominated check, otherwise we have failed.
            */
            for (i=0; i<ice->comp_cnt; ++i) {
                if (ice->comp[i].valid_check == NULL)
                    break;
            }

            if (i < ice->comp_cnt) {
                /* At least one component doesn't have a valid check yet.
                 * Don't fail immediately: the controlled agent may still be
                 * able to reach us and trigger a valid pair via incoming
                 * checks, after which we can nominate. Wait for a while.
                 */
                return wait_valid_pair_or_fail(ice);
            }

            /* All components have a valid pair. If we were waiting for one to
             * be created from incoming checks, cancel that grace timer before
             * starting our nominated checks.
             */
            if (ice->timer.id == TIMER_WAIT_VALID_PAIR) {
                pj_timer_heap_cancel_if_active(ice->stun_cfg.timer_heap,
                                               &ice->timer, TIMER_NONE);
            }

            /* Now it's time to send connectivity check with nomination
             * flag set.
             */
            LOG4((ice->obj_name,
                  "All checks have completed, starting nominated checks now"));
            start_nominated_check(ice);
            return PJ_FALSE;
        }
    }

    /* If this connectivity check has been successful, scan all components
     * and see if they have a valid pair, if we are controlling and we haven't
     * started our nominated check yet.
     */
    /* Always scan regardless the last connectivity check result */
    if (/*check->err_code == PJ_SUCCESS && */
        ice->role==PJ_ICE_SESS_ROLE_CONTROLLING &&
        !ice->is_nominating &&
        (ice->timer.id == TIMER_NONE ||
         ice->timer.id == TIMER_WAIT_VALID_PAIR))
    {
        pj_time_val delay;
        unsigned delay_ms;

        for (i=0; i<ice->comp_cnt; ++i) {
            if (ice->comp[i].valid_check == NULL)
                break;
        }

        if (i < ice->comp_cnt) {
            /* Some components still don't have valid pair, continue
             * processing.
             */
            return PJ_FALSE;
        }

        pj_timer_heap_cancel_if_active(ice->stun_cfg.timer_heap, &ice->timer,
                                       TIMER_NONE);

        delay_ms = get_nomination_delay(ice);
        if (delay_ms < ice->opt.nominated_check_delay) {
            timer_data *td = (timer_data*)ice->clist.timer.user_data;
            pj_status_t status = pj_gettickcount(&td->nomination_deadline);

            if (status != PJ_SUCCESS) {
                on_ice_complete(ice, status);
                return PJ_TRUE;
            }
            td->nomination_deadline.sec += ice->opt.nominated_check_delay/1000;
            td->nomination_deadline.msec += ice->opt.nominated_check_delay%1000;
            pj_time_val_normalize(&td->nomination_deadline);
        }
        LOG4((ice->obj_name, "Scheduling nominated check in %u ms",
              delay_ms));
        delay.sec = delay_ms / 1000;
        delay.msec = delay_ms % 1000;
        return schedule_nomination(ice, &delay);
    }

    /* We still have checks to perform */
    return PJ_FALSE;
}

/* This function is called when one check completes */
static pj_bool_t on_check_complete(pj_ice_sess *ice,
                                   pj_ice_sess_check *check)
{
    pj_ice_sess_comp *comp;
    unsigned i;

    pj_assert(check->state >= PJ_ICE_SESS_CHECK_STATE_SUCCEEDED);

    comp = find_comp(ice, check->lcand->comp_id);

    /* 7.1.2.2.2.  Updating Pair States
     *
     * The agent sets the state of the pair that generated the check to
     * Succeeded.  The success of this check might also cause the state of
     * other checks to change as well.  The agent MUST perform the following
     * two steps:
     *
     * 1.  The agent changes the states for all other Frozen pairs for the
     *     same media stream and same foundation to Waiting.  Typically
     *     these other pairs will have different component IDs but not
     *     always.
     */
    if (check->err_code==PJ_SUCCESS) {

        for (i=0; i<ice->clist.count; ++i) {
            pj_ice_sess_check *c = &ice->clist.checks[i];
            if (c->foundation_idx == check->foundation_idx &&
                c->state == PJ_ICE_SESS_CHECK_STATE_FROZEN)
            {
                check_set_state(ice, c, PJ_ICE_SESS_CHECK_STATE_WAITING, 0);
            }
        }

        LOG5((ice->obj_name, "Check %d is successful%s",
             (int)GET_CHECK_ID(&ice->clist, check),
             (check->nominated ? " and nominated" : "")));

        /* On the first valid pair, we call the callback, if present */
        if (ice->valid_pair_found == PJ_FALSE) {
            ice->valid_pair_found = PJ_TRUE;

            if (ice->cb.on_valid_pair) {
                (*ice->cb.on_valid_pair)(ice);
            }
        }
    }

    /* 8.2.  Updating States
     *
     * For both controlling and controlled agents, the state of ICE
     * processing depends on the presence of nominated candidate pairs in
     * the valid list and on the state of the check list:
     *
     * o  If there are no nominated pairs in the valid list for a media
     *    stream and the state of the check list is Running, ICE processing
     *    continues.
     *
     * o  If there is at least one nominated pair in the valid list:
     *
     *    - The agent MUST remove all Waiting and Frozen pairs in the check
     *      list for the same component as the nominated pairs for that
     *      media stream
     *
     *    - If an In-Progress pair in the check list is for the same
     *      component as a nominated pair, the agent SHOULD cease
     *      retransmissions for its check if its pair priority is lower
     *      than the lowest priority nominated pair for that component
     */
    if (check->err_code==PJ_SUCCESS && check->nominated) {

        for (i=0; i<ice->clist.count; ++i) {

            pj_ice_sess_check *c = &ice->clist.checks[i];

            if (c->lcand->comp_id == check->lcand->comp_id) {

                if (c->state < PJ_ICE_SESS_CHECK_STATE_IN_PROGRESS) {

                    LOG5((ice->obj_name,
                         "Check %s to be failed because state is %s",
                         dump_check(ice->tmp.txt, sizeof(ice->tmp.txt),
                                    &ice->clist, c),
                         check_state_name[c->state]));
                    fail_waiting_check(ice, i, PJ_ECANCELLED);

                } else if (c->state == PJ_ICE_SESS_CHECK_STATE_IN_PROGRESS
                           && (PJ_ICE_CANCEL_ALL ||
                                CMP_CHECK_PRIO(c, check) < 0)) {

                    /* State is IN_PROGRESS, cancel transaction */
                    if (c->tdata && !pending_nomination(ice, c)) {
                        LOG5((ice->obj_name,
                             "Cancelling check %s (In Progress)",
                             dump_check(ice->tmp.txt, sizeof(ice->tmp.txt),
                                        &ice->clist, c)));
                        pj_stun_session_cancel_req(comp->stun_sess,
                                                   c->tdata, PJ_FALSE, 0);
                        c->tdata = NULL;
                        check_set_state(ice, c, PJ_ICE_SESS_CHECK_STATE_FAILED,
                                        PJ_ECANCELLED);
                    }
                }
            }
        }
    }

    return check_ice_complete(ice);
}

static pj_status_t schedule_tcp_connect_timeout(pj_ice_sess *ice,
                                               const pj_time_val *deadline)
{
    pj_time_val delay = {0, 0}, now;
    pj_status_t status = pj_gettickcount(&now);

    if (status != PJ_SUCCESS)
        return status;
    if (PJ_TIME_VAL_GT(*deadline, now)) {
        delay = *deadline;
        PJ_TIME_VAL_SUB(delay, now);
    }
    return pj_timer_heap_schedule_w_grp_lock(ice->stun_cfg.timer_heap,
                                             &ice->timer_connect, &delay,
                                             TIMER_CONNECTION_TIMEOUT,
                                             ice->grp_lock);
}

static void on_tcp_connect_timeout(pj_ice_sess *ice)
{
    pj_time_val now, next = {0, 0};
    pj_bool_t pending = PJ_FALSE;
    pj_status_t status;
    unsigned i;

    if (ice->is_complete)
        return;
    status = pj_gettickcount(&now);
    if (status != PJ_SUCCESS) {
        on_ice_complete(ice, status);
        return;
    }
    for (i=0; i<ice->clist.count; ++i) {
        pj_ice_sess_check *c = &ice->clist.checks[i];
        const tcp_request *req;

        if (c->state != PJ_ICE_SESS_CHECK_STATE_PENDING || !c->tdata ||
            c->lcand->transport != PJ_CAND_TCP_ACTIVE)
        {
            continue;
        }
        req = (const tcp_request*)c->tdata->token;
        if (PJ_TIME_VAL_GTE(now, req->deadline)) {
            fail_waiting_check(ice, i, PJ_ETIMEDOUT);
            if (on_check_complete(ice, c))
                return;
        } else if (!pending || PJ_TIME_VAL_LT(req->deadline, next)) {
            next = req->deadline;
            pending = PJ_TRUE;
        }
    }
    if (pending && !ice->is_complete) {
        status = schedule_tcp_connect_timeout(ice, &next);
        if (status != PJ_SUCCESS)
            on_ice_complete(ice, status);
    }
}


/* Grow only when about to append. The component pointers refer to the
 * valid list; transaction tokens use checklist indices, not entry pointers.
 */
static pj_ice_sess_check *next_check(pj_ice_sess *ice,
                                    pj_ice_sess_checklist *list)
{
    if (list->count == list->capacity) {
        pj_ice_sess_check *old = list->checks;
        unsigned capacity = list->capacity ? list->capacity * 4 : 16;
        unsigned i;

        pj_assert(list->count < PJ_ICE_MAX_CHECKS);
        if (capacity > PJ_ICE_MAX_CHECKS)
            capacity = PJ_ICE_MAX_CHECKS;
        list->checks = pj_pool_calloc(ice->pool, capacity, sizeof(*old));
        list->capacity = capacity;
        if (old)
            pj_memcpy(list->checks, old, list->count * sizeof(*old));
        if (old && list == &ice->valid_list) {
            for (i=0; i<ice->comp_cnt; ++i) {
                pj_ice_sess_comp *comp = &ice->comp[i];
                if (comp->valid_check)
                    comp->valid_check = list->checks + (comp->valid_check-old);
                if (comp->nominated_check)
                    comp->nominated_check = list->checks +
                                             (comp->nominated_check-old);
            }
        }
    }
    return &list->checks[list->count];
}

/* Find or add the pair foundation before appending a check. */
static int get_check_foundation_idx(pj_ice_sess *ice,
                                    const pj_ice_sess_cand *lcand,
                                    const pj_ice_sess_cand *rcand)
{
    pj_ice_sess_checklist *clist = &ice->clist;
    char fnd_str[32 + 1 + 32 + 1];
    pj_str_t fnd;
    unsigned i;

    pj_ansi_snprintf(fnd_str, sizeof(fnd_str), "%.*s|%.*s",
                     (int)lcand->foundation.slen, lcand->foundation.ptr,
                     (int)rcand->foundation.slen, rcand->foundation.ptr);
    fnd = pj_str(fnd_str);
    for (i=0; i<clist->foundation_cnt; ++i) {
        if (pj_strcmp(&clist->foundation[i], &fnd) == 0)
            return i;
    }

    if (clist->foundation_cnt < PJ_ICE_MAX_CHECKS) {
        if (!clist->foundation)
            clist->foundation = pj_pool_calloc(ice->pool, PJ_ICE_MAX_CHECKS,
                                               sizeof(pj_str_t));
        clist->foundation[i].ptr = (char*)pj_pool_alloc(ice->pool,
                                                        sizeof(fnd_str));
        ++clist->foundation_cnt;
    } else {
        /* Pruning or replacement left at least one slot unreferenced.
         * Reuse its storage without renumbering the surviving checks.
         */
        pj_uint8_t used[(PJ_ICE_MAX_CHECKS+7)/8] = {0};
        for (i=0; i<clist->count; ++i) {
            unsigned idx = clist->checks[i].foundation_idx;
            if (idx < PJ_ICE_MAX_CHECKS)
                used[idx/8] |= 1u << (idx%8);
        }
        for (i=0; i<clist->foundation_cnt; ++i) {
            if (!(used[i/8] & (1u << (i%8))))
                break;
        }
        PJ_ASSERT_RETURN(i < clist->foundation_cnt, -1);
    }
    pj_strcpy(&clist->foundation[i], &fnd);
    return i;
}

/* Find the first failed check, otherwise the last check in sort order.
 * Pair generation sorts once after all additions, not on every overflow.
 */
static unsigned find_discard_check(const pj_ice_sess_checklist *clist)
{
    unsigned k, lowest = 0;

    for (k=0; k < clist->count; ++k) {
        const pj_ice_sess_check *c = &clist->checks[k];
        const pj_ice_sess_check *low = &clist->checks[lowest];
        int cmp;

        if (c->state == PJ_ICE_SESS_CHECK_STATE_FAILED)
            return k;

        cmp = CMP_CHECK_STATE(c, low);
        if (cmp < 0 || (cmp == 0 && CMP_CHECK_PRIO(c, low) <= 0)) {
            lowest = k;
        }
    }
    return lowest;
}


/* Timer callback for end of candidate indication from remote */
static void end_of_cand_ind_timer(pj_timer_heap_t *th,
                                  pj_timer_entry *te)
{
    pj_ice_sess *ice = (pj_ice_sess*)te->user_data;
    PJ_UNUSED_ARG(th);

    pj_grp_lock_acquire(ice->grp_lock);

    if (!ice->is_destroying && ice->is_trickling && !ice->is_complete) {
        LOG5((ice->obj_name, "End-of-candidate timer timeout, any future "
                             "remote candidate update will be ignored"));
        ice->is_trickling = PJ_FALSE;

        /* ICE checks may have been completed/failed */
        check_ice_complete(ice);
    }

    pj_grp_lock_release(ice->grp_lock);
}


static pj_ice_cand_transport peer_transport(pj_ice_cand_transport transport)
{
    if (transport == PJ_CAND_TCP_ACTIVE)
        return PJ_CAND_TCP_PASSIVE;
    if (transport == PJ_CAND_TCP_PASSIVE)
        return PJ_CAND_TCP_ACTIVE;
    return transport;
}

/* Add remote candidates and create/update checklist */
static pj_status_t add_rcand_and_update_checklist(
                              pj_ice_sess *ice,
                              unsigned rem_cand_cnt,
                              const pj_ice_sess_cand rem_cand[],
                              pj_bool_t trickle_done)
{
    pj_ice_sess_checklist *clist;
    unsigned i, j, new_pair = 0;
    unsigned discard = PJ_ICE_MAX_CHECKS;
    pj_status_t status;

    /* Save remote candidates */
    for (i=0; i<rem_cand_cnt; ++i) {
        pj_ice_sess_cand *cn = &ice->rcand[ice->rcand_cnt];

        /* Check component ID */
        if (rem_cand[i].comp_id==0 || rem_cand[i].comp_id > ice->comp_cnt)
        {
            continue;
        }

        if (ice->opt.trickle != PJ_ICE_SESS_TRICKLE_DISABLED) {
            /* Trickle ICE:
             * Make sure that candidate has not been added
             */
            for (j=0; j<ice->rcand_cnt; ++j) {
                const pj_ice_sess_cand *c1 = &rem_cand[i];
                const pj_ice_sess_cand *c2 = &ice->rcand[j];
                if (c1->comp_id==c2->comp_id && c1->type==c2->type &&
                    c1->transport == c2->transport &&
                    pj_sockaddr_cmp(&c1->addr, &c2->addr)==0)
                {
                    break;
                }
            }

            /* Skip candidate, it has been added */
            if (j < ice->rcand_cnt)
                continue;
        }

        /* Available cand slot? */
        if (ice->rcand_cnt >= PJ_ICE_MAX_CAND) {
            char tmp[PJ_INET6_ADDRSTRLEN + 10];
            PJ_PERROR(3,(ice->obj_name, PJ_ETOOMANY,
                         "Cannot add remote candidate %s",
                         pj_sockaddr_print(&rem_cand[i].addr,
                                           tmp, sizeof(tmp), 3)));
            continue;
        }

        /* Add this candidate */
        pj_memcpy(cn, &rem_cand[i], sizeof(pj_ice_sess_cand));
        pj_strdup(ice->pool, &cn->foundation, &rem_cand[i].foundation);
        cn->id = ice->rcand_cnt++;
    }

    /* Generate checklist */
    clist = &ice->clist;
    for (i=0; i<ice->lcand_cnt; ++i) {
        /* First index of remote cand to be paired with this local cand */
        unsigned rstart = (i >= ice->lcand_paired)? 0 : ice->rcand_paired;

        /* RFC 6544 section 6.2: prune passive pairs at generation time.
         * A later trickle update must not prune triggered checks on an
         * accepted connection, including the pair needed for nomination.
         */
        if (ice->lcand[i].transport == PJ_CAND_TCP_PASSIVE)
            continue;

        for (j=rstart; j<ice->rcand_cnt; ++j) {

            pj_ice_sess_cand *lcand = &ice->lcand[i];
            pj_ice_sess_cand *rcand = &ice->rcand[j];
            pj_ice_sess_check *chk = NULL;
            pj_timestamp prio;

            /* A local candidate is paired with a remote candidate if
             * and only if the two candidates have the same component ID
             * and IP address version, and compatible transports.
             */
            if ((lcand->comp_id != rcand->comp_id) ||
                (lcand->addr.addr.sa_family != rcand->addr.addr.sa_family) ||
                peer_transport(lcand->transport) != rcand->transport)
            {
                continue;
            }

            prio = CALC_CHECK_PRIO(ice, lcand, rcand);
            if (clist->count >= PJ_ICE_MAX_CHECKS) {
                const pj_ice_sess_check *low;

                /* Reuse the minimum until the checklist changes. */
                if (discard == PJ_ICE_MAX_CHECKS)
                    discard = find_discard_check(clist);
                low = &clist->checks[discard];
                if (low->state == PJ_ICE_SESS_CHECK_STATE_SUCCEEDED ||
                    (low->state != PJ_ICE_SESS_CHECK_STATE_FAILED &&
                     pj_cmp_timestamp(&low->prio, &prio) >= 0))
                {
                    continue;
                }
                remove_check(ice, clist, discard, "too many checks");
                discard = PJ_ICE_MAX_CHECKS;
            }
#if 0
            /* Trickle ICE:
             * Make sure that pair has not been added to checklist
             */
            // Should not happen, paired cands are already marked using
            // lcand_paired & rcand_paired.
            if (ice->opt.trickle != PJ_ICE_SESS_TRICKLE_DISABLED) {
                unsigned k;
                for (k=0; k<clist->count; ++k) {
                    chk = &clist->checks[k];
                    if (chk->lcand == lcand && chk->rcand == rcand)
                        break;
                }

                /* Pair already exists */
                if (k < clist->count)
                    continue;
            }
#endif


            /* Add the pair */
            chk = next_check(ice, clist);
            chk->lcand = lcand;
            chk->rcand = rcand;
            chk->prio = prio;
            chk->tcp_id = 0;
            chk->state = PJ_ICE_SESS_CHECK_STATE_FROZEN;
            chk->tdata = NULL;
            chk->nominating = PJ_FALSE;
            chk->foundation_idx = get_check_foundation_idx(ice, lcand, rcand);
#if PJ_HAS_TCP
	        chk->reconnect_count = 0;
#endif

            if (chk->foundation_idx < 0)
                return PJ_EBUG;

            /* Check if the check can be unfrozen */
            if (ice->is_trickling) {
                unsigned k;

                /* For this foundation, unfreeze if this pair has the lowest
                 * comp ID, or the highest priority among existing pairs with
                 * same comp ID, or any other checks in Succeeded.
                 */
                for (k=0; k<clist->count; ++k) {
                    if (clist->checks[k].foundation_idx != chk->foundation_idx)
                        continue;

                    /* Unfreeze if there is already check in Succeeded */
                    if (clist->checks[k].state==PJ_ICE_SESS_CHECK_STATE_SUCCEEDED)
                    {
                        k = clist->count;
                        break;
                    }

                    /* Don't unfreeze if there is already check in Waiting or
                     * In Progress.
                     */
                    if (clist->checks[k].state==PJ_ICE_SESS_CHECK_STATE_WAITING ||
                        clist->checks[k].state==PJ_ICE_SESS_CHECK_STATE_IN_PROGRESS)
                    {
                        break;
                    }

                    /* Don't unfreeze if this pair does not have the lowest
                     * comp ID.
                     */
                    if (clist->checks[k].lcand->comp_id < lcand->comp_id)
                        break;

                    /* Don't unfreeze if this pair has the lowest comp ID, but
                     * does not have the highest prio.
                     */
                    if (clist->checks[k].lcand->comp_id == lcand->comp_id &&
                        pj_cmp_timestamp(&clist->checks[k].prio, &chk->prio) > 0)
                    {
                        break;
                    }
                }

                /* Unfreeze */
                if (k == clist->count)
                     check_set_state(ice, chk, PJ_ICE_SESS_CHECK_STATE_WAITING, 0);
            }

            clist->count++;
            new_pair++;
        }
    }

    /* Update paired candidate counts */
    ice->lcand_paired = ice->lcand_cnt;
    ice->rcand_paired = ice->rcand_cnt;

    if (new_pair) {
        /* Sort checklist based on priority */
        //dump_checklist("Checklist before sort:", ice, &ice->clist);
        sort_checklist(ice, clist);

        /* Prune the checklist */
        //dump_checklist("Checklist before prune:", ice, &ice->clist);
        status = prune_checklist(ice, clist);
        if (status != PJ_SUCCESS)
            return status;
    }

    if (trickle_done && !clist->count && !has_passive_tcp_pair(ice, 0)) {
        LOG4((ice->obj_name, "Error: no checklist can be created"));
        return PJ_ENOTFOUND;
    }

    /* Regular ICE or trickle ICE after end-of-candidates indication:
     * Disable our components which don't have matching component
     */
    if (trickle_done) {
        unsigned highest_comp = 0;

        for (i=0; i<ice->rcand_cnt; ++i) {
            if (ice->rcand[i].comp_id > highest_comp)
                highest_comp = ice->rcand[i].comp_id;
        }

        for (i=highest_comp; i<ice->comp_cnt; ++i) {
            if (ice->comp[i].stun_sess) {
                pj_stun_session_destroy(ice->comp[i].stun_sess);
                pj_bzero(&ice->comp[i], sizeof(ice->comp[i]));
            }
        }
        ice->comp_cnt = highest_comp;
    }

    /* For trickle ICE: resume the periodic check, it may be halted when
     * there is no available check pair.
     */
    if (ice->opt.trickle != PJ_ICE_SESS_TRICKLE_DISABLED &&
        clist->count > 0 && !ice->is_complete &&
        clist->state == PJ_ICE_SESS_CHECKLIST_ST_RUNNING)
    {
        if (!pj_timer_entry_running(&clist->timer)) {
            pj_time_val delay = {0, 0};
            status = pj_timer_heap_schedule_w_grp_lock(
                                                    ice->stun_cfg.timer_heap,
                                                    &clist->timer, &delay,
                                                    PJ_TRUE,
                                                    ice->grp_lock);
            if (status == PJ_SUCCESS) {
                LOG5((ice->obj_name,
                      "Trickle ICE resumes periodic check because "
                      "check pair is available"));
            }
        }
    }

    /* Stop the end-of-candidates indication timer if trickling is done */
    if (trickle_done && pj_timer_entry_running(&ice->timer_end_of_cand)) {
        pj_timer_heap_cancel_if_active(ice->stun_cfg.timer_heap,
                                       &ice->timer_end_of_cand, 0);
    }

    return PJ_SUCCESS;
}


/* Create checklist by pairing local candidates with remote candidates */
PJ_DEF(pj_status_t) pj_ice_sess_create_check_list(
                              pj_ice_sess *ice,
                              const pj_str_t *rem_ufrag,
                              const pj_str_t *rem_passwd,
                              unsigned rem_cand_cnt,
                              const pj_ice_sess_cand rem_cand[])
{
    pj_ice_sess_checklist *clist;
    enum { MAX_USERNAME_LEN = 512 };
    char buf[MAX_USERNAME_LEN];
    pj_str_t username;
    timer_data *td;
    pj_status_t status;

    PJ_ASSERT_RETURN(ice && rem_ufrag && rem_passwd, PJ_EINVAL);

    pj_grp_lock_acquire(ice->grp_lock);

    if (ice->tx_ufrag.slen) {
        /* Checklist has been created */
        pj_grp_lock_release(ice->grp_lock);
        return PJ_SUCCESS;
    }

    /* Verify credentials lengths:
     * - The ufrag must be at least 4 bytes, passwd at least 22 bytes.
     * - Combined usernames and +1 for colon must not exceed MAX_USERNAME_LEN.
     */
    if (rem_ufrag->slen < 4 || rem_passwd->slen < 22)
    {
        pj_grp_lock_release(ice->grp_lock);
        LOG5((ice->obj_name, "The ufrag must be at least 4 bytes, passwd at "
                             "least 22 bytes"));
        return PJ_ETOOSMALL;
    }

    if (rem_ufrag->slen >= MAX_USERNAME_LEN ||
        (pj_size_t)ice->rx_ufrag.slen > 
                (pj_size_t)MAX_USERNAME_LEN - 1 - (pj_size_t)rem_ufrag->slen)
    {
        pj_grp_lock_release(ice->grp_lock);
        LOG5((ice->obj_name, "Combined usernames must not exceed 512 bytes"));
        return PJ_ETOOBIG;
    }

    /* Save credentials */
    username.ptr = buf;

    pj_strcpy(&username, rem_ufrag);
    pj_strcat2(&username, ":");
    pj_strcat(&username, &ice->rx_ufrag);
    pj_strdup(ice->pool, &ice->tx_uname, &username);

    pj_strdup(ice->pool, &ice->tx_ufrag, rem_ufrag);
    pj_strdup(ice->pool, &ice->tx_pass, rem_passwd);

    pj_strcpy(&username, &ice->rx_ufrag);
    pj_strcat2(&username, ":");
    pj_strcat(&username, rem_ufrag);
    pj_strdup(ice->pool, &ice->rx_uname, &username);

    /* Init timer entry in the checklist. Initially the timer ID is FALSE
     * because timer is not running.
     */
    clist = &ice->clist;
    clist->timer.id = PJ_FALSE;
    td = PJ_POOL_ZALLOC_T(ice->pool, timer_data);
    td->ice = ice;
    td->clist = clist;
    clist->timer.user_data = (void*)td;
    clist->timer.cb = &periodic_timer;

    ice->clist.count = 0;
    ice->lcand_paired = ice->rcand_paired = 0;

    /* Build checklist only if both sides have candidates already */
    if (ice->lcand_cnt > 0 && rem_cand_cnt > 0) {
        status = add_rcand_and_update_checklist(ice, rem_cand_cnt, rem_cand,
                                                !ice->is_trickling);
        if (status != PJ_SUCCESS) {
            pj_grp_lock_release(ice->grp_lock);
            return status;
        }

        /* Log checklist */
        dump_checklist("Checklist created:", ice, clist);
    }

    pj_grp_lock_release(ice->grp_lock);

    return PJ_SUCCESS;
}


/* Update checklist by pairing local candidates with remote candidates */
PJ_DEF(pj_status_t) pj_ice_sess_update_check_list(
                              pj_ice_sess *ice,
                              const pj_str_t *rem_ufrag,
                              const pj_str_t *rem_passwd,
                              unsigned rem_cand_cnt,
                              const pj_ice_sess_cand rem_cand[],
                              pj_bool_t trickle_done)
{
    pj_status_t status = PJ_SUCCESS;

    PJ_ASSERT_RETURN(ice && ((rem_cand_cnt==0) ||
                             (rem_ufrag && rem_passwd && rem_cand)),
                     PJ_EINVAL);

    pj_grp_lock_acquire(ice->grp_lock);

    /* Ignore if remote ufrag has not known yet */
    if (ice->tx_ufrag.slen == 0) {
        LOG5((ice->obj_name,
              "Cannot update ICE checklist when remote ufrag is unknown"));
        pj_grp_lock_release(ice->grp_lock);
        return PJ_EINVALIDOP;
    }

    /* Ignore if trickle has been stopped (e.g: received end-of-candidate) */
    if (!ice->is_trickling && rem_cand_cnt) {
        LOG5((ice->obj_name,
              "Ignored remote candidate update as ICE trickling has ended"));
        pj_grp_lock_release(ice->grp_lock);
        return PJ_SUCCESS;
    }

    /* Verify remote ufrag & passwd, if remote candidate specified */
    if (rem_cand_cnt && (pj_strcmp(&ice->tx_ufrag, rem_ufrag) ||
                         pj_strcmp(&ice->tx_pass, rem_passwd)))
    {
        LOG5((ice->obj_name, "Ignored remote candidate update due to remote "
                             "ufrag/pwd mismatch"));
        rem_cand_cnt = 0;
    }

    if (status == PJ_SUCCESS) {
        status = add_rcand_and_update_checklist(ice, rem_cand_cnt, rem_cand,
                                                trickle_done);
    }

    /* Log checklist */
    if (status == PJ_SUCCESS)
        dump_checklist("Checklist updated:", ice, &ice->clist);

    if (status == PJ_SUCCESS && trickle_done && ice->is_trickling) {
        LOG5((ice->obj_name, "Remote signalled end-of-candidates "
                             "and local candidates gathering completed, "
                             "will ignore any candidate update"));
        ice->is_trickling = PJ_FALSE;
        if (!ice->is_complete &&
            ice->clist.state == PJ_ICE_SESS_CHECKLIST_ST_RUNNING)
        {
            check_ice_complete(ice);
        }
    }

    pj_grp_lock_release(ice->grp_lock);

    return status;
}

static pj_status_t send_connectivity_check(pj_ice_sess *ice,
					   pj_ice_sess_checklist *clist,
					   unsigned check_id,
					   pj_bool_t nominate,
					   pj_ice_msg_data *msg_data)
{
    pj_ice_sess_check      *check;
    const pj_ice_sess_cand *lcand;
    const pj_ice_sess_cand *rcand;
    pj_ice_sess_comp       *comp;

    check = &clist->checks[check_id];
    lcand = check->lcand;
    rcand = check->rcand;
    comp  = find_comp(ice, lcand->comp_id);
    msg_data->tcp_id = check->tcp_id;

    /* Note that USERNAME and MESSAGE-INTEGRITY will be added by the
     * STUN session.
     */

    return pj_stun_session_send_msg(comp->stun_sess, msg_data, PJ_FALSE,
                                    lcand->transport == PJ_CAND_UDP,
                                    &rcand->addr,
                                    pj_sockaddr_get_len(&rcand->addr),
                                    check->tdata);
}

static pj_status_t begin_check(pj_ice_sess *ice,
                               pj_ice_sess_checklist *clist,
                               unsigned check_id,
                               pj_bool_t nominate,
                               pj_bool_t triggered)
{
    pj_ice_sess_comp *comp;
    pj_ice_msg_data *msg_data;
    pj_ice_sess_check *check;
    const pj_ice_sess_cand *lcand;
    pj_uint32_t prio;
    pj_status_t status;

    check = &clist->checks[check_id];
    lcand = check->lcand;
    comp = find_comp(ice, lcand->comp_id);

    LOG5((ice->obj_name,
         "Sending connectivity check for check %s",
         dump_check(ice->tmp.txt, sizeof(ice->tmp.txt), clist, check)));
    pj_log_push_indent();

    if (check->tdata) {
        pj_stun_session_cancel_req(comp->stun_sess, check->tdata,
                                   PJ_FALSE, 0);
        check->tdata = NULL;
    }
    check->nominating = PJ_FALSE;

    /* Create request */
    status = pj_stun_session_create_req(comp->stun_sess,
                                        PJ_STUN_BINDING_REQUEST, PJ_STUN_MAGIC,
                                        NULL, &check->tdata);
    if (status != PJ_SUCCESS) {
        pjnath_perror(ice->obj_name, "Error creating STUN request", status);
        pj_log_pop_indent();
        return status;
    }

    /* Attach data to be retrieved later when STUN request transaction
     * completes and on_stun_request_complete() callback is called.
     */
    if (lcand->transport == PJ_CAND_TCP_ACTIVE) {
        tcp_request *req = PJ_POOL_ZALLOC_T(check->tdata->pool, tcp_request);
        msg_data = &req->msg;
    } else if (lcand->transport == PJ_CAND_UDP) {
        udp_request *req = PJ_POOL_ZALLOC_T(check->tdata->pool, udp_request);
        req->reciprocated = triggered;
        msg_data = &req->msg;
    } else {
        msg_data = PJ_POOL_ZALLOC_T(check->tdata->pool, pj_ice_msg_data);
    }
    msg_data->transport_id = lcand->transport_id;
    msg_data->has_req_data = PJ_TRUE;
    msg_data->data.req.ice = ice;
    msg_data->data.req.clist = clist;
    msg_data->data.req.ckid = check_id;
    msg_data->data.req.lcand = check->lcand;
    msg_data->data.req.rcand = check->rcand;
    check->tdata->token = msg_data;

    /* Add PRIORITY */
#if PJNATH_ICE_PRIO_STD
    prio = CALC_CAND_PRIO(ice, PJ_ICE_CAND_TYPE_PRFLX, 65535 - lcand->id,
                          lcand->comp_id);
#else
    prio = CALC_CAND_PRIO(ice, PJ_ICE_CAND_TYPE_PRFLX,
                          ((1 << PJ_ICE_LOCAL_PREF_BITS) - 1) - lcand->id,
                          lcand->comp_id);
#endif
    pj_stun_msg_add_uint_attr(check->tdata->pool, check->tdata->msg,
                              PJ_STUN_ATTR_PRIORITY, prio);

    /* Add USE-CANDIDATE and set this check to nominated.
     * Also add ICE-CONTROLLING or ICE-CONTROLLED
     */
    if (ice->role == PJ_ICE_SESS_ROLE_CONTROLLING) {
        if (nominate) {
            pj_stun_msg_add_empty_attr(check->tdata->pool, check->tdata->msg,
                                       PJ_STUN_ATTR_USE_CANDIDATE);
            check->nominated = PJ_TRUE;
        }

        pj_stun_msg_add_uint64_attr(check->tdata->pool, check->tdata->msg,
                                    PJ_STUN_ATTR_ICE_CONTROLLING,
                                    &ice->tie_breaker);

    } else {

        pj_stun_msg_add_uint64_attr(check->tdata->pool, check->tdata->msg,
                        PJ_STUN_ATTR_ICE_CONTROLLED,
                        &ice->tie_breaker);
    }

#if PJ_HAS_TCP
    switch (lcand->transport) {
    case PJ_CAND_TCP_ACTIVE:
        {
            pj_bool_t retry = check->state ==
                              PJ_ICE_SESS_CHECK_STATE_NEEDS_RETRY;
            pj_time_val delay = {0, PJ_ICE_TCP_CONNECTION_TIMEOUT};
            tcp_request *req = (tcp_request*)msg_data;
            pj_status_t timer_status;

            status = pj_gettickcount(&req->deadline);
            if (status != PJ_SUCCESS)
                break;
            pj_time_val_normalize(&delay);
            PJ_TIME_VAL_ADD(req->deadline, delay);
            /* Reusing a connection may complete the operation inline. */
            check_set_state(ice, check, PJ_ICE_SESS_CHECK_STATE_PENDING,
                            PJ_EPENDING);
            status = retry ? (*ice->cb.reconnect_tcp_connection)(ice, check_id)
                           : (*ice->cb.wait_tcp_connection)(ice, check_id);
            if (check->state != PJ_ICE_SESS_CHECK_STATE_PENDING) {
                pj_log_pop_indent();
                return PJ_SUCCESS;
            }
            /* A later attempt must not push back the first deadline. */
            if (status != PJ_EPENDING ||
                pj_timer_entry_running(&ice->timer_connect))
            {
                break;
            }
            timer_status = schedule_tcp_connect_timeout(ice, &req->deadline);
            if (timer_status != PJ_SUCCESS) {
                fail_waiting_check(ice, check_id, timer_status);
                status = timer_status;
            }
        }
        break;
    case PJ_CAND_TCP_PASSIVE:
    case PJ_CAND_TCP_SO:
    case PJ_CAND_UDP:
    default:
		status = send_connectivity_check(ice, clist, check_id, nominate, msg_data);
        break;
    }
#else
    status = send_connectivity_check(ice, clist, check_id, nominate, msg_data);
#endif

    if (status == PJ_SUCCESS) {
	check_set_state(ice, check, PJ_ICE_SESS_CHECK_STATE_IN_PROGRESS,
			status);
    } else if (status == PJ_EPENDING) {
	check_set_state(ice, check, PJ_ICE_SESS_CHECK_STATE_PENDING, status);
    } else {
        if (lcand->transport == PJ_CAND_TCP_ACTIVE && check->tdata)
            pj_stun_msg_destroy_tdata(comp->stun_sess, check->tdata);
	check->tdata = NULL;
	pjnath_perror(ice->obj_name, "Error sending STUN request (perform check)", status);
    }
    pj_log_pop_indent();
    return status;
}

/* A triggered check may be the only one on a passive checklist. There
 * need not be another pacing tick to notice a synchronous send error.
 */
static void perform_check(pj_ice_sess *ice, pj_ice_sess_checklist *clist,
                          unsigned id, pj_bool_t nominate, pj_bool_t triggered)
{
    pj_status_t status = begin_check(ice, clist, id, nominate, triggered);

    if (status != PJ_SUCCESS && status != PJ_EPENDING) {
        pj_ice_sess_check *check = &clist->checks[id];
        check_set_state(ice, check, PJ_ICE_SESS_CHECK_STATE_FAILED, status);
        on_check_complete(ice, check);
    }
}

#if PJ_HAS_TCP
/* A retry outlives its STUN request. Key the deadline by the two stable
 * candidates, not the position of the check in the sorted list.
 */
static pj_time_val *tcp_retry_time(timer_data *td,
                                   const pj_ice_sess_check *check)
{
    const pj_ice_sess_cand *key[2];
    pj_time_val *time;
    pj_uint32_t hash = 0;

    if (!td->retry_times) {
        td->retry_times = pj_hash_create(td->ice->pool, 16);
        if (!td->retry_times)
            return NULL;
    }
    key[0] = check->lcand;
    key[1] = check->rcand;
    time = (pj_time_val*)pj_hash_get(td->retry_times, key, sizeof(key),
                                     &hash);
    if (!time) {
        time = PJ_POOL_ZALLOC_T(td->ice->pool, pj_time_val);
        if (time)
            pj_hash_set(td->ice->pool, td->retry_times, key, sizeof(key),
                        hash, time);
    }
    return time;
}
#endif

/* Start periodic check for the specified checklist.
 * This callback is called by timer on every Ta
 */
static pj_status_t start_periodic_check(pj_timer_heap_t *th,
                                        pj_timer_entry *te)
{
    timer_data *td;
    pj_ice_sess *ice;
    pj_ice_sess_checklist *clist;
    pj_ice_sess_check *check = NULL, *retry = NULL, *frozen = NULL;
    pj_bool_t regular_nom, delayed = PJ_FALSE;
    pj_time_val timeout = {0, 0};
    pj_status_t status = PJ_SUCCESS;
    unsigned i;
#if PJ_HAS_TCP
    pj_time_val now = {0, 0};
#endif

    td = (struct timer_data*) te->user_data;
    ice = td->ice;
    clist = td->clist;

    pj_grp_lock_acquire(ice->grp_lock);

    if (ice->is_destroying || ice->is_complete) {
        pj_grp_lock_release(ice->grp_lock);
        return PJ_SUCCESS;
    }

    /* Set timer ID to FALSE first */
    te->id = PJ_FALSE;

    /* Set checklist state to Running */
    clist_set_state(ice, clist, PJ_ICE_SESS_CHECKLIST_ST_RUNNING);

    LOG5((ice->obj_name, "Starting checklist periodic check"));
    pj_log_push_indent();

#if PJ_HAS_TCP
    if (td->retry_times) {
        status = pj_gettickcount(&now);
        if (status != PJ_SUCCESS)
            goto done;
    }
#endif

    /* Priority order: waiting, due retry, frozen. A pacing tick for
     * another pair must not shorten the TURN reconnection delay.
     */
    regular_nom = ice->is_nominating && !ice->opt.aggressive;
    for (i=0; i<clist->count; ++i) {
        pj_ice_sess_check *c = &clist->checks[i];
        if (regular_nom && !c->nominating)
            continue;
        if (c->state == PJ_ICE_SESS_CHECK_STATE_WAITING) {
            check = c;
            break;
        }
#if PJ_HAS_TCP
        if (!retry && c->state == PJ_ICE_SESS_CHECK_STATE_NEEDS_RETRY) {
            const pj_time_val *due = tcp_retry_time(td, c);
            if (!due) {
                status = PJ_ENOMEM;
                goto done;
            }
            if (PJ_TIME_VAL_GTE(now, *due)) {
                retry = c;
            } else if (!delayed || PJ_TIME_VAL_LT(*due, timeout)) {
                timeout = *due;
                delayed = PJ_TRUE;
            }
        }
#endif
        if (!regular_nom && !frozen &&
            c->state == PJ_ICE_SESS_CHECK_STATE_FROZEN)
        {
            frozen = c;
        }
    }

    if (!check)
        check = retry ? retry : frozen;
    if (check) {
        perform_check(ice, clist, (unsigned)GET_CHECK_ID(clist, check),
                      ice->is_nominating, PJ_FALSE);
        timeout.sec = 0;
        timeout.msec = PJ_ICE_TA_VAL;
        pj_time_val_normalize(&timeout);
    }
#if PJ_HAS_TCP
    else if (delayed) {
        PJ_TIME_VAL_SUB(timeout, now);
    }
#endif
    if ((check || delayed) && !ice->is_complete &&
        !pj_timer_entry_running(te))
    {
        status = pj_timer_heap_schedule_w_grp_lock(th, te, &timeout,
                                                   PJ_TRUE, ice->grp_lock);
    }

#if PJ_HAS_TCP
done:
#endif
    if (status != PJ_SUCCESS)
        on_ice_complete(ice, status);
    pj_grp_lock_release(ice->grp_lock);
    pj_log_pop_indent();
    return status;
}

/* Start sending connectivity check with USE-CANDIDATE */
static void start_nominated_check(pj_ice_sess *ice)
{
    pj_time_val delay;
    unsigned i;
    pj_status_t status;

    LOG4((ice->obj_name, "Starting nominated check.."));
    pj_log_push_indent();

    pj_assert(ice->is_nominating == PJ_FALSE);

    /* Stop trickling if not yet */
    if (ice->is_trickling) {
        ice->is_trickling = PJ_FALSE;
        LOG5((ice->obj_name, "Trickling stopped as nomination started."));
    }

    /* Stop our timer if it's active */
    if (ice->timer.id == TIMER_START_NOMINATED_CHECK) {
        pj_timer_heap_cancel_if_active(ice->stun_cfg.timer_heap, &ice->timer,
                                       TIMER_NONE);
    }

    /* For each component, set the check state of valid check with
     * highest priority to Waiting (it should have Success state now).
     */
    for (i=0; i<ice->comp_cnt; ++i) {
        unsigned j;
        const pj_ice_sess_check *vc = ice->comp[i].valid_check;

        pj_assert(ice->comp[i].nominated_check == NULL);
        pj_assert(vc->err_code == PJ_SUCCESS);

        /* Find the pair that produced the valid check. Host candidates
         * may share a transport, so match the base address too.
         */
        for (j=0; j<ice->clist.count; ++j) {
            pj_ice_sess_check *c = &ice->clist.checks[j];
            if (c->state == PJ_ICE_SESS_CHECK_STATE_SUCCEEDED &&
                c->rcand == vc->rcand &&
                c->tcp_id == vc->tcp_id &&
                c->lcand->transport == vc->lcand->transport &&
                c->lcand->transport_id == vc->lcand->transport_id &&
                pj_sockaddr_cmp(&c->lcand->base_addr,
                                &vc->lcand->base_addr) == 0)
            {
                pj_assert(c->err_code == PJ_SUCCESS);
                c->state = PJ_ICE_SESS_CHECK_STATE_FROZEN;
                c->nominating = PJ_TRUE;
                check_set_state(ice, c, PJ_ICE_SESS_CHECK_STATE_WAITING, 
                                PJ_SUCCESS);
                break;
            }
        }

        /* Make sure the valid pair is found the checklist */
        pj_assert(j < ice->clist.count);
    }

    /* And (re)start the periodic check */
    pj_timer_heap_cancel_if_active(ice->stun_cfg.timer_heap,
                                   &ice->clist.timer, PJ_FALSE);

    delay.sec = delay.msec = 0;
    status = pj_timer_heap_schedule_w_grp_lock(ice->stun_cfg.timer_heap,
                                               &ice->clist.timer, &delay,
                                               PJ_TRUE,
                                               ice->grp_lock);
    if (status == PJ_SUCCESS) {
        LOG5((ice->obj_name, "Periodic timer rescheduled.."));
    }

    ice->is_nominating = PJ_TRUE;
    pj_log_pop_indent();
}

/* Timer callback to perform periodic check */
static void periodic_timer(pj_timer_heap_t *th,
                           pj_timer_entry *te)
{
    start_periodic_check(th, te);
}


/*
 * Start ICE periodic check. This function will return immediately, and
 * application will be notified about the connectivity check status in
 * #pj_ice_sess_cb callback.
 */
PJ_DEF(pj_status_t) pj_ice_sess_start_check(pj_ice_sess *ice)
{
    pj_ice_sess_checklist *clist;
    pj_ice_rx_check *rcheck;
    unsigned i;
    pj_status_t status = PJ_SUCCESS;

    PJ_ASSERT_RETURN(ice, PJ_EINVAL);

    /* Lock session */
    pj_grp_lock_acquire(ice->grp_lock);

    if (!ice->clist.count && !ice->is_trickling &&
        !has_passive_tcp_pair(ice, 0))
    {
        pj_grp_lock_release(ice->grp_lock);
        return PJ_EINVALIDOP;
    }

    LOG4((ice->obj_name, "Starting ICE check.."));
    pj_log_push_indent();

    /* If we are using aggressive nomination, set the is_nominating state */
    if (ice->opt.aggressive)
        ice->is_nominating = PJ_TRUE;

    /* The agent examines the check list for the first media stream (a
     * media stream is the first media stream when it is described by
     * the first m-line in the SDP offer and answer).  For that media
     * stream, it:
     *
     * -  Groups together all of the pairs with the same foundation,
     *
     * -  For each group, sets the state of the pair with the lowest
     *    component ID to Waiting.  If there is more than one such pair,
     *    the one with the highest priority is used.
     */

    clist = &ice->clist;
    clist_set_state(ice, clist, PJ_ICE_SESS_CHECKLIST_ST_RUNNING);
    for (i=0; i < clist->foundation_cnt; ++i) {
        unsigned k;
        pj_ice_sess_check *chk = NULL;

        for (k=0; k < clist->count; ++k) {
            pj_ice_sess_check *c = &clist->checks[k];
            if (c->foundation_idx != (int)i ||
                c->state != PJ_ICE_SESS_CHECK_STATE_FROZEN)
            {
                continue;
            }

            /* First pair of this foundation */
            if (chk == NULL) {
                chk = c;
                continue;
            }

            /* Found the lowest comp ID so far */
            if (c->lcand->comp_id < chk->lcand->comp_id) {
                chk = c;
                continue;
            }

            /* Found the lowest comp ID and the highest prio so far */
            if (c->lcand->comp_id == chk->lcand->comp_id &&
                pj_cmp_timestamp(&c->prio, &chk->prio) > 0)
            {
                chk = c;
                continue;
            }
        }

        /* Unfreeze */
        if (chk)
            check_set_state(ice, chk, PJ_ICE_SESS_CHECK_STATE_WAITING, 0);
    }

    /* First, perform all pending triggered checks, simultaneously. */
    rcheck = ice->early_check.next;
    while (rcheck != &ice->early_check) {
        LOG4((ice->obj_name,
              "Performing delayed triggerred check for component %d",
              rcheck->comp_id));
        pj_log_push_indent();
        handle_incoming_check(ice, rcheck);
        rcheck = rcheck->next;
        pj_log_pop_indent();
    }
    pj_list_init(&ice->early_check);

    if (!clist->count && !ice->is_trickling) {
        wait_valid_pair_or_fail(ice);
        pj_grp_lock_release(ice->grp_lock);
        pj_log_pop_indent();
        return PJ_SUCCESS;
    }

    /* Start periodic check */
    /* We could start it immediately like below, but lets schedule timer
     * instead to reduce stack usage:
     * return start_periodic_check(ice->stun_cfg.timer_heap, &clist->timer);
     */
    if (!pj_timer_entry_running(&clist->timer)) {
        pj_time_val delay = {0, 0};
        status = pj_timer_heap_schedule_w_grp_lock(ice->stun_cfg.timer_heap,
                                                   &clist->timer, &delay,
                                                   PJ_TRUE, ice->grp_lock);
    }

    /* For trickle ICE, start timer for end-of-candidates indication from
     * remote.
     */
    if (ice->is_trickling && !pj_timer_entry_running(&ice->timer_end_of_cand))
    {
        pj_time_val delay = {PJ_TRICKLE_ICE_END_OF_CAND_TIMEOUT, 0};
        pj_timer_entry_init(&ice->timer_end_of_cand, 0, ice,
                            &end_of_cand_ind_timer);
        status = pj_timer_heap_schedule_w_grp_lock(
                                                ice->stun_cfg.timer_heap,
                                                &ice->timer_end_of_cand,
                                                &delay, PJ_TRUE,
                                                ice->grp_lock);
        if (status != PJ_SUCCESS) {
            LOG4((ice->obj_name,
                  "Failed to schedule end-of-candidate indication timer"));
        }
    }

    pj_grp_lock_release(ice->grp_lock);
    pj_log_pop_indent();
    return status;
}


//////////////////////////////////////////////////////////////////////////////

/* Callback called by STUN session to send the STUN message.
 * STUN session also doesn't have a transport, remember?!
 */
static pj_status_t on_stun_send_msg(pj_stun_session *sess,
                                    void *token,
                                    const void *pkt,
                                    pj_size_t pkt_size,
                                    const pj_sockaddr_t *dst_addr,
                                    unsigned addr_len)
{
    stun_data *sd = (stun_data*) pj_stun_session_get_user_data(sess);
    pj_ice_sess *ice = sd->ice;
    pj_ice_msg_data *msg_data = (pj_ice_msg_data*) token;
    pj_status_t status;

    pj_grp_lock_acquire(ice->grp_lock);

    if (ice->is_destroying) {
        /* Stray retransmit timer that could happen while
         * we're being destroyed */
        pj_grp_lock_release(ice->grp_lock);
        return PJ_EINVALIDOP;
    }

    if (msg_data->tcp_id && ice->cb.on_tx_tcp) {
        status = ice->cb.on_tx_tcp(ice, sd->comp_id, msg_data->transport_id,
                                   msg_data->tcp_id, pkt, pkt_size, PJ_FALSE);
    } else {
        status = ice->cb.on_tx_pkt(ice, sd->comp_id, msg_data->transport_id,
                                   pkt, pkt_size, dst_addr, addr_len, PJ_FALSE);
    }

    pj_grp_lock_release(ice->grp_lock);
    return status;
}

#if PJ_HAS_TCP
static pj_bool_t may_retry_tcp(pj_status_t status)
{
    if (status == PJ_STATUS_FROM_OS(OSERR_ECONNRESET))
        return PJ_TRUE;
#ifdef WSAECONNREFUSED
    return status == PJ_STATUS_FROM_OS(WSAECONNREFUSED);
#else
    return status == PJ_STATUS_FROM_OS(ECONNREFUSED) ||
           status == PJ_STATUS_FROM_OS(EPIPE);
#endif
}

void ice_tcp_event(pj_ice_sess *ice, unsigned comp_id, unsigned transport_id,
                   pj_status_t status, const pj_sockaddr_t *peer,
                   const pj_uint8_t *tsx_id, pj_bool_t reset, unsigned id)
{
    pj_ice_sess_check *check = NULL;
    unsigned i, index = 0;

    PJ_ASSERT_ON_FAIL(ice && peer, return);
    pj_grp_lock_acquire(ice->grp_lock);
    if (ice->is_destroying || ice->is_complete)
        goto done;

    for (i=0; i<ice->clist.count; ++i) {
        pj_ice_sess_check *c = &ice->clist.checks[i];

        if (!c->tdata || c->lcand->transport != PJ_CAND_TCP_ACTIVE ||
            (comp_id && c->lcand->comp_id != comp_id) ||
            c->lcand->transport_id != transport_id ||
            (c->state != PJ_ICE_SESS_CHECK_STATE_PENDING &&
             !(reset && c->state == PJ_ICE_SESS_CHECK_STATE_IN_PROGRESS)) ||
            pj_sockaddr_cmp(peer, &c->rcand->addr) != 0 ||
            (tsx_id && pj_memcmp(tsx_id, c->tdata->msg->hdr.tsx_id,
                                  sizeof(c->tdata->msg->hdr.tsx_id)) != 0))
        {
            continue;
        }
        if (check) {
            LOG4((ice->obj_name, "Ambiguous TCP completion ignored"));
            goto done;
        }
        index = i;
        check = c;
    }
    if (!check)
        goto done;

    if (status == PJ_SUCCESS) {
        pj_ice_msg_data *msg = (pj_ice_msg_data*)check->tdata->token;
        check->tcp_id = id;
        msg->data.req.ckid = index;
        status = send_connectivity_check(ice, &ice->clist, index,
                                         check->nominated, msg);
        if (status == PJ_SUCCESS || status == PJ_EPENDING) {
            check_set_state(ice, check, PJ_ICE_SESS_CHECK_STATE_IN_PROGRESS,
                            status);
            goto done;
        }
        /* send_msg consumes the request on failure. */
    } else {
        pj_ice_sess_comp *comp = find_comp(ice, check->lcand->comp_id);
        pj_stun_session_cancel_req(comp->stun_sess, check->tdata,
                                   PJ_FALSE, 0);
    }
    check->tdata = NULL;

    /* A TURN peer may not have installed its permission yet. */
    if (check->rcand->type == PJ_ICE_CAND_TYPE_RELAYED &&
        ice->cb.reconnect_tcp_connection &&
        may_retry_tcp(status) &&
        check->reconnect_count < PJ_ICE_TCP_MAX_RECONNECTION_COUNT)
    {
        timer_data *td = (timer_data*)ice->clist.timer.user_data;
        pj_time_val *due = tcp_retry_time(td, check);
        pj_time_val delay = {0, PJ_ICE_TCP_RECONNECTION_DELAY};
        pj_status_t rc = due ? pj_gettickcount(due) : PJ_ENOMEM;

        if (rc != PJ_SUCCESS) {
            on_ice_complete(ice, rc);
            goto done;
        }
        pj_time_val_normalize(&delay);
        PJ_TIME_VAL_ADD(*due, delay);
        ++check->reconnect_count;
        check->nominating = check->nominated;
        check_set_state(ice, check, PJ_ICE_SESS_CHECK_STATE_NEEDS_RETRY,
                        status);
        if (!pj_timer_entry_running(&ice->clist.timer)) {
            status = pj_timer_heap_schedule_w_grp_lock(
                         ice->stun_cfg.timer_heap, &ice->clist.timer,
                         &delay, PJ_TRUE, ice->grp_lock);
            if (status != PJ_SUCCESS)
                on_ice_complete(ice, status);
        }
    } else {
        check_set_state(ice, check, PJ_ICE_SESS_CHECK_STATE_FAILED, status);
        on_check_complete(ice, check);
    }
done:
    pj_grp_lock_release(ice->grp_lock);
}

void ice_sess_on_peer_connection(pj_ice_sess *ice, pj_uint8_t transport_id,
                                 pj_status_t status, pj_sockaddr_t *peer)
{
    ice_tcp_event(ice, 0, transport_id, status, peer, NULL, PJ_FALSE, 0);
}

void ice_sess_on_peer_reset_connection(pj_ice_sess *ice,
                                       pj_uint8_t transport_id,
                                       pj_sockaddr_t *peer)
{
    ice_tcp_event(ice, 0, transport_id, PJ_STATUS_FROM_OS(OSERR_ECONNRESET),
                  peer, NULL, PJ_TRUE, 0);
}
#endif

static unsigned find_check_by_request(const pj_ice_sess_checklist *clist,
                                      unsigned index,
                                      const pj_stun_tx_data *request)
{
    if (index >= clist->count || clist->checks[index].tdata != request) {
        for (index=0; index<clist->count; ++index) {
            if (clist->checks[index].tdata == request)
                break;
        }
    }
    return index;
}

/* This callback is called when outgoing STUN request completed */
static void on_stun_request_complete(pj_stun_session *stun_sess,
                                     pj_status_t status,
                                     void *token,
                                     pj_stun_tx_data *tdata,
                                     const pj_stun_msg *response,
                                     const pj_sockaddr_t *src_addr,
                                     unsigned src_addr_len)
{
    pj_ice_msg_data *msg_data = (pj_ice_msg_data*) token;
    pj_ice_sess *ice;
    pj_ice_sess_check *check, *new_check;
    pj_ice_sess_cand *lcand;
    pj_ice_sess_checklist *clist;
    pj_stun_xor_mapped_addr_attr *xaddr;
    const pj_sockaddr_t *source_addr = src_addr;
    unsigned i, ckid;

    PJ_UNUSED_ARG(stun_sess);
    PJ_UNUSED_ARG(src_addr_len);

    pj_assert(msg_data->has_req_data);

    ice = msg_data->data.req.ice;
    clist = msg_data->data.req.clist;
    ckid = msg_data->data.req.ckid;

    pj_grp_lock_acquire(ice->grp_lock);

    if (ice->is_destroying) {
        /* Not sure if this is possible but just in case */
        pj_grp_lock_release(ice->grp_lock);
        return;
    }

    /* Verify check (check ID may change as the list is re-sorted) */
    ckid = find_check_by_request(clist, ckid, tdata);
    if (ckid == clist->count) {
        /* The check has been pruned or its request replaced */
        pj_grp_lock_release(ice->grp_lock);
        return;
    }
    check = &clist->checks[ckid];

    if (response && check->tcp_id) {
        stun_data *sd = pj_stun_session_get_user_data(stun_sess);
        if (!sd->input || sd->input->id != check->tcp_id ||
            sd->rx_transport_id != check->lcand->transport_id)
        {
            status = PJNATH_EICEINSRCADDR;
        }
    }

    /* Check if ICE has been completed */
    if (ice->is_complete) {
        check->tdata = NULL;
        PJ_LOG(5, (ice->obj_name,
              "Ignored completed STUN request after ICE nego has been "
              "completed!"));
        pj_grp_lock_release(ice->grp_lock);
        return;
    }

    /* Init lcand to NULL. lcand will be found from the mapped address
     * found in the response.
     */
    lcand = NULL;

    if (status != PJ_SUCCESS) {
        char errmsg[PJ_ERR_MSG_SIZE];

        if (status==PJ_STATUS_FROM_STUN_CODE(PJ_STUN_SC_ROLE_CONFLICT)) {

            /* Role conclict response.
             *
             * 7.1.2.1.  Failure Cases:
             *
             * If the request had contained the ICE-CONTROLLED attribute,
             * the agent MUST switch to the controlling role if it has not
             * already done so.  If the request had contained the
             * ICE-CONTROLLING attribute, the agent MUST switch to the
             * controlled role if it has not already done so.  Once it has
             * switched, the agent MUST immediately retry the request with
             * the ICE-CONTROLLING or ICE-CONTROLLED attribute reflecting
             * its new role.
             */
            pj_ice_sess_role new_role = PJ_ICE_SESS_ROLE_UNKNOWN;
            pj_stun_msg *req = tdata->msg;

            if (pj_stun_msg_find_attr(req, PJ_STUN_ATTR_ICE_CONTROLLING, 0)) {
                new_role = PJ_ICE_SESS_ROLE_CONTROLLED;
            } else if (pj_stun_msg_find_attr(req, PJ_STUN_ATTR_ICE_CONTROLLED,
                                             0)) {
                new_role = PJ_ICE_SESS_ROLE_CONTROLLING;
            } else {
                pj_assert(!"We should have put CONTROLLING/CONTROLLED attr!");
                new_role = PJ_ICE_SESS_ROLE_CONTROLLED;
            }

            if (new_role != ice->role) {
                LOG4((ice->obj_name,
                      "Changing role because of role conflict response"));
                pj_ice_sess_change_role(ice, new_role);
                ckid = find_check_by_request(clist, ckid, tdata);
                pj_assert(ckid < clist->count);
                check = &clist->checks[ckid];
            }

            /* Resend request */
            check->tdata = NULL;
            LOG4((ice->obj_name, "Resending check because of role conflict"));
            pj_log_push_indent();
            check_set_state(ice, check, PJ_ICE_SESS_CHECK_STATE_WAITING, 0);
            perform_check(ice, clist, ckid,
                          check->nominated || ice->is_nominating,
                          check->lcand->transport == PJ_CAND_UDP &&
                          ((const udp_request*)token)->reciprocated);
            pj_log_pop_indent();
            pj_grp_lock_release(ice->grp_lock);
            return;
        }

        check->tdata = NULL;
        pj_strerror(status, errmsg, sizeof(errmsg));
        LOG4((ice->obj_name,
             "Check %s%s: connectivity check FAILED: %s",
             dump_check(ice->tmp.txt, sizeof(ice->tmp.txt),
                        &ice->clist, check),
             (check->nominated ? " (nominated)" : " (not nominated)"),
             errmsg));
        pj_log_push_indent();
        check_set_state(ice, check, PJ_ICE_SESS_CHECK_STATE_FAILED, status);
        on_check_complete(ice, check);
        pj_log_pop_indent();
        pj_grp_lock_release(ice->grp_lock);
        return;
    }

    check->tdata = NULL;


    /* 7.1.2.1.  Failure Cases
     *
     * The agent MUST check that the source IP address and port of the
     * response equals the destination IP address and port that the Binding
     * Request was sent to, and that the destination IP address and port of
     * the response match the source IP address and port that the Binding
     * Request was sent from.
     */
    if (check->rcand->addr.addr.sa_family == pj_AF_INET() &&
        ((pj_sockaddr *)src_addr)->addr.sa_family == pj_AF_INET6())
    {
        /* If the address family is different, we need to check
         * whether the two addresses are equivalent (i.e. the IPv6
         * is synthesized from IPv4).
         */
        pj_sockaddr synth_addr;

        status = pj_sockaddr_synthesize(pj_AF_INET6(), &synth_addr,
                                        &check->rcand->addr);
        if (status == PJ_SUCCESS &&
            pj_sockaddr_cmp(&synth_addr, src_addr) == 0)
        {
            source_addr = &check->rcand->addr;
        }
    }

    if (pj_sockaddr_cmp(&check->rcand->addr, source_addr) != 0) {
        status = PJNATH_EICEINSRCADDR;
        LOG4((ice->obj_name,
             "Check %s%s: connectivity check FAILED: source address mismatch",
             dump_check(ice->tmp.txt, sizeof(ice->tmp.txt),
                        &ice->clist, check),
             (check->nominated ? " (nominated)" : " (not nominated)")));
        pj_log_push_indent();
        check_set_state(ice, check, PJ_ICE_SESS_CHECK_STATE_FAILED, status);
        on_check_complete(ice, check);
        pj_log_pop_indent();
        pj_grp_lock_release(ice->grp_lock);
        return;
    }

    /* 7.1.2.2.  Success Cases
     *
     * A check is considered to be a success if all of the following are
     * true:
     *
     * o  the STUN transaction generated a success response
     *
     * o  the source IP address and port of the response equals the
     *    destination IP address and port that the Binding Request was sent
     *    to
     *
     * o  the destination IP address and port of the response match the
     *    source IP address and port that the Binding Request was sent from
     */


    LOG4((ice->obj_name,
         "Check %s%s: connectivity check SUCCESS",
         dump_check(ice->tmp.txt, sizeof(ice->tmp.txt),
                    &ice->clist, check),
         (check->nominated ? " (nominated)" : " (not nominated)")));

    check->rcand->checked = PJ_TRUE;

    /* Get the STUN XOR-MAPPED-ADDRESS attribute. */
    xaddr = (pj_stun_xor_mapped_addr_attr*)
            pj_stun_msg_find_attr(response, PJ_STUN_ATTR_XOR_MAPPED_ADDR,0);
    if (!xaddr) {
        check_set_state(ice, check, PJ_ICE_SESS_CHECK_STATE_FAILED,
                        PJNATH_ESTUNNOMAPPEDADDR);
        on_check_complete(ice, check);
        pj_grp_lock_release(ice->grp_lock);
        return;
    }

    /* Find local candidate that matches the XOR-MAPPED-ADDRESS */
    pj_assert(lcand == NULL);
    for (i=0; i<ice->lcand_cnt; ++i) {
        /* Ticket #1891: apply additional check as there may be a shared
         * mapped address for different base/local addresses.
         */
        if (ice->lcand[i].comp_id == check->lcand->comp_id &&
            ice->lcand[i].transport == check->lcand->transport &&
            ice->lcand[i].transport_id == check->lcand->transport_id &&
            pj_sockaddr_cmp(&xaddr->sockaddr, &ice->lcand[i].addr) == 0 &&
            pj_sockaddr_cmp(&check->lcand->base_addr,
                            &ice->lcand[i].base_addr) == 0)
        {
            /* Match */
            lcand = &ice->lcand[i];

#if 0
            // The following code tries to verify if the STUN request belongs
            // to the correct ICE check (so if it doesn't, it will set current
            // ICE check state to FAILED (why?) and try to find the correct
            // check). However, ICE check verification has been added in
            // the beginning of this function, so the following block should
            // not be needed anymore.

            /* Verify lcand==check->lcand, this may happen when a STUN socket
             * corresponds to multiple host candidates.
             */
            if (lcand != check->lcand) {
                unsigned j;

                pj_log_push_indent();
                LOG4((ice->obj_name,
                     "Check %s%s: local candidate mismatch",
                     dump_check(ice->tmp.txt, sizeof(ice->tmp.txt),
                                &ice->clist, check),
                     (check->nominated ? " (nominated)" : " (not nominated)")));


                /* Local candidate does not belong to this check! Set current
                 * check state to Failed.
                 */
                check_set_state(ice, check, PJ_ICE_SESS_CHECK_STATE_FAILED,
                                PJNATH_ESTUNNOMAPPEDADDR);

                /* Find the matching check */
                for (j = 0; j < clist->count; ++j) {
                    if (clist->checks[j].lcand == lcand &&
                        clist->checks[j].rcand == check->rcand)
                    {
                        check = &clist->checks[j];
                        break;
                    }
                }
                if (j == clist->count) {
                    on_check_complete(ice, check);
                    pj_log_pop_indent();
                    pj_grp_lock_release(ice->grp_lock);
                    return;
                }

                pj_log_pop_indent();
            }
#endif
            break;
        }
    }

    /* 7.1.2.2.1.  Discovering Peer Reflexive Candidates
     * If the transport address returned in XOR-MAPPED-ADDRESS does not match
     * any of the local candidates that the agent knows about, the mapped
     * address represents a new candidate - a peer reflexive candidate.
     */
    if (lcand == NULL) {
        unsigned cand_id = ice->lcand_cnt;
        pj_str_t foundation;

        pj_ice_calc_foundation(ice->pool, &foundation, PJ_ICE_CAND_TYPE_PRFLX,
                               &check->lcand->base_addr);

        /* Still in 7.1.2.2.1.  Discovering Peer Reflexive Candidates
         * Its priority is set equal to the value of the PRIORITY attribute
         * in the Binding Request.
         *
         * I think the priority calculated by add_cand() should be the same
         * as the one calculated in perform_check(), so there's no need to
         * get the priority from the PRIORITY attribute.
         */

        /* Add new peer reflexive candidate */
        status = pj_ice_sess_add_cand(ice, check->lcand->comp_id,
                                      msg_data->transport_id,
                                      PJ_ICE_CAND_TYPE_PRFLX,
#if PJNATH_ICE_PRIO_STD
                                      65535 - (pj_uint16_t)ice->lcand_cnt,
#else
                                      ((1 << PJ_ICE_LOCAL_PREF_BITS) - 1) -
                                      ice->lcand_cnt,
#endif
                                      &foundation,
                                      &xaddr->sockaddr,
                                      &check->lcand->base_addr,
                                      &check->lcand->base_addr,
                                      pj_sockaddr_get_len(&xaddr->sockaddr),
                                      &cand_id, check->lcand->transport);
        // Note: for IPv6, pj_ice_sess_add_cand can return SUCCESS
        // without adding any candidates if the candidate is
        // deprecated (because the ICE MUST NOT fail)
        // In this case, cand_id == ice->lcand_cnt will be true.
        if (status != PJ_SUCCESS || cand_id == ice->lcand_cnt) {
            if (cand_id == ice->lcand_cnt) {
                LOG4((ice->obj_name,
                  "Cannot add any candidate, all IPv6 seems deprecated"));
            }
            check_set_state(ice, check, PJ_ICE_SESS_CHECK_STATE_FAILED,
                            status);
            on_check_complete(ice, check);
            pj_grp_lock_release(ice->grp_lock);
            return;
        }

        /* Update local candidate */
        lcand = &ice->lcand[cand_id];
    }

    /* 7.1.2.2.3.  Constructing a Valid Pair
     * Next, the agent constructs a candidate pair whose local candidate
     * equals the mapped address of the response, and whose remote candidate
     * equals the destination address to which the request was sent.
     */

    /* Add pair to valid list, if it's not there, otherwise just update
     * nominated flag
     */
    for (i=0; i<ice->valid_list.count; ++i) {
        if (ice->valid_list.checks[i].lcand == lcand &&
            ice->valid_list.checks[i].rcand == check->rcand)
            break;
    }

    if (i==ice->valid_list.count) {
        if (ice->valid_list.count >= PJ_ICE_MAX_CHECKS) {
            LOG4((ice->obj_name, "Check %s: valid list is full",
                  dump_check(ice->tmp.txt, sizeof(ice->tmp.txt),
                             &ice->clist, check)));
            check_set_state(ice, check, PJ_ICE_SESS_CHECK_STATE_FAILED,
                            PJ_ETOOMANY);
            on_check_complete(ice, check);
            pj_grp_lock_release(ice->grp_lock);
            return;
        }
        new_check = next_check(ice, &ice->valid_list);
        ++ice->valid_list.count;
        new_check->lcand = lcand;
        new_check->rcand = check->rcand;
        new_check->prio = CALC_CHECK_PRIO(ice, lcand, check->rcand);
        new_check->state = PJ_ICE_SESS_CHECK_STATE_SUCCEEDED;
        new_check->nominated = check->nominated;
        new_check->err_code = PJ_SUCCESS;
#if PJ_HAS_TCP
	    new_check->reconnect_count = 0;
#endif
    } else {
        new_check = &ice->valid_list.checks[i];
        ice->valid_list.checks[i].nominated = check->nominated;
    }

    /* Update valid check and nominated check for the component */
    new_check->tcp_id = check->tcp_id;
    update_comp_check(ice, new_check->lcand->comp_id, new_check);

    /* Sort valid_list (must do so after update_comp_check(), otherwise
     * new_check will point to something else (#953)
     */
    sort_checklist(ice, &ice->valid_list);

    /* 7.1.2.2.2.  Updating Pair States
     *
     * The agent sets the state of the pair that generated the check to
     * Succeeded.  The success of this check might also cause the state of
     * other checks to change as well.
     */
    check_set_state(ice, check, PJ_ICE_SESS_CHECK_STATE_SUCCEEDED,
                    PJ_SUCCESS);

    /* Perform 7.1.2.2.2.  Updating Pair States.
     * This may terminate ICE processing.
     */
    if (on_check_complete(ice, check)) {
        /* ICE complete! */
        pj_grp_lock_release(ice->grp_lock);
        return;
    }

    pj_grp_lock_release(ice->grp_lock);
}


/* This callback is called by the STUN session associated with a candidate
 * when it receives incoming request.
 */
static pj_status_t on_stun_rx_request(pj_stun_session *sess,
                                      const pj_uint8_t *pkt,
                                      unsigned pkt_len,
                                      const pj_stun_rx_data *rdata,
                                      void *token,
                                      const pj_sockaddr_t *src_addr,
                                      unsigned src_addr_len)
{
    stun_data *sd;
    const pj_stun_msg *msg = rdata->msg;
    pj_ice_msg_data *msg_data;
    pj_ice_sess *ice;
    pj_stun_priority_attr *prio_attr;
    pj_stun_use_candidate_attr *uc_attr;
    pj_stun_uint64_attr *role_attr;
    pj_stun_tx_data *tdata;
    pj_ice_rx_check *rcheck, tmp_rcheck;
    const pj_sockaddr_t *source_addr = src_addr;
    unsigned source_addr_len = src_addr_len;
    pj_status_t status;

    PJ_UNUSED_ARG(pkt);
    PJ_UNUSED_ARG(pkt_len);

    /* Reject any requests except Binding request */
    if (msg->hdr.type != PJ_STUN_BINDING_REQUEST) {
        pj_stun_session_respond(sess, rdata, PJ_STUN_SC_BAD_REQUEST,
                                NULL, token, PJ_TRUE,
                                src_addr, src_addr_len);
        return PJ_SUCCESS;
    }


    sd = (stun_data*) pj_stun_session_get_user_data(sess);
    ice = sd->ice;

    pj_grp_lock_acquire(ice->grp_lock);

    if (ice->is_destroying) {
        pj_grp_lock_release(ice->grp_lock);
        return PJ_EINVALIDOP;
    }

    /*
     * Note:
     *  Be aware that when STUN request is received, we might not get
     *  SDP answer yet, so we might not have remote candidates and
     *  checklist yet. This case will be handled after we send
     *  a response.
     */

    /* Get PRIORITY attribute */
    prio_attr = (pj_stun_priority_attr*)
                pj_stun_msg_find_attr(msg, PJ_STUN_ATTR_PRIORITY, 0);
    if (prio_attr == NULL) {
        LOG5((ice->obj_name, "Received Binding request with no PRIORITY"));
        pj_grp_lock_release(ice->grp_lock);
        return PJ_SUCCESS;
    }

    /* Get USE-CANDIDATE attribute */
    uc_attr = (pj_stun_use_candidate_attr*)
              pj_stun_msg_find_attr(msg, PJ_STUN_ATTR_USE_CANDIDATE, 0);

    /* Get ICE-CONTROLLING or ICE-CONTROLLED */
    role_attr = (pj_stun_uint64_attr*)
                pj_stun_msg_find_attr(msg, PJ_STUN_ATTR_ICE_CONTROLLING, 0);
    if (role_attr == NULL) {
        role_attr = (pj_stun_uint64_attr*)
                    pj_stun_msg_find_attr(msg, PJ_STUN_ATTR_ICE_CONTROLLED, 0);
    }

    /* Handle the case when request comes before SDP answer is received.
     * We need to put credential in the response, and since we haven't
     * got the SDP answer, copy the username from the request.
     */
    if (ice->tx_ufrag.slen == 0) {
        pj_stun_string_attr *uname_attr;

        uname_attr = (pj_stun_string_attr*)
                     pj_stun_msg_find_attr(msg, PJ_STUN_ATTR_USERNAME, 0);
        pj_assert(uname_attr != NULL);
        pj_strdup(ice->pool, &ice->rx_uname, &uname_attr->value);
    }

    /* 7.2.1.1.  Detecting and Repairing Role Conflicts
     */
    if (ice->role == PJ_ICE_SESS_ROLE_CONTROLLING &&
        role_attr && role_attr->hdr.type == PJ_STUN_ATTR_ICE_CONTROLLING)
    {
        if (pj_cmp_timestamp(&ice->tie_breaker, &role_attr->value) < 0) {
            /* Switch role to controlled */
            LOG4((ice->obj_name,
                  "Changing role because of ICE-CONTROLLING attribute"));
            pj_ice_sess_change_role(ice, PJ_ICE_SESS_ROLE_CONTROLLED);
        } else {
            /* Generate 487 response */
            pj_stun_session_respond(sess, rdata, PJ_STUN_SC_ROLE_CONFLICT,
                                    NULL, token, PJ_TRUE,
                                    src_addr, src_addr_len);
            pj_grp_lock_release(ice->grp_lock);
            return PJ_SUCCESS;
        }

    } else if (ice->role == PJ_ICE_SESS_ROLE_CONTROLLED &&
               role_attr && role_attr->hdr.type == PJ_STUN_ATTR_ICE_CONTROLLED)
    {
        if (pj_cmp_timestamp(&ice->tie_breaker, &role_attr->value) < 0) {
            /* Generate 487 response */
            pj_stun_session_respond(sess, rdata, PJ_STUN_SC_ROLE_CONFLICT,
                                    NULL, token, PJ_TRUE,
                                    src_addr, src_addr_len);
            pj_grp_lock_release(ice->grp_lock);
            return PJ_SUCCESS;
        } else {
            /* Switch role to controlled */
            LOG4((ice->obj_name,
                  "Changing role because of ICE-CONTROLLED attribute"));
            pj_ice_sess_change_role(ice, PJ_ICE_SESS_ROLE_CONTROLLING);
        }
    }

    /*
     * First send response to this request
     */
    status = pj_stun_session_create_res(sess, rdata, 0, NULL, &tdata);
    if (status != PJ_SUCCESS) {
        pj_grp_lock_release(ice->grp_lock);
        return status;
    }

    if (((pj_sockaddr *)src_addr)->addr.sa_family == pj_AF_INET6()) {
        unsigned i;
        unsigned transport_id = ((pj_ice_msg_data*)token)->transport_id;
        pj_ice_sess_cand *lcand = NULL;

        for (i = 0; i < ice->clist.count; ++i) {
            pj_ice_sess_check *c = &ice->clist.checks[i];
            if (c->lcand->comp_id == sd->comp_id &&
                c->lcand->transport_id == transport_id)
            {
                lcand = c->lcand;
                break;
            }
        }

        if (lcand != NULL && lcand->addr.addr.sa_family == pj_AF_INET()) {
            /* We are behind NAT64, so src_addr is a synthesized IPv6
             * address. Instead of putting this synth IPv6 address as
             * the XOR-MAPPED-ADDRESS, we need to find its original
             * IPv4 address.
             */
            for (i = 0; i < ice->rcand_cnt; ++i) {
                pj_sockaddr synth_addr;

                if (ice->rcand[i].addr.addr.sa_family != pj_AF_INET())
                    continue;

                status = pj_sockaddr_synthesize(pj_AF_INET6(), &synth_addr,
                                                &ice->rcand[i].addr);
                if (status == PJ_SUCCESS &&
                    pj_sockaddr_cmp(src_addr, &synth_addr) == 0)
                {
                    /* We find the original IPv4 address. */
                    source_addr = &ice->rcand[i].addr;
                    source_addr_len = pj_sockaddr_get_len(source_addr);
                    break;
                }
            }
        }
    }


    /* Add XOR-MAPPED-ADDRESS attribute */
    status = pj_stun_msg_add_sockaddr_attr(tdata->pool, tdata->msg,
                                           PJ_STUN_ATTR_XOR_MAPPED_ADDR,
                                           PJ_TRUE, source_addr,
                                           source_addr_len);

    /* Create a msg_data to be associated with this response */
    msg_data = PJ_POOL_ZALLOC_T(tdata->pool, pj_ice_msg_data);
    msg_data->transport_id = ((pj_ice_msg_data*)token)->transport_id;
    msg_data->tcp_id = sd->input ? sd->input->id : 0;
    msg_data->has_req_data = PJ_FALSE;

    /* Send the response */
    status = pj_stun_session_send_msg(sess, msg_data, PJ_TRUE, pj_stun_session_tp_type(sess) == PJ_STUN_TP_UDP,
                                      src_addr, src_addr_len, tdata);

	if (status == PJ_EBUSY) {
		PJ_LOG(5, (ice->obj_name, "on_stun_rx_request, PJ_EBUSY"));
	}

    /*
     * Handling early check.
     *
     * It's possible that we receive this request before we receive SDP
     * answer. In this case, we can't perform trigger check since we
     * don't have checklist yet, so just save this check in a pending
     * triggered check array to be acted upon later.
     */
    if (ice->tx_ufrag.slen == 0) {
        rcheck = PJ_POOL_ZALLOC_T(ice->pool, pj_ice_rx_check);
    } else {
        rcheck = &tmp_rcheck;
    }

    /* Init rcheck */
    rcheck->comp_id = sd->comp_id;
    rcheck->transport_id = ((pj_ice_msg_data*)token)->transport_id;
    rcheck->tcp_id = sd->input ? sd->input->id : 0;
    if (sd->input) {
        rcheck->tcp_base = sd->input->base;
        rcheck->tcp_type = sd->input->type;
    }
    rcheck->src_addr_len = source_addr_len;
    pj_sockaddr_cp(&rcheck->src_addr, source_addr);
    rcheck->use_candidate = (uc_attr != NULL);
    rcheck->priority = prio_attr->value;
    rcheck->role_attr = role_attr;

    if (ice->tx_ufrag.slen == 0) {
        /* We don't have answer yet, so keep this request for later */
        LOG4((ice->obj_name, "Received an early check for comp %d",
              rcheck->comp_id));
        pj_list_push_back(&ice->early_check, rcheck);
    } else {
        /* Handle this check */
        handle_incoming_check(ice, rcheck);
    }

    pj_grp_lock_release(ice->grp_lock);
    return PJ_SUCCESS;
}


/* Handle incoming Binding request and perform triggered check.
 * This function may be called by on_stun_rx_request(), or when
 * SDP answer is received and we have received early checks.
 */
static void handle_incoming_check(pj_ice_sess *ice,
                                  const pj_ice_rx_check *rcheck)
{
    pj_ice_sess_comp *comp;
    pj_ice_sess_cand *lcand = NULL;
    pj_ice_sess_cand *rcand = NULL;
    unsigned i;

    /* Check if ICE has been completed */
    if (ice->is_complete) {
        PJ_LOG(5, (ice->obj_name,
              "Ignored incoming check after ICE nego has been completed!"));
        return;
    }

    comp = find_comp(ice, rcheck->comp_id);

    /* The checklist may still be empty during trickle ICE. A new
     * incoming TCP connection belongs to the passive listener.
     */
    for (i=0; i<ice->lcand_cnt; ++i) {
        pj_ice_sess_cand *c = &ice->lcand[i];
        if (c->comp_id != rcheck->comp_id ||
            c->transport_id != rcheck->transport_id ||
            (rcheck->tcp_id &&
             (c->transport != rcheck->tcp_type ||
              pj_sockaddr_cmp(&c->base_addr, &rcheck->tcp_base) != 0)))
        {
            continue;
        }
        if (!lcand ||
            (c->transport == PJ_CAND_TCP_PASSIVE &&
             lcand->transport != PJ_CAND_TCP_PASSIVE) ||
            (c->transport == lcand->transport && c->prio > lcand->prio))
        {
            lcand = c;
        }
    }
    if (!lcand) {
        LOG4((ice->obj_name,
              "Received Binding request but no local candidate is found!"));
        return;
    }

    /* Active and passive candidates can share a TCP transport. Prefer
     * the existing path over a higher-priority PRFLX learned on it.
     */
    if (lcand->transport != PJ_CAND_UDP) {
        for (i=0; i<ice->clist.count; ++i) {
            pj_ice_sess_check *c = &ice->clist.checks[i];
            if (c->lcand->comp_id == rcheck->comp_id &&
                c->lcand->transport_id == rcheck->transport_id &&
                c->tcp_id == rcheck->tcp_id &&
                (c->state == PJ_ICE_SESS_CHECK_STATE_IN_PROGRESS ||
                 c->state == PJ_ICE_SESS_CHECK_STATE_SUCCEEDED ||
                 c->nominating) &&
                pj_sockaddr_cmp(&c->rcand->addr, &rcheck->src_addr) == 0)
            {
                lcand = c->lcand;
                rcand = c->rcand;
                break;
            }
        }
    }

    /* Find remote candidate based on the source transport address of
     * the request.
     */
    for (i=0; !rcand && i<ice->rcand_cnt; ++i) {
        if (ice->rcand[i].comp_id == rcheck->comp_id &&
            ice->rcand[i].transport == peer_transport(lcand->transport) &&
            pj_sockaddr_cmp(&rcheck->src_addr, &ice->rcand[i].addr)==0)
        {
            rcand = &ice->rcand[i];
        }
    }

    /* 7.2.1.3.  Learning Peer Reflexive Candidates
     * If the source transport address of the request does not match any
     * existing remote candidates, it represents a new peer reflexive remote
     * candidate.
     */
    if (!rcand) {
        char raddr[PJ_INET6_ADDRSTRLEN];
        void *p;

        if (ice->rcand_cnt >= PJ_ICE_MAX_CAND) {
            LOG4((ice->obj_name,
                  "Unable to add new peer reflexive candidate: too many "
                  "candidates already (%d)", PJ_ICE_MAX_CAND));
            return;
        }

        rcand = &ice->rcand[ice->rcand_cnt++];
        rcand->comp_id = (pj_uint8_t)rcheck->comp_id;
        rcand->type = PJ_ICE_CAND_TYPE_PRFLX;
        rcand->transport = peer_transport(lcand->transport);
        rcand->prio = rcheck->priority;
        pj_sockaddr_cp(&rcand->addr, &rcheck->src_addr);

        /* Foundation is random, unique from other foundation */
        rcand->foundation.ptr = p = (char*) pj_pool_alloc(ice->pool, 36);
        rcand->foundation.slen = pj_ansi_snprintf(rcand->foundation.ptr, 36,
                                                  "f%p", p);

        LOG4((ice->obj_name,
              "Added new remote candidate from the request: %s:%d",
              pj_sockaddr_print(&rcand->addr, raddr, sizeof(raddr), 2),
              pj_sockaddr_get_port(&rcand->addr)));
    }

    /*
     * Create candidate pair for this request.
     */

    /*
     * 7.2.1.4.  Triggered Checks
     *
     * Now that we have local and remote candidate, check if we already
     * have this pair in our checklist.
     */
    for (i=0; i<ice->clist.count; ++i) {
        pj_ice_sess_check *c = &ice->clist.checks[i];
        if (c->lcand == lcand && c->rcand == rcand &&
            c->tcp_id == rcheck->tcp_id)
            break;
    }

    /* If the pair is already on the check list:
     * - If the state of that pair is Waiting or Frozen, its state is
     *   changed to In-Progress and a check for that pair is performed
     *   immediately.  This is called a triggered check.
     *
     * - If the state of that pair is In-Progress, the agent SHOULD
     *   generate an immediate retransmit of the Binding Request for the
     *   check in progress.  This is to facilitate rapid completion of
     *   ICE when both agents are behind NAT.
     *
     * - If the state of that pair is Failed or Succeeded, no triggered
     *   check is sent.
     */
    if (i != ice->clist.count) {
        pj_ice_sess_check *c = &ice->clist.checks[i];

        /* If USE-CANDIDATE is present, set nominated flag
         * Note: DO NOT overwrite nominated flag if one is already set.
         */
        c->nominated = ((rcheck->use_candidate) || c->nominated);

        rcand->checked = PJ_TRUE;

        if (c->state == PJ_ICE_SESS_CHECK_STATE_FROZEN ||
            c->state == PJ_ICE_SESS_CHECK_STATE_WAITING)
        {
            /* If we are nominating in regular nomination, don't nominate this
             * triggered check immediately, just wait for its scheduled check.
             */
            if (ice->is_nominating && !ice->opt.aggressive) {
                LOG5((ice->obj_name, "Triggered check for check %d not "
                      "performed because nomination is in progress", i));
            } else {
                /* See if we shall nominate this check */
                pj_bool_t nominate = (c->nominated || ice->is_nominating);

                LOG5((ice->obj_name, "Performing triggered check for "
                      "check %d",i));
                pj_log_push_indent();
                perform_check(ice, &ice->clist, i, nominate, PJ_TRUE);
                pj_log_pop_indent();
            }
        } else if (c->state == PJ_ICE_SESS_CHECK_STATE_IN_PROGRESS &&
                   c->lcand->transport == PJ_CAND_UDP)
        {
            pj_status_t status;
            pj_stun_tx_data *request = c->tdata;

            ((udp_request*)c->tdata->token)->reciprocated = PJ_TRUE;
            /* Should retransmit immediately
             */
            LOG5((ice->obj_name, "Triggered check for check %d not performed "
                  "because it's in progress. Retransmitting", i));
            pj_log_push_indent();
            status = pj_stun_session_retransmit_req(comp->stun_sess, request,
                                                    PJ_FALSE);
            pj_log_pop_indent();
            /* This error cancels the transaction timer, so it cannot
             * deliver a later completion to unblock nomination.
             */
            if (status == PJ_EINVALIDOP && !ice->is_destroying &&
                c->tdata == request)
            {
                pj_stun_session_cancel_req(comp->stun_sess, request,
                                           PJ_TRUE, status);
            }

        } else if (c->state == PJ_ICE_SESS_CHECK_STATE_SUCCEEDED) {
            /* Check complete for this component.
             * Note this may end ICE process.
             */
            pj_bool_t complete;
            unsigned j;

            /* If this check is nominated, scan the valid_list for the
             * same check and update the nominated flag. A controlled
             * agent might have finished the check earlier.
             */
            if (rcheck->use_candidate) {
                for (j=0; j<ice->valid_list.count; ++j) {
                    pj_ice_sess_check *vc = &ice->valid_list.checks[j];
                    if (vc->lcand->transport_id == c->lcand->transport_id &&
                        vc->tcp_id == c->tcp_id &&
                        vc->rcand == c->rcand)
                    {
                        /* Set nominated flag */
                        vc->nominated = PJ_TRUE;

                        /* Update valid check and nominated check for the component */
                        update_comp_check(ice, vc->lcand->comp_id, vc);

                        LOG5((ice->obj_name, "Valid check %s is nominated",
                              dump_check(ice->tmp.txt, sizeof(ice->tmp.txt),
                                         &ice->valid_list, vc)));
                    }
                }
            }

            LOG5((ice->obj_name, "Triggered check for check %d not performed "
                                "because it's completed", i));
            pj_log_push_indent();
            complete = on_check_complete(ice, c);
            pj_log_pop_indent();
            if (complete) {
                return;
            }
        }

    }
    /* If the pair is not already on the check list:
     * - The pair is inserted into the check list based on its priority.
     * - Its state is set to In-Progress
     * - A triggered check for that pair is performed immediately.
     */
    /* Note: only do this if we don't have too many checks in checklist */
    else if (ice->clist.count < PJ_ICE_MAX_CHECKS) {

        pj_ice_sess_check *c = next_check(ice, &ice->clist);
        unsigned check_id = ice->clist.count;

        c->lcand = lcand;
        c->rcand = rcand;
        c->prio = CALC_CHECK_PRIO(ice, lcand, rcand);
        c->state = PJ_ICE_SESS_CHECK_STATE_WAITING;
        c->nominated = rcheck->use_candidate;
        c->tcp_id = rcheck->tcp_id;
        c->err_code = PJ_SUCCESS;
        c->tdata = NULL;
        c->nominating = PJ_FALSE;
        ++ice->clist.count;

        LOG4((ice->obj_name, "New triggered check added: %d", check_id));

        /* If we are nominating in regular nomination, don't nominate this
         * newly found pair.
         */
        if (ice->is_nominating && !ice->opt.aggressive) {
            LOG5((ice->obj_name, "Triggered check for check %d not "
                  "performed because nomination is in progress", check_id));

            /* Just in case the periodic check has been stopped (due to no more
             * pair to check), let's restart it for this pair.
             */
            if (!pj_timer_entry_running(&ice->clist.timer)) {
                pj_time_val delay = {0, 0};
                pj_timer_heap_schedule_w_grp_lock(ice->stun_cfg.timer_heap,
                                                  &ice->clist.timer, &delay,
                                                  PJ_TRUE, ice->grp_lock);
            }
        } else {
            pj_bool_t nominate;
            nominate = (c->nominated || ice->is_nominating);

            pj_log_push_indent();
            perform_check(ice, &ice->clist, check_id, nominate, PJ_TRUE);
            pj_log_pop_indent();
        }

        /* Re-sort the list because of the newly added pair. */
        sort_checklist(ice, &ice->clist);

    } else {
        LOG4((ice->obj_name, "Error: unable to perform triggered check: "
             "TOO MANY CHECKS IN CHECKLIST!"));
    }
}


static pj_status_t on_stun_rx_indication(pj_stun_session *sess,
                                         const pj_uint8_t *pkt,
                                         unsigned pkt_len,
                                         const pj_stun_msg *msg,
                                         void *token,
                                         const pj_sockaddr_t *src_addr,
                                         unsigned src_addr_len)
{
    struct stun_data *sd;

    PJ_UNUSED_ARG(sess);
    PJ_UNUSED_ARG(pkt);
    PJ_UNUSED_ARG(pkt_len);
    PJ_UNUSED_ARG(msg);
    PJ_UNUSED_ARG(token);
    PJ_UNUSED_ARG(src_addr);
    PJ_UNUSED_ARG(src_addr_len);

    sd = (struct stun_data*) pj_stun_session_get_user_data(sess);

    pj_log_push_indent();

    if (msg->hdr.type == PJ_STUN_BINDING_INDICATION) {
        LOG5((sd->ice->obj_name, "Received Binding Indication keep-alive "
              "for component %d", sd->comp_id));
    } else {
        LOG4((sd->ice->obj_name, "Received unexpected %s indication "
              "for component %d", pj_stun_get_method_name(msg->hdr.type),
              sd->comp_id));
    }

    pj_log_pop_indent();

    return PJ_SUCCESS;
}


PJ_DEF(pj_status_t) pj_ice_sess_send_data(pj_ice_sess *ice,
                                          unsigned comp_id,
                                          const void *data,
                                          pj_size_t data_len)
{
    pj_status_t status = PJ_SUCCESS;
    pj_ice_sess_comp *comp;
    pj_ice_sess_cand *cand;
    pj_uint8_t transport_id;
    unsigned tcp_id;
    pj_sockaddr addr;
    pj_grp_lock_t *grp_lock;
    pj_ice_sess_cb cb;

    PJ_ASSERT_RETURN(ice && comp_id, PJ_EINVAL);

    /* It is possible that comp_cnt is less than comp_id, when remote
     * doesn't support all the components that we have.
     */
    if (comp_id > ice->comp_cnt) {
        return PJNATH_EICEINCOMPID;
    }

    pj_grp_lock_acquire(ice->grp_lock);

    if (ice->is_destroying) {
        pj_grp_lock_release(ice->grp_lock);
        return PJ_EINVALIDOP;
    }

    comp = find_comp(ice, comp_id);
    if (comp == NULL) {
        status = PJNATH_EICEINCOMPID;
        pj_grp_lock_release(ice->grp_lock);
        goto on_return;
    }

    if (comp->valid_check == NULL) {
        status = PJNATH_EICEINPROGRESS;
        pj_grp_lock_release(ice->grp_lock);
        goto on_return;
    }

    cand = comp->valid_check->lcand;
    transport_id = cand->transport_id;
    tcp_id = comp->valid_check->tcp_id;
    pj_sockaddr_cp(&addr, &comp->valid_check->rcand->addr);

    /* Release the mutex now to avoid deadlock (see ticket #1451),
     * but add ref first to avoid premature destruction in the cb.
     * The session may be gone after the cb, use only local copies.
     */
    grp_lock = ice->grp_lock;
    cb = ice->cb;
    pj_grp_lock_add_ref(grp_lock);
    pj_grp_lock_release(grp_lock);

    PJ_RACE_ME(5);

    if (tcp_id && cb.on_tx_tcp) {
        status = cb.on_tx_tcp(ice, comp_id, transport_id, tcp_id, data,
                              data_len, PJ_TRUE);
    } else {
        status = cb.on_tx_pkt(ice, comp_id, transport_id, data, data_len,
                              &addr, pj_sockaddr_get_len(&addr), PJ_TRUE);
    }

    pj_grp_lock_dec_ref(grp_lock);

on_return:
    return status;
}


PJ_DEF(pj_status_t) pj_ice_sess_on_rx_pkt(pj_ice_sess *ice,
                                          unsigned comp_id,
                                          unsigned transport_id,
                                          void *pkt,
                                          pj_size_t pkt_size,
                                          const pj_sockaddr_t *src_addr,
                                          int src_addr_len)
{
    return ice_sess_rx_pkt(ice, comp_id, transport_id, pkt, pkt_size,
                           src_addr, src_addr_len, NULL);
}

pj_status_t ice_sess_rx_pkt(pj_ice_sess *ice, unsigned comp_id,
                            unsigned transport_id, void *pkt,
                            pj_size_t pkt_size, const pj_sockaddr_t *src_addr,
                            int src_addr_len, const ice_tcp_input *input)
{
    pj_status_t status = PJ_SUCCESS;
    pj_ice_sess_comp *comp;
    pj_ice_msg_data *msg_data = NULL;
    pj_grp_lock_t *grp_lock;
    pj_ice_sess_cb cb;
    unsigned i;

    PJ_ASSERT_RETURN(ice, PJ_EINVAL);

    pj_grp_lock_acquire(ice->grp_lock);

    if (ice->is_destroying) {
        pj_grp_lock_release(ice->grp_lock);
        return PJ_EINVALIDOP;
    }

    comp = find_comp(ice, comp_id);
    if (comp == NULL) {
        pj_grp_lock_release(ice->grp_lock);
        return PJNATH_EICEINCOMPID;
    }

    /* Find transport */
    for (i=0; i<PJ_ARRAY_SIZE(ice->tp_data); ++i) {
        if (ice->tp_data[i].transport_id == transport_id) {
            msg_data = &ice->tp_data[i];
            break;
        }
    }
    if (msg_data == NULL) {
        pj_assert(!"Invalid transport ID");
        pj_grp_lock_release(ice->grp_lock);
        return PJ_EINVAL;
    }

    /* Don't check fingerprint. We only need to distinguish STUN and non-STUN
     * packets. We don't need to verify the STUN packet too rigorously, that
     * will be done by the user.
     */
    status = pj_stun_msg_check((const pj_uint8_t*)pkt, pkt_size,
                               PJ_STUN_IS_DATAGRAM |
                                 PJ_STUN_NO_FINGERPRINT_CHECK);
    if (status == PJ_SUCCESS) {
        stun_data *sd = pj_stun_session_get_user_data(comp->stun_sess);
        const ice_tcp_input *saved = sd->input;
        unsigned saved_id = sd->rx_transport_id;

        sd->input = input;
        sd->rx_transport_id = transport_id;
        status = pj_stun_session_on_rx_pkt(comp->stun_sess, pkt, pkt_size,
                                           PJ_STUN_IS_DATAGRAM, msg_data,
                                           NULL, src_addr, src_addr_len);
        sd->input = saved;
        sd->rx_transport_id = saved_id;
        if (status != PJ_SUCCESS) {
            pj_strerror(status, ice->tmp.errmsg, sizeof(ice->tmp.errmsg));
            LOG4((ice->obj_name, "Error processing incoming message: %s",
                  ice->tmp.errmsg));
        }
        pj_grp_lock_release(ice->grp_lock);
    } else {
        /* Not a STUN packet. Check the source address while the session
         * is still locked, then call application's callback.
         */
        if (ice->is_complete && comp->valid_check &&
            comp->valid_check->tcp_id && !input)
        {
            pj_grp_lock_release(ice->grp_lock);
            return PJNATH_EICEINSRCADDR;
        }
        if (input && comp->valid_check) {
            const pj_ice_sess_check *selected = comp->valid_check;
            pj_bool_t valid = selected->tcp_id == input->id &&
                              selected->lcand->transport_id == transport_id;
            if (!valid && !ice->is_complete) {
                for (i=0; i<ice->valid_list.count; ++i) {
                    const pj_ice_sess_check *c = &ice->valid_list.checks[i];
                    if (c->tcp_id == input->id &&
                        c->lcand->transport_id == transport_id &&
                        c->lcand->comp_id == comp_id)
                    {
                        valid = PJ_TRUE;
                        break;
                    }
                }
            }
            if (!valid && (ice->is_complete || ice->opt.check_src_addr)) {
                pj_grp_lock_release(ice->grp_lock);
                return PJNATH_EICEINSRCADDR;
            }
        }
        if (ice->opt.check_src_addr) {
            pj_bool_t check_addr = PJ_TRUE;
            pj_sockaddr *raddr = &comp->rcand_check_addr;

            /* A peer can send data after nominating its TCP stream,
             * before we have the answer and can replay its STUN checks.
             */
            if (input && input->id && !ice->is_complete &&
                ice->role == PJ_ICE_SESS_ROLE_CONTROLLED)
            {
                const pj_ice_rx_check *c;
                for (c = ice->early_check.next; c != &ice->early_check;
                     c = c->next)
                {
                    if (c->use_candidate && c->comp_id == comp_id &&
                        c->transport_id == transport_id &&
                        c->tcp_id == input->id &&
                        pj_sockaddr_cmp(src_addr, &c->src_addr) == 0)
                    {
                        check_addr = PJ_FALSE;
                        break;
                    }
                }
            }

            if (check_addr && !pj_sockaddr_has_addr(raddr)) {
                for (i = 0; i < ice->rcand_cnt; ++i) {
                    /* Make sure that the source address is part of the remote
                     * candidate and it is a valid (already checked). 
                     * Note that the candidate will not be set to valid if the 
                     * incoming check is received after the ICE is completed.
                     */
                    if (ice->rcand[i].comp_id == comp_id &&
                        ice->rcand[i].checked &&
                        pj_sockaddr_cmp(src_addr, &ice->rcand[i].addr) == 0)
                    {
                        /* Before ICE completed, it is still allowed to receive 
                         * data from other candidates.
                         */
                        if (ice->is_complete) {
                            pj_time_val now;
                            pj_uint32_t duration;

                            pj_gettimeofday(&now);
                            PJ_TIME_VAL_SUB(now, ice->time_completed);
                            duration = (pj_uint32_t)PJ_TIME_VAL_MSEC(now);

                            if (duration > PJ_ICE_SESS_SET_RADDR_DELAY) {
                                char psrc_addr[PJ_INET6_ADDRSTRLEN] = {0};

                                if (pj_sockaddr_has_addr(src_addr)) {
                                    pj_sockaddr_print(src_addr, psrc_addr, 
                                                      sizeof(psrc_addr), 3);
                                }
                                pj_sockaddr_cp(raddr, src_addr);
                                PJ_LOG(4, (ice->obj_name, "Using %s as valid"
                                    " address for component [%d]",
                                    psrc_addr, comp_id));
                            }
                        }
                        check_addr = PJ_FALSE;
                        break;
                    }
                }
            }
            if (check_addr && pj_sockaddr_cmp(src_addr, raddr) != 0) {
                char paddr[PJ_INET6_ADDRSTRLEN] = {0};

                pj_sockaddr_print(src_addr, paddr, sizeof(paddr), 3);
                PJ_LOG(4, (ice->obj_name, "Ignoring incoming message for "
                         "component [%d] because source addr %s unrecognized "
                         "or unchecked",
                         comp_id, paddr));

                pj_grp_lock_release(ice->grp_lock);

                return PJ_SUCCESS;
            }
        } 

        /* Release the mutex now or otherwise we may get deadlock, but add
         * ref first to avoid race with session destruction. The session
         * may be gone after the cb, use only local copies.
         */
        grp_lock = ice->grp_lock;
        cb = ice->cb;
        pj_grp_lock_add_ref(grp_lock);
        pj_grp_lock_release(grp_lock);

        PJ_RACE_ME(5);

        (*cb.on_rx_data)(ice, comp_id, transport_id, pkt, pkt_size,
                         src_addr, src_addr_len);
        status = PJ_SUCCESS;

        pj_grp_lock_dec_ref(grp_lock);
    }

    return status;
}
