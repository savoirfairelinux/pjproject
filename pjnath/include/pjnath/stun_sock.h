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
#ifndef __PJNATH_STUN_SOCK_H__
#define __PJNATH_STUN_SOCK_H__

/**
 * @file stun_sock.h
 * @brief STUN aware socket transport
 */
#include <pj/activesock.h>
#include <pjnath/stun_config.h>
#include <pjnath/stun_session.h>
#include <pjlib-util/resolver.h>
#include <pjlib-util/srv_resolver.h>
#include <pj/ioqueue.h>
#include <pj/lock.h>
#include <pj/pool.h>
#include <pj/sock.h>
#include <pj/sock_qos.h>


PJ_BEGIN_DECL


/**
 * @addtogroup PJNATH_STUN_SOCK
 * @{
 *
 * The STUN transport provides asynchronous STUN Binding discovery over
 * UDP and TCP. It has the following features:
 *
 *  - API to send and receive UDP datagrams and framed TCP peer packets.
 *    TCP peer connections use RFC 4571: the transport adds a two-byte
 *    network-order payload length on send and removes it on receive.
 *    Applications supply unframed payloads of at most 65535 bytes.
 *    Null frames are ignored. The separate TCP connection to a STUN
 *    server uses native STUN messages, without the peer length prefix.
 *
 *  - multiplex STUN and non-STUN incoming packets and distinguish between
 *    STUN responses that belong to internal requests with application data
 *    (the application data may be STUN packets as well)
 *
 *  - DNS SRV resolution to the STUN server (if wanted), along with fallback
 *    to DNS A resolution if SRV record is not found.
 *
 *  - STUN keep-alive maintenance, and handle changes to the mapped address
 *    (when the NAT binding changes)
 *
 */

/**
 * Opaque type to represent a STUN transport.
 */
typedef struct pj_stun_sock pj_stun_sock;

/**
 * Types of operation being reported in \a on_status() callback of
 * pj_stun_sock_cb. Application may retrieve the string representation
 * of these constants with pj_stun_sock_op_name().
 */
typedef enum pj_stun_sock_op
{
    /**
     * Asynchronous DNS resolution.
     */
    PJ_STUN_SOCK_DNS_OP         = 1,

    /**
     * Initial STUN Binding request.
     */
    PJ_STUN_SOCK_BINDING_OP,

    /**
     * Subsequent STUN Binding request for keeping the binding
     * alive.
     */
    PJ_STUN_SOCK_KEEP_ALIVE_OP,

    /**
     * IP address change notification from the keep-alive operation.
     */
    PJ_STUN_SOCK_MAPPED_ADDR_CHANGE,

    /**
     * STUN session was destroyed.
     */
    PJ_STUN_SESS_DESTROYED,

    /**
     * TCP fails to connect
     */
    PJ_STUN_TCP_CONNECT_ERROR


} pj_stun_sock_op;


/**
 * This structure contains callbacks that will be called by the STUN
 * transport to notify application about various events.
 */
typedef struct pj_stun_sock_cb
{
    /**
     * Notification when incoming packet has been received.
     *
     * @param stun_sock The STUN transport.
     * @param data      The packet.
     * @param data_len  Length of the packet.
     * @param src_addr  The source address of the packet.
     * @param addr_len  The length of the source address.
     *
     * @return          Application should normally return PJ_TRUE to let
     *                  the STUN transport continue its operation. However
     *                  it must return PJ_FALSE if it has destroyed the
     *                  STUN transport in this callback.
     */
    pj_bool_t (*on_rx_data)(pj_stun_sock *stun_sock,
                            void *pkt,
                            unsigned pkt_len,
                            const pj_sockaddr_t *src_addr,
                            unsigned addr_len);

    /**
     * Notifification when asynchronous send operation has completed.
     *
     * @param stun_sock The STUN transport.
     * @param send_key  The send operation key that was given in
     *                  #pj_stun_sock_sendto().
     * @param sent      If value is positive non-zero it indicates the
     *                  number of payload bytes sent, excluding any TCP
     *                  framing. When the value is negative,
     *                  it contains the error code which can be retrieved
     *                  by negating the value (i.e. status=-sent).
     *
     * @return          Application should normally return PJ_TRUE to let
     *                  the STUN transport continue its operation. However
     *                  it must return PJ_FALSE if it has destroyed the
     *                  STUN transport in this callback.
     */
    pj_bool_t (*on_data_sent)(pj_stun_sock *stun_sock,
                              pj_ioqueue_op_key_t *send_key,
                              pj_ssize_t sent);

    /**
     * Notification when the status of the STUN transport has changed. This
     * callback may be called for the following conditions:
     *  - the first time the publicly mapped address has been resolved from
     *    the STUN server, this callback will be called with \a op argument
     *    set to PJ_STUN_SOCK_BINDING_OP \a status  argument set to
     *    PJ_SUCCESS.
     *  - anytime when the transport has detected that the publicly mapped
     *    address has changed, this callback will be called with \a op
     *    argument set to PJ_STUN_SOCK_MAPPED_ADDR_CHANGE and \a status
     *    argument set to PJ_SUCCESS. On this case and the case above,
     *    application will get the resolved public address in the
     *    #pj_stun_sock_info structure.
     *  - a successful keep-alive with no address change is reported
     *    with \a op set to PJ_STUN_SOCK_KEEP_ALIVE_OP.
     *  - for any terminal error (such as STUN time-out, DNS resolution
     *    failure, or keep-alive failure), this callback will be called
     *    with the \a status argument set to non-PJ_SUCCESS.
     *
     * @param stun_sock The STUN transport.
     * @param op        The operation that triggers the callback.
     * @param status    The status.
     *
     * @return          Must return PJ_FALSE if it has destroyed the
     *                  STUN transport in this callback. Application should
     *                  normally destroy the socket and return PJ_FALSE
     *                  upon encountering terminal error, otherwise it
     *                  should return PJ_TRUE to let the STUN socket operation
     *                  continues.
     */
    pj_bool_t   (*on_status)(pj_stun_sock *stun_sock,
                             pj_stun_sock_op op,
                             pj_status_t status);

} pj_stun_sock_cb;


/**
 * This structure contains information about the STUN transport. Application
 * may query this information by calling #pj_stun_sock_get_info().
 */
typedef struct pj_stun_sock_info
{
    /**
     * The bound address of the UDP socket or TCP listener.
     */
    pj_sockaddr     bound_addr;

    /**
     * IP address of the STUN server.
     */
    pj_sockaddr     srv_addr;

    /**
     * The publicly mapped address. It may contain zero address when the
     * mapped address has not been resolved. Application may query whether
     * this field contains valid address with pj_sockaddr_has_addr().
     * For TCP this is the mapping of \a discovery_addr, not the listener.
     */
    pj_sockaddr     mapped_addr;

    /**
     * If connected, the remote address will be stored here.
     */
    pj_sockaddr     outgoing_addr;

    /**
     * Number of interface address aliases. The interface address aliases
     * are list of all interface addresses in this host.
     */
    unsigned        alias_cnt;

    /**
     * Array of interface address aliases.
     */
    pj_sockaddr     aliases[PJ_ICE_ST_MAX_CAND];

    /**
     * The tranport type of the socket
     */
    pj_stun_tp_type conn_type;

    /**
     * Local address of the outgoing TCP connection to the STUN server,
     * including its ephemeral port. Zero before connecting and for UDP.
     * Only the IP address is relevant to an active ICE-TCP candidate,
     * which uses port 9.
     */
    pj_sockaddr     discovery_addr;

} pj_stun_sock_info;


/**
 * This describe the settings to be given to the STUN transport during its
 * creation. Application should initialize this structure by calling
 * #pj_stun_sock_cfg_default().
 */
typedef struct pj_stun_sock_cfg
{
    /**
     * The group lock to be used by the STUN socket. If NULL, the STUN socket
     * will create one internally.
     *
     * Default: NULL
     */
    pj_grp_lock_t *grp_lock;

    /**
     * Packet buffer size.
     *
     * Default value is PJ_STUN_SOCK_PKT_LEN.
     */
    unsigned max_pkt_size;

    /**
     * Specify the number of simultaneous asynchronous read operations to
     * be invoked to the ioqueue. Having more than one read operations will
     * increase performance on multiprocessor systems since the application
     * will be able to process more than one incoming packets simultaneously.
     * Default value is 1.
     */
    unsigned async_cnt;

    /**
     * Specify the interface where the socket should be bound to. If the
     * address is zero, socket will be bound to INADDR_ANY. If the address
     * is non-zero, socket will be bound to this address only, and the
     * transport will have only one address alias (the \a alias_cnt field
     * in #pj_stun_sock_info structure. If the port is set to zero, the
     * socket will bind at any port (chosen by the OS).
     */
    pj_sockaddr bound_addr;

    /**
     * This member holds a list of address mappings (internal/external) that
     * the user (application) provides. These mappings are meant to be used
     * to add server reflexive candidates that are not typically discovered
     * by regular ICE operations. This is the case for mappings obtained
     * through UPNP-IGD/NAT-PMP/PCP requests, or manually configured (port
     * forward).
     */
    struct {
        pj_sockaddr local_addr;
        pj_sockaddr mapped_addr;
        /** PJ_CAND_UDP for UDP, or explicitly PJ_CAND_TCP_ACTIVE or
         * PJ_CAND_TCP_PASSIVE for a TCP transport. */
        int tp_type;
    } user_mapping[PJ_ICE_MAX_COMP];

    /**
     * Holds the actual number of allocated ports. If the feature is used,
     * this value should match the number of components of the ICE session.
     * The feature is disabled if this variable is set to 0.
     * Default value is 0.
     */
    unsigned user_mapping_cnt;

    /**
     * Specify the port range for STUN socket binding, relative to the start
     * port number specified in \a bound_addr. Note that this setting is only
     * applicable when the start port number is non zero.
     *
     * Default value is zero.
     */
    pj_uint16_t port_range;

    /**
     * Specify the STUN keep-alive duration, in seconds. The STUN transport
     * does keep-alive by sending STUN Binding request to the STUN server.
     * If this value is zero, the PJ_STUN_KEEP_ALIVE_SEC value will be used.
     * If the value is negative, it will disable STUN keep-alive.
     */
    int ka_interval;

    /**
     * QoS traffic type to be set on this transport. When application wants
     * to apply QoS tagging to the transport, it's preferable to set this
     * field rather than \a qos_param fields since this is more portable.
     *
     * Default value is PJ_QOS_TYPE_BEST_EFFORT.
     */
    pj_qos_type qos_type;

    /**
     * Set the low level QoS parameters to the transport. This is a lower
     * level operation than setting the \a qos_type field and may not be
     * supported on all platforms.
     *
     * By default all settings in this structure are disabled.
     */
    pj_qos_params qos_params;

    /**
     * Specify if STUN socket should ignore any errors when setting the QoS
     * traffic type/parameters.
     *
     * Default: PJ_TRUE
     */
    pj_bool_t qos_ignore_error;

    /**
     * Specify target value for socket receive buffer size. It will be
     * applied using setsockopt(). When it fails to set the specified size,
     * it will try with lower value until the highest possible is
     * successfully set.
     *
     * Default: 0 (OS default)
     */
    unsigned so_rcvbuf_size;

    /**
     * Specify target value for socket send buffer size. It will be
     * applied using setsockopt(). When it fails to set the specified size,
     * it will try with lower value until the highest possible is
     * successfully set.
     *
     * Default: 0 (OS default)
     */
    unsigned so_sndbuf_size;

} pj_stun_sock_cfg;



/**
 * Retrieve the name representing the specified operation.
 */
PJ_DECL(const char*) pj_stun_sock_op_name(pj_stun_sock_op op);


/**
 * Initialize the STUN transport setting with its default values.
 *
 * @param cfg   The STUN transport config.
 */
PJ_DECL(void) pj_stun_sock_cfg_default(pj_stun_sock_cfg *cfg);


/**
 * Create the STUN transport using the specified configuration. Once
 * the STUN transport has been create, application should call
 * #pj_stun_sock_start() to start the transport.
 *
 * @param stun_cfg      The STUN configuration which contains among other
 *                      things the ioqueue and timer heap instance for
 *                      the operation of this transport.
 * @param af            Address family of socket. Currently pj_AF_INET()
 *                      and pj_AF_INET6() are supported.
 * @param name          Optional name to be given to this transport to
 *                      assist debugging.
 * @param conn_type     Connection type to the STUN server. Both TCP and UDP are
 *			            supported.
 * @param cb            Callback to receive events/data from the transport.
 * @param cfg           Optional transport settings.
 * @param user_data     Arbitrary application data to be associated with
 *                      this transport.
 * @param p_sock        Pointer to receive the created transport instance.
 *
 * @return              PJ_SUCCESS if the operation has been successful,
 *                      or the appropriate error code on failure.
 */
PJ_DECL(pj_status_t) pj_stun_sock_create(pj_stun_config *stun_cfg,
                                         const char *name,
                                         int af,
					                     pj_stun_tp_type conn_type,
                                         const pj_stun_sock_cb *cb,
                                         const pj_stun_sock_cfg *cfg,
                                         void *user_data,
                                         pj_stun_sock **p_sock);


/**
 * Start the STUN transport. This will start the DNS SRV resolution for
 * the STUN server (if desired), and once the server is resolved, STUN
 * Binding request will be sent to resolve the publicly mapped address.
 * For TCP, discovery connects asynchronously from a separate ephemeral
 * port on the configured interface. This connection carries STUN messages
 * without ICE peer framing and is reused for keep-alives. TCP connection
 * failures are reported as PJ_STUN_SOCK_BINDING_OP before the first
 * successful Binding, or PJ_STUN_SOCK_KEEP_ALIVE_OP afterwards.
 * Once the initial STUN Binding response is received, the keep-alive
 * timer will be started if enabled.
 *
 * @param stun_sock     The STUN transport instance.
 * @param domain        The domain, hostname, or IP address of the STUN
 *                      server. When this parameter contains domain name,
 *                      the \a resolver parameter must be set to activate
 *                      DNS SRV resolution.
 * @param default_port  The default STUN port number to use when DNS SRV
 *                      resolution is not used. If DNS SRV resolution is
 *                      used, the server port number will be set from the
 *                      DNS SRV records. The recommended value for this
 *                      parameter is PJ_STUN_PORT.
 * @param resolver      If this parameter is not NULL, then the \a domain
 *                      parameter will be first resolved with DNS SRV
 *                      (_stun._udp or _stun._tcp according to transport) and
 *                      then fallback to using DNS A/AAAA resolution when
 *                      DNS SRV resolution fails. If this parameter is
 *                      NULL, the \a domain parameter will be resolved as
 *                      hostname.
 *
 * @return              PJ_SUCCESS if the operation has been successfully
 *                      queued, or the appropriate error code on failure.
 *                      When this function returns PJ_SUCCESS, the final
 *                      result of the allocation process will be notified
 *                      to application in \a on_status() callback.
 */
PJ_DECL(pj_status_t) pj_stun_sock_start(pj_stun_sock *stun_sock,
                                        const pj_str_t *domain,
                                        pj_uint16_t default_port,
                                        pj_dns_resolver *resolver);

/**
 * Destroy the STUN transport.
 *
 * @param sock          The STUN transport socket.
 *
 * @return              PJ_SUCCESS if the operation has been successful,
 *                      or the appropriate error code on failure.
 */
PJ_DECL(pj_status_t) pj_stun_sock_destroy(pj_stun_sock *sock);


/**
 * Associate a user data with this STUN transport. The user data may then
 * be retrieved later with #pj_stun_sock_get_user_data().
 *
 * @param stun_sock     The STUN transport instance.
 * @param user_data     Arbitrary data.
 *
 * @return              PJ_SUCCESS if the operation has been successful,
 *                      or the appropriate error code on failure.
 */
PJ_DECL(pj_status_t) pj_stun_sock_set_user_data(pj_stun_sock *stun_sock,
                                                void *user_data);

/**
 * Retrieve the previously assigned user data associated with this STUN
 * transport.
 *
 * @param stun_sock     The STUN transport instance.
 *
 * @return              The user/application data.
 */
PJ_DECL(void*) pj_stun_sock_get_user_data(pj_stun_sock *stun_sock);


/**
 * Get the group lock for this STUN transport.
 *
 * @param stun_sock     The STUN transport instance.
 *
 * @return              The group lock.
 */
PJ_DECL(pj_grp_lock_t *) pj_stun_sock_get_grp_lock(pj_stun_sock *stun_sock);


/**
 * Get the STUN transport info, including the local and mapped addresses.
 *
 * @param stun_sock     The STUN transport instance.
 * @param info          Pointer to be filled with STUN transport info.
 *
 * @return              PJ_SUCCESS if the operation has been successful,
 *                      or the appropriate error code on failure.
 */
PJ_DECL(pj_status_t) pj_stun_sock_get_info(pj_stun_sock *stun_sock,
                                           pj_stun_sock_info *info);


/**
 * Send a packet to the specified address. TCP requires an established peer
 * connection and adds RFC 4571 framing. If the send completes asynchronously,
 * \a on_data_sent() will be called. Keep the send key and, for UDP, the
 * packet buffer valid until completion.
 *
 * @param stun_sock     The STUN transport instance.
 * @param send_key      Optional send key for sending the packet down to
 *                      the ioqueue. This value will be given back to
 *                      \a on_data_sent() callback
 * @param pkt           The data/packet to be sent to peer.
 * @param pkt_len       Length of the data.
 * @param flag          pj_ioqueue_sendto() flag.
 * @param dst_addr      The remote address.
 * @param addr_len      Length of the address.
 *
 * @return              PJ_SUCCESS if data has been sent immediately, or
 *                      PJ_EPENDING if data cannot be sent immediately. In
 *                      this case the \a on_data_sent() callback will be
 *                      called when data is actually sent. Any other return
 *                      value indicates error condition.
 */
PJ_DECL(pj_status_t) pj_stun_sock_sendto(pj_stun_sock *stun_sock,
                                         pj_ioqueue_op_key_t *send_key,
                                         const void *pkt,
                                         unsigned pkt_len,
                                         unsigned flag,
                                         const pj_sockaddr_t *dst_addr,
                                         unsigned addr_len);
/**
 * Send a packet as in #pj_stun_sock_sendto(), optionally suppressing the
 * completion callback. When \a call_cb is PJ_FALSE, the transport copies
 * the payload before returning, even for an asynchronous send. If all
 * control send buffers are busy, the call returns PJ_ETOOMANY.
 *
 * @param stun_sock     The STUN transport instance.
 * @param call_cb       Specifies whether \a on_data_sent should be called
 *                      if the function completes asynchronously.
 * @param pkt           The data/packet to be sent to peer.
 * @param pkt_len       Length of the data.
 * @param flag          pj_ioqueue_sendto() flag.
 * @param dst_addr      The remote address.
 * @param addr_len      Length of the address.
 *
 * @return              PJ_SUCCESS if data has been sent immediately, or
 *                      PJ_EPENDING if data cannot be sent immediately. In
 *                      this case the \a on_data_sent() callback will be
 *                      called when data is actually sent if \a call_cb is
 *                      true. Any other return value indicates error condition.
 */

PJ_DECL(pj_status_t) pj_stun_sock_sendto2(pj_stun_sock *stun_sock,
                                          pj_bool_t call_cb,
                                          const void *pkt,
                                          unsigned pkt_len,
                                          unsigned flag,
                                          const pj_sockaddr_t *dst_addr,
                                          unsigned addr_len);


#if PJ_HAS_TCP
/**
 * Connect active socket to remote address
 * @param stun_sock
 * @param remote_addr the destination
 * @param af          address family
 */
PJ_DECL(pj_status_t) pj_stun_sock_connect_active(pj_stun_sock *stun_sock,
						 const pj_sockaddr_t *remote_addr,
						 int af);

/**
 * Connect active socket to remote address
 * @param stun_sock
 * @param remote_addr the destination
 * @param af          address family
 */
PJ_DECL(pj_status_t) pj_stun_sock_reconnect_active(pj_stun_sock *stun_sock,
						   const pj_sockaddr_t *remote_addr,
						   int af);

/**
 * Close active socket
 * @param stun_sock
 * @param remote_addr    The remote address linked
 */
PJ_DECL(pj_status_t) pj_stun_sock_close(pj_stun_sock *stun_sock,
					const pj_sockaddr_t *remote_addr);

/**
 * Close all active sockets except the one with remote_addr
 * @param stun_sock
 * @param remote_addr    The remote address linked
 */
PJ_DECL(pj_status_t) pj_stun_sock_close_all_except(pj_stun_sock *stun_sock,
					const pj_sockaddr_t *remote_addr);

#endif

/**
 * Retrieve the linked session
 * @param stun_sock
 */
PJ_DECL(pj_stun_session *) pj_stun_sock_get_session(pj_stun_sock *stun_sock);
/**
 * @}
 */


PJ_END_DECL


#endif  /* __PJNATH_STUN_SOCK_H__ */

