#include "config_site_sample.h"

/*
* PJLIB settings.
*/
#define PJ_HAS_IPV6                             1
#define PJ_GETHOSTIP_DISABLE_LOCAL_RESOLUTION   1

/*
* PJSIP settings.
*/
#define PJSIP_MAX_PKT_LEN                       16384
#define PJSIP_TRANSPORT_SERVER_IDLE_TIME        3

/*
* PJNAT settings.
*/
#define PJ_ICE_MAX_CAND                         256
#define PJ_ICE_ST_MAX_CAND                      32
#define PJ_ICE_MAX_STUN                         6
#define PJ_ICE_MAX_TURN                         4
#define PJ_ICE_COMP_BITS                        5
#define PJ_ICE_DIRECT_NOMINATION_DELAY          50
#define PJ_ICE_MAX_CHECKS                       1024
/* Set permanent permissions on the TURN
   server for all peer candidates */
#define PJ_ICE_ST_USE_TURN_PERMANENT_PERM       PJ_TRUE

/*
 * Android native build: no JVM or JNI-backed devices.
 */
#if defined(__ANDROID__)
#ifndef PJ_ANDROID
#define PJ_ANDROID                              1
#endif
#undef  PJ_ANDROID_HAS_JNI
#define PJ_ANDROID_HAS_JNI                      0
#undef  PJ_JNI_HAS_JNI_ONLOAD
#define PJ_JNI_HAS_JNI_ONLOAD                   0
#undef  PJMEDIA_AUDIO_DEV_HAS_ANDROID_JNI
#define PJMEDIA_AUDIO_DEV_HAS_ANDROID_JNI       0
#undef  PJMEDIA_AUDIO_DEV_HAS_OBOE
#define PJMEDIA_AUDIO_DEV_HAS_OBOE              0
#undef  PJMEDIA_VIDEO_DEV_HAS_ANDROID
#define PJMEDIA_VIDEO_DEV_HAS_ANDROID           0
#undef  PJMEDIA_VIDEO_DEV_HAS_ANDROID_OPENGL
#define PJMEDIA_VIDEO_DEV_HAS_ANDROID_OPENGL    0
#undef  PJMEDIA_VIDEO_DEV_HAS_OPENGL_ES
#define PJMEDIA_VIDEO_DEV_HAS_OPENGL_ES         0
#endif

/*
* PJMEDIA settings.
* Browser (WebRTC) SDP offers used by the external media endpoint API carry
* far more formats and attributes per media line than pjmedia's defaults
* (an audio+video Chromium offer has ~80 attributes on the video m= line,
* over the default PJMEDIA_MAX_SDP_ATTR of 68). The parser silently drops
* the excess, losing rtpmap lines and failing validation, so raise the
* limits to comfortably fit real browser SDP.
*/
#define PJMEDIA_MAX_SDP_FMT                     64
#define PJMEDIA_MAX_SDP_ATTR                    256
