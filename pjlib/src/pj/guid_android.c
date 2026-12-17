/* 
 * Copyright (C) 2015-2026 Teluu Inc. (http://www.teluu.com)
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
/* This original code was kindly contributed by Johan Lantz.
 */
#include <pj/ctype.h>
#include <pj/guid.h>
#include <pj/os.h>
#include <stdlib.h>

PJ_DEF_DATA(const unsigned) PJ_GUID_STRING_LENGTH=36;

PJ_DEF(unsigned) pj_GUID_STRING_LENGTH()
{
    return PJ_GUID_STRING_LENGTH;
}

PJ_DEF(pj_str_t*) pj_generate_unique_string(pj_str_t *str)
{
    pj_uint8_t uuid[16];
    char *p = str->ptr;
    unsigned i;

    PJ_CHECK_STACK();

    /* UUIDv4 using Bionic's random source, without requiring a JVM. */
    arc4random_buf(uuid, sizeof(uuid));
    uuid[6] = (uuid[6] & 0x0f) | 0x40;
    uuid[8] = (uuid[8] & 0x3f) | 0x80;

    for (i = 0; i < sizeof(uuid); ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10)
            *p++ = '-';
        pj_val_to_hex_digit(uuid[i], p);
        p += 2;
    }
    str->slen = PJ_GUID_STRING_LENGTH;
    return str;
}
