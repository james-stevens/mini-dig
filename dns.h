/*****************************************************************
*                                                                *
*    (c) Copyright 2009-2020 JRCS Ltd  - All Rights Reserved     *
*                                                                *
*****************************************************************/

#include <stdint.h>
#include "liball.h"

#ifndef _INCLUDE_DNS_INCLUDE_
#define _INCLUDE_DNS_INCLUDE_

#define DNS_HOSTSPACE   		512

#ifndef DNS_HOSTLEN
#define DNS_HOSTLEN     		255
#endif

#define MSG_PACKET_TRACE        MSG_DEBUG
#define MSG_PACKET_TRACE_HIGH   MSG_DEBUG
#define MSG_TRACK_RR_HDR   		MSG_DEBUG

#define DNS_PORT	53

typedef uint16_t rr_type_t;
typedef uint16_t rr_rdlen_t;
typedef uint16_t rr_class_t;
typedef uint32_t rr_ttl_t;

extern unsigned char valid_chars[256];
extern int valid_chars_need_set_up;

extern void init_valid_chars();

#define DO_INIT_VALID_CHARS(A) { if (valid_chars_need_set_up) init_valid_chars(); }

#define IS_ROOT_ZONE(A) (((A[0]=='.')&&(A[1]==0))||(A[0]==0))

struct dnshdr_st {
    unsigned short id,qd,an,ns,ar;
    unsigned char flags_1,flags_2;
    };

struct rrhdr_st {
    char name[DNS_HOSTSPACE];
    rr_type_t type;
    rr_class_t class;
    rr_rdlen_t rdlen;
    rr_ttl_t ttl;
    };

struct soa_st {
    char mname[DNS_HOSTSPACE];
    char rname[DNS_HOSTSPACE];
    uint32_t serial,refresh,retry,expire,minimum;
    };


#define display_dns_packet(P,E) do_display_dns_packet(P,E,__FILE__,__LINE__,__func__,0);

extern byte_t * do_display_dns_packet(unsigned char * packet, unsigned char * end,char * file, int line, const char * func,int like_bind);
extern byte_t * read_dns_hdr(unsigned char * packet,unsigned char * end,struct dnshdr_st *h);
extern byte_t * read_qd_hdr(unsigned char * packet,unsigned char * pos,unsigned char * end,struct rrhdr_st *rr);
extern byte_t * read_rr_hdr(unsigned char * packet,unsigned char * pos,unsigned char * end,struct rrhdr_st *rr,char * log);
extern byte_t * skip_qd_hdr(unsigned char * packet,unsigned char * pos,unsigned char * end);
extern byte_t * skip_rr(unsigned char * packet,unsigned char * pos,unsigned char * end);

extern char * rr_name_by_id(int id);
extern int rr_name_to_id(char * rr_name);

#define RR_A 1
#define RR_NS 2
#define RR_CNAME 5
#define RR_SOA 6
#define RR_PTR 12
#define RR_MX 15
#define RR_TXT 16
#define RR_AAAA 28
#define RR_OPT 41
#define RR_DS 43
#define RR_RRSIG 46
#define RR_DNSKEY 48
#define RR_TKEY 249
#define RR_TSIG 250
#define RR_IXFR 251
#define RR_AXFR 252
#define RR_MAILB 253
#define RR_MAILA 254
#define RR_ANY 255
#define RR_URI 256
#define RR_WALLET 262

#define RR_OPT_TTL 199 // My little cheat - store the TTL as RR
#define RR_OPT_GROUPS 198 // Pointer to an RR group
#define RR_OPT_WILD 197 // This RR is wildcard (first byte of data = RR type)
#define RR_OPT_FOLLOW 196 // RRs longer than 255 bytes are followed by one or more extension RRs
                          // RRs of exactly 255 bytes will have an extension RR of zero length (just header)

#define CLASS_IN 1
#define CLASS_CHAOS 3
#define CLASS_NONE 254
#define CLASS_ANY 255

#define DNSERR_FORMATERR    1
#define DNSERR_SERVFAIL     2
#define DNSERR_NXDOMAIN     3
#define DNSERR_NOTIMPL      4
#define DNSERR_REFUSED      5


#endif
