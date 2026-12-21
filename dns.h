/*****************************************************************
*                                                                *
*    (c) Copyright 2009-2020 JRCS Ltd  - All Rights Reserved     *
*                                                                *
*****************************************************************/

#include <stdint.h>
#include "liball.h"

#ifndef _INCLUDE_DNS_INCLUDE_
#define _INCLUDE_DNS_INCLUDE_

#define MAX_NOTIFY_BEFORE_XFR   10
#define MAX_SOA_SERIAL_TEXT		12
#define DNS_HOSTSPACE   		512

#ifndef DNS_HOSTLEN
#define DNS_HOSTLEN     		255
#endif

#define MAX_DNS_IN              512
#define DEFAULT_MAX_DNS_OUT     512

#define MAX_DS_DATA_LEN			4096 // DS & RRSIG DS data!
#define MAX_NSEC3_DATA_LEN			4096 // NSEC3 & RRSIG DS data!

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
extern char * rcode_to_text(int rcode);

#define DO_INIT_VALID_CHARS(A) { if (valid_chars_need_set_up) init_valid_chars(); }

#define IS_ROOT_ZONE(A) (((A[0]=='.')&&(A[1]==0))||(A[0]==0))

#define HDR_RCODE(H) (H.flags_2&0xf)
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
    // extra internal stuff
    unsigned char ttl_idx,need_long;
    };

struct soa_st {
    char mname[DNS_HOSTSPACE];
    char rname[DNS_HOSTSPACE];
    uint32_t serial,refresh,retry,expire,minimum;
    };


#define display_dns_packet(P,E) do_display_dns_packet(P,E,__FILE__,__LINE__,__func__,0);
#define like_bind_dns_packet(P,E) do_display_dns_packet(P,E,__FILE__,__LINE__,__func__,1);

extern int serial_higher(unsigned long long old, unsigned long long new);

extern byte_t * do_display_dns_packet(unsigned char * packet, unsigned char * end,char * file, int line, const char * func,int like_bind);
extern byte_t * read_dns_hdr(unsigned char * packet,unsigned char * end,struct dnshdr_st *h);
extern byte_t * read_soa(unsigned char * packet,unsigned char * pos,unsigned char * end,struct soa_st *soa);
extern byte_t * read_qd_hdr(unsigned char * packet,unsigned char * pos,unsigned char * end,struct rrhdr_st *rr);
extern byte_t * read_rr_hdr(unsigned char * packet,unsigned char * pos,unsigned char * end,struct rrhdr_st *rr,char * log);
extern byte_t * skip_qd_hdr(unsigned char * packet,unsigned char * pos,unsigned char * end);
extern byte_t * skip_rr(unsigned char * packet,unsigned char * pos,unsigned char * end);
extern int class_by_name(char * class);


extern void display_rr_info(unsigned char * packet,unsigned char * in_p,int rr_type,int rr_len);
extern void get_rr_info(unsigned char * packet,unsigned char * in_p,rr_type_t rr_type,rr_rdlen_t rr_len,char * buf,int like_bind);

extern int get_name_len(unsigned char * name, unsigned char * end);
extern char * rr_to_text(rr_type_t type,unsigned char *packet,unsigned char *pos,int rr_len,char * output);
extern char * rr_to_hex(unsigned char type,unsigned char *packet,unsigned char *pos,int rr_len,char * output);
extern char * rr_name_by_id(int id);
extern int rr_name_to_id(char * rr_name);

#define RR_INVALID 0
#define RR_A 1
#define RR_NS 2
#define RR_MD 3
#define RR_MF 4
#define RR_CNAME 5
#define RR_SOA 6
#define RR_MB 7
#define RR_MG 8
#define RR_MR 9
#define RR_NULL 10
#define RR_WKS 11
#define RR_PTR 12
#define RR_HINFO 13
#define RR_MINFO 14
#define RR_MX 15
#define RR_TXT 16
#define RR_RP 17
#define RR_AFSDB 18
#define RR_X25 19
#define RR_ISDN 20
#define RR_RT 21
#define RR_NSAP 22
#define RR_NSAP_PTR 23
#define RR_SIG 24
#define RR_KEY 25
#define RR_PX 26
#define RR_GPOS 27
#define RR_AAAA 28
#define RR_LOC 29
#define RR_NXT 30
#define RR_EID 31
#define RR_NIMLOC 32
#define RR_SRV 33
#define RR_ATMA 34
#define RR_NAPTR 35
#define RR_KX 36
#define RR_CERT 37
#define RR_A6 38
#define RR_DNAME 39
#define RR_SINK 40
#define RR_OPT 41
#define RR_APL 42
#define RR_DS 43
#define RR_SSHFP 44
#define RR_IPSECKEY 45
#define RR_RRSIG 46
#define RR_NSEC 47
#define RR_DNSKEY 48
#define RR_DHCID 49
#define RR_NSEC3 50
#define RR_NSEC3PARAM 51
#define RR_SPF 99
#define RR_UINFO 100
#define RR_UID 101
#define RR_GID 102
#define RR_UNSPEC 103
#define RR_TKEY 249
#define RR_TSIG 250
#define RR_IXFR 251
#define RR_AXFR 252
#define RR_MAILB 253
#define RR_MAILA 254
#define RR_ANY 255
#define RR_URI 256
#define RR_WALLET 262
#define RR_MAX 65536 // NOT supported

#define RR_OPT_TTL 199 // My little cheat - store the TTL as RR
#define RR_OPT_GROUPS 198 // Pointer to an RR group
#define RR_OPT_WILD 197 // This RR is wildcard (first byte of data = RR type)
#define RR_OPT_FOLLOW 196 // RRs longer than 255 bytes are followed by one or more extension RRs
                          // RRs of exactly 255 bytes will have an extension RR of zero length (just header)

// RR & CLASS Reserved for Private Use -> 65280-65534	0xFF00-0xFFFE
// http://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml

#define RR_PRIVATE_USE(NUM) ((NUM>=0xFF00)&&(NUM<=0xFFFE))

#define CLASS_INVALID 0
#define CLASS_IN 1
#define CLASS_2 2
#define CLASS_CHAOS 3
#define CLASS_HS 4
#define CLASS_NONE 254
#define CLASS_ANY 255
#define CLASS_MAX 65536

#define OP_QUERY	0
#define OP_NOTIFY	4
#define OP_DDNS		5


#define LEN_RR_A        4
#define LEN_RR_AAAA     16

#define DNSERR_FORMATERR    1
#define DNSERR_SERVFAIL     2
#define DNSERR_NXDOMAIN     3
#define DNSERR_NOTIMPL      4
#define DNSERR_REFUSED      5
#define DNSERR_BADVERS      16

#define NSEC3_TEXT_NAME_SIZE		32


#endif
