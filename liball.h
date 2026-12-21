#ifndef _INCLUDE_LIBALL_H_
#define _INCLUDE_LIBALL_H_

#include "ipall.h"

#define INET6_ADDRSTRLEN 46
typedef uint16_t word_t;
typedef uint8_t byte_t;
#define IPADDRCHAR(A) (((A).is_type==4)?ipchar((A).addr.v4):ip6char(&((A).addr.v6)))
#define MEMCPY memmove
extern uint64_t xtoi(char * hex);
#define BIND_VERBOSE 2
#define UNUSED(x) UNUSED_ ## x __attribute__((__unused__))
extern char * ip6char(struct in6_addr * addr);
#define STRCPY(D,S)     eolncpy(__FILE__,__LINE__,D,S,sizeof(D))
extern void * eolncpy(const char * file,const int line, char * dst, char * src,int size_of);
extern char * ipchar(in_addr_t addr);
extern int decode_net_addr(struct net_addr_st *ni,char * addr_in);
extern in_addr_t resolve_name(char * host);
#define MSG_QUERY_PROGRESS          (MSG_DEBUG)
#define BLANK(A) ((A==NULL)||(A[0]==0))
#define STRNCPY(D,S,N)  eolncpy(__FILE__,__LINE__,D,S,N)
#define mksin(/*struct sockaddr_in*/ sin, /*in_addr_t*/ addr, /*u_int16_t*/ port ) { \
        memset(&(sin), 0, sizeof(sin)); \
        (sin).sin_family = AF_INET; \
        (sin).sin_addr.s_addr = (addr); \
        (sin).sin_port = htons(port); \
    }

extern void mksin6(struct sockaddr_in6 *sin,struct in6_addr *addr, unsigned short port);

#endif
