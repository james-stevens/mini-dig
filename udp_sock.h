/*****************************************************************
*                                                                *
*    (c) Copyright 2009-2020 JRCS Ltd  - All Rights Reserved     *
*                                                                *
*****************************************************************/


#ifndef _INCLUDE_UDP_SOCK_H
#define _INCLUDE_UDP_SOCK_H

#include <netinet/in.h>
#include "liball.h"

#define mksin(/*struct sockaddr_in*/ sin, /*in_addr_t*/ addr, /*u_int16_t*/ port ) { \
        memset(&(sin), 0, sizeof(sin)); \
        (sin).sin_family = AF_INET; \
        (sin).sin_addr.s_addr = (addr); \
        (sin).sin_port = htons(port); \
    }



extern int read_udp(int udp_sock, in_addr_t *from_addr,unsigned short * port,unsigned char * packet, int len);
extern int write_udp_any(int udp_sock, struct net_addr_st *ni, void * packet, int len);
extern int udp_client_any(struct net_addr_st *ni,int bcast);

#endif // _INCLUDE_UDP_SOCK_H
