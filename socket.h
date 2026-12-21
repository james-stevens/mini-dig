/*****************************************************************
*                                                                *
*    (c) Copyright 2009-2020 JRCS Ltd  - All Rights Reserved     *
*                                                                *
*****************************************************************/

/*
 * socket.h -- declarations for socket library functions
 *
 * For license terms, see the file COPYING in this directory.
 */

#ifndef SOCKET__
#define SOCKET__

#include <sys/socket.h>
#include <netinet/in.h>
#include "liball.h"

extern int SockOpen(char *host, int clientPort,in_addr_t from_addr);
extern int SockOpenAddr(in_addr_t addr, int clientPort,in_addr_t from_addr);
extern int SockOpenAny(struct net_addr_st *target, struct net_addr_st *from);
extern int SockRead(int sock, char *buf, int len);
extern int SockWrite(int sock, char *buf, int len);
extern int SockPrintf(int sock, char* format, ...);

#endif /* SOCKET__ */
