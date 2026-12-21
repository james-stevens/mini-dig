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

extern int SockOpenAny(struct net_addr_st *target, struct net_addr_st *from);

#endif /* SOCKET__ */
