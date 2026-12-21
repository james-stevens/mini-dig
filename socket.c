/*****************************************************************
*                                                                *
*    (c) Copyright 2009-2020 JRCS Ltd  - All Rights Reserved     *
*                                                                *
*****************************************************************/

/*
 * socket.c -- socket library functions
 *
 * For license terms, see the file COPYING in this directory.
 */

#include "log_message.h"

#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>

#include "socket.h"
#include "liball.h"


int SockOpenAny(struct net_addr_st *target, struct net_addr_st *from)
{
int sock,one=1;
struct sockaddr_in target_v4,from_v4;
struct sockaddr_in6 target_v6,from_v6;
void *t_addr=NULL,*f_addr=NULL;
int t_sz=0,f_sz=0,domain=0;

	if ((from->is_type)&&(from->is_type!=target->is_type)) return -9;

	if (target->is_type==4) {
		mksin(from_v4,from->addr.v4,from->port);
		mksin(target_v4,target->addr.v4,target->port);
		domain = PF_INET;
		t_addr=&target_v4; t_sz=sizeof(target_v4);
		f_addr=&from_v4; f_sz=sizeof(from_v4);
		}

	if (target->is_type==6) {
		mksin6(&from_v6,&from->addr.v6,from->port);
		mksin6(&target_v6,&target->addr.v6,target->port);
		domain = PF_INET6;
		t_addr=&target_v6; t_sz=sizeof(target_v6);
		f_addr=&from_v6; f_sz=sizeof(from_v6);
		}

	if (!t_addr) return -7;

    if ((sock = socket(domain, SOCK_STREAM, 0)) < 0)
		{ logmsg(MSG_ERROR,"ERROR: socket open ret=%d - %s",sock,ERRMSG); return -1; }

	if (bind(sock, f_addr, f_sz))
		{ logmsg(MSG_ERROR,"ERROR: tcp bind - %s",ERRMSG); return -1; }

    if (connect(sock, t_addr,t_sz) < 0) {
    	logmsg(MSG_ERROR,"ERROR: connect failed - %s",ERRMSG);
    	close(sock); return -1; }

	if (setsockopt(sock, SOL_SOCKET,SO_KEEPALIVE,(char *)&one,sizeof(one)) < 0)
		log_message(MSG_NORMAL,"SO_KEEPALIVE in SockOpenAddr failed (%s)\n",ERRMSG);

    return(sock);
}
