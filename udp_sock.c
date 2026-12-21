/*****************************************************************
*                                                                *
*    (c) Copyright 2009-2020 JRCS Ltd  - All Rights Reserved     *
*                                                                *
*****************************************************************/


#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>


#include "liball.h"
#include "log_message.h"
#include "udp_sock.h"



int read_udp(int udp_sock, in_addr_t *from_addr,unsigned short * from_port,unsigned char * packet, int len)
{
struct sockaddr_in from_addr_i;
int ret;
socklen_t from_len_i = sizeof(struct sockaddr);

	if ((!packet)||(len <= 0)||(udp_sock <= 0)) return -1;
	ret = recvfrom(udp_sock,packet,len,0,(struct sockaddr *)&from_addr_i,&from_len_i);
	if (from_addr) *from_addr = from_addr_i.sin_addr.s_addr;
	if (from_port) *from_port = ntohs(from_addr_i.sin_port);
	return ret;
}



int write_udp_any(int udp_sock, struct net_addr_st *ni, void * packet, int len)
{
struct sockaddr_in sa;
struct sockaddr_in6 sa6;
int ret;
socklen_t sz=0;
void * addr=NULL;

    if (ni->is_type==4) { mksin(sa,ni->addr.v4,ni->port); addr = &sa; sz = sizeof(sa); }
    if (ni->is_type==6) { mksin6(&sa6,&ni->addr.v6,ni->port); addr = &sa6; sz = sizeof(sa6); }
	if (!addr) { logmsg(MSG_ERROR,"ERROR: write_udp_any invalid transport type '%d'\n",ni->is_type); return -1; }

	if (!sz) return -1;

	ret = sendto(udp_sock, packet, len, 0,addr,sz);

	if (ret!=len)
		log_message(MSG_DEBUG,"write_udp_any: sendto error fd=%d, %d bytes to %s:%d (%s)\n",udp_sock,len,IPADDRCHAR(*ni),ni->port,ERRMSG);
		// src-ip may be forged & we don't want manic syslogging

	return ret;
}



int udp_client_any(struct net_addr_st *ni,int bcast)
{
int domain = -1;
struct sockaddr_in sa;
struct sockaddr_in6 sa6;
socklen_t sz=0;
void * addr=NULL;
int sock = 0;

	if (ni->is_type==4) { mksin(sa,ni->addr.v4,ni->port); domain = PF_INET; addr=&sa; sz=sizeof(sa); }
	if (ni->is_type==6) { mksin6(&sa6,&ni->addr.v6,ni->port); domain = PF_INET6; addr=&sa6; sz=sizeof(sa6); }
	if (!addr) { logmsg(MSG_ERROR,"ERROR: udp_client_any invalid transport type '%d'\n",ni->is_type); return -1; }
	if (!sz) return -1;

	if ((sock = socket(domain, SOCK_DGRAM, IPPROTO_UDP)) < 0) return -1;
    if (bind(sock, addr,sz)) { log_message(MSG_NORMAL,"UDP bind: %s\n",ERRMSG); return -1; }
    if (bcast) {
		int one = 1;
		if (setsockopt(sock,SOL_SOCKET,SO_BROADCAST,&one,sizeof(one)) < 0) { log_message(MSG_NORMAL,"UDP6 SETsockopt-SO_SNDBUF: %s\n",ERRMSG); return -1; }
		}
	return sock;
}
