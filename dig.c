/*****************************************************************
*                                                                *
*    (c) Copyright 2009-2020 JRCS Ltd  - All Rights Reserved     *
*                                                                *
*****************************************************************/

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <signal.h>
#include <time.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <arpa/nameser.h>

#include "socket.h"
#include "udp_sock.h"
#include "mush.h"
#include "dns.h"
#include "edns.h"
#include "liball.h"
#include "pkt_offsets.h"
#include "log_message.h"

enum {
    STATE_OK,
    STATE_WARNING,
    STATE_CRITICAL,
    STATE_UNKNOWN,
    STATE_DEPENDENT
};


int rdflag = 0;
int interupt = 0;
void sig(int s) { log_message(MSG_NORMAL,"Signal %d\n",s); interupt=s; }

#define MAX_BUFFER_SIZE		65535

int edns_buf = 0,with_dnssec = 0;

unsigned char * make_query(struct rrhdr_st * qry,unsigned char * packet, unsigned char * UNUSED(end))
{
int len;
unsigned char * p = packet;

	PUTSHORT(rand()&0xffff,p);
	*p++ = rdflag; *p++ = 0;
	PUTSHORT(1,p);
	PUTSHORT(0,p);
	PUTSHORT(0,p);
	PUTSHORT(0,p);

	p = mush_name(qry->name,p,&len);
	PUTSHORT(qry->type,p);
	PUTSHORT(qry->class,p);

	if (!edns_buf) return p;

	struct edns_data ed;

	memset(&ed,0,sizeof(ed));
	ed.return_buffer_size = edns_buf;
	if (with_dnssec) ed.flags |= DNS_SEC_FLAG;

	/*
	// cookie
	ed.payload_len = 12;
	unsigned char *x = ed.payload;
	PUTSHORT(10,x);
	PUTSHORT(8,x);
	PUTLONG((uint32_t)rand(),x);
	PUTLONG((uint32_t)rand(),x);
	*/

	add_edns(packet,&p,&ed);

	return p;
}



int have_correct_answer(unsigned int type, unsigned char * packet,unsigned char *end)
{
int loop;
unsigned char *p = packet;
struct dnshdr_st h;
struct rrhdr_st rr;

	if ((p = read_dns_hdr(p,end,&h))==NULL) return 0;
	for(loop=0;loop<h.qd;loop++)
		if ((p = read_qd_hdr(packet,p,end,&rr))==NULL) return 0;

	for(loop=0;loop<h.an;loop++)
		{
		if ((p = read_rr_hdr(packet,p,end,&rr,"DIG"))==NULL) return 0;
		if ((rr.type == type)||(rr.type==RR_CNAME)||(rr.type==RR_NS)) return rr.type;
		p += rr.rdlen;
		if (p>end) return 0;
		}
	return 0;
}



void addr_from_string(struct net_addr_st *ni,char * in_addr)
{
char addr[INET6_ADDRSTRLEN+1];

	STRCPY(addr,in_addr);

	logmsg(MSG_DEBUG,"addr_from_string '%s'\n",addr);
	if (decode_net_addr(ni,addr)==0) goto END;

	if ((ni->addr.v4 = resolve_name(addr))!=INADDR_NONE) {
		ni->is_type = 4;
		char * cp = strchr(in_addr,':');
		if (cp) ni->port = atoi(cp+1);
		goto END;
		}

	logmsg(MSG_NORMAL,"ERROR: failed to decode address '%s'\n",addr);

END:
	if ((ni->is_type)&&(!ni->port)) ni->port = DNS_PORT;

	logmsg(MSG_DEBUG,"addr_from_string ni=[%d]%s;%d\n",ni->is_type,IPADDRCHAR(*ni),ni->port);
}



int get_addr_from_resolv_conf(struct net_addr_st *ni)
{
char line[200];

	FILE * fp = fopen("/etc/resolv.conf","r");
	while((fp)&&(fgets(line,sizeof(line),fp)!=NULL)) {
		char * cp = strtok(line," ");
		if ((!cp)||(strcasecmp(cp,"nameserver"))) continue;
		cp = strtok(NULL," ");
		cp[strlen(cp)-1] = 0;
		if (!cp) continue;
		if (decode_net_addr(ni,cp)==0) {
			if (!ni->port) ni->port = DNS_PORT;
			rdflag = 1;
			fclose(fp); return 1; }
		}
	fclose(fp);
	return 0;
}


void usage(char * err)
{
	if (err) { puts(err); puts(""); }
	puts("Usage: dig <opts> <name>...");
	puts("-S                     - With DNSSEC");
	puts("-E                     - no EDNS0");
	puts("-C                     - CHAOS & TXT");
	puts("-r                     - Set RD Flag");
	puts("-l <log level>");
	puts("-f <ip addr>");
	puts("-s <server addr>");
	puts("-c <class num>  : IN=1, CHAOS=3");
	puts("-t <query type> : A=1, AAAA=28, MX=15, PX=26, SOA=6");
	puts("");
	exit(-1);
}



int main(int argc, char * argv[])
{
int like_bind = 1,verbose=1;
int target_port = 0;
int tm = 1,sz=0,i;
int retry=5;
int by_tcp = 0;
int alive_only=0;
long long s=0,e;
int strict = 0;
loglvl_t level = MSG_NORMAL|MSG_STDOUT,nagios_mode = 0,retval = 20;
unsigned char packet_buf[MAX_BUFFER_SIZE+100],*packet=packet_buf+2,*end=NULL,*p;
int opt,sock,loop,ret=0;
struct net_addr_st from_addr;
struct net_addr_st target;
struct rrhdr_st qry;
struct sigaction sa;
struct in6_addr ip6_any = IN6ADDR_ANY_INIT;

	srand(getpid()*time(NULL)*13);

	memset(&sa,0,sizeof(sa));
	sa.sa_handler = sig;

	signal(SIGPIPE,SIG_IGN);
	sigaction(SIGINT,&sa,NULL);
	sigaction(SIGTERM,&sa,NULL);

	memset(&qry,0,sizeof(struct rrhdr_st));
	memset(&from_addr,0,sizeof(struct net_addr_st));
	memset(&from_addr,0,sizeof(struct net_addr_st));

	qry.type = RR_A;
	qry.class = CLASS_IN;

	init_log(argv[0],level);

	while ((opt=getopt(argc,argv,"BTrAkNSECb:f:l:t:s:c:z:p:")) > 0)
		{
		logmsg(MSG_DEBUG,"OPT='%c', ARG='%s'\n",opt,optarg);
		switch(opt)
			{
			case 'T': by_tcp = 1; break;
			case 'r': rdflag = 1; break;
			case 'k': strict = 1; break;
			case 'p': target_port = atoi(optarg); break;
			case 'N': nagios_mode = 1; level = 0; break;
			case 'A': alive_only=1; nagios_mode = 1; level = 0; break;
			case 'S': with_dnssec = 1; edns_buf=DEF_EDNS_PACKET; break;
			case 'E': edns_buf = 0; break;
			case 'C': qry.class = CLASS_CHAOS; qry.type = RR_TXT; break;
			case 'l': level = LEVEL(optarg); break;
			case 'B': like_bind = 0; break;
			case 'b':
			case 'f': decode_net_addr(&from_addr,optarg); break;
			case 's': 
				addr_from_string(&target,optarg); 
				logmsg(MSG_DEBUG,"Target is %s;%d\n",IPADDRCHAR(target),target.port);
				break;
			case 'c': qry.class = atoi(optarg); break;
			case 't': qry.type = rr_name_to_id(optarg); break;
			case 'z': edns_buf = atoi(optarg); break;
			default: usage("bad arg"); break;
			}
		}

	init_log(argv[0],level);

	if ((target.is_type)&&(target_port)) target.port = target_port;

	for(loop=optind;loop<argc;loop++)
		{
		char * cp;

		logmsg(MSG_DEBUG,"argv[%d]='%s'\n",loop,argv[loop]);

		if (argv[loop][0]=='@') { 
			if (!nagios_mode) rdflag = 1;
			addr_from_string(&target,argv[loop]+1); 
			if ((target.is_type)&&(target_port)) target.port = target_port;
			logmsg(MSG_DEBUG,"Target is %s;%d\n",IPADDRCHAR(target),target.port);
			like_bind=1; level=0; continue; }

		if (argv[loop][0]=='+') {
			char * x = argv[loop]+1,*eq;
			int add_flag=1;
			if ((eq = strchr(x,'='))!=NULL) { *eq=0; add_flag=atoi(eq+1); }
			else
			if (strncasecmp(x,"no",2)==0) { add_flag=0; x += 2; }

			if (strcasecmp(x,"tcp")==0) by_tcp = add_flag;
			if (strcasecmp(x,"rec")==0) rdflag = add_flag;
			if (strcasecmp(x,"short")==0) verbose = 1 - add_flag;
			if (strcasecmp(x,"dnssec")==0) { with_dnssec = add_flag; edns_buf=DEF_EDNS_PACKET; }
			if (strcasecmp(x,"bufsize")==0) edns_buf = add_flag;

			continue;
			}

		if (strcasecmp(argv[loop],"chaos")==0) 
			{ qry.class = CLASS_CHAOS; continue; }

		if ((i = rr_name_to_id(argv[loop])) > 0) {
			logmsg(MSG_DEBUG,"'%s' is id %d\n",argv[loop],i);
			qry.type = i;
			continue;
			}

		strcpy(qry.name,argv[loop]);
		cp = qry.name + strlen(qry.name) - 1;
		logmsg(MSG_DEBUG,"A qry.name='%s' cp='%s'\n",qry.name,cp);
		while(*cp=='.') { *cp=0; cp--; }
		}

	init_log(argv[0],level);
	if ((verbose)&&(like_bind)&&(!nagios_mode)) like_bind |= BIND_VERBOSE;

	if ((!target.is_type)&&(!get_addr_from_resolv_conf(&target))) {
		if (nagios_mode) {
			printf("FAILED: hostname look-up failure, or invalid IP Address\n");
			return STATE_CRITICAL;
			}
		usage("no target address");
		}

	if ((target.is_type)&&(target_port)) target.port = target_port;

	if (!from_addr.is_type) {
		if (target.is_type==4) {
			from_addr.is_type=4;
			from_addr.addr.v4 = INADDR_ANY;
			from_addr.port = 0;
			}
		if (target.is_type==6) {
			from_addr.is_type = 6;
			from_addr.addr.v4 = 0;
			MEMCPY(&from_addr.addr.v6,&ip6_any,sizeof(struct in6_addr));
			}
		}

	end = make_query(&qry,packet,packet+sizeof(packet));
	sz = end-packet;

	if ((level)&&(edns_buf==0)) {
		display_dns_packet(packet,end)
		}

	if (by_tcp)
		{
		if ((sock = SockOpenAny(&target,&from_addr)) < 0) { 
			if (!level) printf("Socket error to '%s;%d' (%s)\n",IPADDRCHAR(target),target.port,ERRMSG);
			retval=198; goto END; 
			}
		p = packet_buf;
		PUTSHORT(sz,p);
		s = long_time();
		ret = write(sock,packet_buf,sz+2);
		log_message(MSG_DEBUG,"write returned %d\n",ret);
		if (ret != (sz+2)) { retval=199; goto END; }
		retval = 0;
		}
	else
		{
		sock = udp_client_any(&from_addr,0);
		}

	if (sock < 0) {
		char fa[INET6_ADDRSTRLEN+10],ta[INET6_ADDRSTRLEN+10];
		STRCPY(fa,IPADDRCHAR(from_addr));
		STRCPY(ta,IPADDRCHAR(target));
		logmsg(MSG_NORMAL,"%sopen %s socket for query from %s;%d to %s;%d\n",
			(sock<0)?"ERROR: failed to ":"",(by_tcp)?"TCP":"UDP",fa,from_addr.port,ta,target.port);
		interupt=99;
		}

	end = packet_buf;
	while(!interupt)
		{
		struct timeval tv;
		fd_set read_fds;

		if (!by_tcp) {
			s = long_time();
			ret = write_udp_any(sock,&target,packet,sz);
			log_message(MSG_DEBUG,"write returned %d of %d\n",ret,sz);
			}

		FD_ZERO(&read_fds);
		FD_SET(sock,&read_fds);
		tv.tv_sec = tm; tv.tv_usec = 0;
		ret = select(sock+1,&read_fds,NULL,NULL,&tv);
		log_message(MSG_DEBUG,"select returned %d (delay = %d)\n",ret,tm);

		if (ret < 0) { log_message(MSG_NORMAL,"ERROR: select failed (%s)\n",ERRMSG); break; }
		if (ret == 0) { tm += 1; retry--; if (retry<=0) break; else continue; }

		if (!FD_ISSET(sock,&read_fds)) { tm += tm; continue; }

		if (by_tcp) {
			if ((ret = read(sock,end,MAX_BUFFER_SIZE-(end-packet_buf))) <= 0) break;
			end += ret;
			p = packet_buf;
			GETSHORT(sz,p);
			if ((end-packet_buf) < (sz-2)) continue;
			}
		else 
			{
			ret = read_udp(sock,NULL,NULL,packet,MAX_BUFFER_SIZE);
			logmsg(MSG_DEBUG,"read_udp(%d) gave %d bytes\n",sock,ret);
			if (ret < 0) { log_message(MSG_NORMAL,"ERROR: read failed (%s)\n",ERRMSG); continue; }
			end = packet + ret;
			}

		e = long_time();
		struct edns_data edns;
		if (process_edns(packet,&end,&edns)==1) {
			if (like_bind&BIND_VERBOSE)
				printf(";;\n;; EDNS: version %d, flags: %X; udp %u\n",0,
					edns.flags,edns.return_buffer_size);
			}
		if (!nagios_mode) do_display_dns_packet(packet,end,__FILE__,__LINE__,__func__,like_bind);
		if (like_bind) {
			if (like_bind&BIND_VERBOSE)
				printf("\n;; Query time: %d msec\n;; SERVER: %s;%d\n;; MSG SIZE  rcvd: %d\n\n",
					(int)((e-s)/1000),IPADDRCHAR(target),target.port,ret);
			}

		retval = packet[DNS_OFFSET_FLAG_B] & 0xf;
		break;
		}
END:

	logmsg(MSG_DEBUG,"retval = %d\n",retval);
	shutdown(sock,SHUT_RDWR); close(sock);

	if (nagios_mode)
		{
		double t = long_time()-s;
		char *cp = "(unknown)";
		int dnserr = retval;

		if ((alive_only)&&(ret>0)) retval = 0;
		t /= 1000000;
		if (retval==0)
			{ 
			int ret_type = 0;

			if ((strict)&&(!alive_only))
				ret_type = have_correct_answer(qry.type,packet,end); else ret_type = qry.type;

			if (!ret_type)
				{
				printf("DNS FAILED:  %0.3f seconds response - returned type did not match\n",t);
				return STATE_WARNING;
				}
			printf("DNS OK: %0.3f seconds response for %s/%s, %d bytes\n",t,qry.name,rr_name_by_id(qry.type),ret); 
			return STATE_OK; 
			}
		if (retval==20) { printf("DNS FAILED: %0.3f seconds - TIME-OUT\n",t); return STATE_CRITICAL; }

		switch (dnserr)
			{
			case 198: cp="Connect failed"; retval=STATE_CRITICAL; break;
			case 199: cp="Write failed"; retval=STATE_CRITICAL; break;
			case DNSERR_FORMATERR: cp="Format Error"; retval=STATE_WARNING; break;
			case DNSERR_SERVFAIL: cp="Server failure"; retval=STATE_WARNING; break;
			case DNSERR_NXDOMAIN: 
				cp="NXDOMAIN";
				if (qry.class==1) retval=STATE_WARNING; else retval=STATE_OK; 
				break;
			case DNSERR_NOTIMPL: 
				cp="Not implemented";
				if (qry.class==1) retval=STATE_WARNING; else retval=STATE_OK; 
				break;
			case DNSERR_REFUSED: 
				cp="Refused"; 
				if (qry.class==1) retval=STATE_WARNING; else retval=STATE_OK; 
				break;
			}

		printf("DNS FAILED: %0.3f seconds, error code %d - %s\n",t,dnserr,cp);
		return retval;
		}

	return 0;
}
