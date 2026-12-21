/*****************************************************************
*																*
*	(c) Copyright 2009-2020 JRCS Ltd  - All Rights Reserved	 *
*																*
*****************************************************************/

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <ctype.h>
#include <time.h>
#include <arpa/nameser.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <arpa/inet.h>


#include "liball.h"
#include "dns.h"
#include "mush.h"
#include "base64.h"
#include "pkt_offsets.h"
#include "log_message.h"

static char * prefix_tag = "]]";



char * rr_names[] = {
	"INVALID","A","NS","MD","MF","CNAME","SOA","MB","MG","MR","NULL","WKS","PTR",
	"HINFO","MINFO","MX","TXT","RP","AFSDB","X25","ISDN","RT","NSAP","NSAP_PTR",
	"SIG","KEY","PX","GPOS","AAAA","LOC","NXT","EID","NIMLOC","SRV","ATMA","NAPTR",
	"KX","CERT","A6","DNAME","SINK","OPT","APL","DS","SSHFP","IPSECKEY","RRSIG",
	"NSEC","DNSKEY","DHCID","NSEC3","NSEC3PARAM",
	"SPF","UINFO","UID","GID","UNSPEC", "UNSPEC",
	"URI",
	"TKEY","TSIG","IXFR","AXFR","MAILB","MAILA","ANY", NULL };

byte_t valid_chars[256];
int valid_chars_need_set_up = 1;



int all_numeric(char * name)
{
char * cp;

	for(cp=name;*cp;cp++) if (!isdigit(*cp)) return 0;
	return 1;
}



int rr_name_to_id(char * rr_name)
{
int loop;

	if (all_numeric(rr_name)) return atoi(rr_name);

	if (strcasecmp(rr_name,"ANY")==0) return RR_ANY;
	if (strcasecmp(rr_name,"URI")==0) return RR_URI;
	if (strcasecmp(rr_name,"TKEY")==0) return RR_TKEY;
	if (strcasecmp(rr_name,"TSIG")==0) return RR_TSIG;
	if (strcasecmp(rr_name,"IXFR")==0) return RR_IXFR;
	if (strcasecmp(rr_name,"AXFR")==0) return RR_AXFR;
	if (strcasecmp(rr_name,"MAILB")==0) return RR_MAILB;
	if (strcasecmp(rr_name,"MAILA")==0) return RR_MAILA;
	if (strcasecmp(rr_name,"WALLET")==0) return RR_WALLET;

	for(loop=0;rr_names[loop];loop++)
		if (strcasecmp(rr_name,rr_names[loop])==0) return loop;

	return -1;
}



char * rr_name_by_id(int id)
{
static int max_rr = -1;
int loop;
static char buf[100];

	if (max_rr==-1)
		{
		for(loop=0;rr_names[loop];loop++);
		max_rr = loop;
		}

	switch(id)
		{
		case RR_URI: return "URI"; break;
		case RR_TKEY: return "TKEY"; break;
		case RR_TSIG: return "TSIG"; break;
		case RR_IXFR: return "IXFR"; break;
		case RR_AXFR: return "AXFR"; break;
		case RR_MAILB: return "MAILB"; break;
		case RR_MAILA: return "MAILA"; break;
		case RR_WALLET: return "WALLET"; break;
		case RR_ANY: return "ANY"; break;

		case RR_OPT_WILD: return "OPT_WILD"; break;
		case RR_OPT_TTL: return "OPT_TTL"; break;
		case RR_OPT_FOLLOW: return "OPT_FOLLOW"; break;
		case RR_OPT_GROUPS: return "OPT_GROUPS"; break;
		}

	if (id < max_rr) return rr_names[id];
	sprintf(buf,"TYPE%d",id);
	return buf;
}



char * class_by_id(int id)
{
static char buf[10];

	switch(id) {
		case CLASS_IN: return "IN"; break;
		case CLASS_CHAOS: return "CHAOS"; break;
		case CLASS_NONE: return "NONE"; break;
		case CLASS_ANY: return "ANY"; break;
		}

	sprintf(buf,"%d",id);
	return buf;
}




byte_t * read_dns_hdr(byte_t * packet,byte_t * end,struct dnshdr_st *h)
{
byte_t * p = packet;

	if ((p+DNS_HEADER_LEN) > end) return NULL;

	GETSHORT(h->id,p);
	h->flags_1 = *p++;
	h->flags_2 = *p++;

	GETSHORT(h->qd,p);
	GETSHORT(h->an,p);
	GETSHORT(h->ns,p);
	GETSHORT(h->ar,p);

	log_message(MSG_PACKET_TRACE,"%s DNS HDR: id=%04X, flags_1=%02X, flags_2=%02X, qd=%d, an=%d, ns=%d, ar=%d\n",prefix_tag,h->id,h->flags_1,h->flags_2,h->qd,h->an,h->ns,h->ar);
	return p;
}



void init_valid_chars()
{
int loop;
byte_t * extra = (byte_t *) ":!@+%-./_*#$",*cp;

	if (!valid_chars_need_set_up) return;

	memset(valid_chars,0,sizeof(valid_chars));

	for(loop='a';loop<='z';loop++) valid_chars[loop]=1;
	for(loop='0';loop<='9';loop++) valid_chars[loop]=1;
	for(cp=extra;*cp;cp++) valid_chars[*cp] = 1;

	valid_chars_need_set_up = 0;
}



byte_t * display_rrs(byte_t * packet, byte_t * end,byte_t * pos,char * log,char * log_long,int num,int like_bind)
{
byte_t *p = pos;
struct rrhdr_st rr;

	if (num==0) return pos;

	if (like_bind&BIND_VERBOSE) printf("\n;; %s SECTION:\n",log_long);

	log_message(MSG_PACKET_TRACE_HIGH,"%s: %d records\n",log,num);
	for(int loop=0;loop<num;loop++)
		{
		if (p >= end) { log_message(MSG_NORMAL,"ERROR: over flow end of packet in %s at RR %d of %d\n",log,loop,num); break; }
		if ((p = read_rr_hdr(packet,p,end,&rr,log))==NULL) {
			log_message(MSG_DEBUG,"read_rr_hdr failed on '%s' %d\n",log,loop);
			return NULL;
			}

		if (like_bind) {
			char buf[16384];
			strcat(rr.name,". ");
			rr_to_text(rr.type,packet,p,rr.rdlen,buf);
			if (like_bind&BIND_VERBOSE)
				printf("%-25s%-9u%-8s%-8s%s\n",rr.name,rr.ttl,class_by_id(rr.class),rr_name_by_id(rr.type),buf);
			else
				puts(buf);
			}

		p += rr.rdlen;
		}

	return p;
}



char * rcode_to_text(int rcode)
{
	switch(rcode) {
		case 0 : return "NOERROR"; break;
		case 1 : return "FORMAT"; break;
		case 2 : return "SERVFAIL"; break;
		case 3 : return "NXDOMAIN"; break;
		case 4 : return "NOTIMP"; break;
		case 5 : return "REFUSED"; break;
		case 16 : return "BASVERS"; break;
		}
	return "Unknown";
}



char * op_to_text(int op)
{
	switch(op) {
		case 0 : return "QUERY"; break;
		case 1 : return "INVERSE"; break;
		case 2 : return "STATUS/RQ"; break;
		}
	return "Unknown";
}



byte_t * do_display_dns_packet(byte_t * packet, byte_t * end,char * file, int line, const char * func,int like_bind)
{
char * err="";
byte_t *p = packet;
struct dnshdr_st h;
struct rrhdr_st rr;
int loop;

	if ((!like_bind)&&(!log_level(MSG_PACKET_TRACE|MSG_DEBUG))) return packet;

	prefix_tag = ">>";
	log_message(MSG_PACKET_TRACE,"-------------------------------------------------\n");
	log_message(MSG_PACKET_TRACE,"Display Packet called from %s() at line %d in %s with %ld bytes\n",func,line,file,end-packet);
	log_message(MSG_PACKET_TRACE,"-------------------------------------------------\n");
	if ((p = read_dns_hdr(p,end,&h))==NULL) {
		log_message(MSG_PACKET_TRACE,"ERROR: header failed to decode\n");
		return p;
		}

	if (like_bind&BIND_VERBOSE) {
		char flags[100]="\0",*x=flags;
		if (h.flags_1&0x80) x += sprintf(x," qr");
		if (h.flags_1&0x04) x += sprintf(x," aa");
		if (h.flags_1&0x02) x += sprintf(x," tc");
		if (h.flags_1&0x01) x += sprintf(x," rd");
		if (h.flags_2&0x80) x += sprintf(x," ra");
		if (h.flags_2&0x40) x += sprintf(x," cd");
		if (h.flags_2&0x20) x += sprintf(x," ad");
		printf(";;\n;; HEADER: opcode: %s, status: %s, id: %d\n",op_to_text((h.flags_1 >> 3) & 0xf),rcode_to_text(h.flags_2&0xf),h.id);
		printf(";; flags:%s; QUERY: %d, ANSWER: %d, AUTHORITY: %d, ADDITIONAL: %d\n",flags,h.qd,h.an,h.ns,h.ar);
		}

	for(loop=0;loop<h.qd;loop++)
		{
		if (p > end) { log_message(MSG_PACKET_TRACE,"ERROR: over flow end of packet in QD\n"); break; }
		if ((p = read_qd_hdr(packet,p,end,&rr))==NULL) return p;
		if (like_bind&BIND_VERBOSE) {
			strcat(rr.name,".");
			printf("\nQUESTION SECTION:\n%-25s%-8s%-8s\n",rr.name,class_by_id(rr.class),rr_name_by_id(rr.type));
			}
		}

	if ((p = display_rrs(packet,end,p,"AN","ANSWER",h.an,like_bind))==NULL) { p=end; err="AN overflow"; goto END; }
	if ((like_bind)&&(!(like_bind&BIND_VERBOSE))) return p;
	if ((p = display_rrs(packet,end,p,"NS","AUTHORITY",h.ns,like_bind))==NULL) { p=end; err="NS overflow"; goto END; }
	if ((p = display_rrs(packet,end,p,"AR","ADDITIONAL",h.ar,like_bind))==NULL) { p=end; err="AR overflow"; goto END; }

END:
	log_message(MSG_PACKET_TRACE,"p=%ld, end=%ld (%s)\n",p-packet,end-packet,err);
	log_message(MSG_PACKET_TRACE,"-------------------------------------------------\n");
	prefix_tag = "]]";
	return p;
}




byte_t * read_soa(byte_t * packet,byte_t * pos,byte_t * end,struct soa_st *soa)
{
byte_t *p = pos;

	if ((p = demush_name(packet,end,p,soa->mname)) == NULL) return NULL;
	if ((p = demush_addr(packet,end,p,soa->rname)) == NULL) return NULL;
	GETLONG(soa->serial,p); if (p >= end) return NULL;
	GETLONG(soa->refresh,p); if (p >= end) return NULL;
	GETLONG(soa->retry,p); if (p >= end) return NULL;
	GETLONG(soa->expire,p); if (p >= end) return NULL;
	GETLONG(soa->minimum,p); if (p > end) return NULL;

	return p;
}



byte_t * skip_qd_hdr(byte_t * UNUSED(packet),byte_t * pos,byte_t * end)
{
byte_t * p = pos;

	while(*p) { p += *p+1; if (p>=end) return NULL; }
	p++;
	p += DNS_SIZE_TYPE;  if (p>= end) return NULL;
	p += DNS_SIZE_CLASS; if (p> end) return NULL;

	return p;
}

byte_t * skip_rr(byte_t * UNUSED(packet),byte_t * pos,byte_t * end)
{
uint16_t rdlen; 
byte_t * p = pos;

	while(*p) { 
		if (*p&0xc0) { p += 2; goto CONT; }
		p += *p+1; 
		}
	p++;
CONT:
	if (p>=end) return NULL; 
	p += DNS_SIZE_TYPE;  if (p>= end) return NULL;
	p += DNS_SIZE_CLASS; if (p> end) return NULL;
	p += DNS_SIZE_TTL; if (p> end) return NULL;
	GETSHORT(rdlen,p);
	p += rdlen;
	if (p>end) return NULL;

	return p;
}



byte_t * read_qd_hdr(byte_t * packet,byte_t * pos,byte_t * end,struct rrhdr_st *rr)
{
byte_t * p = pos;

	if ((p = demush_name(packet,end,p,rr->name))==NULL) return NULL;

	if (IS_ROOT_ZONE(rr->name)) rr->name[0] = 0;

	GETSHORT(rr->type,p);				   if (p >= end) return NULL;
	GETSHORT(rr->class,p);				  if (p > end) return NULL;
	log_message(MSG_PACKET_TRACE_HIGH,"%s %04lX QD: name='%s', type=%d, class=%d\n",prefix_tag,pos-packet,rr->name,rr->type,rr->class);
	return p;
}



byte_t * read_rr_hdr(byte_t * packet,byte_t * pos,byte_t * end,struct rrhdr_st *rr,char * log)
{
byte_t * p = pos;
char * cp;

	memset(rr,0,sizeof(struct rrhdr_st));
	if ((p = demush_name(packet,end,p,rr->name))==NULL) {
		log_message(MSG_TRACK_RR_HDR,"ERROR on demush_name in read_rr_hdr\n");
		return NULL; }

	if (p >= end) {
		log_message(MSG_TRACK_RR_HDR,"ERROR on name in read_rr_hdr\n");
		return NULL; }

	cp = rr->name + strlen(rr->name) - 1;
	if (*cp=='.') *cp=0;

	GETSHORT(rr->type,p);   if (p >= end) { log_message(MSG_TRACK_RR_HDR,"ERROR %s type in read_rr_hdr\n",rr->name); return NULL; }
	GETSHORT(rr->class,p);  if (p >= end) { log_message(MSG_TRACK_RR_HDR,"ERROR %s class in read_rr_hdr\n",rr->name); return NULL; }
	GETLONG(rr->ttl,p);	 if (p >= end) { log_message(MSG_TRACK_RR_HDR,"ERROR '%s' ttl in read_rr_hdr\n",rr->name); return NULL; }
	GETSHORT(rr->rdlen,p);  if (p > end) { log_message(MSG_TRACK_RR_HDR,"ERROR %s rdlen in read_rr_hdr\n",rr->name); return NULL; }

	if ((p+rr->rdlen) > end) { log_message(MSG_TRACK_RR_HDR,"ERROR rdlen overflow: %s: %ld + %d > %ld\n",rr->name,p-packet,rr->rdlen,end-packet); return NULL; }

	log_message(MSG_PACKET_TRACE_HIGH,"%s %04lX %s: name='%s', type=%d, class=%d, ttl=%u, rdlen=%d\n",
		prefix_tag,pos-packet,log,rr->name,rr->type,rr->class,rr->ttl,rr->rdlen);

	return p;
}



char * rr_to_hex(byte_t UNUSED(type),byte_t *UNUSED(packet),byte_t *pos,int rr_len,char * output)
{
int loop;
char * x = output;

	x += sprintf(x,"\\# %d ",rr_len);
	for(loop=0;loop<rr_len;loop++) x += sprintf(x,"%02x",pos[loop]);
	*x = 0;
	return x;
}



char * rr_to_text(rr_type_t type,byte_t *packet,byte_t *pos,int rr_len,char * output)
{
byte_t *end = pos + rr_len;
int len = rr_len,loop;
struct soa_st soa;
char * x = output;
byte_t *p = pos;
unsigned short s;
unsigned long l;
time_t tm;
struct tm *stm;

	switch(type)
		{
		case RR_RRSIG:
			GETSHORT(s,p);
			strcpy(x,rr_name_by_id(s)); x += strlen(x);
			*x++ = ' ';
			x += sprintf(x,"%u ",*p++);
			x += sprintf(x,"%u ",*p++);
			GETLONG(l,p); x += sprintf(x,"%lu ",l);

			GETLONG(tm,p); 
			stm = localtime(&tm);
			strftime(x,100,"%Y%m%d%H%M%S ",stm);
			x += strlen(x);

			GETLONG(tm,p); 
			stm = localtime(&tm);
			strftime(x,100,"%Y%m%d%H%M%S ",stm);
			x += strlen(x);

			GETSHORT(s,p);
			x += sprintf(x,"%u ",s);

			p = demush_name(packet,end,p,x);
			x += strlen(x);
			*x++ = '.';
			*x++ = ' ';

			base64encode(p,end-p,x);
			break;
		case RR_PTR:
		case RR_CNAME:
		case RR_NS:
			demush_name(packet,p+rr_len,p,x);
			x += strlen(x); *x++ = '.';
			*x = 0;
			break;
		case RR_MX:
			GETSHORT(s,p); x += sprintf(x,"%d ",s);
			demush_name(packet,p+rr_len,p,x);
			x += strlen(x); *x++ = '.';
			*x = 0;
			break;
		case RR_A:
			inet_ntop(AF_INET,p,x,200);
			x += strlen(x);
			break;
		case RR_AAAA:
			inet_ntop(AF_INET6,p,x,200);
			x += strlen(x);
			break;
		case RR_SOA:
			if ((p = read_soa(packet,p,p+rr_len,&soa)) == NULL) 
				{
				log_message(MSG_DEBUG,"display_rr_info: read_soa returned error\n");
				break;
				}

			x += sprintf(x,"%s. %s. %u %d %d %d %d; SER RFH RTY EXP MIN",
				soa.mname,soa.rname,soa.serial,soa.refresh,soa.retry,soa.expire,soa.minimum);
			break;
		case RR_URI:
			GETSHORT(s,p);
			x += sprintf(x,"%u ",s);
			GETSHORT(s,p);
			x += sprintf(x,"%u ",s);
			len -= 4;
			*x++ = '"';
			while(p < end) *x++ = *p++;
			*x++ = '"';
			*x = 0;
			break;
		case RR_WALLET:
		case RR_TXT:
			while(len > 0)
				{
				int ll = *p;
				log_message(MSG_DEBUG_HIGH,"%d bytes of %d\n",*p+1,len);
				if ((p+ll) > end) 
					{
					ll = end - p - 1;
					*x++ = '"';
					MEMCPY(x,p+1,ll);
					x += ll;
					*x++ = ' ';
					*x++ = '.'; *x++ = '.'; *x++ = '.';
					p = end;
					break;
					}
				*x++ = '"';
				MEMCPY(x,p+1,*p);
				x += *p;
				*x++ = '"';
				*x++ = ' ';
				len -= *p;
				len --;
				p += *p;
				p++;
				}
			*x = 0;
			break;
		case RR_DNSKEY:
			GETSHORT(loop,p); 
			x += sprintf(x,"%d ",loop);
			x += sprintf(x,"%d ",*p++);
			x += sprintf(x,"%d ",*p++);
			base64encode(p,end-p,x);
			break;
		case RR_DS:
			GETSHORT(loop,p); 
			x += sprintf(x,"%d ",loop);
			x += sprintf(x,"%d ",*p++);
			x += sprintf(x,"%d ",*p++);
			loop=0;
			while(p<end) 
				{
				x += sprintf(x,"%02X",*p++);
				if (++loop>=28) { *x++ = ' '; loop=0; }
				}
			break;
		default:
			return rr_to_hex(type,packet,pos,rr_len,output);
			break;
		}

	return x;
}





int get_name_len(byte_t * name, byte_t * end)
{
byte_t * p,*nxt;

	p = name;
	while(p<end)
		{
		if ((*p&0xc0)==0xc0) { p += 2; break; }
		else
			if (*p&0xc0) return -1;
		else
			nxt = p+*p+1;
		if (nxt <= end) p = nxt; else return -1;
		if (!*p) { p++; break; }
		}
	if ((p-name) > DNS_HOSTLEN) return -1;
	return (p - name);
}


int serial_higher(unsigned long long old, unsigned long long new)
{
	if (old==new) return 0;
	if (new > old) return 1;

	if ((new < old) && (new < (old - (old / 10)))) return 1;

	return 0;
}


int class_by_name(char * class)
{
	if (strcasecmp(class,"CHAOS")==0) return CLASS_CHAOS;
	if (strcasecmp(class,"IN")==0) return CLASS_IN;
	return CLASS_INVALID;
}
