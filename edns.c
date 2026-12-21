/*****************************************************************
*                                                                *
*    (c) Copyright 2000-2020 JRCS Ltd  - All Rights Reserved     *
*                                                                *
*****************************************************************/

#include <stdio.h>
#include <arpa/nameser.h>

#include "log_message.h"
#include "dns.h"
#include "edns.h"
#include "pkt_offsets.h"


int process_edns(unsigned char * packet, unsigned char ** in_end,struct edns_data * edns)
{
uint16_t t;
int loop;
unsigned char * end = *in_end;
struct dnshdr_st h;
struct rrhdr_st r;
unsigned char *p = packet;

	if (edns) memset(edns,0,sizeof(struct edns_data));

	/* quick test for no EDNS0 */
	if ((packet[DNS_OFFSET_AR]==0)&&(packet[DNS_OFFSET_AR+1]==0)) return 0;

	display_dns_packet(packet,*in_end);

	if ((p = read_dns_hdr(p,end,&h)) == NULL) return -1;

	if ((h.qd < 1)||(h.ar == 0)) return 0;

	for(loop=0;loop<h.qd;loop++) if ((p = skip_qd_hdr(packet,p,end)) == NULL) return 0;
	for(loop=0;loop<h.an;loop++) if ((p = skip_rr(packet,p,end)) == NULL) return 0;
	for(loop=0;loop<h.ns;loop++) if ((p = skip_rr(packet,p,end)) == NULL) return 0;

	for(loop=0;loop<h.ar;loop++) {
		unsigned char * ret_end = p;
		if ((p = read_rr_hdr(packet,p,end,&r,"EDNS")) == NULL) {
			logmsg(MSG_QUERY_PROGRESS,"read_rr_hdr in process_edns returned NULL\n");
			return -1;
			}
		p += r.rdlen;
		if (r.type != RR_OPT) continue;

		if (edns) {
			edns->return_buffer_size = r.class;
			if (edns->return_buffer_size > MAX_EDNS_PACKET) edns->return_buffer_size = MAX_EDNS_PACKET;
			edns->flags = r.ttl;
			}
		p = packet + DNS_OFFSET_AR; GETSHORT(t,p);
		t--;
		p = packet + DNS_OFFSET_AR; PUTSHORT(t,p);
		if (in_end!=NULL) *in_end = ret_end;
		return 1;
		}

	return 0;
}



void display_edns(struct edns_data * edns)
{
	if (!edns) return;
	log_message(MSG_NORMAL,"EDNS.return_buffer_size = %d\n",edns->return_buffer_size);
	log_message(MSG_NORMAL,"EDNS.flags = %08X\n",edns->flags);
}



int add_edns(unsigned char * packet, unsigned char ** in_end,struct edns_data * edns)
{
unsigned char *p;
unsigned short ar;

	if (log_level(MSG_DEBUG_HIGH)) display_dns_packet(packet,*in_end);

	if ((!edns)||(!in_end)) 
		{
		log_message(MSG_NORMAL,"ERROR: Parameter error in add_edns\n");
		return -1;
		}

	p = packet + DNS_OFFSET_AR; GETSHORT(ar,p); ar++;
	p = packet + DNS_OFFSET_AR; PUTSHORT(ar,p);

	p = *in_end;

	*p++ = 0; // NAME / Always ROOT
	PUTSHORT(RR_OPT,p); // TYPE / OPT
	PUTSHORT(edns->return_buffer_size,p); // CLASS / Buffer size
	PUTLONG(edns->flags,p); // TTL / Flags
	if (!edns->payload_len) PUTSHORT(0,p); // RDLEN
	else {
		PUTSHORT(edns->payload_len,p);
		MEMCPY(p,edns->payload,edns->payload_len); p += edns->payload_len;
		}

	*in_end = p;

	if (log_level(MSG_DEBUG)) display_dns_packet(packet,*in_end);
	return 0;
}
