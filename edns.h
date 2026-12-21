/*****************************************************************
*                                                                *
*    (c) Copyright 2000-2020 JRCS Ltd  - All Rights Reserved     *
*                                                                *
*****************************************************************/

#ifndef _INCLUDE_EDNS_H_
#define _INCLUDE_EDNS_H_

#define MAX_EDNS_PACKET	8192
#define DEF_EDNS_PACKET	4096
#define DNS_SEC_FLAG 0x00008000

#define EDNS_EXTRA_SIZE 11

struct edns_data {
	uint32_t return_buffer_size;
	uint32_t flags;
	uint16_t payload_len;
	unsigned char payload[1000];
	};

extern int process_edns(unsigned char * packet, unsigned char ** end,struct edns_data * edns);
extern void display_edns(struct edns_data * edns);
extern int add_edns(unsigned char * packet, unsigned char ** in_end,struct edns_data * edns);

#endif // _INCLUDE_EDNS_H_
