/*****************************************************************
*                                                                *
*    (c) Copyright 2000-2020 JRCS Ltd  - All Rights Reserved     *
*                                                                *
*****************************************************************/


#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <arpa/nameser_compat.h>
#include <arpa/nameser.h>

#include "mush.h"
#include "dns.h"
#include "liball.h"
#include "log_message.h"

#define MSG_DEMUSH_TRACK MSG_REASON

#define MAX_COMPRESS_JUMPS	30 // with reverse IPv6 zones this can get big!

unsigned char * mush_name(char * inname, unsigned char * output, int * outlen)
{
int tint,olen;
unsigned char name[DNS_HOSTSPACE];
unsigned char *src,*dst;
unsigned char *len;

	if (outlen==NULL) outlen = &tint;
	if (IS_ROOT_ZONE(inname))
		{
		if ((outlen)&&(output))
			{
			*outlen = 1;
			*output = 0;
			}
		log_message(MSG_DEBUG,"Mushing '%s' gave 1 byte\n",inname);
		if (output) return (output+1);
		return NULL;
		}

	src = (unsigned char *)inname;
	len = name;
	*len = 0;
	dst = name+1;
	while(*src)
		{
		if (*src=='.')
			{
			if (src[1]==0) break;
			len = dst;
			*dst++ = 0;
			src++;
			}
		else
			{
			*dst = tolower(*src++);
			if (*dst==0xb7) *dst = '.';
			dst++;
			(*len)++;
			}
		}
	*dst++ = 0;
	olen = dst - name;
	if ((outlen)&&(output))
		{
		if (outlen) *outlen = olen;
		memmove(output,name,olen);
		}

	log_message(MSG_DEBUG,"Mushing '%s' gave %d bytes\n",inname,olen);
	if (output) return (output+olen);
	return NULL;
}



unsigned char * demush_name_sub(unsigned char * data,unsigned char * end,unsigned char * pos,char * output,char extra)
{
int one_jump=0;
int loop;
unsigned char *p,*ret = NULL,ch,c2;
unsigned char * o = (unsigned char *)output,*oe = (unsigned char *)(output + DNS_HOSTLEN);

	DO_INIT_VALID_CHARS();

	output[0] = 0;
	p = pos;

	if (pos[0]==0) { *o++ = '.'; *o++ = 0; return p+1; }

	while(*p)
		{
		ch = *p;
		c2 = (ch&0xc0);
		if (c2==0xc0)
			{
			unsigned short s;
			if (one_jump > MAX_COMPRESS_JUMPS)
				{
				log_message(MSG_DEMUSH_TRACK,"ERROR: too many jumps\n");
				return NULL;
				} else one_jump++;
			GETSHORT(s,p);
			s &= 0x3fff;
			if (!ret) ret = p;
			p = data + s;
			}
		else
		if (c2) { *o=0; log_message(MSG_DEMUSH_TRACK,"ERROR: demush don't like length %02X (ch=%02X, c2=%02X) at %ld (%s)\n",*p,ch,c2,p-data,output); return NULL; }
		else
			{
			if (((o+ch) > oe) || ((p+ch) > end))
				{ *o=0; log_message(MSG_DEMUSH_TRACK,"over flow on input or output with %d chars (%s)\n",ch,output); return NULL; }

			for(loop=0;loop<ch;loop++)
				{
				o[loop] = tolower(p[loop+1]);
				if ((!valid_chars[o[loop]])||(o[loop]==extra))
					{
					o[loop+1] = 0;
					log_message(MSG_REASON,"%d (%c) is not a valid char (from tolower(%d)) (%s)\n",o[loop],o[loop],p[loop+1],output);
					return NULL;
					}
				if ((!extra)&&(o[loop]=='.')) o[loop]=0xb7;
				}
			p += ch+1; o += ch;
			if (*p) *o++ = '.';
			}
		if (p>end) { *o=0; log_message(MSG_DEMUSH_TRACK,"ERROR: p > end\n"); return NULL; }
		}

	*o = 0;
	if (o==(unsigned char *)output) strcpy(output,".");

	if (ret==NULL) return p+1; else return ret;
}



unsigned char * demush_name(unsigned char * data,unsigned char * end,unsigned char * pos,char * output)
{
	return demush_name_sub(data,end,pos,output,'.');
}



unsigned char * demush_addr(unsigned char * data,unsigned char * end,unsigned char * pos,char * output)
{
	return demush_name_sub(data,end,pos,output,'\0');
}
