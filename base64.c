/*****************************************************************
*                                                                *
*    (c) Copyright 2009-2020 JRCS Ltd  - All Rights Reserved     *
*                                                                *
*****************************************************************/

#include "base64.h"

static char * encode64map = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

void base64encode(unsigned char * source, int srclen, char * dest)
{
unsigned long i;
char * cp;
unsigned char *sp;

	cp = dest; *cp = 0;
	sp = source;
	while(srclen > 0)
		{
		if (srclen==1)
			{
			i = sp[0] * 256 * 256;
			cp[0]=encode64map[(i >> 18) % 64];
			cp[1]=encode64map[(i >> 12) % 64];
			cp[2] = cp[3] = '=';
			sp++;
			srclen -= 1;
			}
		else if (srclen==2)
			{
			i = (((sp[0] * 256) + sp[1]) * 256);
			cp[0]=encode64map[(i >> 18) % 64];
			cp[1]=encode64map[(i >> 12) % 64];
			cp[2]=encode64map[(i >> 6) % 64];
			cp[3] = '=';
			sp += 2;
			srclen -= 2;
			}
		else
			{
			i = (((sp[0] * 256) + sp[1]) * 256) + sp[2];
			cp[0]=encode64map[(i >> 18) % 64];
			cp[1]=encode64map[(i >> 12) % 64];
			cp[2]=encode64map[(i >> 6) % 64];
			cp[3]=encode64map[i % 64];
			sp += 3;
			srclen -= 3;
			}
		cp += 4;
		}
	*cp = 0;
}
