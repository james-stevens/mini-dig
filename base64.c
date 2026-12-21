/*****************************************************************
*                                                                *
*    (c) Copyright 2009-2020 JRCS Ltd  - All Rights Reserved     *
*                                                                *
*****************************************************************/

#include <stdio.h>

#define MSG_BASE64 MSG_DEBUG_HIGH

#include "log_message.h"
#include "base64.h"

signed char decode64map[256] = { -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 62, -1, -1, -1, 63, 52, 53,
    54, 55, 56, 57, 58, 59, 60, 61, -1, -1, -1, -1, -1, -1, -1, 0, 1, 2,
    3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
    20, 21, 22, 23, 24, 25, -1, -1, -1, -1, -1, -1, 26, 27, 28, 29, 30,
    31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45,
    46, 47, 48, 49, 50, 51, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1 };

static char * encode64map = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

int base64decode(char * source, unsigned char * dest)
{
unsigned char * cp = dest,*sp = (unsigned char *) source;
unsigned long i = 0;
unsigned char l = 0;
unsigned char  * end = (unsigned char *)(source + strlen(source)+5);

	logmsg(MSG_BASE64,"base64decode '%s'\n",source);
	while((decode64map[sp[0]]!=-1)&&(decode64map[sp[1]]!=-1)&&(sp<end))
		{
		logmsg(MSG_BASE64,"so far %ld [%d,%d]->(%s)\n",cp - dest,decode64map[sp[0]],decode64map[sp[1]],sp);
		if (decode64map[sp[3]]==-1) l=3;
		if (decode64map[sp[2]]==-1) l=2;
		if (l==2)
			{
			i = ((decode64map[sp[0]] * 64) + decode64map[sp[1]]) * 64 * 64;
			cp[0] = ((i >> 16) % 256);
			cp++;
			sp += 2;
			}
		else if (l==3)
			{
			i = ((((decode64map[sp[0]] * 64) + decode64map[sp[1]]) * 64) + decode64map[sp[2]]) * 64;
			cp[0] = ((i >> 16) % 256);
			cp[1] = ((i >> 8) % 256);
			cp += 2;
			sp += 3;
			}
		else
			{
			i = (((((decode64map[sp[0]] * 64) + decode64map[sp[1]]) * 64) + decode64map[sp[2]]) * 64) + decode64map[sp[3]];
			cp[0] = ((i >> 16) % 256);
			cp[1] = ((i >> 8) % 256);
			cp[2] = (i % 256);
			cp += 3;
			sp += 4;
			}
		}
	*cp = 0;
	return cp - dest;
}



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



#ifdef BASE64TESTMODE
int main(int argc,char * argv[])
{
char out[1000];
unsigned char in[1000];
int len,olen,loop;

	len = SPRINTF(in,"%c%c%c%c\n",1,2,0,3);
	printf("len = %d\n",len);

	base64encode(in,len,out);
	puts(out);
	memset(in,0,sizeof(in));

	olen = base64decode(out,in);
	printf("olen = %d\n",olen);
	for(loop=0;loop<olen;loop++) printf("%02X ",in[loop]);
	puts("");
}
#endif
