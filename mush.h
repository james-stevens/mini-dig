/*****************************************************************
*                                                                *
*    (c) Copyright 2000-2020 JRCS Ltd  - All Rights Reserved     *
*                                                                *
*****************************************************************/


#ifndef _INCLUDE_MUSH_H_
#define _INCLUDE_MUSH_H_

extern unsigned char * mush_name(char * inname, unsigned char * output, int * outlen);
extern unsigned char * demush_name(unsigned char * data,unsigned char * end,unsigned char * pos,char * output);
extern unsigned char * demush_addr(unsigned char * data,unsigned char * end,unsigned char * pos,char * output);

#endif
