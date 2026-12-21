/*****************************************************************
*                                                                *
*    (c) Copyright 2009-2020 JRCS Ltd  - All Rights Reserved     *
*                                                                *
*****************************************************************/

#ifndef _BASE_64_INCLUDE_
#define _BASE_64_INCLUDE_

extern int base64decode(char * source, unsigned char * dest);
extern void base64encode(unsigned char * source, int srclen, char * dest);

#endif // _BASE_64_INCLUDE_
