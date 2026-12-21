/*****************************************************************
*                                                                *
*    (c) Copyright 2009-2020 JRCS Ltd  - All Rights Reserved     *
*                                                                *
*****************************************************************/


#ifndef _INCLUDE_LOG_MESSAGE
#define _INCLUDE_LOG_MESSAGE

#include <stdint.h>
#include <errno.h>
#include <string.h>
#include <syslog.h>
#include <stdlib.h>

#include "liball.h"

#define MSG_NORMAL				0x000001
#define MSG_DEBUG				0x000020
#define MSG_DEBUG_HIGH			0x000040

#define MSG_REASON				0x000100
#define MSG_FILE_LINE			0x000200

#define MSG_PRIORITY			0x00F000
#define LOG_CONV(A) ((A+1)<<12)
#define MSG_PRI_ERR             LOG_CONV(LOG_ERR)

#define MSG_ERROR				(MSG_PRI_ERR|MSG_NORMAL)

#define MSG_FACILITY			0x0F0000

#define MSG_STDOUT				0x100000
#define MSG_STDERR				0x200000
#define MSG_SYSLOG				0x400000
#define MSG_TOFILE				0x800000

typedef uint64_t loglvl_t;
extern loglvl_t reporting_level;
extern void do_log_message(char * file, int line, loglvl_t level,char * fmt,...);
extern void init_log(char * app,loglvl_t level);

#define LEVEL(A) ((A[0]=='x')?xtoi(A+1):strtoul(A,NULL,10))

extern uint64_t long_time();

#define ERRMSG  strerror(errno)

#define log_level(A)	(reporting_level&(A))
#define log_message(A,args...) do { if (log_level(A)) do_log_message(__FILE__,__LINE__,A,## args); } while(0)
#define logmsg(A,args...) do { if (log_level(A)) do_log_message(__FILE__,__LINE__,A,## args); } while(0)

#endif // _INCLUDE_LOG_MESSAGE
