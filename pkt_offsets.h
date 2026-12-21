#ifndef _INCLUDE_UDP_PKT_H_
#define _INCLUDE_UDP_PKT_H_
#define IP_HEADER_LEN           20
#define UDP_HEADER_LEN          8
#define DNS_OFFSET_ID           0
#define DNS_OFFSET_FLAG_A       2
#define DNS_OFFSET_FLAG_B       3
#define DNS_OFFSET_FLAGS        2
#define DNS_OFFSET_QD           4  // QUERY
#define DNS_OFFSET_AN           6  // ANSWER
#define DNS_OFFSET_NS           8  // AUTHORITY
#define DNS_OFFSET_AR           10 // ADDITIONAL
#define DNS_HEADER_LEN          12

#define DNS_SOA_REVERSE_SERIAL_OFFSET   -20

#define DNS_SIZE_TYPE           2
#define DNS_SIZE_CLASS          2
#define DNS_SIZE_TTL            4
#define DNS_SIZE_RDLEN          2
#define DNS_SIZE_SOA_SERIAL     4
#define DNS_SIZE_SOA_MINIMUM    4

#endif // _INCLUDE_UDP_PKT_H_
