/* ------------------------------------------------------------------------
    CS-455  Advanced Computer Networking
    Simplified Packet Analysis Programming Projects
    Designed By:        Dr. Mohamed Aboutabl  (c) 2026

    Implemented By:     Student Name
    File Name:          mypcap.c

---------------------------------------------------------------------------*/

#include "mypcap.h"

/*-----------------   GLOBAL   VARIABLES   --------------------------------*/
FILE       *pcapInput  =  NULL ;        // The input PCAP file
bool        bytesOK ;   // Does the capturer's byte ordering same as mine?
                        // Affects the global PCAP header and each packet's header

bool        microSec ;  // is the time stamp in Sec+microSec ?  or is it Sec+nanoSec

double      baseTime ;  // capturing time of the very 1st packet in this file
bool        baseTimeSet = false ;

int         packetNum = 0 ;  // Packet counter

/* ***************************** */
/*          PROJECT 1            */
/* ***************************** */

/*-------------------------------------------------------------------------*/
void errorExit( char *str )
{
    if (str) puts(str) ;
    if ( pcapInput  )  fclose ( pcapInput  ) ;
    exit( EXIT_FAILURE );
}

/*-------------------------------------------------------------------------*/
void cleanUp( )
{
    if ( pcapInput  )  fclose ( pcapInput  ) ;
}

/*-------------------------------------------------------------------------*/
/*  Additional utility functions                                           */
/*-------------------------------------------------------------------------*/

static uint16_t swap16( uint16_t val )
{
    return (val << 8) | (val >> 8);
}

static uint32_t swap32( uint32_t val )
{
    return ((val << 24) & 0xFF000000) |
           ((val <<  8) & 0x00FF0000) |
           ((val >>  8) & 0x0000FF00) |
           ((val >> 24) & 0x000000FF);
}

/*-------------------------------------------------------------------------*/
/*  Open the input PCAP file 'fname'
    and read its global header into buffer 'p'
    Side effects:
        - Set the global FILE *pcapInput to the just-opened file
        - Properly set the global flags: bytesOK  and   microSec
        - If necessary, reorder the bytes of all global PCAP header
          fields except for the magic_number

    Remember to check for incoming NULL pointers

    Returns:  0 on success
             -1 on failure  */

int readPCAPhdr( char *fname , pcap_hdr_t *p)
{
    if ( fname == NULL || p == NULL )
        return -1;

    pcapInput = fopen( fname, "rb" );
    if ( pcapInput == NULL )
        return -1;

    if ( fread( p, sizeof(pcap_hdr_t), 1, pcapInput ) != 1 )
        return -1;

    // Determine byte ordering and timestamp precision from magic number
    if ( p->magic_number == 0xA1B2C3D4 )
    {
        bytesOK  = true;
        microSec = true;
    }
    else if ( p->magic_number == 0xA1B23C4D )
    {
        bytesOK  = true;
        microSec = false;
    }
    else if ( p->magic_number == 0xD4C3B2A1 )
    {
        bytesOK  = false;
        microSec = true;
        p->magic_number = 0xA1B2C3D4;
    }
    else if ( p->magic_number == 0x4D3CB2A1 )
    {
        bytesOK  = false;
        microSec = false;
        p->magic_number = 0xA1B23C4D;
    }
    else
    {
        return -1;
    }

    if ( !bytesOK )
    {
        p->version_major = swap16( p->version_major );
        p->version_minor = swap16( p->version_minor );
        p->thiszone      = (int32_t) swap32( (uint32_t) p->thiszone );
        p->sigfigs       = swap32( p->sigfigs );
        p->snaplen       = swap32( p->snaplen );
        p->network       = swap32( p->network );
    }

    return 0;
}

/*-------------------------------------------------------------------------*/
/* Print the global header of the PCAP file from buffer 'p'                */
void printPCAPhdr( const pcap_hdr_t *p )
{
    printf("magic number %X\n"                              , p->magic_number );
    printf("major version %u\n"                             , p->version_major );
    printf("minor version %u\n"                             , p->version_minor );
    printf("GMT to local correction %d seconds\n"           , p->thiszone );
    printf("accuracy of timestamps %u\n"                    , p->sigfigs );
    printf("Cut-off max length of captured packets %u\n"    , p->snaplen );
    printf("data link type %u\n"                            , p->network );
}

/*-------------------------------------------------------------------------*/
/*  Read the next packet (Header and entire ethernet frame)
    from the previously-opened input  PCAP file 'pcapInput'
    Must check for incoming NULL pointers and incomplete frame payload

    If this is the very first packet from the PCAP file, set the baseTime

    Returns true on success, or false on failure for any reason */

bool getNextPacket( packetHdr_t *p , uint8_t  ethFrame[]  )
{
    if ( p == NULL || ethFrame == NULL || pcapInput == NULL )
        return false;

    if ( fread( p, sizeof(packetHdr_t), 1, pcapInput ) != 1 )
        return false;

    if ( !bytesOK )
    {
        p->ts_sec   = swap32( p->ts_sec );
        p->ts_usec  = swap32( p->ts_usec );
        p->incl_len = swap32( p->incl_len );
        p->orig_len = swap32( p->orig_len );
    }

    if ( fread( ethFrame, 1, p->incl_len, pcapInput ) != p->incl_len )
        return false;

    if ( !baseTimeSet )
    {
        if ( microSec )
            baseTime = (double)p->ts_sec + (double)p->ts_usec / 1000000.0;
        else
            baseTime = (double)p->ts_sec + (double)p->ts_usec / 1000000000.0;
        baseTimeSet = true;
    }

    packetNum++;

    return true;
}

/*-------------------------------------------------------------------------*/
/* print packet's capture time (relative to the base time),
   the original packet's length in bytes, and the included length */

void printPacketMetaData( const packetHdr_t *p  )
{
    double currentTime;

    if ( microSec )
        currentTime = (double)p->ts_sec + (double)p->ts_usec / 1000000.0;
    else
        currentTime = (double)p->ts_sec + (double)p->ts_usec / 1000000000.0;

    double relativeTime = currentTime - baseTime;

    printf("%6d %14.6f %6u / %6u " , packetNum, relativeTime, p->orig_len, p->incl_len );
}

/*-------------------------------------------------------------------------*/
/* Print the packet's captured data starting with its ethernet frame header
   and moving up the protocol hierarchy
   Recall that all multi-byte data is in Network-Byte-Ordering
*/

void printPacket( const etherHdr_t *frPtr )
{
    char        ipBuf[MAXIPv4ADDRLEN] ,
                macBuf[MAXMACADDRLEN] ;

    uint16_t    ethType;

    if ( frPtr == NULL )
        return;

    ethType = ntohs( frPtr->eth_type );

    // If this is NOT an IPv4 packet, print Source/Destination MAC addresses
    if ( ethType != PROTO_IPv4 )
    {
        macToStr( frPtr->eth_srcMAC, macBuf );
        printf("%-20s ", macBuf );
        macToStr( frPtr->eth_dstMAC, macBuf );
        printf("%-20s ", macBuf );
    }

    switch( ethType )
    {
        case PROTO_ARP:
        {
            arpMsg_t *arpPtr = (arpMsg_t *)((uint8_t *)frPtr + sizeof(etherHdr_t));
            printARPinfo( arpPtr );
            return ;
        }

        case PROTO_IPv4:
        {
            ipv4Hdr_t *ipPtr = (ipv4Hdr_t *)((uint8_t *)frPtr + sizeof(etherHdr_t));
            // Print Source/Destination IP addresses
            ipToStr( ipPtr->ip_srcIP, ipBuf );
            printf("%-20s ", ipBuf );
            ipToStr( ipPtr->ip_dstIP, ipBuf );
            printf("%-20s ", ipBuf );
            printIPinfo( ipPtr );
            return ;
        }

        default:
             printf( "Protocol %hu Not Supported Yet" , ethType ) ;
             return ;
    }
}

/*-------------------------------------------------------------------------*/
/* Print ARP messages */

void printARPinfo( const arpMsg_t *p )
{
    char ipBuf1[MAXIPv4ADDRLEN], ipBuf2[MAXIPv4ADDRLEN] ;
    char macBuf[MAXMACADDRLEN] ;
    uint16_t op ;

    printf("%-8s " , "ARP" );

    op = ntohs( p->arp_oper );

    switch( op )
    {
        case ARPREQUEST:
            printf("Who has %s ? " , ipToStr( p->arp_tpa, ipBuf1 ) );
            printf("Tell %s" , ipToStr( p->arp_spa, ipBuf2 ) ) ;
            break ;

        case ARPREPLY:
            printf("%s is at %s" , ipToStr( p->arp_spa, ipBuf1 ),
                                   macToStr( p->arp_sha, macBuf ) ) ;
            break ;

        default:
            printf("Invalid ARP Operation %4x" , op );
            break ;
    }
}

/*-------------------------------------------------------------------------*/
/* Print IP datagram and upper protocols
   Recall that all multi-byte data is in Network-Byte-Ordering
*/

void    printIPinfo ( const ipv4Hdr_t *q )
{
    void       *nextHdr ;
    icmpHdr_t  *ic ;
    unsigned   ipHdrLen, ipPayLen , dataLen=0 , optLen = 0;

    // Calculate the IP header length in bytes (IHL field * 4)
    ipHdrLen = (q->ip_verHlen & 0x0F) * 4;

    // Calculate the IP payload length (total length - header length)
    ipPayLen = ntohs(q->ip_totLen) - ipHdrLen;

    optLen   = ipHdrLen  - sizeof( ipv4Hdr_t ) ; // The minimum IP header is 20 bytes
    nextHdr  = (void *) ( (uint8_t *) q + ipHdrLen ) ;

    switch ( q->ip_proto )
    {
        case PROTO_ICMP:
        {
            printf( "%-8s " , "ICMP" ) ;
            printf("IP_HDR{ Len=%u incl. %u options bytes}" , ipHdrLen, optLen );
            ic = (icmpHdr_t *) nextHdr;
            unsigned icmpHdrLen = printICMPinfo( ic );
            dataLen = ipPayLen - icmpHdrLen;
            break ;
        }

        case PROTO_TCP:
            printf( "%-8s " , "TCP" ) ;
            printf("IP_HDR{ Len=%u incl. %u options bytes}" , ipHdrLen, optLen );
            break ;

        case PROTO_UDP:
            printf( "%-8s " , "UDP" ) ;
            printf("IP_HDR{ Len=%u incl. %u options bytes}" , ipHdrLen, optLen );
            break ;

        default:
            printf( "%8x %s" , q->ip_proto , "Protocol is Not Supported Yet" ) ;
            return ;
    }

    printf(" AppData=%5u" , dataLen ) ;
}

/*-------------------------------------------------------------------------*/
/* Print the ICMP info
   Recall that all multi-byte data is in Network-Byte-Ordering
   Returns length of the ICMP header in bytes
*/

unsigned printICMPinfo( const icmpHdr_t *p )
{
    unsigned icmpHdrLen = sizeof( icmpHdr_t ) ;
    uint16_t    *id , *seqNum ;

    id     = (uint16_t *) &(p->icmp_line2[0]) ;
    seqNum = (uint16_t *) &(p->icmp_line2[2]) ;

    printf(" ICMP_HDR{ "  ) ;

    switch ( p->icmp_type )
    {
      case ICMP_ECHO_REPLY:
        if ( p->icmp_code == 0 )
            printf("Echo Reply   :id=%5u, seq=%5u" , ntohs(*id), ntohs(*seqNum) );
        else
            printf( "Echo Reply   : %19s %3d" , "INVALID Code:" , p->icmp_code ) ;
        break ;

      case ICMP_ECHO_REQUEST:
        if ( p->icmp_code == 0 )
            printf("Echo Request :id=%5u, seq=%5u" , ntohs(*id), ntohs(*seqNum) );
        else
            printf( "Echo Request : %19s %3d" , "INVALID Code:" , p->icmp_code ) ;
        break ;

      default:
        printf("Type  %3d , code %3d Not Yet Supported" , p->icmp_type, p->icmp_code );
    }
    printf( "}" );

    return icmpHdrLen ;
}

/*-------------------------------------------------------------------------*/
/*               Suggested Utility Functions                               */
/*-------------------------------------------------------------------------*/

/* Convert IPv4 address 'ip' into a dotted-decimal string in 'ipBuf'.
   Returns 'ipBuf'  */

char * ipToStr( const IPv4addr ip , char *ipBuf )
{
    sprintf(ipBuf, "%u.%u.%u.%u", ip.byte[0], ip.byte[1], ip.byte[2], ip.byte[3]);
    return ipBuf;
}

/*-------------------------------------------------------------------------*/
/*  Convert a MAC address to the format xx:xx:xx:xx:xx:xx
    in the caller-provided 'buf' whose maximum 'size' is given
    Do not overflow this buffer
    Returns 'buf'  */

char *macToStr( const uint8_t *p , char *buf )
{
    if ( p == NULL || buf == NULL )
        return buf;

    sprintf( buf, "%02x:%02x:%02x:%02x:%02x:%02x",
             p[0], p[1], p[2], p[3], p[4], p[5] );

    return buf ;
}
