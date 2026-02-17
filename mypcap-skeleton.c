/* ------------------------------------------------------------------------
    CS-455  Advanced Computer Networking
    Simplified Packet Analysis Programming Projects
    Designed By:        Dr. Mohamed Aboutabl  (c) 2020, 2023
    
    Implemented By:     <Write your student full name(s) here >
    File Name:          mypcap.c

---------------------------------------------------------------------------*/

#include "mypcap.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>

/*-----------------   GLOBAL   VARIABLES   --------------------------------*/
FILE       *pcapInput  =  NULL ;        // The input PCAP file
bool        bytesOK ;   // Does the capturer's byte ordering same as mine?
                        // Affects the global PCAP header and each packet's header

bool        microSec ;  // is the time stamp in Sec+microSec ?  or is it Sec+nanoSec

double      baseTime ;  // capturing time of the very 1st packet in this file
bool        baseTimeSet = false ;

/* ***************************** */
/*          PROJECT 1            */
/* ***************************** */

void errorExit( char *str )
{
    if (str) puts(str) ;
    if ( pcapInput  )  fclose ( pcapInput  ) ;
    exit( EXIT_FAILURE );
}

void cleanUp( )
{
    if ( pcapInput  )  fclose ( pcapInput  ) ;
}

/*-------------------------------------------------------------------------*/
//  Put any additional utility functions of your creation here

/*-------------------------------------------------------------------------*/
/*  Open the input PCAP file 'fname' 
    and read its global header into buffer 'p'
    Side effects:    
        - Set the global FILE *pcapInput to the just-opened file
        - Properly set the global flags: bytesOK  and   microSec
        - If necessary, reorder the bytes of all globap PCAP header 
          fields except for the magic_number

    Remember to check for incuming NULL pointers
    
    Returns:  0 on success
             -1 on failure  */

int readPCAPhdr( char *fname , pcap_hdr_t *p)
{
    // Missing Code Here
  
    return 0;
}

/*-------------------------------------------------------------------------*/
/* Print the global header of the PCAP file from buffer 'p'                */
void printPCAPhdr( const pcap_hdr_t *p ) 
{
    printf("magic number %X\n" , p->magic_number );    

    // Missing Code Here

}

/*-------------------------------------------------------------------------*/
/*  Read the next packet (Header and entire ethernet frame) 
    from the previously-opened input  PCAP file 'pcapInput'
    Must check for incoming NULL pointers and incomplete frame payload
    
    If this is the very first packet from the PCAP file, set the baseTime 
    
    Returns true on success, or false on failure for any reason */

bool getNextPacket( packetHdr_t *p , uint8_t  ethFrame[]  )
{
    // In case of incoming NULL pointers, return false
    
    // Read the header of the next paket in the PCAP file
    // On error, return false


    // Did the capturer use a different 
    // byte-ordering than mine (as determined by the magic number)?
    if( ! bytesOK )   
    {
        // reorder the bytes of the fields in this packet header
    }
    
    // Read 'incl_len' bytes from the PCAP file into the ethFrame[]
    // Make sure all 'incl_len' bytes are read, otherise return false.


    // If necessary, set the baseTime .. Pay attention to possibility of nano second 
    // time precision (instead of micro seconds )

    return true;
}

/*-------------------------------------------------------------------------*/
/* print packet's capture time (realative to the base time),
   the priginal packet's length in bytes, and the included length */

void printPacketMetaData( const packetHdr_t *p  )
{

    // Missing Code Here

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

    // If this is NOT an IPv4 packet, print Source/Destination MAC addresses
    
    switch( ethType )
    {
        case PROTO_ARP: // Print ARP message
            // Missing Code Here  ... calls printARPinfo()
            return ;
      
        case PROTO_IPv4: // Print IP datagram and upper protocols
            // print Source/Destination IP addresses
            // Missing Code Here  ... calls printIPinfo()
            return ;

        default:    
             printf( "Protocol %hu Not Supported Yet" , ethType ) ; 
             return ;
    }
}

/*-------------------------------------------------------------------------*/
/* Print ARP messages */

void printARPinfo( const arpMsg_t *p )
{

    // Missing Code Here

    printf("%-8s " , "ARP" );

    switch( /*ARP operation */ )
    {
        case ARPREQUEST:
            printf("Who has %s ? " , .... );
            printf("Tell %s" , ....  ) ; 
            break ;

        case ARPREPLY:
            printf("%s is at %s" , ..... ) ;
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

    // 'dataLen' is the number of bytes in the payload of the encapsulated
    // protocol without its header. For example, it could be the number of bytes
    // in the payload of the encapsulated ICMP message
    
    // Calculate the IP header length in bytes
    // Calculate the IP payload length (total length - header length)


    optLen   = ipHdrLen  - sizeof( ipv4Hdr_t ) ; // The minimup IP header is 20 bytes
    nextHdr  = (void *) ( (uint8_t *) q + ipHdrLen ) ;
    
    // Calculate the IP header options length in bytes    

    switch ( q->ip_proto )
    {
        case PROTO_ICMP: 
            printf( "%-8s " , "ICMP" ) ;
            // Print IP header length and numBytes of the options
            // Print the details of the ICMP message by calling printICMPinfo() 
            // Compute 'dataLen' : the length of the data section inside the ICMP message
            break ;

        case PROTO_TCP: 
            printf( "%-8s " , "TCP" ) ;
            // Print IP header length and numBytes of the options
            // Leave dataLen as Zero for now
            break ;

        case PROTO_UDP: 
            printf( "%-8s " , "UDP" ) ; 
            // Print IP header length and numBytes of the options
            // Leave dataLen as Zero for now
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
    
    id     =     // Missing Code Here   
    seqNum =     // Missing Code Here

    printf(" ICMP_HDR{ "  ) ;

    switch ( p->icmp_type )
    {
      case ICMP_ECHO_REPLY: // Validate that code is 0
        // Verify code == 0, 
        // if yes print "Echo Reply   :id=....., seq=....." 

       // Otherwise printf( "Echo Reply   : %19s %3d" , "INVALID Code:" , .... ) ;
        break ;
    
      case ICMP_ECHO_REQUEST: // Validate that code is 0
        // Verify code == 0, 
        // if yes print "Echo Request :id=....., seq=....." 

       // Otherwise printf( "Echo Request : %19s %3d" , "INVALID Code:" , .... ) ;
        break ;
    
      default:
        printf("Type  %3d , code %3d Not Yet Supported" , ....... );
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

    // Missing Code Here

    return ipBuf;
}

/*-------------------------------------------------------------------------*/
/*  Convert a MAC address to the format xx:xx:xx:xx:xx:xx 
    in the caller-provided 'buf' whose maximum 'size' is given
    Do not overflow this buffer
    Returns 'buf'  */

char *macToStr( const uint8_t *p , char *buf )
{

    // Missing Code Here

    return buf ;   
}

