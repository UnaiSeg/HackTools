#!/usr/bin/env python3
import argparse
import scapy.all as scapy

from termcolor import colored


def getArguments():
    parser = argparse.ArgumentParser(description='DNS Sniffer')

    parser.add_argument('-i', '--interface', help='Interface to watch',  type=str)

    return parser.parse_args()

def processDnsPacket(packet):
    if packet.haslayer(scapy.DNSQR):
        domain = packet[scapy.DNSQR].qname.decode()

        excludeKeywords = ["google", "bing"]

        if domain not in domainsSeen and not any(keyword in domain for keyword in excludeKeywords):
            domainsSeen.add(domain)
            print(colored(f"[+] Found domain: {domain}", "green"))

def main():
    args = getArguments()

    if not args.interface:
        print(colored("[*] Interface is required to sniff", "red"))

    global domainsSeen
    domainsSeen = set()

    print(colored(f"[*] Intercepting DNS packets from target", "green"))
    try:
        scapy.sniff(iface=args.interface, filter="udp and port 53", prn=processDnsPacket, store=0)
    except KeyboardInterrupt:
        print(colored("[*] Stopping sniffer", "blue"))
    except ValueError:
        print(colored("[*] Invalid Interface", "red"))

if __name__ == "__main__":
    main()