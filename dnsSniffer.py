#!/usr/bin/env python3
import argparse
import ipaddress

from termcolor import colored
import scapy.all as scapy

def getArguments():
    parser = argparse.ArgumentParser(description='DNS Sniffer')

    parser.add_argument('-i', '--interface', help='Interface to watch',  type=str)
    parser.add_argument('-t', '--target', help='Target IP/DNS server', type=str)

    return parser.parse_args()

def parseTarget(str):
    try:
        ip = ipaddress.ip_address(str)
        return [ip]

    except ValueError:
        try:
            network = ipaddress.ip_network(str, strict=False)
            return list(network.hosts())
        except ValueError:
            print(colored("[!] Invalid IP adress or network", "red"))
            exit(1)

def processDnsPacket(packet):
    if packet.haslayer(scapy.DNSQR):
        domain = packet[scapy.DNSQR].qname.decode()

        excludeKeywords = ["google", "bing"]

        if domain not in domainsSeen and not any(keyword in domain for keyword in excludeKeywords):
            domainsSeen.add(domain)
            print(colored(f"[+] Found domain: {domain}", "green"))

def main():
    args = getArguments()

    if not args.target:
        print(colored("[!] Target is required", "red"))
        exit(1)

    if not args.interface:
        print(colored("[!] Interface is required to sniff", "red"))
        exit(1)

    target = str(parseTarget(args.target)[0])

    global domainsSeen
    domainsSeen = set()

    print(colored(f"[*] Intercepting DNS packets from {target}", "green"))
    try:
        scapy.sniff(iface=args.interface, filter=f"udp and port 53 and host {target}", prn=processDnsPacket, store=0)
    except KeyboardInterrupt:
        print(colored("[*] Stopping sniffer", "blue"))
    except ValueError:
        print(colored("[!] Invalid Interface", "red"))

if __name__ == "__main__":
    main()