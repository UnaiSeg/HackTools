#!/usr/bin/env python3

import argparse
import ipaddress

import scapy.all as scapy

from termcolor import colored
from queue import Queue
from mac_vendor_lookup import MacLookup

macLookup = MacLookup()

try:
    macLookup.load_vendors()
except FileNotFoundError:
    print(colored("[*] Downloading MAC database", "blue"))
    macLookup.update_vendors()


def resolveVendor(mac):
    try:
        return macLookup.lookup(mac)
    except Exception:
        return "Unknown"


def getArguments():
    parser = argparse.ArgumentParser(description='ARP Scanner')

    parser.add_argument('-t', '--target', help='Target address or network', type=str)

    parser.add_argument('-d', '--debug', help='Show offline hosts too', action='store_true')
    parser.add_argument('-q', '--quiet', help='Only print IPs, no extra text', action='store_true')

    return parser.parse_args()


def parseTarget(target_str):
    try:
        ip = ipaddress.ip_address(target_str)
        return [ip]

    except ValueError:
        try:
            network = ipaddress.ip_network(target_str, strict=False)
            return list(network.hosts())

        except ValueError:
            print(colored("[!] Invalid IP address or network", "red"))
            exit(1)


def arpScanner(targets, results):
    arp_packet = scapy.ARP(pdst=[str(t) for t in targets])
    broadcast_packet = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")

    packet = broadcast_packet / arp_packet

    answered, unanswered = scapy.srp(packet, timeout=3, retry=3, verbose=False)

    for sent, received in answered:
        results.put({
            "status": "discovered",
            "target": received.psrc,
            "mac": received.hwsrc,
            "vendor": resolveVendor(received.hwsrc),
        })

    for sent in unanswered:
        results.put({
            "status": "offline",
            "target": sent.pdst,
        })


def scanTargets(targets):
    results = Queue()

    try:
        arpScanner(targets, results)
    except KeyboardInterrupt:
        print(colored("[*] Ctrl + C detected | Stopping scanning", "blue"))

    return results


def printResults(results, debFlag, quietFlag):
    discoveredHosts = 0

    while not results.empty():
        result = results.get()

        if result["status"] == "discovered":
            discoveredHosts += 1

            if quietFlag:
                print(result["target"])
            else:
                print(colored(f"[*] Host {result['target']} is online (MAC: {result['mac']} — Vendor: {result['vendor']})", "green"))

        elif debFlag:
            if not quietFlag:
                print(colored(f"[*] Host {result['target']} is offline", "red"))

    if discoveredHosts == 0 and not debFlag and not quietFlag:
        print(colored("[*] No online hosts found", "yellow"))


def main():
    args = getArguments()

    if not args.target:
        print(colored("[!] Target is required", "red"))
        exit(1)

    targets = parseTarget(args.target)
    results = scanTargets(targets)
    printResults(results, args.debug, args.quiet)


if __name__ == '__main__':
    main()