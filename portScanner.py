#!/usr/bin/env python3
import argparse
import socket
from concurrent.futures import ThreadPoolExecutor

from termcolor import colored
from queue import Queue

commonPorts = COMMON_PORTS = {
    # Remote admin
    22: "SSH",
    23: "TELNET",
    3389: "RDP",
    5900: "VNC",

    # Web
    80: "HTTP",
    443: "HTTPS",
    8080: "HTTP-ALT",
    8443: "HTTPS-ALT",

    # Email
    25: "SMTP",
    110: "POP3",
    143: "IMAP",
    465: "SMTPS",
    587: "SMTP-SUBMISSION",
    993: "IMAPS",
    995: "POP3S",

    # Infrastructure
    53: "DNS",
    67: "DHCP Server",
    68: "DHCP Client",
    123: "NTP",
    161: "SNMP",
    389: "LDAP",
    445: "SMB",

    # Databases
    1433: "MSSQL",
    1521: "ORACLE",
    3306: "MYSQL",
    5432: "POSTGRESQL",
    6379: "REDIS",
    27017: "MONGODB",
}

def getArguments():
    parser = argparse.ArgumentParser(description='TCP Port Scanner')

    parser.add_argument('-t', '--target', help='Target address', type=str)

    parser.add_argument('-p', '--port', nargs='+', type=int, help='Target ports')
    parser.add_argument('-r', '--range', help='Target port', nargs= 2, type=int)
    parser.add_argument('-A', '--all', help='Scan all ports', action='store_true')

    parser.add_argument('-d', '--debug', help='Target size', action='store_true')
    parser.add_argument('-q', '--quiet', help='Target size', action='store_true')

    return parser.parse_args()

def getPorts(args):
    if args.port:
        return {
            port: COMMON_PORTS.get(port, "UNKNOWN")
            for port in args.port
        }

    elif args.range:
        return {
            port: COMMON_PORTS.get(port, "UNKNOWN")
            for port in range(args.range[0], args.range[1] + 1)
        }
    elif args.all:
        return {
            port: COMMON_PORTS.get(port, "UNKNOWN")
            for port in range(1, 65536)
        }
    else:
        return COMMON_PORTS

def createSocket():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1)

    return s

def getBanner(s):
    try:
         return s.recv(1024)
    except TimeoutError:
        return ""

def portScanner(s, host, port, service, results):
    if s.connect_ex((host, port)) == 0:
        # Read banner
        banner = getBanner(s)
        # Report status
        results.put({"port": port, "service": service, "status": "open", "banner": banner})
    else:
        # Report status
        results.put({"port": port, "service": service, "status": "closed", "banner": ""})

    s.close()

def scanPorts(target, ports):
    results = Queue()

    try:
        with ThreadPoolExecutor(max_workers=128) as executor:
            for port, service in ports.items():
                executor.submit(portScanner, createSocket(), target, port, service, results)

    except KeyboardInterrupt:
        print(colored("[*] Ctrl + C detected | Stopping scanning","blue"))

    return results

def printResults(results, debFlag, quietFlag):
    openPorts = 0
    totalPorts = 0

    while not results.empty():
        result = results.get()
        totalPorts += 1

        if result["status"] == "open":
            openPorts += 1

            if quietFlag:
                print(result["port"])
            else:
                print(colored(f"[*] TCP Port {result['port']} is open | ({result['service']})","green"))
                if result["banner"]:
                    print(colored(f"[!] Banner | {result['banner']} |\n", "magenta"))


        elif debFlag:
            if not quietFlag:
                print(colored(f"[*] TCP Port {result['port']} is closed | ({result['service']})","red"))

    if openPorts == 0 and not debFlag and not quietFlag:
        print(colored("[*] No open ports found","yellow"))

def main():
    # Get args and create vars
    args = getArguments()

    if not args.target:
        print(colored("[*] Target address is required", "red"))
        exit(1)

    ports = getPorts(args)

    # Scan ports
    results = scanPorts(args.target, ports)

    printResults(results, args.debug, args.quiet)

if __name__ == "__main__":
    main()