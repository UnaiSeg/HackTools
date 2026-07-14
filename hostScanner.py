#!/usr/bin/env python3

import argparse
import ipaddress
import subprocess
import platform

from concurrent.futures import ThreadPoolExecutor
from queue import Queue

from termcolor import colored

def getArguments():
    parser = argparse.ArgumentParser(description='ICMP Host Scanner')

    parser.add_argument('-t', '--target', help='Target address or network', type=str)

    parser.add_argument('-d', '--debug', help='Target size', action='store_true')
    parser.add_argument('-q', '--quiet', help='Target size', action='store_true')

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
            print(colored("[*] Invalid IP adress or network", "red"))
            exit(1)

def hostScanner(target, param, results):
    try:
        ping = subprocess.run(["ping", param, "1", target], timeout=2, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)

        output = ping.stdout.lower()
        failureMarkers = [
            "unreachable", "timed out", "0 received", "general failure",
            "inaccesible", "tiempo de espera agotado", "0 recibidos", "error general"
        ]
        looksFailed = any(marker in output for marker in failureMarkers)

        if ping.returncode == 0 and not looksFailed:
            results.put({"target": target , "status": "discovered"})
        else:
            results.put({"target": target , "status": "closed"})
    except subprocess.TimeoutExpired:
        results.put({"target": target, "status": "closed"})

def scanTargets(targets):
    results = Queue()

    # Detect OS
    param = "-n" if platform.system() == "Windows" else "-c"

    try:
        with ThreadPoolExecutor(max_workers=128) as executor:
            for target in targets:
                executor.submit(hostScanner, str(target), param, results)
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
                print(colored(f"[*] Host {result['target']} is online","green"))

        elif debFlag:
            if not quietFlag:
                print(colored(f"[*] TCP Port {result['target']} is offline","red"))

    if discoveredHosts == 0 and not debFlag and not quietFlag:
        print(colored("[*] No online hosts found","yellow"))

def main():
    args = getArguments()

    if not args.target:
        print(colored("[*] Target address or network is required", "red"))
        exit(1)

    targets = parseTarget(args.target)

    result = scanTargets(targets)

    printResults(result, args.debug, args.quiet)

if __name__ == "__main__":
    main()
