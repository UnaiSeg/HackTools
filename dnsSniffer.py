#!/usr/bin/env python3
import argparse

from termcolor import colored


def getArguments():
    parser = argparse.ArgumentParser(description='DNS Sniffer')

    parser.add_argument('-i', '--interface', help='Interface to watch', required=True)

def main():
    args = getArguments()

    if not args.interface:
        print(colored("[*] Interface is required to sniff", "red"))

if __name__ == "__main__":
    main()