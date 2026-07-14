#!/usr/bin/env python3

import argparse
import subprocess
from termcolor import colored

import re


def getArguments():
    parser = argparse.ArgumentParser(description="Herramienta para cambiar la dirección MAC de una interfaz de red")
    parser.add_argument("-i", "--interface", required=True, dest="interface", help="Nombre de la interfaz de red")
    parser.add_argument("-m", "--mac", required=True, dest="mac_address", help="Nueva dirección MAC para la interfaz de red")
    return parser.parse_args()

def isValidInput(interface, mac_address):
    is_valid_interface = re.match(r'^[eE][nN][tT][sS]\d{1,2}$', interface)
    is_valid_mac_address = re.match(r'^([A-Fa-f0-9]{2}[:]){5}[A-Fa-f0-9]{2}$', mac_address)

    return is_valid_interface and is_valid_mac_address

def changeMacAddress(interface, mac_address):

    if isValidInput(interface, mac_address):
        subprocess.run(["ifconfig", interface, "down"])
        subprocess.run(["ifconfig", interface, "hw", "ether", mac_address])
        subprocess.run(["ifconfig", interface, "up"])

        print(colored(f"\n[*] La MAC ha sido cambiada exitosamente\n", "green"))
    else:
        print(colored(f"\n[*] Los datos introducidos no son correctos\n", "red"))

def main():
    args = getArguments()
    changeMacAddress(args.interface, args.mac_address)

if __name__ == '__main__':
    main()