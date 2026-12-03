#!/usr/bin/env python3
"""Maintain one authenticated VPN service's UPnP mapping without replacing other entries."""
import argparse
import ipaddress
import signal
import socket
import subprocess
import threading
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

class MappingError(Exception):
    pass

def discover():
    words = subprocess.check_output(["ip", "-4", "route", "get", "1.1.1.1"], text=True).split()
    gateway = str(ipaddress.IPv4Address(words[words.index("via") + 1]))
    local = str(ipaddress.IPv4Address(words[words.index("src") + 1]))
    query = ('M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n'
             'MAN: "ssdp:discover"\r\nMX: 1\r\n'
             'ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n')
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.settimeout(4)
        udp.sendto(query.encode(), (gateway, 1900))
        text = udp.recv(8192).decode(errors="replace")
    location = next(line.split(":", 1)[1].strip() for line in text.splitlines() if line.lower().startswith("location:"))
    parsed = urllib.parse.urlsplit(location)
    if parsed.scheme != "http" or parsed.hostname != gateway:
        raise MappingError("UPnP description is outside the default gateway")
    with urllib.request.urlopen(location, timeout=4) as response:
        root = ET.fromstring(response.read(65536))
    ns = {"d": "urn:schemas-upnp-org:device-1-0"}
    allowed = {"urn:schemas-upnp-org:service:WANIPConnection:1", "urn:schemas-upnp-org:service:WANIPConnection:2", "urn:schemas-upnp-org:service:WANPPPConnection:1"}
    for service in root.findall(".//d:service", ns):
        kind = service.find("d:serviceType", ns).text
        if kind in allowed:
            url = urllib.parse.urljoin(location, service.find("d:controlURL", ns).text)
            if urllib.parse.urlsplit(url).hostname != gateway:
                raise MappingError("UPnP control endpoint is outside the default gateway")
            return url, kind, local
    raise MappingError("No supported gateway mapping service")

def call(url, kind, action, values):
    soap = "http://schemas.xmlsoap.org/soap/envelope/"
    root = ET.Element("{" + soap + "}Envelope", {"{" + soap + "}encodingStyle": "http://schemas.xmlsoap.org/soap/encoding/"})
    body = ET.SubElement(root, "{" + soap + "}Body")
    method = ET.SubElement(body, "{" + kind + "}" + action)
    for key, value in values.items():
        ET.SubElement(method, key).text = str(value)
    request = urllib.request.Request(url, data=ET.tostring(root), headers={"Content-Type": 'text/xml; charset="utf-8"', "SOAPAction": '"' + kind + '#' + action + '"'}, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=4) as response:
            result = ET.fromstring(response.read(65536))
    except urllib.error.HTTPError as error:
        result = ET.fromstring(error.read(65536))
        fault = result.find(".//{urn:schemas-upnp-org:control-1-0}errorCode")
        raise MappingError(fault.text if fault is not None else str(error.code)) from None
    return {node.tag.split("}")[-1]: node.text for node in result.iter() if len(node) == 0}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=24443)
    parser.add_argument("--internal-port", type=int, default=443)
    parser.add_argument("--protocol", choices=("TCP", "UDP"), default="TCP")
    parser.add_argument("--public-address")
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--delete", action="store_true")
    args = parser.parse_args()
    if not (1 <= args.port <= 65535 and 1 <= args.internal_port <= 65535):
        parser.error("ports must be 1-65535")
    label = "independentvpn-tls" if args.protocol == "TCP" else "independentvpn-quic"
    values = {"NewRemoteHost": "", "NewExternalPort": args.port, "NewProtocol": args.protocol}
    stopped = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stopped.set())
    signal.signal(signal.SIGINT, lambda *_: stopped.set())
    owned = None
    try:
        while not stopped.is_set():
            try:
                url, kind, local = discover()
                if args.public_address and call(url, kind, "GetExternalIPAddress", {}).get("NewExternalIPAddress") != args.public_address:
                    raise MappingError("Gateway WAN address differs from configured server address")
                try:
                    entry = call(url, kind, "GetSpecificPortMappingEntry", values)
                except MappingError as error:
                    if str(error) not in {"713", "714"}:
                        raise
                    entry = None
                if args.delete:
                    if entry and entry.get("NewPortMappingDescription") == label and entry.get("NewInternalClient") == local and entry.get("NewInternalPort") == str(args.internal_port):
                        call(url, kind, "DeletePortMapping", values)
                    print("Owned mapping removed or absent", flush=True)
                    return
                if entry and (entry.get("NewInternalClient") != local or entry.get("NewInternalPort") != str(args.internal_port)):
                    raise MappingError("Port is already assigned to another destination; retained")
                if entry and entry.get("NewPortMappingDescription") != label:
                    print("Existing mapping retained", flush=True)
                else:
                    call(url, kind, "AddPortMapping", {**values, "NewInternalPort": args.internal_port, "NewInternalClient": local, "NewEnabled": 1, "NewPortMappingDescription": label, "NewLeaseDuration": 600})
                    owned = url, kind, local
                    print(args.protocol + " port mapping active; 600-second lease", flush=True)
                if args.once:
                    return
                stopped.wait(60)
            except (MappingError, OSError, ValueError, StopIteration, ET.ParseError) as error:
                print("Mapping unavailable: " + str(error), flush=True)
                if args.once or args.delete:
                    raise SystemExit(1)
                stopped.wait(10)
    finally:
        if owned and not args.once:
            url, kind, local = owned
            try:
                entry = call(url, kind, "GetSpecificPortMappingEntry", values)
                if entry.get("NewPortMappingDescription") == label and entry.get("NewInternalClient") == local and entry.get("NewInternalPort") == str(args.internal_port):
                    call(url, kind, "DeletePortMapping", values)
            except Exception:
                pass

if __name__ == "__main__":
    main()
