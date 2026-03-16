#!/usr/bin/env python3
"""SOCKS5 protocol parser/builder."""
import struct, sys

class SOCKS5:
    @staticmethod
    def greeting(methods=[0]):
        return bytes([5, len(methods)] + methods)
    @staticmethod
    def greeting_response(method=0):
        return bytes([5, method])
    @staticmethod
    def connect_request(addr, port, atype=1):
        req = bytes([5, 1, 0, atype])
        if atype == 1:  # IPv4
            parts = [int(x) for x in addr.split(".")]
            req += bytes(parts)
        elif atype == 3:  # Domain
            req += bytes([len(addr)]) + addr.encode()
        req += struct.pack(">H", port)
        return req
    @staticmethod
    def parse_request(data):
        ver, cmd, _, atype = data[0], data[1], data[2], data[3]
        if atype == 1:
            addr = ".".join(str(b) for b in data[4:8])
            port = struct.unpack(">H", data[8:10])[0]
        elif atype == 3:
            alen = data[4]; addr = data[5:5+alen].decode()
            port = struct.unpack(">H", data[5+alen:7+alen])[0]
        else: addr = "?"; port = 0
        return {"version": ver, "command": cmd, "atype": atype, "addr": addr, "port": port}

if __name__ == "__main__":
    greet = SOCKS5.greeting([0, 2])
    print(f"Greeting: {greet.hex()} ({len(greet)} bytes)")
    req = SOCKS5.connect_request("93.184.216.34", 443)
    parsed = SOCKS5.parse_request(req)
    print(f"Connect request: {parsed}")
    domain_req = SOCKS5.connect_request("example.com", 80, atype=3)
    parsed2 = SOCKS5.parse_request(domain_req)
    print(f"Domain request: {parsed2}")
