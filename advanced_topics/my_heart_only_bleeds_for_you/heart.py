import requests



import socket
import ssl

host = "cns-test.idlab.uantwerpen.be"
port = 50021

context = ssl.create_default_context()

print(ssl.OPENSSL_VERSION)
print(context.minimum_version.name)


with socket.create_connection((host, port)) as sock:
    with context.wrap_socket(sock, server_hostname=host) as tls:
        print(tls.version())
        print(tls.cipher())

        tls.sendall(b"GET / HTTP/1.1\r\nHost: cns-test.idlab.uantwerpen.be\r\n\r\n")
        response = tls.recv(4096)

        print(response)