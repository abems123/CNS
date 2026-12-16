import requests

k1 = requests.get("http://cns-test.idlab.uantwerpen.be/knock:<9001>")
k2 = requests.get("http://cns-test.idlab.uantwerpen.be/knock:9002")
k3 = requests.get("http://cns-test.idlab.uantwerpen.be/knock:9003")
flag = requests.get("http://cns-test.idlab.uantwerpen.be/flag")

for r in [k1, k2, k3, flag]:
    print(r.url, r.status_code)
    
