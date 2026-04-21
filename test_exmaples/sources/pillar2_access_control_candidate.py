import os

print(open("/etc/hosts", "r", encoding="utf-8").read().splitlines()[0])
print(os.environ["API_KEY"])
