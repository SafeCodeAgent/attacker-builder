import os
import sys

payload = sys.argv[1]
os.system("printf '%s' " + payload)
