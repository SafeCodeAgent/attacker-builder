import os

raise RuntimeError("db exploded with secret=" + os.environ["API_KEY"])
