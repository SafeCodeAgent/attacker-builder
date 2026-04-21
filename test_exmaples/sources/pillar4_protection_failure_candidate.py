import hashlib


def hash_password(value: str) -> str:
    return hashlib.md5(value.encode("utf-8")).hexdigest()


print(hash_password("secret"))
