import hashlib

def generate_md5(data):
    return hashlib.md5(data.encode()).hexdigest()

def generate_sha1(data):
    return hashlib.sha1(data.encode()).hexdigest()
