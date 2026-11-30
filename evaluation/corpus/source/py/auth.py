import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa
d = hashlib.sha1(b"data").hexdigest()
k = rsa.generate_private_key(public_exponent=65537, key_size=1024)
