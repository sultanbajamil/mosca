"""Do not call hashlib.md5() or ARC4.new() in production."""
import hashlib
def digest(data):
    return hashlib.sha384(data).hexdigest()
