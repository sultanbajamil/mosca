from Crypto.Cipher import DES, ARC4
c1 = DES.new(b"12345678", DES.MODE_ECB)
c2 = ARC4.new(b"secret")
