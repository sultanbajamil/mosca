import jwt
token = jwt.encode({"sub": "alice"}, priv_key, algorithm="RS256")
