#main.py
import time
import jwt
from fastapi import FastAPI, Response
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.utils import int_to_bytes 
from jwt.utils import base64url_encode

#Added an import for larger sizes!

app = FastAPI()
keys = []

#function to generate a key if it is expired
def generate_rsa_key(kid: str, is_expired: bool = False):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    expiry = int(time.time()) - 3600 if is_expired else int(time.time()) + 3600
    return {"kid": kid, "private_key": private_key, "expiry": expiry}

# Initialize with one good key and one expired key
keys.append(generate_rsa_key(kid="goodKey"))
keys.append(generate_rsa_key(kid="expiredKey", is_expired=True))

@app.get("/.well-known/jwks.json")
def get_jwks():
    jwks = []
    for k in keys:
        # Only give keys that have not expired yet
        if k["expiry"] > int(time.time()):
            pn = k["private_key"].public_key().public_numbers()
            
            # encoding
            n_bytes = int_to_bytes(pn.n)
            e_bytes = int_to_bytes(pn.e)
            
            # JWK Formatting
            jwks.append({
                "kty": "RSA", 
                "use": "sig", 
                "kid": k["kid"], 
                "alg": "RS256",
                "n": base64url_encode(n_bytes).decode('utf-8'),
                "e": base64url_encode(e_bytes).decode('utf-8'),
            })
    return {"keys": jwks}

@app.post("/auth")
def auth(expired: bool = False):
    try:
        # Look for a key that is expired. if not expired we will make it
        selected_key = next(k for k in keys if (k["expiry"] < int(time.time())) == expired)
    except StopIteration:
        selected_key = generate_rsa_key(kid="newKey", is_expired=expired)
        keys.append(selected_key)

    # Creating the JWT
    token = jwt.encode(
        {"sub": "user123", "iat": int(time.time()), "exp": selected_key["expiry"]}, 
        selected_key["private_key"], 
        algorithm="RS256", 
        headers={"kid": selected_key["kid"]}
    )
    return Response(content=token, media_type="text/plain")