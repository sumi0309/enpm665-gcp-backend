import os
import jwt
from flask import Flask, request, jsonify
from jwt import PyJWKClient
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)

TENANT_ID = os.getenv("AZURE_TENANT_ID")
CLIENT_ID = os.getenv("AZURE_CLIENT_ID") # The audience of the ID token is the Client ID
JWKS_URL = f"https://login.microsoftonline.com/{TENANT_ID}/discovery/v2.0/keys"

jwks_client = PyJWKClient(JWKS_URL)

@app.route("/secure-data", methods=["POST"])
def secure_data():
    auth_header = request.headers.get("Authorization")
    if not auth_header or not auth_header.startswith("Bearer "):
        return jsonify({"error": "Missing or invalid token"}), 401

    token = auth_header.split(" ")[1]

    try:
        # Fetch Azure public keys to verify the token signature
        signing_key = jwks_client.get_signing_key_from_jwt(token)
        
        # Decode and validate the token (checks signature, expiration, and audience)
        data = jwt.decode(
            token,
            signing_key.key,
            algorithms=["RS256"],
            audience=CLIENT_ID,
            issuer=f"https://login.microsoftonline.com/{TENANT_ID}/v2.0"
        )
        
        user_name = data.get("name", "Unknown User")
        return jsonify({
            "status": "Success", 
            "message": f"Welcome {user_name}! GCP validated your Azure Entra ID token successfully. You have achieved multi-cloud federation!"
        }), 200

    except jwt.ExpiredSignatureError:
        return jsonify({"error": "Token expired"}), 401
    except jwt.InvalidTokenError as e:
        return jsonify({"error": f"Invalid token: {str(e)}"}), 401

if __name__ == "__main__":
    # Backend runs on port 80 (HTTP) since it's an internal-style API call
    app.run(host="0.0.0.0", port=80)
