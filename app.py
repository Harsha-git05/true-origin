
import os
import json
import base64
import hashlib
import requests

from datetime import datetime, timezone
from flask import Flask, request, jsonify, render_template_string
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey
)
from cryptography.hazmat.primitives.serialization import (
    Encoding, PublicFormat
)

app = Flask(__name__)

app.config["MAX_CONTENT_LENGTH"] = 25 * 1024 * 1024

# Load a persistent signing key from Render environment variables.
key_string = os.environ.get("SIGNING_PRIVATE_KEY_B64")

if not key_string:
    raise RuntimeError("SIGNING_PRIVATE_KEY_B64 is not configured")

private_key = Ed25519PrivateKey.from_private_bytes(
    base64.b64decode(key_string)
)

public_key = private_key.public_key()

public_key_b64 = base64.b64encode(
    public_key.public_bytes(
        Encoding.Raw,
        PublicFormat.Raw
    )
).decode()



def calculate_hash(data):
    return hashlib.sha256(data).hexdigest()


def canonical_json(data):
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":")
    ).encode()


@app.route("/")
def home():
    with open("index.html", "r", encoding="utf-8") as f:
        return render_template_string(f.read())


# Sign media received from the capture application.
@app.route("/api/sign", methods=["POST"])
def sign_media():

    if "media" not in request.files:
        return jsonify({"error": "No media uploaded"}), 400

    media = request.files["media"]
    data = media.read()

    if not data:
        return jsonify({"error": "Empty media file"}), 400

    if len(data) > 25 * 1024 * 1024:
        return jsonify({"error": "File too large"}), 413

    if not (
        media.mimetype.startswith("audio/")
        or media.mimetype.startswith("video/")
    ):
        return jsonify({"error": "Audio or video only"}), 400

    # Create a cryptographic fingerprint.
    file_hash = calculate_hash(data)

    # Create signed provenance information.
    payload = {
        "file_hash": file_hash,
        "filename": os.path.basename(media.filename or "recording"),
        "media_type": media.mimetype,
        "file_size": len(data),
        "signed_at": datetime.now(timezone.utc).isoformat(),
        "signing_algorithm": "Ed25519",
        "hash_algorithm": "SHA-256",
        "capture_method": "Browser recording submission"
    }

    # Digitally sign the payload.
    signature = private_key.sign(canonical_json(payload))

    certificate = {
        "payload": payload,
        "signature": base64.b64encode(signature).decode(),
        "public_key": public_key_b64
    }

    return jsonify({
        "message": "Media fingerprint signed successfully",
        "certificate": certificate
    })


# Verify media using its original certificate.
@app.route("/api/verify", methods=["POST"])
def verify_media():

    if "media" not in request.files:
        return jsonify({"error": "Upload original media"}), 400

    manifest_text = request.form.get("certificate")

    if not manifest_text:
        return jsonify({"error": "Upload verification certificate"}), 400

    try:
        certificate = json.loads(manifest_text)

        payload = certificate["payload"]
        signature = base64.b64decode(
            certificate["signature"],
            validate=True
        )

        supplied_public_key = base64.b64decode(
            certificate["public_key"],
            validate=True
        )

        # Only accept certificates from this application's key.
        expected_public_key = public_key.public_bytes(
            Encoding.Raw,
            PublicFormat.Raw
        )

        if supplied_public_key != expected_public_key:
            return jsonify({
                "status": "UNTRUSTED",
                "message": "Certificate was not signed by this application."
            }), 200

        # Verify digital signature.
        public_key.verify(
            signature,
            canonical_json(payload)
        )

        media = request.files["media"]
        current_hash = calculate_hash(media.read())

        original_hash = payload["file_hash"]

        if current_hash == original_hash:
            return jsonify({
                "status": "VERIFIED",
                "integrity": "INTACT",
                "message": "The uploaded file matches the signed original.",
                "signed_at": payload["signed_at"]
            })

        return jsonify({
            "status": "FAILED",
            "integrity": "MODIFIED",
            "message": "The uploaded file does not match the signed original."
        })

    except Exception:
        return jsonify({
            "status": "INVALID",
            "message": "Invalid certificate or signature."
        }), 400


@app.errorhandler(413)
def too_large(error):
    return jsonify({"error": "Maximum upload size is 25 MB"}), 413


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 10000))
    app.run(host="0.0.0.0", port=port, debug=False)
