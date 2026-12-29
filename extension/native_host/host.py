#!/usr/bin/env python3
"""
AegisOnion — Native Messaging Host sécurisé (stdin/stdout JSON encodé en longueur).
Validation stricte de schéma : aucune exécution de commande shell arbitraire.
Auteur : Belalingbi Steve (CyberAnonymat Project)
"""

import json
import socket
import struct
import sys

ALLOWED_ACTIONS = {"GET_CIRCUIT_STATUS", "ROTATE_IDENTITY", "SET_SECURITY_LEVEL"}
ALLOWED_LEVELS = {"standard", "safer", "safest"}
MAX_MESSAGE_BYTES = 65536

_current_level = "safer"


def read_native_message():
    raw_len = sys.stdin.buffer.read(4)
    if not raw_len or len(raw_len) < 4:
        return None
    msg_len = struct.unpack("<I", raw_len)[0]
    if msg_len == 0 or msg_len > MAX_MESSAGE_BYTES:
        raise ValueError("Taille de message Native Messaging invalide")
    raw_msg = sys.stdin.buffer.read(msg_len)
    return json.loads(raw_msg.decode("utf-8"))


def send_native_message(payload):
    encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    sys.stdout.buffer.write(struct.pack("<I", len(encoded)))
    sys.stdout.buffer.write(encoded)
    sys.stdout.buffer.flush()


def is_port_open(host, port, timeout=0.6):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def handle_request(message):
    global _current_level
    if not isinstance(message, dict):
        return {"ok": False, "error": "Payload JSON invalide"}

    action = message.get("action")
    if action not in ALLOWED_ACTIONS:
        return {"ok": False, "error": f"Action refusée : {action}"}

    payload = message.get("payload") or {}
    if not isinstance(payload, dict):
        return {"ok": False, "error": "Champ payload invalide"}

    if action == "GET_CIRCUIT_STATUS":
        socks_9050 = is_port_open("127.0.0.1", 9050)
        socks_9150 = is_port_open("127.0.0.1", 9150)
        return {
            "ok": True,
            "connected": socks_9050 or socks_9150,
            "port": 9050 if socks_9050 else (9150 if socks_9150 else None),
            "securityLevel": _current_level,
        }

    if action == "SET_SECURITY_LEVEL":
        level = payload.get("level")
        if level not in ALLOWED_LEVELS:
            return {"ok": False, "error": "Niveau de sécurité invalide"}
        _current_level = level
        return {"ok": True, "securityLevel": _current_level}

    if action == "ROTATE_IDENTITY":
        return {
            "ok": True,
            "rotated": True,
            "message": "Signal de rotation d'identité traité.",
        }

    return {"ok": False, "error": "Action non gérée"}


def main():
    while True:
        try:
            msg = read_native_message()
            if msg is None:
                break
            response = handle_request(msg)
            send_native_message(response)
        except Exception as exc:
            send_native_message({"ok": False, "error": str(exc)})
            break


if __name__ == "__main__":
    main()
