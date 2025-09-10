#!/usr/bin/env python3
"""
Client implementing RSA identity keys + Fernet session keys.
Usage: run client.py and follow prompts.
"""

import socket, threading, json, base64, os, sys
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.fernet import Fernet

SERVER_HOST = '127.0.0.1'
SERVER_PORT = 9009

def send_json(conn, obj):
    data = json.dumps(obj).encode('utf-8')
    conn.sendall(len(data).to_bytes(4, 'big') + data)

def recv_json(conn):
    raw_len = conn.recv(4)
    if not raw_len:
        return None
    length = int.from_bytes(raw_len, 'big')
    data = b''
    while len(data) < length:
        chunk = conn.recv(length - len(data))
        if not chunk:
            return None
        data += chunk
    return json.loads(data.decode('utf-8'))

class Client:
    def __init__(self, username):
        self.username = username
        # RSA identity keypair (Ephemeral for demo; persist in real app)
        self.rsa_private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.rsa_public = self.rsa_private.public_key()
        # session keys: peer_username -> Fernet key (bytes)
        self.sessions = {}
        # peer public keys cache: peer_username -> PEM bytes
        self.peer_pubkeys = {}
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.connect((SERVER_HOST, SERVER_PORT))
        # register
        send_json(self.sock, {'type':'register', 'username': self.username})
        # send our public key immediately
        pem = self.rsa_public.public_bytes(encoding=serialization.Encoding.PEM,
                                           format=serialization.PublicFormat.SubjectPublicKeyInfo).decode('utf-8')
        send_json(self.sock, {'type':'public_key', 'from': self.username, 'key': pem})
        # Start listener thread
        threading.Thread(target=self._listener, daemon=True).start()

    def _listener(self):
        try:
            while True:
                msg = recv_json(self.sock)
                if msg is None:
                    print("[*] Server disconnected")
                    break
                mtype = msg.get('type')
                if mtype == 'public_key':
                    sender = msg.get('from')
                    key_pem = msg.get('key')
                    print(f"[>] Received public key from {sender}")
                    self.peer_pubkeys[sender] = key_pem.encode('utf-8')
                    # optional auto-ack
                elif mtype == 'public_key_request':
                    requester = msg.get('from')
                    # send our public key to requester (forwarded by server via public_key message)
                    pem = self.rsa_public.public_bytes(encoding=serialization.Encoding.PEM,
                                                       format=serialization.PublicFormat.SubjectPublicKeyInfo).decode('utf-8')
                    send_json(self.sock, {'type':'public_key', 'from': self.username, 'to': requester, 'key': pem})
                    print(f"[i] Sent my public key to {requester}")
                elif mtype == 'key_transfer':
                    # receive encrypted session key (base64)
                    sender = msg.get('from')
                    b64_enc = msg.get('encrypted_key')
                    enc = base64.b64decode(b64_enc)
                    # decrypt using our RSA private key (OAEP)
                    session_key = self.rsa_private.decrypt(enc,
                                                           padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                                                                        algorithm=hashes.SHA256(),
                                                                        label=None))
                    # store session key
                    self.sessions[sender] = session_key  # bytes
                    print(f"[+] Received session key from {sender} (session ready).")
                elif mtype == 'message':
                    sender = msg.get('from')
                    payload_b64 = msg.get('payload')
                    payload = base64.b64decode(payload_b64)
                    # find session key for sender
                    key = self.sessions.get(sender)
                    if not key:
                        print(f"[!] No session key for {sender}. Discarding message.")
                        continue
                    f = Fernet(key)
                    try:
                        plaintext = f.decrypt(payload).decode('utf-8')
                        print(f"\n[{sender}] {plaintext}\n> ", end='', flush=True)
                    except Exception as e:
                        print(f"[!] Failed to decrypt message from {sender}: {e}")
                elif mtype == 'relayed':
                    # optional ack
                    pass
                elif mtype == 'error':
                    print("[server-error]", msg.get('message'))
                elif mtype == 'registered':
                    print(f"[i] Registered as {msg.get('username')}")
                elif mtype == 'info':
                    print("[info]", msg.get('message'))
                else:
                    print("[?] Unknown message type:", mtype)
        except Exception as e:
            print("Listener error:", e)

    def request_public_key(self, peer):
        send_json(self.sock, {'type':'fetch_public_key', 'from': self.username, 'target': peer})
        print(f"[i] Requested public key for {peer}")

    def initiate_session_with(self, peer):
        # ensure we have peer public key
        if peer not in self.peer_pubkeys:
            print("[!] Don't have peer public key. Requesting it...")
            self.request_public_key(peer)
            return
        pem = self.peer_pubkeys[peer]
        peer_pub = serialization.load_pem_public_key(pem)
        # create Fernet key (session key)
        fkey = Fernet.generate_key()  # bytes
        # encrypt with peer RSA public key (OAEP)
        enc = peer_pub.encrypt(fkey,
                               padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                                            algorithm=hashes.SHA256(),
                                            label=None))
        b64_enc = base64.b64encode(enc).decode('utf-8')
        # store the session key locally (we will also use it)
        self.sessions[peer] = fkey
        send_json(self.sock, {'type':'key_transfer', 'from': self.username, 'to': peer, 'encrypted_key': b64_enc})
        print(f"[+] Sent encrypted session key to {peer}. Session established.")

    def send_message(self, peer, text):
        key = self.sessions.get(peer)
        if not key:
            print("[!] No session key with", peer, "- run initiate_session_with(peer) first.")
            return
        f = Fernet(key)
        token = f.encrypt(text.encode('utf-8'))
        b64 = base64.b64encode(token).decode('utf-8')
        send_json(self.sock, {'type':'message', 'from': self.username, 'to': peer, 'payload': b64})
        # local echo
        print(f"[you -> {peer}]: {text}")

def repl_loop(cli):
    print("Commands:\n  /pk <user>            request other's public key\n  /init <user>          initiate session (generate & send session key)\n  /msg <user> <text>    send encrypted message\n  /exit                 quit")
    while True:
        try:
            line = input("> ").strip()
        except EOFError:
            break
        if not line:
            continue
        if line.startswith("/pk "):
            _, user = line.split(maxsplit=1)
            cli.request_public_key(user)
        elif line.startswith("/init "):
            _, user = line.split(maxsplit=1)
            cli.initiate_session_with(user)
        elif line.startswith("/msg "):
            parts = line.split(maxsplit=2)
            if len(parts) < 3:
                print("usage: /msg <user> <text>")
                continue
            _, user, text = parts
            cli.send_message(user, text)
        elif line in ("/exit","/quit"):
            print("bye")
            break
        else:
            print("unknown command")

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("Usage: python client.py <username>")
        sys.exit(1)
    username = sys.argv[1]
    client = Client(username)
    repl_loop(client)
