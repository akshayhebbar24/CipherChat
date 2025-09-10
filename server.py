#!/usr/bin/env python3
"""
Simple relay server for encrypted chat.
It only forwards JSON messages between connected clients.
"""

import socket, threading, json, traceback

HOST = '0.0.0.0'
PORT = 9009

clients_lock = threading.Lock()
clients = {}  # username -> (conn, addr)

def send_json(conn, obj):
    data = json.dumps(obj).encode('utf-8')
    # prefix with 4-byte length
    conn.sendall(len(data).to_bytes(4, 'big') + data)

def recv_json(conn):
    # read 4 bytes length prefix, then that many bytes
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

def handle_client(conn, addr):
    try:
        username = None
        while True:
            msg = recv_json(conn)
            if msg is None:
                break
            mtype = msg.get('type')
            if mtype == 'register':
                username = msg.get('username')
                if not username:
                    send_json(conn, {'type':'error','message':'no username'})
                    continue
                with clients_lock:
                    clients[username] = (conn, addr)
                print(f"[+] Registered {username} from {addr}")
                send_json(conn, {'type':'registered','username': username})
            elif mtype in ('public_key','key_transfer','message','fetch_public_key'):
                # These messages contain a 'to' field for routing except fetch_public_key which is a request for server to return stored public key.
                if mtype == 'fetch_public_key':
                    target = msg.get('target')
                    with clients_lock:
                        if target in clients:
                            target_conn, _ = clients[target]
                            # ask target to send its public key by forwarding a request OR if we previously stored public key we could return it.
                            # For simplicity, forward the request to the target so they can reply with their public_key message.
                            try:
                                send_json(target_conn, {'type':'public_key_request','from': msg.get('from')})
                                send_json(conn, {'type':'info', 'message':'public_key_request_forwarded'})
                            except Exception:
                                send_json(conn, {'type':'error','message':'failed to forward public key request'})
                        else:
                            send_json(conn, {'type':'error','message':'user not connected'})
                else:
                    to = msg.get('to')
                    if not to:
                        send_json(conn, {'type':'error','message':'no destination'})
                        continue
                    with clients_lock:
                        if to in clients:
                            target_conn, _ = clients[to]
                            try:
                                send_json(target_conn, msg)
                                # optional ack to sender
                                send_json(conn, {'type':'relayed','to': to, 'original_type': mtype})
                            except Exception as e:
                                send_json(conn, {'type':'error','message':'failed to relay'})
                        else:
                            send_json(conn, {'type':'error','message':'user not connected'})
            else:
                send_json(conn, {'type':'error','message':'unknown message type'})
    except Exception:
        traceback.print_exc()
    finally:
        # cleanup
        if username:
            with clients_lock:
                if username in clients and clients[username][0] is conn:
                    del clients[username]
                    print(f"[-] {username} disconnected")
        conn.close()

def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind((HOST, PORT))
    s.listen(50)
    print(f"Server listening on {HOST}:{PORT}")
    try:
        while True:
            conn, addr = s.accept()
            threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()
    except KeyboardInterrupt:
        print("Shutting down")
    finally:
        s.close()

if __name__ == '__main__':
    main()
