"""
protocol/ - the Signal protocol (signal.org/docs: X3DH, PQXDH, Double Ratchet), written by us.

  keys.py           the keys each user owns: identity key, signed prekey, post-quantum prekey, one-time prekeys
  x3dh.py           PQXDH: two users agree on a secret, even if one is offline, safe against quantum computers
  ratchet.py        Double Ratchet: a fresh key for every message + the message encryption itself
  safety_number.py  the 60-digit security code two users compare
  session.py        SessionManager: ties it together for one user and saves the state to disk
"""
