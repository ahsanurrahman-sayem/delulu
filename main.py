import base64
import os
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes


def derive_key(password: str, salt: bytes) -> bytes:
	kdf = PBKDF2HMAC(
		algorithm=hashes.SHA256(),
		length=32,
		salt=salt,
		iterations=390000,
	)
	return base64.urlsafe_b64encode(kdf.derive(password.encode()))


def encrypt(password: str, plaintext: str) -> str:
	salt = os.urandom(16)
	key = derive_key(password, salt)
	f = Fernet(key)

	token = f.encrypt(plaintext.encode())

	# store salt + token together
	return base64.urlsafe_b64encode(salt + token).decode()


def decrypt(password: str, data: str) -> str:
	raw = base64.urlsafe_b64decode(data.encode())

	salt = raw[:16]
	token = raw[16:]

	key = derive_key(password, salt)
	f = Fernet(key)

	return f.decrypt(token).decode()


if __name__ == "__main__":
	mode = int(input("encrypt[1] / decrypt[2]: ").strip())
	password = input("password: ")

	if mode == 1:
		msg = input("data: ")
		result = encrypt(password, msg)
		print("\nENCRYPTED:\n", result)

	elif mode == 2:
		data = input("encrypted data: ")
		result = decrypt(password, data)
		print("\nDECRYPTED:\n", result)
