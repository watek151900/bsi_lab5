
import time
from Crypto.Cipher import AES, PKCS1_OAEP, DES3
from Crypto.PublicKey import RSA, ElGamal
from Crypto.Hash import SHA256, SHA3_256
from Crypto.Signature import pss
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad
from Crypto.Random.random import getrandbits


with open("input.txt", "rb") as f:
    data = f.read()


# --- Symmetric AES ---
key = get_random_bytes(32)

start = time.time()
cipher = AES.new(key, AES.MODE_CFB)
enc_data = cipher.iv + cipher.encrypt(data)
sym_enc_time = time.time() - start

start = time.time()
iv = enc_data[:16]
dec_cipher = AES.new(key, AES.MODE_CFB, iv)
dec_data = dec_cipher.decrypt(enc_data[16:])
sym_dec_time = time.time() - start

# symmetric 3des
key = get_random_bytes(24)
start = time.time()
iv = get_random_bytes(8)
cipher = DES3.new(key, DES3.MODE_CBC, iv)
padded_data = pad(data, DES3.block_size)
encrypted_data = cipher.encrypt(padded_data)
enc_data = iv + encrypted_data
des_enc_time = time.time()-start

start = time.time()
iv = enc_data[:8]
ct = enc_data[8:]
cipher = DES3.new(key, DES3.MODE_CBC, iv)
decrypted_data = cipher.decrypt(ct)
dec_data = unpad(decrypted_data, DES3.block_size)
des_dec_time = time.time()-start

# --- Asymmetric RSA1024 ---
start = time.time()
key_pair = RSA.generate(1024)
private_key = key_pair
public_key = key_pair.publickey()
key_1024_gen_time = time.time() - start

cipher_rsa = PKCS1_OAEP.new(public_key)
start = time.time()
asym_enc = cipher_rsa.encrypt(data)
asym_1024_enc_time = time.time() - start

cipher_rsa_dec = PKCS1_OAEP.new(private_key)
start = time.time()
asym_dec = cipher_rsa_dec.decrypt(asym_enc)
asym_1024_dec_time = time.time() - start


# --- Asymmetric RSA2048 ---
start = time.time()
key_pair = RSA.generate(2048)
private_key = key_pair
public_key = key_pair.publickey()
key_gen_time = time.time() - start

cipher_rsa = PKCS1_OAEP.new(public_key)
start = time.time()
asym_enc = cipher_rsa.encrypt(data)
asym_enc_time = time.time() - start

cipher_rsa_dec = PKCS1_OAEP.new(private_key)
start = time.time()
asym_dec = cipher_rsa_dec.decrypt(asym_enc)
asym_dec_time = time.time() - start

# --- Hashing ---
start = time.time()
h1 = SHA256.new(data)
hash1_time = time.time() - start

start = time.time()
h2 = SHA3_256.new(data)
hash2_time = time.time() - start

# --- Digital signature ---
start = time.time()
signature = pss.new(private_key).sign(h1)
sign_time = time.time() - start

start = time.time()
try:
    pss.new(public_key).verify(h1, signature)
    verified = True
except (ValueError, TypeError):
    verified = False
verify_time = time.time() - start


# --- Output ---
print(f"Symmetric AES encryption: {sym_enc_time:.6f}s")
print(f"Symmetric AES decryption: {sym_dec_time:.6f}s")
print(f"Symmetric 3des encryption: {des_enc_time:.6f}s")
print(f"Symmetric 3des decryption: {des_dec_time:.6f}s")
print(f"RSA1024 key generation:        {key_1024_gen_time:.6f}s")
print(f"Asymmetric RSA1024 encryption: {asym_1024_enc_time:.6f}s")
print(f"Asymmetric RSA1024 decryption: {asym_1024_dec_time:.6f}s")
print(f"RSA2048 key generation:        {key_gen_time:.6f}s")
print(f"Asymmetric RSA2048 encryption: {asym_enc_time:.6f}s")
print(f"Asymmetric RSA2048 decryption: {asym_dec_time:.6f}s")
print(f"SHA-256 hash:              {hash1_time:.6f}s")
print(f"SHA3-256 hash:             {hash2_time:.6f}s")
print(f"RSA digital signing:       {sign_time:.6f}s")
print(f"RSA signature verification:{verify_time:.6f}s")
