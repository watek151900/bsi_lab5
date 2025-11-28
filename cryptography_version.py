
import os
import time
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec
from cryptography.hazmat.primitives.asymmetric import utils as asym_utils
from cryptography.hazmat.primitives import padding as padding2
from cryptography.hazmat.backends import default_backend


with open("input.txt", "rb") as f:
    data = f.read()

print("=== [CRYPTOGRAPHY] ===")

# --- Symmetric AES ---
key = os.urandom(32)
iv = os.urandom(16)

# encryption
start = time.time()
cipher = Cipher(algorithms.AES(key), modes.CFB(iv), backend=default_backend())
enc = cipher.encryptor().update(data)
enc_data = iv + enc
sym_enc_time = time.time() - start

# decryption
start = time.time()
dec_cipher = Cipher(algorithms.AES(key), modes.CFB(iv),
                    backend=default_backend())
dec_data = dec_cipher.decryptor().update(enc_data[16:])
sym_dec_time = time.time() - start

# --- Symmetric: 3des ---
start = time.time()
key_3des = os.urandom(24)
iv = os.urandom(8)

# encryption
cipher = Cipher(algorithms.TripleDES(
    key_3des), modes.CBC(iv), backend=default_backend())
encryptor = cipher.encryptor()
padder = padding2.PKCS7(algorithms.TripleDES.block_size).padder()
padded_data = padder.update(data) + padder.finalize()
ct = encryptor.update(padded_data) + encryptor.finalize()
enc_data = iv+ct
des_enc_time = time.time()-start

start = time.time()

# decryption
iv = enc_data[:8]
ct = enc_data[8:]
cipher = Cipher(algorithms.TripleDES(
    key_3des), modes.CBC(iv), backend=default_backend())
decryptor = cipher.decryptor()
unpadder = padding2.PKCS7(algorithms.TripleDES.block_size).unpadder()
padded_data = decryptor.update(ct) + decryptor.finalize()
dec_data = unpadder.update(padded_data) + unpadder.finalize()
des_dec_time = time.time()-start

# --- Asymmetric RSA1024 ---
start = time.time()

# key_gen
private_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
public_key = private_key.public_key()
key_1024_gen_time = time.time() - start

# encryption
start = time.time()
asym_enc = public_key.encrypt(
    data,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)
asym_1024_enc_time = time.time() - start

# decryption
start = time.time()
asym_dec = private_key.decrypt(
    asym_enc,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)
asym_1024_dec_time = time.time() - start

# --- Asymmetric RSA2048 ---
start = time.time()

# key_gen
private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
public_key = private_key.public_key()
key_gen_time = time.time() - start

start = time.time()

# encryption
asym_enc = public_key.encrypt(
    data,
    padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                 algorithm=hashes.SHA256(), label=None)
)
asym_enc_time = time.time() - start

start = time.time()

# decryption
asym_dec = private_key.decrypt(
    asym_enc,
    padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                 algorithm=hashes.SHA256(), label=None)
)
asym_dec_time = time.time() - start

# --- Hashing ---
start = time.time()
h1 = hashes.Hash(hashes.SHA256())
h1.update(data)
digest1 = h1.finalize()
hash1_time = time.time() - start

start = time.time()
h2 = hashes.Hash(hashes.SHA3_256())
h2.update(data)
digest2 = h2.finalize()
hash2_time = time.time() - start

# --- Digital signature ---
start = time.time()
signature = private_key.sign(
    data,
    padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH),
    hashes.SHA256()
)
sign_time = time.time() - start

start = time.time()
is_valid = public_key.verify(
    signature,
    data,
    padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH),
    hashes.SHA256()
)
verify_time = time.time() - start


# --- Output ---
print(f"Symmetric AES encryption: {sym_enc_time:.6f}s")
print(f"Symmetric AES decryption: {sym_dec_time:.6f}s")
print(f"Symmetric 3des encryption:       {des_enc_time:.6f}s")
print(f"Symmetric 3des decryption:       {des_dec_time:.6f}s")
print(f"RSA2048 key generation:        {key_gen_time:.6f}s")
print(f"Asymmetric RSA2048 encryption: {asym_enc_time:.6f}s")
print(f"Asymmetric RSA2048 decryption: {asym_dec_time:.6f}s")
print(f"RSA2048 key generation:        {key_1024_gen_time:.6f}s")
print(f"Asymmetric RSA2048 encryption: {asym_1024_enc_time:.6f}s")
print(f"Asymmetric RSA2048 decryption: {asym_1024_dec_time:.6f}s")
print(f"SHA-256 hash:              {hash1_time:.6f}s")
print(f"SHA3-256 hash:             {hash2_time:.6f}s")
print(f"RSA digital signing:       {sign_time:.6f}s")
print(f"RSA signature verification:{verify_time:.6f}s")
