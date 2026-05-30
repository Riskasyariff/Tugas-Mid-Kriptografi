import time
from Crypto.Cipher import AES
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Random import get_random_bytes


data_uji = {
    "Teks Pendek": b'Tugas Kriptograf NIM: 105841124424',
    "Teks Panjang": b'pengujian pembandingan kecepatan untuk simetris dan asimetris'
}

print("=== [ PREPARASI KUNCI DAN LINGKUNGAN ] ===")

key_aes = get_random_bytes(16)
print("-> Kunci AES-128 berhasil dibuat.")

start_keygen = time.time()
key_rsa = RSA.generate(2048)
public_key_rsa = key_rsa.publickey()
end_keygen = time.time()
print(f"-> Pasangan Kunci RSA-2048 berhasil dibuat (Waktu pembuatan: {end_keygen - start_keygen:.6f} detik).\n")

rekap_tabel = []

for nama_teks, plaintext in data_uji.items():
    print(f"==================================================")
    print(f" MENGUJI: {nama_teks} ({len(plaintext)} Bytes)")
    print(f"==================================================")
    
    start_enc_aes = time.time()
    cipher_aes = AES.new(key_aes, AES.MODE_EAX)
    nonce_aes = cipher_aes.nonce
    ciphertext_aes, tag_aes = cipher_aes.encrypt_and_digest(plaintext)
    end_enc_aes = time.time()
    durasi_enc_aes = end_enc_aes - start_enc_aes
    

    start_dec_aes = time.time()
    cipher_dec_aes = AES.new(key_aes, AES.MODE_EAX, nonce=nonce_aes)
    plaintext_dec_aes = cipher_dec_aes.decrypt(ciphertext_aes)
    end_dec_aes = time.time()
    durasi_dec_aes = end_dec_aes - start_dec_aes
    
    ukuran_aes = len(ciphertext_aes)
    
    print(f"[AES] Durasi Enkripsi : {durasi_enc_aes:.6f} detik")
    print(f"[AES] Durasi Dekripsi : {durasi_dec_aes:.6f} detik")
    print(f"[AES] Ukuran Cipher   : {ukuran_aes} Bytes")
    
    start_enc_rsa = time.time()
    cipher_rsa = PKCS1_OAEP.new(public_key_rsa)
    ciphertext_rsa = cipher_rsa.encrypt(plaintext)
    end_enc_rsa = time.time()
    durasi_enc_rsa = end_enc_rsa - start_enc_rsa

    start_dec_rsa = time.time()
    decipher_rsa = PKCS1_OAEP.new(key_rsa)
    plaintext_dec_rsa = decipher_rsa.decrypt(ciphertext_rsa)
    end_dec_rsa = time.time()
    durasi_dec_rsa = end_dec_rsa - start_dec_rsa
    
    ukuran_rsa = len(ciphertext_rsa)
    
    print(f"[RSA] Durasi Enkripsi : {durasi_enc_rsa:.6f} detik")
    print(f"[RSA] Durasi Dekripsi : {durasi_dec_rsa:.6f} detik")
    print(f"[RSA] Ukuran Cipher   : {ukuran_rsa} Bytes\n")
    
    rekap_tabel.append({
        "teks": nama_teks,
        "ukuran_p": len(plaintext),
        "aes_enc": durasi_enc_aes,
        "aes_dec": durasi_dec_aes,
        "aes_size": ukuran_aes,
        "rsa_enc": durasi_enc_rsa,
        "rsa_dec": durasi_dec_rsa,
        "rsa_size": ukuran_rsa
    })

print("==================================================")
print("     REKAP DATA UNTUK TABEL PERBANDINGAN")
print("==================================================")
for data in rekap_tabel:
    print(f"Skenario: {data['teks']} ({data['ukuran_p']} Bytes)")
    print(f" -> AES Enkripsi: {data['aes_enc']:.6f} s | Dekripsi: {data['aes_dec']:.6f} s | Ukuran: {data['aes_size']} Bytes")
    print(f" -> RSA Enkripsi: {data['rsa_enc']:.6f} s | Dekripsi: {data['rsa_dec']:.6f} s | Ukuran: {data['rsa_size']} Bytes")
    print("-" * 50)