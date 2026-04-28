import os
import time
import matplotlib.pyplot as plt

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.cmac import CMAC

# ---------------- CONFIG ----------------
ITERATIONS = 5000
PDCP_MAC_I_LEN = 4  # 32-bit MAC-I


def build_nonce(count, bearer=5, direction=1):
    return (
        count.to_bytes(4, 'big') +
        bytes([(bearer << 3) | (direction << 2)]) +
        (b'\x00' * 11)
    )


def benchmark_5g_pdcp(packet_size, iterations=ITERATIONS):

    payload = os.urandom(packet_size)
    key_enc = os.urandom(16)
    key_int = os.urandom(16)

    # ---------------- RAW ----------------
    start = time.perf_counter()
    for _ in range(iterations):
        _ = payload[:]
    raw_time = time.perf_counter() - start
    raw_mbps = (packet_size * 8 * iterations / raw_time) / 1e6

    # ---------------- CIPHER ONLY ----------------
    start = time.perf_counter()
    for i in range(iterations):
        nonce = build_nonce(i)

        cipher = Cipher(algorithms.AES(key_enc), modes.CTR(nonce))
        encryptor = cipher.encryptor()
        _ = encryptor.update(payload) + encryptor.finalize()

    enc_time = time.perf_counter() - start
    enc_mbps = (packet_size * 8 * iterations / enc_time) / 1e6

    # ---------------- FULL UPIP (ENC + CMAC) ----------------
    start = time.perf_counter()
    for i in range(iterations):
        nonce = build_nonce(i)

        # Cipher
        cipher = Cipher(algorithms.AES(key_enc), modes.CTR(nonce))
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(payload) + encryptor.finalize()

        # Integrity (AES-CMAC like NIA2)
        c = CMAC(algorithms.AES(key_int))
        c.update(ciphertext)
        mac_i = c.finalize()[:PDCP_MAC_I_LEN]

        _ = ciphertext + mac_i

    upip_time = time.perf_counter() - start

    effective_size = packet_size + PDCP_MAC_I_LEN
    upip_mbps = (effective_size * 8 * iterations / upip_time) / 1e6

    # ---------------- LATENCY ----------------
    raw_latency = (raw_time / iterations) * 1e6
    enc_latency = (enc_time / iterations) * 1e6
    upip_latency = (upip_time / iterations) * 1e6

    # ---------------- TAX ----------------
    security_tax_total = ((raw_mbps - upip_mbps) / raw_mbps) * 100
    integrity_tax = ((enc_mbps - upip_mbps) / enc_mbps) * 100

    # ---------------- PRINT ----------------
    print(f"\n--- {packet_size} Bytes ---")
    print(f"Raw Throughput:     {raw_mbps:8.2f} Mbps")
    print(f"Cipher Only:        {enc_mbps:8.2f} Mbps")
    print(f"Full UPIP:          {upip_mbps:8.2f} Mbps")

    print(f"Latency (us): Raw={raw_latency:.2f}, Enc={enc_latency:.2f}, UPIP={upip_latency:.2f}")

    print(f"Security Tax Total: {security_tax_total:.2f}%")
    print(f"Integrity Tax Only: {integrity_tax:.2f}%")

    return raw_mbps, enc_mbps, upip_mbps


# ---------------- PLOTTING ----------------
def plot_results(sizes, raw, enc, upip):
    plt.figure(figsize=(10, 6))

    plt.plot(sizes, raw, 'o-', label='Raw (No Security)')
    plt.plot(sizes, enc, 's-', label='Ciphering Only (NEA2)')
    plt.plot(sizes, upip, '^-', label='Full UPIP (NEA2 + NIA2)')

    plt.yscale('log')
    plt.title('5G PDCP Security Performance')
    plt.xlabel('Packet Size (Bytes)')
    plt.ylabel('Throughput (Mbps) - Log Scale')
    plt.xticks(sizes)

    plt.grid(True, which="both", linestyle="--", alpha=0.5)
    plt.legend()

    plt.tight_layout()
    plt.show()


# ---------------- RUN ----------------
packet_sizes = [64, 128, 256, 512, 1024, 1500]

results_raw = []
results_enc = []
results_upip = []

print("Running improved 5G PDCP benchmarks...\n")

for size in packet_sizes:
    r, e, u = benchmark_5g_pdcp(size)
    results_raw.append(r)
    results_enc.append(e)
    results_upip.append(u)

plot_results(packet_sizes, results_raw, results_enc, results_upip)
