import pandas as pd
import numpy as np
import os

# Create a folder for the expansive test suite
output_dir = "comprehensive_test_telemetry"
os.makedirs(output_dir, exist_ok=True)

columns = ['tcp.dstport', 'tcp.connection.rst', 'udp.stream', 'icmp.checksum', 'http.content_length', 'Attack_label']
num_packets = 1000 # 1000 rows per file for a solid sample size

def create_csv(filename, data_arrays, is_attack=True):
    """Helper function to compile and save the CSVs"""
    df = pd.DataFrame(data_arrays, columns=columns[:-1])
    df['Attack_label'] = 1 if is_attack else 0
    filepath = os.path.join(output_dir, filename)
    df.to_csv(filepath, index=False)
    print(f"[+] Generated: {filepath}")

print("--- GENERATING 16-VECTOR FED-IDS TEST SUITE ---")
np.random.seed(42)

# ==========================================
# 0. BENIGN (NO ATTACK)
# ==========================================
create_csv("00_Benign_Normal_Traffic.csv", {
    'tcp.dstport': np.random.choice([80, 443, 53, 1883, 22], num_packets, p=[0.4, 0.4, 0.1, 0.08, 0.02]),
    'tcp.connection.rst': np.random.choice([0, 1], num_packets, p=[0.99, 0.01]), # Very rare resets
    'udp.stream': np.random.choice([0, 1], num_packets, p=[0.9, 0.1]),
    'icmp.checksum': np.zeros(num_packets),
    'http.content_length': np.random.randint(500, 15000, num_packets)
}, is_attack=False)

# ==========================================
# VOLUMETRIC / DOS ATTACKS (1-5)
# ==========================================
create_csv("01_Attack_TCP_SYN_Flood.csv", {
    'tcp.dstport': np.full(num_packets, 80),
    'tcp.connection.rst': np.ones(num_packets), # 100% Reset flags (half-open connections)
    'udp.stream': np.zeros(num_packets),
    'icmp.checksum': np.zeros(num_packets),
    'http.content_length': np.zeros(num_packets)
})

create_csv("02_Attack_UDP_Flood.csv", {
    'tcp.dstport': np.zeros(num_packets), 
    'tcp.connection.rst': np.zeros(num_packets),
    'udp.stream': np.ones(num_packets), # 100% UDP
    'icmp.checksum': np.zeros(num_packets),
    'http.content_length': np.zeros(num_packets)
})

create_csv("03_Attack_ICMP_Smurf_Flood.csv", {
    'tcp.dstport': np.zeros(num_packets),
    'tcp.connection.rst': np.zeros(num_packets),
    'udp.stream': np.zeros(num_packets),
    'icmp.checksum': np.random.randint(10000, 65535, num_packets), # Massive corrupted ICMP
    'http.content_length': np.zeros(num_packets)
})

create_csv("04_Attack_HTTP_GET_Flood.csv", {
    'tcp.dstport': np.full(num_packets, 443),
    'tcp.connection.rst': np.zeros(num_packets),
    'udp.stream': np.zeros(num_packets),
    'icmp.checksum': np.zeros(num_packets),
    'http.content_length': np.random.randint(0, 5, num_packets) # Tiny repetitive payloads
})

create_csv("05_Attack_HTTP_POST_Flood.csv", {
    'tcp.dstport': np.full(num_packets, 80),
    'tcp.connection.rst': np.zeros(num_packets),
    'udp.stream': np.zeros(num_packets),
    'icmp.checksum': np.zeros(num_packets),
    'http.content_length': np.random.randint(50000, 100000, num_packets) # Massive payload sizes
})

# ==========================================
# BRUTE FORCE & INTRUSION (6-10)
# ==========================================
create_csv("06_Attack_SSH_BruteForce.csv", {
    'tcp.dstport': np.full(num_packets, 22), # SSH Port
    'tcp.connection.rst': np.random.choice([0, 1], num_packets, p=[0.7, 0.3]),
    'udp.stream': np.zeros(num_packets),
    'icmp.checksum': np.zeros(num_packets),
    'http.content_length': np.random.randint(10, 50, num_packets)
})

create_csv("07_Attack_FTP_BruteForce.csv", {
    'tcp.dstport': np.full(num_packets, 21), # FTP Port
    'tcp.connection.rst': np.zeros(num_packets),
    'udp.stream': np.zeros(num_packets),
    'icmp.checksum': np.zeros(num_packets),
    'http.content_length': np.random.randint(5, 20, num_packets)
})

create_csv("08_Attack_RDP_BruteForce.csv", {
    'tcp.dstport': np.full(num_packets, 3389), # Windows RDP Port
    'tcp.connection.rst': np.random.choice([0, 1], num_packets, p=[0.5, 0.5]),
    'udp.stream': np.zeros(num_packets),
    'icmp.checksum': np.zeros(num_packets),
    'http.content_length': np.random.randint(100, 300, num_packets)
})

create_csv("09_Attack_Telnet_Intrusion.csv", {
    'tcp.dstport': np.full(num_packets, 23), # Legacy Telnet
    'tcp.connection.rst': np.zeros(num_packets),
    'udp.stream': np.zeros(num_packets),
    'icmp.checksum': np.zeros(num_packets),
    'http.content_length': np.random.randint(1, 10, num_packets)
})

create_csv("10_Attack_DB_SQL_Injection.csv", {
    'tcp.dstport': np.full(num_packets, 3306), # MySQL Port targeted
    'tcp.connection.rst': np.zeros(num_packets),
    'udp.stream': np.zeros(num_packets),
    'icmp.checksum': np.zeros(num_packets),
    'http.content_length': np.random.randint(150, 250, num_packets)
})

# ==========================================
# RECONNAISSANCE & IOT SPECIFIC (11-15)
# ==========================================
create_csv("11_Attack_Nmap_PortScan.csv", {
    'tcp.dstport': np.random.randint(1, 1024, num_packets), # Scanning all privileged ports sequentially
    'tcp.connection.rst': np.ones(num_packets), # Stealth scans use RST
    'udp.stream': np.zeros(num_packets),
    'icmp.checksum': np.zeros(num_packets),
    'http.content_length': np.zeros(num_packets)
})

create_csv("12_Attack_DNS_Amplification.csv", {
    'tcp.dstport': np.full(num_packets, 53), # DNS
    'tcp.connection.rst': np.zeros(num_packets),
    'udp.stream': np.ones(num_packets), # Heavy UDP
    'icmp.checksum': np.zeros(num_packets),
    'http.content_length': np.zeros(num_packets)
})

create_csv("13_Attack_IoT_MQTT_Exploit.csv", {
    'tcp.dstport': np.full(num_packets, 1883), # IoT MQTT Broker
    'tcp.connection.rst': np.random.choice([0, 1], num_packets, p=[0.2, 0.8]),
    'udp.stream': np.zeros(num_packets),
    'icmp.checksum': np.zeros(num_packets),
    'http.content_length': np.random.randint(1000, 5000, num_packets) # Anomalously large MQTT payloads
})

create_csv("14_Attack_Botnet_C2_Beaconing.csv", {
    'tcp.dstport': np.random.choice([4444, 1337, 6667], num_packets), # Classic reverse shell/IRC ports
    'tcp.connection.rst': np.zeros(num_packets),
    'udp.stream': np.zeros(num_packets),
    'icmp.checksum': np.zeros(num_packets),
    'http.content_length': np.full(num_packets, 16) # Exact heartbeat payload lengths
})

create_csv("15_Attack_Data_Exfiltration.csv", {
    'tcp.dstport': np.full(num_packets, 443), # Hiding in HTTPS
    'tcp.connection.rst': np.zeros(num_packets),
    'udp.stream': np.zeros(num_packets),
    'icmp.checksum': np.zeros(num_packets),
    'http.content_length': np.random.randint(500000, 1000000, num_packets) # Massive chunked exfiltration
})

print("--- EXPORT COMPLETE ---")
print("16 CSV files generated in 'comprehensive_test_telemetry/' directory.")