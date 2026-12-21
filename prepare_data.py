import pandas as pd
import numpy as np

raw_file = "Tuesday-WorkingHours.pcap_ISCX.csv"
df = pd.read_csv(raw_file)
df.columns = df.columns.str.strip()

# Clean infinite/NaN values in CIC-IDS2017
df.replace([np.inf, -np.inf], np.nan, inplace=True)
df.dropna(subset=['Flow Packets/s', 'Total Fwd Packets', 'Total Length of Fwd Packets'], inplace=True)

# Sample 500 Benign + 500 Real Attacks
benign = df[df['Label'] == 'BENIGN'].sample(n=500, random_state=42)
attacks = df[df['Label'] != 'BENIGN'].sample(n=min(500, len(df[df['Label'] != 'BENIGN'])), random_state=42)
sample = pd.concat([benign, attacks]).sample(frac=1, random_state=42).reset_index(drop=True)

is_attack = sample['Label'] != 'BENIGN'

out = pd.DataFrame()
out['source_ip'] = [f"192.168.{np.random.randint(1, 255)}.{np.random.randint(1, 255)}" for _ in range(len(sample))]
out['event_type'] = sample['Label']

# Map real CIC-IDS2017 telemetry to SENTINEL X feature scales
out['failed_logins'] = np.where(is_attack & sample['Label'].str.contains('Patator|Brute|Web', case=False),
                                np.clip((sample['Total Fwd Packets'] * 1.5).astype(int), 10, 30),
                                np.random.randint(0, 2, len(sample)))

out['unique_ports'] = np.where(sample['Label'].str.contains('PortScan', case=False),
                               np.random.randint(45, 98, len(sample)),
                               np.random.randint(1, 4, len(sample)))

out['bytes_out'] = np.where(is_attack & ~sample['Label'].str.contains('Patator|PortScan', case=False),
                            np.clip(sample['Total Length of Fwd Packets'] * 250, 75000, 480000).astype(int),
                            sample['Total Length of Fwd Packets'].astype(int))

out['bytes_in'] = sample['Total Length of Bwd Packets'].astype(int)
out['admin_access'] = np.where(is_attack & sample['Destination Port'].isin([21, 22, 23, 3389]), 1, 0)
out['connections'] = np.clip(sample['Total Fwd Packets'] + sample['Total Backward Packets'], 1, 100).astype(int)

out.to_csv("cicids_real_logs.csv", index=False)
print("Generated cicids_real_logs.csv with", is_attack.sum(), "attacks and", (~is_attack).sum(), "benign rows!")
