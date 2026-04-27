import pandas as pd

df = pd.read_csv('training_dataset_final_clean.csv')
net_logs = df[df['eventId'] == 5156].copy()

# Find the "Rare" connections (Frequency < 5)
stats = net_logs.groupby(['destinationIp', 'port']).size().reset_index(name='Frequency')
rare_traffic = stats[stats['Frequency'] < 5]

print(f"Found {len(rare_traffic)} rare connections.")
print(rare_traffic.head(20))

# INSTRUCTION:
# 1. Pick a few IPs from this list.
# 2. Run 'nslookup <IP>' in your terminal.
# 3. If it says "google.com" or "microsoft.com", add that IP to the 'TRUSTED_IPS' set in JS.