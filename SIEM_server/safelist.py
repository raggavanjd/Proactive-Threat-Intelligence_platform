import pandas as pd

# Load your clean dataset
df = pd.read_csv('training_dataset_final_clean.csv')

# Filter for Network Logs (5156) only
net_logs = df[df['eventId'] == 5156].copy()

# Group by Destination IP and Port to see what's happening most often
# Logic: If an external IP is hit 1000 times, it's likely a legit service (Dropbox, Windows Update).
stats = net_logs.groupby(['destinationIp', 'port']).size().reset_index(name='Frequency')

# Sort by Frequency (Highest first)
top_talkers = stats.sort_values(by='Frequency', ascending=False).head(20)

print("--- CANDIDATES FOR ALLOWLIST (Check these IPs) ---")
print(top_talkers)

# Intern Hint: Look for Port 443 (HTTPS) and 53 (DNS). 
# If you see a Google IP on Port 443 with high frequency, add it to your allowlist.