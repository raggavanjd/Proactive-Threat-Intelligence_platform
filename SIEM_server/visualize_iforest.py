# visualize_iforest.py

import os
import joblib
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt

# import the constants + function from your existing file
# rename `siem_ai` to the actual filename that contains your code
from ai_engine import get_features, TRAINING_FILE, MODEL_FILE, FREQ_MAP_FILE

def main():
    if not (os.path.exists(MODEL_FILE) and os.path.exists(FREQ_MAP_FILE)):
        raise FileNotFoundError("Model or freq_maps not found. Train the model first.")

    # 1. Load model + frequency maps
    model = joblib.load(MODEL_FILE)
    freq_maps = joblib.load(FREQ_MAP_FILE)

    # 2. Load the same data used for training
    df = pd.read_csv(TRAINING_FILE)

    # 3. Build features exactly like your API
    df, _ = get_features(df, freq_maps)

    features = [
        'event_freq', 'user_freq', 'ip_freq', 'dest_freq', 
        'port_freq', 'hour_sin', 'hour_cos', 'day_sin', 'day_cos'
    ]
    X = df[features]

    # 4. Get scores and labels from IsolationForest
    scores = model.decision_function(X)   # higher = more normal
    preds = model.predict(X)              # 1 = normal, -1 = anomaly

    df['score'] = scores
    df['label'] = preds
    df['timeCreated'] = pd.to_datetime(df['timeCreated'], errors='coerce')

    # ---------------- PLOT 1: Score distribution ----------------
    plt.figure(figsize=(8, 4))
    plt.hist(scores, bins=50)
    plt.axvline(-0.01, linestyle='--', label='Low/Normal boundary')
    plt.axvline(-0.05, linestyle='--', label='Medium')
    plt.axvline(-0.15, linestyle='--', label='High')
    plt.title("IsolationForest decision_function score distribution")
    plt.xlabel("Score (higher = more normal)")
    plt.ylabel("Count")
    plt.legend()
    plt.tight_layout()
    plt.savefig("scores_hist.png", dpi=150)

    # ---------------- PLOT 2: Scores over time ----------------
    plt.figure(figsize=(10, 4))
    normal = df[df['label'] == 1]
    anomalies = df[df['label'] == -1]

    plt.scatter(normal['timeCreated'], normal['score'], s=5, alpha=0.4, label='Normal')
    plt.scatter(anomalies['timeCreated'], anomalies['score'], s=15, label='Anomaly')
    plt.title("Anomaly scores over time")
    plt.xlabel("timeCreated")
    plt.ylabel("Score")
    plt.legend()
    plt.tight_layout()
    plt.savefig("scores_over_time.png", dpi=150)

    # ---------------- PLOT 3: Feature space view ----------------
    plt.figure(figsize=(6, 6))
    plt.scatter(normal['port_freq'], normal['dest_freq'], s=5, alpha=0.4, label='Normal')
    plt.scatter(anomalies['port_freq'], anomalies['dest_freq'], s=15, label='Anomaly')
    plt.xlabel("port_freq")
    plt.ylabel("dest_freq")
    plt.title("Normal vs Anomaly in feature space")
    plt.legend()
    plt.tight_layout()
    plt.savefig("feature_space.png", dpi=150)

    print("Saved: scores_hist.png, scores_over_time.png, feature_space.png")

if __name__ == "__main__":
    main()
