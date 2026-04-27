import pandas as pd
import joblib
from ai_engine import get_features, TRAINING_FILE, MODEL_FILE, FREQ_MAP_FILE

def evaluate():
    print("--- 🔍 Evaluating AI Recall ---")
    
    # 1. Load the data and the trained brain
    df = pd.read_csv(TRAINING_FILE)
    model = joblib.load(MODEL_FILE)
    freq_maps = joblib.load(FREQ_MAP_FILE)

    # 2. Extract features exactly as the engine does
    df, _ = get_features(df, freq_maps)
    features = ['event_freq', 'user_freq', 'ip_freq', 'dest_freq', 'port_freq', 'hour_sin', 'hour_cos', 'day_sin', 'day_cos']
    X = df[features]

    # 3. Ask the AI to predict (-1 means anomaly, 1 means normal)
    df['label'] = model.predict(X)

    # 4. Filter the results
    anomalies = df[df['label'] == -1]
    caught_threats = anomalies[anomalies['eventId'] == 4798]

    # 5. Output the verdict
    print(f"Total logs evaluated: {len(df)}")
    print(f"Total anomalies flagged by AI: {len(anomalies)}")
    print(f"Target '4798' events caught: {len(caught_threats)} out of 478")

if __name__ == "__main__":
    evaluate()