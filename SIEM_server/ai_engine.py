from flask import Flask, request, jsonify
import sys
import os
import numpy as np
import pandas as pd
import joblib
from pymongo import MongoClient
from sklearn.ensemble import IsolationForest
from datetime import datetime

# --- CONFIGURATION ---
app = Flask(__name__)
MONGO_URI = "mongodb://localhost:27017/"
DB_NAME = "SIEM_database"
TRAINING_FILE = "training_dataset_expanded.csv"
MODEL_FILE = "siem_model.pkl"
FREQ_MAP_FILE = "freq_maps.pkl" 

# Connect to Database
client = MongoClient(MONGO_URI)
db = client[DB_NAME]cd cd cd 
logs_collection = db["logs"]
alerts_collection = db["alerts"]

# --- GLOBAL RESOURCES ---
model = None
freq_maps = None

def load_resources():
    """Loads the AI model and maps once at startup."""
    global model, freq_maps
    if os.path.exists(MODEL_FILE) and os.path.exists(FREQ_MAP_FILE):
        model = joblib.load(MODEL_FILE)
        freq_maps = joblib.load(FREQ_MAP_FILE)
        print(" AI Brain Loaded and Ready.")
    else:
        print(" Model/Maps not found. Please train the model first.")

# Load resources immediately on startup
load_resources()

# --- HELPER FUNCTIONS ---

def normalize_ip(ip):
    """Buckets IPs to reduce noise."""
    if ip is None or (isinstance(ip, float) and np.isnan(ip)):
        return "Unknown"
    s = str(ip).strip()
    if s in ["Local", "127.0.0.1", "::1"]: return "Loopback"
    if s in ["0.0.0.0", "::"]: return "LocalNet"
    if s.startswith("10.") or s.startswith("192.168."): return "LocalNet"
    if s.startswith("172."):
        parts = s.split(".")
        if len(parts) >= 2 and parts[1].isdigit() and 16 <= int(parts[1]) <= 31:
            return "LocalNet"
    return "PublicNet"

def get_features(df, freq_maps=None):
    """Feature engineering: Time Cycles + Frequency Encoding."""
    df['timeCreated'] = pd.to_datetime(df['timeCreated'], errors='coerce')
    df['hour'] = df['timeCreated'].dt.hour
    df['hour_sin'] = np.sin(2 * np.pi * df['hour'] / 24.0)
    df['hour_cos'] = np.cos(2 * np.pi * df['hour'] / 24.0)
    df['day_of_week'] = df['timeCreated'].dt.dayofweek
    df['day_sin'] = np.sin(2 * np.pi * df['day_of_week'] / 7.0)
    df['day_cos'] = np.cos(2 * np.pi * df['day_of_week'] / 7.0)

    df['ip_bucket'] = df['ipAddress'].apply(normalize_ip)

    if freq_maps is None:
        # TRAINING MODE
        user_counts = df['user'].value_counts().to_dict()
        ip_counts = df['ip_bucket'].value_counts().to_dict()
        dest_counts = df['destinationIp'].value_counts().to_dict()
        port_counts = df['port'].value_counts().to_dict()
        event_counts = df['eventId'].value_counts().to_dict() #new
        
        df['user_freq'] = df['user'].map(user_counts)
        df['ip_freq'] = df['ip_bucket'].map(ip_counts)
        df['dest_freq'] = df['destinationIp'].map(dest_counts)
        df['port_freq'] = df['port'].map(port_counts)
        df['event_freq'] = df['eventId'].map(event_counts) #new
        
        return df, (user_counts, ip_counts, dest_counts, port_counts, event_counts)
    else:
        # PREDICTION MODE
        user_counts, ip_counts, dest_counts, port_counts, event_counts = freq_maps
        
        df['user_freq'] = df['user'].map(user_counts).fillna(0)
        df['ip_freq'] = df['ip_bucket'].map(ip_counts).fillna(0)
        df['dest_freq'] = df['destinationIp'].map(dest_counts).fillna(0)
        df['port_freq'] = df['port'].map(port_counts).fillna(0)
        df['event_freq'] = df['eventId'].map(event_counts).fillna(0) # <-- NEW
        
        return df, freq_maps

# --- API ROUTES ---

@app.route('/train', methods=['POST'])
def train_endpoint():
    """Trigger training via API."""
    print("[AI] Starting Training Process via API...")
    if not os.path.exists(TRAINING_FILE):
        return jsonify({"error": "Training file not found"}), 400

    df = pd.read_csv(TRAINING_FILE)
    df, new_maps = get_features(df)
    
    features = ['event_freq', 'user_freq', 'ip_freq', 'dest_freq', 'port_freq', 'hour_sin', 'hour_cos', 'day_sin', 'day_cos'] # eventId -> event_freq
    X = df[features]

    model_new = IsolationForest(n_estimators=100, contamination=0.03, random_state=42)
    model_new.fit(X)

    joblib.dump(model_new, MODEL_FILE)
    joblib.dump(new_maps, FREQ_MAP_FILE)
    
    # Reload globals
    load_resources()
    
    return jsonify({"message": "Training Complete", "contamination": 0.03})

@app.route('/analyze', methods=['POST'])
def analyze_endpoint():
    """Analyze a single log by ID."""
    global model, freq_maps
    
    if not model:
        return jsonify({"error": "Model not loaded. Train first."}), 500

    data = request.json
    log_id = data.get('log_id')
    
    # 1. Fetch from DB
    from bson.objectid import ObjectId
    try:
        log = logs_collection.find_one({"_id": ObjectId(log_id)})
    except Exception as e:
        return jsonify({"error": str(e)}), 400
        
    if not log:
        return jsonify({"status": "Log not found"}), 404

    # 2. Pre-process (Fill Defaults)
    if not log.get('user') or log.get('user') == "N/A": log['user'] = "System"
    if not log.get('ipAddress') or log.get('ipAddress') == "N/A": log['ipAddress'] = "Local"
    if not log.get('destinationIp') or log.get('destinationIp') == "N/A": log['destinationIp'] = "None"
    if not log.get('port'): log['port'] = 0

    # 3. Extract Features
    df = pd.DataFrame([log])
    df, _ = get_features(df, freq_maps)
    
    features = ['event_freq', 'user_freq', 'ip_freq', 'dest_freq', 'port_freq', 'hour_sin', 'hour_cos', 'day_sin', 'day_cos'] # eventId -> event_freq
    X = df[features]

    # 4. Predict
    prediction = model.predict(X)[0]
    score = model.decision_function(X)[0]

    # 5. Zero-Frequency Override (The Safety Net)
    override_msg = ""
    if df['port_freq'].iloc[0] == 0 or df['dest_freq'].iloc[0] == 0:
        prediction = -1
        score = -0.5
        override_msg = "[Zero-Freq Override]"
        print(f"[AI] {override_msg} Triggered for log {log_id}", flush=True)

    # 6. Handle Alerts
    if prediction == -1:
        # Guard: Non-negative score ignored (unless overridden)
        if score >= 0 and not override_msg:
            return jsonify({"status": "Normal (Low Confidence)", "score": score})

        # Severity Logic
        if score > -0.01: severity = "Low"
        elif score > -0.05: severity = "Medium"
        elif score > -0.15: severity = "High"
        else: severity = "Critical"

        print(f"[AI] ANOMALY DETECTED! Severity: {severity} (Score: {score:.4f}) {override_msg}", flush=True)

        reason = "Statistical Anomaly"
        if df['port_freq'].iloc[0] == 0: reason = "New/Unknown Port Detected"
        elif df['dest_freq'].iloc[0] == 0: reason = "New/Unknown Destination"
        elif score < -0.2: reason = "Highly Unusual Behavior Pattern"

        alert = {
            "ruleName": "AI Anomaly (Isolation Forest)",
            "severity": severity,
            "description": f"Abnormal pattern detected. Score: {score:.4f}.",
            
            # --- NEW CONTEXT FIELDS ---
            "sourceIp": log.get('ipAddress'),
            "destinationIp": log.get('destinationIp'),
            "port": int(log.get('port', 0)),
            "user": log.get('user'),
            "eventId": int(log.get('eventId')),
            
            # --- NEW ANALYSIS BLOCK ---
            "analysis": {
                "score": float(score),
                "reason": reason, # <--- The "Human Readable" reason
                "raw_freqs": {
                    "user": int(df['user_freq'].iloc[0]),
                    "ip": int(df['ip_freq'].iloc[0]),
                    "dest": int(df['dest_freq'].iloc[0]),
                    "port": int(df['port_freq'].iloc[0])
                }
            },
            
            "relatedLog": log['_id'],
            "createdAt": datetime.now()
        }
        # alerts_collection.insert_one(alert)
        alerts_collection.update_one(
            {"relatedLog": log['_id'], "ruleName": alert["ruleName"]}, # Search Criteria
            {"$set": alert}, # Update Data
            upsert=True # Create if new, Update if exists
        )
        print(f"[AI] Alert processed for log {log_id}.", flush=True)
        return jsonify({"status": "Anomaly Detected", "severity": severity, "score": score})
    
    return jsonify({"status": "Normal", "score": score})


if __name__ == "__main__":
    print(" AI Brain Server Running on Port 5000...")
    app.run(port=5000, debug=False)