import sys
import os
import pandas as pd
import joblib
from pymongo import MongoClient
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import LabelEncoder
from datetime import datetime

# --- CONFIGURATION ---
MONGO_URI = "mongodb://localhost:27017/"
DB_NAME = "SIEM_database"
TRAINING_FILE = "training_data_clean.csv"
MODEL_FILE = "siem_model.pkl"
FREQ_MAP_FILE = "freq_maps.pkl"

# Connect to Database
client = MongoClient(MONGO_URI)
db = client[DB_NAME]
logs_collection = db["logs"]
alerts_collection = db["alerts"]

def get_features(df, freq_maps=None):
    """
    Converts raw text logs into numbers (Feature Engineering).
    Handles 'New/Unknown' users or IPs gracefully.
    """
    # 1. Extract Time Features
    df['timeCreated'] = pd.to_datetime(df['timeCreated'])
    df['hour'] = df['timeCreated'].dt.hour
    df['day_of_week'] = df['timeCreated'].dt.dayofweek

    # 2. Frequency Encoding
    if freq_maps is None:
        # TRAINING MODE: Create the maps
        # Count how many times each User/IP appears
        user_counts = df['user'].value_counts().to_dict()
        ip_counts = df['ipAddress'].value_counts().to_dict()
        
        # Map them
        df['user_freq'] = df['user'].map(user_counts)
        df['ip_freq'] = df['ipAddress'].map(ip_counts)
        
        return df, (user_counts, ip_counts)
    else:
        user_counts, ip_counts = freq_maps

        # If we see a new User/IP, return 0 (Very Anomalous/Rare)
        df['user_freq'] = df['user'].map(user_counts).fillna(0)
        df['ip_freq'] = df['ipAddress'].map(ip_counts).fillna(0)
        
        return df, freq_maps

def train_model():
    print("[AI] Starting Training Process...")
    
    if not os.path.exists(TRAINING_FILE):
        print(f"❌ Error: {TRAINING_FILE} not found. Run clean_dataset.py first.")
        return

    # Load from CSV, not Mongo
    df = pd.read_csv(TRAINING_FILE)
    
    # Prepare Data
    df, freq_maps = get_features(df)
    
    # Features: [EventID, UserFrequency, IPFrequency, Hour, Day]
    # The model now learns: "Low frequency = Suspicious"
    features = ['eventId', 'user_freq', 'ip_freq', 'hour', 'day_of_week']
    X = df[features]

    # Train Isolation Forest
    model = IsolationForest(n_estimators=100, contamination=0.05, random_state=42)
    model.fit(X)

    # Save to disk
    joblib.dump(model, MODEL_FILE)
    joblib.dump(freq_maps, FREQ_MAP_FILE)
    print(f"[AI] Model trained on {len(df)} logs.")

def analyze_log(log_id):
    # Check if model exists
    if not os.path.exists(MODEL_FILE):
        print("[AI] Error: Model not found. Train first.")
        return

    # Load Model and Encoders
    model = joblib.load(MODEL_FILE)
    freq_maps = joblib.load(FREQ_MAP_FILE)

    # Fetch the specific log
    try:
        from bson.objectid import ObjectId
        log = logs_collection.find_one({"_id": ObjectId(log_id)})
    except:
        print(f"[AI] Error: Invalid Log ID format: {log_id}")
        return

    if not log:
        print("[AI] Log not found in DB.")
        return
    
    if log.get('user') == "N/A":
        print("[AI] Skipping system log (No User).")
        return

    # Handle N/A during live ingestion
    if not log.get('user') or log.get('user') == "N/A": log['user'] = "System"
    if not log.get('ipAddress') or log.get('ipAddress') == "N/A": log['ipAddress'] = "Local"

    # Convert single log to DataFrame
    df = pd.DataFrame([log])
    
    # Transform features using loaded freq_maps
    df, _ = get_features(df, freq_maps)
    
    features = ['eventId', 'user_freq', 'ip_freq', 'hour', 'day_of_week']
    X = df[features]

    # --- THE DETECTION LOGIC ---
    
    # Predict: 1 = Normal, -1 = Anomaly
    prediction = model.predict(X)[0]
    
    # Score: A float number. 
    # Positive = Normal. 
    # Negative = Abnormal. The lower the number, the worse it is.
    score = model.decision_function(X)[0]

    if prediction == -1:
        # Determine Severity based on how negative the score is
        severity = "Medium"
        if score < -0.15: severity = "High"
        if score < -0.25: severity = "Critical"

        print(f"[AI] !!! ANOMALY DETECTED !!! Severity: {severity} (Score: {score:.4f})")

        # Create Alert
        alert = {
            "ruleName": "AI Anomaly (Isolation Forest)",
            "severity": severity,
            "sourceIp": log.get('ipAddress'),
            "relatedLog": log['_id'],
            "description": f"Unusual behavior. Score: {score:.4f}. (Rare User/IP or Bad Time)",
            "analysis": {
                "score": score,
                "user_freq": int(df['user_freq'].iloc[0]), # Tell us how rare the user was
                "ip_freq": int(df['ip_freq'].iloc[0])
            },
            "createdAt": datetime.now()
        }
        alerts_collection.insert_one(alert)
        print("[AI] Alert saved to database.")
    else:
        print(f"[AI] Log analysis clean. (Score: {score:.4f})")

# --- MAIN ENTRY POINT ---
if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python ai_engine.py [train | check <log_id>]")
        sys.exit(1)

    command = sys.argv[1]

    if command == "train":
        train_model()
    elif command == "check":
        if len(sys.argv) < 3:
            print("Error: Log ID required.")
        else:
            analyze_log(sys.argv[2])