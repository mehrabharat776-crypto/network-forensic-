import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest

def analyze_traffic(packets: list):
    """Scores anomalies using Isolation Forest with safety fallbacks."""
    if not packets:
        return []

    df = pd.DataFrame(packets)

    # Feature extraction using length and ports
    feature_columns = ['length', 'dst_port', 'src_port']
    X = df[feature_columns].fillna(0)

    # SAFEGUARD 1: Bypass AI scoring for tiny files
    if len(X) < 15:
        df['is_anomalous'] = False
    else:
        try:
            # SAFEGUARD 2: "auto" contamination prevents strict threshold math crashes
            model = IsolationForest(contamination="auto", random_state=42)
            predictions = model.fit_predict(X)
            df['is_anomalous'] = [True if pred == -1 else False for pred in predictions]
        except Exception as e:
            print(f"AI Engine Error Recovered: {e}")
            df['is_anomalous'] = False

    # SAFEGUARD 3: THE JSON FIX
    # Replace all NaN values in the dataframe with None so FastAPI can send it
    df = df.replace({np.nan: None})

    return df.to_dict(orient="records")