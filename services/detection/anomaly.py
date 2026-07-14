from sklearn.ensemble import IsolationForest

def detect_anomalies(df):
    # Convert event to numeric
    df["event_flag"] = df["event"].apply(lambda x: 1 if x == "LOGIN_FAILED" else 0)

    # Features for model
    X = df[["event_flag"]]

    # Train model
    model = IsolationForest(contamination=0.3, random_state=42)
    df["anomaly"] = model.fit_predict(X)

    # Extract anomalies (-1 means anomaly)
    anomalies = df[df["anomaly"] == -1]

    return anomalies