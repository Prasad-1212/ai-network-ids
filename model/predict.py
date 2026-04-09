# ============================================================
# FILE: model/predict.py
# PURPOSE: Load saved model and classify real packets
#          Called by sniffer.py for every captured packet
# ============================================================

import pickle
import numpy as np
import os

# Paths to saved files
MODEL_DIR  = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(MODEL_DIR, "ids_model.pkl")
LABEL_PATH = os.path.join(MODEL_DIR, "label_encoder.pkl")
COLS_PATH  = os.path.join(MODEL_DIR, "feature_columns.pkl")

# Load all three saved files once when this module is imported
# Loading happens once — not every time predict() is called
# "rb" = read binary

with open(MODEL_PATH,  "rb") as f:
    model = pickle.load(f)

with open(LABEL_PATH,  "rb") as f:
    le = pickle.load(f)

with open(COLS_PATH,   "rb") as f:
    feature_columns = pickle.load(f)

print("[predict.py] Model loaded and ready.")


def predict(features_dict):
    """
    Classifies one packet as Normal/DoS/Probe/Other.

    Parameters:
        features_dict → dictionary from extract_features()
                        keys = feature names, values = numbers

    Returns:
        tuple: (label_string, confidence_float)
        e.g.  ("DoS", 0.94)  means 94% sure it's a DoS attack
    """

    # The NSL-KDD model was trained on 100+ columns
    # Our extractor only gives 23 columns
    # We must create a row with ALL expected columns
    # and fill missing ones with 0

    # Create a dictionary with all required columns set to 0
    row = {col: 0 for col in feature_columns}

    # Fill in the values we DO have from our 23 features
    # Map our feature names to the NSL-KDD column names
    mapping = {
        "src_bytes"    : features_dict.get("payload_size",    0),
        "duration"     : 0,
        "src_bytes"    : features_dict.get("payload_size",    0),
        "dst_bytes"    : 0,
        "logged_in"    : 0,
        "count"        : int(features_dict.get("pkt_rate",    0)),
        "serror_rate"  : features_dict.get("syn_flag",        0),
        "same_srv_rate": features_dict.get("is_well_known",   0),
        "dst_host_count": int(features_dict.get("pkt_rate",   0)),
        "dst_host_serror_rate": features_dict.get("syn_flag", 0),
    }

    # Update the row with our mapped values
    row.update(mapping)

    # Set protocol type columns (one-hot encoded)
    proto = features_dict.get("protocol", 0)
    if proto == 1 and "protocol_type_tcp"  in row: row["protocol_type_tcp"]  = 1
    if proto == 2 and "protocol_type_udp"  in row: row["protocol_type_udp"]  = 1
    if proto == 3 and "protocol_type_icmp" in row: row["protocol_type_icmp"] = 1

    # Convert the row dictionary to a numpy array
    # in the EXACT column order the model was trained on
    input_array = np.array(
        [row[col] for col in feature_columns]
    ).reshape(1, -1)
    # reshape(1, -1) means "1 row, auto-figure-out columns"
    # model.predict() expects shape (n_samples, n_features)
    # so we reshape our single row to (1, n_features)

    # Get prediction — returns array of predicted class numbers
    predicted_number = model.predict(input_array)[0]
    # [0] gets the first (only) element from the result array

    # Get prediction probabilities for each class
    # predict_proba returns array like [0.02, 0.94, 0.03, 0.01]
    # meaning: 2% DoS, 94% Normal, 3% Other, 1% Probe
    probabilities = model.predict_proba(input_array)[0]

    # Confidence = probability of the predicted class
    confidence = probabilities[predicted_number]

    # Convert number back to text label
    # le.inverse_transform([1]) → ["Normal"]
    label = le.inverse_transform([predicted_number])[0]

    return label, round(float(confidence), 4)