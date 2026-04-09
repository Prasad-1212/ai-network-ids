# ============================================================
# FILE: model/train.py
# PURPOSE: Load NSL-KDD dataset, train Random Forest,
#          evaluate accuracy, save model to .pkl file
# RUN: python model/train.py
# ============================================================

# ── IMPORTS ─────────────────────────────────────────────────

import pandas as pd
# pandas: the best Python library for working with tabular data
# Think of it as Excel but in code
# pd is the standard short name (alias) everyone uses

import numpy as np
# numpy: fast math on arrays and numbers
# np is the standard alias
# We use it for array operations during feature processing

import pickle
# pickle: Python's built-in way to save ANY Python object to a file
# We use it to save the trained model so we can load it later
# without retraining every time

import os
# os: built-in library for file paths and folder operations
# We use it to build correct file paths that work on any OS

from sklearn.ensemble import RandomForestClassifier
# sklearn = scikit-learn: the main ML library in Python
# ensemble = "group of models working together"
# RandomForestClassifier = the specific model we use
# Classifier = predicts a CATEGORY (DoS/Normal) not a number

from sklearn.model_selection import train_test_split
# train_test_split: randomly splits data into training and testing sets
# We give it all our data → it gives back 4 pieces:
# X_train, X_test (features) and y_train, y_test (labels)

from sklearn.preprocessing import LabelEncoder
# LabelEncoder: converts text labels to numbers
# "Normal" → 0, "DoS" → 1, "Probe" → 2, "Other" → 3
# AI models only understand numbers, not text

from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)
# accuracy_score: what % of predictions were correct
# classification_report: detailed table of precision, recall, F1
# confusion_matrix: table showing which classes got confused

print("=" * 55)
print("   AI IDS — Model Training")
print("=" * 55)

# ── COLUMN NAMES ────────────────────────────────────────────
# The NSL-KDD CSV file has NO header row (no column names)
# We must provide the column names ourselves
# These are the official 41 feature names from the KDD dataset

COLUMN_NAMES = [
    # Basic connection features
    "duration",         # how long the connection lasted (seconds)
    "protocol_type",    # tcp, udp, or icmp
    "service",          # destination service: http, ftp, smtp...
    "flag",             # connection status: SF=normal, S0=SYN no reply
    "src_bytes",        # bytes from source to destination
    "dst_bytes",        # bytes from destination to source
    "land",             # 1 if src and dst are same IP+port (attack sign)
    "wrong_fragment",   # number of wrong fragments
    "urgent",           # number of urgent packets

    # Content features
    "hot",              # number of "hot" indicators (privileged operations)
    "num_failed_logins",# count of failed login attempts
    "logged_in",        # 1 if successfully logged in
    "num_compromised",  # number of compromised conditions
    "root_shell",       # 1 if root shell obtained
    "su_attempted",     # 1 if su root command attempted
    "num_root",         # count of root accesses
    "num_file_creations",# count of file creation operations
    "num_shells",       # count of shell prompts
    "num_access_files", # count of operations on access control files
    "num_outbound_cmds",# count of outbound commands in ftp session
    "is_host_login",    # 1 if login belongs to host list
    "is_guest_login",   # 1 if login is guest

    # Traffic features (time-based)
    "count",            # connections to same host in last 2 seconds
    "srv_count",        # connections to same service in last 2 seconds
    "serror_rate",      # % connections with SYN errors
    "srv_serror_rate",  # % connections to same service with SYN errors
    "rerror_rate",      # % connections with REJ errors
    "srv_rerror_rate",
    "same_srv_rate",    # % connections to same service
    "diff_srv_rate",    # % connections to different services
    "srv_diff_host_rate",

    # Traffic features (host-based)
    "dst_host_count",
    "dst_host_srv_count",
    "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate",
    "dst_host_srv_serror_rate",
    "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate",

    # Label and difficulty (last 2 columns)
    "label",            # attack type: normal, neptune, satan etc.
    "difficulty"        # difficulty score — we ignore this column
]
# ── STEP 1: LOAD DATA ────────────────────────────────────────
print("\n[1/5] Loading dataset...")

# Build file path to the dataset
# os.path.dirname(__file__)       = folder where train.py lives  (model/)
# os.path.dirname(...dirname...)  = parent folder               (network_ids/)
# os.path.join(..., "dataset", "KDDTrain+.csv") = full path to csv
BASE_DIR  = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TRAIN_CSV = os.path.join(BASE_DIR, "dataset", "KDDTrain+.csv")
TEST_CSV  = os.path.join(BASE_DIR, "dataset", "KDDTest+.csv")

# pd.read_csv loads the CSV file into a DataFrame
# DataFrame = a table with rows and columns, like Excel in Python
# header=None means "the CSV has no header row — I'll provide names"
# names=COLUMN_NAMES assigns our column names list
df_train = pd.read_csv(TRAIN_CSV, header=None, names=COLUMN_NAMES)
df_test  = pd.read_csv(TEST_CSV,  header=None, names=COLUMN_NAMES)

print(f"    Training rows : {len(df_train):,}")
print(f"    Testing rows  : {len(df_test):,}")
print(f"    Columns       : {len(df_train.columns)}")
# The comma in {:,} adds thousand separators: 125973 → 125,973


# ── STEP 2: SIMPLIFY LABELS ──────────────────────────────────
print("\n[2/5] Simplifying attack labels...")

# The original dataset has 39 different attack type names
# That is too many categories for our simple model
# We group them into 4 clear categories

# These are all the attack names in NSL-KDD that belong to DoS
DOS_ATTACKS = {
    "neptune", "back", "land", "pod", "smurf",
    "teardrop", "apache2", "udpstorm", "processtable", "mailbomb"
}

# These are port scan / reconnaissance attacks
PROBE_ATTACKS = {
    "satan", "ipsweep", "nmap", "portsweep",
    "mscan", "saint"
}

def simplify_label(label):
    """
    Converts a detailed attack name to one of 4 simple categories.

    Parameters:
        label → string like "neptune" or "normal" or "satan"

    Returns:
        string → "Normal", "DoS", "Probe", or "Other"
    """
    # .strip() removes any accidental spaces around the label
    # .lower() converts to lowercase so "Normal" == "normal"
    label = label.strip().lower()

    if label == "normal":
        return "Normal"
    elif label in DOS_ATTACKS:
        return "DoS"
    elif label in PROBE_ATTACKS:
        return "Probe"
    else:
        return "Other"   # R2L and U2R attacks

# Apply this function to the label column of EVERY row
# .apply() runs a function on each value in a column
# df["label"] = df["label"].apply(simplify_label)
# means: for each value in label column, call simplify_label(value)
df_train["label"] = df_train["label"].apply(simplify_label)
df_test["label"]  = df_test["label"].apply(simplify_label)

# Show how many of each category we have
print("    Label distribution in training data:")
# value_counts() counts how many times each unique value appears
counts = df_train["label"].value_counts()
for label, count in counts.items():
    pct = count / len(df_train) * 100
    print(f"      {label:<10} : {count:>6,}  ({pct:.1f}%)")


# ── STEP 3: PREPARE FEATURES ─────────────────────────────────
print("\n[3/5] Preparing features...")

# We cannot use text columns as features — AI needs numbers only
# The NSL-KDD dataset has 3 text columns:
# "protocol_type" → "tcp", "udp", "icmp"
# "service"       → "http", "ftp", "smtp", etc (70 different values!)
# "flag"          → "SF", "S0", "REJ", etc

# We use pd.get_dummies() to convert text to numbers
# This is called "One-Hot Encoding"
# Example: protocol_type has 3 values: tcp, udp, icmp
# get_dummies creates 3 new columns:
#   protocol_type_tcp   = 1 if tcp,  0 otherwise
#   protocol_type_udp   = 1 if udp,  0 otherwise
#   protocol_type_icmp  = 1 if icmp, 0 otherwise
# Then drops the original text column

df_train = pd.get_dummies(
    df_train,
    columns=["protocol_type", "service", "flag"]
)
df_test = pd.get_dummies(
    df_test,
    columns=["protocol_type", "service", "flag"]
)

# Problem: train and test may have different dummy columns
# (if a service appears in train but not test or vice versa)
# Solution: align both DataFrames to have the same columns
# fill_value=0 means "if a column is missing, fill with 0"
df_train, df_test = df_train.align(
    df_test,
    join="left",      # keep all columns from df_train
    axis=1,           # align columns (axis=1), not rows (axis=0)
    fill_value=0
)

# Drop the "difficulty" column — not a real feature
# axis=1 means "drop a column" (axis=0 would drop a row)
# errors="ignore" means "don't crash if column doesn't exist"
df_train = df_train.drop("difficulty", axis=1, errors="ignore")
df_test  = df_test.drop("difficulty",  axis=1, errors="ignore")

print(f"    Features after encoding: {len(df_train.columns) - 1}")
# -1 because we don't count the label column itself
# ── STEP 4: ENCODE LABELS TO NUMBERS ─────────────────────────
print("\n[4/5] Encoding labels and splitting data...")

# LabelEncoder converts text labels to numbers
# It remembers the mapping so we can reverse it later
# "DoS"    → 0
# "Normal" → 1
# "Other"  → 2
# "Probe"  → 3
# (alphabetical order by default)

le = LabelEncoder()

# X = features (everything except the label column)
# y = labels   (just the label column)
# This is standard ML notation:
# X = input  (what we feed in)
# y = output (what we want to predict)

X_train = df_train.drop("label", axis=1)   # all columns except label
y_train = le.fit_transform(df_train["label"])
# fit_transform does two things:
# fit       = learns all unique labels ("DoS","Normal","Other","Probe")
# transform = converts them to numbers (0, 1, 2, 3)
# We only fit_transform on TRAINING data
# The test data uses transform only (not fit) — same mapping!

X_test  = df_test.drop("label", axis=1)
y_test  = le.transform(df_test["label"])
# transform only (not fit_transform) — use the SAME mapping
# learned from training data

# Convert DataFrames to NumPy arrays for sklearn
# sklearn works faster with numpy arrays than pandas DataFrames
X_train = X_train.values   # .values converts DataFrame → numpy array
X_test  = X_test.values

print(f"    Training samples  : {len(X_train):,}")
print(f"    Testing samples   : {len(X_test):,}")
print(f"    Feature count     : {X_train.shape[1]}")
# .shape gives (rows, columns) → shape[1] = number of columns
print(f"    Classes           : {list(le.classes_)}")
# le.classes_ = array of original label names in order
# ── STEP 5: TRAIN THE RANDOM FOREST ──────────────────────────
print("\n[5/5] Training Random Forest...")
print("    (This takes 1-3 minutes — please wait)\n")

# RandomForestClassifier creates the model
# Parameters explained:
#
# n_estimators=100
#   → How many decision trees to build
#   → More trees = more accurate but slower
#   → 100 is a good balance for this dataset
#
# max_depth=20
#   → How deep each tree can grow
#   → Deeper = learns more complex patterns
#   → Too deep = memorises training data (overfitting)
#   → 20 is good for NSL-KDD
#
# min_samples_split=5
#   → Minimum samples needed to split a node
#   → Prevents trees from splitting on just 1-2 examples
#   → Reduces overfitting
#
# n_jobs=-1
#   → Use ALL available CPU cores for training
#   → -1 means "use everything"
#   → Makes training much faster on multi-core CPUs
#
# random_state=42
#   → Seed for random number generator
#   → Makes results reproducible — same results every run
#   → 42 is traditional (from "Hitchhiker's Guide to the Galaxy")
#
# class_weight="balanced"
#   → Adjusts for imbalanced data
#   → Our dataset has many more "Normal" than "DoS" rows
#   → balanced tells the model to pay equal attention to all classes

model = RandomForestClassifier(
    n_estimators=100,
    max_depth=20,
    min_samples_split=5,
    n_jobs=-1,
    random_state=42,
    class_weight="balanced",
    verbose=1            # prints progress during training
)

# .fit() is the actual training step
# We pass X_train (features) and y_train (labels)
# The model learns: "when these feature values appear → this label"
# This is the step that takes 1-3 minutes
model.fit(X_train, y_train)

print("\n    Training complete!")
# ── EVALUATE THE MODEL ───────────────────────────────────────
print("\n── Model Evaluation ──────────────────────────")

# Use the trained model to predict labels for test data
# X_test contains 22,544 rows the model has NEVER seen
y_pred = model.predict(X_test)
# y_pred = array of predicted labels [1, 0, 2, 1, 3, ...]
# y_test = array of actual labels    [1, 0, 2, 1, 3, ...]

# Overall accuracy
accuracy = accuracy_score(y_test, y_pred)
print(f"\n  Overall accuracy : {accuracy:.2%}")
# :.2% formats 0.9423 as "94.23%"

# Detailed report showing precision, recall, F1 for each class
print("\n  Detailed report:")
print(classification_report(
    y_test,
    y_pred,
    target_names=le.classes_   # show class names not numbers
))
# Precision = of all rows predicted as DoS, how many were really DoS?
# Recall    = of all real DoS rows, how many did we correctly find?
# F1-score  = balance between precision and recall (best = 1.0)

# Confusion matrix — shows which classes got confused
cm = confusion_matrix(y_test, y_pred)
print("  Confusion matrix (rows=actual, cols=predicted):")
print(f"  Classes: {list(le.classes_)}")
print(f"  {cm}")

# Feature importance — which features helped the model most?
print("\n  Top 10 most important features:")
# feature_importances_ is an array of scores (0.0 to 1.0)
# Higher = more useful for making predictions
importances = model.feature_importances_
feature_names = df_train.drop("label", axis=1).columns.tolist()

# Sort features by importance (highest first)
# np.argsort returns indices that would sort the array
# [::-1] reverses it (highest first)
# [:10] takes only top 10
top_indices = np.argsort(importances)[::-1][:10]

for rank, idx in enumerate(top_indices, 1):
    print(f"  {rank:2}. {feature_names[idx]:<35} {importances[idx]:.4f}")


# ── SAVE THE MODEL ───────────────────────────────────────────
print("\n── Saving model ──────────────────────────────")

# Where to save the model file
MODEL_DIR  = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(MODEL_DIR, "ids_model.pkl")
LABEL_PATH = os.path.join(MODEL_DIR, "label_encoder.pkl")
COLS_PATH  = os.path.join(MODEL_DIR, "feature_columns.pkl")

# Save the trained Random Forest model
# "wb" = write binary (pkl files are binary, not text)
with open(MODEL_PATH, "wb") as f:
    pickle.dump(model, f)
# pickle.dump(object, file) serialises the Python object
# and writes it as bytes to the file
# Like taking a photo of the model's brain and saving it

# Save the LabelEncoder
# We MUST save this too — predict.py needs it to convert
# predicted numbers back to text: 0 → "DoS", 1 → "Normal"
with open(LABEL_PATH, "wb") as f:
    pickle.dump(le, f)

# Save the feature column names and order
# predict.py must feed features in the EXACT same order
# as the training data — this file ensures that
feature_cols = df_train.drop("label", axis=1).columns.tolist()
with open(COLS_PATH, "wb") as f:
    pickle.dump(feature_cols, f)

print(f"  Model saved      → {MODEL_PATH}")
print(f"  Encoder saved    → {LABEL_PATH}")
print(f"  Columns saved    → {COLS_PATH}")
print("\n  Training pipeline complete!")
print("=" * 55)