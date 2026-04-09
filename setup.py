print("Testing all imports...")

try:
    from scapy.all import IP, TCP, UDP
    print("✓ Scapy is working")
except:
    print("✗ Scapy FAILED — run: pip install scapy")

try:
    import pandas as pd
    print("✓ Pandas is working")
except:
    print("✗ Pandas FAILED — run: pip install pandas")

try:
    from sklearn.ensemble import RandomForestClassifier
    print("✓ Scikit-learn is working")
except:
    print("✗ Scikit-learn FAILED — run: pip install scikit-learn")

try:
    import flask
    print("✓ Flask is working")
except:
    print("✗ Flask FAILED — run: pip install flask")

try:
    import mysql.connector
    print("✓ MySQL connector is working")
except:
    print("✗ MySQL FAILED — run: pip install mysql-connector-python")

print("\nAll done! You are ready to build.")