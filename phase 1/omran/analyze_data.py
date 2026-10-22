
import pandas as pd
import os

FILE_NAME = "network_data.csv"

if not os.path.exists(FILE_NAME):
    print("Error: network_data.csv was not found.")
else:
    data = pd.read_csv(FILE_NAME)

    print("\n===== DATASET OVERVIEW =====")
    print("Number of packets:", len(data))
    print("Number of columns:", len(data.columns))

    print("\n===== COLUMN NAMES =====")
    print(data.columns.tolist())

    print("\n===== FIRST 10 PACKETS =====")
    print(data.head(10).to_string(index=False))

    print("\n===== MISSING VALUES =====")
    print(data.isnull().sum())
    
    print("\n===== PROTOCOL DISTRIBUTION =====")
    print(data["protocol"].value_counts())

    print("\n===== TOP 10 SOURCE IPs =====")
    print(data["src_ip"].value_counts().head(10))

    print("\n===== TOP 10 DESTINATION IPs =====")
    print(data["dst_ip"].value_counts().head(10))

    print("\n===== TOP 10 DESTINATION PORTS =====")
    print(data["dst_port"].value_counts().head(10))

    print("\n===== PACKET SIZE STATISTICS =====")
    print(data["packet_size"].describe())