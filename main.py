import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import LabelEncoder
import joblib
import tkinter as tk
from tkinter import *
import pandas as pd
from datetime import datetime
from scapy.all import sniff, IP, TCP, UDP, ICMP
from pynput import keyboard
import csv
import os
import pandas as pd
from tkinter import messagebox
import json

def train_model():
    # Step 1: Load your dataset
    df = pd.read_csv("Train_data.csv")  # <-- Replace with your actual filename
    X = df.drop("class", axis=1)
    y = df["class"]
    
    # Step 2: Encode all categorical (non-numeric) columns
    for column in X.columns:
        if X[column].dtype == 'object':
            le = LabelEncoder()
            X[column] = le.fit_transform(X[column])
    
    # Step 3: Train/test split
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.1, random_state=33)
    
    # Step 4: Train the model
    model = RandomForestClassifier(random_state=33)
    model.fit(X_train, y_train)
    
    # Step 5: Evaluate
    y_pred = model.predict(X_test)
    print("Accuracy:", accuracy_score(y_test, y_pred))
    print("Classification Report:\n", classification_report(y_test, y_pred))
    print("Confusion Matrix:\n", confusion_matrix(y_test, y_pred))
    
    # Step 6: Save model
    joblib.dump(model, "attack_model.pkl")
    print("Model saved as 'attack_model.pkl'")

def data_collection():    
    # Output file
    csv_file = "kdd_full_41.csv"
    
    # 41 columns from KDD dataset
    columns = [
        "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes",
        "land", "wrong_fragment", "urgent", "hot", "num_failed_logins", "logged_in",
        "num_compromised", "root_shell", "su_attempted", "num_root", "num_file_creations",
        "num_shells", "num_access_files", "num_outbound_cmds", "is_host_login",
        "is_guest_login", "count", "srv_count", "serror_rate", "srv_serror_rate",
        "rerror_rate", "srv_rerror_rate", "same_srv_rate", "diff_srv_rate",
        "srv_diff_host_rate", "dst_host_count", "dst_host_srv_count",
        "dst_host_same_srv_rate", "dst_host_diff_srv_rate", "dst_host_same_src_port_rate",
        "dst_host_srv_diff_host_rate", "dst_host_serror_rate", "dst_host_srv_serror_rate",
        "dst_host_rerror_rate", "dst_host_srv_rerror_rate"
    ]
    
    # Init CSV
    with open(csv_file, 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(columns)
    
    # Map port to dummy service name
    def get_service(port):
        common = {
            80: "http", 443: "https", 21: "ftp", 22: "ssh", 23: "telnet",
            25: "smtp", 110: "pop3", 143: "imap", 53: "dns"
        }
        return common.get(port, "other")
    
    # Map TCP flags to a simplified version
    def get_flag(tcp_flags):
        if tcp_flags == "S":
            return "S0"
        elif tcp_flags == "SA":
            return "SF"
        elif tcp_flags == "RA":
            return "REJ"
        else:
            return "OTH"
    
    # Packet handler
    def process_packet(packet):
        try:
            start_time = datetime.now()
            protocol_type = "other"
            service = "other"
            flag = "OTH"
            src_bytes = dst_bytes = 0
            land = 0
    
            if IP in packet:
                ip = packet[IP]
                land = int(ip.src == ip.dst)
    
                if TCP in packet:
                    protocol_type = "tcp"
                    tcp = packet[TCP]
                    service = get_service(tcp.dport)
                    src_bytes = len(tcp.payload)
                    dst_bytes = len(packet) - src_bytes
                    flag = get_flag(tcp.flags)
    
                elif UDP in packet:
                    protocol_type = "udp"
                    udp = packet[UDP]
                    service = get_service(udp.dport)
                    src_bytes = len(udp.payload)
                    dst_bytes = len(packet) - src_bytes
                    flag = "SF"
    
                elif ICMP in packet:
                    protocol_type = "icmp"
                    flag = "SF"
    
            duration = (datetime.now() - start_time).total_seconds()
            
    
            # Dummy placeholders for unavailable fields
            row = [
                duration, protocol_type, service, flag, src_bytes, dst_bytes,
                land, 0, 0, 0, 0, 0,     # wrong_fragment to logged_in
                0, 0, 0, 0, 0,           # num_compromised to num_file_creations
                0, 0, 0, 0,              # num_shells to is_guest_login
                1, 1,                   # count, srv_count (set to 1 for now)
                0.0, 0.0, 0.0, 0.0,     # serror_rate to srv_rerror_rate
                1.0, 0.0,               # same_srv_rate, diff_srv_rate
                0.0,                    # srv_diff_host_rate
                1, 1,                   # dst_host_count, dst_host_srv_count
                1.0, 0.0, 0.0, 0.0,     # dst_host_same_srv_rate to dst_host_srv_diff_host_rate
                0.0, 0.0, 0.0, 0.0,0.0      # dst_host_serror_rate to dst_host_srv_rerror_rate
            ]
    
            with open(csv_file, 'a', newline='') as f:
                writer = csv.writer(f)
                writer.writerow(row)
    
        except Exception as e:
            print(f"[!] Error: {e}")
    
    # Start sniffing
    print("[*] Capturing packets... (Press Ctrl+C to stop)")
    sniff(prn=process_packet, count=10)  # Change count as needed
    print(f"[+] Done. Saved to {csv_file}")
    
def start_testing():
    
    # Step 1: Load the saved model
    model = joblib.load("attack_model.pkl")  # Make sure path is correct
    
    # Step 2: Load new data for prediction
    df = pd.read_csv("kdd_full_41.csv")  # Replace with your input file
    
    # Step 3: Encode categorical columns (if needed)
    from sklearn.preprocessing import LabelEncoder
    for column in df.columns:
        if df[column].dtype == 'object':
            le = LabelEncoder()
            df[column] = le.fit_transform(df[column])
    
    # Step 4: Make predictions
    predictions = model.predict(df)
    # Create DataFrame of results
    results_df = df.copy()
    results_df["Prediction"] = predictions
    for i in range(len(results_df)):
        if results_df["Prediction"][i]== "normal": 
            a=True
    if a==True:
            messagebox.showinfo("Popup", "system is secure")
    # Convert to HTML
    html_output = results_df.to_html(index=False)
    
    # Save to an HTML file
    with open("predictions.html", "w", encoding="utf-8") as f:
        f.write(html_output)
    print("Predictions saved to predictions.html")
    stop_button.config(state='normal')
   
def stop_declare_result():
    if os.path.exists("attack_model.pkl"):
        os.remove("attack_model.pkl")
    if os.path.exists("kdd_full_41.csv"):
        os.remove("kdd_full_41.csv")   
    if os.path.exists("predictions.html"):
        os.remove("predictions.html")    
    root.destroy()


train_model()
data_collection()

root = Tk()
root.title("security_check")

label = Label(root, text='WELCOME \n Click "Start" to begin testing your security ')
label.config(anchor=CENTER)
label.pack()

start_button = Button(root, text="Start",fg='white',bg='green', command=start_testing)
start_button.place(x=230,y=180)

stop_button = Button(root, text="Stop",fg='white',bg='red', command=stop_declare_result, state='disabled')
stop_button.place(x=230,y=240)

root.geometry("480x480")
root.protocol("WM_DELETE_WINDOW", stop_declare_result)
root.mainloop()
