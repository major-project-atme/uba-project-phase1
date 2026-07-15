import sys
import os

# Add the current directory to sys.path to allow importing from anomaly_detection
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from anomaly_detection.model.inference import load_model_into_memory, score_session_sequence
from anomaly_detection.config import FEATURE_NAMES, NUM_FEATURES

def create_normal_scenario():
    """
    Creates a sequence of 10 normal sessions.
    Normal behavior: 
    - Logins during work hours (9 AM - 5 PM)
    - Moderate file access
    - Low sensitive file ratio
    """
    sequence = []
    for i in range(10):
        session = {name: 0.0 for name in FEATURE_NAMES}
        session["login_hour"] = 10.0 + (i % 6) # Between 10 and 15
        session["login_day_of_week"] = float(i % 5) # Monday to Friday
        session["login_success_rate"] = 1.0
        session["login_count"] = 1.0
        session["is_after_hours"] = 0.0
        session["file_access_count"] = 5.0
        session["file_write_ratio"] = 0.2
        session["sensitive_file_ratio"] = 0.0
        session["hour_sin"] = 0.5
        session["hour_cos"] = 0.5
        session["day_sin"] = 0.5
        
        sequence.append([session[name] for name in FEATURE_NAMES])
    return sequence

def create_malicious_scenario():
    """
    Creates a sequence of 10 sessions ending with malicious behavior.
    Malicious behavior (last 2 sessions): 
    - Logins at unusual hours (2 AM)
    - High file access and downloads (data exfiltration)
    - Accessing many sensitive files
    """
    sequence = create_normal_scenario()
    
    # Modify the last 2 sessions to be highly malicious
    for i in range(8, 10):
        session = {name: 0.0 for name in FEATURE_NAMES}
        session["login_hour"] = 2.0 # 2 AM
        session["login_day_of_week"] = 6.0 # Sunday
        session["login_success_rate"] = 1.0
        session["login_count"] = 5.0 # multiple logins
        session["is_after_hours"] = 1.0
        session["file_access_count"] = 500.0 # Huge spike in file access
        session["file_write_ratio"] = 0.8 # Copying/writing files
        session["sensitive_file_ratio"] = 0.9 # Almost all files are sensitive
        session["usb_connected"] = 1.0
        session["usb_event_count"] = 5.0
        session["usb_is_new_device"] = 1.0
        
        # Override the sequence with the malicious sessions
        sequence[i] = [session[name] for name in FEATURE_NAMES]
        
    return sequence

def run_evaluation():
    print("Loading the trained ML model...")
    if not load_model_into_memory():
        print("Failed to load the model. Please ensure it has been trained.")
        return

    print("\n--- Running NORMAL Test Scenario ---")
    normal_sequence = create_normal_scenario()
    normal_result = score_session_sequence(normal_sequence)
    print(f"Reconstruction Error: {normal_result['reconstruction_error']:.6f}")
    print(f"Anomaly Threshold:    {normal_result['threshold']:.6f}")
    print(f"Anomaly Score / Confidence: {normal_result['normalised_anomaly_score']*100:.2f}%")
    print(f"Is Malicious?         {normal_result['is_anomaly']}")
    
    print("\n--- Running MALICIOUS Test Scenario ---")
    malicious_sequence = create_malicious_scenario()
    malicious_result = score_session_sequence(malicious_sequence)
    print(f"Reconstruction Error: {malicious_result['reconstruction_error']:.6f}")
    print(f"Anomaly Threshold:    {malicious_result['threshold']:.6f}")
    print(f"Anomaly Score / Confidence: {malicious_result['normalised_anomaly_score']*100:.2f}%")
    print(f"Is Malicious?         {malicious_result['is_anomaly']}")

if __name__ == "__main__":
    run_evaluation()
