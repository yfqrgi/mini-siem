from pathlib import Path
from src.database import get_all_alerts, init_db
from src.detector import detect_threats
from src.parser import parse_logs

LOG_FILE = Path("logs/sample_auth.log")


def main():
    print("==================================================")
    print("         MINI SIEM & LOG ANALYZER ENGINE          ")
    print("==================================================\n")

    init_db()

    print(f"[*] Analyzing logs: '{LOG_FILE}'...")
    grouped_counts = parse_logs(str(LOG_FILE))

    print("\n=== SECURITY WARNINGS ===")
    detect_threats(grouped_counts, threshold=3, cooldown_minutes=15, save_to_db=True)

    print("\n=== LATEST ALERTS IN DATABASE ===")
    alerts = get_all_alerts()

    if alerts:
        for alert in alerts[:5]:
            alert_id, ts, ip, attempts, attack_type, severity = alert
            print(
                f"ID: {alert_id} | TIME: {ts} | SEV: {severity} | IP: {ip} | Attempts: {attempts} | Type: {attack_type}"
            )
    else:
        print("[INFO] There are no alerts in the database yet.")

    print("\n==================================================")
    print("   RUN DASHBOARD IN TERMINAL:")
    print("   python3 -m streamlit run app.py")
    print("==================================================\n")


if __name__ == "__main__":
    main()