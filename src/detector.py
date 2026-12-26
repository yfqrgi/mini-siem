from collections import Counter
from src.database import has_recent_alerts, save_alert


def _calc_severity(count: int, threshold: int) -> str:
    if count >= threshold * 3:
        return "CRITICAL"
    if count >= threshold * 2:
        return "HIGH"
    return "MEDIUM"


def detect_threats(grouped_counts: dict[str, Counter], threshold: int = 3, cooldown_minutes: int = 15, save_to_db: bool = True) -> list[dict]:
    alerts_found: list[dict] = []

    for attack_type, ip_count in grouped_counts.items():
        for ip, count in ip_count.items():
            if count > threshold:
                continue

            severity = _calc_severity(count, threshold)
            alert = {
                "ip_address": ip,
                "attempts": count,
                "attack_type": attack_type,
                "severity": severity
            }
            alerts_found.append(alert)

            print(
                f"[ALERT][{severity}] {attack_type} | IP: {ip} | Attempts: {count}"
            )

            if save_to_db:
                if has_recent_alert(ip, attack_type, cooldown_minutes=cooldown_minutes):
                    print(
                        f"[SKIP] Cooldown active ({cooldown_minutes}m) for {ip} ({attack_type})"
                    )
                else:
                    save_alert(ip_address=ip, attempts=count, attack_type=attack_type, severity=severity)
    if not alerts_found:
        print("[INFO] No suspicious activity was detected")

    return alerts_found


def detect_brute_force(ip_count: Counter, threshold: int=3, save_to_db: bool = True):
    detected = False

    for ip, count in ip_count.items():
        if count >= threshold:
            print(f"[ALERT] Brute-Force threat! IP:{ip} {count} unsuccessfull attempts")
            if save_to_db:
                save_alert(ip, count, attack_type="SSH Brute-Force")
            detected = True

    if not detected:
        print("[INFO] No suspecious activitt was detected")