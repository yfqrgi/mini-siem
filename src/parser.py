from collections import Counter, defaultdict
import re

SSH-FAILED-PATTERN = re.compile(
    r"Failed password for (?:invalid user)?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)
WEB_AUTH_FAIL_PATTERN = re.compile(
    r'(?P<ip>\d+\.\d+\.\d+\.\d+).*"(?:GET|POST|PUT).*"\s+(?:401|403)\b'
)

def parser_ssh_logs(log_path: str) -> Counter:
    pattern = r"Failed password for .* from (?P<ip>\d+\.\d+\.\d+\.\d+)"
    failed_attempts = []

    try:
        with open(log_path, "r") as file:
            for line in file:
                math = re.search(pattern, line)
                if math:
                    failed_attempts.append(math.group("ip"))

    except FileNotFoundError:
        print(f"[Error] Log file not found: {log_path}")

    return Counter(failed_attempts)