from collections import Counter, defaultdict
import re

SSH_FAILED_PATTERN = re.compile(
    r"Failed password for (?:invalid user)?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)
WEB_AUTH_FAIL_PATTERN = re.compile(
    r'(?P<ip>\d+\.\d+\.\d+\.\d+).*"(?:GET|POST|PUT).*"\s+(?:401|403)\b'
)


def parse_logs(log_path: str) -> dict[str, Counter]:
    """
    Returns:
      {
        "SSH Brute-Force": Counter({ip: count}),
        "Web Auth Failure": Counter({ip: count})
      }
    """
    counts: dict[str, Counter] = defaultdict(Counter)

    try:
        with open(log_path, "r", encoding="utf-8", errors="replace") as file:
            for line in file:
                ssh_match = SSH_FAILED_PATTERN.search(line)
                if ssh_match:
                    ip = ssh_match.group("ip")
                    counts["SSH Brute-Force"][ip] += 1
                    continue

                web_match = WEB_AUTH_FAIL_PATTERN.search(line)
                if web_match:
                    ip = web_match.group("ip")
                    counts["Web Auth Failure"][ip] += 1

    except FileNotFoundError:
        print(f"[ERROR] Log file not found: {log_path}")

    return counts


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