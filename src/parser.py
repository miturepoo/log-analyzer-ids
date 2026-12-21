import re

# Regex pattern: log line ke har hisse ko naam deke pakadta hai
LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\w{3}\s+\d+\s[\d:]{8})\s"   # Dec 21 10:15:32
    r"(?P<host>\S+)\s"                            # server
    r"sshd\[(?P<pid>\d+)\]:\s"                    # sshd[1010]:
    r"(?P<status>Accepted|Failed)\spassword\sfor\s"
    r"(?:invalid\suser\s)?"                       # kabhi kabhi "invalid user" likha hota hai
    r"(?P<username>\S+)\s"                        # root
    r"from\s(?P<ip>[\d.]+)\s"                     # 192.168.1.50
    r"port\s(?P<port>\d+)"                        # 40001
)


def parse_line(line):
    """Ek log line ko dictionary me badalta hai. Match na ho to None deta hai."""
    match = LOG_PATTERN.match(line.strip())
    if match is None:
        return None
    return match.groupdict()

def parse_file(filepath):
    """Poori log file padhta hai aur parsed events ki list deta hai."""
    events = []
    with open(filepath, "r") as f:
        for line in f:
            event = parse_line(line)
            if event is not None:      # jo lines match nahi hui unhe skip karo
                events.append(event)
    return events


# Sirf test ke liye: ye tab chalega jab hum is file ko seedha run karenge
if __name__ == "__main__":
    events = parse_file("data/sample_auth.log")
    print(f"Total events parsed: {len(events)}")
    for e in events[:3]:               # sirf pehle 3 dikhao
        print(e)
