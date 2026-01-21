import time
from analyzer import parse_log_line


def stream_logs(log_file, delay=0.05):
    print("Starting real-time log stream...\n")

    with open(log_file, "r") as f:
        for line in f:
            try:
                parsed = parse_log_line(line.strip())
                print(f"STREAM | {parsed}")
                time.sleep(delay)
            except Exception:
                continue


if __name__ == "__main__":
    stream_logs("logs/server.log")
