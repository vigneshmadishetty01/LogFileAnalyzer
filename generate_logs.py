import random
from datetime import datetime, timedelta

ips = [f"192.168.1.{i}" for i in range(1, 101)]
methods = ["GET", "POST", "PUT", "DELETE"]
resources = ["/login", "/home", "/dashboard", "/api/data", "/logout"]
status_codes = [200, 200, 200, 404, 403, 500]

start_time = datetime.now()

with open("logs/server.log", "w") as file:
    for i in range(50000):
        timestamp = start_time + timedelta(seconds=i)
        ip = random.choice(ips)
        method = random.choice(methods)
        resource = random.choice(resources)
        status = random.choice(status_codes)

        file.write(f"{timestamp} {ip} {method} {resource} {status}\n")

print("✅ Server log file generated (50,000+ entries)")
