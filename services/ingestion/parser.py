import pandas as pd

def parse_logs(file_path):
    data = []

    with open(file_path, "r") as file:
        for line in file:
            parts = line.strip().split()

            if len(parts) >= 4:
                timestamp = parts[0] + " " + parts[1]
                event = parts[2]
                ip = parts[3]

                data.append({
                    "timestamp": timestamp,
                    "event": event,
                    "ip": ip
                })

    df = pd.DataFrame(data)
    return df


if __name__ == "__main__":
    df = parse_logs("data/logs.txt")
    print(df)