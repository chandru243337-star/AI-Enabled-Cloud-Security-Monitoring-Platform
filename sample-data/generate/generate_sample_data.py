import csv
import json
import os
import random
from datetime import datetime, timedelta, timezone

SEED = 42
BASE_DATE = datetime(2026, 3, 10, 0, 0, 0, tzinfo=timezone.utc)
OUT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

PRINCIPALS = ["alice", "bob", "carol", "dave", "erin", "svc-etl", "dev-svc"]
INTERNAL_IPS = {
    "alice": "10.0.1.10",
    "bob": "10.0.1.11",
    "carol": "10.0.1.12",
    "dave": "10.0.1.13",
    "erin": "10.0.1.14",
    "svc-etl": "10.0.1.20",
    "dev-svc": "10.0.2.40",
}


def iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def ct_event(
    dt: datetime,
    event_name: str,
    event_source: str,
    actor: str,
    source_ip: str,
    region: str = "us-east-1",
    error_code: str | None = None,
    response_elements: dict | None = None,
    request_parameters: dict | None = None,
) -> dict:
    actor_type = "AssumedRole" if actor.startswith("svc-") or actor.startswith("dev-") else "IAMUser"
    rec = {
        "eventVersion": "1.08",
        "eventTime": iso(dt),
        "eventSource": event_source,
        "eventName": event_name,
        "awsRegion": region,
        "sourceIPAddress": source_ip,
        "userIdentity": {
            "type": actor_type,
            "userName": actor,
            "arn": f"arn:aws:iam::123456789012:user/{actor}",
        },
    }
    if error_code:
        rec["errorCode"] = error_code
        rec["errorMessage"] = f"Simulated {error_code} for {event_name}"
    if response_elements:
        rec["responseElements"] = response_elements
    if request_parameters:
        rec["requestParameters"] = request_parameters
    return rec


def generate_cloudtrail_normal(rng: random.Random) -> dict:
    records = []
    for principal in PRINCIPALS:
        ip = INTERNAL_IPS[principal]
        # 24 benign events between 08:00 and 18:00 UTC
        for i in range(24):
            minute_offset = 8 * 60 + int((i * 600) / 24) + rng.randint(0, 10)
            dt = BASE_DATE + timedelta(minutes=minute_offset, seconds=rng.randint(0, 59))
            if i == 0 and not (principal.startswith("svc-") or principal.startswith("dev-")):
                records.append(ct_event(
                    dt, "ConsoleLogin", "signin.amazonaws.com", principal, ip,
                    response_elements={"ConsoleLogin": "Success"},
                ))
            elif i == 1:
                # 1 occasional AccessDenied (well below threshold)
                records.append(ct_event(
                    dt, "GetObject", "s3.amazonaws.com", principal, ip,
                    error_code="AccessDenied",
                    request_parameters={"bucketName": "csm-app-data"},
                ))
            elif i % 3 == 0:
                records.append(ct_event(
                    dt, "DescribeInstances", "ec2.amazonaws.com", principal, ip,
                    request_parameters={"instanceId": f"i-0a1b2c{rng.randint(10,99)}"},
                ))
            else:
                records.append(ct_event(
                    dt, rng.choice(["GetObject", "ListBucket"]), "s3.amazonaws.com", principal, ip,
                    request_parameters={"bucketName": "csm-app-data"},
                ))
    records.sort(key=lambda r: r["eventTime"])
    return {"Records": records}


def generate_cloudtrail_scenarios() -> dict:
    records = []

    # Scenario A: Brute force then success: 203.0.113.50 -> alice, 12 ConsoleLogin failures every 20s from 10:00:00, then 1 success at 10:05:10
    start_a = BASE_DATE + timedelta(hours=10)
    for i in range(12):
        records.append(ct_event(
            start_a + timedelta(seconds=i * 20),
            "ConsoleLogin", "signin.amazonaws.com", "alice", "203.0.113.50",
            error_code="Failed authentication",
            response_elements={"ConsoleLogin": "Failure"},
        ))
    records.append(ct_event(
        BASE_DATE + timedelta(hours=10, minutes=5, seconds=10),
        "ConsoleLogin", "signin.amazonaws.com", "alice", "203.0.113.50",
        response_elements={"ConsoleLogin": "Success"},
    ))

    # Scenario B: Password spray: 198.51.100.77 -> 8 different users, 1 failure each, 11:00-11:06
    spray_users = ["alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi"]
    start_b = BASE_DATE + timedelta(hours=11)
    for idx, user in enumerate(spray_users):
        records.append(ct_event(
            start_b + timedelta(seconds=idx * 45),
            "ConsoleLogin", "signin.amazonaws.com", user, "198.51.100.77",
            error_code="Failed authentication",
            response_elements={"ConsoleLogin": "Failure"},
        ))

    # Scenario C: Denied spike: dev-svc from 10.0.2.40, 30 AccessDenied events between 14:00 and 14:05
    start_c = BASE_DATE + timedelta(hours=14)
    for i in range(30):
        records.append(ct_event(
            start_c + timedelta(seconds=i * 10),
            "GetSecretValue", "secretsmanager.amazonaws.com", "dev-svc", "10.0.2.40",
            error_code="AccessDenied",
        ))

    # Scenario D: Defense evasion: bob calls StopLogging at 03:12:00 from 192.0.2.10
    records.append(ct_event(
        BASE_DATE + timedelta(hours=3, minutes=12),
        "StopLogging", "cloudtrail.amazonaws.com", "bob", "192.0.2.10",
        request_parameters={"trailName": "main-trail"},
    ))

    # Scenario E: Volume burst: svc-etl from 10.0.1.20, 320 S3 GetObject events between 16:00 and 16:03
    start_e = BASE_DATE + timedelta(hours=16)
    for i in range(320):
        records.append(ct_event(
            start_e + timedelta(milliseconds=i * 500),
            "GetObject", "s3.amazonaws.com", "svc-etl", "10.0.1.20",
            request_parameters={"bucketName": "csm-app-data"},
        ))

    records.sort(key=lambda r: r["eventTime"])
    return {"Records": records}


def generate_vpc_flow_mixed(rng: random.Random) -> list[list[str]]:
    header = [
        "version", "account_id", "interface_id", "srcaddr", "dstaddr",
        "srcport", "dstport", "protocol", "packets", "bytes", "start", "end",
        "action", "log_status",
    ]
    rows = [header]

    # ~300 benign internal flows (ACCEPT)
    for i in range(300):
        dt = BASE_DATE + timedelta(hours=8) + timedelta(seconds=i * 120 + rng.randint(0, 30))
        epoch = int(dt.timestamp())
        src = f"10.0.1.{rng.randint(10, 50)}"
        dst = f"10.0.2.{rng.randint(10, 50)}"
        rows.append([
            "2", "123456789012", "eni-0123456789abcdef0",
            src, dst, str(rng.randint(32768, 60000)), str(rng.choice([443, 80, 5432, 8080])),
            "6", str(rng.randint(5, 50)), str(rng.randint(512, 65536)),
            str(epoch), str(epoch + 15), "ACCEPT", "OK",
        ])

    # Scenario F: Port scan: 203.0.113.99 -> 10.0.1.15, 40 distinct dest ports (20-59), all REJECT, within 2 min at 12:30
    start_f = int((BASE_DATE + timedelta(hours=12, minutes=30)).timestamp())
    for idx, port in enumerate(range(20, 60)):
        t = start_f + idx * 2
        rows.append([
            "2", "123456789012", "eni-0123456789abcdef0",
            "203.0.113.99", "10.0.1.15", str(45000 + idx), str(port),
            "6", "1", "60", str(t), str(t + 1), "REJECT", "OK",
        ])

    # Scenario G: Exfil-like transfer: 10.0.1.20 -> 198.51.100.200, flows totalling ~2.5 GiB between 16:10 and 16:50
    # 10 flows of ~268,435,456 bytes each (~2.5 GiB total = 2,684,354,560 bytes)
    start_g = int((BASE_DATE + timedelta(hours=16, minutes=10)).timestamp())
    for i in range(10):
        t = start_g + i * 240
        rows.append([
            "2", "123456789012", "eni-0123456789abcdef0",
            "10.0.1.20", "198.51.100.200", str(51000 + i), "443",
            "6", "180000", "268435456", str(t), str(t + 180), "ACCEPT", "OK",
        ])

    return rows


def main():
    rng = random.Random(SEED)
    os.makedirs(OUT_DIR, exist_ok=True)

    normal = generate_cloudtrail_normal(rng)
    with open(os.path.join(OUT_DIR, "cloudtrail_normal.json"), "w", encoding="utf-8") as f:
        json.dump(normal, f, indent=2)

    scenarios = generate_cloudtrail_scenarios()
    with open(os.path.join(OUT_DIR, "cloudtrail_scenarios.json"), "w", encoding="utf-8") as f:
        json.dump(scenarios, f, indent=2)

    vpc_rows = generate_vpc_flow_mixed(rng)
    with open(os.path.join(OUT_DIR, "vpc_flow_mixed.csv"), "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerows(vpc_rows)

    print(f"Generated cloudtrail_normal.json ({len(normal['Records'])} records)")
    print(f"Generated cloudtrail_scenarios.json ({len(scenarios['Records'])} records)")
    print(f"Generated vpc_flow_mixed.csv ({len(vpc_rows) - 1} rows)")


if __name__ == "__main__":
    main()
