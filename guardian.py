import csv
import os
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import yaml
from netmiko import ConnectHandler

PLAYBOOK = "deploy_golden.yaml"
INVENTORY_FILE = "inventory.yaml"
DESIRED_FILE = "desired_state.yaml"

def load_yaml(path):
    with open(path, "r") as f:
        return yaml.safe_load(f)

def load_devices(inv_data):
    common = inv_data["all"]["vars"]
    devices = []
    for role, group in inv_data["all"]["children"].items():
        for name, host_vars in group["hosts"].items():
            devices.append({
                "name": name,
                "role": role,
                "netmiko": {
                    "device_type": "cisco_ios",
                    "host": host_vars["ansible_host"],
                    "username": common["ansible_user"],
                    "password": common["ansible_password"],
                    "secret": common.get("ansible_become_password", common["ansible_password"]),
                    "conn_timeout": 10,
                }
            })
    return devices

def check_hostname(prompt, dev_name, xyz):
    expected = f"{dev_name}-{xyz}"
    actual = prompt.strip().rstrip("#>")
    status = "COMPLIANT" if actual == expected else "DRIFT"
    if status == "DRIFT":
        actual = f"renamed to {actual}"
    return {
        "code": "GS-01",
        "item": "hostname",
        "expected": expected,
        "actual": actual,
        "status": status,
    }

def check_syslog(run_cfg, syslog_ip):
    expected = f"logging host {syslog_ip}"
    present = expected in run_cfg
    return {
        "code": "GS-02",
        "item": "syslog",
        "expected": expected,
        "actual": "present" if present else "missing",
        "status": "COMPLIANT" if present else "DRIFT",
    }

def check_loopback(int_out, run_cfg, lb_policy):
    lb_name = lb_policy["name"]
    expected_ip = lb_policy["ip"]
    expected_desc = lb_policy["description"]
    expected_str = f"up + {expected_ip} + {expected_desc}"

    if "Invalid input" in int_out or lb_name not in run_cfg:
        return {
            "code": "GS-03",
            "item": lb_name,
            "expected": expected_str,
            "actual": "missing",
            "status": "DRIFT",
        }

    first_line = int_out.splitlines()[0] if int_out.strip() else ""
    is_up = "up" in first_line.lower() and "administratively down" not in first_line.lower()
    has_ip = f"ip address {expected_ip} {lb_policy['mask']}" in run_cfg
    has_desc = f"description {expected_desc}" in run_cfg

    if is_up and has_ip and has_desc:
        actual = "OK"
        status = "COMPLIANT"
    else:
        reasons = []
        if not is_up:
            reasons.append("shutdown")
        if not has_ip:
            reasons.append("wrong ip")
        if not has_desc:
            reasons.append("wrong description")
        actual = ", ".join(reasons)
        status = "DRIFT"

    return {
        "code": "GS-03",
        "item": lb_name,
        "expected": expected_str,
        "actual": actual,
        "status": status,
    }

def check_vlan(vlan_out, vlan_policy):
    vid = str(vlan_policy["id"])
    vname = vlan_policy["name"]
    item_label = f"VLAN {vid}"
    found = False
    for line in vlan_out.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == vid and parts[1] == vname:
            found = True
            break
    return {
        "code": "GS-04",
        "item": item_label,
        "expected": vname,
        "actual": vname if found else "missing",
        "status": "COMPLIANT" if found else "DRIFT",
    }

def poll_device(dev, policy):
    xyz = str(policy["npm_xyz"])
    syslog_ip = policy["syslog_server"]
    try:
        with ConnectHandler(**dev["netmiko"]) as conn:
            conn.enable()
            prompt = conn.find_prompt()
            run_cfg = conn.send_command("show running-config")

            results = [
                check_hostname(prompt, dev["name"], xyz),
                check_syslog(run_cfg, syslog_ip),
            ]

            if dev["role"] == "routers":
                lb_name = policy["router_policy"]["loopback"]["name"]
                int_out = conn.send_command(f"show interfaces {lb_name}")
                results.append(check_loopback(int_out, run_cfg, policy["router_policy"]["loopback"]))
            else:
                vlan_out = conn.send_command("show vlan brief")
                results.append(check_vlan(vlan_out, policy["switch_policy"]["critical_vlan"]))

            return dev["name"], results, None
    except Exception as e:
        return dev["name"], [], str(e)

def poll_all(devices, policy):
    with ThreadPoolExecutor(max_workers=len(devices)) as pool:
        futures = [pool.submit(poll_device, d, policy) for d in devices]
        return [f.result() for f in futures]

def run_ansible(hosts):
    cmd = [
        "ansible-playbook",
        "-i", INVENTORY_FILE,
        PLAYBOOK,
        "--limit", ",".join(hosts),
    ]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        recap = p.stdout.split("PLAY RECAP")[-1].strip() if "PLAY RECAP" in p.stdout else (p.stderr.strip() or p.stdout.strip())
        return p.returncode, recap
    except subprocess.TimeoutExpired:
        return 124, "TIMEOUT after 300s"

def append_report(report_file, text):
    with open(report_file, "a") as f:
        f.write(text + "\n")

def main():
    policy = load_yaml(DESIRED_FILE)
    inv_data = load_yaml(INVENTORY_FILE)
    devices = load_devices(inv_data)

    xyz = str(policy["npm_xyz"])
    poll_interval = int(policy["guardian"]["poll_interval"])
    max_attempts = int(policy["guardian"]["max_heal_attempts"])

    csv_file = f"monitoring_log_{xyz}.csv"
    report_file = f"incident_report_{xyz}.md"

    if not os.path.exists(csv_file):
        with open(csv_file, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["timestamp", "cycle", "device", "code", "item", "expected", "actual", "status", "action"])

    dev_names = ", ".join(d["name"] for d in devices)
    print(f"[GUARDIAN-{xyz}] monitoring {dev_names} every {poll_interval}s")

    cycle = 0
    incident_open = False
    incident_id = 0
    incident_start = None
    attempts = 0
    escalated_reported = False
    previous_drifts = set()

    try:
        while True:
            cycle += 1
            now_dt = datetime.now()
            ts = now_dt.strftime("%Y-%m-%d %H:%M:%S")
            print(f"\n[{ts}] === cycle {cycle} ===")

            t0 = time.time()
            poll_results = poll_all(devices, policy)
            elapsed = time.time() - t0

            drifted_hosts = set()
            unreachable_hosts = set()
            current_drifts = set()
            drift_details = []
            cycle_rows = []

            for dev_name, checks, err in poll_results:
                if err is not None:
                    unreachable_hosts.add(dev_name)
                    print(f"[UNREACHABLE] {dev_name}: {err}")
                    cycle_rows.append([ts, cycle, dev_name, "CONN", "ssh", "reachable", "UNREACHABLE", "UNREACHABLE", "NONE"])
                    continue

                for chk in checks:
                    key = (dev_name, chk["code"])
                    if chk["status"] == "DRIFT":
                        drifted_hosts.add(dev_name)
                        current_drifts.add(key)
                        drift_details.append((dev_name, chk))
                        print(f"[DRIFT] {dev_name} {chk['code']} {chk['item']}: expected {chk['expected']}, actual {chk['actual']}")
                    else:
                        print(f"[OK] {dev_name} {chk['code']} {chk['item']}")
                    cycle_rows.append([
                        ts, cycle, dev_name, chk["code"], chk["item"],
                        chk["expected"], chk["actual"], chk["status"], "NONE"
                    ])

            print(f"polled {len(devices)} devices in {elapsed:.1f}s")

            heal_action = "NONE"
            verified_keys = set()

            if drifted_hosts:
                if not incident_open:
                    incident_open = True
                    incident_id += 1
                    incident_start = now_dt
                    attempts = 0
                    escalated_reported = False

                    table_lines = [
                        f"\n## Incident #{incident_id} detected {ts}",
                        "| Device | Code | Item | Actual |",
                        "| :--- | :--- | :--- | :--- |",
                    ]
                    for d_name, chk in drift_details:
                        table_lines.append(f"| {d_name} | {chk['code']} | {chk['item']} | {chk['actual']} |")
                    append_report(report_file, "\n".join(table_lines))

                if attempts < max_attempts:
                    attempts += 1
                    target_list = sorted(list(drifted_hosts - unreachable_hosts))
                    print(f"[AUTO-HEAL] attempt {attempts}/{max_attempts}: {PLAYBOOK} --limit {','.join(target_list)}")
                    rc, recap = run_ansible(target_list)
                    print(f"PLAY RECAP ****\n{recap}")
                    heal_action = "TRIGGER_ANSIBLE"
                    append_report(
                        report_file,
                        f"\n### Remediation attempt {attempts}\n`--limit {','.join(target_list)}` exit {rc}\n```text\n{recap}\n```"
                    )
                else:
                    print("[ESCALATE] auto-heal limit reached, waiting for a human")
                    heal_action = "ESCALATE_HUMAN"
                    if not escalated_reported:
                        escalated_reported = True
                        append_report(
                            report_file,
                            f"\n### Escalation ({ts})\nStill drifting after {max_attempts} remediation attempts."
                        )

                previous_drifts = current_drifts

            elif incident_open and not unreachable_hosts:
                ttr = int((now_dt - incident_start).total_seconds())
                print(f"[RECOVERED] incident #{incident_id} closed, time to recover {ttr}s")
                append_report(
                    report_file,
                    f"\n### Verified recovered ({ts})\nTime to recover: {ttr}s after {attempts} attempt(s)."
                )
                verified_keys = previous_drifts.copy()
                incident_open = False
                previous_drifts = set()

            with open(csv_file, "a", newline="") as f:
                writer = csv.writer(f)
                for row in cycle_rows:
                    r_dev, r_code, r_status = row[2], row[3], row[7]
                    if r_status == "DRIFT":
                        row[8] = heal_action
                    elif (r_dev, r_code) in verified_keys:
                        row[8] = "VERIFIED_RECOVERED"
                    writer.writerow(row)

            time.sleep(poll_interval)

    except KeyboardInterrupt:
        print("\n[GUARDIAN] Stopped by user.")

if __name__ == "__main__":
    main()
