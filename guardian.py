import argparse
import yaml
from concurrent.futures import ThreadPoolExecutor, as_completed
from netmiko import ConnectHandler

def load_yaml(filepath):
    with open(filepath, "r") as f:
        return yaml.safe_load(f)

def audit_device(hostname, host_info, common_vars, desired, remediate=False):
    device = {
        "device_type": "cisco_ios",
        "host": host_info["ansible_host"],
        "username": common_vars["ansible_user"],
        "password": common_vars["ansible_password"],
        "secret": common_vars["ansible_become_password"],
        "conn_timeout": 30,
    }

    suffix = desired["npm_suffix"]
    expected_hostname = f"{hostname}-{suffix}"
    is_router = hostname == "R1"
    checks = {"GS-01": False, "GS-02": False, "GS-03": False, "GS-04": False}
    fix_commands = []

    try:
        conn = ConnectHandler(**device)
        conn.enable()
        run_cfg = conn.send_command("show running-config")

        # GS-01: Hostname sesuai suffix NPM 069
        if f"hostname {expected_hostname}" in run_cfg:
            checks["GS-01"] = True
        else:
            fix_commands.append(f"hostname {expected_hostname}")

        # GS-02: Security Hardening (HTTP server mati, CDP mati, min-length pada router, Banner MOTD)
        http_disabled = ("ip http server" not in run_cfg) or ("no ip http server" in run_cfg)
        cdp_disabled = "no cdp run" in run_cfg
        banner_ok = desired["global"]["banner_motd"] in run_cfg
        pwd_ok = (
            f"security passwords min-length {desired['global']['min_password_length']}" in run_cfg
            if is_router else True
        )

        if http_disabled and cdp_disabled and banner_ok and pwd_ok:
            checks["GS-02"] = True
        else:
            fix_commands.extend([
                "no ip http server",
                "no ip http secure-server",
                "no cdp run",
                f"banner motd ^{desired['global']['banner_motd']}^"
            ])
            if is_router:
                fix_commands.append(f"security passwords min-length {desired['global']['min_password_length']}")

        # GS-03: Domain Name, NTP & Syslog Server
        g = desired["global"]
        domain_ok = (
            f"ip domain name {g['domain_name']}" in run_cfg
            or f"ip domain-name {g['domain_name']}" in run_cfg
        )
        ntp_log_ok = (
            domain_ok
            and f"ntp server {g['ntp_server']}" in run_cfg
            and f"logging host {g['syslog_server']}" in run_cfg
        )
        if ntp_log_ok:
            checks["GS-03"] = True
        else:
            fix_commands.extend([
                f"ip domain-name {g['domain_name']}",
                f"ntp server {g['ntp_server']}",
                f"logging host {g['syslog_server']}",
                f"logging trap {g['syslog_trap']}"
            ])

        # GS-04: Role-Specific (Loopback69 pada Router / VTP Transparent + VLAN 569 pada Switch)
        if is_router:
            r_spec = desired["router_specific"]
            if (
                f"interface {r_spec['loopback_id']}" in run_cfg
                and f"ip address {r_spec['loopback_ip']} {r_spec['loopback_mask']}" in run_cfg
            ):
                checks["GS-04"] = True
            else:
                fix_commands.extend([
                    f"interface {r_spec['loopback_id']}",
                    f"description {r_spec['loopback_desc']}",
                    f"ip address {r_spec['loopback_ip']} {r_spec['loopback_mask']}",
                    "no shutdown",
                    "exit"
                ])
        else:
            vlan_out = conn.send_command("show vlan brief")
            vtp_out = conn.send_command("show vtp status")
            vlans_ok = all(
                f"{v['id']} " in vlan_out and v["name"] in vlan_out
                for v in desired["switch_specific"]["critical_vlans"]
            )
            vtp_ok = "Transparent" in vtp_out
            if vlans_ok and vtp_ok:
                checks["GS-04"] = True
            else:
                fix_commands.append(f"vtp mode {desired['switch_specific']['vtp_mode']}")
                for v in desired["switch_specific"]["critical_vlans"]:
                    fix_commands.extend([f"vlan {v['id']}", f"name {v['name']}", "exit"])

        status = "PASS" if all(checks.values()) else "DRIFT"

        if status == "DRIFT" and remediate and fix_commands:
            conn.send_config_set(fix_commands)
            conn.save_config()
            status = "REMEDIATED"
            checks = {k: True for k in checks}

        conn.disconnect()
        return {"host": hostname, "status": status, "checks": checks, "error": None}

    except Exception as e:
        return {"host": hostname, "status": "ERROR", "checks": checks, "error": str(e)}

def main():
    parser = argparse.ArgumentParser(description="Network Guardian Audit & Auto-Remediation")
    parser.add_argument("--remediate", action="store_true", help="Auto-remediate configuration drift")
    args = parser.parse_args()

    inv = load_yaml("inventory.yaml")
    desired = load_yaml("desired_state.yaml")
    common_vars = inv["all"]["vars"]

    targets = {}
    for group in inv["all"]["children"].values():
        targets.update(group["hosts"])

    results = []
    # max_workers=3 menjaga koneksi SSH IOL tetap stabil tanpa memicu timeout CPU
    with ThreadPoolExecutor(max_workers=3) as executor:
        futures = {
            executor.submit(audit_device, h, info, common_vars, desired, args.remediate): h
            for h, info in targets.items()
        }
        for future in as_completed(futures):
            results.append(future.result())

    results.sort(key=lambda x: x["host"])

    print("\n" + "=" * 68)
    print(f"{'DEVICE':<10} {'GS-01':<8} {'GS-02':<8} {'GS-03':<8} {'GS-04':<8} {'STATUS':<12}")
    print("=" * 68)
    for r in results:
        c = r["checks"]
        g1 = "OK" if c["GS-01"] else "FAIL"
        g2 = "OK" if c["GS-02"] else "FAIL"
        g3 = "OK" if c["GS-03"] else "FAIL"
        g4 = "OK" if c["GS-04"] else "FAIL"
        print(f"{r['host']:<10} {g1:<8} {g2:<8} {g3:<8} {g4:<8} {r['status']:<12}")
        if r["error"]:
            print(f"  -> Error: {r['error']}")
    print("=" * 68 + "\n")

if __name__ == "__main__":
    main()

