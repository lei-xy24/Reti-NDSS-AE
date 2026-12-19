#!/usr/bin/env python3
"""
6-Region AWS EC2 Cluster Provisioner & Strict Tagged Teardown for Reti-BFT vs JUMBO Benchmark.
Safety guarantee: ONLY manages resources tagged with BenchRunId=reti-jumbo-93d16c47; never touches
any pre-existing instances, security groups, or key pairs in the AWS account.
"""
import argparse
import concurrent.futures
import csv
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

BENCH_DIR = Path(__file__).resolve().parent
ROOT_DIR = BENCH_DIR.parent
ACCESS_KEYS_CSV = ROOT_DIR / "aws_accessKeys.csv"
STATE_FILE = BENCH_DIR / "cluster_state.json"
SSH_DIR = BENCH_DIR / ".ssh"
SSH_KEY_PATH = SSH_DIR / "bft_bench_93d16c47_ed25519"

BENCH_RUN_ID = "reti-jumbo-93d16c47"
KEY_NAME = "bft-bench-key-93d16c47"
SG_NAME = "bft-bench-sg-93d16c47"
INSTANCE_TYPE = "m5.xlarge"

# Exact 6 AWS regions from Reti Section VIII (page 12): replica i -> REGIONS[i % len(REGIONS)]
ALL_REGIONS = [
    "us-west-1",
    "us-west-2",
    "us-east-1",
    "us-east-2",
    "ap-southeast-1",
    "eu-west-1",
]
REGIONS = list(ALL_REGIONS)


def load_aws_session() -> boto3.Session:
    if not ACCESS_KEYS_CSV.exists():
        raise FileNotFoundError(f"Missing credentials file: {ACCESS_KEYS_CSV}")
    with open(ACCESS_KEYS_CSV, "r", encoding="utf-8-sig") as f:
        row = next(csv.DictReader(f))
        ak, sk = None, None
        for k, v in row.items():
            kl = k.strip().lower()
            if "access key" in kl and "secret" not in kl:
                ak = v.strip()
            elif "secret" in kl:
                sk = v.strip()
    if not ak or not sk:
        raise RuntimeError("Failed to parse Access Key / Secret Key from CSV")
    return boto3.Session(aws_access_key_id=ak, aws_secret_access_key=sk)


def ensure_local_ssh_key() -> str:
    SSH_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(SSH_DIR, 0o700)
    pub_path = Path(str(SSH_KEY_PATH) + ".pub")
    if not SSH_KEY_PATH.exists() or not pub_path.exists():
        if SSH_KEY_PATH.exists():
            SSH_KEY_PATH.unlink()
        if pub_path.exists():
            pub_path.unlink()
        subprocess.run(
            ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(SSH_KEY_PATH), "-C", BENCH_RUN_ID],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    os.chmod(SSH_KEY_PATH, 0o600)
    return pub_path.read_text(encoding="utf-8").strip()


def resolve_ubuntu_ami(session: boto3.Session, region: str) -> str:
    ssm = session.client("ssm", region_name=region)
    try:
        return ssm.get_parameter(
            Name="/aws/service/canonical/ubuntu/server/22.04/stable/current/amd64/hvm/ebs-gp2/ami-id"
        )["Parameter"]["Value"]
    except Exception:
        ec2 = session.client("ec2", region_name=region)
        imgs = ec2.describe_images(
            Owners=["099720109477"],
            Filters=[
                {"Name": "name", "Values": ["ubuntu/images/hvm-ssd/ubuntu-jammy-22.04-amd64-server-*"]},
                {"Name": "state", "Values": ["available"]},
            ],
        )["Images"]
        imgs.sort(key=lambda x: x["CreationDate"], reverse=True)
        if not imgs:
            raise RuntimeError(f"No Ubuntu 22.04 AMI found in {region}")
        return imgs[0]["ImageId"]


def prepare_region_infra(session: boto3.Session, region: str, pub_key: str, keep_existing_key: bool = False) -> dict:
    ec2 = session.client("ec2", region_name=region)

    # 1. Import SSH key pair idempotently
    existing_keys = ec2.describe_key_pairs(
        Filters=[{"Name": "key-name", "Values": [KEY_NAME]}]
    )["KeyPairs"]
    if existing_keys and not keep_existing_key:
        ec2.delete_key_pair(KeyName=KEY_NAME)
        existing_keys = []
    if not existing_keys:
        ec2.import_key_pair(
            KeyName=KEY_NAME,
            PublicKeyMaterial=pub_key.encode("utf-8"),
            TagSpecifications=[
                {
                    "ResourceType": "key-pair",
                    "Tags": [
                        {"Key": "BenchRunId", "Value": BENCH_RUN_ID},
                        {"Key": "Project", "Value": "bft-reti-jumbo-bench"},
                    ],
                }
            ],
        )

    # 2. Find Default VPC and subnets where m5.xlarge is offered
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "is-default", "Values": ["true"]}])["Vpcs"]
    if not vpcs:
        raise RuntimeError(f"No default VPC in {region}")
    vpc_id = vpcs[0]["VpcId"]

    offerings = ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [INSTANCE_TYPE]}],
    )["InstanceTypeOfferings"]
    supported_azs = {o["Location"] for o in offerings}

    subnets = ec2.describe_subnets(
        Filters=[
            {"Name": "vpc-id", "Values": [vpc_id]},
            {"Name": "default-for-az", "Values": ["true"]},
        ]
    )["Subnets"]
    valid_subnets = [s for s in subnets if s["AvailabilityZone"] in supported_azs]
    if not valid_subnets:
        valid_subnets = [
            s for s in ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["Subnets"]
            if s["AvailabilityZone"] in supported_azs
        ]
    if not valid_subnets:
        raise RuntimeError(f"No valid subnet supporting {INSTANCE_TYPE} in {region}")
    valid_subnets.sort(key=lambda s: s["AvailabilityZone"])

    # 3. Create or reuse dedicated Security Group
    sgs = ec2.describe_security_groups(
        Filters=[
            {"Name": "vpc-id", "Values": [vpc_id]},
            {"Name": "group-name", "Values": [SG_NAME]},
        ]
    )["SecurityGroups"]
    if sgs:
        sg_id = sgs[0]["GroupId"]
    else:
        resp = ec2.create_security_group(
            GroupName=SG_NAME,
            Description=f"Temporary BFT benchmark SG ({BENCH_RUN_ID})",
            VpcId=vpc_id,
            TagSpecifications=[
                {
                    "ResourceType": "security-group",
                    "Tags": [
                        {"Key": "BenchRunId", "Value": BENCH_RUN_ID},
                        {"Key": "Project", "Value": "bft-reti-jumbo-bench"},
                    ],
                }
            ],
        )
        sg_id = resp["GroupId"]

    for port_from, port_to in [(22, 22), (11000, 11100)]:
        try:
            ec2.authorize_security_group_ingress(
                GroupId=sg_id,
                IpPermissions=[
                    {
                        "IpProtocol": "tcp",
                        "FromPort": port_from,
                        "ToPort": port_to,
                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                    }
                ],
            )
        except ClientError as e:
            if "InvalidPermission.Duplicate" not in str(e):
                raise

    ami_id = resolve_ubuntu_ami(session, region)
    return {
        "region": region,
        "vpc_id": vpc_id,
        "sg_id": sg_id,
        "ami_id": ami_id,
        "subnets": [s["SubnetId"] for s in valid_subnets],
    }


def launch_region_instances(session: boto3.Session, infra: dict, node_ids: list[int]) -> list[dict]:
    region = infra["region"]
    if not node_ids:
        return []
    ec2 = session.client("ec2", region_name=region)
    count = len(node_ids)

    # Try launching in a single AZ first; if single-AZ capacity is tight (e.g., 40+ m5.xlarge at f=80),
    # automatically split across the region's supported subnets/AZs in chunks.
    def _run_chunk(subnet_id: str, num: int) -> list[dict]:
        resp = ec2.run_instances(
            ImageId=infra["ami_id"],
            InstanceType=INSTANCE_TYPE,
            MinCount=num,
            MaxCount=num,
            KeyName=KEY_NAME,
            NetworkInterfaces=[
                {
                    "DeviceIndex": 0,
                    "SubnetId": subnet_id,
                    "Groups": [infra["sg_id"]],
                    "AssociatePublicIpAddress": True,
                }
            ],
            BlockDeviceMappings=[
                {
                    "DeviceName": "/dev/sda1",
                    "Ebs": {
                        "VolumeSize": 20,
                        "VolumeType": "gp3",
                        "DeleteOnTermination": True,
                    },
                }
            ],
            TagSpecifications=[
                {
                    "ResourceType": "instance",
                    "Tags": [
                        {"Key": "BenchRunId", "Value": BENCH_RUN_ID},
                        {"Key": "Project", "Value": "bft-reti-jumbo-bench"},
                        {"Key": "Name", "Value": f"bft-bench-{BENCH_RUN_ID}"},
                    ],
                },
                {
                    "ResourceType": "volume",
                    "Tags": [
                        {"Key": "BenchRunId", "Value": BENCH_RUN_ID},
                        {"Key": "Project", "Value": "bft-reti-jumbo-bench"},
                    ],
                },
            ],
        )
        return resp["Instances"]

    launched_instances = None
    last_err = None
    for subnet_id in infra["subnets"]:
        try:
            launched_instances = _run_chunk(subnet_id, count)
            break
        except ClientError as e:
            last_err = e
            print(f"[{region}] Single-subnet {subnet_id} launch ({count}) retry: {e}", flush=True)
            continue

    if launched_instances is None and len(infra["subnets"]) > 1:
        print(f"[{region}] Falling back to multi-AZ chunked launch for {count} instances...", flush=True)
        acc = []
        rem = count
        sub_idx = 0
        max_passes = len(infra["subnets"]) * 6
        passes = 0
        while rem > 0 and passes < max_passes:
            passes += 1
            subnet_id = infra["subnets"][sub_idx % len(infra["subnets"])]
            sub_idx += 1
            chunk = min(rem, 14)
            try:
                got = _run_chunk(subnet_id, chunk)
                acc.extend(got)
                rem -= len(got)
            except ClientError as e:
                last_err = e
                print(f"[{region}] Multi-AZ chunk ({chunk}) in {subnet_id} retry: {e}", flush=True)
        if rem == 0:
            launched_instances = acc

    if launched_instances is None:
        raise RuntimeError(f"[{region}] Failed to launch {count} {INSTANCE_TYPE} across subnets: {last_err}")

    inst_ids = [ins["InstanceId"] for ins in launched_instances]
    print(f"[{region}] Launched {len(inst_ids)} {INSTANCE_TYPE} instances, waiting for running state...", flush=True)

    waiter = ec2.get_waiter("instance_running")
    waiter.wait(InstanceIds=inst_ids, WaiterConfig={"Delay": 5, "MaxAttempts": 60})

    # Assign individual replica ID tags and collect Public/Private IPs
    desc = ec2.describe_instances(InstanceIds=inst_ids)["Reservations"]
    by_id = {}
    for res in desc:
        for ins in res["Instances"]:
            by_id[ins["InstanceId"]] = ins

    results = []
    for nid, iid in zip(sorted(node_ids), inst_ids):
        ins = by_id[iid]
        ec2.create_tags(
            Resources=[iid],
            Tags=[
                {"Key": "Name", "Value": f"bft-{BENCH_RUN_ID}-node-{nid}"},
                {"Key": "ReplicaId", "Value": str(nid)},
            ],
        )
        results.append(
            {
                "id": nid,
                "region": region,
                "instance_id": iid,
                "public_ip": ins["PublicIpAddress"],
                "private_ip": ins.get("PrivateIpAddress", ""),
                "port": 11000,
            }
        )
    print(f"[{region}] All {len(results)} instances running with public IPs!", flush=True)
    return results


def wait_ssh_ready(nodes: list[dict], timeout_sec: int = 360, jump_ip: str = "") -> None:
    print(f"Waiting for SSH readiness across {len(nodes)} instances...", flush=True)
    deadline = time.time() + timeout_sec
    pending = {n["id"]: n for n in nodes}
    ready_ips: list[str] = [jump_ip] if jump_ip else []
    rounds = 0

    def probe(node: dict, relay_ip: str) -> tuple[int, str, bool]:
        cmd = [
            "ssh",
            "-i", str(SSH_KEY_PATH),
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            "-o", "LogLevel=ERROR",
            "-o", "ConnectTimeout=10",
            "-o", "BatchMode=yes",
        ]
        if relay_ip and relay_ip != node["public_ip"]:
            proxy = (
                f"ssh -i {SSH_KEY_PATH} -o StrictHostKeyChecking=no "
                f"-o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=10 -W %h:%p ubuntu@{relay_ip}"
            )
            cmd.extend(["-o", f"ProxyCommand={proxy}"])
        cmd.extend([
            f"ubuntu@{node['public_ip']}",
            "mkdir -p /home/ubuntu/bft/bin /home/ubuntu/bft/etc /home/ubuntu/bft/var/log && "
            "(swapon --show | grep -q swapfile || "
            "(sudo fallocate -l 4G /swapfile && sudo chmod 600 /swapfile && sudo mkswap /swapfile >/dev/null && sudo swapon /swapfile)) && "
            "echo READY",
        ])
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        return node["id"], node["public_ip"], (res.returncode == 0 and "READY" in res.stdout)

    while pending and time.time() < deadline:
        rounds += 1
        with concurrent.futures.ThreadPoolExecutor(max_workers=24) as ex:
            futs = []
            for idx, n in enumerate(pending.values()):
                use_relay = ""
                if ready_ips and (rounds >= 2 or n.get("region") == "ap-southeast-1"):
                    use_relay = ready_ips[(idx + rounds) % len(ready_ips)]
                futs.append(ex.submit(probe, n, use_relay))
            for fut in concurrent.futures.as_completed(futs):
                nid, pub_ip, ok = fut.result()
                if ok:
                    pending.pop(nid, None)
                    if rounds == 1 and pub_ip not in ready_ips:
                        ready_ips.append(pub_ip)
        print(f"  SSH ready: {len(nodes) - len(pending)}/{len(nodes)} (direct_relays={len(ready_ips)})", flush=True)
        if pending:
            time.sleep(3)

    if pending:
        missing = sorted(pending.keys())
        raise RuntimeError(f"SSH readiness timed out for nodes: {missing}")


def cmd_up(total_nodes: int, active_regions: list[str] | None = None) -> None:
    regions = active_regions or list(ALL_REGIONS)
    session = load_aws_session()
    # Refuse if an active tagged cluster already exists unless cleaned first
    existing = count_tagged_instances(session)
    if existing > 0:
        raise RuntimeError(
            f"Found {existing} existing instances with tag BenchRunId={BENCH_RUN_ID}. Run 'down' first."
        )

    pub_key = ensure_local_ssh_key()
    region_nodes = {r: [] for r in regions}
    for nid in range(total_nodes):
        region_nodes[regions[nid % len(regions)]].append(nid)

    print(f"Preparing {len(regions)} regions ({', '.join(regions)}) for {total_nodes} {INSTANCE_TYPE} nodes (BenchRunId={BENCH_RUN_ID})...", flush=True)
    infras = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(regions)) as ex:
        fut_map = {ex.submit(prepare_region_infra, session, r, pub_key): r for r in regions}
        for fut in concurrent.futures.as_completed(fut_map):
            r = fut_map[fut]
            infras[r] = fut.result()

    all_nodes = []
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(regions)) as ex:
            fut_map = {
                ex.submit(launch_region_instances, session, infras[r], region_nodes[r]): r
                for r in regions
            }
            for fut in concurrent.futures.as_completed(fut_map):
                all_nodes.extend(fut.result())
    except Exception as e:
        print(f"[ERROR] Provisioning failed ({e}); triggering immediate safety teardown!", flush=True)
        cmd_down()
        raise

    all_nodes.sort(key=lambda x: x["id"])
    state = {
        "bench_run_id": BENCH_RUN_ID,
        "instance_type": INSTANCE_TYPE,
        "regions": regions,
        "ssh_key_path": str(SSH_KEY_PATH),
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "nodes": all_nodes,
    }
    STATE_FILE.write_text(json.dumps(state, indent=2), encoding="utf-8")
    print(f"Saved cluster manifest ({len(all_nodes)} nodes) to {STATE_FILE}", flush=True)

    wait_ssh_ready(all_nodes)
    print(f"Cluster UP and SSH-ready: {len(all_nodes)} nodes across {len(regions)} regions.", flush=True)


def cmd_scale(total_nodes: int, active_regions: list[str] | None = None) -> None:
    if not STATE_FILE.exists():
        cmd_up(total_nodes, active_regions=active_regions)
        return
    state = json.loads(STATE_FILE.read_text(encoding="utf-8"))
    regions = active_regions or state.get("regions") or list(ALL_REGIONS)
    existing_nodes = sorted(state.get("nodes", []), key=lambda x: x["id"])
    existing_ids = {n["id"] for n in existing_nodes}
    missing_ids = [nid for nid in range(total_nodes) if nid not in existing_ids]
    if not missing_ids:
        print(f"Cluster already has {len(existing_nodes)} >= {total_nodes} nodes.", flush=True)
        return

    session = load_aws_session()
    pub_key = ensure_local_ssh_key()
    region_missing = {r: [] for r in regions}
    for nid in missing_ids:
        region_missing[regions[nid % len(regions)]].append(nid)

    print(
        f"Scaling cluster from {len(existing_nodes)} -> {total_nodes} {INSTANCE_TYPE} nodes "
        f"(+{len(missing_ids)} new nodes across {len(regions)} regions)...",
        flush=True,
    )
    infras = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(regions)) as ex:
        fut_map = {ex.submit(prepare_region_infra, session, r, pub_key, True): r for r in regions}
        for fut in concurrent.futures.as_completed(fut_map):
            r = fut_map[fut]
            infras[r] = fut.result()

    new_nodes = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(regions)) as ex:
        fut_map = {
            ex.submit(launch_region_instances, session, infras[r], region_missing[r]): r
            for r in regions
            if region_missing[r]
        }
        for fut in concurrent.futures.as_completed(fut_map):
            new_nodes.extend(fut.result())

    merged = existing_nodes + new_nodes
    merged.sort(key=lambda x: x["id"])
    state["nodes"] = merged
    state["regions"] = regions
    state["scaled_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    STATE_FILE.write_text(json.dumps(state, indent=2), encoding="utf-8")
    print(f"Updated cluster manifest ({len(merged)} nodes) in {STATE_FILE}", flush=True)

    jump_ip = existing_nodes[0]["public_ip"] if existing_nodes else ""
    wait_ssh_ready(new_nodes, jump_ip=jump_ip)
    print(f"Cluster SCALED and SSH-ready: {len(merged)} nodes across {len(regions)} regions.", flush=True)


def teardown_region(session: boto3.Session, region: str) -> dict:
    ec2 = session.client("ec2", region_name=region)
    res_list = ec2.describe_instances(
        Filters=[
            {"Name": "tag:BenchRunId", "Values": [BENCH_RUN_ID]},
            {"Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped"]},
        ]
    )["Reservations"]
    inst_ids = [ins["InstanceId"] for res in res_list for ins in res["Instances"]]

    if inst_ids:
        print(f"[{region}] Terminating {len(inst_ids)} tagged instances: {inst_ids}", flush=True)
        ec2.terminate_instances(InstanceIds=inst_ids)
        waiter = ec2.get_waiter("instance_terminated")
        waiter.wait(InstanceIds=inst_ids, WaiterConfig={"Delay": 5, "MaxAttempts": 80})

    # Delete temporary SG (only tagged with our BenchRunId / SG_NAME)
    sgs = ec2.describe_security_groups(
        Filters=[
            {"Name": "group-name", "Values": [SG_NAME]},
            {"Name": "tag:BenchRunId", "Values": [BENCH_RUN_ID]},
        ]
    )["SecurityGroups"]
    for sg in sgs:
        for attempt in range(6):
            try:
                ec2.delete_security_group(GroupId=sg["GroupId"])
                break
            except ClientError:
                time.sleep(3)

    # Delete temporary KeyPair
    keys = ec2.describe_key_pairs(
        Filters=[{"Name": "key-name", "Values": [KEY_NAME]}]
    )["KeyPairs"]
    if keys:
        try:
            ec2.delete_key_pair(KeyName=KEY_NAME)
        except ClientError:
            pass

    # Final verification: 0 surviving tagged instances
    verify_res = ec2.describe_instances(
        Filters=[
            {"Name": "tag:BenchRunId", "Values": [BENCH_RUN_ID]},
            {"Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped"]},
        ]
    )["Reservations"]
    remaining = [ins["InstanceId"] for res in verify_res for ins in res["Instances"]]
    return {"region": region, "terminated": len(inst_ids), "remaining": len(remaining)}


def count_tagged_instances(session: boto3.Session) -> int:
    total = 0
    for r in ALL_REGIONS:
        ec2 = session.client("ec2", region_name=r)
        res_list = ec2.describe_instances(
            Filters=[
                {"Name": "tag:BenchRunId", "Values": [BENCH_RUN_ID]},
                {"Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped"]},
            ]
        )["Reservations"]
        total += sum(len(res["Instances"]) for res in res_list)
    return total


def cmd_down() -> None:
    session = load_aws_session()
    sweep_regions = list(ALL_REGIONS)
    if STATE_FILE.exists():
        try:
            st = json.loads(STATE_FILE.read_text(encoding="utf-8"))
            for r in st.get("regions", []):
                if r not in sweep_regions:
                    sweep_regions.append(r)
        except Exception:
            pass
    print(f"Tearing down all AWS resources tagged BenchRunId={BENCH_RUN_ID} across {len(sweep_regions)} regions...", flush=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(sweep_regions)) as ex:
        futs = [ex.submit(teardown_region, session, r) for r in sweep_regions]
        for fut in concurrent.futures.as_completed(futs):
            info = fut.result()
            print(
                f"  [{info['region']:15s}] terminated={info['terminated']:2d} | remaining_active={info['remaining']}",
                flush=True,
            )
            if info["remaining"] != 0:
                raise RuntimeError(f"Non-zero remaining instances in {info['region']}!")
    if STATE_FILE.exists():
        STATE_FILE.unlink()
    print(f"Teardown COMPLETE: verified 0 surviving benchmark instances across all {len(sweep_regions)} regions.", flush=True)


def cmd_status() -> None:
    session = load_aws_session()
    for r in ALL_REGIONS:
        ec2 = session.client("ec2", region_name=r)
        res_list = ec2.describe_instances(
            Filters=[
                {"Name": "tag:BenchRunId", "Values": [BENCH_RUN_ID]},
                {"Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped"]},
            ]
        )["Reservations"]
        cnt = sum(len(res["Instances"]) for res in res_list)
        print(f"{r:15s}: {cnt} active tagged instances ({BENCH_RUN_ID})")


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="action", required=True)
    p_up = sub.add_parser("up")
    p_up.add_argument("--n", type=int, default=91, help="Total m5.xlarge instances across active regions")
    p_up.add_argument("--regions", type=str, default="", help="Optional comma-separated AWS regions override")
    p_sc = sub.add_parser("scale")
    p_sc.add_argument("--n", type=int, default=91, help="Target total m5.xlarge instances across active regions")
    p_sc.add_argument("--regions", type=str, default="", help="Optional comma-separated AWS regions override")
    sub.add_parser("down")
    sub.add_parser("status")
    args = ap.parse_args()

    def _parse_regions(val: str) -> list[str] | None:
        if not val or not val.strip():
            return None
        rs = [x.strip() for x in val.split(",") if x.strip()]
        return rs or None

    if args.action == "up":
        cmd_up(args.n, active_regions=_parse_regions(args.regions))
    elif args.action == "scale":
        cmd_scale(args.n, active_regions=_parse_regions(args.regions))
    elif args.action == "down":
        cmd_down()
    elif args.action == "status":
        cmd_status()


if __name__ == "__main__":
    main()
