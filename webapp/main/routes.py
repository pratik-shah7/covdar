import json
import os
from concurrent.futures import ThreadPoolExecutor
from botocore.exceptions import ClientError
from flask import Blueprint, render_template, request, redirect, url_for, flash, jsonify
from flask_login import login_required, current_user
from flask_caching import Cache
import boto3

cache = Cache()

main_bp = Blueprint('main', __name__)
dashboard_bp = Blueprint("dashboard_bp", __name__)

# --- CLIENTS ---
AWS_REGION = os.getenv('AWS_DEFAULT_REGION', 'us-east-1')
s3 = boto3.client('s3', region_name=AWS_REGION)
dynamodb = boto3.client('dynamodb', region_name=AWS_REGION)
ec2 = boto3.client('ec2', region_name=AWS_REGION)
sm = boto3.client("secretsmanager", region_name=AWS_REGION)
sts = boto3.client("sts", region_name=AWS_REGION)
ram = boto3.client("ram", region_name=AWS_REGION)
iam = boto3.client("iam", region_name=AWS_REGION)


@main_bp.route('/')
def index():
    if current_user.is_authenticated: return redirect(url_for('main.dashboard'))
    return render_template('index_public.html')


def parallel_fetch(function, items, max_workers=5):
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        return list(executor.map(function, items))


def get_skip_list_helper(config_key: str) -> list[str]:
    try:
        resp = dynamodb.get_item(TableName=os.getenv("CONFIG_TABLE_NAME", "remediation_config"),
                                 Key={"config_key": {"S": config_key}})
        if "Item" in resp and "excluded_resources" in resp["Item"]:
            return [x["S"] for x in resp["Item"]["excluded_resources"]["L"]]
    except:
        pass
    return []


# --- SCANNERS ---
@cache.cached(timeout=60, key_prefix="s3_status")
def fetch_s3_status():
    buckets = s3.list_buckets().get("Buckets", [])

    def check(b):
        try:
            p = s3.get_public_access_block(Bucket=b).get("PublicAccessBlockConfiguration", {})
            secure = all([p.get("BlockPublicAcls"), p.get("IgnorePublicAcls"), p.get("BlockPublicPolicy"),
                          p.get("RestrictPublicBuckets")])
        except:
            secure = False
        return {"name": b, "is_secure": secure}

    return parallel_fetch(lambda x: check(x['Name']), buckets)


@cache.cached(timeout=60, key_prefix="ami_status")
def fetch_ami_status():
    images = ec2.describe_images(Owners=['self']).get("Images", [])

    def check(img):
        try:
            p = ec2.describe_image_attribute(ImageId=img, Attribute='launchPermission').get("LaunchPermissions", [])
            public = any(x.get("Group") == "all" for x in p)
        except:
            public = False
        return {"id": img, "public": public}

    results = parallel_fetch(lambda x: check(x['ImageId']), images)
    lookup = {r['id']: r['public'] for r in results}
    return [{"image_id": i['ImageId'], "name": i.get('Name', '(none)'), "is_public": lookup.get(i['ImageId'])} for i in
            images]


@cache.cached(timeout=60, key_prefix="secrets_status")
def fetch_secrets_status():
    try:
        account = sts.get_caller_identity()["Account"]
    except:
        account = "unknown"
    secrets = []
    try:
        p = sm.get_paginator("list_secrets")
        for page in p.paginate(): secrets.extend(page.get("SecretList", []))
    except:
        return []

    def check(s):
        shared = False
        try:
            pol = sm.get_resource_policy(SecretId=s['ARN']).get("ResourcePolicy")
            if pol:
                p = json.loads(pol)
                for stmt in p.get("Statement", []):
                    if stmt.get("Effect") != "Allow": continue
                    prin = stmt.get("Principal")
                    if prin == "*" or prin == {"AWS": "*"}:
                        shared = True
                    elif isinstance(prin, dict):
                        if "Service" in prin: shared = True
                        if "AWS" in prin:
                            aws = prin["AWS"]
                            vals = aws if isinstance(aws, list) else [aws]
                            for v in vals:
                                if "arn:aws" in str(v) and str(v).split(":")[4] != account: shared = True
                    if shared: break
        except:
            pass
        return {"name": s.get("Name"), "arn": s.get("ARN"), "shared": shared}

    return parallel_fetch(check, secrets)


@cache.cached(timeout=60, key_prefix="ram_status")
def fetch_ram_status():
    try:
        return [{"name": s.get("name"), "arn": s["resourceShareArn"],
                 "allow_external": s.get("allowExternalPrincipals", False)} for s in
                ram.get_resource_shares(resourceOwner='SELF').get('resourceShares', [])]
    except:
        return []


@cache.cached(timeout=60, key_prefix="iam_status")
def fetch_iam_status():
    try:
        account = sts.get_caller_identity()["Account"]
    except:
        account = "unknown"
    roles = []
    try:
        p = iam.get_paginator('list_roles')
        for page in p.paginate(): roles.extend(page['Roles'])
    except:
        return []

    def check(r):
        public = False
        for stmt in r.get("AssumeRolePolicyDocument", {}).get("Statement", []):
            if stmt['Effect'] != 'Allow': continue
            prin = stmt.get("Principal")
            if prin == "*" or prin == {"AWS": "*"}:
                public = True
            elif isinstance(prin, dict) and "AWS" in prin:
                aws = prin["AWS"]
                vals = aws if isinstance(aws, list) else [aws]
                for v in vals:
                    if v == "*" or ("arn:aws" in str(v) and str(v).split(":")[4] not in [account, "aws"]): public = True
            elif isinstance(prin, dict) and "Service" in prin and not stmt.get("Condition"):
                public = True
            if public: break
        return {"name": r["RoleName"], "arn": r["Arn"], "is_public": public}

    return parallel_fetch(check, roles)


@cache.cached(timeout=60, key_prefix="sg_status")
def fetch_sg_status():
    try:
        sgs = ec2.describe_security_groups()["SecurityGroups"]
    except:
        return []
    results = []
    for sg in sgs:
        is_risky = False
        risky_ports = []
        for perm in sg.get("IpPermissions", []):
            if any(r.get('CidrIp') == '0.0.0.0/0' for r in perm.get('IpRanges', [])):
                fp = perm.get('FromPort', -1)
                to_p = perm.get('ToPort', -1)
                proto = perm.get('IpProtocol', '-1')
                if proto == '-1':
                    is_risky = True; risky_ports.append("All")
                elif (fp <= 22 <= to_p) or (fp <= 3389 <= to_p):
                    is_risky = True
                    if fp <= 22 <= to_p: risky_ports.append("SSH")
                    if fp <= 3389 <= to_p: risky_ports.append("RDP")
        results.append({"id": sg["GroupId"], "name": sg.get("GroupName"), "vpc": sg.get("VpcId"), "is_risky": is_risky,
                        "ports": ",".join(list(set(risky_ports)))})
    return results


# ==============================================================
#  MAIN DASHBOARD (FIXED CALCULATION LOGIC)
# ==============================================================

@main_bp.route('/dashboard', methods=['GET'])
@login_required
def dashboard():
    with ThreadPoolExecutor(max_workers=6) as ex:
        f1, f2, f3, f4, f5, f6 = ex.submit(fetch_s3_status), ex.submit(fetch_ami_status), ex.submit(
            fetch_secrets_status), ex.submit(fetch_ram_status), ex.submit(fetch_iam_status), ex.submit(fetch_sg_status)
        d_s3, d_ec2, d_sec, d_ram, d_iam, d_sg = f1.result(), f2.result(), f3.result(), f4.result(), f5.result(), f6.result()

    def calc(d, bad_fn, key):
        skip = get_skip_list_helper(key)

        secure_cnt = 0
        violation_cnt = 0
        excluded_cnt = 0

        for item in d:
            is_bad = bad_fn(item)

            # --- LOGIC FIX: Check Name AND ID AND ARN ---
            name = item.get('name')
            rid = item.get('id') or item.get('image_id')
            arn = item.get('arn')

            in_skip = False
            if "*" in skip:
                in_skip = True
            elif name and name in skip:
                in_skip = True
            elif rid and rid in skip:
                in_skip = True
            elif arn:
                if arn in skip: in_skip = True
                if arn.split('/')[-1] in skip: in_skip = True

            if not is_bad:
                secure_cnt += 1
            else:
                if in_skip:
                    excluded_cnt += 1
                else:
                    violation_cnt += 1

        return {"total": len(d), "secure": secure_cnt, "non_compliant": violation_cnt, "excluded": excluded_cnt}

    summ = {
        "S3 Buckets": {**calc(d_s3, lambda x: not x['is_secure'], 's3-public-access'),
                       "link": url_for('main.s3_dashboard')},
        "EC2 AMI Sharing": {**calc(d_ec2, lambda x: x['is_public'], 'ec2-ami-sharing'),
                            "link": url_for('main.ec2_ami_dashboard')},
        "Secrets Manager": {**calc(d_sec, lambda x: x['shared'], 'secrets-sharing'),
                            "link": url_for('main.secrets_dashboard')},
        "RAM Sharing": {**calc(d_ram, lambda x: x['allow_external'], 'ram-sharing'),
                        "link": url_for('main.ram_dashboard')},
        "IAM Roles": {**calc(d_iam, lambda x: x['is_public'], 'iam-trust-policy'),
                      "link": url_for('main.iam_dashboard')},
        "Security Groups": {**calc(d_sg, lambda x: x['is_risky'], 'sg-open-ports'),
                            "link": url_for('main.sg_dashboard')}
    }
    return render_template("dashboard.html", summary=summ)


# ==============================================================
#  DETAIL ROUTES (FIXED EXCLUSION CHECKS)
# ==============================================================

@main_bp.route('/dashboard/s3')
@login_required
def s3_dashboard():
    skip = get_skip_list_helper('s3-public-access')
    d = fetch_s3_status()
    items = []
    secure_cnt = 0;
    viol_cnt = 0;
    excl_cnt = 0
    for i in d:
        is_bad = not i['is_secure']
        # Check Name
        in_skip = (i['name'] in skip or '*' in skip)
        is_excluded = is_bad and in_skip
        if not is_bad:
            secure_cnt += 1
        elif is_excluded:
            excl_cnt += 1
        else:
            viol_cnt += 1
        items.append({"name": i['name'], "status": "✅ Secure" if not is_bad else "⚠️ Needs Remediation",
                      "excluded": is_excluded})
    return render_template("s3_dashboard.html", buckets=items,
                           summary={"secure": secure_cnt, "non_compliant": viol_cnt, "excluded": excl_cnt})


@main_bp.route('/dashboard/ec2-ami')
@login_required
def ec2_ami_dashboard():
    skip = get_skip_list_helper('ec2-ami-sharing')
    d = fetch_ami_status()
    items = []
    secure_cnt = 0;
    viol_cnt = 0;
    excl_cnt = 0
    for i in d:
        is_bad = i['is_public']
        # Check Name OR ID
        in_skip = (i['image_id'] in skip or i.get('name') in skip or '*' in skip)
        is_excluded = is_bad and in_skip
        if not is_bad:
            secure_cnt += 1
        elif is_excluded:
            excl_cnt += 1
        else:
            viol_cnt += 1
        items.append({
            "image_id": i['image_id'], "name": i['name'],
            "visibility": "Public" if is_bad else "Private/Restricted",
            "excluded": is_excluded, "needs_remediation": is_bad
        })
    return render_template("ec2_ami_dashboard.html", amis=items,
                           summary={"private": secure_cnt, "public": viol_cnt, "excluded": excl_cnt})


@main_bp.route("/dashboard/secrets")
@login_required
def secrets_dashboard():
    skip = get_skip_list_helper("secrets-sharing")
    d = fetch_secrets_status()
    items = []
    secure_cnt = 0;
    viol_cnt = 0;
    excl_cnt = 0
    for s in d:
        is_bad = s['shared']
        # Check Name OR ARN
        in_skip = (s["name"] in skip or s["arn"] in skip or "*" in skip)
        is_excluded = is_bad and in_skip
        if not is_bad:
            secure_cnt += 1
        elif is_excluded:
            excl_cnt += 1
        else:
            viol_cnt += 1
        items.append({
            "name": s["name"], "arn": s["arn"],
            "visibility": "Public/Shared" if is_bad else "Private/Restricted",
            "excluded": is_excluded, "needs_remediation": is_bad
        })
    return render_template("secrets_dashboard.html", secrets=items,
                           summary={"private": secure_cnt, "shared": viol_cnt, "excluded": excl_cnt})


@main_bp.route("/dashboard/ram")
@login_required
def ram_dashboard():
    skip = get_skip_list_helper("ram-sharing")
    d = fetch_ram_status()
    items = []
    secure_cnt = 0;
    viol_cnt = 0;
    excl_cnt = 0
    for r in d:
        is_bad = r['allow_external']
        short = r["arn"].split("/")[-1]
        # Check Name OR ARN OR Short ID
        in_skip = (r["arn"] in skip or short in skip or r['name'] in skip or "*" in skip)
        is_excluded = is_bad and in_skip
        if not is_bad:
            secure_cnt += 1
        elif is_excluded:
            excl_cnt += 1
        else:
            viol_cnt += 1
        items.append({
            "name": r["name"], "arn": r["arn"],
            "status": "Public/Shared" if is_bad else "Private/Restricted",
            "excluded": is_excluded, "needs_remediation": is_bad
        })
    return render_template("ram_dashboard.html", shares=items,
                           summary={"private": secure_cnt, "shared": viol_cnt, "excluded": excl_cnt})


@main_bp.route("/dashboard/iam")
@login_required
def iam_dashboard():
    skip = get_skip_list_helper("iam-trust-policy")
    d = fetch_iam_status()
    items = []
    secure_cnt = 0;
    viol_cnt = 0;
    excl_cnt = 0
    for r in d:
        is_bad = r['is_public']
        # Check Name OR ARN
        in_skip = (r["name"] in skip or r["arn"] in skip or "*" in skip)
        is_excluded = is_bad and in_skip
        if not is_bad:
            secure_cnt += 1
        elif is_excluded:
            excl_cnt += 1
        else:
            viol_cnt += 1
        items.append({
            "name": r["name"], "arn": r["arn"],
            "status": "Public Trust" if is_bad else "Secure",
            "excluded": is_excluded, "needs_remediation": is_bad
        })
    return render_template("iam_dashboard.html", roles=items,
                           summary={"secure": secure_cnt, "public": viol_cnt, "excluded": excl_cnt})


@main_bp.route("/dashboard/sg")
@login_required
def sg_dashboard():
    skip = get_skip_list_helper("sg-open-ports")
    d = fetch_sg_status()
    items = []
    secure_cnt = 0;
    viol_cnt = 0;
    excl_cnt = 0
    for i in d:
        is_bad = i['is_risky']
        # Check Name OR ID
        in_skip = (i['id'] in skip or i['name'] in skip or "*" in skip)
        is_excluded = is_bad and in_skip
        if not is_bad:
            secure_cnt += 1
        elif is_excluded:
            excl_cnt += 1
        else:
            viol_cnt += 1
        items.append({
            "id": i['id'], "name": i['name'], "vpc": i['vpc'],
            "status": f"⚠️ Open: {i['ports']}" if is_bad else "✅ Secure",
            "excluded": is_excluded, "needs_remediation": is_bad
        })
    return render_template("sg_dashboard.html", sgs=items,
                           summary={"secure": secure_cnt, "risky": viol_cnt, "excluded": excl_cnt})


# --- REMEDIATION (Unchanged) ---
@main_bp.route('/dashboard/s3/remediate', methods=['POST'])
@login_required
def s3_remediate():
    try:
        s3.put_public_access_block(Bucket=request.form.get('bucket_name'),
                                   PublicAccessBlockConfiguration={'BlockPublicAcls': True, 'IgnorePublicAcls': True,
                                                                   'BlockPublicPolicy': True,
                                                                   'RestrictPublicBuckets': True}); flash("Fixed S3",
                                                                                                          "success")
    except Exception as e:
        flash(f"Err: {e}", "danger")
    cache.delete("s3_status");
    return redirect(url_for('main.s3_dashboard'))


@main_bp.route('/dashboard/ec2-ami/remediate', methods=['POST'])
@login_required
def ec2_ami_remediate():
    try:
        ec2.modify_image_attribute(ImageId=request.form.get('image_id'),
                                   LaunchPermission={"Remove": [{"Group": "all"}]}); flash("Fixed AMI", "success")
    except Exception as e:
        flash(f"Err: {e}", "danger")
    cache.delete("ami_status");
    return redirect(url_for('main.ec2_ami_dashboard'))


@main_bp.route("/dashboard/secrets/remediate", methods=["POST"])
@login_required
def secrets_remediate():
    try:
        sm.delete_resource_policy(SecretId=request.form.get("secret_arn")); flash("Fixed Secret", "success")
    except Exception as e:
        flash(f"Err: {e}", "danger")
    cache.delete("secrets_status");
    return redirect(url_for("main.secrets_dashboard"))


@main_bp.route("/dashboard/ram/remediate", methods=["POST"])
@login_required
def ram_remediate():
    arn = request.form.get("resource_share_arn")
    try:
        ram.update_resource_share(resourceShareArn=arn, allowExternalPrincipals=False); flash("Fixed RAM", "success")
    except ClientError as e:
        if e.response['Error']['Code'] == 'OperationNotPermittedException':
            try:
                ram.delete_resource_share(resourceShareArn=arn); flash("Deleted Standalone RAM Share", "success")
            except:
                flash("Failed delete", "danger")
        else:
            flash(f"Err: {e}", "danger")
    cache.delete("ram_status");
    return redirect(url_for("main.ram_dashboard"))


@main_bp.route("/dashboard/iam/remediate", methods=["POST"])
@login_required
def iam_remediate():
    try:
        acct = sts.get_caller_identity()["Account"]
        iam.update_assume_role_policy(RoleName=request.form.get("role_name"), PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": [
                {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{acct}:root"}, "Action": "sts:AssumeRole"}]}));
        flash("Fixed Role", "success")
    except Exception as e:
        flash(f"Err: {e}", "danger")
    cache.delete("iam_status");
    return redirect(url_for("main.iam_dashboard"))


@main_bp.route("/dashboard/sg/remediate", methods=["POST"])
@login_required
def sg_remediate():
    gid = request.form.get("group_id")
    try:
        sg = ec2.describe_security_groups(GroupIds=[gid])['SecurityGroups'][0]
        for perm in sg.get("IpPermissions", []):
            if any(r['CidrIp'] == '0.0.0.0/0' for r in perm.get('IpRanges', [])):
                fp = perm.get('FromPort', -1)
                proto = perm.get('IpProtocol', '-1')
                if proto == '-1' or (fp <= 22) or (fp <= 3389):
                    kwargs = {'GroupId': gid, 'IpPermissions': [perm]}
                    ec2.revoke_security_group_ingress(**kwargs)
        flash(f"Fixed Security Group {gid}", "success")
    except Exception as e:
        flash(f"Err: {e}", "danger")
    cache.delete("sg_status");
    return redirect(url_for("main.sg_dashboard"))


@dashboard_bp.route("/api/violations")
def get_violations():
    try:
        items = boto3.resource("dynamodb", region_name=AWS_REGION).Table("remediation_stats").scan().get("Items", [])
        return jsonify({item["resource_type"]: item.get("count", 0) for item in items})
    except:
        return jsonify({})