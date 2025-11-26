import boto3
import os
from concurrent.futures import ThreadPoolExecutor
from botocore.exceptions import ClientError
from flask import Blueprint, render_template, request, redirect, url_for, flash, jsonify
from flask_login import login_required, current_user
from flask_caching import Cache

# Initialize cache (this will be re-bound in app factory)
cache = Cache()

main_bp = Blueprint('main', __name__)
dashboard_bp = Blueprint("dashboard_bp", __name__)

# ----------------------------------------------------
# Shared boto3 clients (thread-safe for concurrent use)
# ----------------------------------------------------
AWS_REGION = os.getenv('AWS_DEFAULT_REGION', 'us-east-1')
s3 = boto3.client('s3', region_name=AWS_REGION)
dynamodb = boto3.client('dynamodb', region_name=AWS_REGION)
ec2 = boto3.client('ec2', region_name=AWS_REGION)

@main_bp.route('/')
def index():
    if current_user.is_authenticated:
        return redirect(url_for('main.dashboard'))
    return render_template('index_public.html')


# ==============================================================
#  Helper Functions (cached + parallelized)
# ==============================================================

def parallel_fetch(function, items, max_workers=20):
    """Run AWS API calls in parallel."""
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        return list(executor.map(function, items))


# ----------------------------
# S3 bucket security scanner
# ----------------------------
@cache.cached(timeout=10, key_prefix="s3_bucket_status")
def fetch_s3_bucket_status():
    """Fetch S3 bucket security in parallel and cache for 5 minutes."""
    buckets = s3.list_buckets().get("Buckets", [])
    bucket_names = [b["Name"] for b in buckets]

    def check_bucket(name):
        try:
            cfg = s3.get_public_access_block(Bucket=name)
            pac = cfg.get("PublicAccessBlockConfiguration", {})
            is_secure = all([
                pac.get("BlockPublicAcls", False),
                pac.get("IgnorePublicAcls", False),
                pac.get("BlockPublicPolicy", False),
                pac.get("RestrictPublicBuckets", False)
            ])
        except Exception:
            is_secure = False

        return {"name": name, "is_secure": is_secure}

    return parallel_fetch(check_bucket, bucket_names)


# ----------------------------
# EC2 AMI visibility scanner
# ----------------------------
@cache.cached(timeout=10, key_prefix="ec2_ami_status")
def fetch_ec2_ami_status():
    """Fetch AMI visibility in parallel and cache for 5 minutes."""
    images = ec2.describe_images(Owners=['self']).get("Images", [])
    image_ids = [img["ImageId"] for img in images]

    def check_ami(image_id):
        try:
            attr = ec2.describe_image_attribute(
                ImageId=image_id,
                Attribute='launchPermission'
            )
            perms = attr.get("LaunchPermissions", [])
            is_public = any(p.get("Group") == "all" for p in perms)
        except Exception:
            is_public = False
        return image_id, is_public

    results = parallel_fetch(check_ami, image_ids)
    visibility_lookup = {image_id: is_public for image_id, is_public in results}

    # Build final info
    amis = []
    for img in images:
        image_id = img.get("ImageId")
        amis.append({
            "image_id": image_id,
            "name": img.get("Name", "(no name)"),
            "is_public": visibility_lookup.get(image_id, False)
        })

    return amis


# ==============================================================
#  S3 DASHBOARD
# ==============================================================

@main_bp.route('/dashboard/s3', methods=['GET'])
@login_required
def s3_dashboard():
    table_name = os.getenv('CONFIG_TABLE_NAME', 'cloud_compliance_config')
    config_key = 's3-public-access'

    # Read skip list (cached automatically)
    skip_list = cache.get(f"skiplist_{config_key}")
    if skip_list is None:
        skip_list = []
        try:
            resp = dynamodb.get_item(
                TableName=table_name,
                Key={'config_key': {'S': config_key}}
            )
            if 'Item' in resp and 'excluded_resources' in resp['Item']:
                skip_list = [x['S'] for x in resp['Item']['excluded_resources']['L']]
        except Exception:
            pass
        cache.set(f"skiplist_{config_key}", skip_list, timeout=300)

    # Fetch cached bucket security status
    bucket_status = fetch_s3_bucket_status()

    buckets = []
    for item in bucket_status:
        name = item["name"]
        is_secure = item["is_secure"]
        excluded = (name in skip_list or '*' in skip_list) and not is_secure

        buckets.append({
            "name": name,
            "status": "✅ Secure" if is_secure else "⚠️ Needs Remediation",
            "excluded": excluded
        })

    summary = {
        "secure": sum(1 for b in buckets if "Secure" in b["status"]),
        "non_compliant": sum(1 for b in buckets if "Needs Remediation" in b["status"] and not b["excluded"]),
        "excluded": sum(1 for b in buckets if b["excluded"]),
        "total": len(buckets)
    }

    return render_template("s3_dashboard.html", buckets=buckets, summary=summary)


# ==============================================================
#  REMEDIATE S3
# ==============================================================

@main_bp.route('/dashboard/s3/remediate', methods=['POST'])
@login_required
def s3_remediate():
    bucket_name = request.form.get('bucket_name')

    try:
        s3.put_public_access_block(
            Bucket=bucket_name,
            PublicAccessBlockConfiguration={
                'BlockPublicAcls': True,
                'IgnorePublicAcls': True,
                'BlockPublicPolicy': True,
                'RestrictPublicBuckets': True
            }
        )
        flash(f"✅ Successfully remediated {bucket_name}", "success")
    except Exception as e:
        flash(f"❌ Failed to remediate {bucket_name}: {e}", "danger")

    cache.delete("s3_bucket_status")  # invalidate cache
    return redirect(url_for('main.s3_dashboard'))


# ==============================================================
#  MAIN DASHBOARD
# ==============================================================

@main_bp.route('/dashboard', methods=['GET'])
@login_required
def dashboard():

    # Get cached results
    s3_results = fetch_s3_bucket_status()
    ami_results = fetch_ec2_ami_status()

    # S3 summary
    s3_secure = sum(1 for b in s3_results if b["is_secure"])
    s3_non_compliant = sum(1 for b in s3_results if not b["is_secure"])
    s3_total = len(s3_results)

    # EC2 summary
    ec2_public = sum(1 for a in ami_results if a["is_public"])
    ec2_private = len(ami_results) - ec2_public

    summary = {
        "S3 Buckets": {
            "total": s3_total,
            "secure": s3_secure,
            "non_compliant": s3_non_compliant,
            "excluded": 0,
            "link": url_for('main.s3_dashboard')
        },
        "EC2 AMI Sharing": {
            "total": len(ami_results),
            "secure": ec2_private,
            "non_compliant": ec2_public,
            "excluded": 0,
            "link": url_for('main.ec2_ami_dashboard')
        }
    }

    return render_template("dashboard.html", summary=summary)


# ==============================================================
#  VIOLATIONS API
# ==============================================================

@dashboard_bp.route("/api/violations")
def get_violations():
    dynamo = boto3.resource("dynamodb")
    table = dynamo.Table("remediation_stats")

    try:
        resp = table.scan()
        items = resp.get("Items", [])
        return jsonify({item["resource_type"]: item.get("count", 0) for item in items})
    except:
        return jsonify({})


# -----------------------------
# EC2 AMI SHARING DASHBOARD
# -----------------------------
@main_bp.route('/dashboard/ec2-ami', methods=['GET'])
@login_required
def ec2_ami_dashboard():

    # Skip list
    table_name = os.getenv('CONFIG_TABLE_NAME', 'remediation_config')
    config_key = 'ec2-ami-sharing'

    skip_list = cache.get(f"skiplist_{config_key}")
    if skip_list is None:
        skip_list = []
        try:
            resp = dynamodb.get_item(
                TableName=table_name,
                Key={'config_key': {'S': config_key}}
            )
            if 'Item' in resp and 'excluded_resources' in resp['Item']:
                skip_list = [x['S'] for x in resp['Item']['excluded_resources']['L']]
        except:
            pass
        cache.set(f"skiplist_{config_key}", skip_list, timeout=300)

    # Cached AMI status
    amis = fetch_ec2_ami_status()

    results = []
    for ami in amis:
        image_id = ami["image_id"]
        excluded = (image_id in skip_list or '*' in skip_list)
        needs_remediation = ami["is_public"]

        results.append({
            "image_id": image_id,
            "name": ami["name"],
            "visibility": "Public" if ami["is_public"] else "Private/Restricted",
            "excluded": excluded,
            "needs_remediation": needs_remediation
        })

    summary = {
        "total": len(results),
        "public": sum(1 for a in results if a["visibility"] == "Public"),
        "private": sum(1 for a in results if a["visibility"] == "Private/Restricted"),
        "excluded": sum(1 for a in results if a["excluded"]),
    }

    return render_template("ec2_ami_dashboard.html", amis=results, summary=summary)


# ==============================================================
#  REMEDIATE EC2 AMI
# ==============================================================

@main_bp.route('/dashboard/ec2-ami/remediate', methods=['POST'])
@login_required
def ec2_ami_remediate():
    image_id = request.form.get('image_id')

    try:
        ec2.modify_image_attribute(
            ImageId=image_id,
            LaunchPermission={"Remove": [{"Group": "all"}]}
        )
        flash(f"✅ Remediated public sharing for AMI {image_id}", "success")
    except Exception as e:
        flash(f"❌ Failed to remediate AMI {image_id}: {e}", "danger")

    cache.delete("ec2_ami_status")
    return redirect(url_for('main.ec2_ami_dashboard'))
