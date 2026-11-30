"""Idempotent boto3 deployer for portal-bridge on AWS (eu-north-1 by default).

Provisions only free/pay-per-request serverless resources:
  - DynamoDB table (`portal-bridge-sessions`, PAY_PER_REQUEST + TTL on `expires_at`)
  - SSM Parameter Store Standard tier (`/portal-bridge/demo_username`, `demo_password`)
  - CloudWatch Log Group (`/aws/lambda/portal-bridge-api`, 7-day retention)
  - Least-privilege IAM Role (`portal-bridge-lambda-role`)
  - AWS Lambda Function (`portal-bridge-api`, Python 3.12 x86_64)
  - API Gateway HTTP API v2 (`portal-bridge-http-api`)
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
import zipfile
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

ROOT = Path(__file__).resolve().parents[1]
BUILD_DIR = ROOT / "build"
PKG_DIR = BUILD_DIR / "pkg"
ZIP_PATH = BUILD_DIR / "portal-bridge-lambda.zip"

REGION = os.getenv("AWS_REGION", "eu-north-1")
FUNCTION_NAME = "portal-bridge-api"
TABLE_NAME = "portal-bridge-sessions"
ROLE_NAME = "portal-bridge-lambda-role"
API_NAME = "portal-bridge-http-api"
LOG_GROUP = f"/aws/lambda/{FUNCTION_NAME}"
SSM_PREFIX = "/portal-bridge"


def build_lambda_zip() -> Path:
    """Build a Linux x86_64 Python 3.12 deployment zip right from Windows/Linux."""
    if PKG_DIR.exists():
        shutil.rmtree(PKG_DIR)
    PKG_DIR.mkdir(parents=True, exist_ok=True)

    cmd = [
        sys.executable,
        "-m",
        "pip",
        "install",
        "--platform",
        "manylinux2014_x86_64",
        "--implementation",
        "cp",
        "--python-version",
        "3.12",
        "--only-binary=:all:",
        "--upgrade",
        "--target",
        str(PKG_DIR),
        "requests>=2.31.0",
        "beautifulsoup4>=4.12.0",
        "pymupdf>=1.24.0",
    ]
    print("[1/6] Packaging Linux x86_64 Python 3.12 dependencies...")
    subprocess.run(cmd, check=True)

    shutil.copytree(ROOT / "src" / "portal_bridge", PKG_DIR / "portal_bridge", dirs_exist_ok=True)
    shutil.copytree(ROOT / "fixtures", PKG_DIR / "fixtures", dirs_exist_ok=True)

    if ZIP_PATH.exists():
        ZIP_PATH.unlink()

    with zipfile.ZipFile(ZIP_PATH, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for file_path in PKG_DIR.rglob("*"):
            if file_path.is_file() and "__pycache__" not in file_path.parts:
                arcname = file_path.relative_to(PKG_DIR).as_posix()
                zf.write(file_path, arcname)

    size_mb = ZIP_PATH.stat().st_size / (1024 * 1024)
    print(f"      Built {ZIP_PATH.name} ({size_mb:.2f} MB)")
    if size_mb > 49.0:
        raise RuntimeError(f"Zip size {size_mb:.2f} MB exceeds 50 MB direct Lambda upload limit.")
    return ZIP_PATH


def ensure_dynamodb(region: str) -> None:
    print(f"[2/6] Ensuring DynamoDB table '{TABLE_NAME}' in {region}...")
    ddb = boto3.client("dynamodb", region_name=region)
    try:
        ddb.describe_table(TableName=TABLE_NAME)
        print("      Table already exists.")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        ddb.create_table(
            TableName=TABLE_NAME,
            BillingMode="PAY_PER_REQUEST",
            AttributeDefinitions=[{"AttributeName": "session_key", "AttributeType": "S"}],
            KeySchema=[{"AttributeName": "session_key", "KeyType": "HASH"}],
        )
        waiter = ddb.get_waiter("table_exists")
        waiter.wait(TableName=TABLE_NAME)
        print("      Created table.")

    ttl_desc = ddb.describe_time_to_live(TableName=TABLE_NAME)["TimeToLiveDescription"]
    if ttl_desc.get("TimeToLiveStatus") not in ("ENABLED", "ENABLING"):
        ddb.update_time_to_live(
            TableName=TABLE_NAME,
            TimeToLiveSpecification={"Enabled": True, "AttributeName": "expires_at"},
        )
        print("      Enabled TTL on 'expires_at'.")


def ensure_ssm_params(region: str) -> None:
    print(f"[3/6] Ensuring SSM Standard parameters under '{SSM_PREFIX}'...")
    ssm = boto3.client("ssm", region_name=region)
    ssm.put_parameter(
        Name=f"{SSM_PREFIX}/demo_username",
        Value="demo-user",
        Type="String",
        Tier="Standard",
        Overwrite=True,
    )
    ssm.put_parameter(
        Name=f"{SSM_PREFIX}/demo_password",
        Value="demo-pass",
        Type="SecureString",
        Tier="Standard",
        Overwrite=True,
    )


def ensure_log_group(region: str) -> None:
    logs = boto3.client("logs", region_name=region)
    try:
        logs.create_log_group(logGroupName=LOG_GROUP)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceAlreadyExistsException":
            raise
    logs.put_retention_policy(logGroupName=LOG_GROUP, retentionInDays=7)


def ensure_iam_role(region: str, account_id: str) -> str:
    print(f"[4/6] Ensuring least-privilege IAM role '{ROLE_NAME}'...")
    iam = boto3.client("iam")
    trust_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    created = False
    try:
        role_arn = iam.get_role(RoleName=ROLE_NAME)["Role"]["Arn"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
        role_arn = iam.create_role(
            RoleName=ROLE_NAME,
            AssumeRolePolicyDocument=json.dumps(trust_policy),
            Description="Least-privilege execution role for portal-bridge Lambda",
        )["Role"]["Arn"]
        created = True

    inline_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "CloudWatchLogsScoped",
                "Effect": "Allow",
                "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
                "Resource": f"arn:aws:logs:{region}:{account_id}:log-group:{LOG_GROUP}:*",
            },
            {
                "Sid": "DynamoDBSessionsScoped",
                "Effect": "Allow",
                "Action": ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:DeleteItem"],
                "Resource": f"arn:aws:dynamodb:{region}:{account_id}:table/{TABLE_NAME}",
            },
            {
                "Sid": "SSMParamsScoped",
                "Effect": "Allow",
                "Action": ["ssm:GetParameter"],
                "Resource": f"arn:aws:ssm:{region}:{account_id}:parameter{SSM_PREFIX}/*",
            },
        ],
    }
    iam.put_role_policy(
        RoleName=ROLE_NAME,
        PolicyName="portal-bridge-least-priv",
        PolicyDocument=json.dumps(inline_policy),
    )
    if created:
        print("      Waiting 10s for IAM role propagation...")
        time.sleep(10)
    return role_arn


def ensure_lambda(region: str, role_arn: str, zip_path: Path) -> str:
    print(f"[5/6] Deploying Lambda function '{FUNCTION_NAME}' in {region}...")
    lam = boto3.client("lambda", region_name=region)
    zip_bytes = zip_path.read_bytes()
    env_vars = {
        "PORTAL_MODE": "live",
        "SESSION_TABLE_NAME": TABLE_NAME,
        "SSM_PREFIX": SSM_PREFIX,
        "SESSION_TTL_SECONDS": "1800",
    }

    try:
        lam.get_function(FunctionName=FUNCTION_NAME)
        lam.update_function_code(FunctionName=FUNCTION_NAME, ZipFile=zip_bytes)
        waiter = lam.get_waiter("function_updated_v2")
        waiter.wait(FunctionName=FUNCTION_NAME)
        resp = lam.update_function_configuration(
            FunctionName=FUNCTION_NAME,
            Role=role_arn,
            Handler="portal_bridge.lambda_handler.lambda_handler",
            Runtime="python3.12",
            Timeout=20,
            MemorySize=512,
            Environment={"Variables": env_vars},
        )
        waiter.wait(FunctionName=FUNCTION_NAME)
        return resp["FunctionArn"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        resp = lam.create_function(
            FunctionName=FUNCTION_NAME,
            Runtime="python3.12",
            Role=role_arn,
            Handler="portal_bridge.lambda_handler.lambda_handler",
            Code={"ZipFile": zip_bytes},
            Timeout=20,
            MemorySize=512,
            Architectures=["x86_64"],
            Environment={"Variables": env_vars},
        )
        waiter = lam.get_waiter("function_active_v2")
        waiter.wait(FunctionName=FUNCTION_NAME)
        return resp["FunctionArn"]


def ensure_http_api(region: str, account_id: str, function_arn: str) -> str:
    print(f"[6/6] Ensuring API Gateway HTTP API '{API_NAME}' in {region}...")
    apigw = boto3.client("apigatewayv2", region_name=region)
    lam = boto3.client("lambda", region_name=region)

    existing = [a for a in apigw.get_apis().get("Items", []) if a["Name"] == API_NAME]
    if existing:
        api = existing[0]
        api_id = api["ApiId"]
        endpoint = api["ApiEndpoint"]
        print(f"      Reusing existing HTTP API: {endpoint}")
    else:
        api = apigw.create_api(
            Name=API_NAME,
            ProtocolType="HTTP",
            Target=function_arn,
        )
        api_id = api["ApiId"]
        endpoint = api["ApiEndpoint"]
        print(f"      Created HTTP API: {endpoint}")

    # Cap public endpoint traffic at API Gateway before Lambda runs (anti-abuse protection)
    apigw.update_stage(
        ApiId=api_id,
        StageName="$default",
        DefaultRouteSettings={
            "ThrottlingBurstLimit": 5,
            "ThrottlingRateLimit": 2.0,
        },
    )
    print("      Applied $default stage throttling (burst=5, rate=2 req/s).")

    try:
        lam.add_permission(
            FunctionName=FUNCTION_NAME,
            StatementId=f"apigw-invoke-{api_id}",
            Action="lambda:InvokeFunction",
            Principal="apigateway.amazonaws.com",
            SourceArn=f"arn:aws:execute-api:{region}:{account_id}:{api_id}/*/*",
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceConflictException":
            raise

    metadata = {
        "region": region,
        "api_id": api_id,
        "api_endpoint": endpoint,
        "function_name": FUNCTION_NAME,
        "table_name": TABLE_NAME,
    }
    (BUILD_DIR / "last_deploy.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    return endpoint


def main() -> None:
    if "--build-only" in sys.argv:
        zip_path = build_lambda_zip()
        print(f"BUILD_ONLY_OK: {zip_path}")
        return

    sts = boto3.client("sts", region_name=REGION)
    identity = sts.get_caller_identity()
    account_id = identity["Account"]
    print(f"Deploying portal-bridge to AWS account {account_id} ({REGION}) as {identity['Arn']}")

    zip_path = build_lambda_zip()
    ensure_dynamodb(REGION)
    ensure_ssm_params(REGION)
    ensure_log_group(REGION)
    role_arn = ensure_iam_role(REGION, account_id)
    function_arn = ensure_lambda(REGION, role_arn, zip_path)
    endpoint = ensure_http_api(REGION, account_id, function_arn)

    print("\nDEPLOY COMPLETE")
    print(f"Live Endpoint: {endpoint}")
    print(f"Health Check:  {endpoint}/health")


if __name__ == "__main__":
    main()
