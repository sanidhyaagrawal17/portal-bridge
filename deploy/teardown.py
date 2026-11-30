"""Clean teardown script to remove all AWS resources provisioned by deploy.py."""

from __future__ import annotations

import os

import boto3
from botocore.exceptions import ClientError

REGION = os.getenv("AWS_REGION", "eu-north-1")
FUNCTION_NAME = "portal-bridge-api"
TABLE_NAME = "portal-bridge-sessions"
ROLE_NAME = "portal-bridge-lambda-role"
API_NAME = "portal-bridge-http-api"
LOG_GROUP = f"/aws/lambda/{FUNCTION_NAME}"
SSM_PREFIX = "/portal-bridge"


def main() -> None:
    apigw = boto3.client("apigatewayv2", region_name=REGION)
    lam = boto3.client("lambda", region_name=REGION)
    ddb = boto3.client("dynamodb", region_name=REGION)
    ssm = boto3.client("ssm", region_name=REGION)
    logs = boto3.client("logs", region_name=REGION)
    iam = boto3.client("iam")

    for api in apigw.get_apis().get("Items", []):
        if api["Name"] == API_NAME:
            apigw.delete_api(ApiId=api["ApiId"])
            print(f"Deleted HTTP API: {api['ApiId']}")

    try:
        lam.delete_function(FunctionName=FUNCTION_NAME)
        print(f"Deleted Lambda: {FUNCTION_NAME}")
    except ClientError:
        pass

    try:
        ddb.delete_table(TableName=TABLE_NAME)
        print(f"Deleted DynamoDB table: {TABLE_NAME}")
    except ClientError:
        pass

    for param in (f"{SSM_PREFIX}/demo_username", f"{SSM_PREFIX}/demo_password"):
        try:
            ssm.delete_parameter(Name=param)
            print(f"Deleted SSM parameter: {param}")
        except ClientError:
            pass

    try:
        logs.delete_log_group(logGroupName=LOG_GROUP)
        print(f"Deleted CloudWatch Log Group: {LOG_GROUP}")
    except ClientError:
        pass

    try:
        iam.delete_role_policy(RoleName=ROLE_NAME, PolicyName="portal-bridge-least-priv")
        iam.delete_role(RoleName=ROLE_NAME)
        print(f"Deleted IAM role: {ROLE_NAME}")
    except ClientError:
        pass

    print("Teardown complete.")


if __name__ == "__main__":
    main()
