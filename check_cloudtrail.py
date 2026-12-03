
import boto3
from botocore.exceptions import ClientError

from common import finding


def run():

    results = []

    cloudtrail = boto3.client(
        "cloudtrail",
        region_name="ap-south-1"
    )

    try:

        paginator = cloudtrail.get_paginator(
            "describe_trails"
        )

        trails = []

        for page in paginator.paginate():

            trails.extend(
                page.get("trailList", [])
            )

    except ClientError as e:

        error_code = e.response["Error"]["Code"]

        print(
            f"Could not retrieve CloudTrail trails: "
            f"{error_code}"
        )

        return results

    if not trails:

        results.append(
            finding(
                "CLOUDTRAIL",
                "account",
                "HIGH",
                "No CloudTrail trails returned by the API",
                "Review CloudTrail Event History and configure "
                "an appropriate logging trail."
            )
        )

        return results

    print(f"Found {len(trails)} CloudTrail trail(s).")

    for trail in trails:

        trail_name = trail["Name"]

        trail_arn = trail.get(
            "TrailARN", trail_name
        )

        # Check multi-region configuration.
        if not trail.get("IsMultiRegionTrail", False):

            results.append(
                finding(
                    "CLOUDTRAIL",
                    trail_name,
                    "MEDIUM",
                    "Trail is not configured as a multi-region trail",
                    "Configure an appropriate multi-region trail."
                )
            )

        # Check log file validation.
        if not trail.get("LogFileValidationEnabled", False):

            results.append(
                finding(
                    "CLOUDTRAIL",
                    trail_name,
                    "MEDIUM",
                    "CloudTrail log file validation is disabled",
                    "Enable CloudTrail log file validation."
                )
            )

        # Get logging status.
        try:

            status = cloudtrail.get_trail_status(
                Name=trail_arn
            )

            if not status.get("IsLogging", False):

                results.append(
                    finding(
                        "CLOUDTRAIL",
                        trail_name,
                        "HIGH",
                        "CloudTrail logging is disabled",
                        "Enable logging for this CloudTrail trail."
                    )
                )

            else:

                print(
                    f"[OK] CloudTrail logging enabled: "
                    f"{trail_name}"
                )

        except ClientError as e:

            error_code = e.response["Error"]["Code"]

            print(
                f"Could not inspect trail {trail_name}: "
                f"{error_code}"
            )

    return results


if __name__ == "__main__":

    findings = run()

    if findings:

        for result in findings:
            print(result)

    else:

        print(
            "No CloudTrail configuration findings returned. "
            "Review any API errors above."
        )

