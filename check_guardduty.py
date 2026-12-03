
import boto3
from botocore.exceptions import ClientError

from common import finding


def run():

    results = []

    # Use a working region to retrieve enabled AWS regions.
    ec2 = boto3.client(
        "ec2",
        region_name="ap-south-1"
    )

    try:

        response = ec2.describe_regions(
            AllRegions=False
        )

        regions = [
            r["RegionName"]
            for r in response["Regions"]
        ]

    except ClientError as e:

        error_code = e.response["Error"]["Code"]

        print(
            f"Could not retrieve AWS regions: {error_code}"
        )

        return results

    print(f"Checking {len(regions)} AWS regions...")

    for region in regions:

        try:

            gd = boto3.client(
                "guardduty",
                region_name=region
            )

            response = gd.list_detectors()

            detector_ids = response.get(
                "DetectorIds", []
            )

            if not detector_ids:

                results.append(
                    finding(
                        "GUARDDUTY",
                        f"region/{region}",
                        "HIGH",
                        "GuardDuty is not enabled in this region",
                        "Enable GuardDuty and review its detector configuration."
                    )
                )

            else:

                print(
                    f"[OK] GuardDuty enabled in {region}"
                )

        except ClientError as e:

            error_code = e.response["Error"]["Code"]

            print(
                f"[ERROR] Could not inspect GuardDuty "
                f"in {region}: {error_code}"
            )

    return results


if __name__ == "__main__":

    findings = run()

    if findings:

        for result in findings:
            print(result)

    else:

        print(
            "No GuardDuty-disabled findings returned. "
            "Review any API errors above."
        )
