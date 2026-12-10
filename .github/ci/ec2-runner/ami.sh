#!/usr/bin/env bash
# ami.sh — the runner AMI pin (ci.yml env EC2_RUNNER_AMI) against Canonical's
# current Ubuntu 26.04 amd64 gp3 image in EC2_REGION (its public SSM
# parameter; any AWS credentials can read it). Exit 0 = the pin is current,
# 1 = a newer image (printed): update the pin in ci.yml and run
# aws-setup.sh again (the role allows RunInstances from the pinned image only).
set -euo pipefail
cd "$(dirname "$0")/../../.."
R="${EC2_REGION:-us-west-2}"
pin="$(sed -n 's/^  EC2_RUNNER_AMI: *\(ami-[0-9a-f]*\).*$/\1/p' .github/workflows/ci.yml)"
cur="$(aws ssm get-parameter --region "$R" --name /aws/service/canonical/ubuntu/server/26.04/stable/current/amd64/hvm/ebs-gp3/ami-id --query Parameter.Value --output text)"
if [ "$pin" = "$cur" ]; then echo "ami: the pin $pin is current"; else echo "ami: pinned $pin, current $cur"; exit 1; fi
