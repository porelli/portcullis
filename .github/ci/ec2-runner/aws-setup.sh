#!/usr/bin/env bash
# aws-setup.sh — the AWS side of CI's on-demand EC2 runners and of the
# e2e-ha-vm golden snapshots, made or brought up to date (idempotent). Run
# by an admin on their own machine with their own AWS profile in the
# environment (AWS_PROFILE; never named in this repo) and `gh` logged in:
#
#   AWS_PROFILE=<admin profile> .github/ci/ec2-runner/aws-setup.sh
#
# It makes (names only; no id is written anywhere in the repo):
#   - the IAM OIDC provider token.actions.githubusercontent.com (if missing);
#   - role portcullis-ci-ec2 (policy-ec2.json): RunInstances only from the
#     pinned AMI (ci.yml env EC2_RUNNER_AMI), only into the runner security
#     group and the default VPC of EC2_REGION, only with the tag
#     portcullis-ci=runner, IMDSv2 required (hop limit 1), no instance
#     profile, an instance type from the allowlist; terminate / console
#     output only on portcullis-ci=runner instances; on those, also the one
#     attribute change "shutdown behaviour = terminate" (ModifyInstanceAttribute,
#     nothing else: a power-off at the job's end terminates); describe;
#   - role portcullis-ci-ha-vm (policy-ha-vm.json): the golden snapshots of
#     the e2e-ha-vm test VMs (EC2 instances tagged portcullis-ci=ha-vm, made
#     by ha-vms.sh with every tag set at creation): stop / start those
#     instances, CreateSnapshots of them only with the request tag
#     portcullis-ci=ha-vm-golden (+ pc-golden-* keys), their root volume
#     replaced (CreateReplaceRootVolumeTask) only from such a snapshot, the
#     task tagged at creation, DeleteSnapshot only of such snapshots;
#     ec2:CreateTags only as part of those two creations (ec2:CreateAction):
#     no standalone tagging, so nothing untagged can be brought into scope;
#     every ARN pinned to the two test regions, Describe* (which take no
#     resource) only there. Two statements carry no tag condition, because
#     EC2 gives them none to check: the volumes CreateSnapshots authorizes
#     (exactly the named tagged instance's attached volumes) and the new
#     volume a replacement creates (aws:ResourceBeingCreated);
#   - role portcullis-ci-reaper (policy-reaper.json): describe + terminate
#     portcullis-ci=runner instances, for ec2-reaper.yml;
#   - security group portcullis-ci-runner (default VPC): no inbound rule at
#     all, outbound open (the runner only dials out);
#   - the EC2 Spot service-linked role (if missing).
# The roles trust only this repository's OIDC tokens with the customized
# subject (repo, context, event_name, job_workflow_ref; set here too):
# workflow_dispatch of ci.yml (ec2, ha-vm), schedule on main or
# workflow_dispatch of ec2-reaper.yml (reaper). Never pull_request, never a
# fork, never another workflow file.
#
# The role ARNs and the runner network go into repository SECRETS (not
# variables: the repo is public and a variable is printed unmasked in the
# job log, account id included): AWS_CI_EC2_ROLE_ARN,
# AWS_CI_HA_VM_ROLE_ARN, AWS_CI_REAPER_ROLE_ARN, EC2_RUNNER_NETWORK
# ({"sg": …, "subnets": [...]}), each through stdin. The VMs themselves:
# ha-vms.sh.
set -euo pipefail
cd "$(dirname "$0")"
: "${AWS_PROFILE:?set AWS_PROFILE to your admin profile (never written into the repo)}"
REPO="${REPO:-porelli/portcullis}"
EC2_REGION="${EC2_REGION:-us-west-2}"
q() { "$@" 2>/dev/null; }
say() { echo "aws-setup: $*"; }

ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text)"
AMI_ID="$(sed -n 's/^  EC2_RUNNER_AMI: *\(ami-[0-9a-f]*\).*$/\1/p' ../../workflows/ci.yml)"
[[ "$AMI_ID" =~ ^ami-[0-9a-f]{8,}$ ]] || { echo "aws-setup: no EC2_RUNNER_AMI pin in ci.yml" >&2; exit 1; }

# The OIDC provider.
OIDC_ARN="arn:aws:iam::$ACCOUNT_ID:oidc-provider/token.actions.githubusercontent.com"
if ! q aws iam get-open-id-connect-provider --open-id-connect-provider-arn "$OIDC_ARN" >/dev/null; then
  aws iam create-open-id-connect-provider --url https://token.actions.githubusercontent.com --client-id-list sts.amazonaws.com >/dev/null
  say "OIDC provider token.actions.githubusercontent.com created"
else
  say "OIDC provider token.actions.githubusercontent.com present"
fi

# The subject claim the trust policies match (repo, context, event_name,
# job_workflow_ref).
printf '{"use_default":false,"include_claim_keys":["repo","context","event_name","job_workflow_ref"]}' \
  | gh api -X PUT "repos/$REPO/actions/oidc/customization/sub" --input - >/dev/null
say "OIDC subject claim of $REPO: repo, context, event_name, job_workflow_ref"

# The network: the default VPC, its default subnets, the runner group.
VPC_ID="$(aws ec2 describe-vpcs --region "$EC2_REGION" --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)"
[[ "$VPC_ID" =~ ^vpc- ]] || { echo "aws-setup: no default VPC in $EC2_REGION" >&2; exit 1; }
SUBNETS="$(aws ec2 describe-subnets --region "$EC2_REGION" --filters Name=vpc-id,Values="$VPC_ID" Name=default-for-az,Values=true \
  --query 'Subnets[?MapPublicIpOnLaunch==`true`].SubnetId' --output json)"
SG_ID="$(aws ec2 describe-security-groups --region "$EC2_REGION" --filters Name=vpc-id,Values="$VPC_ID" Name=group-name,Values=portcullis-ci-runner \
  --query 'SecurityGroups[0].GroupId' --output text)"
if [[ ! "$SG_ID" =~ ^sg- ]]; then
  SG_ID="$(aws ec2 create-security-group --region "$EC2_REGION" --vpc-id "$VPC_ID" --group-name portcullis-ci-runner \
    --description "portcullis CI runners: no inbound, outbound only" \
    --tag-specifications 'ResourceType=security-group,Tags=[{Key=portcullis-ci,Value=runner-sg}]' --query GroupId --output text)"
  say "security group portcullis-ci-runner created"
fi
# No inbound rule, whatever was added by hand.
ingress="$(aws ec2 describe-security-groups --region "$EC2_REGION" --group-ids "$SG_ID" --query 'SecurityGroups[0].IpPermissions' --output json)"
if [ "$ingress" != "[]" ]; then
  aws ec2 revoke-security-group-ingress --region "$EC2_REGION" --group-id "$SG_ID" --ip-permissions "$ingress" >/dev/null
  say "security group portcullis-ci-runner: inbound rules removed"
fi
say "security group portcullis-ci-runner: no inbound"

if ! q aws iam get-role --role-name AWSServiceRoleForEC2Spot >/dev/null; then
  aws iam create-service-linked-role --aws-service-name spot.amazonaws.com >/dev/null
  say "EC2 Spot service-linked role created"
fi

render() { # render <template> — the placeholders filled, every one (stdout)
  local out
  out="$(sed -e "s/\${ACCOUNT_ID}/$ACCOUNT_ID/g" -e "s/\${EC2_REGION}/$EC2_REGION/g" -e "s/\${AMI_ID}/$AMI_ID/g" \
    -e "s/\${SG_ID}/$SG_ID/g" -e "s/\${VPC_ID}/$VPC_ID/g" "$1")"
  ! grep -q '\${' <<<"$out" || { echo "aws-setup: $1 has a placeholder left" >&2; exit 1; }
  jq -c . <<<"$out"
}
role() { # role <name> <trust template> <policy template> [<max session seconds>]
  local t p max="${4:-3600}"
  t="$(render "$2")"; p="$(render "$3")"
  if q aws iam get-role --role-name "$1" >/dev/null; then
    aws iam update-assume-role-policy --role-name "$1" --policy-document "$t"
    aws iam update-role --role-name "$1" --max-session-duration "$max"
  else
    aws iam create-role --role-name "$1" --assume-role-policy-document "$t" --max-session-duration "$max" \
      --description "portcullis CI ($1): GitHub OIDC, $REPO only" --tags Key=portcullis-ci,Value=role >/dev/null
  fi
  aws iam put-role-policy --role-name "$1" --policy-name "$1" --policy-document "$p"
  say "role $1 (trust ${2%.json}, policy ${3%.json})"
}
role portcullis-ci-ec2 aws/trust-ec2.json aws/policy-ec2.json
# 2 h: the golden save (a first full EBS snapshot took 65 min) after the install.
role portcullis-ci-ha-vm aws/trust-ha-vm.json aws/policy-ha-vm.json 7200
role portcullis-ci-reaper aws/trust-reaper.json aws/policy-reaper.json

# The repository secrets (stdin, never argv).
arn() { printf 'arn:aws:iam::%s:role/%s' "$ACCOUNT_ID" "$1"; }
arn portcullis-ci-ec2 | gh secret set AWS_CI_EC2_ROLE_ARN -R "$REPO"
arn portcullis-ci-ha-vm | gh secret set AWS_CI_HA_VM_ROLE_ARN -R "$REPO"
arn portcullis-ci-reaper | gh secret set AWS_CI_REAPER_ROLE_ARN -R "$REPO"
jq -cn --arg sg "$SG_ID" --argjson s "$SUBNETS" '{sg: $sg, subnets: $s}' | gh secret set EC2_RUNNER_NETWORK -R "$REPO"
say "secrets AWS_CI_EC2_ROLE_ARN, AWS_CI_HA_VM_ROLE_ARN, AWS_CI_REAPER_ROLE_ARN, EC2_RUNNER_NETWORK set"

