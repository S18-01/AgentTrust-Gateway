# Read-only access for AgentTrust's posture scanner.
#
# Creates one IAM role that GitHub Actions can assume through OIDC (no stored
# AWS keys anywhere), limited to the AWS-managed SecurityAudit policy, and
# only for this repository's main branch. Everything here is free.

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}

provider "aws" {
  region = var.region
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "github_repo" {
  description = "owner/repo allowed to assume the scanner role"
  type        = string
  default     = "S18-01/AgentTrust-Gateway"
}

variable "create_oidc_provider" {
  description = "Set false if the account already has the GitHub OIDC provider"
  type        = bool
  default     = true
}

data "aws_caller_identity" "me" {}

resource "aws_iam_openid_connect_provider" "github" {
  count           = var.create_oidc_provider ? 1 : 0
  url             = "https://token.actions.githubusercontent.com"
  client_id_list  = ["sts.amazonaws.com"]
  thumbprint_list = ["6938fd4d98bab03faadb97b34396831e3780aea1"]
}

locals {
  oidc_arn = var.create_oidc_provider ? aws_iam_openid_connect_provider.github[0].arn : "arn:aws:iam::${data.aws_caller_identity.me.account_id}:oidc-provider/token.actions.githubusercontent.com"
}

data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [local.oidc_arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:${var.github_repo}:ref:refs/heads/main"]
    }
  }
}

resource "aws_iam_role" "scanner" {
  name                 = "agenttrust-posture-scanner"
  assume_role_policy   = data.aws_iam_policy_document.trust.json
  max_session_duration = 3600
  tags                 = { project = "agenttrust" }
}

resource "aws_iam_role_policy_attachment" "security_audit" {
  role       = aws_iam_role.scanner.name
  policy_arn = "arn:aws:iam::aws:policy/SecurityAudit"
}

# lambda:GetFunctionUrlConfig and lambda:ListTags are not in SecurityAudit
data "aws_iam_policy_document" "extra_read" {
  statement {
    actions   = ["lambda:GetFunctionUrlConfig", "lambda:ListTags"]
    resources = ["arn:aws:lambda:${var.region}:${data.aws_caller_identity.me.account_id}:function:*"]
  }
}

resource "aws_iam_role_policy" "extra_read" {
  name   = "agenttrust-extra-read"
  role   = aws_iam_role.scanner.id
  policy = data.aws_iam_policy_document.extra_read.json
}

output "scanner_role_arn" {
  value       = aws_iam_role.scanner.arn
  description = "Put this in the repo secret AWS_SCANNER_ROLE_ARN to turn on the nightly live scan"
}
