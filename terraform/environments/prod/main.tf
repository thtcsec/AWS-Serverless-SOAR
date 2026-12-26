# Production Environment Configuration
terraform {
  required_version = ">= 1.1"

  backend "s3" {
    bucket         = "soar-tf-state-prod"
    key            = "prod/terraform.tfstate"
    region         = "us-east-1"
    encrypt        = true
    dynamodb_table = "terraform-lock-prod"
  }

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

# ==========================================
# Network Module
# ==========================================
module "network" {
  log_key = module.runtime.settings.key
  source  = "../../modules/network"

  environment = var.environment
  vpc_cidr    = var.vpc_cidr

  public_subnet_cidrs  = var.public_subnet_cidrs
  private_subnet_cidrs = var.private_subnet_cidrs
  availability_zones   = var.availability_zones

  enable_nat_gateway = var.enable_nat_gateway

  tags = merge(
    var.tags,
    {
      Environment = var.environment
    }
  )
}

# ==========================================
# SOAR Module
# ==========================================
module "soar" {
  log_key       = module.runtime.settings.key
  worker_digest = var.worker_digest
  source        = "../../modules/soar"

  environment                 = var.environment
  aws_region                  = var.aws_region
  isolation_security_group_id = module.network.isolation_security_group_id
  vpc_id                      = module.network.vpc_id
  private_subnet_ids          = module.network.private_subnet_ids
  container_registry          = var.container_registry
  worker_desired_count        = var.worker_desired_count
  approval_wait_time          = var.approval_wait_time

  tags = merge(
    var.tags,
    {
      Environment = var.environment
    }
  )
}

moved {
  from = module.network.aws_security_group.worker_sg
  to   = module.soar.aws_security_group.worker_sg
}
