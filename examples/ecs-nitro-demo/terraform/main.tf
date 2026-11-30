# Case 1 demo base: ECS Managed Instances with Nitro Sandboxes.
#
# The Terraform AWS provider (6.73) has no
# trustedExecutionConfiguration or managedInstancesProvider.nitroEnclavesEnabled,
# so cmd/nitro-capacity creates the capacity provider. Everything here is tagged
# agentshield-demo=ecs-nitro-case1.
#
# The demo tag key has no "/": the capacity provider propagates its tags to the
# EC2 instances it launches, and that path rejects "/" in tag keys
# (pattern [0-9a-zA-Z-_+=,.@:]), which stops every host launch.
#
# Order:
#   terraform apply                                  # network, IAM, cluster
#   go run ./examples/ecs-nitro-demo/cmd/nitro-capacity create-capacity-provider
#   terraform apply -var enable_services=true        # coding-agent service (SHARED)
#   go run ./examples/ecs-nitro-demo/cmd/nitro-capacity set-service-isolation --mode ISOLATED_SANDBOX
# Teardown:
#   terraform apply -var enable_services=false
#   go run ./examples/ecs-nitro-demo/cmd/nitro-capacity delete-capacity-provider
#   terraform destroy

terraform {
  required_version = ">= 1.9"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.73"
    }
  }
}

provider "aws" {
  region = var.region
  default_tags {
    tags = local.tags
  }
}

variable "region" {
  type    = string
  default = "us-west-2"
}

variable "name" {
  type    = string
  default = "agentshield-demo"
}

variable "owner" {
  description = "Value of the owner tag on every resource."
  type        = string
  default     = "unset"
}

variable "enable_services" {
  description = "Create the demo services. Requires the capacity provider from cmd/nitro-capacity."
  type        = bool
  default     = false
}

variable "coding_agent_image" {
  description = "Container image for the demo coding agent service."
  type        = string
  default     = "public.ecr.aws/docker/library/busybox:stable"
}

locals {
  demo_tag          = "ecs-nitro-case1"
  capacity_provider = "${var.name}-nitro"
  tags = {
    "agentshield-demo" = local.demo_tag
    "owner"            = var.owner
    "managed-by"       = "terraform"
  }
  azs = slice(data.aws_availability_zones.available.names, 0, 2)
}

data "aws_availability_zones" "available" {
  state = "available"
}

data "aws_caller_identity" "current" {}

# ---------------------------------------------------------------- network

# 10.77/16 avoids the account's existing VPCs (10.0, 10.42, 172.31, 192.168).
resource "aws_vpc" "this" {
  cidr_block           = "10.77.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = var.name }
}

resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.this.id
  tags   = { Name = var.name }
}

resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.this.id
  cidr_block              = "10.77.0.0/24"
  availability_zone       = local.azs[0]
  map_public_ip_on_launch = false
  tags                    = { Name = "${var.name}-public" }
}

resource "aws_subnet" "private" {
  count             = 2
  vpc_id            = aws_vpc.this.id
  cidr_block        = "10.77.${10 + count.index}.0/24"
  availability_zone = local.azs[count.index]
  tags              = { Name = "${var.name}-private-${count.index}" }
}

resource "aws_eip" "nat" {
  domain = "vpc"
  tags   = { Name = "${var.name}-nat" }
}

resource "aws_nat_gateway" "this" {
  allocation_id = aws_eip.nat.id
  subnet_id     = aws_subnet.public.id
  tags          = { Name = var.name }
  depends_on    = [aws_internet_gateway.this]
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.this.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.this.id
  }
  tags = { Name = "${var.name}-public" }
}

resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}

resource "aws_route_table" "private" {
  vpc_id = aws_vpc.this.id
  route {
    cidr_block     = "0.0.0.0/0"
    nat_gateway_id = aws_nat_gateway.this.id
  }
  tags = { Name = "${var.name}-private" }
}

resource "aws_route_table_association" "private" {
  count          = 2
  subnet_id      = aws_subnet.private[count.index].id
  route_table_id = aws_route_table.private.id
}

resource "aws_security_group" "instances" {
  name        = "${var.name}-instances"
  description = "ECS managed instances (egress only)"
  vpc_id      = aws_vpc.this.id
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group" "tasks" {
  name        = "${var.name}-tasks"
  description = "Demo tasks (egress only)"
  vpc_id      = aws_vpc.this.id
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# ---------------------------------------------------------------- IAM

data "aws_iam_policy_document" "ecs_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ecs.amazonaws.com"]
    }
  }
}

data "aws_iam_policy_document" "ec2_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

data "aws_iam_policy_document" "ecs_tasks_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "infrastructure" {
  name               = "${var.name}-ecs-infrastructure"
  assume_role_policy = data.aws_iam_policy_document.ecs_assume.json
}

resource "aws_iam_role_policy_attachment" "infrastructure" {
  role       = aws_iam_role.infrastructure.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonECSInfrastructureRolePolicyForManagedInstances"
}

# The managed infrastructure policy allows iam:PassRole only on role/ecsInstanceRole*.
resource "aws_iam_role" "instance" {
  name               = "ecsInstanceRole-${var.name}"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume.json
}

resource "aws_iam_role_policy_attachment" "instance" {
  role       = aws_iam_role.instance.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonECSInstanceRolePolicyForManagedInstances"
}

resource "aws_iam_instance_profile" "instance" {
  name = "ecsInstanceRole-${var.name}"
  role = aws_iam_role.instance.name
}

resource "aws_iam_role" "execution" {
  name               = "${var.name}-task-execution"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_assume.json
}

resource "aws_iam_role_policy_attachment" "execution" {
  role       = aws_iam_role.execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

resource "aws_iam_role" "coding_agent_task" {
  name               = "${var.name}-coding-agent-task"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_assume.json
}

# ---------------------------------------------------------------- ECS and logs

resource "aws_ecs_cluster" "this" {
  name = var.name
}

resource "aws_cloudwatch_log_group" "this" {
  name              = "/${var.name}"
  retention_in_days = 7
}

# A SHARED task definition needs no trustedExecutionConfiguration, so Terraform
# can own the initial revision.
resource "aws_ecs_task_definition" "coding_agent" {
  count                    = var.enable_services ? 1 : 0
  family                   = "${var.name}-coding-agent"
  network_mode             = "awsvpc"
  requires_compatibilities = ["MANAGED_INSTANCES"]
  cpu                      = "1024"
  memory                   = "2048"
  execution_role_arn       = aws_iam_role.execution.arn
  task_role_arn            = aws_iam_role.coding_agent_task.arn
  runtime_platform {
    cpu_architecture        = "X86_64"
    operating_system_family = "LINUX"
  }
  container_definitions = jsonencode([{
    name      = "coding-agent"
    image     = var.coding_agent_image
    essential = true
    command   = ["sh", "-c", "trap 'exit 0' TERM; while true; do sleep 3600 & wait $!; done"]
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        awslogs-group         = aws_cloudwatch_log_group.this.name
        awslogs-region        = var.region
        awslogs-stream-prefix = "coding-agent"
      }
    }
  }])
  tags = { "agentshield.dev/trust" = "untrusted-code" }
}

resource "aws_ecs_service" "coding_agent" {
  count           = var.enable_services ? 1 : 0
  name            = "coding-agent"
  cluster         = aws_ecs_cluster.this.id
  task_definition = aws_ecs_task_definition.coding_agent[0].arn
  desired_count   = 1
  capacity_provider_strategy {
    capacity_provider = local.capacity_provider
    weight            = 1
  }
  network_configuration {
    subnets         = aws_subnet.private[*].id
    security_groups = [aws_security_group.tasks.id]
  }
  # One task at a time: a rollout never needs spare capacity.
  deployment_minimum_healthy_percent = 0
  deployment_maximum_percent         = 100
  propagate_tags                     = "TASK_DEFINITION"
  tags                               = { "agentshield.dev/trust" = "untrusted-code" }
  # AgentShield's remediation registers new revisions; don't revert them.
  lifecycle {
    ignore_changes = [task_definition]
  }
}

# ---------------------------------------------------------------- outputs

output "region" { value = var.region }
output "cluster" { value = aws_ecs_cluster.this.name }
output "capacity_provider" { value = local.capacity_provider }
output "private_subnets" { value = aws_subnet.private[*].id }
output "sg_instances" { value = aws_security_group.instances.id }
output "sg_tasks" { value = aws_security_group.tasks.id }
output "infrastructure_role_arn" { value = aws_iam_role.infrastructure.arn }
output "instance_profile_arn" { value = aws_iam_instance_profile.instance.arn }
output "log_group" { value = aws_cloudwatch_log_group.this.name }
